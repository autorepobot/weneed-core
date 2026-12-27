// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A uni stream has a single owner through the authentication boundary.

use std::future::poll_fn;
use std::io::Cursor;
use std::task::{Context, Poll};

#[cfg(feature = "udp-relay")]
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};
#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;

use super::STREAM_HEADER_READ_TIMEOUT;
#[cfg(feature = "udp-relay")]
use super::protocol::read_packet_uni_after_cmd;
use super::protocol::{
    CLOSE_ERR_CODE_PROTOCOL, CMD_AUTHENTICATE, CMD_DISSOCIATE, CMD_PACKET, TUIC_VERSION,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Command {
    Authenticate,
    Packet,
    Dissociate,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HeaderError {
    Closed,
    Invalid,
}

pub(super) enum BufferStatus {
    Waiting,
    Limited,
    Finished,
}

#[derive(Debug)]
pub(super) enum BufferError {
    Closed,
    Capacity,
}

pub(super) struct IncomingUni {
    recv: quinn::RecvStream,
    prefix: [u8; Self::PREFIX_LEN],
    filled: usize,
    early: Vec<u8>,
    finished: bool,
}

impl IncomingUni {
    pub(super) const PREFIX_LEN: usize = 2;

    pub(super) fn new(recv: quinn::RecvStream) -> Self {
        Self {
            recv,
            prefix: [0; Self::PREFIX_LEN],
            filled: 0,
            early: Vec::new(),
            finished: false,
        }
    }

    pub(super) fn into_body(self) -> impl AsyncRead + Unpin {
        Cursor::new(self.early).chain(self.recv)
    }

    #[cfg(all(test, feature = "udp-relay"))]
    pub(super) fn buffered_len(&self) -> usize {
        self.early.len()
    }

    pub(super) fn is_finished(&self) -> bool {
        self.finished
    }

    pub(super) fn retained_capacity(&self) -> usize {
        self.early.capacity()
    }

    // Only compact under staging pressure. Count actual capacity freed,
    // since shrink_to_fit is allowed to retain allocator padding.
    pub(super) fn release_padding(&mut self) -> bool {
        let before = self.early.capacity();
        if before > self.early.len() {
            self.early.shrink_to_fit();
        }
        self.early.capacity() < before
    }

    /// Read only available bytes. Quinn returns stream credit when it
    /// observes EOF, which may require another poll after the last byte.
    /// Pending streams keep their registered waker and all buffered bytes.
    pub(super) fn buffer_available(
        &mut self,
        cx: &mut Context<'_>,
        limit: usize,
    ) -> Result<BufferStatus, BufferError> {
        if self.finished {
            return Ok(BufferStatus::Finished);
        }
        if self.filled != Self::PREFIX_LEN {
            return Ok(BufferStatus::Waiting);
        }
        loop {
            let available = limit
                .checked_sub(self.early.len())
                .ok_or(BufferError::Capacity)?;
            // Unlike an empty AsyncRead buffer, an ordered Quinn chunk
            // read with a zero maximum still checks for FIN. If there
            // are unread bytes it returns an empty chunk without advancing.
            let next = std::pin::pin!(self.recv.read_chunk(available, true)).poll(cx);
            let chunk = match next {
                Poll::Pending => return Ok(BufferStatus::Waiting),
                Poll::Ready(Ok(None)) => {
                    // The stream can no longer grow. Do not withhold spare
                    // vector capacity from the next command on this credit.
                    self.early.shrink_to_fit();
                    self.finished = true;
                    return Ok(BufferStatus::Finished);
                }
                Poll::Ready(Ok(Some(chunk))) if chunk.bytes.is_empty() => {
                    return Ok(BufferStatus::Limited);
                }
                Poll::Ready(Ok(Some(chunk))) => chunk.bytes,
                Poll::Ready(Err(_)) => return Err(BufferError::Closed),
            };
            let needed = self.early.len() + chunk.len();
            if needed > self.early.capacity() {
                // Amortize small fragments without charging an entire spare
                // window when a large packet barely crosses a power of two.
                let capacity = needed
                    .next_power_of_two()
                    .min(needed.next_multiple_of(1024))
                    .min(limit);
                self.early
                    .try_reserve_exact(capacity - self.early.len())
                    .map_err(|_| BufferError::Capacity)?;
            }
            self.early.extend_from_slice(&chunk);
        }
    }

    // read_exact is not cancel-safe across a select. Persist each partial
    // read so a single version byte is never interpreted as a command.
    pub(super) fn poll_command(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Command, HeaderError>> {
        while self.filled < Self::PREFIX_LEN {
            let Some(rest) = self.prefix.get_mut(self.filled..) else {
                return Poll::Ready(Err(HeaderError::Invalid));
            };
            match self.recv.poll_read(cx, rest) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0) | Err(_)) => return Poll::Ready(Err(HeaderError::Closed)),
                Poll::Ready(Ok(n)) => self.filled += n,
            }
        }
        Poll::Ready(match self.prefix {
            [TUIC_VERSION, CMD_AUTHENTICATE] => Ok(Command::Authenticate),
            [TUIC_VERSION, CMD_PACKET] => Ok(Command::Packet),
            [TUIC_VERSION, CMD_DISSOCIATE] => Ok(Command::Dissociate),
            _ => Err(HeaderError::Invalid),
        })
    }
}

#[cfg(feature = "udp-relay")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum UdpReplyMode {
    NativeDatagram,
    QuicUniStream,
}

#[cfg(feature = "udp-relay")]
pub(super) enum UdpCommand {
    Packet {
        header: super::protocol::PacketHeader,
        payload: Bytes,
        reply_mode: UdpReplyMode,
    },
    Dissociate(u16),
}

pub(super) async fn run_server_uni_loop(
    conn: quinn::Connection,
    staged: Vec<IncomingUni>,
    admits_peer: impl Fn(&quinn::Connection) -> bool,
    #[cfg(feature = "udp-relay")] udp: Option<mpsc::Sender<UdpCommand>>,
    limit: usize,
    cancel: CancellationToken,
) {
    let mut queued = staged.into_iter();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            _ = conn.closed() => break,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if matches!(joined, Some(Err(_))) {
                    conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"uni task failed");
                    cancel.cancel();
                    break;
                }
            }
            incoming = async {
                match queued.next() {
                    Some(stream) => Some(stream),
                    None => conn.accept_uni().await.ok().map(IncomingUni::new),
                }
            }, if tasks.len() < limit.max(1) => {
                let Some(stream) = incoming else { break };
                if !admits_peer(&conn) {
                    conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"acl blocked");
                    cancel.cancel();
                    break;
                }
                tasks.spawn(serve_uni(
                    stream,
                    conn.clone(),
                    #[cfg(feature = "udp-relay")]
                    udp.clone(),
                    cancel.clone(),
                ));
            }
        }
    }
    tasks.shutdown().await;
}

async fn serve_uni(
    mut incoming: IncomingUni,
    conn: quinn::Connection,
    #[cfg(feature = "udp-relay")] udp: Option<mpsc::Sender<UdpCommand>>,
    cancel: CancellationToken,
) {
    let header = poll_fn(|cx| incoming.poll_command(cx));
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, header) => result,
    };
    match result {
        Ok(Ok(Command::Authenticate)) => {
            conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"duplicate authenticate");
            cancel.cancel();
        }
        Ok(Err(HeaderError::Invalid)) => {
            conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"invalid uni command");
            cancel.cancel();
        }
        Ok(Err(HeaderError::Closed)) | Err(_) => {}
        #[cfg(feature = "udp-relay")]
        Ok(Ok(command)) => {
            if let Some(tx) = udp {
                forward_udp(incoming.into_body(), command, tx, cancel).await;
            }
        }
        #[cfg(not(feature = "udp-relay"))]
        Ok(Ok(Command::Packet | Command::Dissociate)) => {}
    }
}

#[cfg(feature = "udp-relay")]
async fn forward_udp(
    mut recv: impl AsyncRead + Unpin,
    command: Command,
    tx: mpsc::Sender<UdpCommand>,
    cancel: CancellationToken,
) {
    let read = async {
        match command {
            Command::Packet => {
                let (header, payload) = read_packet_uni_after_cmd(&mut recv).await.ok()?;
                Some(UdpCommand::Packet {
                    header,
                    payload,
                    reply_mode: UdpReplyMode::QuicUniStream,
                })
            }
            Command::Dissociate => {
                let mut bytes = [0; 2];
                recv.read_exact(&mut bytes).await.ok()?;
                Some(UdpCommand::Dissociate(u16::from_be_bytes(bytes)))
            }
            Command::Authenticate => None,
        }
    };
    let Ok(Some(message)) = (tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, read) => result,
    }) else {
        return;
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        sent = tx.send(message) => {
            if sent.is_err() {
                cancel.cancel();
            }
        }
    }
}
