// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Serialize an already admitted batch in wire order. Only adjacent stream
//! payloads with the same SID share a PSH. Never wait for a second message.

use super::ServerWireMsg;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use weneed_anytls_session::{Command, FRAME_HEADER_LEN, FrameHeader, MAX_DATA_LEN, encode_frame};
use weneed_reality_server_flight::CancellationToken;

const BATCH_MESSAGES: usize = 16;
pub(super) const WRITE_DRAIN: Duration = Duration::from_millis(250);

pub(super) async fn send_control(
    tx: &mpsc::Sender<ServerWireMsg>,
    cmd: Command,
    sid: u32,
    data: Vec<u8>,
) -> io::Result<()> {
    tx.send(ServerWireMsg::Control { cmd, sid, data })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
}

#[derive(Debug)]
pub(super) enum WriteFailure {
    Transport(io::Error),
    DrainExpired,
    PeerClosed(io::Error),
}

impl WriteFailure {
    pub(super) fn into_io(self) -> io::Error {
        match self {
            Self::Transport(error) | Self::PeerClosed(error) => error,
            Self::DrainExpired => io::ErrorKind::TimedOut.into(),
        }
    }

    fn during_drain(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => Self::PeerClosed(error),
            _ => Self::Transport(error),
        }
    }
}

pub(super) async fn run_anytls_writer<W: AsyncWrite + Unpin>(
    mut wire: W,
    mut rx: mpsc::Receiver<ServerWireMsg>,
    cancel: CancellationToken,
    psh_max_payload: Option<usize>,
) -> Result<(), WriteFailure> {
    let mut messages = Vec::new();
    loop {
        let count = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(()),
            count = rx.recv_many(&mut messages, BATCH_MESSAGES) => count,
        };
        if count == 0 {
            return Ok(());
        }
        let output = write_batch(&mut wire, &mut messages, psh_max_payload);
        tokio::pin!(output);
        // Once the stop is observed, only the admitted batch may finish.
        // A writer error observed before the stop remains a real fault.
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return tokio::time::timeout(WRITE_DRAIN, output)
                    .await
                    .map_err(|_| WriteFailure::DrainExpired)?
                    .map_err(WriteFailure::during_drain);
            }
            result = &mut output => result,
        };
        if let Err(error) = result {
            cancel.cancel();
            return Err(WriteFailure::Transport(error));
        }
    }
}

async fn write_batch<W: AsyncWrite + Unpin>(
    wire: &mut W,
    batch: &mut Vec<ServerWireMsg>,
    psh_max_payload: Option<usize>,
) -> io::Result<()> {
    let limit = psh_max_payload
        .unwrap_or(MAX_DATA_LEN)
        .clamp(1, MAX_DATA_LEN);
    let mut frame = PendingData::default();
    for message in batch.drain(..) {
        let (cmd, sid, data) = match message {
            ServerWireMsg::Data { sid, data } if !data.is_empty() => {
                frame.append(wire, sid, &data, limit).await?;
                if psh_max_payload.is_none() {
                    frame.send(wire).await?;
                }
                continue;
            }
            ServerWireMsg::Data { sid, data } => (Command::Psh, sid, data),
            ServerWireMsg::Control { cmd, sid, data } => (cmd, sid, data),
        };
        frame.send(wire).await?;
        let control = encode_frame(cmd, sid, &data).map_err(invalid_frame)?;
        wire.write_all(&control).await?;
    }
    frame.send(wire).await?;
    wire.flush().await
}

fn invalid_frame(error: weneed_anytls_session::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// One transient wire frame including space for its header. Its lifetime
/// ends at the batch boundary, even if the connection then stays idle.
#[derive(Default)]
struct PendingData {
    sid: u32,
    bytes: Vec<u8>,
}

impl PendingData {
    async fn append<W: AsyncWrite + Unpin>(
        &mut self,
        wire: &mut W,
        sid: u32,
        mut input: &[u8],
        limit: usize,
    ) -> io::Result<()> {
        if sid != self.sid {
            self.send(wire).await?;
            self.sid = sid;
        }
        let capacity = FRAME_HEADER_LEN + limit;
        while !input.is_empty() {
            if self.bytes.is_empty() {
                self.bytes
                    .reserve_exact(FRAME_HEADER_LEN + input.len().min(limit));
                self.bytes.resize(FRAME_HEADER_LEN, 0);
            }
            let count = input.len().min(capacity - self.bytes.len());
            let (prefix, tail) = input.split_at(count);
            if self.bytes.len() + count > self.bytes.capacity() {
                self.bytes.reserve_exact(capacity - self.bytes.len());
            }
            self.bytes.extend_from_slice(prefix);
            input = tail;
            if self.bytes.len() == capacity {
                self.send(wire).await?;
            }
        }
        Ok(())
    }

    async fn send<W: AsyncWrite + Unpin>(&mut self, wire: &mut W) -> io::Result<()> {
        if self.bytes.is_empty() {
            return Ok(());
        }
        let (header, payload) = self
            .bytes
            .split_at_mut_checked(FRAME_HEADER_LEN)
            .ok_or(io::ErrorKind::InvalidData)?;
        let frame =
            FrameHeader::for_data(Command::Psh, self.sid, payload.len()).map_err(invalid_frame)?;
        header.copy_from_slice(&frame.encode());
        wire.write_all(&self.bytes).await?;
        self.bytes.clear();
        Ok(())
    }
}
