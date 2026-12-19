// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cancellation-safe async `UoT` (`UDP-over-TLS`) reader and writer backed by
//! `weneed_nowhere_wire::uot`.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_nowhere_wire::uot::{UotDecoder, UotError, encode_uot_datagram_vec};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Network};

use super::address::{destination_to_nowhere_address, nowhere_address_to_destination};
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    ProtocolMultiTargetUdpReader, ProtocolMultiTargetUdpWriter, UdpDispatchError,
};

const INITIAL_UOT_DECODER_CAPACITY: usize = 4096;
const MAX_RETAINED_SCRATCH_CAPACITY: usize = 65_536 + 64;

fn uot_error_to_io(err: UotError) -> io::Error {
    match err {
        UotError::OversizedDatagram { .. } => io::Error::new(io::ErrorKind::InvalidInput, err),
        UotError::TruncatedFrame { .. } => io::Error::new(io::ErrorKind::UnexpectedEof, err),
    }
}

pub(super) struct UotReader<R> {
    io: R,
    decoder: UotDecoder,
    eof: bool,
}

impl<R: AsyncRead + Unpin> UotReader<R> {
    pub(super) fn new(io: R) -> Self {
        Self {
            io,
            decoder: UotDecoder::with_capacity(INITIAL_UOT_DECODER_CAPACITY),
            eof: false,
        }
    }

    pub(super) async fn recv(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        loop {
            while let Some(dgram) = self.decoder.decode_next() {
                if let Ok(dest) = nowhere_address_to_destination(&dgram.address, Network::Udp) {
                    return Ok(Some((dest, dgram.payload.to_vec())));
                }
            }
            if self.eof {
                self.decoder.finish_eof().map_err(uot_error_to_io)?;
                return Ok(None);
            }
            let read_n = self.io.read_buf(self.decoder.buffer_mut()).await?;
            if read_n == 0 {
                self.eof = true;
            }
        }
    }
}

pub(super) struct UotWriter<W> {
    io: W,
    scratch: Vec<u8>,
    partial: bool,
}

impl<W: AsyncWrite + Unpin> UotWriter<W> {
    pub(super) fn new(io: W) -> Self {
        Self {
            io,
            scratch: Vec::with_capacity(2048),
            partial: false,
        }
    }

    pub(super) async fn send(&mut self, target: &Destination, payload: &[u8]) -> io::Result<()> {
        if self.partial {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "previous NW3 UoT frame write was interrupted",
            ));
        }
        if target.network() != Network::Udp {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NW3 UoT frame requires a UDP destination",
            ));
        }
        let wire_addr = destination_to_nowhere_address(target)?;
        self.scratch.clear();
        encode_uot_datagram_vec(&wire_addr, payload, &mut self.scratch).map_err(uot_error_to_io)?;

        self.partial = true;
        self.io.write_all(&self.scratch).await?;
        self.io.flush().await?;
        self.partial = false;

        self.scratch.clear();
        if self.scratch.capacity() > MAX_RETAINED_SCRATCH_CAPACITY {
            self.scratch.shrink_to(2048);
        }
        Ok(())
    }

    pub(super) async fn finish(&mut self) -> io::Result<()> {
        self.io.shutdown().await?;
        if self.partial {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated NW3 UoT frame on shutdown",
            ))
        } else {
            Ok(())
        }
    }
}

pub(in crate::nowhere) struct ClientUotReader<R, G> {
    inner: UotReader<R>,
    abort: CancellationToken,
    _guard: G,
}

impl<R: AsyncRead + Unpin, G> ClientUotReader<R, G> {
    pub(super) fn new(io: R, guard: G) -> Self {
        Self::with_abort(io, guard, CancellationToken::new())
    }

    pub(in crate::nowhere) fn with_abort(io: R, guard: G, abort: CancellationToken) -> Self {
        Self {
            inner: UotReader::new(io),
            abort,
            _guard: guard,
        }
    }
}

impl<R: AsyncRead + Unpin + Send, G: Send> ProtocolMultiTargetUdpReader for ClientUotReader<R, G> {
    fn recv_with_addr(
        &mut self,
    ) -> NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>> {
        Box::pin(async move {
            let next = tokio::select! {
                biased;
                () = self.abort.cancelled() => {
                    return Err(UdpDispatchError::Io(io::ErrorKind::ConnectionAborted));
                }
                res = self.inner.recv() => res?,
            };
            next.ok_or(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
        })
    }
}

pub(in crate::nowhere) struct ClientUotWriter<W, G> {
    inner: UotWriter<W>,
    abort: CancellationToken,
    _guard: G,
}

impl<W: AsyncWrite + Unpin, G> ClientUotWriter<W, G> {
    pub(super) fn new(io: W, guard: G) -> Self {
        Self::with_abort(io, guard, CancellationToken::new())
    }

    pub(in crate::nowhere) fn with_abort(io: W, guard: G, abort: CancellationToken) -> Self {
        Self {
            inner: UotWriter::new(io),
            abort,
            _guard: guard,
        }
    }
}

impl<W: AsyncWrite + Unpin + Send, G: Send> ProtocolMultiTargetUdpWriter for ClientUotWriter<W, G> {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                () = self.abort.cancelled() => {
                    Err(UdpDispatchError::Io(io::ErrorKind::ConnectionAborted))
                }
                res = self.inner.send(target, payload) => res.map_err(Into::into),
            }
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            if self.abort.is_cancelled() {
                return Ok(());
            }
            self.inner.finish().await.map_err(Into::into)
        })
    }
}
