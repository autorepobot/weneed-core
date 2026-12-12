// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Async server-side VLESS Encryption driver for the shared raw
//! async server engine.
//!
//! The pure cryptography, ticket/replay commit points, flight shape and gap
//! schedule are the sync engine's own `ServerEncryptionRuntime` steps; only
//! the network waits move onto the shared tokio runtime. Padding gaps are
//! cancellable tokio sleeps with the original fragment order and timing
//! semantics preserved. The record layer reuses the synchronous
//! `EncryptedVlessStream` codec over the in-memory body facades (the async
//! client asset pattern), so exactly one record state machine exists.
//!
//! No `spawn_blocking`, no per-connection OS worker, no background
//! reader/writer or cancellation watcher: every network wait below is a
//! runtime-driven `select_establishment` step or a `Poll::Pending` returned
//! to the single session task.

use std::io;
use std::io::{Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_vless_encryption::{
    EstablishedCrypto, HandshakeError, HandshakeFlight, ServerHandshakePrelude, SystemRandom,
    expired_ticket_rejection,
};
use zeroize::Zeroizing;

use std::sync::Arc;

use crate::encryption_direct::EncryptionDirectControl;
use crate::encryption_server_async_buffer::{
    EncryptionBufferKind, EncryptionBufferLease, EncryptionServerBufferState,
};
use crate::plain_vless_tcp::PlainVlessTcpServiceError;
use crate::raw_server_async_establish::{RawAcceptError, is_incomplete_header};
use crate::raw_server_async_session::select_establishment;
use crate::vless_encryption_handshake::{EncryptionRuntimeError, ServerEncryptionRuntime};
use crate::vless_encryption_stream::{EncryptedVlessStream, EncryptedVlessStreamBuildError};
use crate::vless_raw_body::{BodyFacadeDuplex, BodyFacadeRead, BodyFacadeWrite, FacadeQueue};
use crate::{DecryptedVlessRequest, VlessInboundRuntime, VlessRuntimeError};

/// Encrypted handshake length ciphertext width (sync constant).
const ENCRYPTED_LENGTH_LEN: usize = 18;
/// Socket fill buffer for the encrypted read pump; bounded like the client
/// asset's body fill and the relay direction buffers.
pub const ENCRYPTED_READ_FILL_BYTES: usize = 16 * 1024;
/// Header read bounds identical to the plaintext async accept (design §5.6).
pub const HEADER_READ_BOUND_BYTES: usize = 4 * 1024;
const HEADER_READ_CHUNK_BYTES: usize = 1024;

/// Handshake branch the server actually committed to (test observation).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerEncryptionHandshakeMode {
    ZeroRtt,
    OneRtt,
}

/// Async server handshake failure. The `Io` variant carries the supervised
/// cancellation/deadline/socket outcome; `Handshake` is the pure
/// protocol/authentication failure, redacted at the session boundary exactly
/// like the sync engine.
#[derive(Debug)]
pub enum ServerEncryptionHandshakeError {
    Io(io::Error),
    Handshake(EncryptionRuntimeError),
}

impl From<ServerEncryptionHandshakeError> for RawAcceptError {
    fn from(error: ServerEncryptionHandshakeError) -> Self {
        match error {
            ServerEncryptionHandshakeError::Io(error) => Self::Io(error),
            ServerEncryptionHandshakeError::Handshake(error) => {
                Self::Vless(PlainVlessTcpServiceError::Vless(error.into()))
            }
        }
    }
}

fn handshake_protocol(
    error: HandshakeError,
) -> ServerEncryptionHandshakeError {
    ServerEncryptionHandshakeError::Handshake(EncryptionRuntimeError::Handshake(error))
}

fn io_failure(error: io::Error) -> ServerEncryptionHandshakeError {
    ServerEncryptionHandshakeError::Io(error)
}

/// Supervised exact read: every wait is cancellation/deadline aware with the
/// accept-anchored budget shared by the whole handshake (sync §3.3 parity).
async fn read_exact_supervised<IO: AsyncRead + Unpin>(
    io: &mut IO,
    out: &mut [u8],
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> Result<(), ServerEncryptionHandshakeError> {
    use tokio::io::AsyncReadExt;
    let mut remaining = out;
    while !remaining.is_empty() {
        let read = select_establishment(io.read(remaining), deadline, cancellation)
            .await
            .map_err(io_failure)?;
        if read == 0 {
            return Err(io_failure(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "VLESS encryption handshake input ended early",
            )));
        }
        remaining = remaining.get_mut(read..).ok_or_else(|| {
            io_failure(io::Error::new(
                io::ErrorKind::InvalidData,
                "read count exceeded handshake buffer",
            ))
        })?;
    }
    Ok(())
}

async fn write_all_supervised<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    bytes: &[u8],
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> Result<(), ServerEncryptionHandshakeError> {
    select_establishment(io.write_all(bytes), deadline, cancellation)
        .await
        .map_err(io_failure)
}

async fn flush_supervised<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> Result<(), ServerEncryptionHandshakeError> {
    select_establishment(io.flush(), deadline, cancellation)
        .await
        .map_err(io_failure)
}

/// Cancellable padding gap: the wait itself is supervised, so cancellation
/// or the shared deadline preempts a gap instead of parking the connection
/// worker the way the sync `thread::sleep` does.
async fn wait_gap_supervised(
    gap: Duration,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> Result<(), ServerEncryptionHandshakeError> {
    select_establishment(
        async move {
            tokio::time::sleep(gap).await;
            Ok(())
        },
        deadline,
        cancellation,
    )
    .await
    .map_err(io_failure)
}

/// Writes one server flight with its original fragment boundaries and gap
/// schedule (async twin of the sync `write_flight`).
async fn write_flight_supervised<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    flight: &HandshakeFlight,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> Result<(), ServerEncryptionHandshakeError> {
    let mut offset = 0_usize;
    for (index, length) in flight.fragment_lengths().iter().copied().enumerate() {
        let end = offset
            .checked_add(length)
            .ok_or_else(|| handshake_protocol(HandshakeError::InvalidMessage))?;
        let fragment = flight
            .bytes()
            .get(offset..end)
            .ok_or_else(|| handshake_protocol(HandshakeError::InvalidMessage))?;
        if !fragment.is_empty() {
            write_all_supervised(io, fragment, deadline, cancellation).await?;
        }
        offset = end;
        if let Some(gap) = flight.gaps_millis().get(index).copied()
            && gap > 0
        {
            wait_gap_supervised(Duration::from_millis(gap), deadline, cancellation).await?;
        }
    }
    if offset != flight.bytes().len() {
        return Err(handshake_protocol(HandshakeError::InvalidMessage));
    }
    flush_supervised(io, deadline, cancellation).await
}

/// Drives the server-side VLESS Encryption handshake on the shared async runtime.
///
/// Step-for-step the sync `ServerEncryptionRuntime::handshake`: identical
/// read lengths, pure transition functions, ticket/replay commit points,
/// expired-ticket rejection (written and flushed before the error), and
/// flight shape. `deadline` is the accept-anchored establishment budget for
/// the plaintext composition and `None` (cancellation only) for the
/// Reality-authenticated application phase, matching the sync budgets.
///
/// A failure at any point ends the session: no engine retry, no replay of
/// already-sent bytes, and no rollback of consumed ticket/replay state.
///
/// # Errors
/// Returns [`ServerEncryptionHandshakeError`] on handshake protocol, crypto, deadline, cancellation, or I/O failure.
pub async fn encryption_server_handshake<IO>(
    io: &mut IO,
    runtime: &ServerEncryptionRuntime,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    buffers: &Arc<EncryptionServerBufferState>,
) -> Result<(EstablishedCrypto, ServerEncryptionHandshakeMode), ServerEncryptionHandshakeError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let relay_len = runtime
        .iv_and_relays_len()
        .map_err(ServerEncryptionHandshakeError::Handshake)?;
    // R2: connection-temporary handshake reads registered at actual capacity.
    let mut handshake_lease = EncryptionBufferLease::new(buffers, EncryptionBufferKind::Handshake);
    let mut iv_and_relays = Zeroizing::new(vec![0_u8; relay_len]);
    handshake_lease.set(0, iv_and_relays.capacity());
    read_exact_supervised(io, &mut iv_and_relays, deadline, cancellation).await?;
    let mut encrypted_length = Zeroizing::new([0_u8; ENCRYPTED_LENGTH_LEN]);
    read_exact_supervised(io, encrypted_length.as_mut(), deadline, cancellation).await?;
    let prelude = runtime
        .open_prelude(&iv_and_relays, encrypted_length.as_slice())
        .map_err(ServerEncryptionHandshakeError::Handshake)?;
    let mut next = Zeroizing::new(vec![0_u8; prelude.next_ciphertext_len()]);
    handshake_lease.set(0, iv_and_relays.capacity() + next.capacity());
    read_exact_supervised(io, &mut next, deadline, cancellation).await?;
    // R1: the ticket expiry sample is taken where the input completes,
    // before the ticket-store lock, exactly like the pre-batch sync engine.
    let now = runtime.now_seconds();
    let mut random = SystemRandom::new();
    match prelude {
        ServerHandshakePrelude::ZeroRtt(pending) => {
            let established = match runtime.finish_zero_rtt(&pending, &next, now, &mut random) {
                Ok(established) => established,
                Err(EncryptionRuntimeError::Handshake(HandshakeError::ExpiredTicket)) => {
                    let rejection = expired_ticket_rejection(&mut random)
                        .map_err(EncryptionRuntimeError::Handshake)
                        .map_err(ServerEncryptionHandshakeError::Handshake)?;
                    let mut rejection_lease =
                        EncryptionBufferLease::new(buffers, EncryptionBufferKind::Handshake);
                    rejection_lease.set(0, rejection.capacity());
                    write_all_supervised(io, &rejection, deadline, cancellation).await?;
                    flush_supervised(io, deadline, cancellation).await?;
                    return Err(handshake_protocol(HandshakeError::ExpiredTicket));
                }
                Err(error) => return Err(ServerEncryptionHandshakeError::Handshake(error)),
            };
            Ok((established, ServerEncryptionHandshakeMode::ZeroRtt))
        }
        ServerHandshakePrelude::OneRtt(pending) => {
            let result = runtime
                .finish_one_rtt(pending, &next, now, &mut random)
                .map_err(ServerEncryptionHandshakeError::Handshake)?;
            // The response, schedule and pending record state already exist
            // while we await client padding, then survive write/gap/flush waits.
            let mut response_lease =
                EncryptionBufferLease::new(buffers, EncryptionBufferKind::Handshake);
            response_lease.set(0, result.heap_capacity());
            let mut padding_length = Zeroizing::new([0_u8; ENCRYPTED_LENGTH_LEN]);
            read_exact_supervised(io, padding_length.as_mut(), deadline, cancellation).await?;
            let body_len = result
                .client_padding()
                .open_length(padding_length.as_slice())
                .map_err(EncryptionRuntimeError::Handshake)
                .map_err(ServerEncryptionHandshakeError::Handshake)?;
            let mut padding_body = Zeroizing::new(vec![0_u8; body_len]);
            handshake_lease.set(
                0,
                iv_and_relays.capacity() + next.capacity() + padding_body.capacity(),
            );
            read_exact_supervised(io, &mut padding_body, deadline, cancellation).await?;
            result
                .client_padding()
                .authenticate_body(body_len, &padding_body)
                .map_err(EncryptionRuntimeError::Handshake)
                .map_err(ServerEncryptionHandshakeError::Handshake)?;
            write_flight_supervised(io, result.flight(), deadline, cancellation).await?;
            let (_, established, _) = result.into_parts();
            Ok((established, ServerEncryptionHandshakeMode::OneRtt))
        }
    }
}

/// Read half of one established encrypted server session: the synchronous
/// record codec over its in-memory facade, pumped from the async socket.
/// `WouldBlock` from the codec means "fill the facade"; socket EOF finishes
/// the facade so the codec itself distinguishes a clean record-boundary end
/// from a truncated or corrupted record.
pub struct EncryptedServerReader<R> {
    io: R,
    codec: EncryptedVlessStream<BodyFacadeRead>,
    fill: Vec<u8>,
    registration: ReaderRegistration,
    direct: Option<EncryptionDirectControl>,
    direct_read_committed: bool,
}

/// Session-lifetime buffer leases of the encrypted read half (R2): the fill
/// buffer, the ciphertext facade queue and the record-codec state, each at
/// actual capacity, zeroed exactly when the half drops.
struct ReaderRegistration {
    _fill: EncryptionBufferLease,
    facade: EncryptionBufferLease,
    codec: EncryptionBufferLease,
}

impl ReaderRegistration {
    fn new(
        buffers: &Arc<EncryptionServerBufferState>,
        fill_capacity: usize,
        codec_capacity: usize,
    ) -> Self {
        let mut fill = EncryptionBufferLease::new(buffers, EncryptionBufferKind::Fill);
        fill.set(0, fill_capacity);
        let facade = EncryptionBufferLease::new(buffers, EncryptionBufferKind::Facade);
        let mut codec = EncryptionBufferLease::new(buffers, EncryptionBufferKind::Codec);
        codec.set(0, codec_capacity);
        Self {
            _fill: fill,
            facade,
            codec,
        }
    }
}

/// Session-lifetime buffer leases of the encrypted write half (R2).
struct WriterRegistration {
    facade: EncryptionBufferLease,
    codec: EncryptionBufferLease,
}

impl WriterRegistration {
    fn new(buffers: &Arc<EncryptionServerBufferState>, codec_capacity: usize) -> Self {
        let facade = EncryptionBufferLease::new(buffers, EncryptionBufferKind::Facade);
        let mut codec = EncryptionBufferLease::new(buffers, EncryptionBufferKind::Codec);
        codec.set(0, codec_capacity);
        Self { facade, codec }
    }
}

impl<R: AsyncRead + Unpin> EncryptedServerReader<R> {
    /// Installs the inner-layer Direct control of one Vision×Encryption
    /// session (batch 2). The transition itself is committed here in the IO
    /// owner only after the Vision delivery barrier requested it; it never
    /// reaches the transport or any outer Reality TLS.
    pub fn install_direct_control(&mut self, direct: EncryptionDirectControl) {
        self.direct = Some(direct);
    }

    /// Commits the read-side Direct transition at the first poll after the
    /// Vision barrier. `enter_direct_read` succeeds only at a complete
    /// record boundary; a mid-record request is a protocol violation and
    /// fails the session instead of degrading silently.
    fn commit_direct_read(&mut self) -> io::Result<()> {
        let requested = self
            .direct
            .as_ref()
            .is_some_and(EncryptionDirectControl::read_requested);
        if !requested || self.direct_read_committed {
            return Ok(());
        }
        self.codec.enter_direct_read()?;
        if let Some(direct) = &self.direct {
            direct.commit_read();
        }
        self.direct_read_committed = true;
        self.refresh_registration();
        Ok(())
    }

    /// Publishes the actual facade queue and codec state capacities after
    /// every codec-driving step (R2: session-lifetime owners).
    fn refresh_registration(&mut self) {
        let (bytes, capacity) = {
            let queue = self.codec.get_mut();
            (queue.queued_len(), queue.queued_capacity())
        };
        self.registration.facade.set(bytes, capacity);
        let codec_capacity = self.codec.registered_buffer_capacity();
        self.registration.codec.set(0, codec_capacity);
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        loop {
            if output.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            this.commit_direct_read()?;
            let raw_read = this.codec.direct_raw_read_ready();
            let step = {
                let unfilled = output.initialize_unfilled();
                this.codec.read(unfilled)
            };
            match step {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(read) => {
                    if raw_read && let Some(direct) = &this.direct {
                        direct.raw_read_add(read);
                    }
                    output.advance(read);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let mut wire = ReadBuf::new(&mut this.fill);
                    match Pin::new(&mut this.io).poll_read(cx, &mut wire) {
                        Poll::Pending => {
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {
                            let read = wire.filled().len();
                            if read == 0 {
                                this.codec.get_mut().finish();
                            } else {
                                this.codec.get_mut().push(wire.filled());
                            }
                        }
                    }
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for EncryptedServerReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.poll_read_inner(cx, output);
        this.refresh_registration();
        result
    }
}

/// Write half of one established encrypted server session.
///
/// The codec accepts plaintext only when its previous record fully committed
/// into the infallible facade, so one `poll_write` never seals twice. When
/// the socket cannot accept the whole ciphertext immediately the accepted
/// count is retained in `accepted_pending` and only reported once the facade
/// drains; a retried `poll_write` resumes the ciphertext drain instead of
/// re-sealing plaintext or re-advancing the nonce.
pub struct EncryptedServerWriter<W> {
    io: W,
    codec: EncryptedVlessStream<BodyFacadeWrite>,
    accepted_pending: Option<usize>,
    accepted_direct: bool,
    registration: WriterRegistration,
    direct: Option<EncryptionDirectControl>,
}

impl<W> EncryptedServerWriter<W> {
    /// Publishes the actual facade queue and codec state capacities after
    /// every codec-driving step (R2: session-lifetime owners).
    fn refresh_registration(&mut self) {
        let (bytes, capacity) = {
            let queue = self.codec.get_mut();
            (queue.queued_len(), queue.queued_capacity())
        };
        self.registration.facade.set(bytes, capacity);
        let codec_capacity = self.codec.registered_buffer_capacity();
        self.registration.codec.set(0, codec_capacity);
    }
}

impl<W> EncryptedServerWriter<W> {
    /// The write-side record codec, used once per session to encode the
    /// VLESS response header before the relay split.
    pub const fn codec_mut(&mut self) -> &mut EncryptedVlessStream<BodyFacadeWrite> {
        &mut self.codec
    }

    /// Installs the inner-layer Direct control of one Vision×Encryption
    /// session (batch 2); see the read half.
    pub fn install_direct_control(&mut self, direct: EncryptionDirectControl) {
        self.direct = Some(direct);
    }

    /// Drains committed ciphertext to the socket until the facade is empty
    /// or the socket cannot take more without blocking.
    fn drain_facade(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        let result = self.drain_facade_inner(cx);
        self.refresh_registration();
        result
    }

    fn drain_facade_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        loop {
            let front = self.codec.get_mut().front();
            if front.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let written = match Pin::new(&mut self.io).poll_write(cx, front) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            };
            if written == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.codec.get_mut().consume(written);
        }
    }

    /// Commits a requested write-side Direct transition (batch 2). The last
    /// old-layer ciphertext drains through the facade and the transport
    /// flush completes first; Pending, short write, backpressure or a flush
    /// failure leaves the framed mode untouched without re-sealing
    /// plaintext, advancing a nonce/XOR offset or dropping the suffix.
    fn poll_direct_commit(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        let requested = self
            .direct
            .as_ref()
            .is_some_and(EncryptionDirectControl::write_requested);
        if !requested || self.codec.is_direct_write() {
            return Poll::Ready(Ok(()));
        }
        match self.drain_facade(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                self.codec.enter_direct_write()?;
                if let Some(direct) = &self.direct {
                    direct.commit_write();
                }
                self.refresh_registration();
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for EncryptedServerWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let accepted = if let Some(accepted) = this.accepted_pending {
            accepted
        } else {
            match this.poll_direct_commit(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            match this.codec.write(input) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Ok(accepted) => {
                    this.accepted_pending = Some(accepted);
                    this.accepted_direct = this.codec.is_direct_write();
                    this.refresh_registration();
                    accepted
                }
                Err(error) => {
                    this.refresh_registration();
                    return Poll::Ready(Err(error));
                }
            }
        };
        match this.drain_facade(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                this.accepted_pending = None;
                if this.accepted_direct && let Some(direct) = &this.direct {
                    direct.raw_write_accepted_add(accepted);
                }
                Poll::Ready(Ok(accepted))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_direct_commit(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        match this.drain_facade(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
        }
    }

    /// Half-close: every committed ciphertext byte drains first, then the
    /// underlying transport ends its write direction (TCP FIN, or
    /// `close_notify` when the Reality TLS stream carries the session).
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_direct_commit(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        match this.drain_facade(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_shutdown(cx),
        }
    }
}

/// The two async halves of one established encrypted server session.
pub struct EncryptedServerHalves<IO: AsyncRead + AsyncWrite> {
    pub reader: EncryptedServerReader<tokio::io::ReadHalf<IO>>,
    pub writer: EncryptedServerWriter<tokio::io::WriteHalf<IO>>,
}

/// Splits the transport and the record codec into independent halves. The
/// codec performs no IO between the handshake and this split (the duplex
/// facade exists only for this construction, per the client asset).
///
/// # Errors
/// Returns [`EncryptedVlessStreamBuildError`] if initializing the encrypted stream codec fails.
pub fn split_encrypted_session<IO>(
    io: IO,
    established: EstablishedCrypto,
    buffers: &Arc<EncryptionServerBufferState>,
) -> Result<EncryptedServerHalves<IO>, EncryptedVlessStreamBuildError>
where
    IO: AsyncRead + AsyncWrite,
{
    let stream = EncryptedVlessStream::new(BodyFacadeDuplex::new(), established)?;
    let (enc_read, enc_write, ()) = match stream
        .try_split_with(|duplex| Ok::<_, std::convert::Infallible>((duplex.read, duplex.write, ())))
    {
        Ok(parts) => parts,
        Err(never) => match never {},
    };
    let reader_codec_capacity = enc_read.registered_buffer_capacity();
    let writer_codec_capacity = enc_write.registered_buffer_capacity();
    let (io_read, io_write) = tokio::io::split(io);
    let fill = vec![0_u8; ENCRYPTED_READ_FILL_BYTES];
    let reader_registration =
        ReaderRegistration::new(buffers, fill.capacity(), reader_codec_capacity);
    Ok(EncryptedServerHalves {
        reader: EncryptedServerReader {
            io: io_read,
            codec: enc_read,
            fill,
            registration: reader_registration,
            direct: None,
            direct_read_committed: false,
        },
        writer: EncryptedServerWriter {
            io: io_write,
            codec: enc_write,
            accepted_pending: None,
            accepted_direct: false,
            registration: WriterRegistration::new(buffers, writer_codec_capacity),
            direct: None,
        },
    })
}

/// One authenticated request parsed from decrypted plaintext, plus any body
/// bytes that arrived with it (delivered exactly once, in order).
pub struct DecryptedAccept {
    pub request: DecryptedVlessRequest,
    pub uplink_prefix: Vec<u8>,
    /// The header/uplink-prefix allocation stays registered at actual
    /// capacity until the session owner drops this accept: relay end,
    /// cancel, or error (R2 owner-lifetime accounting).
    header_lease: EncryptionBufferLease,
}

impl DecryptedAccept {
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (DecryptedVlessRequest, Vec<u8>, EncryptionBufferLease) {
        (self.request, self.uplink_prefix, self.header_lease)
    }
}

/// Reads and authenticates one VLESS request through the encrypted record
/// layer. The decrypted bytes accumulate in the same bounded buffer and are
/// parsed by the same single header codec as the plaintext engine
/// (`accept_decrypted` delegates to the shared session parser); truncated
/// input is retried after pumping more ciphertext, and a clean
/// record-boundary EOF before a complete header is the registered
/// `CleanEof` outcome.
///
/// # Errors
/// Returns [`RawAcceptError`] on clean EOF, header overflow, I/O/deadline/cancellation, or VLESS auth error.
pub async fn read_encrypted_request<R>(
    reader: &mut EncryptedServerReader<R>,
    inbound: &VlessInboundRuntime,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    buffers: &Arc<EncryptionServerBufferState>,
) -> Result<DecryptedAccept, RawAcceptError>
where
    R: AsyncRead + Unpin,
{
    read_encrypted_request_with_options(reader, inbound, deadline, cancellation, buffers, false, false)
        .await
}

/// Reads and authenticates one encrypted VLESS request with explicit UDP and mux allowances.
///
/// # Errors
/// Returns [`RawAcceptError`] on clean EOF, header overflow, I/O/deadline/cancellation, or VLESS auth error.
pub async fn read_encrypted_request_with_options<R>(
    reader: &mut EncryptedServerReader<R>,
    inbound: &VlessInboundRuntime,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    buffers: &Arc<EncryptionServerBufferState>,
    allow_udp: bool,
    allow_mux: bool,
) -> Result<DecryptedAccept, RawAcceptError>
where
    R: AsyncRead + Unpin,
{
    let mut buffered: Vec<u8> = Vec::with_capacity(HEADER_READ_CHUNK_BYTES);
    let mut header_lease = EncryptionBufferLease::new(buffers, EncryptionBufferKind::Header);
    header_lease.set(buffered.len(), buffered.capacity());
    let mut chunk = [0_u8; HEADER_READ_CHUNK_BYTES];
    loop {
        {
            let mut cursor: &[u8] = &buffered;
            match inbound.accept_decrypted_with_options(&mut cursor, allow_udp, allow_mux) {
                Ok(request) => {
                    let consumed = buffered.len() - cursor.len();
                    let mut uplink_prefix = buffered;
                    uplink_prefix.drain(..consumed);
                    header_lease.set(uplink_prefix.len(), uplink_prefix.capacity());
                    return Ok(DecryptedAccept {
                        request,
                        uplink_prefix,
                        header_lease,
                    });
                }
                Err(error) => {
                    if !is_incomplete_header(&error) {
                        return Err(RawAcceptError::Vless(
                            PlainVlessTcpServiceError::Vless(error),
                        ));
                    }
                }
            }
        }
        if buffered.len() >= HEADER_READ_BOUND_BYTES {
            return Err(RawAcceptError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS request header exceeds the async read bound",
            )));
        }
        let read = select_establishment(reader.read(&mut chunk), deadline, cancellation)
            .await
            .map_err(RawAcceptError::Io)?;
        if read == 0 {
            return Err(RawAcceptError::CleanEof);
        }
        let Some(bytes) = chunk.get(..read) else {
            return Err(RawAcceptError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted VLESS header read count exceeded chunk buffer",
            )));
        };
        buffered.extend_from_slice(bytes);
        header_lease.set(buffered.len(), buffered.capacity());
    }
}

/// Encodes the VLESS response through the write codec and flushes every
/// committed ciphertext byte to the transport before returning (the async
/// twin of the sync engine's `send_response` write through the encrypted
/// stream). `None` deadlines keep the Reality application phase's
/// cancellation-only budget; the plaintext composition passes the shared
/// accept-anchored deadline, exactly like `dispatch_respond_tail`.
///
/// # Errors
/// Returns [`EncryptedResponseError`] on VLESS response encoding, deadline, cancellation, or flush I/O failure.
pub async fn send_encrypted_response<W>(
    writer: &mut EncryptedServerWriter<W>,
    request: DecryptedVlessRequest,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> Result<(), EncryptedResponseError>
where
    W: AsyncWrite + Unpin,
{
    request
        .send_response_to(writer.codec_mut())
        .map_err(EncryptedResponseError::Encode)?;
    select_establishment(writer.flush(), deadline, cancellation)
        .await
        .map_err(EncryptedResponseError::Io)
}

/// Response-phase failure keeping the encode/IO classification distinct for
/// the session owner (mirrors `dispatch_respond_tail`).
#[derive(Debug)]
pub enum EncryptedResponseError {
    Encode(VlessRuntimeError),
    Io(io::Error),
}

#[cfg(test)]
#[path = "unit_tests/inline/vless_encryption_server_async_async_direct_tests.rs"]
mod async_direct_tests;
