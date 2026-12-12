// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Vision/Encryption sync codecs over in-memory facades, driven inline from
//! the raw async session (A01 freeze: candidate 1; no threads, no channels,
//! every wait on the Core shared runtime).
//!
//! Facade contract (prototype proto-a01 evidence r01-r05):
//! - read facade: empty && !eof => `WouldBlock` (both codecs resume cleanly);
//!   empty && eof => Ok(0) (Vision finishes, encryption reaches its `CleanEof` state).
//! - write facade: infallible append; a mid-frame transport failure would
//!   poison the Vision writer (v6), so the facade never fails and the async
//!   side applies backpressure before calling the codec.
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_vless_encryption::{
    CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeStart, EstablishedCrypto, HandshakeFlight,
};

use crate::vless_encryption_handshake::{ClientEncryptionRuntime, EncryptionRuntimeError};
use crate::vless_raw_io::{OwnedRawIo, observed};
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawEncryptionHandshake, VlessRawFailure,
    VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

/// Maximum bytes pulled from the socket per fill (matches Vision's internal
/// 16 KiB read buffer so one codec retry usually completes).
pub const BODY_FILL_BYTES: usize = 16 * 1024;
// A01 registered a 256 KiB HIGH_WATER ceiling; the implementation drains the
// facade fully on every write call instead, so the live bound is tighter: one
// codec call expansion (Vision <= 64 KiB + padding, Encryption <= 8192 + 21 +
// outbound_prefix). Recorded as a frozen-parameter refinement in the B01
// checkpoint; no separate watermark state remains.

/// Body wiring selected by the validated outbound configuration (A01).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawBodyKind {
    Plain,
    Vision,
    Encrypted,
    VisionEncrypted,
}

/// Read-side memory facade between the async socket and a sync body codec.
pub struct BodyFacadeRead {
    buf: VecDeque<u8>,
    eof: bool,
    pub direct_requested: bool,
    direct_disabled: bool,
}

impl BodyFacadeRead {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            eof: false,
            direct_requested: false,
            direct_disabled: false,
        }
    }
    #[must_use]
    pub fn new_no_direct() -> Self {
        Self {
            buf: VecDeque::new(),
            eof: false,
            direct_requested: false,
            direct_disabled: true,
        }
    }
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend(bytes.iter().copied());
    }
    pub fn finish(&mut self) {
        self.eof = true;
    }
    #[cfg(test)]
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

impl Default for BodyFacadeRead {
    fn default() -> Self {
        Self::new()
    }
}

impl Read for BodyFacadeRead {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf.is_empty() {
            return if self.eof {
                Ok(0)
            } else {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            };
        }
        let n = out.len().min(self.buf.len());
        let (a, b) = self.buf.as_slices();
        let first = a.len().min(n);
        if let (Some(dst), Some(src)) = (out.get_mut(..first), a.get(..first)) {
            dst.copy_from_slice(src);
        }
        if first < n
            && let (Some(dst), Some(src)) = (out.get_mut(first..n), b.get(..n - first))
        {
            dst.copy_from_slice(src);
        }
        self.buf.drain(..n);
        Ok(n)
    }
}

/// Write-side memory facade. Infallible by contract (A01 v6): the async owner
/// drains it and never exposes the codec to a transport error mid-frame.
pub struct BodyFacadeWrite {
    buf: VecDeque<u8>,
    pub direct_requested: bool,
    direct_disabled: bool,
}

impl BodyFacadeWrite {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            direct_requested: false,
            direct_disabled: false,
        }
    }
    #[must_use]
    pub fn new_no_direct() -> Self {
        Self {
            buf: VecDeque::new(),
            direct_requested: false,
            direct_disabled: true,
        }
    }
    /// Contiguous front slice for zero-copy draining.
    #[must_use]
    pub fn front(&self) -> &[u8] {
        let (a, _) = self.buf.as_slices();
        a
    }
    pub fn consume(&mut self, n: usize) {
        debug_assert!(n <= self.buf.len());
        self.buf.drain(..n);
    }
}

impl Default for BodyFacadeWrite {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for BodyFacadeWrite {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.buf.extend(input.iter().copied());
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Actual occupancy of one ciphertext facade queue for the async server
/// buffer registration (R2): logical queued bytes plus the real allocated
/// capacity, reported after every codec-driving step.
#[cfg(feature = "experimental-vless-raw-async")]
pub trait FacadeQueue {
    fn queued_len(&self) -> usize;
    fn queued_capacity(&self) -> usize;
}

#[cfg(feature = "experimental-vless-raw-async")]
impl FacadeQueue for BodyFacadeRead {
    fn queued_len(&self) -> usize {
        self.buf.len()
    }

    fn queued_capacity(&self) -> usize {
        self.buf.capacity()
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl FacadeQueue for BodyFacadeWrite {
    fn queued_len(&self) -> usize {
        self.buf.len()
    }

    fn queued_capacity(&self) -> usize {
        self.buf.capacity()
    }
}

impl crate::VisionDirectIo for BodyFacadeRead {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        if self.direct_disabled {
            weneed_vision_core::RawBypassCapability::Unavailable
        } else {
            weneed_vision_core::RawBypassCapability::BufferedCopy
        }
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        if self.direct_disabled {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.direct_requested = true;
        Ok(())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
impl crate::VisionDirectIo for BodyFacadeWrite {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        if self.direct_disabled {
            weneed_vision_core::RawBypassCapability::Unavailable
        } else {
            weneed_vision_core::RawBypassCapability::BufferedCopy
        }
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        if self.direct_disabled {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.direct_requested = true;
        Ok(())
    }
}

/// Duplex facade existing only between the encryption handshake and the
/// directional split; the codec performs no IO on it in between.
pub struct BodyFacadeDuplex {
    pub read: BodyFacadeRead,
    pub write: BodyFacadeWrite,
}

impl BodyFacadeDuplex {
    #[must_use]
    pub fn new() -> Self {
        Self {
            read: BodyFacadeRead::new(),
            write: BodyFacadeWrite::new(),
        }
    }

    #[must_use]
    pub fn new_no_direct() -> Self {
        Self {
            read: BodyFacadeRead::new_no_direct(),
            write: BodyFacadeWrite::new_no_direct(),
        }
    }
}

impl Default for BodyFacadeDuplex {
    fn default() -> Self {
        Self::new()
    }
}

impl Read for BodyFacadeDuplex {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.read.read(out)
    }
}

impl Write for BodyFacadeDuplex {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.write.write(input)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Established encryption plus the observed handshake mode.
pub struct EncryptionHandshakeOutcome {
    pub established: EstablishedCrypto,
    pub mode: VlessRawEncryptionHandshake,
}

/// Resumable async client handshake driver (A01). Crypto steps are the exact
/// pure functions of the sync handshake; flight fragmentation order and gap
/// timing are preserved, with gaps as tokio sleeps instead of `thread::sleep`.
/// The whole drive is wrapped by the caller in cancel/deadline supervision,
/// so a cancelled handshake drops the socket owner without partial state.
///
/// # Errors
/// Returns [`VlessRawFailure`] on cancellation, deadline expiry, handshake crypto error, or I/O error.
pub async fn encryption_client_handshake(
    io: &mut OwnedRawIo,
    runtime: &ClientEncryptionRuntime,
    deadline: Instant,
    cancel: &CancellationToken,
    facts: &Arc<RawSessionFacts>,
    counters: &RawCounters,
) -> Result<EncryptionHandshakeOutcome, VlessRawFailure> {
    facts.update(|s| s.encryption_handshake_started_at = Some(Instant::now()));
    let start = runtime
        .start()
        .map_err(|error| facts.fail(handshake_failure(&error)))?;
    let drive = drive_handshake(io, runtime, start, counters);
    tokio::pin!(drive);
    let outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => Err(VlessRawFailure::new(Phase::EncryptionHandshake, Kind::Cancelled)),
        () = tokio::time::sleep_until(deadline.into()) => Err(VlessRawFailure::new(Phase::EncryptionHandshake, Kind::Deadline)),
        result = &mut drive => result,
    };
    let outcome = outcome.map_err(|error| facts.fail(error))?;
    facts.update(|s| {
        s.encryption_handshake_completed_at = Some(Instant::now());
        s.encryption_handshake_mode = Some(outcome.mode);
    });
    Ok(outcome)
}

async fn drive_handshake(
    io: &mut OwnedRawIo,
    runtime: &ClientEncryptionRuntime,
    start: ClientHandshakeStart,
    counters: &RawCounters,
) -> Result<EncryptionHandshakeOutcome, VlessRawFailure> {
    match start {
        ClientHandshakeStart::ZeroRtt {
            flight,
            established,
        } => {
            write_flight(io, &flight, counters).await?;
            Ok(EncryptionHandshakeOutcome {
                established,
                mode: VlessRawEncryptionHandshake::ZeroRtt,
            })
        }
        ClientHandshakeStart::OneRtt { flight, pending } => {
            write_flight(io, &flight, counters).await?;
            let mut response = [0u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            read_exact(io, &mut response, counters).await?;
            let established = runtime
                .finish_one_rtt(pending, &response)
                .map_err(|error| handshake_failure(&error))?;
            Ok(EncryptionHandshakeOutcome {
                established,
                mode: VlessRawEncryptionHandshake::OneRtt,
            })
        }
    }
}

/// Writes one handshake flight with its original fragment boundaries and gap
/// schedule. Partial writes resume the same fragment; no byte is replayed.
async fn write_flight(
    io: &mut OwnedRawIo,
    flight: &HandshakeFlight,
    counters: &RawCounters,
) -> Result<(), VlessRawFailure> {
    let mut offset = 0usize;
    for (index, length) in flight.fragment_lengths().iter().copied().enumerate() {
        let end = offset
            .checked_add(length)
            .ok_or_else(|| VlessRawFailure::new(Phase::EncryptionHandshake, Kind::Internal))?;
        let fragment = flight
            .bytes()
            .get(offset..end)
            .ok_or_else(|| VlessRawFailure::new(Phase::EncryptionHandshake, Kind::Internal))?;
        let mut remaining = fragment;
        while !remaining.is_empty() {
            let n = observed(io.write(remaining), &counters.writes)
                .await
                .map_err(|e| VlessRawFailure::io(Phase::EncryptionHandshake, &e))?;
            if n == 0 {
                return Err(VlessRawFailure::new(
                    Phase::EncryptionHandshake,
                    Kind::Io(io::ErrorKind::WriteZero),
                ));
            }
            remaining = remaining
                .get(n..)
                .ok_or_else(|| VlessRawFailure::new(Phase::EncryptionHandshake, Kind::Internal))?;
        }
        offset = end;
        if let Some(gap) = flight.gaps_millis().get(index).copied()
            && gap > 0
        {
            tokio::time::sleep(Duration::from_millis(gap)).await;
        }
    }
    if offset != flight.bytes().len() {
        return Err(VlessRawFailure::new(
            Phase::EncryptionHandshake,
            Kind::Internal,
        ));
    }
    observed(io.flush(), &counters.writes)
        .await
        .map_err(|e| VlessRawFailure::io(Phase::EncryptionHandshake, &e))
}

async fn read_exact(
    io: &mut OwnedRawIo,
    out: &mut [u8],
    counters: &RawCounters,
) -> Result<(), VlessRawFailure> {
    let mut remaining = out;
    while !remaining.is_empty() {
        let n = observed(io.read(remaining), &counters.reads)
            .await
            .map_err(|e| VlessRawFailure::io(Phase::EncryptionHandshake, &e))?;
        if n == 0 {
            return Err(VlessRawFailure::new(
                Phase::EncryptionHandshake,
                Kind::Io(io::ErrorKind::UnexpectedEof),
            ));
        }
        remaining = remaining
            .get_mut(n..)
            .ok_or_else(|| VlessRawFailure::new(Phase::EncryptionHandshake, Kind::Internal))?;
    }
    Ok(())
}

fn handshake_failure(error: &EncryptionRuntimeError) -> VlessRawFailure {
    match error {
        EncryptionRuntimeError::Io(source) => {
            VlessRawFailure::io(Phase::EncryptionHandshake, source)
        }
        EncryptionRuntimeError::Handshake(_)
        | EncryptionRuntimeError::Stream(_)
        | EncryptionRuntimeError::StatePoisoned => {
            VlessRawFailure::new(Phase::EncryptionHandshake, Kind::EncryptionHandshake)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_facade_wouldblock_fill_and_eof_ordering() {
        let mut facade = BodyFacadeRead::new();
        let mut out = [0u8; 4];
        let error = facade.read(&mut out).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        facade.push(&[1, 2, 3]);
        assert_eq!(facade.buffered(), 3);
        assert_eq!(facade.read(&mut out[..2]).unwrap(), 2);
        assert_eq!(out[..2], [1, 2]);
        assert_eq!(facade.buffered(), 1);
        facade.finish();
        assert_eq!(facade.read(&mut out).unwrap(), 1);
        assert_eq!(facade.read(&mut out).unwrap(), 0);
    }

    #[test]
    fn write_facade_front_consume_never_fails() {
        let mut facade = BodyFacadeWrite::new();
        assert_eq!(facade.front(), b"");
        facade.write_all(b"abcdef").unwrap();
        assert_eq!(facade.front(), b"abcdef");
        facade.consume(2);
        assert_eq!(facade.front(), b"cdef");
        facade.flush().unwrap();
        facade.consume(4);
        assert_eq!(facade.front(), b"");
    }
}
