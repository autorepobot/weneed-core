// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fixed metadata from the TLS owner; no socket, payload or error allocation.
use std::io;
use std::time::Instant;

/// A transport EOF between complete records after our own TLS shutdown.
/// This remains an I/O error. It never certifies a peer close notification.
#[derive(Debug)]
pub struct MissingPeerCloseNotify(pub(super) io::Error);

impl std::fmt::Display for MissingPeerCloseNotify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for MissingPeerCloseNotify {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// The operation that first failed, independently of the public API polling it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsFailureOperation {
    Read,
    Write,
    Flush,
    Shutdown,
    ProcessPackets,
    ReadPlaintext,
    WritePlaintext,
    FlushPlaintext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsFailureSource {
    Io,
    Tls,
    MissingCloseNotify,
    TruncatedRecord,
}

/// The first lower-level failure. Later poll errors cannot replace it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsFailureObservation {
    pub at: Instant,
    pub operation: TlsFailureOperation,
    pub kind: io::ErrorKind,
    pub raw_os_error: Option<i32>,
    pub source: TlsFailureSource,
}

/// Events actually observed by one TLS owner. Missing fields remain unknown.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TlsClosureSnapshot {
    pub local_close_notify_queued_at: Option<Instant>,
    /// All TLS output through the queued notification reached the carrier writer.
    /// This is a local write observation, never a remote receipt claim.
    pub local_close_notify_written_at: Option<Instant>,
    pub local_close_notify_flushed_at: Option<Instant>,
    /// Authenticated rustls `IoState::peer_has_closed`, never raw TCP EOF.
    pub peer_close_notify_at: Option<Instant>,
    pub local_shutdown_at: Option<Instant>,
    pub first_failure: Option<TlsFailureObservation>,
}

impl TlsClosureSnapshot {
    /// Only the TLS owner can distinguish a completed record followed by
    /// EOF from a truncated header or payload. Keep the original cause.
    pub(super) fn after_local_shutdown(
        &self,
        error: io::Error,
        eof_at_record_boundary: bool,
    ) -> io::Error {
        if error.kind() == io::ErrorKind::UnexpectedEof
            && eof_at_record_boundary
            && !error.get_ref().is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>)
            && self.local_close_notify_flushed_at.is_some()
            && self.local_shutdown_at.is_some()
            && self.peer_close_notify_at.is_none()
            && self.first_failure.is_none()
        {
            io::Error::new(error.kind(), MissingPeerCloseNotify(error))
        } else {
            error
        }
    }

    pub(super) fn fail(
        &mut self,
        operation: TlsFailureOperation,
        source: TlsFailureSource,
        error: &io::Error,
    ) {
        self.first_failure
            .get_or_insert_with(|| TlsFailureObservation {
                at: Instant::now(),
                operation,
                kind: error.kind(),
                raw_os_error: error.raw_os_error(),
                source,
            });
    }
}
