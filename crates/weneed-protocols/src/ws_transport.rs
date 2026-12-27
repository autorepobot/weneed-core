// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded RFC 6455 transport with one connection-owned parser and frame writer.
//! TCP and strict TLS implement the same underlying asynchronous I/O contract.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

mod deadline;
mod frame;
mod handshake;
mod lazy;
mod observation;
mod shared;

pub use weneed_stream_transport::reality_async::{
    TlsClosureSnapshot, TlsFailureObservation, TlsFailureOperation, TlsFailureSource,
};
pub use deadline::WsDeadlineHandle;
pub use handshake::{client_upgrade, server_upgrade};
pub use lazy::WsClientIo;
pub use observation::{
    WsClosureFailure, WsFailureOperation, WsLocalCloseObservation, WsPeerCloseObservation,
};
pub(crate) use shared::WsPeerClose;
pub use shared::WsCloseBudget;
pub use shared::{SharedWsIo, WsMaintenance, WsMaintenanceIo, shared_with_maintenance};

use deadline::DeadlineTimer;
use frame::{
    CONTROL_CAPACITY, Control, EncodedFrame, MAX_DATA_FRAME, POLL_STEPS, Parser, ReadEvent,
};

const RECEIVE_CHUNK: usize = 16 * 1024;
const CONTROL_BURST: usize = 4;
const WS_CLIENT_FRAME_OVERHEAD: usize = 8;
const WS_SERVER_FRAME_OVERHEAD: usize = 4;

#[must_use]
pub(crate) const fn max_ws_data_frame_for_record(
    role: WsRole,
    outer_max_plaintext: Option<usize>,
) -> usize {
    let Some(limit) = outer_max_plaintext else {
        return MAX_DATA_FRAME;
    };
    let overhead = match role {
        WsRole::Client => WS_CLIENT_FRAME_OVERHEAD,
        WsRole::Server => WS_SERVER_FRAME_OVERHEAD,
    };
    let aligned = limit.saturating_sub(overhead);
    if aligned == 0 {
        1
    } else if aligned < MAX_DATA_FRAME {
        aligned
    } else {
        MAX_DATA_FRAME
    }
}
#[cfg(test)]
static NEXT_CLOSE_TRACE_ID: AtomicU64 = AtomicU64::new(1);
/// Receive space available to session maintenance while application I/O stalls.
pub const WS_APPLICATION_BUFFER_BYTES: usize = 16 * 1024;
/// Maximum decoded early-data ownership per connection.
pub const WS_MAX_EARLY_DATA: usize = 16 * 1024;

/// Determines the peer's mandatory masking direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsRole {
    Client,
    Server,
}

/// A physical-carrier observation made after the successful WS protocol close.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WsRetirementOutcome {
    PeerEof,
    IoError,
    PostCloseData,
    Deadline,
    Cancelled,
}

/// The actual local condition that established WS protocol completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WsProtocolCloseBoundary {
    CarrierShutdown,
    TlsCloseNotifyFlushed,
}

/// The actual typed origin retained independently of the WS business result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WsRetirementErrorSource {
    Io,
    Tls,
    MissingCloseNotify,
    TruncatedRecord,
    Cancelled,
}

/// Metadata only; the original typed I/O error stays with the owner until join.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WsRetirementError {
    pub kind: io::ErrorKind,
    pub raw_os_error: Option<i32>,
    pub source: WsRetirementErrorSource,
    pub message: String,
}

impl WsRetirementError {
    fn to_io(&self) -> io::Error {
        if let Some(code) = self.raw_os_error {
            io::Error::from_raw_os_error(code)
        } else if self.source == WsRetirementErrorSource::Cancelled {
            cancelled_error()
        } else {
            io::Error::new(self.kind, self.message.clone())
        }
    }

    fn from_io(error: &io::Error) -> Self {
        let source = if let Some(eof) = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<crate::raw_tls_async::RawTlsEof>())
        {
            match eof {
                crate::raw_tls_async::RawTlsEof::MissingCloseNotify => {
                    WsRetirementErrorSource::MissingCloseNotify
                }
                crate::raw_tls_async::RawTlsEof::TruncatedRecord => {
                    WsRetirementErrorSource::TruncatedRecord
                }
            }
        } else if error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>)
        {
            WsRetirementErrorSource::Tls
        } else if error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<WsCancelled>)
        {
            WsRetirementErrorSource::Cancelled
        } else {
            WsRetirementErrorSource::Io
        };
        Self {
            kind: error.kind(),
            raw_os_error: error.raw_os_error(),
            source,
            message: observation::bounded_message(error),
        }
    }
}

/// WS closure and physical retirement are distinct, independently auditable facts.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WsClosureSnapshot {
    pub local_close: Option<WsLocalCloseObservation>,
    pub peer_close: Option<WsPeerCloseObservation>,
    pub tls: Option<TlsClosureSnapshot>,
    /// First failure before protocol close; retirement errors stay independent.
    pub first_failure: Option<WsClosureFailure>,
    pub protocol_closed_at: Option<Instant>,
    pub protocol_close_boundary: Option<WsProtocolCloseBoundary>,
    pub local_shutdown_at: Option<Instant>,
    pub retired_at: Option<Instant>,
    /// Generic carrier EOF. On a strict TLS carrier it is authenticated TLS EOF,
    /// not a claim that raw TCP FIN was independently observed.
    pub peer_eof_at: Option<Instant>,
    pub outcome: Option<WsRetirementOutcome>,
    /// Current pending or terminal physical-retirement operation.
    pub retirement_operation: Option<WsFailureOperation>,
    pub post_close_bytes: usize,
    pub retirement_error: Option<WsRetirementError>,
}

impl WsClosureSnapshot {
    /// Only the two bounded error messages allocate; all other fields are fixed.
    #[must_use]
    pub fn heap_bytes(&self) -> (usize, usize) {
        [
            self.first_failure.as_ref().map(|failure| &failure.error),
            self.retirement_error.as_ref(),
        ]
        .into_iter()
        .flatten()
        .fold((0_usize, 0_usize), |(len, capacity), error| {
            (
                len.saturating_add(error.message.len()),
                capacity.saturating_add(error.message.capacity()),
            )
        })
    }
}

pub(crate) enum WsRetirementOrigin {
    Unused,
    UpgradeFailed(io::Error),
    Established,
}

pub struct WsRetirementJoin {
    pub snapshot: WsClosureSnapshot,
    pub error: Option<io::Error>,
    // Only a lazy client which never began Upgrade can skip the receipt.
    pub(crate) origin: WsRetirementOrigin,
}

impl WsRetirementJoin {
    /// A caller ending a datagram carrier has no subsequent stream read to
    /// surface a close failure. Require the protocol and carrier receipts.
    ///
    /// # Errors
    /// Returns the original I/O error, or an EOF for a missing receipt.
    pub fn require_closed(self) -> io::Result<()> {
        self.checked().1
    }

    pub(crate) fn checked(mut self) -> (WsClosureSnapshot, io::Result<()>) {
        let original = self.error.take();
        if let Some(error) = &original {
            self.snapshot.retirement_error = Some(WsRetirementError::from_io(error));
        }
        let status = if let WsRetirementOrigin::UpgradeFailed(error) = self.origin {
            Err(error)
        } else if let Some(error) = original {
            Err(error)
        } else if let Some(error) = &self.snapshot.retirement_error {
            Err(error.to_io())
        } else if matches!(self.origin, WsRetirementOrigin::Unused)
            || (self.snapshot.protocol_closed_at.is_some()
                && self.snapshot.retired_at.is_some()
                && self.snapshot.outcome == Some(WsRetirementOutcome::PeerEof))
        {
            Ok(())
        } else if let Some(failure) = &self.snapshot.first_failure {
            Err(failure.error.to_io())
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        };
        (self.snapshot, status)
    }

    #[must_use]
    pub fn into_snapshot(self) -> WsClosureSnapshot {
        let mut snapshot = self.snapshot;
        if let Some(error) = self.error {
            // The first integration observer sees the original typed source;
            // product facts retain metadata and never retain an I/O owner.
            snapshot.retirement_error = Some(WsRetirementError::from_io(&error));
        }
        snapshot
    }
}

/// Parent cancellation is terminal and must not be retried as `Interrupted`.
#[derive(Debug)]
pub struct WsCancelled;

impl std::fmt::Display for WsCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WS connection cancelled")
    }
}
impl std::error::Error for WsCancelled {}

fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, WsCancelled)
}

/// Pure connection values; TLS identity and physical destination stay outside WS.
#[derive(Clone, Debug)]
pub struct WsOptions {
    pub path: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
    /// Complete first write, supplied only when it fits `max_early_data`.
    pub early_data: Vec<u8>,
    /// Local receive bound on servers; first-write eligibility on clients.
    pub max_early_data: usize,
    pub heartbeat: Option<Duration>,
    /// Optional additional liveness policy; Xray WebSocket defines no Pong timeout.
    pub heartbeat_timeout: Option<Duration>,
    pub close_timeout: Duration,
    /// Native inbound multi-Host allowlist (fallback to `host` when empty).
    pub hosts: Vec<String>,
    /// Native inbound required headers (name -> OR candidate values).
    pub request_headers: Vec<(String, Vec<String>)>,
    /// Native inbound 101 response headers (ordered).
    pub response_headers: Vec<(String, String)>,
    /// Native inbound literal `Sec-WebSocket-Protocol` single-token negotiation list.
    pub literal_subprotocols: Vec<String>,
    /// Native early-data header name (`None` = URL path-suffix base64url mode).
    pub early_data_header: Option<String>,
    /// Native `heartbeatType: "emptyFrame"` (0-byte Binary frame instead of Ping).
    pub heartbeat_empty_frame: bool,
    /// Enforce Native HTTP/1.1 wire budget (`<= 64` headers, `<= 8192 B` line, `<= 32768 B` block)
    /// and split oversized first writes at `max_early_data`.
    pub strict_native_wire_budget: bool,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
}

impl Default for WsOptions {
    fn default() -> Self {
        Self {
            path: "/".to_owned(),
            host: String::new(),
            headers: Vec::new(),
            early_data: Vec::new(),
            max_early_data: 8192,
            heartbeat: None,
            heartbeat_timeout: None,
            close_timeout: Duration::from_secs(2),
            hosts: Vec::new(),
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            literal_subprotocols: Vec::new(),
            early_data_header: Some("Sec-WebSocket-Protocol".to_owned()),
            heartbeat_empty_frame: false,
            strict_native_wire_budget: false,
            trusted_proxies: None,
        }
    }
}

impl WsOptions {
    #[must_use]
    pub fn with_trusted_proxies(
        mut self,
        trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    /// # Errors
    /// Rejects invalid paths, headers, bounds, or contradictory heartbeat options.
    pub fn validate(&self, role: WsRole) -> io::Result<()> {
        if self.path.len() > 8192
            || !self.path.starts_with('/')
            || self.path.contains('#')
            || !self.path.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(handshake::invalid(
                "WS path must be an ASCII origin-form target without fragments",
            ));
        }
        if self.host.len() > 1024
            || role == WsRole::Client && self.host.is_empty()
            || !handshake::valid_header_value(&self.host)
            || self.host.contains([' ', '\t'])
            || !self.host.is_empty() && !handshake::valid_host(&self.host)
        {
            return Err(handshake::invalid("invalid WS Host"));
        }
        if self.headers.len() > 64
            || self.early_data_header.as_ref().is_some_and(|name| {
                !handshake::valid_header_name(name) || handshake::native_forbidden_custom_header(name)
            })
            || self.response_headers.iter().any(|(name, value)| {
                !handshake::valid_header_name(name)
                    || !handshake::valid_header_value(value)
                    || handshake::native_forbidden_custom_header(name)
            })
            || self.headers.iter().any(|(name, value)| {
                let forbidden = if self.strict_native_wire_budget {
                    handshake::native_forbidden_custom_header(name)
                } else {
                    handshake::protected_header(name)
                };
                !handshake::valid_header_name(name)
                    || !handshake::valid_header_value(value)
                    || forbidden
            })
        {
            return Err(handshake::invalid("invalid or protected custom WS header"));
        }
        if self.strict_native_wire_budget {
            let max_head_line = 8192usize;
            if self.headers.iter().any(|(k, v)| k.len() + v.len() + 4 > max_head_line)
                || self.response_headers.iter().any(|(k, v)| k.len() + v.len() + 4 > max_head_line)
            {
                return Err(handshake::invalid("WS handshake header line exceeds 8192 bytes"));
            }
        } else {
            let header_bytes = self.headers.iter().fold(0_usize, |total, (name, value)| {
                total
                    .saturating_add(name.len())
                    .saturating_add(value.len())
                    .saturating_add(4)
            });
            if header_bytes > 16 * 1024 {
                return Err(handshake::invalid("custom WS headers exceed 16 KiB"));
            }
        }
        if self.max_early_data > WS_MAX_EARLY_DATA || self.early_data.len() > self.max_early_data {
            return Err(handshake::invalid(
                "WS early data exceeds the configured bounded limit",
            ));
        }
        if role == WsRole::Server && !self.early_data.is_empty() {
            return Err(handshake::invalid("server cannot send WS early data"));
        }
        if self.heartbeat.is_some_and(|period| period.is_zero())
            || self.close_timeout.is_zero()
            || self
                .heartbeat_timeout
                .is_some_and(|period| period.is_zero())
            || self.heartbeat_timeout.is_some() && self.heartbeat.is_none()
        {
            return Err(handshake::invalid("invalid WS heartbeat or Close timeout"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct StoredError {
    kind: io::ErrorKind,
    message: String,
    original: Arc<Mutex<Option<io::Error>>>,
}

impl StoredError {
    fn new(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
            original: Arc::new(Mutex::new(Some(error))),
        }
    }
    fn error(&self) -> io::Error {
        self.original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| io::Error::new(self.kind, self.message.clone()))
    }
    fn restore(&self, error: io::Error) {
        let mut original = self
            .original
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if original.is_none() {
            *original = Some(error);
        }
    }
}

type CancelWait = Pin<Box<dyn Future<Output = ()> + Send>>;
pub type WsProtocolClose<IO> = fn(&mut IO, &mut Context<'_>) -> Poll<io::Result<()>>;

/// Connection-owned, cancellation-safe WebSocket byte stream.
///
/// `shutdown` closes the whole WS connection. WS has no independent upload EOF.
/// A successful `write` transfers ownership of those bytes to this bounded
/// encoder; `flush` completes local frame writes, not remote receipt.
#[derive(Default)]
struct WsReadFlags {
    io_eof: bool,
    parser_failed: bool,
}

#[derive(Default)]
struct WsCloseFlags {
    requested: bool,
    received: bool,
    sent: bool,
}

#[derive(Default)]
struct WsWriteFlags {
    needs_flush: bool,
    shutdown_done: bool,
    transport_write_shutdown: bool,
}

#[derive(Default)]
struct WsHeartbeatFlags {
    awaiting_pong: bool,
    ping_needs_flush: bool,
}

pub struct WsStream<IO> {
    io: Option<IO>,
    carrier_observer: Option<fn(&IO) -> Option<TlsClosureSnapshot>>,
    protocol_carrier_close: Option<WsProtocolClose<IO>>,
    #[cfg(test)]
    close_trace_id: u64,
    role: WsRole,
    max_data_frame: usize,
    options: WsOptions,
    parser: Parser,
    wire: Vec<u8>,
    wire_position: usize,
    application: VecDeque<u8>,
    read_io_terminal: Option<StoredError>,
    xff_headers: Vec<String>,
    read_flags: WsReadFlags,
    fatal: Option<StoredError>,
    pending_data: Option<EncodedFrame>,
    active: Option<EncodedFrame>,
    controls: VecDeque<Control>,
    control_burst: usize,
    close_flags: WsCloseFlags,
    write_flags: WsWriteFlags,
    closure: WsClosureSnapshot,
    retirement_error: Option<StoredError>,
    close_deadline: Option<Instant>,
    close_timer: DeadlineTimer,
    peer_turn: DeadlineTimer,
    deadlines: WsDeadlineHandle,
    scheduler: Waker,
    read_timer: DeadlineTimer,
    write_timer: DeadlineTimer,
    notified_write_timeout: Option<Instant>,
    heartbeat_next: Option<Instant>,
    heartbeat_timer: DeadlineTimer,
    heartbeat_flags: WsHeartbeatFlags,
    pong_deadline: Option<Instant>,
    pong_timer: DeadlineTimer,
    cancellation: CancellationToken,
    read_cancel: CancelWait,
    write_cancel: CancelWait,
}

impl<IO> std::fmt::Debug for WsStream<IO> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WsStream")
            .field("role", &self.role)
            .field(
                "wire_buffered",
                &self.wire.len().saturating_sub(self.wire_position),
            )
            .field("application_buffered", &self.application.len())
            .field("controls", &self.controls.len())
            .field("closing", &self.close_flags.requested)
            .field("terminal", &self.fatal)
            .finish_non_exhaustive()
    }
}

impl<IO> WsStream<IO> {
    /// Construct an already upgraded connection, retaining pre-read bytes once.
    ///
    /// # Errors
    /// Rejects invalid options or oversized caller-supplied pre-read buffers.
    pub fn from_upgraded(
        io: IO,
        role: WsRole,
        options: WsOptions,
        pre_read: Vec<u8>,
        early_data: Vec<u8>,
        cancellation: CancellationToken,
    ) -> io::Result<Self> {
        options.validate(role)?;
        if pre_read.len() > handshake::MAX_HEADER_BYTES
            || early_data.len() > handshake::MAX_HEADER_BYTES
        {
            return Err(handshake::invalid("WS pre-read exceeds its bound"));
        }
        Ok(Self::with_deadlines(
            io,
            role,
            options,
            pre_read,
            early_data,
            cancellation,
            WsDeadlineHandle::default(),
        ))
    }

    pub fn xff_headers(&self) -> &[String] {
        &self.xff_headers
    }

    fn with_deadlines(
        io: IO,
        role: WsRole,
        options: WsOptions,
        pre_read: Vec<u8>,
        early_data: Vec<u8>,
        cancellation: CancellationToken,
        deadlines: WsDeadlineHandle,
    ) -> Self {
        let heartbeat_next = options.heartbeat.map(|period| Instant::now() + period);
        let read_authority = cancellation.clone();
        let write_authority = cancellation.clone();
        let scheduler = deadlines.io_waker();
        Self {
            io: Some(io),
            carrier_observer: None,
            protocol_carrier_close: None,
            #[cfg(test)]
            close_trace_id: NEXT_CLOSE_TRACE_ID.fetch_add(1, Ordering::Relaxed),
            role,
            max_data_frame: MAX_DATA_FRAME,
            options,
            parser: Parser::new(role),
            wire: pre_read,
            wire_position: 0,
            application: early_data.into(),
            read_io_terminal: None,
            xff_headers: Vec::new(),
            read_flags: WsReadFlags::default(),
            fatal: None,
            pending_data: None,
            active: None,
            controls: VecDeque::with_capacity(CONTROL_CAPACITY),
            control_burst: 0,
            close_flags: WsCloseFlags::default(),
            write_flags: WsWriteFlags::default(),
            closure: WsClosureSnapshot::default(),
            retirement_error: None,
            close_deadline: None,
            close_timer: DeadlineTimer::default(),
            peer_turn: DeadlineTimer::default(),
            deadlines,
            scheduler,
            read_timer: DeadlineTimer::default(),
            write_timer: DeadlineTimer::default(),
            notified_write_timeout: None,
            heartbeat_next,
            heartbeat_timer: DeadlineTimer::default(),
            heartbeat_flags: WsHeartbeatFlags::default(),
            pong_deadline: None,
            pong_timer: DeadlineTimer::default(),
            cancellation,
            read_cancel: Box::pin(async move { read_authority.cancelled().await }),
            write_cancel: Box::pin(async move { write_authority.cancelled().await }),
        }
    }

    #[must_use]
    pub const fn max_data_frame(&self) -> usize {
        self.max_data_frame
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        if self.max_data_frame < MAX_DATA_FRAME {
            Some(self.max_data_frame)
        } else {
            None
        }
    }

    #[must_use]
    pub fn with_max_plaintext(mut self, outer_max_plaintext: Option<usize>) -> Self {
        self.max_data_frame = max_ws_data_frame_for_record(self.role, outer_max_plaintext);
        self
    }

    #[must_use]
    pub fn deadline_handle(&self) -> WsDeadlineHandle {
        self.deadlines.clone()
    }

    #[must_use]
    pub fn closure_snapshot(&self) -> WsClosureSnapshot {
        let mut snapshot = self.closure.clone();
        if let Some(tls) = self.carrier_observation() {
            snapshot.tls = Some(tls);
        }
        snapshot
    }

    /// Supplies metadata from this same carrier owner, without retaining a
    /// second I/O owner or requiring custom byte streams to implement a trait.
    #[must_use]
    pub fn with_carrier_observer(
        mut self,
        observer: fn(&IO) -> Option<TlsClosureSnapshot>,
    ) -> Self {
        self.carrier_observer = Some(observer);
        self
    }

    /// Registers a client-side WSS TLS protocol close hook.
    ///
    /// # Panics
    /// Panics if called on a non-client `WsStream`.
    #[must_use]
    pub fn with_wss_protocol_close(mut self, close: WsProtocolClose<IO>) -> Self {
        assert_eq!(self.role, WsRole::Client);
        self.protocol_carrier_close = Some(close);
        self
    }

    fn carrier_observation(&self) -> Option<TlsClosureSnapshot> {
        self.io
            .as_ref()
            .and_then(|io| self.carrier_observer.and_then(|observer| observer(io)))
    }

    fn preserve_carrier_observation(&mut self) {
        if let Some(tls) = self.carrier_observation() {
            self.closure.tls = Some(tls);
        }
    }

    fn observe_failure(&mut self, operation: WsFailureOperation, error: &io::Error) {
        self.closure
            .first_failure
            .get_or_insert_with(|| WsClosureFailure {
                at: Instant::now(),
                operation,
                error: WsRetirementError::from_io(error),
            });
    }

    /// WS Close terminates both application directions.
    #[must_use]
    pub const fn supports_half_close(&self) -> bool {
        false
    }

    fn terminate(&mut self, error: io::Error) {
        let _ = self.terminate_inner(error);
    }

    fn terminate_error(&mut self, error: io::Error) -> io::Error {
        self.terminate_inner(error).error()
    }

    fn terminate_inner(&mut self, error: io::Error) -> StoredError {
        self.deadlines.stop_upload();
        let terminal = if let Some(existing) = &self.fatal {
            existing.clone()
        } else {
            // A carrier read can return valid frame bytes together with an
            // error. Its saved terminal predates any later output failure.
            let terminal = self
                .read_io_terminal
                .take()
                .unwrap_or_else(|| StoredError::new(error));
            {
                let original = terminal
                    .original
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(error) = original.as_ref() {
                    let operation = if error
                        .get_ref()
                        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<WsCancelled>)
                    {
                        WsFailureOperation::Cancelled
                    } else if error.kind() == io::ErrorKind::TimedOut {
                        WsFailureOperation::Deadline
                    } else {
                        WsFailureOperation::Protocol
                    };
                    self.observe_failure(operation, error);
                }
            }
            #[cfg(test)]
            {
                let original = terminal
                    .original
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self.trace_close("terminate", original.as_ref());
            }
            self.fatal = Some(terminal.clone());
            terminal
        };
        self.preserve_carrier_observation();
        self.io.take();
        self.close_flags.requested = true;
        self.heartbeat_next = None;
        self.pong_deadline = None;
        self.heartbeat_flags.ping_needs_flush = false;
        self.deadlines.wake_waiters();
        terminal
    }

    /// Test-build diagnostics read owner metadata without taking stored errors.
    #[cfg(test)]
    fn trace_close(&self, event: &str, error: Option<&io::Error>) {
        let active_opcode = self.active.as_ref().map(|frame| frame.opcode);
        let active_offset = self.active.as_ref().map(|frame| frame.position);
        let active_bytes = self.active.as_ref().map(|frame| frame.bytes.len());
        eprintln!(
            "WS_CLOSE_TRACE id={} at={:?} role={:?} event={} close_req={} close_sent={} peer_close={} needs_flush={} write_shutdown={} read_eof={} shutdown_done={} app_bytes={} wire_bytes={} active_opcode={:?} active_offset={:?} active_bytes={:?} controls={} close_deadline={:?} error_kind={:?} raw_os_error={:?}",
            self.close_trace_id,
            Instant::now(),
            self.role,
            event,
            self.close_flags.requested,
            self.close_flags.sent,
            self.close_flags.received,
            self.write_flags.needs_flush,
            self.write_flags.transport_write_shutdown,
            self.read_flags.io_eof,
            self.write_flags.shutdown_done,
            self.application.len(),
            self.wire.len() - self.wire_position,
            active_opcode,
            active_offset,
            active_bytes,
            self.controls.len(),
            self.close_deadline,
            error.map(io::Error::kind),
            error.and_then(io::Error::raw_os_error),
        );
    }

    fn parent_cancelled(&mut self, cx: &mut Context<'_>, writing: bool) -> bool {
        let wait = if writing {
            &mut self.write_cancel
        } else {
            &mut self.read_cancel
        };
        if self.cancellation.is_cancelled() || wait.as_mut().poll(cx).is_ready() {
            self.terminate(cancelled_error());
            true
        } else {
            false
        }
    }

    fn queue_control(&mut self, control: Control) -> io::Result<()> {
        if self.controls.len() >= CONTROL_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "WS bounded control queue is full",
            ));
        }
        if control.opcode == 8 && self.closure.local_close.is_none() {
            self.closure.local_close = Some(WsLocalCloseObservation {
                code: observation::close_code(&control.payload),
                queued_at: Instant::now(),
                written_at: None,
                flushed_at: None,
            });
        }
        self.controls.push_back(control);
        #[cfg(test)]
        if self
            .controls
            .back()
            .is_some_and(|control| control.opcode == 8)
        {
            self.trace_close("close_queued", None);
        }
        self.deadlines.wake_waiters();
        Ok(())
    }

    fn start_close(&mut self, payload: Vec<u8>) -> io::Result<()> {
        if self.close_flags.requested {
            return Ok(());
        }
        self.close_flags.requested = true;
        self.heartbeat_next = None;
        self.pong_deadline = None;
        self.heartbeat_flags.awaiting_pong = false;
        self.heartbeat_flags.ping_needs_flush = false;
        let deadline = self.deadlines.begin_close(self.options.close_timeout);
        self.close_deadline = Some(
            self.close_deadline
                .map_or(deadline, |old| old.min(deadline)),
        );
        // Pending data was already accepted and is kept; Close follows its frame.
        self.queue_control(Control::close(payload))
    }

    fn sync_close_deadline(&mut self) {
        if self.closure.retired_at.is_some() {
            return;
        }
        if let Some(deadline) = self.deadlines.close_deadline() {
            self.close_deadline = Some(
                self.close_deadline
                    .map_or(deadline, |old| old.min(deadline)),
            );
        }
    }

    fn poll_heartbeat(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.close_flags.requested || self.fatal.is_some() {
            return Ok(());
        }
        if self.pong_timer.poll(self.pong_deadline, cx) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "WS heartbeat Pong deadline expired",
            ));
        }
        if self.heartbeat_timer.poll(self.heartbeat_next, cx) {
            // A missed tick never duplicates our own unsent heartbeat or
            // consumes the final slot reserved by actual peer control work.
            let hb_opcode = if self.options.heartbeat_empty_frame {
                2
            } else {
                9
            };
            let outstanding = (hb_opcode == 9 && self.heartbeat_flags.ping_needs_flush)
                || self
                    .active
                    .as_ref()
                    .is_some_and(|frame| frame.opcode == hb_opcode)
                || self
                    .controls
                    .iter()
                    .any(|control| control.opcode == hb_opcode);
            if !outstanding && self.controls.len() < CONTROL_CAPACITY {
                self.queue_control(Control {
                    opcode: hb_opcode,
                    payload: Vec::new(),
                })?;
            }
            self.heartbeat_next = self.options.heartbeat.map(|period| Instant::now() + period);
            // A coalesced tick may produce no frame progress/wake. Register the
            // next timer now, including when the application buffer is full.
            if self.heartbeat_timer.poll(self.heartbeat_next, cx) {
                cx.waker().wake_by_ref();
            }
        }
        Ok(())
    }

    fn write_expired(&mut self, cx: &mut Context<'_>) -> bool {
        let deadline = self.deadlines.write_deadline();
        if self.write_timer.poll(deadline, cx) {
            self.observe_failure(WsFailureOperation::Deadline, &write_timeout());
            if self.notified_write_timeout != deadline {
                self.notified_write_timeout = deadline;
                self.deadlines.wake_waiters();
            }
            true
        } else {
            self.notified_write_timeout = None;
            false
        }
    }

    fn fatal_error(&self) -> Option<io::Error> {
        self.fatal.as_ref().map(StoredError::error)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WsStream<IO> {
    fn drive_output_for_read(&mut self, cx: &mut Context<'_>) {
        if let Poll::Ready(Err(error)) = self.poll_output(cx, false)
            && let Some(fatal) = &self.fatal
        {
            fatal.restore(error);
        }
    }
    /// All frame-producing entry points use this encoder and preserve its offset.
    #[allow(
        clippy::too_many_lines,
        reason = "One bounded encoder owns frame offsets, control fairness and the first transport error"
    )]
    fn poll_output(&mut self, cx: &mut Context<'_>, flush: bool) -> Poll<io::Result<()>> {
        if let Some(error) = self.fatal_error() {
            return Poll::Ready(Err(error));
        }
        if self.write_expired(cx) {
            return Poll::Ready(Err(write_timeout()));
        }
        for _ in 0..POLL_STEPS {
            if self.active.is_none() {
                let data_waiting = self.pending_data.is_some();
                let close_waiting = self
                    .controls
                    .front()
                    .is_some_and(|control| control.opcode == 8);
                let control_first = !self.controls.is_empty()
                    && (!data_waiting || (!close_waiting && self.control_burst < CONTROL_BURST));
                let frame = if control_first
                    && let Some(control) = self.controls.pop_front()
                {
                    self.control_burst += 1;
                    Some(EncodedFrame::new(
                        self.role,
                        control.opcode,
                        &control.payload,
                    ))
                } else if let Some(data) = self.pending_data.take() {
                    self.control_burst = 0;
                    Some(Ok(data))
                } else {
                    None
                };
                if let Some(frame) = frame {
                    match frame {
                        Ok(frame) => self.active = Some(frame),
                        Err(error) => {
                            return Poll::Ready(Err(self.terminate_error(error)));
                        }
                    }
                } else if flush || self.write_flags.needs_flush {
                    let Some(io) = &mut self.io else {
                        return Poll::Ready(Ok(()));
                    };
                    return match Pin::new(io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            let progressed = self.write_flags.needs_flush;
                            self.write_flags.needs_flush = false;
                            if self.close_flags.sent
                                && let Some(close) = &mut self.closure.local_close
                            {
                                close.flushed_at.get_or_insert_with(Instant::now);
                            }
                            if self.heartbeat_flags.ping_needs_flush {
                                self.heartbeat_flags.ping_needs_flush = false;
                                if self.heartbeat_flags.awaiting_pong
                                    && !self.close_flags.requested
                                    && self.pong_deadline.is_none()
                                {
                                    self.pong_deadline = self
                                        .options
                                        .heartbeat_timeout
                                        .map(|period| Instant::now() + period);
                                }
                            }
                            if progressed {
                                #[cfg(test)]
                                if self.close_flags.sent {
                                    self.trace_close("last_close_flush", None);
                                }
                                self.deadlines.wake_waiters();
                            }
                            Poll::Ready(Ok(()))
                        }
                        Poll::Ready(Err(error)) => {
                            self.observe_failure(WsFailureOperation::FrameFlush, &error);
                            #[cfg(test)]
                            self.trace_close("frame_flush_error", Some(&error));
                            Poll::Ready(Err(self.terminate_error(error)))
                        }
                        Poll::Pending => Poll::Pending,
                    };
                } else {
                    return Poll::Ready(Ok(()));
                }
            }
            let Some(frame) = self.active.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let Some(io) = &mut self.io else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WS transport is closed",
                )));
            };
            let pending = frame.bytes.get(frame.position..).unwrap_or_default();
            match Pin::new(io).poll_write(cx, pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    let error = io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WS frame write accepted zero bytes",
                    );
                    self.observe_failure(WsFailureOperation::FrameWrite, &error);
                    return Poll::Ready(Err(self.terminate_error(error)));
                }
                Poll::Ready(Err(error)) => {
                    self.observe_failure(WsFailureOperation::FrameWrite, &error);
                    #[cfg(test)]
                    self.trace_close("frame_write_error", Some(&error));
                    return Poll::Ready(Err(self.terminate_error(error)));
                }
                Poll::Ready(Ok(count)) => {
                    if count > frame.bytes.len().saturating_sub(frame.position) {
                        return Poll::Ready(Err(self.terminate_error(io::Error::other(
                            "underlying WS writer overreported progress",
                        ))));
                    }
                    frame.position += count;
                    self.write_flags.needs_flush = true;
                    if frame.position == frame.bytes.len() {
                        let opcode = frame.opcode;
                        self.active = None;
                        if opcode == 8 {
                            self.close_flags.sent = true;
                            if let Some(close) = &mut self.closure.local_close {
                                close.written_at.get_or_insert_with(Instant::now);
                            }
                            #[cfg(test)]
                            self.trace_close("close_written", None);
                        }
                        if opcode == 9 && !self.close_flags.requested {
                            self.heartbeat_flags.awaiting_pong = true;
                            self.heartbeat_flags.ping_needs_flush = true;
                        }
                        self.deadlines.wake_waiters();
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_read_impl(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
        business_deadline: bool,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.application.is_empty() {
            let count = self.application.len().min(output.remaining());
            let (front, back) = self.application.as_slices();
            let head = front.len().min(count);
            output.put_slice(&front[..head]);
            output.put_slice(&back[..count - head]);
            drop(self.application.drain(..count));
            if self.application.is_empty() {
                self.deadlines.wake_waiters();
            }
            return Poll::Ready(Ok(()));
        }
        self.poll_wire_read(cx, output, business_deadline)
    }

    /// Same parser without draining already queued business bytes. Maintenance
    /// appends its output, preserving early-data/application/wire byte order.
    #[allow(
        clippy::too_many_lines,
        reason = "Linear bounded parsing keeps partial framing, valid data before errors and Close ownership auditable"
    )]
    fn poll_wire_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
        business_deadline: bool,
    ) -> Poll<io::Result<()>> {
        if self.write_flags.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        self.sync_close_deadline();
        let initial = output.filled().len();
        let deadline = self.deadlines.read_deadline();
        if self.fatal.is_none() {
            self.parent_cancelled(cx, false);
            if let Err(error) = self.poll_heartbeat(cx) {
                self.terminate(error);
            }
            self.drive_output_for_read(cx);
        }
        if business_deadline && self.fatal.is_none() && self.read_timer.poll(deadline, cx) {
            let error = io::Error::new(io::ErrorKind::TimedOut, "WS read deadline expired");
            self.observe_failure(WsFailureOperation::Deadline, &error);
            return Poll::Ready(Err(error));
        }
        let mut delivered = false;
        for _ in 0..POLL_STEPS {
            if self.close_flags.received {
                if delivered {
                    return Poll::Ready(Ok(()));
                }
                if let Some(error) = self.fatal_error() {
                    return Poll::Ready(Err(error));
                }
                if self.close_timer.poll(self.close_deadline, cx) {
                    let reason = if self.close_flags.sent {
                        "WS carrier retirement timed out"
                    } else {
                        "WS Close write deadline expired"
                    };
                    return Poll::Ready(Err(
                        self.terminate_error(io::Error::new(io::ErrorKind::TimedOut, reason)),
                    ));
                }
                return match self.poll_output(cx, true) {
                    Poll::Ready(Ok(())) => self.poll_transport_retirement(cx),
                    other => other,
                };
            }
            if self.read_flags.parser_failed {
                return Poll::Ready(Err(self
                    .fatal_error()
                    .unwrap_or_else(|| handshake::invalid("WS parser failed"))));
            }
            let wire_slice = self.wire.get(self.wire_position..).unwrap_or_default();
            // A protocol can stop reading at its own EOF. Observe adjacent
            // buffered control frames before it decides whether to send more
            // data. Never consume a second payload or poll the carrier for it.
            let result = if delivered {
                if !self.parser.buffered_control(wire_slice) {
                    return Poll::Ready(Ok(()));
                }
                self.parser.step(wire_slice, &mut ReadBuf::new(&mut []))
            } else {
                self.parser.step(wire_slice, output)
            };
            let (count, event) = match result {
                Ok(step) => step,
                Err(error) => {
                    self.read_flags.parser_failed = true;
                    return if output.filled().len() > initial {
                        self.terminate(error);
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(self.terminate_error(error)))
                    };
                }
            };
            self.wire_position += count;
            if self.wire_position == self.wire.len() {
                self.wire.clear();
                self.wire_position = 0;
            }
            match event {
                ReadEvent::Data => {
                    // A shutdown read must stash its payload before accepting
                    // the acknowledgement. A saved carrier error also takes
                    // precedence over a Close in the same physical read.
                    if self.wire.is_empty()
                        || self.close_flags.requested
                        || self.read_io_terminal.is_some()
                    {
                        return Poll::Ready(Ok(()));
                    }
                    delivered = true;
                }
                ReadEvent::Progress => {}
                ReadEvent::NeedApplicationSpace | ReadEvent::NeedInput if delivered => {
                    return Poll::Ready(Ok(()));
                }
                ReadEvent::NeedApplicationSpace => return Poll::Pending,
                ReadEvent::Ping(payload) => {
                    if !self.close_flags.received
                        && let Err(error) = self.queue_control(Control::pong(payload))
                    {
                        self.terminate(error);
                    }
                    self.drive_output_for_read(cx);
                }
                ReadEvent::Pong(payload) => {
                    if payload.is_empty() && self.heartbeat_flags.awaiting_pong {
                        self.heartbeat_flags.awaiting_pong = false;
                        self.pong_deadline = None;
                        self.heartbeat_flags.ping_needs_flush = false;
                    }
                }
                ReadEvent::Close(payload) => {
                    self.close_flags.received = true;
                    self.deadlines.stop_upload();
                    self.closure
                        .peer_close
                        .get_or_insert_with(|| WsPeerCloseObservation {
                            code: observation::close_code(&payload),
                            received_at: Instant::now(),
                        });
                    #[cfg(test)]
                    self.trace_close("peer_close", None);
                    self.deadlines.wake_waiters();
                    if let Err(error) = self.start_close(payload) {
                        self.terminate(error);
                    }
                }
                ReadEvent::NeedInput => {
                    if let Some(error) = self.fatal_error() {
                        return Poll::Ready(Err(error));
                    }
                    if let Some(error) = self.read_io_terminal.take() {
                        return Poll::Ready(Err(self.terminate_error(error.error())));
                    }
                    if self.read_flags.io_eof {
                        return Poll::Ready(Err(self.terminate_error(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "WS TCP EOF without Close",
                        ))));
                    }
                    let mut next = [0_u8; RECEIVE_CHUNK];
                    let mut buffer = ReadBuf::new(&mut next);
                    let Some(io) = &mut self.io else {
                        return Poll::Ready(Ok(()));
                    };
                    let result = Pin::new(io).poll_read(cx, &mut buffer);
                    let count = buffer.filled().len();
                    if count > 0 {
                        self.wire.extend_from_slice(buffer.filled());
                    }
                    match result {
                        Poll::Pending if count == 0 => return Poll::Pending,
                        Poll::Pending => {}
                        Poll::Ready(Ok(())) if count > 0 => {}
                        Poll::Ready(Ok(())) => {
                            self.read_flags.io_eof = true;
                            #[cfg(test)]
                            self.trace_close("wire_read_eof", None);
                        }
                        Poll::Ready(Err(error)) => {
                            self.observe_failure(WsFailureOperation::Read, &error);
                            #[cfg(test)]
                            self.trace_close("wire_read_error", Some(&error));
                            self.read_io_terminal = Some(StoredError::new(error));
                        }
                    }
                }
            }
        }
        if delivered {
            Poll::Ready(Ok(()))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    fn poll_protocol_carrier_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.protocol_carrier_close.is_some() && !self.application.is_empty() {
            return Poll::Pending;
        }
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WS carrier missing before local protocol close completed",
            )));
        };
        let Some(close) = self.protocol_carrier_close else {
            return Pin::new(io).poll_shutdown(cx);
        };
        match close(io, cx) {
            Poll::Ready(Ok(()))
                if self.carrier_observation().is_some_and(|tls| {
                    tls.local_close_notify_flushed_at.is_some() && tls.first_failure.is_none()
                }) =>
            {
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Err(io::Error::other(
                "WSS local TLS close gate not established",
            ))),
            other => other,
        }
    }

    /// Ordinary WSS clients finish protocol close after their actual local TLS
    /// notify flush. Native shutdown and peer EOF remain physical retirement.
    /// Other carriers retain the original successful-shutdown requirement.
    fn poll_transport_retirement(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_flags.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.fatal_error() {
            return Poll::Ready(Err(error));
        }
        self.sync_close_deadline();
        if self.close_timer.poll(self.close_deadline, cx) {
            return Poll::Ready(Err(self.terminate_error(io::Error::new(
                io::ErrorKind::TimedOut,
                "WS carrier retirement timed out",
            ))));
        }
        if !self.close_flags.received
            || !self.close_flags.sent
            || self.write_flags.needs_flush
            || self.active.is_some()
            || self.pending_data.is_some()
            || !self.controls.is_empty()
        {
            return Poll::Pending;
        }
        if let Some(terminal) = self.read_io_terminal.take() {
            return Poll::Ready(Err(self.terminate_error(terminal.error())));
        }
        if self.wire_position < self.wire.len() {
            return Poll::Ready(Err(
                self.terminate_error(handshake::invalid("bytes followed the peer WS Close")),
            ));
        }
        if self.write_expired(cx) {
            return Poll::Ready(Err(write_timeout()));
        }
        match self.poll_protocol_carrier_close(cx) {
            Poll::Ready(Ok(())) => {
                if self.protocol_carrier_close.is_none() {
                    self.write_flags.transport_write_shutdown = true;
                    self.closure.local_shutdown_at = Some(Instant::now());
                    #[cfg(test)]
                    self.trace_close("carrier_shutdown_success", None);
                }
            }
            Poll::Ready(Err(error)) => {
                self.observe_failure(WsFailureOperation::CarrierShutdown, &error);
                #[cfg(test)]
                self.trace_close("carrier_shutdown_error", Some(&error));
                return Poll::Ready(Err(self.terminate_error(error)));
            }
            Poll::Pending => return Poll::Pending,
        }
        // A cooperative quota or a callback is not authority to outlive the
        // first close deadline/cancellation observed before protocol completion.
        if self.protocol_carrier_close.is_some() {
            self.parent_cancelled(cx, true);
            if let Some(error) = self.fatal_error() {
                return Poll::Ready(Err(error));
            }
            if self.close_timer.poll(self.close_deadline, cx) {
                return Poll::Ready(Err(self.terminate_error(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WS protocol close deadline expired",
                ))));
            }
        }
        self.write_flags.shutdown_done = true;
        self.closure.protocol_closed_at = Some(Instant::now());
        self.closure.protocol_close_boundary = Some(if self.protocol_carrier_close.is_some() {
            WsProtocolCloseBoundary::TlsCloseNotifyFlushed
        } else {
            WsProtocolCloseBoundary::CarrierShutdown
        });
        #[cfg(test)]
        self.trace_close("ws_logical_closed", None);
        self.deadlines.wake_waiters();
        self.poll_carrier_retirement(cx);
        Poll::Ready(Ok(()))
    }

    fn finish_carrier_retirement(
        &mut self,
        cx: &mut Context<'_>,
        outcome: WsRetirementOutcome,
        error: Option<io::Error>,
        post_close_bytes: usize,
    ) {
        if self.closure.retired_at.is_some() {
            return;
        }
        if let Some(error) = error {
            self.closure.retirement_error = Some(WsRetirementError::from_io(&error));
            self.retirement_error = Some(StoredError::new(error));
        }
        self.closure.outcome = Some(outcome);
        self.closure.post_close_bytes = post_close_bytes;
        self.preserve_carrier_observation();
        self.io.take();
        self.closure.retired_at = Some(Instant::now());
        self.close_deadline = None;
        self.close_timer.poll(None, cx);
        #[cfg(test)]
        self.trace_close("retire_done", None);
        self.deadlines.wake_waiters();
    }

    /// Physical cleanup stays with this owner after business WS EOF. It never
    /// mutates `fatal` or converts an unobserved peer EOF into an observation.
    fn poll_carrier_retirement(&mut self, cx: &mut Context<'_>) {
        if !self.write_flags.shutdown_done || self.closure.retired_at.is_some() {
            return;
        }
        self.sync_close_deadline();
        if self.cancellation.is_cancelled() || self.read_cancel.as_mut().poll(cx).is_ready() {
            self.closure.retirement_operation = Some(WsFailureOperation::Cancelled);
            self.finish_carrier_retirement(
                cx,
                WsRetirementOutcome::Cancelled,
                Some(cancelled_error()),
                0,
            );
            return;
        }
        if self.close_timer.poll(self.close_deadline, cx) {
            self.closure.retirement_operation = Some(WsFailureOperation::Deadline);
            self.finish_carrier_retirement(
                cx,
                WsRetirementOutcome::Deadline,
                Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WS carrier retirement exceeded the original Close budget",
                )),
                0,
            );
            return;
        }
        if !self.write_flags.transport_write_shutdown && !self.poll_retirement_shutdown(cx) {
            return;
        }
        self.closure.retirement_operation = Some(WsFailureOperation::Read);
        if self.read_flags.io_eof {
            self.closure.peer_eof_at.get_or_insert_with(Instant::now);
            self.finish_carrier_retirement(cx, WsRetirementOutcome::PeerEof, None, 0);
            return;
        }
        let mut bytes = [0_u8; RECEIVE_CHUNK];
        let mut output = ReadBuf::new(&mut bytes);
        let result = self
            .io
            .as_mut()
            .map(|io| Pin::new(io).poll_read(cx, &mut output));
        let count = output.filled().len();
        match result {
            Some(Poll::Ready(Err(error))) => {
                #[cfg(test)]
                self.trace_close("carrier_read_error", Some(&error));
                self.finish_carrier_retirement(
                    cx,
                    WsRetirementOutcome::IoError,
                    Some(error),
                    count,
                );
            }
            _ if count > 0 => self.finish_carrier_retirement(
                cx,
                WsRetirementOutcome::PostCloseData,
                Some(handshake::invalid(
                    "carrier plaintext followed peer WS Close",
                )),
                count,
            ),
            Some(Poll::Ready(Ok(()))) => {
                self.read_flags.io_eof = true;
                self.closure.peer_eof_at = Some(Instant::now());
                #[cfg(test)]
                self.trace_close("carrier_read_eof", None);
                self.finish_carrier_retirement(cx, WsRetirementOutcome::PeerEof, None, 0);
            }
            Some(Poll::Pending) => {}
            None => self.finish_carrier_retirement(
                cx,
                WsRetirementOutcome::IoError,
                Some(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WS carrier missing during retirement",
                )),
                0,
            ),
        }
    }

    fn poll_retirement_shutdown(&mut self, cx: &mut Context<'_>) -> bool {
        self.closure.retirement_operation = Some(WsFailureOperation::CarrierShutdown);
        let result = self.io.as_mut().map_or_else(
            || {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WSS carrier missing during shutdown retirement",
                )))
            },
            |io| Pin::new(io).poll_shutdown(cx),
        );
        match result {
            Poll::Ready(Ok(())) => {
                self.write_flags.transport_write_shutdown = true;
                self.closure.local_shutdown_at = Some(Instant::now());
                #[cfg(test)]
                self.trace_close("carrier_shutdown_success", None);
                true
            }
            Poll::Ready(Err(error)) => {
                self.finish_carrier_retirement(cx, WsRetirementOutcome::IoError, Some(error), 0);
                false
            }
            Poll::Pending => false,
        }
    }

    // Once both authenticated directions ended, process any readable Close
    // before originating another one. Only the responder waits for new input.
    fn poll_peer_turn(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use deadline::ApplicationEnd;
        let responder = match self.deadlines.application_end() {
            ApplicationEnd::LocalThenPeer => false,
            ApplicationEnd::PeerThenLocal => true,
            ApplicationEnd::Open | ApplicationEnd::LocalOnly | ApplicationEnd::PeerOnly => {
                return Poll::Ready(Ok(()));
            }
        };
        if self.close_flags.requested {
            return Poll::Ready(self.check_terminal_tail());
        }
        let deadline = *self.close_deadline.get_or_insert_with(|| {
            self.deadlines.begin_close(self.options.close_timeout)
        });
        self.poll_background_read(cx);
        if let Some(error) = self.fatal_error() {
            return Poll::Ready(Err(error));
        }
        self.check_terminal_tail()?;
        let turn = deadline.checked_sub(self.options.close_timeout / 2).unwrap_or(deadline);
        if !responder || self.close_flags.requested || self.peer_turn.poll(Some(turn), cx) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn check_terminal_tail(&mut self) -> io::Result<()> {
        if self.application.is_empty() {
            return Ok(());
        }
        let error = io::Error::new(io::ErrorKind::InvalidData, "data after application terminal");
        Err(self.terminate_error(error))
    }

    pub(super) fn poll_join_retirement(&mut self, cx: &mut Context<'_>) -> Poll<WsRetirementJoin> {
        if !self.write_flags.shutdown_done {
            // Cleanup of a failed/cancelled session must never establish a WS
            // connection or manufacture a successful protocol-close fact.
            if self.fatal.is_none() {
                self.terminate(cancelled_error());
            }
            return Poll::Ready(WsRetirementJoin {
                snapshot: self.closure.clone(),
                error: None,
                origin: WsRetirementOrigin::Established,
            });
        }
        self.deadlines.register(true, cx);
        let waker = self.scheduler.clone();
        self.poll_carrier_retirement(&mut Context::from_waker(&waker));
        if self.closure.retired_at.is_none() {
            return Poll::Pending;
        }
        Poll::Ready(WsRetirementJoin {
            snapshot: self.closure.clone(),
            error: self.retirement_error.take().map(|error| error.error()),
            origin: WsRetirementOrigin::Established,
        })
    }

    fn poll_background_read(&mut self, cx: &mut Context<'_>) {
        if !self.application.is_empty() || self.close_flags.received || self.fatal.is_some() {
            return;
        }
        let mut bytes = [0_u8; RECEIVE_CHUNK];
        let mut output = ReadBuf::new(&mut bytes);
        let result = self.poll_read_impl(cx, &mut output, false);
        self.application.extend(output.filled());
        if !output.filled().is_empty() {
            self.deadlines.wake_waiters();
        }
        if let Poll::Ready(Err(error)) = result {
            if let Some(fatal) = &self.fatal {
                fatal.restore(error);
            } else if error.kind() != io::ErrorKind::TimedOut {
                self.terminate(error);
            }
        }
    }

    /// Runs only as a branch of the existing session future; never returns a
    /// terminal that could discard bytes already being submitted to a slow app.
    fn maintain(&mut self, cx: &mut Context<'_>) {
        self.deadlines.register_maintenance(cx);
        let waker = self.scheduler.clone();
        let mut io_context = Context::from_waker(&waker);
        let cx = &mut io_context;
        self.sync_close_deadline();
        if self.write_flags.shutdown_done {
            self.poll_carrier_retirement(cx);
            return;
        }
        if self.fatal.is_none() {
            self.parent_cancelled(cx, false);
            if let Err(error) = self.poll_heartbeat(cx) {
                self.terminate(error);
            }
            self.drive_output_for_read(cx);
        }
        if self.fatal.is_none()
            && !self.write_flags.shutdown_done
            && self.close_timer.poll(self.close_deadline, cx)
        {
            let reason = if self.close_flags.received && self.close_flags.sent {
                "WS carrier retirement timed out"
            } else {
                "WS maintained Close handshake timed out"
            };
            self.terminate(io::Error::new(io::ErrorKind::TimedOut, reason));
        }
        let available = WS_APPLICATION_BUFFER_BYTES.saturating_sub(self.application.len());
        if !self.read_timer.poll(self.deadlines.read_deadline(), cx) {
            let mut bytes = [0_u8; RECEIVE_CHUNK];
            let read_limit = available.min(RECEIVE_CHUNK);
            if let Some(slice) = bytes.get_mut(..read_limit) {
                let mut output = ReadBuf::new(slice);
                let result = self.poll_wire_read(cx, &mut output, false);
                self.application.extend(output.filled());
                if !output.filled().is_empty() {
                    self.deadlines.wake_waiters();
                }
                if let Poll::Ready(Err(error)) = result {
                    if let Some(fatal) = &self.fatal {
                        fatal.restore(error);
                    } else if error.kind() != io::ErrorKind::TimedOut {
                        self.terminate(error);
                    }
                }
            }
        }
        if self.close_flags.received
            && self.close_flags.sent
            && !self.write_flags.needs_flush
            && let Poll::Ready(Err(error)) = self.poll_transport_retirement(cx)
            && let Some(fatal) = &self.fatal
        {
            fatal.restore(error);
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.deadlines.register(false, cx);
        let waker = this.scheduler.clone();
        let mut io_context = Context::from_waker(&waker);
        this.poll_read_impl(&mut io_context, output, true)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WsStream<IO> {
    fn poll_binary<'a>(
        &mut self,
        cx: &mut Context<'_>,
        parts: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Poll<io::Result<usize>> {
        let this = self;
        let count = frame::prefix_len(parts.clone(), this.max_data_frame);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        if this.write_flags.shutdown_done {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WS connection is closed",
            )));
        }
        this.deadlines.register(true, cx);
        let waker = this.scheduler.clone();
        let mut io_context = Context::from_waker(&waker);
        let cx = &mut io_context;
        this.parent_cancelled(cx, true);
        if let Some(error) = this.fatal_error() {
            return Poll::Ready(Err(error));
        }
        if this.close_flags.requested || this.write_flags.shutdown_done {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WS connection is closing",
            )));
        }
        if let Err(error) = this.poll_heartbeat(cx) {
            return Poll::Ready(Err(this.terminate_error(error)));
        }
        if this.write_expired(cx) {
            return Poll::Ready(Err(write_timeout()));
        }
        let result = this.poll_output(cx, false);
        if let Poll::Ready(Err(error)) = result {
            return Poll::Ready(Err(error));
        }
        if this.pending_data.is_some()
            || this.active.as_ref().is_some_and(|frame| frame.opcode == 2)
        {
            this.poll_background_read(cx);
            return Poll::Pending;
        }
        // Commit only the accepted prefix. The encoded frame owns one mask
        // across partial writes and stays ahead of a subsequent Close.
        let frame = EncodedFrame::binary(this.role, parts, count)
            .map_err(|error| this.terminate_error(error))?;
        this.pending_data = Some(frame);
        this.deadlines.wake_waiters();
        Poll::Ready(Ok(count))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_binary(cx, std::iter::once(input))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_binary(cx, bufs.iter().map(|part| &**part))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_flags.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        this.deadlines.register(true, cx);
        let waker = this.scheduler.clone();
        let mut io_context = Context::from_waker(&waker);
        let cx = &mut io_context;
        this.parent_cancelled(cx, true);
        if let Some(error) = this.fatal_error() {
            return Poll::Ready(Err(error));
        }
        if let Err(error) = this.poll_heartbeat(cx) {
            return Poll::Ready(Err(this.terminate_error(error)));
        }
        match this.poll_output(cx, true) {
            Poll::Pending => {
                this.poll_background_read(cx);
                this.poll_output(cx, true)
            }
            ready @ Poll::Ready(_) => ready,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.deadlines.register(true, cx);
        let waker = this.scheduler.clone();
        let mut io_context = Context::from_waker(&waker);
        let cx = &mut io_context;
        if this.write_flags.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        this.sync_close_deadline();
        this.parent_cancelled(cx, true);
        if let Some(error) = this.fatal_error() {
            return Poll::Ready(Err(error));
        }
        std::task::ready!(this.poll_peer_turn(cx))?;
        if this.write_flags.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if let Err(error) = this.start_close(1000_u16.to_be_bytes().to_vec()) {
            return Poll::Ready(Err(this.terminate_error(error)));
        }
        if this.close_timer.poll(this.close_deadline, cx) {
            let reason = if this.close_flags.received && this.close_flags.sent {
                "WS carrier retirement timed out"
            } else {
                "WS Close handshake timed out"
            };
            return Poll::Ready(Err(
                this.terminate_error(io::Error::new(io::ErrorKind::TimedOut, reason)),
            ));
        }
        if let Poll::Ready(Err(error)) = this.poll_output(cx, true) {
            return Poll::Ready(Err(error));
        }
        this.poll_background_read(cx);
        if let Some(error) = this.fatal_error() {
            return Poll::Ready(Err(error));
        }
        if !this.application.is_empty()
            && matches!(
                this.deadlines.application_end(),
                deadline::ApplicationEnd::LocalThenPeer | deadline::ApplicationEnd::PeerThenLocal
            )
        {
            this.check_terminal_tail()?;
        }
        if !this.close_flags.received || !this.close_flags.sent || this.write_flags.needs_flush {
            return Poll::Pending;
        }
        this.poll_transport_retirement(cx)
    }
}

impl<IO> weneed_platform_net::RecordPlaintextBudget for WsStream<IO> {
    fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk()
    }
}

fn write_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "WS write deadline expired")
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod relay_budget_tests;
