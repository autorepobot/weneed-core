// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, AtomicU64, CancellationToken, ClientPrincipalIdentity, Condvar,
    DEFAULT_APPLICATION_TRANSITION_TIMEOUT, DEFAULT_MAX_SESSION_ID_BYTES_NZ,
    DEFAULT_MAX_SESSIONS_NZ, DEFAULT_MAX_RETIRED_SESSION_TOMBSTONES, Duration, Handle, HashMap,
    Instant, LegacySessionControl, LegacyUploadReader, ListenerByteBudget, Mutex, NonZeroU64,
    NonZeroUsize, PacketInboxLimits, PacketUpServerError, PacketUpServerInbox,
    PacketUpServerReader, RetiredSessionTombstones, Weak, fmt, io,
};

/// Internal upload and pending-session policy for a unified XHTTP session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpH2ApplicationPolicy {
    pub(super) packet_limits: PacketInboxLimits,
    pub(super) application_transition_timeout: Duration,
}

impl XhttpH2ApplicationPolicy {
    /// Creates a policy with an already validated packet budget.
    ///
    /// # Errors
    ///
    /// Returns an error when the application transition timeout is zero or cannot
    /// be represented by the platform monotonic clock.
    pub fn new(
        packet_limits: PacketInboxLimits,
        application_transition_timeout: Duration,
    ) -> Result<Self, XhttpH2ApplicationPolicyError> {
        if application_transition_timeout.is_zero() {
            return Err(XhttpH2ApplicationPolicyError::ZeroApplicationTransitionTimeout);
        }
        if Instant::now()
            .checked_add(application_transition_timeout)
            .is_none()
        {
            return Err(XhttpH2ApplicationPolicyError::ApplicationTransitionTimeoutOutOfRange);
        }
        Ok(Self {
            packet_limits,
            application_transition_timeout,
        })
    }

    #[must_use]
    pub const fn packet_limits(self) -> PacketInboxLimits {
        self.packet_limits
    }

    #[must_use]
    pub const fn application_transition_timeout(self) -> Duration {
        self.application_transition_timeout
    }
}

impl Default for XhttpH2ApplicationPolicy {
    fn default() -> Self {
        Self {
            packet_limits: PacketInboxLimits::standard(),
            application_transition_timeout: DEFAULT_APPLICATION_TRANSITION_TIMEOUT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpH2ApplicationPolicyError {
    ZeroApplicationTransitionTimeout,
    ApplicationTransitionTimeoutOutOfRange,
}

impl fmt::Display for XhttpH2ApplicationPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroApplicationTransitionTimeout => {
                formatter.write_str("XHTTP application transition timeout must be non-zero")
            }
            Self::ApplicationTransitionTimeoutOutOfRange => formatter.write_str(
                "XHTTP application transition timeout exceeds the monotonic clock range",
            ),
        }
    }
}

impl std::error::Error for XhttpH2ApplicationPolicyError {}

/// Internal resource boundary for the XHTTP logical session registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpSessionRegistryPolicy {
    pub(super) packet_upload_idle: Duration,
    pub(super) max_sessions: NonZeroUsize,
    pub(super) max_session_id_bytes: NonZeroUsize,
    pub(super) max_pending_sessions: Option<NonZeroUsize>,
    pub(super) max_buffered_bytes: Option<NonZeroU64>,
    pub(super) reject_buffer_overflow_immediately: bool,
    pub(super) max_retired_tombstones: usize,
    pub(super) tombstone_ttl: Option<Duration>,
}

impl XhttpSessionRegistryPolicy {
    #[must_use]
    pub const fn new(max_sessions: NonZeroUsize, max_session_id_bytes: NonZeroUsize) -> Self {
        Self {
            packet_upload_idle: Duration::from_secs(5),
            max_sessions,
            max_session_id_bytes,
            max_pending_sessions: None,
            max_buffered_bytes: None,
            reject_buffer_overflow_immediately: false,
            max_retired_tombstones: DEFAULT_MAX_RETIRED_SESSION_TOMBSTONES,
            tombstone_ttl: None,
        }
    }

    #[must_use]
    pub fn with_packet_upload_idle(mut self, budget: Option<Duration>) -> Self {
        // A finite POST has no session-level FIN. The application's own
        // user/route policy still applies if stricter than the listener.
        self.packet_upload_idle = budget
            .filter(|value| !value.is_zero())
            .unwrap_or(Duration::from_secs(5))
            .min(Duration::from_secs(30));
        self
    }

    #[must_use]
    pub const fn with_max_retired_tombstones(mut self, max_tombstones: usize) -> Self {
        self.max_retired_tombstones = max_tombstones;
        self
    }

    #[must_use]
    pub const fn with_tombstone_ttl(mut self, ttl: Duration) -> Self {
        self.tombstone_ttl = Some(ttl);
        self
    }

    #[must_use]
    pub const fn with_max_pending_sessions(mut self, max_pending: Option<NonZeroUsize>) -> Self {
        self.max_pending_sessions = max_pending;
        self
    }

    #[must_use]
    pub const fn with_max_buffered_bytes(mut self, max_buffered: Option<NonZeroU64>) -> Self {
        self.max_buffered_bytes = max_buffered;
        self
    }

    #[must_use]
    pub const fn with_reject_buffer_overflow_immediately(mut self, reject: bool) -> Self {
        self.reject_buffer_overflow_immediately = reject;
        self
    }

    #[must_use]
    pub const fn max_sessions(self) -> usize {
        self.max_sessions.get()
    }

    #[must_use]
    pub const fn max_sessions_nonzero(self) -> NonZeroUsize {
        self.max_sessions
    }

    #[must_use]
    pub const fn max_session_id_bytes(self) -> usize {
        self.max_session_id_bytes.get()
    }

    #[must_use]
    pub const fn max_pending_sessions(self) -> Option<usize> {
        match self.max_pending_sessions {
            Some(v) => Some(v.get()),
            None => None,
        }
    }

    #[must_use]
    pub const fn max_buffered_bytes(self) -> Option<u64> {
        match self.max_buffered_bytes {
            Some(v) => Some(v.get()),
            None => None,
        }
    }

    #[must_use]
    pub const fn reject_buffer_overflow_immediately(self) -> bool {
        self.reject_buffer_overflow_immediately
    }
}

#[must_use]
pub fn xhttp_registry_and_transition_policy(
    plan: &weneed_config_adapter::XhttpPlan,
    fallback_max_sessions: NonZeroUsize,
) -> (XhttpSessionRegistryPolicy, Duration) {
    let max_session_id_bytes = DEFAULT_MAX_SESSION_ID_BYTES_NZ;
    let Some(lim) = plan.native_inbound_limits() else {
        return (
            XhttpSessionRegistryPolicy::new(fallback_max_sessions, max_session_id_bytes),
            DEFAULT_APPLICATION_TRANSITION_TIMEOUT,
        );
    };
    let max_sessions = lim
        .max_sessions
        .and_then(|v| NonZeroUsize::new(usize::try_from(v.get()).unwrap_or(usize::MAX)))
        .unwrap_or(fallback_max_sessions);
    let max_pending = NonZeroUsize::new(
        usize::try_from(lim.max_pending_sessions.get())
            .unwrap_or(usize::MAX)
            .max(1),
    );
    let policy = XhttpSessionRegistryPolicy::new(max_sessions, max_session_id_bytes)
        .with_max_pending_sessions(max_pending)
        .with_max_buffered_bytes(Some(lim.max_buffered_bytes))
        .with_reject_buffer_overflow_immediately(true);
    let transition = Duration::from_secs(u64::from(lim.pending_timeout_secs.get()));
    (policy, transition)
}

impl Default for XhttpSessionRegistryPolicy {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SESSIONS_NZ, DEFAULT_MAX_SESSION_ID_BYTES_NZ)
    }
}

#[derive(Debug)]
pub enum XhttpSessionRegistryError {
    NoTokioRuntime,
    ApplicationPolicy(XhttpH2ApplicationPolicyError),
    InvalidSessionId,
    SessionCapacityExceeded,
    SessionNotFound,
    ApplicationAlreadyTaken,
    ApplicationConflict,
    ApplicationClosed,
    UploadSourceConflict,
    DuplicateStreamUp,
    ClientAuthForbidden,
    PacketUp(PacketUpServerError),
}

impl fmt::Display for XhttpSessionRegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTokioRuntime => formatter.write_str("no Tokio runtime is active"),
            Self::ApplicationPolicy(error) => {
                write!(formatter, "invalid XHTTP application policy: {error}")
            }
            Self::InvalidSessionId => formatter.write_str("XHTTP session ID is invalid"),
            Self::SessionCapacityExceeded => {
                formatter.write_str("XHTTP session registry capacity is exhausted")
            }
            Self::SessionNotFound => formatter.write_str("XHTTP session was not found"),
            Self::ApplicationAlreadyTaken => {
                formatter.write_str("XHTTP application session was already taken")
            }
            Self::ApplicationConflict => {
                formatter.write_str("XHTTP application mode conflicts with the existing session")
            }
            Self::ApplicationClosed => formatter.write_str("XHTTP application session is closed"),
            Self::UploadSourceConflict => {
                formatter.write_str("XHTTP upload source conflicts with the existing session")
            }
            Self::DuplicateStreamUp => {
                formatter.write_str("XHTTP stream-up source is already registered")
            }
            Self::ClientAuthForbidden => {
                formatter.write_str("XHTTP session rejected by mTLS generation or principal policy")
            }
            Self::PacketUp(error) => write!(formatter, "packet-up admission failure: {error}"),
        }
    }
}

impl std::error::Error for XhttpSessionRegistryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ApplicationPolicy(error) => Some(error),
            Self::PacketUp(error) => Some(error),
            Self::NoTokioRuntime
            | Self::InvalidSessionId
            | Self::SessionCapacityExceeded
            | Self::SessionNotFound
            | Self::ApplicationAlreadyTaken
            | Self::ApplicationConflict
            | Self::ApplicationClosed
            | Self::UploadSourceConflict
            | Self::DuplicateStreamUp
            | Self::ClientAuthForbidden => None,
        }
    }
}

impl From<XhttpH2ApplicationPolicyError> for XhttpSessionRegistryError {
    fn from(error: XhttpH2ApplicationPolicyError) -> Self {
        Self::ApplicationPolicy(error)
    }
}

impl From<PacketUpServerError> for XhttpSessionRegistryError {
    fn from(error: PacketUpServerError) -> Self {
        Self::PacketUp(error)
    }
}

/// Identity-safe registry for XHTTP logical sessions (pairing `packet-up` /
/// `stream-up` upload streams with `stream-down` GET responses).
#[derive(Clone)]
pub struct XhttpSessionRegistry {
    pub(super) inner: Arc<RegistryInner>,
}

pub(super) struct RegistryInner {
    pub(super) runtime: Handle,
    pub(super) stop: CancellationToken,
    pub(super) cancellation: CancellationToken,
    pub(super) registry_policy: XhttpSessionRegistryPolicy,
    pub(super) application_policy: XhttpH2ApplicationPolicy,
    pub(super) listener_budget: Option<ListenerByteBudget>,
    pub(super) registry: Mutex<RegistryState>,
}

impl Drop for RegistryInner {
    fn drop(&mut self) {
        self.stop.cancel();
        let state = self.registry.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
        for session in state.sessions.values() {
            session.close_application();
        }
    }
}

pub(super) struct RegistryState {
    pub(super) recent: super::recent::Recent,
    pub(super) closed: bool,
    pub(super) pending_sessions: usize,
    pub(super) sessions: HashMap<String, Arc<RegistrySession>>,
    /// Lazily allocated ONLY when an old-generation session closes after `serverClientAuthGen` rotation.
    /// Strictly 0 bytes allocated when no auth rotation has occurred.
    pub(super) retired_tombstones: Option<RetiredSessionTombstones>,
    pub(super) latest_auth_gen: u64,
}

pub(super) struct RegistrySession {
    pub(super) packet_drain: Arc<tokio::sync::Notify>,
    pub(super) packet_idle: Duration,
    pub(super) registry: Weak<RegistryInner>,
    pub(super) pending_quota_held: AtomicBool,
    pub(super) enforce_full_pairing_deadline: bool,
    pub(super) slot_auth_gen: u64,
    pub(super) slot_principal: Option<ClientPrincipalIdentity>,
    pub(super) slot_auth_gen_handle: Option<Arc<AtomicU64>>,
    pub(super) packet_upload: PacketUpServerInbox,
    pub(super) transition: Arc<RegistryTransition>,
    pub(super) legacy_control: LegacySessionControl,
}

pub(super) struct RegistryTransition {
    pub(super) state: Mutex<RegistrySessionState>,
    pub(super) selected: Condvar,
    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    pub(super) selected_async: tokio::sync::Notify,
    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    pub(super) cancellation: CancellationToken,
}

impl RegistryTransition {
    pub(super) fn notify_readers(&self) {
        self.selected.notify_all();
        #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
        self.selected_async.notify_waiters();
    }
}

pub(super) struct RegistrySessionState {
    pub(super) download_finished: bool,
    pub(super) downlink_paired: bool,
    pub(super) uplink_anchored: bool,
    pub(super) application: RegistryApplicationState,
    pub(super) upload: RegistryUploadState,
}

pub(super) struct RegistryUploadState {
    pub(super) source: RegistryUploadSource,
    #[cfg(feature = "transport-xhttp")]
    pub(super) packet_bytes: u64,
    pub(super) packet_reader: Option<PacketUpServerReader>,
    pub(super) stream_reader: Option<LegacyUploadReader>,
    pub(super) reader_taken: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RegistryUploadSource {
    Unresolved,
    Packet,
    Stream,
    Closed,
}

pub(super) struct RegistryApplicationState {
    pub(super) phase: RegistryApplicationPhase,
    pub(super) pending_deadline: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RegistryApplicationPhase {
    Pending,
    LegacyTaken,
    Closed,
}

#[derive(Debug)]
pub(super) enum SessionAdmissionError {
    Closed,
    Capacity,
    AuthForbidden,
    ApplicationPolicy(XhttpH2ApplicationPolicyError),
    PacketUp(PacketUpServerError),
}

/// Blocking/async upload reader for paired XHTTP `packet-up` and `stream-up` applications.
pub struct XhttpH2UnifiedUploadReader {
    pub(super) transition: Arc<RegistryTransition>,
    pub(super) reader: Option<RegistrySelectedUploadReader>,
    pub(super) terminal: Option<RegistryUploadTerminal>,
}

pub(super) enum RegistrySelectedUploadReader {
    Packet(PacketUpServerReader),
    Stream(LegacyUploadReader),
}

#[derive(Clone)]
pub(super) enum RegistryUploadTerminal {
    Eof,
    Error {
        kind: io::ErrorKind,
        message: Box<str>,
    },
}

/// Exact-generation lease used by stream-up/stream-down request guards.
/// Cancelling it cannot remove a replacement with the same textual ID.
#[derive(Clone)]
pub struct XhttpH2LegacySessionLease {
    pub(super) registry: Weak<RegistryInner>,
    pub(super) session_id: String,
    pub(super) session: Arc<RegistrySession>,
}

pub struct XhttpH2LegacyApplicationBinding {
    pub upload: XhttpH2UnifiedUploadReader,
    pub control: LegacySessionControl,
    pub lease: XhttpH2LegacySessionLease,
}
