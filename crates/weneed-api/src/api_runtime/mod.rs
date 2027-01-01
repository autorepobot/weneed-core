// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `general.api` management plane runtime (`weneedHttp`, `clashCompat`, `prometheus`),
//! browser defenses (`Host`, `Origin`/CORS, CSRF checks on writes, single-use WebSocket tickets),
//! mTLS/auth generation revocation, and zero-downtime hot-reload listener handoff.

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand;
use weneed_config_adapter::{
    ApiSecret, NativeApiCorsPlan, NativeApiListenPlan, NativeApiProtocol, NativeApiUiPlan,
};
use weneed_reality_server_flight::CancellationToken;

use crate::raw_tls_config::{PreparedServerTls, RawTlsConfigError};
use crate::tls_client_auth::ClientCertificateAdmission;

mod bridge;
mod events;
mod capabilities;
mod generation;
mod grpc_wire;
mod handlers;
mod http_wire;
mod listener_io;
mod operations;
mod outbounds;
mod reload_status;
mod rule_sets;
mod selection;
mod server;
mod tcp_diagnostics;
pub mod ui_bundle;
mod version;
mod ws_wire;

pub use bridge::{
    ApiBackendHandles, ApiClashConfigSummary, ApiClashLeafProxy, ApiControlBridge,
    ApiReloadCallback, ApiReloadFailure, ApiReloadFuture, ApiReloadInvoke, ApiReloadOutcome,
    ReloadPrepareGuard,
    current_or_new_event_bus, enter_reload_prepare_scope, event_bus_for_config,
};
pub use generation::{ReloadReservation, RuntimeGenerationState, RuntimeMutationError};
pub use outbounds::ApiOutboundCatalog;
pub use reload_status::{ApiCutoverFailure, ApiReloadRecovery};
pub use rule_sets::{
    ApiRuleSetControl, ApiRuleSetEntry, RuleSetCheck, RuleSetConsumerStatus, RuleSetRefreshError,
    RuleSetRefreshFuture, RuleSetStatus,
};
pub use server::{
    ApiHandoffGuard, ApiHandoffHandle, ApiHandoffSet, ApiPhysicalListener,
    ApiServerOwner, PreparedApiServer, enter_api_handoff,
};
pub use tcp_diagnostics::ApiTcpNoDelayDiagnostic;
#[cfg(unix)]
use listener_io::verify_unix_acl_runtime;

pub use ui_bundle::{ApiUiNetworkContext, UiBundleManager};

pub(super) const WS_TICKET_TTL_SECS: u64 = 30;
const WS_TICKET_MAX_PENDING: usize = 256;
const API_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
// Permit the already authenticated reload response after releasing the
// listening FD. New requests do not inherit this retirement allowance.
const API_RELOAD_REPLY_TIMEOUT: Duration = Duration::from_secs(65);
const MAX_API_CONNS_PER_LISTENER: usize = 256;


#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum PhysicalEndpointKey {
    Tcp(SocketAddr, u32, Option<i32>),
    Unix(String),
    Pipe(String),
}

struct IssuedWsTicket {
    id: String,
    auth_gen: u64,
    listener_id: u64,
    read_only: bool,
    expires_at: Instant,
}

pub(super) struct WsTicketStore {
    tickets: Mutex<VecDeque<IssuedWsTicket>>,
}

impl WsTicketStore {
    fn new() -> Self {
        Self {
            tickets: Mutex::new(VecDeque::with_capacity(64)),
        }
    }

    pub(super) fn issue(&self, auth_gen: u64, listener_id: u64, read_only: bool) -> String {
        let mut raw = [0u8; 16];
        let _ = rand::fill(&mut raw);
        let mut id = String::with_capacity(32);
        for b in raw {
            use std::fmt::Write as _;
            let _ = write!(&mut id, "{b:02x}");
        }
        let now = Instant::now();
        let mut guard = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|t| t.expires_at > now);
        while guard.len() >= WS_TICKET_MAX_PENDING {
            guard.pop_front();
        }
        guard.push_back(IssuedWsTicket {
            id: id.clone(),
            auth_gen,
            listener_id,
            read_only,
            expires_at: now + Duration::from_secs(WS_TICKET_TTL_SECS),
        });
        id
    }

    pub(super) fn consume(&self, ticket_id: &str, auth_gen: u64, listener_id: u64, read_only: bool) -> bool {
        let now = Instant::now();
        let mut guard = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|t| t.expires_at > now);
        let Some(pos) = guard.iter().position(|t| constant_time_eq(t.id.as_bytes(), ticket_id.as_bytes())) else {
            return false;
        };
        let Some(entry) = guard.remove(pos) else {
            return false;
        };
        entry.auth_gen == auth_gen
            && entry.listener_id == listener_id
            && entry.read_only == read_only
            && entry.expires_at > now
    }
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = digest(&SHA256, a);
    let db = digest(&SHA256, b);
    let mut diff = u8::from(a.len() != b.len());
    for (&x, &y) in da.as_ref().iter().zip(db.as_ref().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) struct ClientAuthPolicy {
    pub strong: bool,
    pub required: bool,
    pub configured: bool,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) struct EndpointTransportFlags {
    pub is_tcp: bool,
    pub is_loopback: bool,
    pub reject_unknown_sni: bool,
    pub tcp_no_delay: Option<bool>,
}

#[derive(Clone, Eq, PartialEq)]
struct AuthFingerprint {
    secret_digest: Option<[u8; 32]>,
    client_auth: ClientAuthPolicy,
    /// Digest of the effective mTLS trust anchors, pins, and `required` policy.
    client_trust_digest: Option<[u8; 32]>,
    /// Sorted, deduplicated management protocols reachable through this listener.
    protocols: Box<[NativeApiProtocol]>,
    server_client_auth_gen: u64,
    read_only: bool,
}

/// Portable permission check for a Unix socket and its parent directory.
#[must_use]
pub fn unix_acl_mode_is_safe(
    sock_mode: u32,
    allowed_mode: u32,
    strict_owner_only: bool,
    parent_mode: Option<u32>,
) -> bool {
    crate::listener_socket::unix_acl_mode_is_safe(
        sock_mode,
        allowed_mode,
        strict_owner_only,
        parent_mode,
    )
}

pub use crate::listener_socket::InvalidAbstractSocketPath;

/// Builds canonical Linux/Android abstract socket `sun_path` bytes (`@` tight vs `@@` 108-byte padded).
///
/// # Errors
/// Returns [`InvalidAbstractSocketPath`] when `path_str` lacks an `@` prefix, has an empty name, or exceeds the 107-byte `sun_path` limit.
pub fn build_abstract_sun_path(path_str: &str) -> Result<Vec<u8>, InvalidAbstractSocketPath> {
    crate::listener_socket::build_abstract_sun_path(path_str)
}

#[cfg(unix)]
pub(super) type UnixAclAnchor = crate::listener_socket::UnixAclAnchor;

#[derive(Clone)]
pub(super) struct ApiEndpointState {
    pub listener_id: u64,
    pub auth_gen: u64,
    pub auth_revoke: Arc<events::Revocation>,
    pub acl_revoked: bool,
    pub bridge: Arc<ApiControlBridge>,
    pub protocols: Box<[NativeApiProtocol]>,
    pub read_only: bool,
    pub secret: Option<ApiSecret>,
    pub cors: NativeApiCorsPlan,
    pub ui: Option<NativeApiUiPlan>,
    pub ui_bundle: Option<Arc<UiBundleManager>>,
    pub transport: EndpointTransportFlags,
    pub listen_port: u16,
    pub tls: Option<PreparedServerTls>,
    pub client_auth: ClientAuthPolicy,
    pub server_client_auth_gen_handle: Option<Arc<AtomicU64>>,
    pub ws_tickets: Arc<WsTicketStore>,
    pub shutdown_drain: Duration,
    auth_fingerprint: AuthFingerprint,
    #[cfg(unix)]
    unix_path: Option<Box<str>>,
    #[cfg(unix)]
    unix_is_abstract: bool,
    #[cfg(unix)]
    unix_identity: Arc<Mutex<Option<UnixAclAnchor>>>,
}

pub(super) struct ConnSessionMeta {
    pub conn_auth_gen: u64,
    pub initial_client_auth_gen: u64,
    pub mtls_admission: ClientCertificateAdmission,
    pub has_client_cert: bool,
    pub is_tls: bool,
}

impl ConnSessionMeta {
    pub(super) fn has_live_auth_checks(state: &ApiEndpointState) -> bool {
        state.acl_revoked
            || state.client_auth.configured
            || state.server_client_auth_gen_handle.is_some()
            || Self::has_unix_live_check(state)
    }

    #[cfg(unix)]
    fn has_unix_live_check(state: &ApiEndpointState) -> bool {
        state.unix_path.is_some() && !state.unix_is_abstract
    }

    #[cfg(not(unix))]
    const fn has_unix_live_check(_state: &ApiEndpointState) -> bool {
        false
    }

    fn same_auth_epoch(&self, state: &ApiEndpointState) -> bool {
        !state.auth_revoke.is_cancelled()
            && self.conn_auth_gen == state.auth_gen
            && state.server_client_auth_gen_handle.as_ref().is_none_or(|handle| {
                handle.load(Ordering::Acquire) == self.initial_client_auth_gen
            })
    }

    pub(super) fn still_authorized(&self, state: &ApiEndpointState) -> bool {
        if state.acl_revoked || !self.same_auth_epoch(state) {
            return false;
        }
        if state.client_auth.configured {
            if state.client_auth.required && !self.has_client_cert {
                return false;
            }
            if !self.mtls_admission.allows_request() {
                return false;
            }
        }
        #[cfg(unix)]
        {
            !Self::has_unix_live_check(state) || verify_unix_acl_runtime(state)
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    pub(super) fn mtls_allows_request(&self) -> bool {
        self.mtls_admission.allows_request()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApiPrepareError {
    Tls(RawTlsConfigError),
    StrictPipeDaclUnavailable,
}

impl fmt::Display for ApiPrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(err) => write!(f, "management API TLS preparation failed: {err}"),
            Self::StrictPipeDaclUnavailable => f.write_str(
                "writable passwordless Windows named pipe management listener requires a strict explicit DACL unavailable under safe Rust",
            ),
        }
    }
}

impl Error for ApiPrepareError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiStartError {
    BindFailed(io::ErrorKind),
    UnixPermissions,
    WorkerThread,
    Runtime,
    Cancelled,
}

impl fmt::Display for ApiStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BindFailed(kind) => write!(f, "management API listener bind failed: {kind:?}"),
            Self::UnixPermissions => f.write_str("management API Unix socket permissions check failed"),
            Self::WorkerThread => f.write_str("failed to spawn management API server thread"),
            Self::Runtime => f.write_str("failed to initialize management API Tokio runtime"),
            Self::Cancelled => f.write_str("management API startup cancelled"),
        }
    }
}

impl Error for ApiStartError {}

struct StagedListener {
    key: PhysicalEndpointKey,
    endpoint_plan: NativeApiListenPlan,
    tls: Option<PreparedServerTls>,
}


#[cfg(test)]
#[path = "../unit_tests/inline/api_runtime_tests.rs"]
mod tests;
