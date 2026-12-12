// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON `protocol: "hysteriaRealm"` coordinator runtime.
//!
//! Serves `/v1/{id}`, `/v1/{id}/heartbeat`, `/v1/{id}/events` (SSE), `/v1/{id}/connect`,
//! and `/v1/{id}/connects/{nonce}` over HTTP/1.1, TLS (`h2`/`http/1.1`), cleartext `h2c`,
//! `sniRouter` handoffs, and `#[cfg(unix)]` Unix sockets, enforcing `maxRealms`,
//! `sessionTtlSecs`, `maxPendingAttemptsPerRealm`, `trustedXForwardedFor`, `ipLimit`,
//! and instant API kick/expiry revocation.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
#[cfg(unix)]
use weneed_config_adapter::NativeLogLevel;
use weneed_config_adapter::{
    InboundHandlerPlan, NativeHysteriaRealmInboundPlan, validate_realm_id,
};
use weneed_reality_server_flight::CancellationToken;

use super::accounts::{
    HysteriaRealmAuthOutcome, HysteriaRealmAuthenticatedUser, HysteriaRealmInboundRuntime,
};
use super::punch::{decode_hex_exact, encode_hex_lower, fill_random_bytes};
use crate::connection_policy::AdmittedPolicySession;
#[cfg(unix)]
use crate::log_runtime::LogRuntime;
use crate::ntp_sync::NtpClock;
use crate::prefixed_io::PrefixedIo;
use crate::raw_tls_config::{
    AcceptServerTlsOutcome, PreparedServerTls, accept_server_tls_async,
    prepared_server_with_admission,
};
use crate::sni_router::{HandshakeDropGuard, SniRouterServices};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionObserver};
use crate::socks_handshake::SocksHandshakeIoError;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination};
use crate::socks_session::{SocksSessionError, SocksSessionPolicy};
use crate::stats_runtime::{ActiveConnectionGuard, NewConnectionMetadata, StatsUserRef};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_HTTP_HEAD_BYTES: usize = 64 * 1024;
const MAX_REQ_BODY_BYTES: usize = 128 * 1024;
const MAX_REALM_ADDRESSES: usize = 8;
const RENDEZVOUS_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

use crate::connection_policy::check_ip_limit_client_ip;

fn parse_addresses_json(body: &[u8]) -> Option<Vec<String>> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let arr = val.get("addresses")?.as_array()?;
    arr.iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn parse_connect_json(body: &[u8]) -> Option<(Vec<String>, String, String)> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let obj = val.as_object()?;
    let addrs = obj
        .get("addresses")?
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    let nonce = obj.get("nonce")?.as_str()?.to_owned();
    let obfs = obj.get("obfs")?.as_str()?.to_owned();
    Some((addrs, nonce, obfs))
}

struct PendingAttempt {
    tx: oneshot::Sender<Vec<String>>,
}

struct RealmSession {
    realm_id: String,
    session_id: String,
    account_id: Box<str>,
    account_name: Box<str>,
    addresses: Vec<String>,
    expires_at: Instant,
    sse_tx: Option<mpsc::Sender<String>>,
    pending: HashMap<String, PendingAttempt>,
    cancel: CancellationToken,
    account_cancel: CancellationToken,
    policy_guard: Option<AdmittedPolicySession>,
    _stats_guard: Option<ActiveConnectionGuard>,
}

impl RealmSession {
    fn is_alive(&self, now: Instant) -> bool {
        self.expires_at > now
            && !self.cancel.is_cancelled()
            && !self.account_cancel.is_cancelled()
            && !self
                .policy_guard
                .as_ref()
                .is_some_and(AdmittedPolicySession::is_expired_or_cancelled)
    }
}

fn prune_stale_sessions(sessions: &mut HashMap<String, RealmSession>, now: Instant) {
    let stale_keys: Vec<String> = sessions
        .iter()
        .filter(|(_, s)| !s.is_alive(now))
        .map(|(k, _)| k.clone())
        .collect();
    for key in stale_keys {
        if let Some(removed) = sessions.remove(&key) {
            removed.cancel.cancel();
        }
    }
}

fn spawn_session_revocation_watcher(
    sessions: Arc<Mutex<HashMap<String, RealmSession>>>,
    realm_id: String,
    session_id: String,
    sess_cancel: CancellationToken,
    account_cancel: CancellationToken,
    policy_watch: Option<crate::connection_policy::AdmittedPolicyWatch>,
) {
    if policy_watch.is_none() && account_cancel.is_cancelled() {
        sess_cancel.cancel();
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        tokio::select! {
            biased;
            () = sess_cancel.cancelled() => return,
            () = account_cancel.cancelled() => {}
            () = async {
                if let Some(ref watch) = policy_watch {
                    watch.wait_cancelled_or_expired().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        sess_cancel.cancel();
        let mut guard = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .get(&realm_id)
            .is_some_and(|s| s.session_id == session_id)
            && let Some(removed) = guard.remove(&realm_id)
        {
            removed.cancel.cancel();
        }
    });
}

#[derive(Clone, Copy, Debug)]
enum RealmPeerOrigin {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix,
    Unverified,
}

impl RealmPeerOrigin {
    fn source_addr(self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(addr) => Some(SocketAddr::new(addr.ip().to_canonical(), addr.port())),
            #[cfg(unix)]
            Self::Unix => None,
            Self::Unverified => None,
        }
    }
}

#[cfg(unix)]
struct UnixSocketTrustGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
    uid: u32,
    expected_mode: u32,
    explicit_mode: bool,
    invalidated: AtomicBool,
}

#[cfg(unix)]
fn check_unix_socket_acl(
    path: &Path,
    expected_mode: u32,
    explicit_mode: bool,
    prev: Option<(u64, u64, u32)>,
) -> Result<(u64, u64, u32), &'static str> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    let meta = std::fs::symlink_metadata(path).map_err(|_| "unix socket stat failed")?;
    if !meta.file_type().is_socket() {
        return Err("unix listener path is not a socket");
    }
    let actual_mode = meta.permissions().mode() & 0o777;
    if (actual_mode & 0o007) != 0 {
        return Err("unix socket permissions allow world access");
    }
    if !explicit_mode && (actual_mode & 0o077) != 0 {
        return Err("unix socket permissions are wider than 0600");
    }
    if actual_mode != expected_mode {
        return Err("unix socket permissions changed from hardened startup mode");
    }
    if let Ok(proc_meta) = std::fs::metadata("/proc/self")
        && meta.uid() != proc_meta.uid()
        && meta.uid() != 0
    {
        return Err("unix socket owner does not match current process user");
    }
    if let Some((dev, ino, uid)) = prev
        && (meta.dev() != dev || meta.ino() != ino || meta.uid() != uid)
    {
        return Err("unix socket dev/ino/owner changed after startup");
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let pmeta = std::fs::symlink_metadata(parent)
            .map_err(|_| "unix socket parent directory stat failed")?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err("unix socket parent path is not a real directory");
        }
        if pmeta.uid() != meta.uid() && pmeta.uid() != 0 {
            return Err("unix socket parent directory owner mismatch");
        }
        let pmode = pmeta.permissions().mode() & 0o7777;
        if (pmode & 0o022) != 0 && (pmode & 0o1000) == 0 {
            return Err("unix socket parent directory is writable without sticky bit");
        }
    }
    Ok((meta.dev(), meta.ino(), meta.uid()))
}

pub struct RealmCoordinatorState {
    tag: Box<str>,
    plan: NativeHysteriaRealmInboundPlan,
    runtime: HysteriaRealmInboundRuntime,
    sessions: Arc<Mutex<HashMap<String, RealmSession>>>,
    #[cfg(unix)]
    unix_trust_guard: Mutex<Option<UnixSocketTrustGuard>>,
}

impl RealmCoordinatorState {
    fn new(
        tag: Box<str>,
        plan: NativeHysteriaRealmInboundPlan,
        runtime: &HysteriaRealmInboundRuntime,
    ) -> Arc<Self> {
        let state = Arc::new(Self {
            tag,
            plan,
            runtime: runtime.clone(),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(unix)]
            unix_trust_guard: Mutex::new(None),
        });
        let weak_rev = Arc::downgrade(&state);
        runtime.set_session_revoker(Arc::new(move |account_id| {
            weak_rev
                .upgrade()
                .map_or(0, |s| s.revoke_account_sessions(account_id))
        }));
        let weak_cnt = Arc::downgrade(&state);
        runtime.set_active_counter(Arc::new(move |account_id| {
            weak_cnt
                .upgrade()
                .map_or(0, |s| s.count_active_for_account(account_id))
        }));
        state
    }

    fn count_active_for_account(&self, account_id: &str) -> usize {
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_stale_sessions(&mut guard, now);
        guard
            .values()
            .filter(|s| s.account_id.as_ref() == account_id)
            .count()
    }

    pub fn revoke_account_sessions(&self, account_id: &str) -> usize {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let keys: Vec<String> = guard
            .iter()
            .filter(|(_, v)| {
                v.account_id.as_ref() == account_id || v.account_name.as_ref() == account_id
            })
            .map(|(k, _)| k.clone())
            .collect();
        let count = keys.len();
        for key in keys {
            if let Some(removed) = guard.remove(&key) {
                removed.cancel.cancel();
            }
        }
        count
    }

    #[cfg(unix)]
    #[must_use]
    pub fn arm_unix_socket_acl(
        &self,
        path: &Path,
        explicit_mode: Option<u32>,
        require_trusted_acl: bool,
        log_runtime: Option<&LogRuntime>,
    ) -> bool {
        use std::os::unix::fs::PermissionsExt as _;

        let expected_mode = explicit_mode.unwrap_or(0o600) & 0o777;
        if explicit_mode.is_none()
            && let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        {
            if let Some(log) = log_runtime {
                log.emit_runtime(
                    NativeLogLevel::Error,
                    "inbound.hysteriaRealm",
                    &format!(
                        "inbound `{}` failed to tighten unix socket permissions to 0600 on `{}`: {err}",
                        self.tag,
                        path.display()
                    ),
                );
            }
            return !require_trusted_acl;
        }
        match check_unix_socket_acl(path, expected_mode, explicit_mode.is_some(), None) {
            Ok((dev, ino, uid)) => {
                *self
                    .unix_trust_guard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(UnixSocketTrustGuard {
                        path: path.to_path_buf(),
                        dev,
                        ino,
                        uid,
                        expected_mode,
                        explicit_mode: explicit_mode.is_some(),
                        invalidated: AtomicBool::new(false),
                    });
                true
            }
            Err(reason) => {
                if require_trusted_acl {
                    if let Some(log) = log_runtime {
                        log.emit_runtime(
                            NativeLogLevel::Error,
                            "inbound.hysteriaRealm",
                            &format!(
                                "inbound `{}` refusing unix trusted proxy startup on `{}`: {reason}",
                                self.tag,
                                path.display()
                            ),
                        );
                    }
                    false
                } else {
                    true
                }
            }
        }
    }

    #[cfg(unix)]
    fn verify_unix_trust_runtime(&self, log_runtime: Option<&LogRuntime>) -> bool {
        let guard = self
            .unix_trust_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(state) = guard.as_ref() else {
            return false;
        };
        if state.invalidated.load(Ordering::Acquire) {
            return false;
        }
        if let Err(reason) = check_unix_socket_acl(
            &state.path,
            state.expected_mode,
            state.explicit_mode,
            Some((state.dev, state.ino, state.uid)),
        ) {
            state.invalidated.store(true, Ordering::Release);
            if let Some(log) = log_runtime {
                log.emit_runtime(
                    NativeLogLevel::Error,
                    "inbound.hysteriaRealm",
                    &format!(
                        "inbound `{}` invalidated unix trusted proxy ACL on `{}`: {reason}",
                        self.tag,
                        state.path.display()
                    ),
                );
            }
            return false;
        }
        true
    }

    fn effective_client_ip(
        &self,
        peer: RealmPeerOrigin,
        headers: &HeaderMap,
        #[cfg(unix)] log_runtime: Option<&LogRuntime>,
        #[cfg(not(unix))] _log_runtime: Option<()>,
    ) -> Option<IpAddr> {
        let is_trusted = match peer {
            RealmPeerOrigin::Tcp(addr) => {
                let canonical_peer = addr.ip().to_canonical();
                if !self.plan.is_trusted_proxy(canonical_peer) {
                    return Some(canonical_peer);
                }
                true
            }
            #[cfg(unix)]
            RealmPeerOrigin::Unix => {
                if !self.plan.trusts_unix_proxy() || !self.verify_unix_trust_runtime(log_runtime) {
                    return None;
                }
                true
            }
            RealmPeerOrigin::Unverified => return None,
        };
        if !is_trusted {
            return None;
        }

        // Strip trusted proxy hops strictly from right to left across all XFF header lines.
        // Fail closed on missing/unparseable/all-trusted chains so the trusted proxy IP is
        // never masqueraded as a client IP.
        let lines = headers
            .get_all("x-forwarded-for")
            .iter()
            .collect::<Vec<_>>();
        for line in lines.into_iter().rev() {
            let Ok(text) = line.to_str() else {
                return None;
            };
            for hop in text.rsplit(',') {
                let Ok(ip) = hop.trim().parse::<IpAddr>() else {
                    return None;
                };
                let canonical = ip.to_canonical();
                if !self.plan.is_trusted_proxy(canonical) {
                    return Some(canonical);
                }
            }
        }
        None
    }

    async fn handle_http_request(
        &self,
        req: &RealmHttpRequest<'_>,
        peer: RealmPeerOrigin,
        services: &SniRouterServices,
        conn_stop: &CancellationToken,
    ) -> HttpOutcome {
        let path_only = req.raw_path.split('?').next().unwrap_or(req.raw_path);
        #[cfg(unix)]
        let client_ip = self.effective_client_ip(peer, req.headers, Some(&services.log_runtime));
        #[cfg(not(unix))]
        let client_ip = self.effective_client_ip(peer, req.headers, None);
        let peer_source = peer.source_addr();
        let Some(route) = parse_realm_route(path_only) else {
            return json_error(StatusCode::NOT_FOUND, "not_found");
        };
        let Some(token) = extract_bearer_token(req.headers) else {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        };

        match (req.method, route) {
            (&Method::POST, RealmRoute::Root { realm_id }) => {
                self.handle_register(realm_id, token, req.body, client_ip, peer_source, services)
            }
            (&Method::DELETE, RealmRoute::Root { realm_id }) => {
                self.handle_delete(realm_id, token)
            }
            (&Method::POST, RealmRoute::Heartbeat { realm_id }) => {
                self.handle_heartbeat(realm_id, token, req.body)
            }
            (&Method::GET, RealmRoute::Events { realm_id }) => {
                self.handle_events_open(realm_id, token)
            }
            (&Method::POST, RealmRoute::Connect { realm_id }) => {
                self.handle_connect(realm_id, token, req.body, client_ip, services, conn_stop)
                    .await
            }
            (&Method::POST, RealmRoute::ConnectReply { realm_id, nonce }) => {
                self.handle_connect_reply(realm_id, token, nonce, req.body)
            }
            _ => json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
        }
    }

    fn admit_realm_user_policy(
        &self,
        user: &HysteriaRealmAuthenticatedUser,
        client_ip: Option<IpAddr>,
        services: &SniRouterServices,
    ) -> Result<Option<AdmittedPolicySession>, HttpOutcome> {
        let Ok(policy_guard) = services.tcp_dispatcher.admit_socks_policy(
            Some(&self.tag),
            Some((&user.account_id, &user.control)),
            client_ip,
        ) else {
            return Err(json_error(StatusCode::FORBIDDEN, "forbidden"));
        };
        if !check_ip_limit_client_ip(client_ip, policy_guard.as_ref()) {
            return Err(json_error(StatusCode::FORBIDDEN, "forbidden"));
        }
        Ok(policy_guard)
    }

    fn open_register_stats_guard(
        &self,
        realm_id: &str,
        user: &HysteriaRealmAuthenticatedUser,
        client_ip: Option<IpAddr>,
        peer_source: Option<SocketAddr>,
        services: &SniRouterServices,
    ) -> (CancellationToken, Option<ActiveConnectionGuard>) {
        let user_ref = StatsUserRef::HysteriaRealm {
            account_id: &user.account_id,
            name: (!user.name.is_empty()).then_some(&*user.name),
        };
        let dispatch_ip = (!services.stats.needs_session_guard())
            .then_some(client_ip)
            .flatten();
        services
            .stats
            .record_dispatch(Some(&self.tag), None, Some(user_ref), dispatch_ip);
        let sess_cancel = CancellationToken::new();
        let stats_guard = services.stats.open_connection_with_cancel(
            NewConnectionMetadata {
                inbound_tag: Some(self.tag.clone()),
                outbound_tag: None,
                network: "hysteriaRealm",
                source: peer_source,
                target: format!("realm:{realm_id}").into_boxed_str(),
                account_id: Some(user.account_id.clone()),
                account_name: (!user.name.is_empty()).then(|| user.name.clone()),
                matched_asn: None,
            },
            Some(sess_cancel.clone()),
        );
        (sess_cancel, stats_guard)
    }

    fn handle_register(
        &self,
        realm_id: &str,
        token: &str,
        body: &[u8],
        client_ip: Option<IpAddr>,
        peer_source: Option<SocketAddr>,
        services: &SniRouterServices,
    ) -> HttpOutcome {
        if validate_realm_id(realm_id, "realmId").is_err() {
            return json_error(StatusCode::BAD_REQUEST, "invalid_realm_id");
        }
        let user = match self.runtime.verify_bearer_token(token) {
            HysteriaRealmAuthOutcome::Authenticated(u) => u,
            HysteriaRealmAuthOutcome::RejectedAccount => {
                return json_error(StatusCode::FORBIDDEN, "forbidden");
            }
            HysteriaRealmAuthOutcome::InvalidCredential => {
                return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
            }
        };
        let Some(parsed_addresses) = parse_addresses_json(body) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_json");
        };
        let Some(addrs) = validate_socket_addr_strings(&parsed_addresses) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_addresses");
        };
        let policy_guard = match self.admit_realm_user_policy(&user, client_ip, services) {
            Ok(g) => g,
            Err(outcome) => return outcome,
        };

        let mut sid_raw = [0u8; 16];
        fill_random_bytes(&mut sid_raw);
        let session_id = encode_hex_lower(&sid_raw);
        let ttl = self.plan.session_ttl_secs();
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(ttl);

        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_stale_sessions(&mut guard, now);
        if user.account_cancel.is_cancelled() {
            return json_error(StatusCode::FORBIDDEN, "forbidden");
        }
        if guard.contains_key(realm_id) {
            return json_error(StatusCode::CONFLICT, "realm_taken");
        }
        if user.max_realms > 0 {
            let active_for_user = guard
                .values()
                .filter(|s| s.account_id == user.account_id)
                .count();
            if active_for_user >= user.max_realms as usize {
                return json_error(StatusCode::TOO_MANY_REQUESTS, "realm_limit_reached");
            }
        }

        let (sess_cancel, stats_guard) =
            self.open_register_stats_guard(realm_id, &user, client_ip, peer_source, services);
        let policy_watch = policy_guard.as_ref().map(AdmittedPolicySession::watch);
        let account_cancel = user.account_cancel.clone();

        guard.insert(
            realm_id.to_owned(),
            RealmSession {
                realm_id: realm_id.to_owned(),
                session_id: session_id.clone(),
                account_id: user.account_id,
                account_name: user.name,
                addresses: addrs,
                expires_at,
                sse_tx: None,
                pending: HashMap::new(),
                cancel: sess_cancel.clone(),
                account_cancel: account_cancel.clone(),
                policy_guard,
                _stats_guard: stats_guard,
            },
        );
        drop(guard);
        spawn_session_revocation_watcher(
            Arc::clone(&self.sessions),
            realm_id.to_owned(),
            session_id.clone(),
            sess_cancel,
            account_cancel,
            policy_watch,
        );
        json_status(
            StatusCode::OK,
            &serde_json::json!({
                "session_id": &session_id,
                "ttl": ttl,
            }),
        )
    }

    fn handle_delete(&self, realm_id: &str, token: &str) -> HttpOutcome {
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_stale_sessions(&mut guard, now);
        let Some(sess) = guard.get(realm_id) else {
            return json_error(StatusCode::NOT_FOUND, "realm_not_found");
        };
        if !ct_eq_str(&sess.session_id, token) {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        if let Some(removed) = guard.remove(realm_id) {
            removed.cancel.cancel();
        }
        HttpOutcome::NoContent
    }

    fn handle_heartbeat(&self, realm_id: &str, token: &str, body: &[u8]) -> HttpOutcome {
        let new_addrs = if body.iter().all(u8::is_ascii_whitespace) {
            None
        } else {
            let Some(parsed_addrs) = parse_addresses_json(body) else {
                return json_error(StatusCode::BAD_REQUEST, "invalid_json");
            };
            let Some(addrs) = validate_socket_addr_strings(&parsed_addrs) else {
                return json_error(StatusCode::BAD_REQUEST, "invalid_addresses");
            };
            Some(addrs)
        };
        let ttl = self.plan.session_ttl_secs();
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_stale_sessions(&mut guard, now);
        let Some(sess) = guard.get_mut(realm_id) else {
            return json_error(StatusCode::NOT_FOUND, "realm_not_found");
        };
        if !ct_eq_str(&sess.session_id, token) {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        if let Some(addrs) = new_addrs {
            sess.addresses = addrs;
        }
        if let Some(pg) = sess.policy_guard.as_ref() {
            pg.touch_activity();
        }
        sess.expires_at = now + Duration::from_secs(ttl);
        if let Some(sse_tx) = &sess.sse_tx {
            let frame = format!("event: heartbeat_ack\ndata: {{\"ttl\":{ttl}}}\n\n");
            let _ = sse_tx.try_send(frame);
        }
        json_status(StatusCode::OK, &serde_json::json!({ "ttl": ttl }))
    }

    fn handle_events_open(&self, realm_id: &str, token: &str) -> HttpOutcome {
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_stale_sessions(&mut guard, now);
        let Some(sess) = guard.get_mut(realm_id) else {
            return json_error(StatusCode::NOT_FOUND, "realm_not_found");
        };
        if !ct_eq_str(&sess.session_id, token) {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let (tx, rx) = mpsc::channel(64);
        sess.sse_tx = Some(tx);
        HttpOutcome::Sse {
            realm_id: sess.realm_id.clone(),
            rx,
            session_cancel: sess.cancel.clone(),
            expires_at: sess.expires_at,
        }
    }

    async fn handle_connect(
        &self,
        realm_id: &str,
        token: &str,
        body: &[u8],
        client_ip: Option<IpAddr>,
        services: &SniRouterServices,
        conn_stop: &CancellationToken,
    ) -> HttpOutcome {
        let user = match self.runtime.verify_bearer_token(token) {
            HysteriaRealmAuthOutcome::Authenticated(u) => u,
            HysteriaRealmAuthOutcome::RejectedAccount => {
                return json_error(StatusCode::FORBIDDEN, "forbidden");
            }
            HysteriaRealmAuthOutcome::InvalidCredential => {
                return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
            }
        };
        let policy_guard = match self.admit_realm_user_policy(&user, client_ip, services) {
            Ok(g) => g,
            Err(outcome) => return outcome,
        };
        drop(policy_guard);

        let Some((parsed_addresses, parsed_nonce, parsed_obfs)) = parse_connect_json(body) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_json");
        };
        let Some(client_addrs) = validate_socket_addr_strings(&parsed_addresses) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_addresses");
        };
        if decode_hex_exact::<16>(&parsed_nonce).is_none()
            || decode_hex_exact::<32>(&parsed_obfs).is_none()
        {
            return json_error(StatusCode::BAD_REQUEST, "invalid_punch_metadata");
        }

        let (wait_rx, fallback_addrs, session_cancel) = {
            let now = Instant::now();
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|_, s| s.expires_at > now);
            let Some(sess) = guard.get_mut(realm_id) else {
                return json_error(StatusCode::NOT_FOUND, "realm_not_found");
            };
            if sess.pending.len() >= self.plan.max_pending_attempts_per_realm()
                || sess.pending.contains_key(&parsed_nonce)
            {
                return json_error(StatusCode::SERVICE_UNAVAILABLE, "rate_limited");
            }
            let Some(sse_tx) = sess.sse_tx.clone() else {
                return json_error(StatusCode::SERVICE_UNAVAILABLE, "realm_unavailable");
            };
            let Ok(punch_json) = serde_json::to_string(&serde_json::json!({
                "addresses": &client_addrs,
                "nonce": &parsed_nonce,
                "obfs": &parsed_obfs,
            })) else {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let sse_frame = format!("event: punch\ndata: {punch_json}\n\n");
            if sse_tx.try_send(sse_frame).is_err() {
                return json_error(StatusCode::SERVICE_UNAVAILABLE, "realm_unavailable");
            }
            let (tx, rx) = oneshot::channel();
            sess.pending.insert(parsed_nonce.clone(), PendingAttempt { tx });
            (rx, sess.addresses.clone(), sess.cancel.clone())
        };

        let server_addrs = tokio::select! {
            biased;
            () = conn_stop.cancelled() => {
                self.remove_pending_attempt(realm_id, &parsed_nonce);
                return json_error(StatusCode::SERVICE_UNAVAILABLE, "cancelled");
            }
            () = session_cancel.cancelled() => {
                self.remove_pending_attempt(realm_id, &parsed_nonce);
                return json_error(StatusCode::NOT_FOUND, "realm_not_found");
            }
            res = tokio::time::timeout(RENDEZVOUS_WAIT_TIMEOUT, wait_rx) => {
                if let Ok(Ok(fresh)) = res {
                    fresh
                } else {
                    self.remove_pending_attempt(realm_id, &parsed_nonce);
                    fallback_addrs
                }
            }
        };

        json_status(
            StatusCode::OK,
            &serde_json::json!({
                "addresses": &server_addrs,
                "nonce": &parsed_nonce,
                "obfs": &parsed_obfs,
            }),
        )
    }

    fn handle_connect_reply(
        &self,
        realm_id: &str,
        token: &str,
        nonce: &str,
        body: &[u8],
    ) -> HttpOutcome {
        if decode_hex_exact::<16>(nonce).is_none() {
            return json_error(StatusCode::BAD_REQUEST, "invalid_nonce");
        }
        let Some(parsed_addrs) = parse_addresses_json(body) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_json");
        };
        let Some(addrs) = validate_socket_addr_strings(&parsed_addrs) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_addresses");
        };
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_stale_sessions(&mut guard, now);
        let Some(sess) = guard.get_mut(realm_id) else {
            return json_error(StatusCode::NOT_FOUND, "realm_not_found");
        };
        if !ct_eq_str(&sess.session_id, token) {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let Some(attempt) = sess.pending.remove(nonce) else {
            return json_error(StatusCode::NOT_FOUND, "attempt_not_found");
        };
        sess.addresses.clone_from(&addrs);
        let _ = attempt.tx.send(addrs);
        HttpOutcome::NoContent
    }

    fn remove_pending_attempt(&self, realm_id: &str, nonce: &str) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sess) = guard.get_mut(realm_id) {
            sess.pending.remove(nonce);
        }
    }

    fn clear_sse_if_expired(&self, realm_id: &str) -> Option<Instant> {
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_stale_sessions(&mut guard, now);
        guard.get(realm_id).map(|s| s.expires_at)
    }
}

struct RealmHttpRequest<'a> {
    method: &'a Method,
    raw_path: &'a str,
    headers: &'a HeaderMap,
    body: &'a [u8],
}

enum HttpOutcome {
    Json { status: StatusCode, body: Vec<u8> },
    NoContent,
    Sse {
        realm_id: String,
        rx: mpsc::Receiver<String>,
        session_cancel: CancellationToken,
        expires_at: Instant,
    },
}

struct RealmSseStreamState {
    realm_id: String,
    rx: mpsc::Receiver<String>,
    session_cancel: CancellationToken,
    expires_at: Instant,
}

fn json_error(status: StatusCode, error: &str) -> HttpOutcome {
    json_status(status, &serde_json::json!({ "error": error }))
}

fn json_status(status: StatusCode, val: &serde_json::Value) -> HttpOutcome {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    HttpOutcome::Json { status, body }
}

enum RealmRoute<'a> {
    Root { realm_id: &'a str },
    Heartbeat { realm_id: &'a str },
    Events { realm_id: &'a str },
    Connect { realm_id: &'a str },
    ConnectReply { realm_id: &'a str, nonce: &'a str },
}

fn parse_realm_route(path: &str) -> Option<RealmRoute<'_>> {
    // Allow optional base path before `/v1/` if present, matching exact `/v1/{id}` suffix tree.
    let (_, rest) = path.split_once("/v1/")?;
    let mut segs = rest.split('/');
    let realm_id = segs.next().filter(|s| !s.is_empty())?;
    match (segs.next(), segs.next(), segs.next()) {
        (None, _, _) | (Some(""), None, _) => Some(RealmRoute::Root { realm_id }),
        (Some("heartbeat"), None, _) => Some(RealmRoute::Heartbeat { realm_id }),
        (Some("events"), None, _) => Some(RealmRoute::Events { realm_id }),
        (Some("connect"), None, _) => Some(RealmRoute::Connect { realm_id }),
        (Some("connects"), Some(nonce), None) if !nonce.is_empty() => {
            Some(RealmRoute::ConnectReply { realm_id, nonce })
        }
        _ => None,
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let mut parts = raw.splitn(2, ' ');
    let scheme = parts.next()?;
    let tok = parts.next()?.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !tok.is_empty()).then_some(tok)
}

fn validate_socket_addr_strings(raw: &[String]) -> Option<Vec<String>> {
    if raw.is_empty() || raw.len() > MAX_REALM_ADDRESSES {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let addr: SocketAddr = entry.trim().parse().ok()?;
        if addr.port() == 0 {
            return None;
        }
        out.push(addr.to_string());
    }
    Some(out)
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Prepared `protocol: "hysteriaRealm"` inbound coordinator configuration and runtime.
pub struct PreparedHysteriaRealmInbound {
    pub tag: Box<str>,
    pub plan: NativeHysteriaRealmInboundPlan,
    pub runtime: HysteriaRealmInboundRuntime,
    pub tls: Option<PreparedServerTls>,
    pub coordinator: Arc<RealmCoordinatorState>,
}

impl PreparedHysteriaRealmInbound {
    /// Prepares a `hysteriaRealm` inbound coordinator runtime and optional TLS listener state.
    ///
    /// # Errors
    /// Returns an error if the inbound handler is not a `hysteriaRealm` plan or TLS setup fails.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let Some(plan) = handler.hysteria_realm().cloned() else {
            return Err("expected validated hysteriaRealm inbound plan");
        };
        let tls = match plan.tls() {
            Some(tls_plan) => Some(
                prepared_server_with_admission(tls_plan)
                    .map_err(|_| "hysteriaRealm TLS configuration failed")?,
            ),
            None => None,
        };
        let tag: Box<str> = handler.tag().into();
        let runtime =
            HysteriaRealmInboundRuntime::from_plan(&plan).with_clock(Arc::clone(ntp_clock));
        let coordinator = RealmCoordinatorState::new(tag.clone(), plan.clone(), &runtime);
        Ok(Self {
            tag,
            plan,
            runtime,
            tls,
            coordinator,
        })
    }
}

/// Validates the negotiated TLS ALPN for `hysteriaRealm` against the configured ALPN list,
/// returning `Ok(true)` for HTTP/2, `Ok(false)` for HTTP/1.1, or `Err` when the negotiated
/// protocol is incompatible (including missing/non-`"h2"` ALPN when configured for `"h2"` only).
pub(crate) fn validate_hysteria_realm_tls_alpn(
    configured_alpn: &[Box<str>],
    negotiated: Option<&[u8]>,
) -> Result<bool, &'static str> {
    let allow_h2 = configured_alpn.iter().any(|t| t.as_ref() == "h2");
    let allow_h1 = configured_alpn.iter().any(|t| t.as_ref() == "http/1.1");
    match negotiated {
        Some(b"h2") if allow_h2 => Ok(true),
        Some(b"http/1.1" | b"") | None if allow_h1 => Ok(false),
        _ if allow_h2 && !allow_h1 => Err("hysteriaRealm TLS requires ALPN \"h2\""),
        _ => Err("incompatible ALPN negotiated on hysteriaRealm TLS inbound"),
    }
}

struct RealmTlsHandshakeContext<'a> {
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    realm_peer: RealmPeerOrigin,
    prepared: &'a PreparedHysteriaRealmInbound,
    services: &'a SniRouterServices,
    hs_deadline: Instant,
    cancellation: &'a CancellationToken,
}

fn realm_tls_local_ip(endpoint: &crate::proxy_protocol::InboundEndpointContext) -> IpAddr {
    endpoint.socket_local().ip()
}

async fn serve_hysteria_realm_tls<O: AsyncSocksSessionObserver + ?Sized>(
    socket: crate::listener_socket::InboundStreamIo,
    wire_buf: Vec<u8>,
    tls: &PreparedServerTls,
    ctx: RealmTlsHandshakeContext<'_>,
    handshake_guard: HandshakeDropGuard<'_, O>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let verified_ip = ctx.endpoint.verified_client_ip();
    let socket_local = ctx.endpoint.socket_local();
    let tls_local_ip = Some(realm_tls_local_ip(&ctx.endpoint));
    let tls_endpoint = tls.endpoint();
    let prefixed = PrefixedIo {
        io: socket,
        prefix: Bytes::from(wire_buf),
    };
    let hs = tokio::select! {
        biased;
        () = ctx.cancellation.cancelled() => {
            drop(handshake_guard);
            return Ok(AsyncRawSocksSessionTermination::Cancelled);
        }
        () = tokio::time::sleep_until(ctx.hs_deadline.into()) => {
            drop(handshake_guard);
            return Err(SocksSessionError::Handshake(SocksHandshakeIoError::Read {
                kind: io::ErrorKind::TimedOut,
            })
            .into());
        }
        res = accept_server_tls_async(
            prefixed,
            &tls_endpoint,
            verified_ip,
            tls_local_ip,
            Some(socket_local),
        ) => res,
    };
    let tls_stream = match hs {
        Ok(AcceptServerTlsOutcome::Established(s)) => s,
        Ok(AcceptServerTlsOutcome::AcmeChallengeServed) => {
            drop(handshake_guard);
            return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
        }
        Err(err) => {
            drop(handshake_guard);
            return Err(SocksSessionError::Handshake(SocksHandshakeIoError::Read {
                kind: err.kind(),
            })
            .into());
        }
    };
    let Ok(mtls_admission) = tls.client_admission(tls_stream.peer_certificates()) else {
        drop(handshake_guard);
        return Err(SocksSessionError::Handshake(SocksHandshakeIoError::Read {
            kind: io::ErrorKind::PermissionDenied,
        })
        .into());
    };
    let configured_alpn = ctx
        .prepared
        .plan
        .tls()
        .map_or(&[][..], weneed_config_adapter::RawTlsServerPlan::alpn);
    let Ok(is_h2) =
        validate_hysteria_realm_tls_alpn(configured_alpn, tls_stream.negotiated_server_alpn())
    else {
        drop(handshake_guard);
        return Err(SocksSessionError::Handshake(SocksHandshakeIoError::Read {
            kind: io::ErrorKind::InvalidData,
        })
        .into());
    };
    let (mtls_cancel, _mtls_guard) =
        crate::tls_client_auth::bind_mtls_cancellation(ctx.cancellation, &mtls_admission);
    drop(handshake_guard);
    serve_realm_http_stream(
        tls_stream,
        Vec::new(),
        is_h2,
        ctx.realm_peer,
        Arc::clone(&ctx.prepared.coordinator),
        Arc::new(clone_services_for_realm(ctx.services)),
        mtls_cancel,
    )
    .await;
    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
}

/// Serves one accepted TCP (`TcpStream`) connection routed directly or via `sniRouter`.
///
/// # Errors
/// Returns an error if the TLS handshake, mTLS admission, or ALPN validation fails.
#[allow(
    clippy::too_many_arguments,
    reason = "public sniRouter inbound dispatch signature requires full session context parameters"
)]
pub async fn serve_hysteria_realm_tcp<O: AsyncSocksSessionObserver + ?Sized>(
    socket: crate::listener_socket::InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    prepared: &PreparedHysteriaRealmInbound,
    services: &SniRouterServices,
    admitted_at: Instant,
    _policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    _report: &mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'_, O>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let _ = observer;
    if cancellation.is_cancelled() {
        drop(handshake_guard);
        return Ok(AsyncRawSocksSessionTermination::Cancelled);
    }
    let realm_peer = match endpoint.provenance {
        crate::proxy_protocol::ClientProvenance::Direct(a)
        | crate::proxy_protocol::ClientProvenance::ProxyAsserted { src: a, .. } => {
            RealmPeerOrigin::Tcp(a)
        }
        #[cfg(unix)]
        crate::proxy_protocol::ClientProvenance::UnixLocal { verified_fs: true } => {
            RealmPeerOrigin::Unix
        }
        #[cfg(unix)]
        crate::proxy_protocol::ClientProvenance::UnixLocal { verified_fs: false } => {
            RealmPeerOrigin::Unverified
        }
        #[cfg(not(unix))]
        crate::proxy_protocol::ClientProvenance::UnixLocal { .. } => RealmPeerOrigin::Unverified,
        crate::proxy_protocol::ClientProvenance::UnverifiedProxy => RealmPeerOrigin::Unverified,
    };
    let hs_timeout = resolve_hysteria_realm_handshake_timeout(prepared, services);
    let hs_deadline = admitted_at + hs_timeout;

    if let Some(tls) = prepared.tls.as_ref() {
        return serve_hysteria_realm_tls(
            socket,
            wire_buf,
            tls,
            RealmTlsHandshakeContext {
                endpoint,
                realm_peer,
                prepared,
                services,
                hs_deadline,
                cancellation,
            },
            handshake_guard,
        )
        .await;
    }

    let mut prefixed = PrefixedIo {
        io: socket,
        prefix: Bytes::from(wire_buf),
    };
    let Ok((is_h2c, leftover)) = sniff_h2c_preface(&mut prefixed, hs_deadline, cancellation).await
    else {
        drop(handshake_guard);
        return Ok(AsyncRawSocksSessionTermination::AddressRejected);
    };
    drop(handshake_guard);
    let io = PrefixedIo {
        io: prefixed.io,
        prefix: Bytes::from(leftover),
    };
    serve_realm_http_stream(
        io,
        Vec::new(),
        is_h2c,
        realm_peer,
        Arc::clone(&prepared.coordinator),
        Arc::new(clone_services_for_realm(services)),
        cancellation.clone(),
    )
    .await;
    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
}

fn resolve_hysteria_realm_handshake_timeout_from_parts(
    security_timeout_secs: Option<u64>,
    inherited_timeout: Option<Duration>,
) -> Duration {
    security_timeout_secs
        .map(Duration::from_secs)
        .or(inherited_timeout)
        .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT)
}

fn resolve_hysteria_realm_handshake_timeout(
    prepared: &PreparedHysteriaRealmInbound,
    services: &SniRouterServices,
) -> Duration {
    resolve_hysteria_realm_handshake_timeout_from_parts(
        prepared.plan.handshake_timeout_secs(),
        services
            .tcp_dispatcher
            .inbound_handshake_timeout(Some(&prepared.tag)),
    )
}

fn clone_services_for_realm(services: &SniRouterServices) -> SniRouterServices {
    SniRouterServices {
        config: Arc::clone(&services.config),
        platform: services.platform.clone(),
        resolution_backend: services.resolution_backend.clone(),
        selector: Arc::clone(&services.selector),
        log_runtime: Arc::clone(&services.log_runtime),
        slots: Arc::clone(&services.slots),
        dns_slots: Arc::clone(&services.dns_slots),
        portal_registry: Arc::clone(&services.portal_registry),
        #[cfg(feature = "tun-tcp")]
        udp_dispatcher: services.udp_dispatcher.clone(),
        tcp_dispatcher: Arc::clone(&services.tcp_dispatcher),
        registry: Arc::clone(&services.registry),
        stats: Arc::clone(&services.stats),
        outbound_tags: Arc::clone(&services.outbound_tags),
        establishment_timeout: services.establishment_timeout,
        max_streams_per_connection: services.max_streams_per_connection,
        xudp_global: Arc::clone(&services.xudp_global),
        resource_budgets: Arc::clone(&services.resource_budgets),
        inbound_budgets: Arc::clone(&services.inbound_budgets),
    }
}

async fn sniff_h2c_preface<IO: AsyncRead + Unpin>(
    io: &mut PrefixedIo<IO>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(bool, Vec<u8>)> {
    let mut buf = Vec::with_capacity(64);
    while buf.len() < H2_PREFACE.len() {
        let mut tmp = [0u8; 64];
        let n = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
            res = io.read(&mut tmp) => res?,
        };
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let slice = tmp.get(..n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "h2c sniff read exceeded buffer")
        })?;
        buf.extend_from_slice(slice);
        let cmp_len = buf.len().min(H2_PREFACE.len());
        if buf.get(..cmp_len) != H2_PREFACE.get(..cmp_len) {
            return Ok((false, buf));
        }
    }
    Ok((true, buf))
}

async fn serve_realm_http_stream<IO>(
    io: IO,
    prebuf: Vec<u8>,
    is_h2: bool,
    peer: RealmPeerOrigin,
    coordinator: Arc<RealmCoordinatorState>,
    services: Arc<SniRouterServices>,
    stop: CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if is_h2 {
        serve_h2_realm(io, peer, coordinator, services, stop).await;
    } else {
        serve_h1_realm(io, prebuf, peer, coordinator, services, stop).await;
    }
}

async fn serve_h2_realm<IO>(
    io: IO,
    peer: RealmPeerOrigin,
    coordinator: Arc<RealmCoordinatorState>,
    services: Arc<SniRouterServices>,
    stop: CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(mut conn) = h2::server::handshake(io).await else {
        return;
    };
    let mut req_tasks = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => {
                conn.graceful_shutdown();
                break;
            }
            next = conn.accept() => next,
        };
        let Some(Ok((req, respond))) = accepted else {
            break;
        };
        let coord_c = Arc::clone(&coordinator);
        let svc_c = Arc::clone(&services);
        let stop_c = stop.clone();
        req_tasks.spawn(async move {
            handle_h2_stream(req, respond, peer, coord_c, svc_c, stop_c).await;
        });
        while req_tasks.try_join_next().is_some() {}
    }
    req_tasks.abort_all();
    while req_tasks.join_next().await.is_some() {}
}

async fn stream_h2_sse(
    mut respond: h2::server::SendResponse<Bytes>,
    coordinator: &RealmCoordinatorState,
    mut sse: RealmSseStreamState,
    stop: &CancellationToken,
) {
    // H2 forbids `Connection` header; omit it strictly!
    let Ok(resp) = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(())
    else {
        return;
    };
    let Ok(mut send) = respond.send_response(resp, false) else {
        return;
    };
    let mut cur_expiry = sse.expires_at;
    loop {
        if Instant::now() >= cur_expiry {
            if let Some(refreshed) = coordinator.clear_sse_if_expired(&sse.realm_id)
                && refreshed > Instant::now()
            {
                cur_expiry = refreshed;
            } else {
                break;
            }
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = sse.session_cancel.cancelled() => break,
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => break,
            () = tokio::time::sleep_until(cur_expiry.into()) => {
                if let Some(refreshed) = coordinator.clear_sse_if_expired(&sse.realm_id)
                    && refreshed > Instant::now()
                {
                    cur_expiry = refreshed;
                } else {
                    break;
                }
            }
            msg = sse.rx.recv() => {
                let Some(frame) = msg else { break };
                if send.send_data(Bytes::from(frame), false).is_err() {
                    break;
                }
            }
        }
    }
    let _ = send.send_data(Bytes::new(), true);
}

async fn handle_h2_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer: RealmPeerOrigin,
    coordinator: Arc<RealmCoordinatorState>,
    services: Arc<SniRouterServices>,
    stop: CancellationToken,
) {
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();
    let headers = req.headers().clone();
    let mut recv = req.into_body();
    let mut body = Vec::new();
    while let Some(chunk_res) = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        c = recv.data() => c,
    } {
        let Ok(chunk) = chunk_res else { return };
        if body
            .len()
            .checked_add(chunk.len())
            .is_none_or(|total| total > MAX_REQ_BODY_BYTES)
        {
            if let Ok(resp) = Response::builder()
                .status(StatusCode::PAYLOAD_TOO_LARGE)
                .body(())
            {
                let _ = respond.send_response(resp, true);
            }
            return;
        }
        let len = chunk.len();
        body.extend_from_slice(&chunk);
        let _ = recv.flow_control().release_capacity(len);
    }

    let http_req = RealmHttpRequest {
        method: &method,
        raw_path: &path,
        headers: &headers,
        body: &body,
    };
    let outcome = coordinator
        .handle_http_request(&http_req, peer, &services, &stop)
        .await;
    match outcome {
        HttpOutcome::NoContent => {
            if let Ok(resp) = Response::builder().status(StatusCode::NO_CONTENT).body(()) {
                let _ = respond.send_response(resp, true);
            }
        }
        HttpOutcome::Json { status, body } => {
            if let Ok(resp) = Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(())
            {
                if body.is_empty() {
                    let _ = respond.send_response(resp, true);
                } else if let Ok(mut send) = respond.send_response(resp, false) {
                    let _ = send.send_data(Bytes::from(body), true);
                }
            }
        }
        HttpOutcome::Sse {
            realm_id,
            rx,
            session_cancel,
            expires_at,
        } => {
            stream_h2_sse(
                respond,
                &coordinator,
                RealmSseStreamState {
                    realm_id,
                    rx,
                    session_cancel,
                    expires_at,
                },
                &stop,
            )
            .await;
        }
    }
}

async fn stream_h1_sse<IO>(
    io: &mut IO,
    coordinator: &RealmCoordinatorState,
    mut sse: RealmSseStreamState,
    stop: &CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let head = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/event-stream\r\n",
        "Cache-Control: no-cache\r\n",
        "Connection: keep-alive\r\n\r\n",
    );
    if io.write_all(head.as_bytes()).await.is_err() || io.flush().await.is_err() {
        return;
    }
    let mut cur_expiry = sse.expires_at;
    let mut eof_probe = [0u8; 64];
    loop {
        if Instant::now() >= cur_expiry {
            if let Some(refreshed) = coordinator.clear_sse_if_expired(&sse.realm_id)
                && refreshed > Instant::now()
            {
                cur_expiry = refreshed;
            } else {
                return;
            }
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = sse.session_cancel.cancelled() => return,
            () = tokio::time::sleep_until(cur_expiry.into()) => {
                if let Some(refreshed) = coordinator.clear_sse_if_expired(&sse.realm_id)
                    && refreshed > Instant::now()
                {
                    cur_expiry = refreshed;
                } else {
                    return;
                }
            }
            read_res = io.read(&mut eof_probe) => {
                match read_res {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
            msg = sse.rx.recv() => {
                let Some(frame) = msg else { return };
                if io.write_all(frame.as_bytes()).await.is_err() || io.flush().await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn serve_h1_realm<IO>(
    mut io: IO,
    mut prebuf: Vec<u8>,
    peer: RealmPeerOrigin,
    coordinator: Arc<RealmCoordinatorState>,
    services: Arc<SniRouterServices>,
    stop: CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let Ok(Some(parsed)) = read_h1_request(&mut io, &mut prebuf, &stop).await else {
            return;
        };
        let keep_alive = parsed.keep_alive;
        let http_req = RealmHttpRequest {
            method: &parsed.method,
            raw_path: &parsed.path,
            headers: &parsed.headers,
            body: &parsed.body,
        };
        let outcome = coordinator
            .handle_http_request(&http_req, peer, &services, &stop)
            .await;
        match outcome {
            HttpOutcome::NoContent => {
                let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
                let head = format!(
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                );
                if io.write_all(head.as_bytes()).await.is_err() || io.flush().await.is_err() {
                    return;
                }
                if !keep_alive {
                    return;
                }
            }
            HttpOutcome::Json { status, body } => {
                let reason = status.canonical_reason().unwrap_or("OK");
                let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
                let head = format!(
                    "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
                    status.as_u16(),
                    body.len()
                );
                if io.write_all(head.as_bytes()).await.is_err()
                    || (!body.is_empty() && io.write_all(&body).await.is_err())
                    || io.flush().await.is_err()
                {
                    return;
                }
                if !keep_alive {
                    return;
                }
            }
            HttpOutcome::Sse {
                realm_id,
                rx,
                session_cancel,
                expires_at,
            } => {
                stream_h1_sse(
                    &mut io,
                    &coordinator,
                    RealmSseStreamState {
                        realm_id,
                        rx,
                        session_cancel,
                        expires_at,
                    },
                    &stop,
                )
                .await;
                return;
            }
        }
    }
}

struct ParsedH1Request {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
    keep_alive: bool,
}

fn parse_h1_request_head(head_bytes: &[u8]) -> io::Result<(Method, String, bool, HeaderMap)> {
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP header"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty request line"))?;
    let mut parts = req_line.split(' ');
    let method_str = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?;
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing target"))?;
    let version = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP version"))?;
    let method = Method::from_bytes(method_str.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid method"))?;
    let is_http11 = version == "HTTP/1.1";

    let mut headers = HeaderMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && let (Ok(name), Ok(val)) = (
                http::HeaderName::from_bytes(k.trim().as_bytes()),
                HeaderValue::from_bytes(v.trim().as_bytes()),
            )
        {
            headers.append(name, val);
        }
    }
    Ok((method, target.to_owned(), is_http11, headers))
}

async fn read_h1_request<IO: AsyncRead + Unpin>(
    io: &mut IO,
    prebuf: &mut Vec<u8>,
    stop: &CancellationToken,
) -> io::Result<Option<ParsedH1Request>> {
    let head_end = loop {
        if let Some(pos) = prebuf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if prebuf.len() >= MAX_HTTP_HEAD_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "request header too large"));
        }
        let mut chunk = [0u8; 4096];
        let n = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(None),
            res = io.read(&mut chunk) => res?,
        };
        if n == 0 {
            if prebuf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let slice = chunk.get(..n).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "HTTP header read exceeded buffer")
        })?;
        prebuf.extend_from_slice(slice);
    };

    let head_bytes = prebuf.get(..head_end).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "truncated HTTP request header")
    })?;
    let (method, target_owned, is_http11, headers) = parse_h1_request_head(head_bytes)?;
    prebuf.drain(..head_end + 4);

    let keep_alive = headers
        .get(http::header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map_or(is_http11, |v| {
            let lower = v.to_ascii_lowercase();
            if lower.contains("close") {
                false
            } else if lower.contains("keep-alive") {
                true
            } else {
                is_http11
            }
        });

    let body = if headers
        .get(http::header::TRANSFER_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_h1_chunked_body(io, prebuf, stop).await?
    } else if let Some(cl) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        if cl > MAX_REQ_BODY_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "request body too large"));
        }
        while prebuf.len() < cl {
            let mut chunk = [0u8; 4096];
            let n = tokio::select! {
                biased;
                () = stop.cancelled() => return Ok(None),
                res = io.read(&mut chunk) => res?,
            };
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let slice = chunk.get(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "HTTP body read exceeded buffer")
            })?;
            prebuf.extend_from_slice(slice);
        }
        prebuf.drain(..cl).collect()
    } else {
        Vec::new()
    };

    Ok(Some(ParsedH1Request {
        method,
        path: target_owned,
        headers,
        body,
        keep_alive,
    }))
}

async fn read_h1_chunked_body<IO: AsyncRead + Unpin>(
    io: &mut IO,
    prebuf: &mut Vec<u8>,
    stop: &CancellationToken,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let pos = loop {
            if let Some(p) = prebuf.windows(2).position(|w| w == b"\r\n") {
                break p;
            }
            let mut chunk = [0u8; 1024];
            let n = tokio::select! {
                biased;
                () = stop.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
                res = io.read(&mut chunk) => res?,
            };
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let slice = chunk.get(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "chunked read exceeded buffer")
            })?;
            prebuf.extend_from_slice(slice);
        };
        let line_bytes = prebuf.get(..pos).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated chunk size header")
        })?;
        let line = String::from_utf8_lossy(line_bytes).into_owned();
        prebuf.drain(..pos + 2);
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        if size == 0 {
            if prebuf.starts_with(b"\r\n") {
                prebuf.drain(..2);
            }
            return Ok(out);
        }
        if out
            .len()
            .checked_add(size)
            .is_none_or(|total| total > MAX_REQ_BODY_BYTES)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunked body too large"));
        }
        let needed = size
            .checked_add(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;
        while prebuf.len() < needed {
            let mut chunk = [0u8; 4096];
            let n = tokio::select! {
                biased;
                () = stop.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
                res = io.read(&mut chunk) => res?,
            };
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let slice = chunk.get(..n).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "chunked read exceeded buffer")
            })?;
            prebuf.extend_from_slice(slice);
        }
        let chunk_bytes = prebuf.get(..size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "truncated chunk payload")
        })?;
        out.extend_from_slice(chunk_bytes);
        prebuf.drain(..needed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::parse_native_config_json;

    #[test]
    fn route_parser_and_address_validation() {
        assert!(matches!(
            parse_realm_route("/v1/node_1"),
            Some(RealmRoute::Root { realm_id: "node_1" })
        ));
        assert!(matches!(
            parse_realm_route("/relay/v1/node_1/connects/00112233445566778899aabbccddeeff"),
            Some(RealmRoute::ConnectReply {
                realm_id: "node_1",
                nonce: "00112233445566778899aabbccddeeff"
            })
        ));
        assert!(validate_socket_addr_strings(&["127.0.0.1:443".into()]).is_some());
        assert!(validate_socket_addr_strings(&["127.0.0.1:0".into()]).is_none());
    }

    #[tokio::test]
    async fn coordinator_registration_sse_punch_limit_and_kick() {
        let cfg_json = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "realm-in",
                "protocol": "hysteriaRealm",
                "listen": {"address": "127.0.0.1", "port": 24555},
                "security": {"type": "none"},
                "settings": {
                    "users": [{"name": "u1", "token": "tok-1", "maxRealms": 1}],
                    "sessionTtlSecs": 60,
                    "maxPendingAttemptsPerRealm": 4
                }
            }]
        });
        let config = parse_native_config_json(&cfg_json.to_string()).unwrap();
        let clock = Arc::new(NtpClock::default());
        let prep = PreparedHysteriaRealmInbound::prepare(&config.inbounds()[0], &clock).unwrap();

        let body_reg = serde_json::to_vec(&serde_json::json!({
            "addresses": ["127.0.0.1:25001"],
        }))
        .unwrap();
        let services_noop_peer = SocketAddr::from(([127, 0, 0, 1], 39999));

        // Direct test on state machine methods (without full SniRouterServices needed for /heartbeat,/events,/connects).
        // Verify runtime account limit and kick on CoordinatorState directly:
        let reg_outcome = prep.coordinator.handle_register_for_test("r1", "tok-1", &body_reg, services_noop_peer.ip());
        let HttpOutcome::Json { status, body } = reg_outcome else {
            panic!("expected register JSON");
        };
        assert_eq!(status, StatusCode::OK);
        let reg_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let sid = reg_json["session_id"].as_str().unwrap().to_owned();

        // maxRealms = 1 => second realm hits 429 realm_limit_reached!
        let second = prep
            .coordinator
            .handle_register_for_test("r2", "tok-1", &body_reg, services_noop_peer.ip());
        let HttpOutcome::Json { status: s2, body: b2 } = second else {
            panic!("expected 429");
        };
        assert_eq!(s2, StatusCode::TOO_MANY_REQUESTS);
        assert!(std::str::from_utf8(&b2).unwrap().contains("realm_limit_reached"));

        // Open SSE stream
        let HttpOutcome::Sse {
            mut rx,
            session_cancel,
            ..
        } = prep.coordinator.handle_events_open("r1", &sid)
        else {
            panic!("expected SSE outcome");
        };
        // Heartbeat pushes heartbeat_ack on SSE
        let HttpOutcome::Json { status: hs, .. } =
            prep.coordinator.handle_heartbeat("r1", &sid, b"")
        else {
            panic!("expected heartbeat ok");
        };
        assert_eq!(hs, StatusCode::OK);
        let ack = rx.recv().await.unwrap();
        assert!(ack.contains("event: heartbeat_ack"));

        // Kick user revokes session and cancels SSE immediately!
        let kicked = prep.runtime.kick_account("u1");
        assert_eq!(kicked, 1);
        assert!(session_cancel.is_cancelled());
    }

    #[test]
    fn trusted_xff_right_to_left_and_fail_closed_decoupling() {
        let cfg_json = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "ipLimit": {"maxIps": 1}
                }
            },
            "inbound": [{
                "tag": "realm-in",
                "protocol": "hysteriaRealm",
                "listen": {"address": "127.0.0.1", "port": 24556},
                "security": {"type": "none"},
                "settings": {
                    "users": [{"name": "u1", "token": "tok-1"}],
                    "trustedXForwardedFor": ["10.0.0.0/8", "127.0.0.1", "unix"]
                }
            }]
        });
        let config = parse_native_config_json(&cfg_json.to_string()).unwrap();
        let clock = Arc::new(NtpClock::default());
        let prep = PreparedHysteriaRealmInbound::prepare(&config.inbounds()[0], &clock).unwrap();
        let trusted_peer = RealmPeerOrigin::Tcp("127.0.0.1:41000".parse().unwrap());
        let untrusted_peer = RealmPeerOrigin::Tcp("198.51.100.77:41000".parse().unwrap());

        // Right-to-left peeling skips right-hand trusted hops and stops at first untrusted hop.
        let mut hdrs = HeaderMap::new();
        hdrs.append(
            "x-forwarded-for",
            HeaderValue::from_static("8.8.8.8, 203.0.113.9, 10.1.2.3"),
        );
        hdrs.append("x-forwarded-for", HeaderValue::from_static("10.9.9.9, 127.0.0.1"));
        #[cfg(unix)]
        let resolved = prep.coordinator.effective_client_ip(trusted_peer, &hdrs, None);
        #[cfg(not(unix))]
        let resolved = prep.coordinator.effective_client_ip(trusted_peer, &hdrs, None);
        assert_eq!(resolved, Some("203.0.113.9".parse().unwrap()));

        // Untrusted peer cannot spoof XFF.
        #[cfg(unix)]
        let spoof_res = prep.coordinator.effective_client_ip(untrusted_peer, &hdrs, None);
        #[cfg(not(unix))]
        let spoof_res = prep.coordinator.effective_client_ip(untrusted_peer, &hdrs, None);
        assert_eq!(spoof_res, Some("198.51.100.77".parse().unwrap()));

        // Missing XFF / all-trusted hops / malformed token fail closed (`None`, never fallback to 127.0.0.1).
        for bad in [
            None,
            Some("10.0.0.5, 127.0.0.1"),
            Some("203.0.113.5, bad-token, 10.0.0.5"),
        ] {
            let mut h = HeaderMap::new();
            if let Some(val) = bad {
                h.insert("x-forwarded-for", HeaderValue::from_str(val).unwrap());
            }
            #[cfg(unix)]
            let res = prep.coordinator.effective_client_ip(trusted_peer, &h, None);
            #[cfg(not(unix))]
            let res = prep.coordinator.effective_client_ip(trusted_peer, &h, None);
            assert_eq!(res, None, "failed closed expectation for XFF {bad:?}");
        }

        // `ipLimit > 0` MUST deny anonymous/unprovable (`None`) client_ip, while allowing verified IP.
        let enforcer = Arc::new(crate::connection_policy::PolicyEnforcer::new(
            config.connection_policy().clone(),
            Arc::clone(&clock),
        ));
        let ctrl = config.inbounds()[0]
            .hysteria_realm()
            .unwrap()
            .users()
            .first()
            .unwrap()
            .control
            .clone();
        let sess_none = enforcer
            .admit_session("realm-in", None, Some(("u1", &ctrl)), None)
            .unwrap();
        assert!(!check_ip_limit_client_ip(None, Some(&sess_none)));
        let sess_some = enforcer
            .admit_session(
                "realm-in",
                None,
                Some(("u1", &ctrl)),
                Some("203.0.113.9".parse().unwrap()),
            )
            .unwrap();
        assert!(check_ip_limit_client_ip(
            Some("203.0.113.9".parse().unwrap()),
            Some(&sess_some)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_trusted_proxy_acl_tightening_and_runtime_invalidation() {
        use std::os::unix::fs::PermissionsExt as _;

        // Keep Unix socket paths well under macOS's 104-byte SUN_LEN even under long $TMPDIR.
        let base = weneed_platform_net::listener_socket::create_socket_test_dir().unwrap();
        let sock_path = base.join("r.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o666)).unwrap();

        let cfg_json = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "realm-unix",
                "protocol": "hysteriaRealm",
                "listen": {"unixPath": sock_path.to_string_lossy()},
                "security": {"type": "none"},
                "settings": {
                    "users": [{"name": "u1", "token": "tok-1"}],
                    "trustedXForwardedFor": ["unix", "10.0.0.0/8"]
                }
            }]
        });
        let config = parse_native_config_json(&cfg_json.to_string()).unwrap();
        let clock = Arc::new(NtpClock::default());
        let prep = PreparedHysteriaRealmInbound::prepare(&config.inbounds()[0], &clock).unwrap();

        // Startup arming tightens default unix mode to 0600 and succeeds.
        assert!(prep.coordinator.arm_unix_socket_acl(&sock_path, None, true, None));
        let mode_after = std::fs::symlink_metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after, 0o600);

        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.5, 10.0.0.2"));
        assert_eq!(
            prep.coordinator
                .effective_client_ip(RealmPeerOrigin::Unix, &hdrs, None),
            Some("198.51.100.5".parse().unwrap())
        );

        // Relaxing permissions at runtime immediately invalidates Unix trust even for subsequent requests.
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(
            prep.coordinator
                .effective_client_ip(RealmPeerOrigin::Unix, &hdrs, None),
            None
        );

        let sticky_dir = base.join("s");
        std::fs::create_dir_all(&sticky_dir).unwrap();
        std::fs::set_permissions(&sticky_dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let sticky_sock = sticky_dir.join("r.sock");
        let _sticky_listener = std::os::unix::net::UnixListener::bind(&sticky_sock).unwrap();
        assert!(prep.coordinator.arm_unix_socket_acl(&sticky_sock, None, true, None));

        let non_sticky_dir = base.join("ns");
        std::fs::create_dir_all(&non_sticky_dir).unwrap();
        std::fs::set_permissions(&non_sticky_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let non_sticky_sock = non_sticky_dir.join("r.sock");
        let _non_sticky_listener =
            std::os::unix::net::UnixListener::bind(&non_sticky_sock).unwrap();
        assert!(!prep.coordinator.arm_unix_socket_acl(&non_sticky_sock, None, true, None));

        let _ = std::fs::remove_dir_all(&base);
    }

    fn register_and_open_sse_for_test(
        coordinator: &RealmCoordinatorState,
        realm_id: &str,
        body_reg: &[u8],
        ip: IpAddr,
        guard: AdmittedPolicySession,
    ) -> (String, CancellationToken) {
        let HttpOutcome::Json { status, body } =
            coordinator.handle_register_with_policy_for_test(realm_id, "tok-1", body_reg, ip, Some(guard))
        else {
            panic!("expected register JSON");
        };
        assert_eq!(status, StatusCode::OK);
        let sid = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let HttpOutcome::Sse { session_cancel, .. } = coordinator.handle_events_open(realm_id, &sid)
        else {
            panic!("expected SSE");
        };
        (sid, session_cancel)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn policy_eviction_and_expiry_immediately_cancel_realm_session_and_reject_heartbeat_sse() {
        let cfg_json = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "ipLimit": {"maxIps": 1, "action": "evictOldest"}
                }
            },
            "inbound": [{
                "tag": "realm-in",
                "protocol": "hysteriaRealm",
                "listen": {"address": "127.0.0.1", "port": 24557},
                "security": {"type": "none"},
                "settings": {
                    "users": [{"name": "u1", "token": "tok-1", "maxRealms": 4}],
                    "sessionTtlSecs": 60,
                    "maxPendingAttemptsPerRealm": 4
                }
            }]
        });
        let config = parse_native_config_json(&cfg_json.to_string()).unwrap();
        let clock = Arc::new(NtpClock::default());
        let prep = PreparedHysteriaRealmInbound::prepare(&config.inbounds()[0], &clock).unwrap();
        let enforcer = Arc::new(crate::connection_policy::PolicyEnforcer::new(
            config.connection_policy().clone(),
            Arc::clone(&clock),
        ));
        let body_reg = serde_json::to_vec(&serde_json::json!({
            "addresses": ["127.0.0.1:25001"],
        }))
        .unwrap();

        // 1) Eviction via ipLimit (evictOldest): second IP evicts first session immediately.
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        let ctrl_evict = weneed_config_adapter::NativeAccountControl::default();
        let guard1 = enforcer
            .admit_session("realm-in", None, Some(("u1", &ctrl_evict)), Some(ip1))
            .unwrap();
        let (sid1, sse_cancel1) =
            register_and_open_sse_for_test(&prep.coordinator, "r-evict", &body_reg, ip1, guard1);
        assert!(!sse_cancel1.is_cancelled());

        // Admitting ip2 under maxIps=1 + evictOldest evicts guard1 immediately.
        let guard2 = enforcer
            .admit_session("realm-in", None, Some(("u1", &ctrl_evict)), Some(ip2))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), sse_cancel1.cancelled())
            .await
            .expect("policy eviction must cancel SSE session immediately");
        let HttpOutcome::Json { status: hb_status, .. } =
            prep.coordinator.handle_heartbeat("r-evict", &sid1, b"")
        else {
            panic!("expected JSON error on evicted heartbeat");
        };
        assert_eq!(hb_status, StatusCode::NOT_FOUND);
        let HttpOutcome::Json { status: ev_status, .. } =
            prep.coordinator.handle_events_open("r-evict", &sid1)
        else {
            panic!("expected JSON error on evicted events open");
        };
        assert_eq!(ev_status, StatusCode::NOT_FOUND);
        drop(guard2);

        // 2) Account expiry (`expiresAt`) cancels realm session in real time.
        let ctrl_exp = weneed_config_adapter::NativeAccountControl {
            expires_at_unix_ms: Some(clock.now_unix_ms() + 80),
            ..weneed_config_adapter::NativeAccountControl::default()
        };
        let guard_exp = enforcer
            .admit_session("realm-in", None, Some(("u1", &ctrl_exp)), Some(ip1))
            .unwrap();
        let (sid_exp, sse_cancel_exp) =
            register_and_open_sse_for_test(&prep.coordinator, "r-exp", &body_reg, ip1, guard_exp);
        tokio::time::timeout(Duration::from_secs(2), sse_cancel_exp.cancelled())
            .await
            .expect("account expiry must cancel realm SSE session in real time");
        let HttpOutcome::Json { status: hb_exp_status, .. } =
            prep.coordinator.handle_heartbeat("r-exp", &sid_exp, b"")
        else {
            panic!("expected JSON error on expired heartbeat");
        };
        assert_eq!(hb_exp_status, StatusCode::NOT_FOUND);
    }
}

#[cfg(test)]
impl RealmCoordinatorState {
    fn handle_register_for_test(
        &self,
        realm_id: &str,
        token: &str,
        body: &[u8],
        client_ip: IpAddr,
    ) -> HttpOutcome {
        self.handle_register_with_policy_for_test(realm_id, token, body, client_ip, None)
    }

    fn handle_register_with_policy_for_test(
        &self,
        realm_id: &str,
        token: &str,
        body: &[u8],
        client_ip: IpAddr,
        policy_guard: Option<AdmittedPolicySession>,
    ) -> HttpOutcome {
        let HysteriaRealmAuthOutcome::Authenticated(user) = self.runtime.verify_bearer_token(token)
        else {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        let parsed_addrs = parse_addresses_json(body).unwrap();
        let addrs = validate_socket_addr_strings(&parsed_addrs).unwrap();
        let mut sid_raw = [0u8; 16];
        fill_random_bytes(&mut sid_raw);
        let session_id = encode_hex_lower(&sid_raw);
        let ttl = self.plan.session_ttl_secs();
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_stale_sessions(&mut guard, now);
        if user.max_realms > 0 {
            let active_for_user = guard
                .values()
                .filter(|s| s.account_id == user.account_id)
                .count();
            if active_for_user >= user.max_realms as usize {
                return json_error(StatusCode::TOO_MANY_REQUESTS, "realm_limit_reached");
            }
        }
        let _ = client_ip;
        let sess_cancel = CancellationToken::new();
        let account_cancel = user.account_cancel.clone();
        let policy_watch = policy_guard.as_ref().map(AdmittedPolicySession::watch);
        guard.insert(
            realm_id.to_owned(),
            RealmSession {
                realm_id: realm_id.to_owned(),
                session_id: session_id.clone(),
                account_id: user.account_id,
                account_name: user.name,
                addresses: addrs,
                expires_at: now + Duration::from_secs(ttl),
                sse_tx: None,
                pending: HashMap::new(),
                cancel: sess_cancel.clone(),
                account_cancel: account_cancel.clone(),
                policy_guard,
                _stats_guard: None,
            },
        );
        drop(guard);
        spawn_session_revocation_watcher(
            Arc::clone(&self.sessions),
            realm_id.to_owned(),
            session_id.clone(),
            sess_cancel,
            account_cancel,
            policy_watch,
        );
        json_status(
            StatusCode::OK,
            &serde_json::json!({
                "session_id": &session_id,
                "ttl": ttl,
            }),
        )
    }
}

#[cfg(test)]
mod alpn_tests {
    use super::validate_hysteria_realm_tls_alpn;

    #[test]
    fn hysteria_realm_alpn_strictly_asserts_h2_when_h2_only() {
        let h2_only = [Box::<str>::from("h2")];
        // Positive: negotiated "h2" succeeds.
        assert_eq!(validate_hysteria_realm_tls_alpn(&h2_only, Some(b"h2")), Ok(true));
        // Negative: missing ALPN, http/1.1, or foreign ALPN rejected when h2-only.
        assert!(validate_hysteria_realm_tls_alpn(&h2_only, None).is_err());
        assert!(validate_hysteria_realm_tls_alpn(&h2_only, Some(b"http/1.1")).is_err());
        assert!(validate_hysteria_realm_tls_alpn(&h2_only, Some(b"h3")).is_err());

        // Positive: h1+h2 accepts both h2 and http/1.1 (or no ALPN -> h1), rejects foreign ALPN.
        let both = [Box::<str>::from("h2"), Box::<str>::from("http/1.1")];
        assert_eq!(validate_hysteria_realm_tls_alpn(&both, Some(b"h2")), Ok(true));
        assert_eq!(validate_hysteria_realm_tls_alpn(&both, Some(b"http/1.1")), Ok(false));
        assert_eq!(validate_hysteria_realm_tls_alpn(&both, None), Ok(false));
        assert!(validate_hysteria_realm_tls_alpn(&both, Some(b"h3")).is_err());
    }

    #[test]
    fn hysteria_realm_handshake_timeout_respects_inheritance_chain() {
        use super::{DEFAULT_HANDSHAKE_TIMEOUT, resolve_hysteria_realm_handshake_timeout_from_parts};
        use std::time::Duration;

        assert_eq!(
            resolve_hysteria_realm_handshake_timeout_from_parts(
                Some(23),
                Some(Duration::from_secs(9))
            ),
            Duration::from_secs(23)
        );
        assert_eq!(
            resolve_hysteria_realm_handshake_timeout_from_parts(None, Some(Duration::from_secs(9))),
            Duration::from_secs(9)
        );
        assert_eq!(
            resolve_hysteria_realm_handshake_timeout_from_parts(None, None),
            DEFAULT_HANDSHAKE_TIMEOUT
        );
    }

    #[test]
    fn hysteria_realm_tls_local_ip_uses_socket_local_not_proxy_route_local() {
        use super::realm_tls_local_ip;
        use crate::proxy_protocol::{InboundEndpointContext, ParsedProxyHeader};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let socket_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443);
        let socket_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 51234);
        let proxy_route_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 443);
        let proxy_route_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 61234);

        let endpoint = InboundEndpointContext::direct_tcp(socket_local, socket_peer)
            .with_proxy_header(ParsedProxyHeader::Address {
                src: proxy_route_peer,
                dst: proxy_route_local,
            });
        assert_eq!(endpoint.route_local().ip(), proxy_route_local.ip());
        assert_eq!(realm_tls_local_ip(&endpoint), socket_local.ip());
    }
}
