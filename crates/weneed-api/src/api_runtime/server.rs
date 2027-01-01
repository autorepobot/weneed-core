// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak, mpsc as std_mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use weneed_config_adapter::{
    CoreConfigPlan, NativeApiListenEndpoint, NativeApiListenPlan, NativeApiPlan, NativeApiUiPlan,
};
use weneed_reality_server_flight::CancellationToken;

use crate::raw_tls_config::prepared_server_with_admission;

use super::bridge::{ApiBackendHandles, ApiControlBridge};
use super::listener_io::{bind_api_tcp_listener, run_listener_loop};
use super::tcp_diagnostics::{TcpListenerDiagnostics, TcpNoDelayMonitor};
use super::ui_bundle::UiBundleManager;
use super::{
    ApiEndpointState, ApiPrepareError, ApiStartError, AuthFingerprint,
    ClientAuthPolicy, EndpointTransportFlags,
    PhysicalEndpointKey, StagedListener, WsTicketStore,
};

fn sha256_array(input: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, input);
    let mut out = [0u8; 32];
    for (dst, &src) in out.iter_mut().zip(d.as_ref()) {
        *dst = src;
    }
    out
}

struct StartContext<'a> {
    plan: &'a NativeApiPlan,
    shutdown_drain: Duration,
    bridge: &'a Arc<ApiControlBridge>,
    effective_ui_bundle: Option<Arc<UiBundleManager>>,
    client_auth_gen_handle: Option<Arc<AtomicU64>>,
    current_client_auth_gen: u64,
}

impl StartContext<'_> {
    fn endpoint_transport_meta(
        endpoint: &NativeApiListenEndpoint,
    ) -> (EndpointTransportFlags, u16) {
        match endpoint {
            NativeApiListenEndpoint::Tcp {
                address,
                tcp_no_delay,
                reject_unknown_sni,
                ..
            } => (
                EndpointTransportFlags {
                    is_tcp: true,
                    is_loopback: address.ip().is_loopback(),
                    reject_unknown_sni: *reject_unknown_sni,
                    tcp_no_delay: Some(*tcp_no_delay),
                },
                address.port(),
            ),
            NativeApiListenEndpoint::Unix { .. } | NativeApiListenEndpoint::Pipe { .. } => {
                (EndpointTransportFlags::default(), 0)
            }
        }
    }

    fn build_auth_fingerprint(&self, item: &StagedListener) -> AuthFingerprint {
        let endpoint_plan = &item.endpoint_plan;
        let client_auth = match &endpoint_plan.endpoint {
            NativeApiListenEndpoint::Tcp { tls, is_strong_client_auth, .. } => {
                let policy = tls.as_ref().and_then(|t| t.client_auth());
                ClientAuthPolicy {
                    strong: *is_strong_client_auth,
                    required: policy.is_some_and(|ca| ca.required),
                    configured: policy.is_some(),
                }
            }
            NativeApiListenEndpoint::Unix { .. } | NativeApiListenEndpoint::Pipe { .. } => {
                ClientAuthPolicy::default()
            }
        };
        let mut protocols = endpoint_plan.protocols.to_vec();
        protocols.sort_unstable();
        protocols.dedup();
        AuthFingerprint {
            secret_digest: self
                .plan
                .secret
                .as_ref()
                .map(|s| sha256_array(s.as_bytes())),
            client_auth,
            // Generation counters restart with each configuration, so replaced CA, pin, or
            // client-certificate requirement policy is detected by content rather than by counter.
            client_trust_digest: item
                .tls
                .as_ref()
                .and_then(|tls| tls.client_auth.as_ref())
                .map(weneed_tls_certs::raw_tls_config::PreparedClientAuth::policy_digest),
            protocols: protocols.into_boxed_slice(),
            server_client_auth_gen: self.current_client_auth_gen,
            read_only: endpoint_plan.read_only,
        }
    }

    fn build_endpoint_state(
        &self,
        item: &StagedListener,
        auth_fp: &AuthFingerprint,
        listener_id: u64,
        auth_gen: u64,
        ws_tickets: Arc<WsTicketStore>,
    ) -> Arc<ApiEndpointState> {
        let (transport, listen_port) = Self::endpoint_transport_meta(&item.endpoint_plan.endpoint);
        #[cfg(unix)]
        let (unix_path, unix_is_abstract) = match &item.endpoint_plan.endpoint {
            NativeApiListenEndpoint::Unix {
                path, is_abstract, ..
            } => (Some(path.clone()), *is_abstract),
            _ => (None, false),
        };
        Arc::new(ApiEndpointState {
            listener_id,
            auth_gen,
            auth_revoke: super::events::Revocation::for_bus(&self.bridge.event_bus),
            acl_revoked: false,
            bridge: Arc::clone(self.bridge),
            protocols: item.endpoint_plan.protocols.clone(),
            read_only: item.endpoint_plan.read_only,
            secret: self.plan.secret.clone(),
            cors: self.plan.cors.clone(),
            ui: self.plan.ui.clone(),
            ui_bundle: self.effective_ui_bundle.clone(),
            transport,
            listen_port,
            tls: item.tls.clone(),
            client_auth: auth_fp.client_auth,
            server_client_auth_gen_handle: self.client_auth_gen_handle.clone(),
            ws_tickets,
            shutdown_drain: self.shutdown_drain,
            auth_fingerprint: auth_fp.clone(),
            #[cfg(unix)]
            unix_path,
            #[cfg(unix)]
            unix_is_abstract,
            #[cfg(unix)]
            unix_identity: Arc::new(Mutex::new(None)),
        })
    }

    #[cfg(unix)]
    fn stage_named_unix_acl(
        &self,
        item: &StagedListener,
        previous: &ApiEndpointState,
    ) -> Result<Option<crate::listener_socket::UnixAclChange>, ApiStartError> {
        let NativeApiListenEndpoint::Unix { path, mode, is_abstract: false } =
            &item.endpoint_plan.endpoint
        else {
            return Ok(None);
        };
        let identity = previous.unix_identity.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let anchor = identity.as_ref().ok_or(ApiStartError::UnixPermissions)?;
        let strict = !item.endpoint_plan.read_only && self.plan.secret.is_none();
        anchor.stage_acl(std::path::Path::new(path.as_ref()), mode.unwrap_or(0o600), strict)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::PermissionDenied => ApiStartError::UnixPermissions,
                kind => ApiStartError::BindFailed(kind),
            })
    }

    #[cfg_attr(not(unix), expect(clippy::unnecessary_wraps, reason = "Reusing a Unix listener can fail its ACL transition"))]
    fn prepare_reused_listener_state(
        &self,
        item: &StagedListener,
        reused: &Arc<ApiPhysicalListener>,
        auth_fp: &AuthFingerprint,
    ) -> Result<(handoff::Replacement, Option<SocketAddr>), ApiStartError> {
        let (listener_id, prev_state) = reused.snapshot_meta();
        let auth_changed = prev_state.auth_fingerprint != *auth_fp || prev_state.acl_revoked;
        #[cfg(unix)]
        let acl_change = self.stage_named_unix_acl(item, &prev_state)?;
        #[cfg(unix)]
        let auth_changed = auth_changed || acl_change.is_some();
        let next_auth_gen = if auth_changed {
            prev_state.auth_gen.saturating_add(1)
        } else {
            prev_state.auth_gen
        };
        let next_tickets = if auth_changed {
            Arc::new(WsTicketStore::new())
        } else {
            Arc::clone(&prev_state.ws_tickets)
        };
        let mut next_state =
            self.build_endpoint_state(item, auth_fp, listener_id, next_auth_gen, next_tickets);
        if let Some(st) = Arc::get_mut(&mut next_state) {
            if !auth_changed {
                st.auth_revoke = prev_state.auth_revoke.clone();
            }
            #[cfg(unix)]
            {
                if let Some(change) = &acl_change {
                    st.unix_identity = Arc::new(Mutex::new(Some(change.anchor().clone())));
                } else {
                    st.unix_identity = Arc::clone(&prev_state.unix_identity);
                }
            }
        }
        let actual = reused.actual_tcp_addr();
        if let Some(addr) = actual
            && let Some(st) = Arc::get_mut(&mut next_state)
        {
            st.listen_port = addr.port();
        }
        Ok((handoff::Replacement {
            physical: Arc::clone(reused),
            previous: prev_state,
            next: next_state,
            auth_changed,
            #[cfg(unix)]
            acl_change,
        }, actual))
    }
}

fn spawn_ui_downloader(
    ui_plan: NativeApiUiPlan,
    mgr: Arc<UiBundleManager>,
    live_handles: &ApiBackendHandles,
    core_stop: CancellationToken,
) -> (CancellationToken, Option<JoinHandle<bool>>) {
    let ui_dl_stop = CancellationToken::new();
    let worker_stop = ui_dl_stop.clone();
    let ui_net = live_handles.ui_network.clone();
    let live_reload = live_handles.live_reload.clone();
    let log_runtime = live_handles.log_runtime.clone();
    let ui_dl_join = thread::Builder::new()
        .name("weneed-ui-dl".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return false;
            };
            rt.block_on(async move {
                let linked = worker_stop.clone();
                let cancel_watcher = tokio::spawn(async move {
                    core_stop.cancelled().await;
                    linked.cancel();
                });
                // The download reports its own outcome and preserves the prior UI on failure.
                drop(mgr.ensure_downloaded(
                    &ui_plan,
                    ui_net.as_ref(),
                    live_reload.as_ref(),
                    log_runtime.as_ref(),
                    &worker_stop,
                ).await);
                cancel_watcher.abort();
                let watcher_clean = cancel_watcher.await.map_or_else(|error| error.is_cancelled(), |()| true);
                let transport_clean = match ui_net.as_ref().and_then(|net| net.dialer.as_ref()) {
                    Some(dialer) => dialer.shutdown(Instant::now() + Duration::from_secs(5)).await,
                    None => true,
                };
                watcher_clean && transport_clean
            })
        })
        .ok();
    (ui_dl_stop, ui_dl_join)
}

/// Side-effect-free validated preparation of all `general.api` listeners and TLS contexts.
pub struct PreparedApiServer {
    plan: NativeApiPlan,
    operation_limits: weneed_config_adapter::ManagementOperationLimits,
    shutdown_drain: Duration,
    bridge: Arc<ApiControlBridge>,
    staged: Vec<StagedListener>,
    pre_addrs: Box<[SocketAddr]>,
    pub(super) ui_bundle: Option<Arc<UiBundleManager>>,
}

impl PreparedApiServer {
    /// Constructs a prepared server without binding sockets or creating OS resources.
    ///
    /// # Errors
    /// Returns [`ApiPrepareError`] if TLS certificates/keys fail loading or a passwordless
    /// writable Windows named pipe cannot guarantee strict owner DACL.
    pub fn prepare(
        config: &CoreConfigPlan,
        bridge: Arc<ApiControlBridge>,
    ) -> Result<Self, ApiPrepareError> {
        let plan = config.api().clone();
        let shutdown_drain = Duration::from_secs(config.lifecycle().shutdown_drain_secs);
        if !plan.enabled {
            return Ok(Self {
                plan,
                operation_limits: config.limits().management_operations,
                shutdown_drain,
                bridge,
                staged: Vec::new(),
                pre_addrs: Box::new([]),
                ui_bundle: None,
            });
        }
        let ui_bundle = plan
            .ui
            .as_ref()
            .map(|u| Arc::new(UiBundleManager::new(u.dir.clone())));
        let mut staged = Vec::with_capacity(plan.listeners.len());
        let mut pre_addrs = Vec::new();
        for listener in &plan.listeners {
            let (key, tls) = match &listener.endpoint {
                NativeApiListenEndpoint::Tcp {
                    address,
                    tls,
                    routing_mark,
                    routing_table,
                    ..
                } => {
                    pre_addrs.push(*address);
                    let compiled_tls = tls
                        .as_deref()
                        .map(prepared_server_with_admission)
                        .transpose()
                        .map_err(ApiPrepareError::Tls)?;
                    (
                        PhysicalEndpointKey::Tcp(*address, *routing_mark, *routing_table),
                        compiled_tls,
                    )
                }
                NativeApiListenEndpoint::Unix { path, .. } => {
                    (PhysicalEndpointKey::Unix(path.as_ref().to_owned()), None)
                }
                NativeApiListenEndpoint::Pipe { device_path, .. } => {
                    #[cfg(not(windows))]
                    if plan.secret.is_none() && !listener.read_only {
                        return Err(ApiPrepareError::StrictPipeDaclUnavailable);
                    }
                    (PhysicalEndpointKey::Pipe(device_path.as_ref().to_owned()), None)
                }
            };
            staged.push(StagedListener {
                key,
                endpoint_plan: listener.clone(),
                tls,
            });
        }
        Ok(Self {
            plan,
            operation_limits: config.limits().management_operations,
            shutdown_drain,
            bridge,
            staged,
            pre_addrs: pre_addrs.into_boxed_slice(),
            ui_bundle,
        })
    }

    #[must_use]
    pub fn listener_addrs(&self) -> &[SocketAddr] {
        &self.pre_addrs
    }

    fn adopt_ui_bundle(
        &self,
        existing_handoff: Option<&ApiHandoffSet>,
    ) -> Option<Arc<UiBundleManager>> {
        let handoff = existing_handoff?;
        let want_dir = self.plan.ui.as_ref().map(|u| &u.dir)?;
        self.staged.iter().find_map(|item| {
            let reused = handoff.find(&item.key)?;
            let (_, prev) = reused.snapshot_meta();
            if prev.ui.as_ref().map(|u| &u.dir) == Some(want_dir) {
                prev.ui_bundle.clone()
            } else {
                None
            }
        })
    }

    /// Binds fresh listeners or reuses matching physical listeners from an active handoff.
    ///
    /// # Errors
    /// Returns [`ApiStartError`] cleanly without touching the active generation on failure.
    pub fn start(self, core_stop: CancellationToken) -> Result<ApiServerOwner, ApiStartError> {
        if !self.plan.enabled {
            // The host may still retain operations from the last active
            // listener. Retire its history only on successful publication.
            let (activate, _) = tokio::sync::watch::channel(false);
            handoff::stage(handoff::Publication {
                replacements: Vec::new(),
                bridge: self.bridge,
                operation_limits: self.operation_limits,
                listeners: ApiHandoffHandle::default(),
                tcp_diagnostics: Weak::new(),
                capability_owner: Weak::new(),
                activate,
            })?;
            return Ok(ApiServerOwner::disabled());
        }
        if core_stop.is_cancelled() {
            return Err(ApiStartError::Cancelled);
        }

        let live_handles = self.bridge.handles();
        let client_auth_gen_handle = live_handles
            .live_reload
            .as_ref()
            .map(|r| r.server_client_auth_gen_handle());
        let current_client_auth_gen = client_auth_gen_handle
            .as_ref()
            .map_or(1, |h| h.load(Ordering::Acquire));

        let effective_ui_bundle = handoff::with_previous(|active| self.adopt_ui_bundle(active))
            .or(self.ui_bundle);

        let ctx = StartContext {
            plan: &self.plan,
            shutdown_drain: self.shutdown_drain,
            bridge: &self.bridge,
            effective_ui_bundle: effective_ui_bundle.clone(),
            client_auth_gen_handle,
            current_client_auth_gen,
        };

        let mut bindings = ApiHandoffSet {
            listeners: Vec::with_capacity(self.staged.len()),
        };
        let (activate, activation) = tokio::sync::watch::channel(false);
        let mut bound_addrs = Vec::new();
        let mut fresh_to_bind = Vec::new();
        let mut pending_swaps = Vec::new();
        let capability_owner = self.staged.iter().any(|item| {
            item.endpoint_plan.protocols.iter().any(|protocol| matches!(protocol,
                super::NativeApiProtocol::WeneedHttp | super::NativeApiProtocol::Grpc))
        }).then(|| Arc::new(crate::event_bus::CapabilityRefresh::default()));

        for item in self.staged {
            let auth_fp = ctx.build_auth_fingerprint(&item);
            if let Some(reused) = handoff::with_previous(|active| {
                active.and_then(|bindings| bindings.find(&item.key))
            }) {
                let (replacement, actual) =
                    ctx.prepare_reused_listener_state(&item, &reused, &auth_fp)?;
                if let Some(addr) = actual {
                    bound_addrs.push(addr);
                }
                if !reused.try_retain() {
                    return Err(ApiStartError::Cancelled);
                }
                pending_swaps.push(replacement);
                bindings.listeners.push(reused);
            } else {
                let listener_id = NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed) + 1;
                let state = ctx.build_endpoint_state(
                    &item,
                    &auth_fp,
                    listener_id,
                    1,
                    Arc::new(WsTicketStore::new()),
                );
                fresh_to_bind.push((item.key, item.endpoint_plan, state));
            }
        }

        // A staged socket may be bound but must not dispatch before every bind
        // succeeds. The set owns rollback even if a later bind returns early.
        for (key, endpoint_plan, state) in fresh_to_bind {
            let bound = ApiPhysicalListener::start(key, endpoint_plan, state, activation.clone())?;
            if let Some(actual) = bound.actual_tcp_addr() {
                bound_addrs.push(actual);
            }
            bindings.listeners.push(bound);
        }
        if core_stop.is_cancelled() {
            return Err(ApiStartError::Cancelled);
        }

        let tcp_diagnostics = (!bound_addrs.is_empty()).then(|| {
            Arc::new(TcpListenerDiagnostics {
                monitors: bindings
                    .listeners
                    .iter()
                    .filter_map(|listener| listener.tcp_monitor.clone())
                    .collect(),
            })
        });
        handoff::stage(handoff::Publication {
            replacements: pending_swaps,
            operation_limits: self.operation_limits,
            bridge: Arc::clone(&self.bridge),
            listeners: bindings.handoff_handle(),
            tcp_diagnostics: tcp_diagnostics.as_ref().map_or_else(Weak::new, Arc::downgrade),
            capability_owner: capability_owner.as_ref().map_or_else(Weak::new, Arc::downgrade),
            activate,
        })?;
        let (ui_dl_stop, ui_dl_join) =
            if let (Some(ui_plan), Some(mgr)) = (self.plan.ui, effective_ui_bundle.clone())
                && ui_plan.download_url.is_some()
            {
                spawn_ui_downloader(ui_plan, mgr, &live_handles, core_stop)
            } else {
                (CancellationToken::new(), None)
            };
        Ok(ApiServerOwner {
            bindings,
            _tcp_diagnostics: tcp_diagnostics,
            capability_owner,
            addrs: bound_addrs.into_boxed_slice(),
            _ui_bundle: effective_ui_bundle,
            ui_dl_stop,
            ui_dl_join,
        })
    }
}

static NEXT_LISTENER_ID: AtomicU64 = AtomicU64::new(0);

mod handoff;
pub use handoff::{ApiHandoffGuard, enter_api_handoff};

#[derive(Default)]
pub struct ApiHandoffSet {
    listeners: Vec<Arc<ApiPhysicalListener>>,
}

impl Drop for ApiHandoffSet {
    fn drop(&mut self) {
        if !self.release() {
            eprintln!("API listener failed during binding rollback or handoff release");
        }
    }
}

impl ApiHandoffSet {
    /// Join a retired set without making its caller wait for outstanding replies.
    pub fn try_finish(&mut self) -> Option<bool> {
        self.listeners.iter().all(|listener| listener.worker_finished()).then(|| self.release())
    }

    /// Final host shutdown joins any retained response workers.
    #[must_use]
    pub fn finish(mut self) -> bool {
        self.release()
    }

    fn release(&mut self) -> bool {
        let mut last = Vec::new();
        for listener in self.listeners.drain(..).rev() {
            if listener.release_owner() {
                last.push(listener);
            }
        }
        // Signal every listener before joining any of their OS threads.
        let mut clean = true;
        for listener in last {
            clean &= listener.join();
        }
        clean
    }

    fn handoff_handle(&self) -> ApiHandoffHandle {
        ApiHandoffHandle {
            listeners: self.listeners.iter().map(Arc::downgrade).collect(),
        }
    }

    fn find(&self, key: &PhysicalEndpointKey) -> Option<Arc<ApiPhysicalListener>> {
        self.listeners.iter().find(|l| &l.key == key).cloned()
    }
}

/// Weak handle allowing `CoreReloadHost` to guard active `ApiPhysicalListener` sockets during reload.
#[derive(Clone, Default)]
pub struct ApiHandoffHandle {
    listeners: Vec<Weak<ApiPhysicalListener>>,
}

impl ApiHandoffHandle {
    /// Confirm that every remaining physical listener has released its accept
    /// binding. A cancelled listener still owns its binding until acknowledged.
    #[must_use]
    pub fn listeners_released(&self) -> bool {
        self.listeners
            .iter()
            .filter_map(Weak::upgrade)
            .all(|listener| listener.wait_accept_released(Duration::ZERO))
    }

    /// A replaced listener may still owe an already admitted request its reply.
    #[must_use]
    pub fn retiring_with_active_sessions(&self) -> bool {
        self.needs_deferred_join(&[])
    }

    /// A generation can be joined when every retiring listener with work
    /// still in flight has an independent owner through that join. Compare
    /// physical identity: a replacement may already use the same address.
    #[must_use]
    pub fn needs_deferred_join(&self, retained: &[ApiHandoffSet]) -> bool {
        self.listeners.iter().filter_map(Weak::upgrade).any(|listener| {
            listener.stop.is_cancelled()
                && listener.has_active_sessions()
                && !retained.iter().any(|set| {
                    set.listeners.iter().any(|held| Arc::ptr_eq(held, &listener))
                })
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ApiHandoffHandle {
    pub fn trigger_auth_rotation_for_test(&self) {
        for weak in &self.listeners {
            if let Some(phys) = weak.upgrade() {
                let prev = phys.current_state();
                let mut next = (*prev).clone();
                next.auth_gen = prev.auth_gen.saturating_add(1);
                next.renew_revocation();
                phys.swap_state(Arc::new(next));
                prev.auth_revoke.cancel();
            }
        }
    }
}

/// Shared physical API listener capable of zero-downtime hot-reload generation swaps.
pub struct ApiPhysicalListener {
    pub(super) key: PhysicalEndpointKey,
    pub(super) tcp_monitor: Option<Arc<TcpNoDelayMonitor>>,
    #[cfg(test)]
    pub(super) accepted_tcp: std::sync::OnceLock<AcceptedTcpProbe>,
    actual_tcp: Option<SocketAddr>,
    pub(super) state: RwLock<Arc<ApiEndpointState>>,
    pub(super) stop: CancellationToken,
    pub(super) session_stop: CancellationToken,
    pub(super) active_sessions: Arc<AtomicUsize>,
    accept_released: (Mutex<bool>, Condvar),
    reload_replies: AtomicUsize,
    owners: Mutex<usize>,
    join: Mutex<Option<JoinHandle<()>>>,
}

#[cfg(test)]
pub(super) type AcceptedTcpProbe =
    Box<dyn Fn(&tokio::net::TcpStream, bool) -> std::io::Result<()> + Send + Sync>;

impl Drop for ApiPhysicalListener {
    fn drop(&mut self) {
        self.stop.cancel();
        if !self.join() {
            eprintln!("API listener thread failed during rollback");
        }
    }
}

impl ApiPhysicalListener {
    #[cfg(test)]
    pub(super) fn in_memory(initial: Arc<ApiEndpointState>) -> Arc<Self> {
        let address = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, initial.listen_port));
        Arc::new(Self {
            key: PhysicalEndpointKey::Tcp(address, 0, None),
            tcp_monitor: Some(Arc::new(TcpNoDelayMonitor::new(address))),
            accepted_tcp: std::sync::OnceLock::new(),
            actual_tcp: Some(address),
            state: RwLock::new(initial),
            stop: CancellationToken::new(),
            session_stop: CancellationToken::new(),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            accept_released: (Mutex::new(false), Condvar::new()),
            reload_replies: AtomicUsize::new(0),
            owners: Mutex::new(1),
            join: Mutex::new(None),
        })
    }

    // The worker itself owns an Arc. Upgrading a Weak cannot by itself reserve
    // a reusable socket after the last host has begun listener shutdown.
    fn try_retain(&self) -> bool {
        let mut count = self.owners.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *count == 0 || self.stop.is_cancelled() || self.session_stop.is_cancelled() {
            return false;
        }
        *count += 1;
        true
    }

    fn release_owner(&self) -> bool {
        let mut count = self.owners.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *count -= 1;
        if *count == 0 {
            self.stop_accepting();
            return true;
        }
        false
    }

    fn if_exclusive(&self, operation: impl FnOnce(&Self)) {
        let count = self.owners.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *count == 1 {
            operation(self);
        }
    }

    fn snapshot_meta(&self) -> (u64, Arc<ApiEndpointState>) {
        let g = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        (g.listener_id, g)
    }

    pub(super) fn current_state(&self) -> Arc<ApiEndpointState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn swap_state(&self, next: Arc<ApiEndpointState>) {
        *self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    // A filesystem check may finish after a listener handoff. Publish only
    // against the owner it observed. Both denial and restoration start a new
    // replay epoch, so a restored client cannot read notifications from denial.
    #[cfg(any(unix, test))]
    pub(super) fn set_acl_revoked_if_current(
        &self,
        observed: &Arc<ApiEndpointState>,
        revoked: bool,
    ) -> bool {
        let mut active = self.state.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !Arc::ptr_eq(&active, observed)
            || observed.auth_revoke.is_cancelled()
            || observed.acl_revoked == revoked
        {
            return false;
        }
        let mut next = (**observed).clone();
        next.acl_revoked = revoked;
        next.auth_gen = observed.auth_gen.saturating_add(1);
        next.renew_revocation();
        next.ws_tickets = Arc::new(WsTicketStore::new());
        // Lock order is listener then history. Fencing dispatches no callbacks.
        observed.bridge.event_bus.advance_auth_boundary();
        *active = Arc::new(next);
        drop(active);
        observed.auth_revoke.cancel();
        true
    }

    fn actual_tcp_addr(&self) -> Option<SocketAddr> {
        self.actual_tcp
    }

    fn start(
        key: PhysicalEndpointKey,
        endpoint_plan: NativeApiListenPlan,
        mut initial_state: Arc<ApiEndpointState>,
        activation: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Arc<Self>, ApiStartError> {
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let session_stop = CancellationToken::new();
        let worker_session_stop = session_stop.clone();
        let active_sessions = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Bind std TCP listener upfront if TCP so ephemeral ports and bind failures surface deterministically.
        let std_tcp = match &endpoint_plan.endpoint {
            NativeApiListenEndpoint::Tcp {
                address,
                routing_mark,
                routing_table,
                ..
            } => {
                let listener = bind_api_tcp_listener(*address, *routing_mark, *routing_table)
                    .map_err(|e| ApiStartError::BindFailed(e.kind()))?;
                let actual = listener
                    .local_addr()
                    .map_err(|e| ApiStartError::BindFailed(e.kind()))?;
                if let Some(st) = Arc::get_mut(&mut initial_state) {
                    st.listen_port = actual.port();
                }
                Some((listener, actual))
            }
            _ => None,
        };
        let actual_tcp = std_tcp.as_ref().map(|(_, a)| *a);

        let phys = Arc::new(Self {
            key,
            tcp_monitor: actual_tcp.map(|address| Arc::new(TcpNoDelayMonitor::new(address))),
            #[cfg(test)]
            accepted_tcp: std::sync::OnceLock::new(),
            actual_tcp,
            state: RwLock::new(initial_state),
            stop: stop.clone(),
            session_stop: session_stop.clone(),
            active_sessions,
            accept_released: (Mutex::new(false), Condvar::new()),
            reload_replies: AtomicUsize::new(0),
            owners: Mutex::new(1),
            join: Mutex::new(None),
        });
        let worker_phys = Arc::clone(&phys);
        let (tx, rx) = std_mpsc::sync_channel::<Result<(), ApiStartError>>(1);
        let join = thread::Builder::new()
            .name("weneed-api".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    let _ = tx.send(Err(ApiStartError::Runtime));
                    return;
                };
                rt.block_on(async move {
                    let operations = Arc::clone(&worker_phys.current_state().bridge.operations);
                    let listener = run_listener_loop(
                        worker_phys,
                        endpoint_plan,
                        std_tcp,
                        worker_stop,
                        worker_session_stop,
                        tx,
                        activation,
                    );
                    operations.serve(listener).await;
                });
            })
            .map_err(|_| ApiStartError::WorkerThread)?;

        match rx.recv() {
            Ok(Ok(())) => {
                *phys
                    .join
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(join);
                Ok(phys)
            }
            Ok(Err(err)) => {
                stop.cancel();
                session_stop.cancel();
                let _ = join.join();
                Err(err)
            }
            Err(_) => {
                stop.cancel();
                session_stop.cancel();
                let _ = join.join();
                Err(ApiStartError::Runtime)
            }
        }
    }

    pub(super) fn stop_accepting(&self) {
        self.stop.cancel();
    }

    pub(super) fn accept_released(&self) {
        let (guard, changed) = &self.accept_released;
        *guard.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        changed.notify_all();
    }

    pub(super) fn wait_accept_released(&self, timeout: Duration) -> bool {
        let (guard, changed) = &self.accept_released;
        let guard = guard.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (released, _) = changed.wait_timeout_while(guard, timeout, |released| !*released)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *released
    }

    pub(super) fn reload_reply(&self) -> ReloadReply<'_> {
        self.reload_replies.fetch_add(1, Ordering::AcqRel);
        ReloadReply(&self.reload_replies)
    }

    pub(super) fn has_reload_reply(&self) -> bool {
        self.reload_replies.load(Ordering::Acquire) != 0
    }

    fn worker_finished(&self) -> bool {
        self.join.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub(super) fn cancel_sessions(&self) {
        self.session_stop.cancel();
    }

    pub(super) fn has_active_sessions(&self) -> bool {
        self.active_sessions.load(Ordering::Acquire) > 0
    }

    fn join(&self) -> bool {
        let worker = self.join.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        worker.is_none_or(|handle| handle.join().is_ok())
    }
}

#[must_use]
pub(super) struct ReloadReply<'a>(&'a AtomicUsize);

impl Drop for ReloadReply<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Active ownership handle for all physical listeners started by one Core generation.
pub struct ApiServerOwner {
    bindings: ApiHandoffSet,
    _tcp_diagnostics: Option<Arc<TcpListenerDiagnostics>>,
    capability_owner: Option<Arc<crate::event_bus::CapabilityRefresh>>,
    addrs: Box<[SocketAddr]>,
    _ui_bundle: Option<Arc<UiBundleManager>>,
    ui_dl_stop: CancellationToken,
    ui_dl_join: Option<JoinHandle<bool>>,
}

impl ApiServerOwner {
    #[cfg(all(test, any(unix, windows)))]
    pub(super) fn observe_tcp(&self, address: SocketAddr, probe: AcceptedTcpProbe) {
        let listener = self.bindings.listeners.iter()
            .find(|item| item.actual_tcp == Some(address))
            .expect("TCP listener under observation");
        assert!(listener.accepted_tcp.set(probe).is_ok(), "one observer per physical listener");
    }

    #[cfg(test)]
    pub(super) fn authority_snapshot(&self) -> Option<Arc<ApiEndpointState>> {
        self.bindings.listeners.first().map(|listener| listener.current_state())
    }

    #[must_use]
    pub fn disabled() -> Self {
        Self {
            bindings: ApiHandoffSet { listeners: Vec::new() },
            _tcp_diagnostics: None,
            capability_owner: None,
            addrs: Box::new([]),
            _ui_bundle: None,
            ui_dl_stop: CancellationToken::new(),
            ui_dl_join: None,
        }
    }

    #[must_use]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    #[must_use]
    pub fn handoff_handle(&self) -> ApiHandoffHandle {
        self.bindings.handoff_handle()
    }

    pub fn stop_accepting(&self) {
        for phys in &self.bindings.listeners {
            phys.if_exclusive(ApiPhysicalListener::stop_accepting);
        }
    }

    pub fn cancel_sessions(&self) {
        for phys in &self.bindings.listeners {
            phys.if_exclusive(ApiPhysicalListener::cancel_sessions);
        }
    }

    #[must_use]
    pub fn has_active_sessions(&self) -> bool {
        self.bindings.listeners.iter().any(|phys| {
            *phys.owners.lock().unwrap_or_else(std::sync::PoisonError::into_inner) == 1
                && phys.has_active_sessions()
        })
    }

    /// Release only this generation's shares and report worker join failures.
    #[must_use]
    pub fn shutdown(mut self) -> bool {
        self.shutdown_inner()
    }

    fn shutdown_inner(&mut self) -> bool {
        if let Some(token) = self.capability_owner.take() {
            token.retire();
        }
        self.ui_dl_stop.cancel();
        let joined = self.ui_dl_join.take()
            .is_none_or(|handle| handle.join().is_ok_and(std::convert::identity));
        self.bindings.release() && joined
    }
}

impl Drop for ApiServerOwner {
    fn drop(&mut self) {
        if !self.shutdown_inner() {
            eprintln!("API worker failed during owner rollback");
        }
    }
}
