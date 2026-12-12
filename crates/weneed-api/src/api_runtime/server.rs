// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak, mpsc as std_mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use weneed_config_adapter::{
    CoreConfigPlan, NativeApiListenEndpoint, NativeApiListenPlan, NativeApiPlan, NativeApiUiPlan,
};
use weneed_reality_server_flight::CancellationToken;

use crate::raw_tls_config::prepared_server_with_admission;

use super::bridge::{ApiBackendHandles, ApiControlBridge};
use super::listener_io::{bind_api_tcp_listener, run_listener_loop};
use super::ui_bundle::UiBundleManager;
use super::{
    API_SHUTDOWN_DRAIN, ApiEndpointState, ApiPrepareError, ApiStartError, AuthFingerprint,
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
    ) -> (bool, bool, u16, bool, bool, bool, bool) {
        match endpoint {
            NativeApiListenEndpoint::Tcp {
                address,
                tls,
                reject_unknown_sni,
                is_strong_client_auth,
                ..
            } => {
                let req = tls
                    .as_ref()
                    .and_then(|t| t.client_auth())
                    .is_some_and(|ca| ca.required);
                (
                    true,
                    address.ip().is_loopback(),
                    address.port(),
                    *reject_unknown_sni,
                    *is_strong_client_auth,
                    tls.as_ref().and_then(|t| t.client_auth()).is_some(),
                    req,
                )
            }
            NativeApiListenEndpoint::Unix { .. } | NativeApiListenEndpoint::Pipe { .. } => {
                (false, false, 0, false, false, false, false)
            }
        }
    }

    fn build_auth_fingerprint(&self, endpoint_plan: &NativeApiListenPlan) -> AuthFingerprint {
        let (_, _, _, _, is_strong_client_auth, client_auth_configured, client_auth_required) =
            Self::endpoint_transport_meta(&endpoint_plan.endpoint);
        AuthFingerprint {
            secret_digest: self
                .plan
                .secret
                .as_ref()
                .map(|s| sha256_array(s.as_bytes())),
            client_auth: ClientAuthPolicy {
                strong: is_strong_client_auth,
                required: client_auth_required,
                configured: client_auth_configured,
            },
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
        let (
            is_tcp,
            is_loopback,
            listen_port,
            reject_unknown_sni,
            is_strong_client_auth,
            client_auth_configured,
            client_auth_required,
        ) = Self::endpoint_transport_meta(&item.endpoint_plan.endpoint);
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
            auth_revoke: CancellationToken::new(),
            acl_revoked: false,
            bridge: Arc::clone(self.bridge),
            protocols: item.endpoint_plan.protocols.clone(),
            read_only: item.endpoint_plan.read_only,
            secret: self.plan.secret.clone(),
            cors: self.plan.cors.clone(),
            ui: self.plan.ui.clone(),
            ui_bundle: self.effective_ui_bundle.clone(),
            transport: EndpointTransportFlags {
                is_tcp,
                is_loopback,
                reject_unknown_sni,
            },
            listen_port,
            tls: item.tls.clone(),
            client_auth: ClientAuthPolicy {
                strong: is_strong_client_auth,
                required: client_auth_required,
                configured: client_auth_configured,
            },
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

    fn prepare_reused_listener_state(
        &self,
        item: &StagedListener,
        reused: &Arc<ApiPhysicalListener>,
        auth_fp: &AuthFingerprint,
    ) -> (Arc<ApiEndpointState>, Arc<ApiEndpointState>, bool, Option<SocketAddr>) {
        let (listener_id, prev_state) = reused.snapshot_meta();
        let auth_changed = prev_state.auth_fingerprint != *auth_fp || prev_state.acl_revoked;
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
                st.unix_identity = Arc::clone(&prev_state.unix_identity);
            }
        }
        let actual = reused.actual_tcp_addr();
        if let Some(addr) = actual
            && let Some(st) = Arc::get_mut(&mut next_state)
        {
            st.listen_port = addr.port();
        }
        (prev_state, next_state, auth_changed, actual)
    }
}

fn spawn_ui_downloader(
    ui_plan: NativeApiUiPlan,
    mgr: Arc<UiBundleManager>,
    live_handles: &ApiBackendHandles,
    core_stop: CancellationToken,
) -> (CancellationToken, Option<JoinHandle<()>>) {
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
                return;
            };
            rt.block_on(async move {
                let linked = worker_stop.clone();
                let cancel_watcher = tokio::spawn(async move {
                    core_stop.cancelled().await;
                    linked.cancel();
                });
                let _ = mgr
                    .ensure_downloaded(
                        &ui_plan,
                        ui_net.as_ref(),
                        live_reload.as_ref(),
                        log_runtime.as_ref(),
                        &worker_stop,
                    )
                    .await;
                cancel_watcher.abort();
            });
        })
        .ok();
    (ui_dl_stop, ui_dl_join)
}

/// Side-effect-free validated preparation of all `general.api` listeners and TLS contexts.
pub struct PreparedApiServer {
    plan: NativeApiPlan,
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
        let shutdown_drain = if config.is_native() {
            Duration::from_secs(config.lifecycle().shutdown_drain_secs)
        } else {
            API_SHUTDOWN_DRAIN
        };
        if !plan.enabled {
            return Ok(Self {
                plan,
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
        existing_handoff: Option<&Arc<ApiHandoffSet>>,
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

        let existing_handoff = API_HANDOFF_STACK.with(|stack| stack.borrow().last().cloned());
        let effective_ui_bundle = self
            .adopt_ui_bundle(existing_handoff.as_ref())
            .or(self.ui_bundle);

        let ctx = StartContext {
            plan: &self.plan,
            shutdown_drain: self.shutdown_drain,
            bridge: &self.bridge,
            effective_ui_bundle: effective_ui_bundle.clone(),
            client_auth_gen_handle,
            current_client_auth_gen,
        };

        let mut physicals = Vec::with_capacity(self.staged.len());
        let mut bound_addrs = Vec::new();
        let mut fresh_to_bind = Vec::new();
        let mut pending_swaps = Vec::new();

        for item in self.staged {
            let auth_fp = ctx.build_auth_fingerprint(&item.endpoint_plan);
            if let Some(handoff) = existing_handoff.as_ref()
                && let Some(reused) = handoff.find(&item.key)
            {
                let (prev_state, next_state, auth_changed, actual) =
                    ctx.prepare_reused_listener_state(&item, &reused, &auth_fp);
                if let Some(addr) = actual {
                    bound_addrs.push(addr);
                }
                pending_swaps.push((Arc::clone(&reused), prev_state, next_state, auth_changed));
                physicals.push(reused);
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

        // Bind any newly introduced physical listeners BEFORE revoking old auth / committing swaps.
        for (key, endpoint_plan, state) in fresh_to_bind {
            let bound = ApiPhysicalListener::start(key, endpoint_plan, state)?;
            if let Some(actual) = bound.actual_tcp_addr() {
                bound_addrs.push(actual);
            }
            physicals.push(bound);
        }

        // Commit swaps cleanly now that all new listeners have bound without error!
        let mut any_auth_changed = false;
        for (phys, prev_state, next_state, auth_changed) in pending_swaps {
            phys.owner_count.fetch_add(1, Ordering::AcqRel);
            phys.swap_state(next_state);
            if auth_changed {
                any_auth_changed = true;
                prev_state.auth_revoke.cancel();
            }
        }
        if any_auth_changed {
            let _ = self.bridge.event_bus.advance_auth_boundary();
        }

        let (ui_dl_stop, ui_dl_join) =
            if let (Some(ui_plan), Some(mgr)) = (self.plan.ui, effective_ui_bundle.clone())
                && ui_plan.download_url.is_some()
            {
                spawn_ui_downloader(ui_plan, mgr, &live_handles, core_stop)
            } else {
                (CancellationToken::new(), None)
            };
        Ok(ApiServerOwner {
            listeners: physicals,
            addrs: bound_addrs.into_boxed_slice(),
            _ui_bundle: effective_ui_bundle,
            ui_dl_stop,
            ui_dl_join,
        })
    }
}

static NEXT_LISTENER_ID: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static API_HANDOFF_STACK: RefCell<Vec<Arc<ApiHandoffSet>>> = const { RefCell::new(Vec::new()) };
}

pub struct ApiHandoffSet {
    listeners: Vec<Arc<ApiPhysicalListener>>,
}

impl Drop for ApiHandoffSet {
    fn drop(&mut self) {
        let listeners = std::mem::take(&mut self.listeners);
        let mut sole_owners = Vec::new();
        for phys in listeners {
            if phys.owner_count.fetch_sub(1, Ordering::AcqRel) == 1 {
                phys.stop_accepting();
                sole_owners.push(phys);
            }
        }
        for sole in sole_owners {
            sole.shutdown_if_sole_owner();
        }
    }
}

impl ApiHandoffSet {
    fn find(&self, key: &PhysicalEndpointKey) -> Option<Arc<ApiPhysicalListener>> {
        self.listeners.iter().find(|l| &l.key == key).cloned()
    }
}

/// Weak handle allowing `CoreReloadHost` to guard active `ApiPhysicalListener` sockets during reload.
#[derive(Clone, Default)]
pub struct ApiHandoffHandle {
    listeners: Vec<Weak<ApiPhysicalListener>>,
}

#[cfg(any(test, feature = "test-support"))]
impl ApiHandoffHandle {
    pub fn trigger_auth_rotation_for_test(&self) {
        for weak in &self.listeners {
            if let Some(phys) = weak.upgrade() {
                let prev = phys.current_state();
                let mut next = (*prev).clone();
                next.auth_gen = prev.auth_gen.saturating_add(1);
                next.auth_revoke = CancellationToken::new();
                phys.swap_state(Arc::new(next));
                prev.auth_revoke.cancel();
            }
        }
    }
}

/// RAII scope letting a reloading generation adopt active `ApiPhysicalListener` sockets.
pub struct ApiHandoffGuard {
    pushed: bool,
}

impl Drop for ApiHandoffGuard {
    fn drop(&mut self) {
        if self.pushed {
            let _ = API_HANDOFF_STACK.try_with(|stack| {
                let _ = stack.borrow_mut().pop();
            });
        }
    }
}

pub fn enter_api_handoff(handle: Option<&ApiHandoffHandle>) -> ApiHandoffGuard {
    let Some(handle) = handle else {
        return ApiHandoffGuard { pushed: false };
    };
    let live: Vec<_> = handle
        .listeners
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    if live.is_empty() {
        return ApiHandoffGuard { pushed: false };
    }
    for phys in &live {
        phys.owner_count.fetch_add(1, Ordering::AcqRel);
    }
    let set = Arc::new(ApiHandoffSet { listeners: live });
    API_HANDOFF_STACK.with(|stack| stack.borrow_mut().push(set));
    ApiHandoffGuard { pushed: true }
}

/// Shared physical API listener capable of zero-downtime hot-reload generation swaps.
pub struct ApiPhysicalListener {
    pub(super) key: PhysicalEndpointKey,
    actual_tcp: Option<SocketAddr>,
    pub(super) state: RwLock<Arc<ApiEndpointState>>,
    pub(super) stop: CancellationToken,
    pub(super) session_stop: CancellationToken,
    pub(super) active_sessions: Arc<std::sync::atomic::AtomicUsize>,
    owner_count: std::sync::atomic::AtomicUsize,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for ApiPhysicalListener {
    fn drop(&mut self) {
        self.shutdown_if_sole_owner();
    }
}

impl ApiPhysicalListener {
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

    pub(super) fn swap_state(&self, next: Arc<ApiEndpointState>) {
        *self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    fn actual_tcp_addr(&self) -> Option<SocketAddr> {
        self.actual_tcp
    }

    fn start(
        key: PhysicalEndpointKey,
        endpoint_plan: NativeApiListenPlan,
        mut initial_state: Arc<ApiEndpointState>,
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
            actual_tcp,
            state: RwLock::new(initial_state),
            stop: stop.clone(),
            session_stop: session_stop.clone(),
            active_sessions,
            owner_count: std::sync::atomic::AtomicUsize::new(1),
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
                    run_listener_loop(
                        worker_phys,
                        endpoint_plan,
                        std_tcp,
                        worker_stop,
                        worker_session_stop,
                        tx,
                    )
                    .await;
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

    pub(super) fn cancel_sessions(&self) {
        self.session_stop.cancel();
    }

    pub(super) fn has_active_sessions(&self) -> bool {
        self.active_sessions.load(Ordering::Acquire) > 0
    }

    fn shutdown_if_sole_owner(&self) {
        self.stop.cancel();
        let join = self
            .join
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = join {
            let _ = handle.join();
        }
    }
}

/// Active ownership handle for all physical listeners started by one Core generation.
pub struct ApiServerOwner {
    listeners: Vec<Arc<ApiPhysicalListener>>,
    addrs: Box<[SocketAddr]>,
    _ui_bundle: Option<Arc<UiBundleManager>>,
    ui_dl_stop: CancellationToken,
    ui_dl_join: Option<JoinHandle<()>>,
}

impl ApiServerOwner {
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            listeners: Vec::new(),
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

    pub fn handoff_handle(&self) -> ApiHandoffHandle {
        ApiHandoffHandle {
            listeners: self.listeners.iter().map(Arc::downgrade).collect(),
        }
    }

    pub fn stop_accepting(&self) {
        for phys in &self.listeners {
            if phys.owner_count.load(Ordering::Acquire) == 1 {
                phys.stop_accepting();
            }
        }
    }

    pub fn cancel_sessions(&self) {
        for phys in &self.listeners {
            if phys.owner_count.load(Ordering::Acquire) == 1 {
                phys.cancel_sessions();
            }
        }
    }

    #[must_use]
    pub fn has_active_sessions(&self) -> bool {
        self.listeners.iter().any(|phys| {
            phys.owner_count.load(Ordering::Acquire) == 1 && phys.has_active_sessions()
        })
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.ui_dl_stop.cancel();
        if let Some(handle) = self.ui_dl_join.take() {
            let _ = handle.join();
        }
        let listeners = std::mem::take(&mut self.listeners);
        let mut sole_owners = Vec::with_capacity(listeners.len());
        for phys in listeners {
            // Only shut down the OS thread/socket if this Core generation is the final owner
            // (i.e. NOT handed off to a succeeding reloaded Core generation!).
            if phys.owner_count.fetch_sub(1, Ordering::AcqRel) == 1 {
                phys.stop_accepting();
                sole_owners.push(phys);
            }
        }
        for sole in sole_owners {
            sole.shutdown_if_sole_owner();
        }
    }
}

impl Drop for ApiServerOwner {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}
