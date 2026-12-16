// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundListenPlan, InboundProtocolPlan, NativeLogLevel,
    OutboundProtocolPlan,
};
use weneed_routing_core::LiveRuleSet;

use crate::api_hooks::{ApiOutboundGroupController, ApiRouteModeController};
use crate::event_bus::EventBus;
use crate::live_reload::LiveReloadRegistry;
use crate::ntp_sync::NtpClock;
use crate::stats_runtime::StatsCollector;

use super::outbounds::ApiOutboundCatalog;
use super::ui_bundle::ApiUiNetworkContext;

#[derive(Clone)]
pub struct ApiRuleSetEntry {
    pub tag: Box<str>,
    pub source: &'static str,
    pub auto_reload: bool,
    pub live: Option<Arc<LiveRuleSet>>,
    updated_tracker: Arc<Mutex<(u64, u64)>>,
}

impl ApiRuleSetEntry {
    pub fn refresh_updated_unix_secs(&self, now_secs: u64) -> Option<u64> {
        let live = self.live.as_ref()?;
        let ver = live.version();
        let mut guard = self
            .updated_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ver == 0 {
            *guard = (0, 0);
            return None;
        }
        if ver != guard.0 || guard.1 == 0 {
            *guard = (ver, now_secs);
        }
        Some(guard.1)
    }
}

/// Static leaf outbound projection exposed on Clash-compatible `/proxies`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApiClashLeafProxy {
    pub tag: Box<str>,
    pub clash_type: &'static str,
    pub udp: bool,
}

/// Live Clash-compatible configuration & outbound metadata snapshot built from `CoreConfigPlan`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApiClashConfigSummary {
    pub port: u16,
    pub socks_port: u16,
    pub mixed_port: u16,
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub allow_lan: bool,
    pub ipv6: bool,
    pub log_level: &'static str,
    pub tun_enabled: bool,
    pub leaf_outbounds: Box<[ApiClashLeafProxy]>,
}

impl Default for ApiClashConfigSummary {
    fn default() -> Self {
        Self {
            port: 0,
            socks_port: 0,
            mixed_port: 0,
            redir_port: 0,
            tproxy_port: 0,
            allow_lan: false,
            ipv6: true,
            log_level: "info",
            tun_enabled: false,
            leaf_outbounds: Box::new([]),
        }
    }
}

impl ApiClashConfigSummary {
    #[must_use]
    pub fn from_config(config: &CoreConfigPlan) -> Self {
        let first_port = |inb: &InboundHandlerPlan| -> Option<u16> {
            inb.ports()
                .first()
                .map(|r| r.from())
                .or_else(|| inb.additional_tcp_listeners().first().map(|s| s.address.port()))
        };
        let mut port = 0u16;
        let mut socks_port = 0u16;
        let mut mixed_port = 0u16;
        let mut redir_port = 0u16;
        let mut tproxy_port = 0u16;
        let mut allow_lan = false;

        for inb in config.inbounds() {
            if !inb.has_listener() {
                continue;
            }
            let p = first_port(inb).unwrap_or(0);
            match inb.protocol() {
                InboundProtocolPlan::Http(_) if port == 0 => port = p,
                InboundProtocolPlan::Socks(_) if socks_port == 0 => socks_port = p,
                InboundProtocolPlan::Mixed(_) if mixed_port == 0 => mixed_port = p,
                InboundProtocolPlan::Redirect(_) if redir_port == 0 => redir_port = p,
                InboundProtocolPlan::Tproxy(_) if tproxy_port == 0 => tproxy_port = p,
                _ => {}
            }
            if !allow_lan {
                let primary_non_loopback = match inb.listen() {
                    InboundListenPlan::Any => !inb.ports().is_empty(),
                    InboundListenPlan::Ip(ip) => !ip.to_canonical().is_loopback(),
                    InboundListenPlan::Localhost => false,
                };
                let extra_non_loopback = inb
                    .additional_tcp_listeners()
                    .iter()
                    .any(|s| !s.address.ip().to_canonical().is_loopback());
                if primary_non_loopback || extra_non_loopback {
                    allow_lan = true;
                }
            }
        }

        let log_level = match config.log().runtime.level {
            NativeLogLevel::Off => "silent",
            NativeLogLevel::Error => "error",
            NativeLogLevel::Warn => "warning",
            NativeLogLevel::Info => "info",
            NativeLogLevel::Debug | NativeLogLevel::Trace => "debug",
        };
        let tun_enabled = !config.tuns().is_empty() || config.tun().is_some();
        let ipv6 = config.tuns().is_empty()
            || config.tuns().iter().any(|t| !t.ipv6_addresses().is_empty());

        let mut leaf_outbounds = Vec::new();
        for out in config.outbounds() {
            let clash_type = match out.protocol() {
                OutboundProtocolPlan::Group(_) => continue,
                OutboundProtocolPlan::Freedom(_) => "Direct",
                OutboundProtocolPlan::Blackhole => "Reject",
                OutboundProtocolPlan::Vless(_) => "VLESS",
                OutboundProtocolPlan::Vmess(_) => "VMess",
                OutboundProtocolPlan::Trojan(_) => "Trojan",
                OutboundProtocolPlan::Shadowsocks(_) => "Shadowsocks",
                OutboundProtocolPlan::Hysteria2(_) => "Hysteria2",
                OutboundProtocolPlan::Tuic(_) => "TUIC",
                OutboundProtocolPlan::Wireguard(_) => "WireGuard",
                OutboundProtocolPlan::Socks(_) => "Socks5",
                OutboundProtocolPlan::Http(_) => "Http",
                OutboundProtocolPlan::AnyTls(_) => "AnyTLS",
                OutboundProtocolPlan::VlessReverse(_) => "VlessReverse",
            };
            leaf_outbounds.push(ApiClashLeafProxy {
                tag: out.tag().into(),
                clash_type,
                udp: out.protocol().relay_capabilities().udp,
            });
        }

        Self {
            port,
            socks_port,
            mixed_port,
            redir_port,
            tproxy_port,
            allow_lan,
            ipv6,
            log_level,
            tun_enabled,
            leaf_outbounds: leaf_outbounds.into_boxed_slice(),
        }
    }
}

/// Request payload dispatched from `POST /api/v1/reload` into the host reload controller.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApiReloadInvoke {
    pub expected_config_gen: Option<u64>,
    pub discard_runtime_mutations: bool,
    pub inline_config_json: Option<String>,
}

/// Successful reload result returned to `POST /api/v1/reload`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApiReloadOutcome {
    pub config_gen: u64,
    pub has_runtime_mutations: bool,
    pub draining_generations: usize,
    pub listener_addrs: Box<[SocketAddr]>,
    pub api_listener_addrs: Box<[SocketAddr]>,
}

/// Failure classification returned by [`ApiReloadCallback`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApiReloadFailure {
    Conflict {
        config_gen: u64,
        has_runtime_mutations: bool,
    },
    InvalidConfig(String),
    Prepare(String),
    Start(String),
    Unavailable,
}

/// Host callback implementing atomic reload from `POST /api/v1/reload`.
pub trait ApiReloadCallback: Send + Sync {
    /// Executes an atomic hot-reload request against the host runtime.
    ///
    /// # Errors
    /// Returns [`ApiReloadFailure`] when generation checks conflict, configuration validation
    /// or listener preparation/startup fails, or reload handling is unavailable.
    fn reload(&self, request: ApiReloadInvoke) -> Result<ApiReloadOutcome, ApiReloadFailure>;
}

/// Result of an optimistic-concurrency control transaction under [`RuntimeGenerationState`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeMutationError<E> {
    Conflict {
        config_gen: u64,
        has_runtime_mutations: bool,
    },
    Inner(E),
}

struct GenerationLockState {
    config_gen: u64,
    has_runtime_mutations: bool,
}

/// Shared optimistic-concurrency generation & dirty-mutation guard synchronized
/// across [`ApiControlBridge`] generations and [`crate::CoreReloadHost`].
pub struct RuntimeGenerationState {
    state: Mutex<GenerationLockState>,
    config_gen_atomic: AtomicU64,
    has_runtime_mutations_atomic: AtomicBool,
}

impl Default for RuntimeGenerationState {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeGenerationState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(GenerationLockState {
                config_gen: 1,
                has_runtime_mutations: false,
            }),
            config_gen_atomic: AtomicU64::new(1),
            has_runtime_mutations_atomic: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub fn config_gen(&self) -> u64 {
        self.config_gen_atomic.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn has_runtime_mutations(&self) -> bool {
        self.has_runtime_mutations_atomic.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn snapshot(&self) -> (u64, bool) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.config_gen, guard.has_runtime_mutations)
    }

    /// Runs `f` under the generation lock if `expected_gen` matches, then increments `config_gen`
    /// and marks runtime mutations dirty.
    ///
    /// # Errors
    /// Returns [`RuntimeMutationError::Conflict`] if `expected_gen` does not match the current
    /// generation, or [`RuntimeMutationError::Inner`] if `f` returns an error.
    pub fn try_mutate<T, E>(
        &self,
        expected_gen: Option<u64>,
        f: impl FnOnce(u64) -> Result<T, E>,
    ) -> Result<(u64, T), RuntimeMutationError<E>> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if expected_gen.is_some_and(|exp| exp != guard.config_gen) {
            return Err(RuntimeMutationError::Conflict {
                config_gen: guard.config_gen,
                has_runtime_mutations: guard.has_runtime_mutations,
            });
        }
        let val = f(guard.config_gen).map_err(RuntimeMutationError::Inner)?;
        guard.config_gen = guard.config_gen.saturating_add(1);
        guard.has_runtime_mutations = true;
        self.config_gen_atomic
            .store(guard.config_gen, Ordering::Release);
        self.has_runtime_mutations_atomic
            .store(true, Ordering::Release);
        Ok((guard.config_gen, val))
    }

    /// Runs a read/check closure `f` under the generation lock if `expected_gen` matches.
    ///
    /// # Errors
    /// Returns [`RuntimeMutationError::Conflict`] if `expected_gen` does not match the current
    /// generation, or [`RuntimeMutationError::Inner`] if `f` returns an error.
    pub fn try_checked<T, E>(
        &self,
        expected_gen: Option<u64>,
        f: impl FnOnce(u64, bool) -> Result<T, E>,
    ) -> Result<(u64, bool, T), RuntimeMutationError<E>> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if expected_gen.is_some_and(|exp| exp != guard.config_gen) {
            return Err(RuntimeMutationError::Conflict {
                config_gen: guard.config_gen,
                has_runtime_mutations: guard.has_runtime_mutations,
            });
        }
        let val = f(guard.config_gen, guard.has_runtime_mutations)
            .map_err(RuntimeMutationError::Inner)?;
        Ok((guard.config_gen, guard.has_runtime_mutations, val))
    }

    pub fn mark_manual_mutation(&self) -> u64 {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config_gen = guard.config_gen.saturating_add(1);
        guard.has_runtime_mutations = true;
        self.config_gen_atomic
            .store(guard.config_gen, Ordering::Release);
        self.has_runtime_mutations_atomic
            .store(true, Ordering::Release);
        guard.config_gen
    }

    pub fn sync(&self, config_gen: u64, has_runtime_mutations: bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config_gen = config_gen;
        guard.has_runtime_mutations = has_runtime_mutations;
        self.config_gen_atomic.store(config_gen, Ordering::Release);
        self.has_runtime_mutations_atomic
            .store(has_runtime_mutations, Ordering::Release);
    }

    /// Validates reload preconditions (`expectedConfigGen` and uncommitted runtime mutations).
    ///
    /// # Errors
    /// Returns `(current_config_gen, has_runtime_mutations)` when rejected with `409 Conflict`.
    pub fn check_reload_precondition(
        &self,
        expected_gen: Option<u64>,
        discard_mutations: bool,
        is_signal: bool,
    ) -> Result<bool, (u64, bool)> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if expected_gen.is_some_and(|exp| exp != guard.config_gen) {
            return Err((guard.config_gen, guard.has_runtime_mutations));
        }
        if guard.has_runtime_mutations
            && expected_gen.is_none()
            && !discard_mutations
            && !is_signal
        {
            return Err((guard.config_gen, guard.has_runtime_mutations));
        }
        Ok(guard.has_runtime_mutations)
    }

    pub fn commit_reload(&self) -> u64 {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.config_gen = guard.config_gen.saturating_add(1);
        guard.has_runtime_mutations = false;
        self.config_gen_atomic
            .store(guard.config_gen, Ordering::Release);
        self.has_runtime_mutations_atomic
            .store(false, Ordering::Release);
        guard.config_gen
    }
}

#[derive(Clone)]
pub struct ApiBackendHandles {
    pub stats: Arc<StatsCollector>,
    pub route_mode: Option<Arc<dyn ApiRouteModeController>>,
    pub outbound_groups: Option<Arc<dyn ApiOutboundGroupController>>,
    pub ntp_clock: Option<Arc<NtpClock>>,
    pub live_reload: Option<Arc<LiveReloadRegistry>>,
    pub rule_sets: Box<[ApiRuleSetEntry]>,
    pub inbound_accounts: Option<Arc<crate::inbound_accounts::InboundAccountManager>>,
    pub outbounds: ApiOutboundCatalog,
    pub clash_summary: ApiClashConfigSummary,
    pub dns_observer: Arc<OnceLock<crate::config_driven_dns::ConfiguredNetworkObserver>>,
    pub log_runtime: Option<Arc<crate::LogRuntime>>,
    pub ui_network: Option<ApiUiNetworkContext>,
    pub resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum SelectionJobError {
    Revoked,
    WorkerUnavailable,
}

/// Shared management-plane control bridge surviving Core hot reloads via [`EventBus`] inheritance.
pub struct ApiControlBridge {
    selection_permit: Arc<tokio::sync::Semaphore>,
    pub(super) started_at: Instant,
    pub event_bus: Arc<EventBus>,
    gen_state: Arc<RuntimeGenerationState>,
    handles: RwLock<ApiBackendHandles>,
    reload_cb: RwLock<Option<Arc<dyn ApiReloadCallback>>>,
}

#[derive(Clone, Default)]
struct ReloadPrepareContext {
    event_bus: Option<Arc<EventBus>>,
    prev_bridge: Option<Arc<ApiControlBridge>>,
}

thread_local! {
    static RELOAD_PREPARE_STACK: RefCell<Vec<ReloadPrepareContext>> = const { RefCell::new(Vec::new()) };
}

pub struct ReloadPrepareGuard {
    pushed: bool,
}

impl Drop for ReloadPrepareGuard {
    fn drop(&mut self) {
        if self.pushed {
            let _ = RELOAD_PREPARE_STACK.try_with(|s| {
                let _ = s.borrow_mut().pop();
            });
        }
    }
}

#[must_use]
pub fn enter_reload_prepare_scope(
    event_bus: Option<Arc<EventBus>>,
    prev_bridge: Option<Arc<ApiControlBridge>>,
) -> ReloadPrepareGuard {
    RELOAD_PREPARE_STACK.with(|s| {
        s.borrow_mut().push(ReloadPrepareContext {
            event_bus,
            prev_bridge,
        });
    });
    ReloadPrepareGuard { pushed: true }
}

#[must_use]
pub fn current_or_new_event_bus() -> Arc<EventBus> {
    RELOAD_PREPARE_STACK.with(|s| {
        s.borrow()
            .last()
            .and_then(|c| c.event_bus.clone())
            .unwrap_or_else(|| Arc::new(EventBus::new()))
    })
}

#[must_use]
pub fn api_rule_set_entries(config: &CoreConfigPlan) -> Box<[ApiRuleSetEntry]> {
    let Some(rs) = config.rule_sets() else {
        return Box::new([]);
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut entries = Vec::with_capacity(
        rs.local_reloads.len()
            + rs.remote_groups
                .iter()
                .map(|g| g.declarations.len())
                .sum::<usize>(),
    );
    for local in &rs.local_reloads {
        let ver = local.live.version();
        let initial_ts = if ver > 0 { now_secs } else { 0 };
        entries.push(ApiRuleSetEntry {
            tag: local.tag.clone(),
            source: "local",
            auto_reload: true,
            live: Some(Arc::clone(&local.live)),
            updated_tracker: Arc::new(Mutex::new((ver, initial_ts))),
        });
    }
    for group in &rs.remote_groups {
        for decl in &group.declarations {
            let ver = decl.live.version();
            let initial_ts = if ver > 0 { now_secs } else { 0 };
            entries.push(ApiRuleSetEntry {
                tag: decl.tag.clone(),
                source: "remote",
                auto_reload: decl.update_interval.is_some(),
                live: Some(Arc::clone(&decl.live)),
                updated_tracker: Arc::new(Mutex::new((ver, initial_ts))),
            });
        }
    }
    entries.into_boxed_slice()
}

impl ApiControlBridge {
    pub fn new(event_bus: Arc<EventBus>, handles: ApiBackendHandles) -> Arc<Self> {
        Arc::new(Self {
            selection_permit: Arc::new(tokio::sync::Semaphore::new(1)),
            started_at: Instant::now(),
            event_bus,
            gen_state: Arc::new(RuntimeGenerationState::new()),
            handles: RwLock::new(handles),
            reload_cb: RwLock::new(None),
        })
    }

    pub fn new_inheriting(event_bus: Arc<EventBus>, handles: ApiBackendHandles) -> Arc<Self> {
        let prev = RELOAD_PREPARE_STACK.with(|s| s.borrow().last().and_then(|c| c.prev_bridge.clone()));
        if let Some(prev) = prev {
            Arc::new(Self {
                started_at: prev.started_at,
                selection_permit: Arc::clone(&prev.selection_permit),
                event_bus,
                gen_state: Arc::clone(&prev.gen_state),
                handles: RwLock::new(handles),
                reload_cb: RwLock::new(prev.reload_callback()),
            })
        } else {
            Self::new(event_bus, handles)
        }
    }

    // Keep at most one blocking job per management plane, even across handoff or
    // a disconnected client. The permit lives until the synchronous commit ends.
    pub(super) async fn run_selection<T: Send + 'static>(
        self: &Arc<Self>,
        revoked: &super::CancellationToken,
        commit: impl FnOnce(ApiBackendHandles) -> T + Send + 'static,
    ) -> Result<T, SelectionJobError> {
        let permit = tokio::select! {
            biased;
            () = revoked.cancelled() => return Err(SelectionJobError::Revoked),
            permit = Arc::clone(&self.selection_permit).acquire_owned() => {
                permit.map_err(|_| SelectionJobError::WorkerUnavailable)?
            }
        };
        if revoked.is_cancelled() {
            return Err(SelectionJobError::Revoked);
        }
        let bridge = Arc::clone(self);
        let revoked = revoked.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            // Both the selection queue and the blocking pool may span a reload.
            // Check the original admission after taking the current backend snapshot.
            let handles = bridge.handles();
            if revoked.is_cancelled() {
                return Err(SelectionJobError::Revoked);
            }
            Ok(commit(handles))
        })
        .await
        .map_err(|_| SelectionJobError::WorkerUnavailable)?
    }

    #[must_use]
    pub fn config_gen(&self) -> u64 {
        self.gen_state.config_gen()
    }

    #[must_use]
    pub fn has_runtime_mutations(&self) -> bool {
        self.gen_state.has_runtime_mutations()
    }

    #[must_use]
    pub fn generation_state(&self) -> &Arc<RuntimeGenerationState> {
        &self.gen_state
    }

    #[must_use]
    pub fn outbound_groups(&self) -> Option<Arc<dyn ApiOutboundGroupController>> {
        self.handles().outbound_groups
    }

    pub(super) fn outbound_catalog(&self) -> ApiOutboundCatalog {
        self.handles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outbounds
            .clone()
    }

    pub fn handles(&self) -> ApiBackendHandles {
        self.handles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn update_handles(&self, handles: ApiBackendHandles) {
        *self
            .handles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = handles;
    }

    pub fn set_dns_observer(
        &self,
        observer: crate::config_driven_dns::ConfiguredNetworkObserver,
    ) {
        let guard = self
            .handles
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.dns_observer.set(observer);
    }

    pub fn set_ui_network(&self, ctx: ApiUiNetworkContext) {
        let mut guard = self
            .handles
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.ui_network = Some(ctx);
    }

    pub fn set_reload_callback(&self, cb: Arc<dyn ApiReloadCallback>) {
        *self
            .reload_cb
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cb);
    }

    pub fn reload_callback(&self) -> Option<Arc<dyn ApiReloadCallback>> {
        self.reload_cb
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn sync_generation(&self, config_gen: u64, has_runtime_mutations: bool) {
        self.gen_state.sync(config_gen, has_runtime_mutations);
    }
}
