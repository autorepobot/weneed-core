// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::Instant;

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundListenPlan, InboundProtocolPlan, NativeLogLevel,
    OutboundProtocolPlan,
};

use crate::api_hooks::{ApiOutboundGroupController, ApiRouteModeController};
use crate::event_bus::{CapabilityRefresh, EventBus};
use crate::live_reload::LiveReloadRegistry;
use crate::ntp_sync::NtpClock;
use crate::stats_runtime::StatsCollector;

use super::capabilities::Availability;
use super::generation::{RuntimeGenerationState, RuntimeMutationError};
use super::outbounds::ApiOutboundCatalog;
use super::rule_sets::ApiRuleSetEntry;
use super::tcp_diagnostics::{ApiTcpNoDelayDiagnostic, TcpListenerDiagnostics};
use super::ui_bundle::ApiUiNetworkContext;

mod peer_change;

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
                OutboundProtocolPlan::Nowhere(_) => "Nowhere",
                OutboundProtocolPlan::NowhereEgress(_) => "NowhereEgress",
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
    pub allow_interruption: bool,
    /// Accept loss of service if this cutover fails and recovery could not be prepared.
    /// This grant alone never authorizes interruption.
    pub allow_without_recovery: bool,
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
    Blocked(String),
    InvalidConfig(String),
    Prepare(String),
    Start(String),
    /// A failed activation with a separately observed recovery outcome.
    Cutover(super::ApiCutoverFailure),
    Unavailable,
}

/// Receipt of a host-owned reload that may outlive the initiating connection.
pub type ApiReloadFuture = std::pin::Pin<Box<dyn std::future::Future<
    Output = Result<ApiReloadOutcome, ApiReloadFailure>,
> + Send>>;

/// The host initiates the reload outside the calling listener runtime.
pub trait ApiReloadCallback: Send + Sync {
    fn reload(self: Arc<Self>, request: ApiReloadInvoke) -> ApiReloadFuture;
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PublishedView {
    Announced(Availability),
    Pending,
}

struct Bindings {
    handles: ApiBackendHandles,
    availability: Availability,
    callback: Option<Arc<dyn ApiReloadCallback>>,
    publication: Weak<CapabilityRefresh>,
    tcp_diagnostics: Weak<TcpListenerDiagnostics>,
}

impl Bindings {
    fn new(handles: ApiBackendHandles, callback: Option<Arc<dyn ApiReloadCallback>>) -> Self {
        let availability = Availability::from_handles(&handles, callback.is_some());
        Self {
            handles,
            availability,
            callback,
            publication: Weak::new(),
            tcp_diagnostics: Weak::new(),
        }
    }

    fn refresh(&self, changed: bool) -> Option<Arc<CapabilityRefresh>> {
        self.publication.upgrade().filter(|owner| changed && owner.request())
    }
}

/// Shared management-plane control bridge surviving Core hot reloads via [`EventBus`] inheritance.
pub struct ApiControlBridge {
    pub(super) catalog: Arc<super::capabilities::BuildCatalog>,
    selection_permit: Arc<tokio::sync::Semaphore>,
    pub(super) operations: Arc<super::operations::Registry>,
    pub(super) started_at: Instant,
    pub event_bus: Arc<EventBus>,
    gen_state: Arc<RuntimeGenerationState>,
    bindings: RwLock<Bindings>,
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

fn inherited_event_bus() -> Option<Arc<EventBus>> {
    RELOAD_PREPARE_STACK.with(|stack| stack.borrow().last().and_then(|c| c.event_bus.clone()))
}

#[must_use]
pub fn current_or_new_event_bus() -> Arc<EventBus> {
    inherited_event_bus().unwrap_or_else(|| Arc::new(EventBus::new()))
}

/// Only a fresh host may select its retention limit during preparation.
/// A reload or recovery borrows the live bus unchanged until publication.
#[must_use]
pub fn event_bus_for_config(config: &CoreConfigPlan) -> Arc<EventBus> {
    inherited_event_bus().unwrap_or_else(|| {
        Arc::new(EventBus::with_capacity(
            config.limits().management_event_limit(),
        ))
    })
}

impl ApiControlBridge {
    pub fn new(event_bus: Arc<EventBus>, handles: ApiBackendHandles) -> Arc<Self> {
        Self::create(event_bus, handles, None, None)
    }

    pub fn new_inheriting(event_bus: Arc<EventBus>, handles: ApiBackendHandles) -> Arc<Self> {
        let prev = RELOAD_PREPARE_STACK.with(|s| s.borrow().last().and_then(|c| c.prev_bridge.clone()));
        Self::create(event_bus, handles, prev, None)
    }

    /// Evaluate build requirements once. No host callback is retained or
    /// invoked while handling a capability request.
    pub fn new_inheriting_with_support(
        event_bus: Arc<EventBus>,
        handles: ApiBackendHandles,
        support: fn(weneed_config_adapter::creation::Requirement) -> bool,
    ) -> Arc<Self> {
        let prev = RELOAD_PREPARE_STACK.with(|s| s.borrow().last().and_then(|c| c.prev_bridge.clone()));
        Self::create(event_bus, handles, prev, Some(support))
    }

    fn create(
        event_bus: Arc<EventBus>,
        handles: ApiBackendHandles,
        prev: Option<Arc<Self>>,
        support: Option<fn(weneed_config_adapter::creation::Requirement) -> bool>,
    ) -> Arc<Self> {
        use super::capabilities::BuildCatalog;

        if let Some(prev) = prev {
            Arc::new(Self {
                catalog: support.map_or_else(
                    || Arc::clone(&prev.catalog),
                    |probe| Arc::new(BuildCatalog::new(Some(probe))),
                ),
                started_at: prev.started_at,
                operations: Arc::clone(&prev.operations),
                selection_permit: Arc::clone(&prev.selection_permit),
                event_bus,
                gen_state: Arc::clone(&prev.gen_state),
                bindings: RwLock::new(Bindings::new(handles, prev.reload_callback())),
            })
        } else {
            Arc::new(Self {
                catalog: Arc::new(BuildCatalog::new(support)),
                selection_permit: Arc::new(tokio::sync::Semaphore::new(1)),
                started_at: Instant::now(),
                operations: super::operations::Registry::new(&event_bus),
                event_bus,
                gen_state: Arc::new(RuntimeGenerationState::new()),
                bindings: RwLock::new(Bindings::new(handles, None)),
            })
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

    // The parsed request may have waited across a handoff. Check the exact
    // account owner and the calling listener again under write admission.
    pub(super) fn mutate_accounts<T, E>(
        &self,
        expected: Option<u64>,
        accounts: &Arc<crate::inbound_accounts::InboundAccountManager>,
        revoked: &super::CancellationToken,
        apply: impl FnOnce() -> Result<T, E>,
    ) -> Result<(u64, T), RuntimeMutationError<E>> {
        self.gen_state.try_account_mutation(expected, || {
            !revoked.is_cancelled() && self.bindings
                .read().unwrap_or_else(std::sync::PoisonError::into_inner)
                .handles.inbound_accounts.as_ref().is_some_and(|current| Arc::ptr_eq(current, accounts))
        }, |_| apply())
    }

    #[must_use]
    pub fn outbound_groups(&self) -> Option<Arc<dyn ApiOutboundGroupController>> {
        self.handles().outbound_groups
    }

    pub(super) fn outbound_catalog(&self) -> ApiOutboundCatalog {
        self.bindings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .handles
            .outbounds
            .clone()
    }

    pub fn handles(&self) -> ApiBackendHandles {
        self.bindings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .handles
            .clone()
    }

    pub fn update_handles(&self, handles: ApiBackendHandles) {
        let mut next = Availability::from_handles(&handles, false);
        let mut state = self.bindings.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        next.reload = state.callback.is_some().into();
        let refresh = state.refresh(state.availability != next);
        let prior = std::mem::replace(&mut state.handles, handles);
        state.availability = next;
        drop(state);
        drop(prior);
        self.notify_capabilities(refresh);
    }

    pub fn set_dns_observer(
        &self,
        observer: crate::config_driven_dns::ConfiguredNetworkObserver,
    ) {
        let guard = self
            .bindings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.handles.dns_observer.set(observer);
    }

    pub fn set_ui_network(&self, ctx: ApiUiNetworkContext) {
        let mut guard = self
            .bindings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.handles.ui_network = Some(ctx);
    }

    pub(super) fn availability(&self) -> Availability {
        self.bindings.read().unwrap_or_else(std::sync::PoisonError::into_inner).availability
    }

    // A cutover can reassign handles on the retiring bridge before installing
    // listener policy. Defer notification until the authoritative publication.
    pub(super) fn retire_listeners(&self) -> PublishedView {
        let mut state = self.bindings.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.tcp_diagnostics = Weak::new();
        let previous = std::mem::take(&mut state.publication);
        if previous.upgrade().is_some_and(|owner| owner.retire()) {
            PublishedView::Pending
        } else {
            PublishedView::Announced(state.availability)
        }
    }

    /// Read only published TCP listeners with a recorded option failure.
    /// This is a host diagnostic, independent of the management wire formats.
    #[must_use]
    pub fn tcp_no_delay_diagnostics(&self) -> Vec<ApiTcpNoDelayDiagnostic> {
        // Keep retirement from transferring a monitor halfway through this
        // host snapshot. The accept loop does not read or lock these bindings.
        let bindings = self.bindings.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        bindings.tcp_diagnostics.upgrade().map_or_else(Vec::new, |view| view.snapshot())
    }

    pub(super) fn publish_listeners(
        &self,
        token: Weak<CapabilityRefresh>,
        previous: PublishedView,
        policy_changed: bool,
        tcp_diagnostics: Weak<TcpListenerDiagnostics>,
    ) {
        let mut state = self.bindings.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.publication = token;
        state.tcp_diagnostics = tcp_diagnostics;
        let refresh = state.refresh(policy_changed || previous != PublishedView::Announced(state.availability));
        drop(state);
        self.notify_capabilities(refresh);
    }

    fn notify_capabilities(&self, refresh: Option<Arc<CapabilityRefresh>>) {
        if let Some(token) = refresh {
            self.event_bus.publish_capabilities_changed(&token);
        }
    }

    pub fn set_reload_callback(&self, cb: Arc<dyn ApiReloadCallback>) {
        let mut binding = self
            .bindings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = binding.callback.replace(cb);
        binding.availability.reload = true.into();
        let refresh = binding.refresh(previous.is_none());
        drop(binding);
        drop(previous);
        self.notify_capabilities(refresh);
    }

    pub fn reload_callback(&self) -> Option<Arc<dyn ApiReloadCallback>> {
        self.bindings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .callback
            .clone()
    }

    #[must_use]
    pub fn sync_generation(&self, config_gen: u64, has_runtime_mutations: bool) -> bool {
        self.gen_state.sync(config_gen, has_runtime_mutations)
    }
}
