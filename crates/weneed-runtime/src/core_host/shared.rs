// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CoreNativeRawSocksObserver, CoreNativeRawSocksSnapshot};
use super::{
    Arc, CancellationToken, Condvar, ConfiguredNetworkCancellation, CoreLifecycleState,
    CoreRunReport, CoreStatus, CoreWaitError, Duration, Instant,
    JoinHandle, Mutex, MutexGuard, SocketAddr, thread,
};

pub(super) enum SupervisorJoinState {
    NotInstalled,
    Available(JoinHandle<()>),
    Joining,
    Joined { panicked: bool },
}

pub(super) struct StartupTimeoutWatchdog {
    pub(super) started: Instant,
    pub(super) timeout: Option<Duration>,
    pub(super) disarm: Option<std::sync::mpsc::Sender<()>>,
    pub(super) join: Option<JoinHandle<()>>,
}

impl StartupTimeoutWatchdog {
    pub(super) fn start(timeout: Option<Duration>, shared: &Arc<CoreShared>) -> Self {
        let started = Instant::now();
        let Some(budget) = timeout else {
            return Self {
                started,
                timeout: None,
                disarm: None,
                join: None,
            };
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let shared_wd = Arc::clone(shared);
        let join = thread::Builder::new()
            .name("weneed-startup-watchdog".to_owned())
            .spawn(move || {
                if matches!(
                    rx.recv_timeout(budget),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    *lock_recover(&shared_wd.startup_timed_out) = Some(budget);
                    shared_wd.request_shutdown();
                }
            })
            .ok();
        Self {
            started,
            timeout: Some(budget),
            disarm: Some(tx),
            join,
        }
    }

    pub(super) fn disarm(&mut self) {
        drop(self.disarm.take());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }

    pub(super) fn expired_timeout(&self, shared: &CoreShared) -> Option<Duration> {
        if let Some(timeout) = *lock_recover(&shared.startup_timed_out) {
            return Some(timeout);
        }
        self.timeout.filter(|budget| self.started.elapsed() > *budget)
    }
}

impl Drop for StartupTimeoutWatchdog {
    fn drop(&mut self) {
        self.disarm();
    }
}

#[derive(Clone, Copy)]
struct Retirement {
    started: Instant,
    grace: Option<Duration>,
}

pub(super) struct CoreSharedState {
    pub(super) network_monitor: Option<crate::NetworkMonitorObserver>,
    pub(super) lifecycle: CoreLifecycleState,
    pub(super) shutdown_requested: bool,
    pub(super) shutdown_started_at: Option<Instant>,
    retirement: Option<Retirement>,
    pub(super) network_cancellation: Option<(ConfiguredNetworkCancellation, Duration)>,
    pub(super) native_raw_observer: Option<Arc<CoreNativeRawSocksObserver>>,
    pub(super) vless: Vec<crate::vless_reports::VlessReportSource>,
    pub(super) report: Option<Arc<CoreRunReport>>,
    pub(super) join: SupervisorJoinState,
    pub(super) owner_alive: bool,
}

pub(super) struct CoreShared {
    #[cfg(feature = "tun-tcp")]
    tun_startup: Option<crate::tun_runtime_bridge::TunStartup>,
    pub(super) cancellation: CancellationToken,
    pub(super) service_cancellation: CancellationToken,
    pub(super) skip_shutdown_drain: std::sync::atomic::AtomicBool,
    pub(super) stats: Arc<crate::stats_runtime::StatsCollector>,
    pub(super) event_bus: Arc<crate::EventBus>,
    pub(super) resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    pub(super) configured_limits: weneed_config_adapter::GeneralLimits,
    pub(super) live_reload: Mutex<Option<Arc<crate::live_reload::LiveReloadRegistry>>>,
    pub(super) state_store: Mutex<Option<Arc<crate::config_driven_dns::state_store::StateStore>>>,
    pub(super) fake_ip_registry: Mutex<Option<Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>>>,
    pub(super) outbound_groups: Mutex<Option<Arc<crate::OutboundGroupRegistry>>>,
    pub(super) ntp_clock: Mutex<Option<Arc<crate::ntp_sync::NtpClock>>>,
    pub(super) route_mode: Mutex<Option<Arc<crate::RouteModeController>>>,
    pub(super) log_runtime: Mutex<Option<Arc<crate::LogRuntime>>>,
    pub(super) api_bridge: Mutex<Option<Arc<crate::api_runtime::ApiControlBridge>>>,
    pub(super) api_handoff: Mutex<Option<crate::api_runtime::ApiHandoffHandle>>,
    rule_updates: Mutex<Option<crate::rule_set_manager::UpdateLease>>,
    pub(super) api_addrs: Mutex<Box<[SocketAddr]>>,
    pub(super) system_proxy_handoff: Mutex<Option<crate::system_proxy::SystemProxyHandoffHandle>>,
    pub(super) linux_netns_handoff: Mutex<Option<crate::netns_runtime::LinuxNetnsHandoffHandle>>,
    pub(super) reverse_handoff: Mutex<Option<weneed_protocols::reverse::ReverseReloadHandoffHandle>>,
    pub(super) startup_timed_out: Mutex<Option<Duration>>,
    pub(super) listeners: super::stream_listeners::StreamListeners,
    pub(super) state: Mutex<CoreSharedState>,
    pub(super) changed: Condvar,
}

impl CoreShared {
    pub(super) fn new() -> Self {
        Self {
            #[cfg(feature = "tun-tcp")]
            tun_startup: None,
            cancellation: CancellationToken::new(),
            service_cancellation: CancellationToken::new(),
            skip_shutdown_drain: std::sync::atomic::AtomicBool::new(false),
            stats: Arc::new(crate::stats_runtime::StatsCollector::disabled()),
            event_bus: Arc::new(crate::EventBus::new()),
            resource_budgets: crate::connection_budget::CoreResourceBudgets::from_limits(
                weneed_config_adapter::GeneralLimits::default(),
            ),
            configured_limits: weneed_config_adapter::GeneralLimits::default(),
            live_reload: Mutex::new(None),
            state_store: Mutex::new(None),
            fake_ip_registry: Mutex::new(None),
            outbound_groups: Mutex::new(None),
            ntp_clock: Mutex::new(None),
            route_mode: Mutex::new(None),
            log_runtime: Mutex::new(None),
            api_bridge: Mutex::new(None),
            api_handoff: Mutex::new(None),
            rule_updates: Mutex::new(None),
            api_addrs: Mutex::new(Box::new([])),
            system_proxy_handoff: Mutex::new(None),
            linux_netns_handoff: Mutex::new(None),
            reverse_handoff: Mutex::new(None),
            startup_timed_out: Mutex::new(None),
            listeners: super::stream_listeners::StreamListeners::default(),
            state: Mutex::new(CoreSharedState {
                network_monitor: None,
                lifecycle: CoreLifecycleState::Prepared,
                shutdown_requested: false,
                shutdown_started_at: None,
                retirement: None,
                network_cancellation: None,
                native_raw_observer: None,
                vless: Vec::new(),
                report: None,
                join: SupervisorJoinState::NotInstalled,
                owner_alive: true,
            }),
            changed: Condvar::new(),
        }
    }

    #[cfg(all(feature = "tun-tcp", any(windows, unix)))]
    pub(super) fn with_tun_startup(mut self, startup: crate::tun_runtime_bridge::TunStartup) -> Self {
        self.tun_startup = Some(startup);
        self
    }

    pub(super) fn with_stats(mut self, stats: Arc<crate::stats_runtime::StatsCollector>) -> Self {
        self.stats = stats;
        self
    }

    pub(super) fn with_event_bus(mut self, bus: Arc<crate::EventBus>) -> Self {
        self.event_bus = bus;
        self
    }

    pub(super) fn with_resource_budgets(
        mut self,
        budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
        configured_limits: weneed_config_adapter::GeneralLimits,
    ) -> Self {
        self.resource_budgets = budgets;
        self.configured_limits = configured_limits;
        self
    }

    pub(super) fn event_bus(&self) -> Arc<crate::EventBus> {
        Arc::clone(&self.event_bus)
    }

    pub(super) fn install_api_bridge(&self, bridge: Option<Arc<crate::api_runtime::ApiControlBridge>>) {
        if bridge.is_some() {
            *lock_recover(&self.api_bridge) = bridge;
        }
    }

    pub(super) fn api_bridge(&self) -> Option<Arc<crate::api_runtime::ApiControlBridge>> {
        lock_recover(&self.api_bridge).clone()
    }

    pub(super) fn install_rule_updates(&self, updates: Option<crate::rule_set_manager::UpdateLease>) {
        *lock_recover(&self.rule_updates) = updates;
    }

    pub(super) fn rule_updates(&self) -> Option<crate::rule_set_manager::UpdateLease> {
        lock_recover(&self.rule_updates).clone()
    }

    pub(super) fn install_api_handoff(&self, handoff: Option<crate::api_runtime::ApiHandoffHandle>) {
        *lock_recover(&self.api_handoff) = handoff;
    }

    pub(super) fn api_handoff(&self) -> Option<crate::api_runtime::ApiHandoffHandle> {
        lock_recover(&self.api_handoff).clone()
    }

    pub(super) fn install_system_proxy_handoff(
        &self,
        handoff: Option<crate::system_proxy::SystemProxyHandoffHandle>,
    ) {
        *lock_recover(&self.system_proxy_handoff) = handoff;
    }

    pub(super) fn stop_accepting_listeners(&self) {
        #[cfg(feature = "tun-tcp")]
        if let Some(startup) = &self.tun_startup {
            startup.close_packet_admission();
        }
        if !self.listeners.stop(Duration::from_secs(2)) {
            self.emit_runtime_warning("listener stop pending beyond the shutdown admission deadline");
        }
    }

    pub(super) fn system_proxy_handoff(&self) -> Option<crate::system_proxy::SystemProxyHandoffHandle> {
        lock_recover(&self.system_proxy_handoff).clone()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn install_linux_netns_handoff(
        &self,
        handoff: Option<crate::netns_runtime::LinuxNetnsHandoffHandle>,
    ) {
        *lock_recover(&self.linux_netns_handoff) = handoff;
    }

    pub(super) fn linux_netns_handoff(&self) -> Option<crate::netns_runtime::LinuxNetnsHandoffHandle> {
        lock_recover(&self.linux_netns_handoff).clone()
    }

    pub(super) fn install_reverse_handoff(
        &self,
        handoff: Option<weneed_protocols::reverse::ReverseReloadHandoffHandle>,
    ) {
        *lock_recover(&self.reverse_handoff) = handoff;
    }

    pub(super) fn reverse_handoff(
        &self,
    ) -> Option<weneed_protocols::reverse::ReverseReloadHandoffHandle> {
        lock_recover(&self.reverse_handoff).clone()
    }

    pub(super) fn set_api_addrs(&self, addrs: &[SocketAddr]) {
        *lock_recover(&self.api_addrs) = addrs.to_vec().into_boxed_slice();
    }

    pub(super) fn api_addrs(&self) -> Box<[SocketAddr]> {
        lock_recover(&self.api_addrs).clone()
    }

    pub(super) fn set_live_reload(&self, registry: Arc<crate::live_reload::LiveReloadRegistry>) {
        *lock_recover(&self.live_reload) = Some(registry);
    }

    pub(super) fn live_reload(&self) -> Option<Arc<crate::live_reload::LiveReloadRegistry>> {
        lock_recover(&self.live_reload).clone()
    }

    pub(super) fn install_state_store(
        &self,
        store: Option<Arc<crate::config_driven_dns::state_store::StateStore>>,
    ) {
        if store.is_some() {
            *lock_recover(&self.state_store) = store;
        }
    }

    pub(super) fn state_store(&self) -> Option<Arc<crate::config_driven_dns::state_store::StateStore>> {
        lock_recover(&self.state_store).clone()
    }

    pub(super) fn clear_state_store(&self) {
        *lock_recover(&self.state_store) = None;
        *lock_recover(&self.fake_ip_registry) = None;
    }

    pub(super) fn install_fake_ip_registry(
        &self,
        registry: Option<Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>>,
    ) {
        if registry.is_some() {
            *lock_recover(&self.fake_ip_registry) = registry;
        }
    }

    pub(super) fn fake_ip_registry(
        &self,
    ) -> Option<Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>> {
        lock_recover(&self.fake_ip_registry).clone()
    }

    pub(super) fn install_outbound_groups(&self, groups: Option<Arc<crate::OutboundGroupRegistry>>) {
        if groups.is_some() {
            *lock_recover(&self.outbound_groups) = groups;
        }
    }

    pub(super) fn outbound_groups(&self) -> Option<Arc<crate::OutboundGroupRegistry>> {
        lock_recover(&self.outbound_groups).clone()
    }

    pub(super) fn install_ntp_clock(&self, clock: Option<Arc<crate::ntp_sync::NtpClock>>) {
        if clock.is_some() {
            *lock_recover(&self.ntp_clock) = clock;
        }
    }

    pub(super) fn ntp_clock(&self) -> Option<Arc<crate::ntp_sync::NtpClock>> {
        lock_recover(&self.ntp_clock).clone()
    }

    pub(super) fn install_route_mode(&self, route_mode: Option<Arc<crate::RouteModeController>>) {
        if route_mode.is_some() {
            *lock_recover(&self.route_mode) = route_mode;
        }
    }

    pub(super) fn route_mode(&self) -> Option<Arc<crate::RouteModeController>> {
        lock_recover(&self.route_mode).clone()
    }

    pub(super) fn install_log_runtime(&self, log_runtime: Option<Arc<crate::LogRuntime>>) {
        if log_runtime.is_some() {
            *lock_recover(&self.log_runtime) = log_runtime;
        }
    }

    pub(super) fn log_runtime(&self) -> Option<Arc<crate::LogRuntime>> {
        lock_recover(&self.log_runtime).clone()
    }

    pub(super) fn emit_runtime_warning(&self, msg: &str) {
        if let Some(log) = self.log_runtime() {
            log.emit_runtime(weneed_config_adapter::NativeLogLevel::Warn, "core", msg);
        }
    }

    pub(super) fn status(&self) -> CoreStatus {
        let state = lock_recover(&self.state);
        CoreStatus {
            state: state.lifecycle,
            shutdown_requested: state.shutdown_requested,
            terminal_report_available: state.report.is_some(),
        }
    }

    pub(super) fn transition_starting(&self) {
        let mut state = lock_recover(&self.state);
        debug_assert_eq!(state.lifecycle, CoreLifecycleState::Prepared);
        state.lifecycle = CoreLifecycleState::Starting;
        self.changed.notify_all();
    }

    pub(super) fn skip_shutdown_drain(&self) {
        self.skip_shutdown_drain
            .store(true, std::sync::atomic::Ordering::Release);
        self.changed.notify_all();
    }

    pub(super) fn cancel_services(&self) {
        self.service_cancellation.cancel();
    }

    pub(super) fn retire_after_drain(&self, grace: Option<Duration>) {
        self.skip_shutdown_drain();
        let mut state = lock_recover(&self.state);
        state.retirement = Some(Retirement { started: Instant::now(), grace });
        self.changed.notify_all();
    }

    pub(super) fn retirement_due(&self) -> bool {
        let Some(retiring) = lock_recover(&self.state).retirement else {
            return false;
        };
        let interrupt = retiring.grace.is_some_and(|limit| retiring.started.elapsed() >= limit);
        (interrupt || !self.has_sessions_matching(CoreNativeRawSocksObserver::has_reload_work))
            && self.try_finish_reverse_reload(interrupt)
    }

    pub(super) fn try_finish_reverse_reload(&self, interrupt: bool) -> bool {
        self.reverse_handoff().is_none_or(|handle| handle.pools.try_finish_reload(interrupt))
    }

    pub(super) fn wait_poll_or_shutdown(&self, interval: Duration) {
        let state = lock_recover(&self.state);
        if state.shutdown_requested || self.cancellation.is_cancelled() {
            return;
        }
        let draining = state.retirement.is_some();
        let interval = if draining { interval.min(Duration::from_millis(25)) } else { interval };
        drop(self.changed.wait_timeout_while(state, interval, |s| {
            !s.shutdown_requested && s.retirement.is_some() == draining
        }));
    }

    #[cfg(all(feature = "tun-tcp", feature = "quic"))]
    pub(super) fn retire_idle_tun(&self) -> crate::tcp_outbound::raw::IdleQuicRelease {
        self.tun_startup.as_ref().map_or_default(crate::tun_runtime_bridge::TunStartup::retire_idle)
    }

    pub(super) fn has_active_sessions(&self) -> bool {
        self.has_sessions_matching(CoreNativeRawSocksObserver::has_active_ingress)
    }

    fn has_sessions_matching(&self, busy: fn(&CoreNativeRawSocksObserver) -> bool) -> bool {
        if self.listeners.busy() || self.stats.has_connection_drain_work() {
            return true;
        }
        #[cfg(feature = "tun-tcp")]
        if self
            .device_sessions()
            .is_some_and(crate::tun_runtime_bridge::TunSessions::has_active_sessions)
        {
            return true;
        }
        let state = lock_recover(&self.state);
        state.native_raw_observer.as_deref().is_some_and(busy)
            || state.vless.iter().any(|inbound| inbound.state.raw.snapshot().active > 0)
    }

    pub(super) fn request_shutdown(&self) {
        if let Some(registry) = self.live_reload() {
            registry.retire_certificate_publication();
        }
        let now = Instant::now();
        #[cfg(feature = "tun-tcp")]
        let pending = self.tun_startup.as_ref().and_then(|startup| startup.cancel_pending(now));
        let (network_cancellation, cancel_services_now) = {
            let mut state = lock_recover(&self.state);
            let cancel_network_now = state.lifecycle == CoreLifecycleState::Starting;
            // Repeated shutdown requests must not interrupt an ongoing drain.
            let cancel_services_now = matches!(state.lifecycle,
                CoreLifecycleState::Starting | CoreLifecycleState::Prepared | CoreLifecycleState::Parsed);
            state.shutdown_requested = true;
            match state.lifecycle {
                CoreLifecycleState::Starting => {
                    state.shutdown_started_at.get_or_insert(now);
                }
                CoreLifecycleState::Running => {
                    state.lifecycle = CoreLifecycleState::Stopping;
                    state.shutdown_started_at.get_or_insert(now);
                }
                CoreLifecycleState::Parsed
                | CoreLifecycleState::Prepared
                | CoreLifecycleState::Stopping
                | CoreLifecycleState::Stopped
                | CoreLifecycleState::StartFailedRolledBack => {}
            }
            (
                state
                    .network_cancellation
                    .as_ref()
                    .filter(|_| cancel_network_now)
                    .map(|(handle, timeout)| {
                        let deadline = state
                            .shutdown_started_at
                            .and_then(|at| at.checked_add(*timeout));
                        (handle.clone(), deadline)
                    }),
                cancel_services_now,
            )
        };
        #[cfg(feature = "tun-tcp")]
        if let Some(stop) = pending {
            stop.request();
        }
        self.cancellation.cancel();
        if cancel_services_now {
            self.cancel_services();
        }
        self.changed.notify_all();
        if let Some((handle, deadline)) = network_cancellation {
            handle.cancel_with_deadline(deadline);
        }
    }

    pub(super) fn install_network_cancellation(
        &self,
        cancellation: &ConfiguredNetworkCancellation,
        timeout: Duration,
    ) {
        let (cancel_now, deadline) = {
            let mut state = lock_recover(&self.state);
            debug_assert!(state.network_cancellation.is_none());
            state.network_cancellation = Some((cancellation.clone(), timeout));
            (
                state.shutdown_requested || self.cancellation.is_cancelled(),
                state
                    .shutdown_started_at
                    .and_then(|at| at.checked_add(timeout)),
            )
        };
        if cancel_now {
            cancellation.cancel_with_deadline(deadline);
        }
    }

    pub(super) fn install_native_raw_observer(
        &self,
        observer: Arc<CoreNativeRawSocksObserver>,
        vless: Vec<crate::vless_reports::VlessReportSource>,
    ) {
        let mut state = lock_recover(&self.state);
        debug_assert!(state.native_raw_observer.is_none());
        state.native_raw_observer = Some(observer);
        state.vless = vless;
    }

    pub(super) fn unexpected_vless_exit(&self) -> Option<usize> {
        let mut state = lock_recover(&self.state);
        if state.shutdown_requested {
            return None;
        }
        let inbound = state.vless.iter_mut().find(|inbound| {
            inbound.state.raw.accept_failed_since_start()
                || (!inbound.stop_requested && inbound.state.stop.is_cancelled())
        })?;
        inbound.unexpected_exit = true;
        Some(inbound.index)
    }

    pub(super) fn vless_report(&self) -> Option<crate::VlessServerCoreReport> {
        crate::vless_reports::VlessReportSource::terminal(&lock_recover(&self.state).vless)
    }

    pub(super) fn observe_native_rollback_start(&self, started: Instant) {
        let mut state = lock_recover(&self.state);
        state.shutdown_started_at = Some(
            state
                .shutdown_started_at
                .map_or(started, |earlier| earlier.min(started)),
        );
    }



    /// The physical TUN owner publishes readiness first. Only this host's
    /// successful publication exposes its proxy history to an external reader.
    #[cfg(feature = "tun-tcp")]
    fn device_sessions(&self) -> Option<&crate::tun_runtime_bridge::TunSessions> {
        let startup = self.tun_startup.as_ref()?;
        if !matches!(
            lock_recover(&self.state).lifecycle,
            CoreLifecycleState::Running
                | CoreLifecycleState::Stopping
                | CoreLifecycleState::Stopped
        ) {
            return None;
        }
        startup.sessions()
    }

    #[cfg(feature = "tun-tcp")]
    pub(super) fn tun_session_snapshot(&self) -> Option<crate::TunSessionSnapshot> {
        self.device_sessions()?.packets()
    }

    #[cfg(feature = "tun-tcp")]
    pub(super) fn cohosted_report(&self) -> Option<&super::CoreNativeRawSocksReport> {
        self.device_sessions()?.proxy_report()
    }

    pub(super) fn session_history(
        &self,
    ) -> Option<Arc<crate::core_host_raw_native::SessionHistory>> {
        #[cfg(feature = "tun-tcp")]
        if self.tun_startup.is_some() {
            return self.device_sessions()?.history();
        }
        lock_recover(&self.state)
            .native_raw_observer
            .as_ref()
            .map(|observer| observer.history())
    }

    pub(super) fn drain_native_raw_socks_sessions(
        &self,
    ) -> Vec<crate::core_host_raw_native::CoreNativeRawSocksSessionRecord> {
        self.session_history()
            .map_or_else(Vec::new, |history| history.drain_sessions())
    }

    pub(super) fn native_raw_socks_snapshot(&self) -> Option<CoreNativeRawSocksSnapshot> {
        let observer = {
            let state = lock_recover(&self.state);
            if let Some(report) = state
                .report
                .as_ref()
                .and_then(|report| report.native_raw_socks())
            {
                return Some(report.snapshot);
            }
            state.native_raw_observer.clone()
        };
        #[cfg(feature = "tun-tcp")]
        if self.tun_startup.is_some() {
            return self.device_sessions()?.proxy_snapshot();
        }
        observer.map(|observer| observer.snapshot())
    }

    pub(super) fn install_supervisor(&self, handle: JoinHandle<()>) {
        let mut state = lock_recover(&self.state);
        debug_assert!(matches!(state.join, SupervisorJoinState::NotInstalled));
        state.join = SupervisorJoinState::Available(handle);
        self.changed.notify_all();
    }

    pub(super) fn publish_running(&self) {
        let cancelled = self.cancellation.is_cancelled();
        let mut state = lock_recover(&self.state);
        debug_assert_eq!(state.lifecycle, CoreLifecycleState::Starting);
        state.lifecycle = CoreLifecycleState::Running;
        let stopping = state.shutdown_requested || cancelled;
        if stopping {
            state.lifecycle = CoreLifecycleState::Stopping;
            state.shutdown_started_at.get_or_insert_with(Instant::now);
        }
        self.changed.notify_all();
        drop(state);
        if !stopping
            && let Some(log) = self.log_runtime()
        {
            log.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Info,
                "core",
                "core started",
            );
        }
    }

    pub(super) fn begin_stopping(&self) -> Instant {
        let mut state = lock_recover(&self.state);
        if state.lifecycle == CoreLifecycleState::Running {
            state.lifecycle = CoreLifecycleState::Stopping;
        }
        let started = *state.shutdown_started_at.get_or_insert_with(Instant::now);
        self.changed.notify_all();
        started
    }

    pub(super) fn publish_start_failed(&self, report: Arc<CoreRunReport>) {
        let mut state = lock_recover(&self.state);
        debug_assert_eq!(
            report.terminal_state,
            CoreLifecycleState::StartFailedRolledBack
        );
        state.lifecycle = CoreLifecycleState::StartFailedRolledBack;
        state.report = Some(report);
        state.join = SupervisorJoinState::Joined { panicked: false };
        state.owner_alive = false;
        self.clear_state_store();
        self.changed.notify_all();
    }

    pub(super) fn publish_stopped(&self, report: Arc<CoreRunReport>) {
        let mut state = lock_recover(&self.state);
        debug_assert_eq!(report.terminal_state, CoreLifecycleState::Stopped);
        state.lifecycle = CoreLifecycleState::Stopped;
        state.report = Some(report);
        self.clear_state_store();
        self.changed.notify_all();
    }

    pub(super) fn prepared_owner_dropped(&self) {
        let mut state = lock_recover(&self.state);
        if state.lifecycle == CoreLifecycleState::Prepared && state.report.is_none() {
            state.owner_alive = false;
            self.changed.notify_all();
        }
    }

    pub(super) fn runtime_owner_dropped(&self) {
        let mut state = lock_recover(&self.state);
        state.owner_alive = false;
        self.changed.notify_all();
    }

    pub(super) fn wait_report(&self) -> Result<Arc<CoreRunReport>, CoreWaitError> {
        let mut state = lock_recover(&self.state);
        loop {
            if let Some(report) = &state.report {
                return Ok(Arc::clone(report));
            }
            if !state.owner_alive && state.lifecycle == CoreLifecycleState::Prepared {
                return Err(CoreWaitError::OwnerDroppedBeforeStart);
            }
            state = wait_recover(&self.changed, state);
        }
    }

    pub(super) fn join_supervisor(&self) -> Result<(), CoreWaitError> {
        loop {
            let handle = {
                let mut state = lock_recover(&self.state);
                loop {
                    match std::mem::replace(&mut state.join, SupervisorJoinState::Joining) {
                        SupervisorJoinState::Available(handle) => {
                            break Some(handle);
                        }
                        SupervisorJoinState::Joining => {
                            state = wait_recover(&self.changed, state);
                        }
                        SupervisorJoinState::NotInstalled => {
                            state.join = SupervisorJoinState::NotInstalled;
                            state = wait_recover(&self.changed, state);
                        }
                        SupervisorJoinState::Joined { panicked } => {
                            state.join = SupervisorJoinState::Joined { panicked };
                            return if panicked {
                                Err(CoreWaitError::SupervisorJoinPanicked)
                            } else {
                                Ok(())
                            };
                        }
                    }
                }
            };
            let panicked = handle.is_some_and(|handle| handle.join().is_err());
            let mut state = lock_recover(&self.state);
            state.join = SupervisorJoinState::Joined { panicked };
            self.changed.notify_all();
        }
    }
}

pub(super) fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn wait_recover<'a, T>(changed: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    changed
        .wait(guard)
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
