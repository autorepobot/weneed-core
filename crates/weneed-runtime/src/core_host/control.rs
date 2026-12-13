// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "experimental-vless-raw-async")]
use super::{CoreLifecycleState, CoreNativeRawSocksSnapshot, RawServerAsyncSnapshot};
use super::{
    Arc, CoreRunReport, CoreShared, CoreSocksExecutionMode, CoreStatus, CoreWaitError, SocketAddr,
    fmt, lock_recover,
};

/// Cloneable redacted control plane for one prepared/running Core generation.
#[derive(Clone)]
pub struct CoreControl {
    pub(super) shared: Arc<CoreShared>,
}

impl CoreControl {
    #[must_use]
    pub fn stats_snapshot(&self) -> crate::StatsRuntimeSnapshot {
        self.shared.stats.snapshot()
    }

    #[must_use]
    pub fn stats_collector(&self) -> &Arc<crate::StatsCollector> {
        &self.shared.stats
    }

    /// Return current live resource auto-reload generations and reload counters.
    #[must_use]
    pub fn resource_reload_snapshot(&self) -> crate::ResourceReloadSnapshot {
        self.shared
            .live_reload()
            .map_or_else(Default::default, |registry| registry.snapshot())
    }

    pub(crate) fn state_store(
        &self,
    ) -> Option<Arc<crate::config_driven_dns::state_store::StateStore>> {
        self.shared.state_store()
    }

    pub(crate) fn fake_ip_registry(
        &self,
    ) -> Option<Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>> {
        self.shared.fake_ip_registry()
    }

    /// Manually select an active member on a `selector` outbound group.
    ///
    /// # Errors
    /// Returns [`crate::OutboundGroupSelectError`] if the group or member is unknown,
    /// not selectable, or fails persistence.
    pub fn select_outbound_group(
        &self,
        group_tag: &str,
        member_tag: &str,
    ) -> Result<bool, crate::OutboundGroupSelectError> {
        let Some(groups) = self.shared.outbound_groups() else {
            return Err(crate::OutboundGroupSelectError::GroupNotFound);
        };
        groups.select_member(group_tag, member_tag)
    }

    /// Return redacted runtime snapshots of all configured `outbound[].group` entries.
    #[must_use]
    pub fn outbound_group_snapshots(&self) -> Vec<crate::OutboundGroupSnapshot> {
        self.shared
            .outbound_groups()
            .map_or_else(Vec::new, |groups| groups.snapshots())
    }

    /// Return redacted `SNTPv4` synchronization state for the running Core.
    #[must_use]
    pub fn ntp_snapshot(&self) -> crate::NtpSnapshot {
        self.shared
            .ntp_clock()
            .map_or_else(crate::NtpSnapshot::default, |clock| clock.snapshot())
    }

    pub(crate) fn ntp_clock(&self) -> Option<Arc<crate::ntp_sync::NtpClock>> {
        self.shared.ntp_clock()
    }

    /// Return current `route.modes` configuration and active mode selection.
    #[must_use]
    pub fn route_mode_snapshot(&self) -> crate::RouteModeSnapshot {
        self.shared
            .route_mode()
            .map_or_else(crate::RouteModeSnapshot::default, |rm| rm.snapshot())
    }

    /// Manually select a declared `route.modes` entry (ASCII case-insensitive).
    ///
    /// # Errors
    /// Returns [`crate::RouteModeSelectError`] if `route.modes` is unconfigured, the mode is unknown,
    /// or `general.state.storeMode` persistence fails.
    pub fn select_route_mode(
        &self,
        mode: &str,
    ) -> Result<(String, bool), crate::RouteModeSelectError> {
        let Some(rm) = self.shared.route_mode() else {
            return Err(crate::RouteModeSelectError::NotConfigured);
        };
        rm.select(mode)
    }

    #[must_use]
    pub fn log_runtime(&self) -> Option<Arc<crate::LogRuntime>> {
        self.shared.log_runtime()
    }

    pub(crate) fn stop_accepting_listeners(&self) {
        self.shared.stop_accepting_listeners();
    }

    pub(crate) fn skip_shutdown_drain(&self) {
        self.shared.skip_shutdown_drain();
    }

    pub(crate) fn has_active_sessions(&self) -> bool {
        self.shared.has_active_sessions()
    }

    /// Return bounded, redacted notification diagnostics. This observer owns
    /// neither the callback registration, source, worker nor authority.
    #[must_use]
    pub fn network_monitor_status(&self) -> Option<crate::NetworkMonitorStatus> {
        lock_recover(&self.shared.state)
            .network_monitor
            .as_ref()
            .map(crate::NetworkMonitorObserver::status)
    }


    /// Numeric observation of the original Sync listener. Weak numeric storage
    /// retains no listener, dispatcher, endpoint, socket, thread, or runtime.
    /// None means no matching Sync listener is available, never zero activity.
    #[must_use]
    pub fn sync_socks_listener_snapshot(
        &self,
        inbound_index: usize,
    ) -> Option<crate::SocksListenerReport> {
        if self.shared.socks_execution_mode != CoreSocksExecutionMode::Sync {
            return None;
        }
        let state = lock_recover(&self.shared.state);
        if let Some(report) = &state.report {
            return report
                .listeners()
                .iter()
                .find(|entry| entry.inbound_index() == inbound_index)
                .map(|entry| entry.report().report());
        }
        state
            .sync_listener_observers
            .iter()
            .find(|(index, _)| *index == inbound_index)
            .and_then(|(_, observer)| observer.snapshot())
    }


    /// Set the sticky cancellation bit without waiting for owner cleanup.
    pub fn request_shutdown(&self) {
        self.shared.request_shutdown();
    }

    /// Return a lock-bounded lifecycle snapshot.
    #[must_use]
    pub fn status(&self) -> CoreStatus {
        self.shared.status()
    }



    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn native_raw_socks_snapshot(&self) -> Option<CoreNativeRawSocksSnapshot> {
        self.shared.native_raw_socks_snapshot()
    }

    /// Enable the 128-record metadata experiment before the first Native raw
    /// session is registered. Repeated calls never reset capacity or history.
    /// Returns false when no Native raw client exists or registration is late.
    #[cfg(feature = "experimental-vision-observation")]
    #[must_use]
    pub fn enable_native_raw_vision_observation(&self) -> bool {
        let observer = lock_recover(&self.shared.state).native_raw_observer.clone();
        observer.is_some_and(|observer| observer.enable_vision_observation())
    }

    /// Actual Vision downlink decoder/read-half metadata for this Core. None
    /// means the explicit experiment was not enabled; it never means zero loss.
    /// Remains readable after the registered sessions and Core have stopped.
    #[cfg(feature = "experimental-vision-observation")]
    #[must_use]
    pub fn native_raw_vision_observation_snapshot(
        &self,
    ) -> Option<weneed_vision_core::VisionObservationSnapshot> {
        let observer = lock_recover(&self.shared.state).native_raw_observer.clone();
        observer.and_then(|observer| observer.vision_observation_snapshot())
    }

    /// Numeric observation of the raw async server engine. `None` means the
    /// Core has no async server engine (sync engine or a client Core), never
    /// zero activity. The bounded observer retains no listener, runtime or
    /// socket ownership and stays readable after shutdown.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn native_vless_server_snapshot(&self) -> Option<RawServerAsyncSnapshot> {
        let observer = lock_recover(&self.shared.state)
            .native_vless_server_observer
            .first()
            .cloned();
        observer.map(|(_, observer)| observer.snapshot())
    }

    /// Indexed snapshots for independently owned VLESS listeners.
    #[cfg(any(
        feature = "transport-ws",
        feature = "transport-grpc",
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    #[must_use]
    pub fn native_vless_server_snapshots(&self) -> Box<[(usize, RawServerAsyncSnapshot)]> {
        let observers = lock_recover(&self.shared.state)
            .native_vless_server_observer
            .clone();
        observers
            .into_iter()
            .map(|(index, observer)| (index, observer.snapshot()))
            .collect()
    }

    /// Stop one native VLESS listener and its owned sessions/parents. Other
    /// listeners and Core DNS keep running. The index is the original config
    /// index. A repeated request is idempotent; false means no running match.
    /// Indexed server snapshots, port release and final reports show completion.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn request_stop_vless_inbound(&self, inbound_index: usize) -> bool {
        let cancellation = {
            let mut state = lock_recover(&self.shared.state);
            if state.lifecycle != CoreLifecycleState::Running {
                return false;
            }
            let Some(inbound) = state
                .vless_inbound_cancellations
                .iter_mut()
                .find(|inbound| inbound.inbound_index == inbound_index)
            else {
                return false;
            };
            inbound.requested = true;
            inbound.cancellation.clone()
        };
        cancellation.cancel();
        true
    }

    /// Update local I/O deadlines or cancel one gRPC RPC, including while it
    /// waits for a parent or HTTP/2 stream admission. The handle owns no I/O.
    #[cfg(feature = "transport-grpc")]
    #[must_use]
    pub fn grpc_session_deadlines(&self, id: usize) -> Option<crate::GrpcDeadlineHandle> {
        let observer = lock_recover(&self.shared.state).native_raw_observer.clone();
        observer.and_then(|observer| observer.grpc_session_deadlines(id))
    }

    /// Active gRPC session identities, including parent/stream admission waiters.
    /// This bounded metadata snapshot retains no stream or authentication owner.
    #[cfg(feature = "transport-grpc")]
    #[must_use]
    pub fn grpc_session_ids(&self) -> Box<[usize]> {
        let observer = lock_recover(&self.shared.state).native_raw_observer.clone();
        observer.map_or_else(
            || Box::new([]) as Box<[usize]>,
            |observer| observer.grpc_session_ids(),
        )
    }

    /// Request cancellation of one active raw session. Completion is observed
    /// through its record and the original frontend join, not this return value.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn cancel_native_raw_session(&self, id: usize) -> bool {
        let observer = lock_recover(&self.shared.state).native_raw_observer.clone();
        observer.is_some_and(|o| o.cancel_session(id))
    }




    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn drain_native_raw_socks_sessions(
        &self,
    ) -> Vec<crate::core_host_raw_native::CoreNativeRawSocksSessionRecord> {
        self.shared.drain_native_raw_socks_sessions()
    }



    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn native_raw_socks_memory_snapshot(
        &self,
    ) -> Option<crate::native_socks_results::CoreNativeSocksMemorySnapshot> {
        self.shared.native_raw_socks_memory_snapshot()
    }

    #[must_use]
    pub fn event_bus(&self) -> Arc<crate::EventBus> {
        self.shared.event_bus()
    }

    /// Shared connection buffer reservations, including retiring transports.
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    #[must_use]
    pub fn quic_memory_snapshot(&self) -> weneed_platform_net::quic_memory_budget::QuicMemorySnapshot {
        self.shared.resource_budgets.quic_memory.snapshot()
    }

    pub(crate) fn resource_budgets(&self) -> Arc<crate::connection_budget::CoreResourceBudgets> {
        Arc::clone(&self.shared.resource_budgets)
    }

    pub(crate) fn configured_limits(&self) -> weneed_config_adapter::GeneralLimits {
        self.shared.configured_limits
    }

    #[must_use]
    pub fn api_bridge(&self) -> Option<Arc<crate::api_runtime::ApiControlBridge>> {
        self.shared.api_bridge()
    }

    #[must_use]
    pub fn api_listener_addrs(&self) -> Box<[SocketAddr]> {
        self.shared.api_addrs()
    }

    pub(crate) fn api_handoff_handle(&self) -> Option<crate::api_runtime::ApiHandoffHandle> {
        self.shared.api_handoff()
    }

    pub(crate) fn system_proxy_handoff_handle(
        &self,
    ) -> Option<crate::system_proxy::SystemProxyHandoffHandle> {
        self.shared.system_proxy_handoff()
    }

    pub(crate) fn linux_netns_handoff_handle(
        &self,
    ) -> Option<crate::netns_runtime::LinuxNetnsHandoffHandle> {
        self.shared.linux_netns_handoff()
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn reverse_handoff_handle(
        &self,
    ) -> Option<crate::vless_reverse::ReverseReloadHandoffHandle> {
        self.shared.reverse_handoff()
    }

    pub(crate) fn emit_runtime_warning(&self, msg: &str) {
        self.shared.emit_runtime_warning(msg);
    }

    /// Wait for terminal report publication and join the sole Core supervisor.
    /// This call never initiates shutdown.
    ///
    /// # Errors
    ///
    /// Returns only when preparation was abandoned or the contained supervisor
    /// still crossed an unexpected outer panic boundary.
    pub fn wait(&self) -> Result<Arc<CoreRunReport>, CoreWaitError> {
        let report = self.shared.wait_report()?;
        self.shared.join_supervisor()?;
        Ok(report)
    }

    /// Request sticky shutdown, wait for complete cleanup, and return the shared
    /// immutable terminal report.
    ///
    /// # Errors
    ///
    /// Returns the same bounded wait failures as [`Self::wait`].
    pub fn shutdown_and_wait(&self) -> Result<Arc<CoreRunReport>, CoreWaitError> {
        self.request_shutdown();
        self.wait()
    }
}

impl fmt::Debug for CoreControl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreControl")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}
