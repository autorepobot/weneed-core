// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[derive(Clone)]
pub(super) struct ExecutionView {
    pub(super) plan: PreparedDnsPlan,
    pub(super) answer_cache: Arc<AnswerCache>,
    pub(super) bootstrap_cache: Arc<BootstrapCache>,
    pub(super) random: Arc<SystemRandom>,
    pub(super) doh_pool: Option<ConfiguredDohPool>,
    pub(super) platform: PlatformNetwork,
    pub(super) network_cancellation: CancellationToken,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
    pub(super) shared_queries: Option<(Arc<singleflight::Queries>, Duration)>,
    pub(super) local_ingress: Arc<loop_guard::LocalDnsIngressRegistry>,
    pub(super) edns_caps: Arc<Mutex<EdnsCapabilityRegistry>>,
}

pub(super) struct ApplicationCandidateWork {
    pub(super) view: ExecutionView,
    pub(super) server_index: usize,
    pub(super) server: PreparedServer,
    pub(super) bootstrap: Option<PreparedBootstrapPlan>,
    pub(super) domain: Box<str>,
    pub(super) query: ResolveQuery,
    pub(super) record: Option<wire_records::RecordQuestion>,
    pub(super) address_client_subnet: Option<weneed_routing_core::IpPrefix>,
    pub(super) allow_optimistic: bool,
    pub(super) fresh_generation: Option<EndpointGeneration>,
    pub(super) native_client: Option<native::Client>,
    pub(super) path_evidence: Option<Arc<health::PathEvidence>>,
}

pub(super) fn platform_with_local_dns_dial(
    platform: &PlatformNetwork,
    local: &weneed_config_adapter::NativeLocalDnsDialPlan,
) -> PlatformNetwork {
    let mut dial = platform.outbound_dial().cloned().unwrap_or_default();
    let mut dial_changed = false;
    if let Some(table) = local.routing_table {
        dial.routing_table = Some(table);
        dial.routing_table_inherited_escape = !local.explicit_routing_table;
        dial_changed = true;
    }
    if local.bind_interface.is_some() {
        dial.bind_interface.clone_from(&local.bind_interface);
        dial_changed = true;
    }
    if local.routing_mark != 0 {
        dial.routing_mark = local.routing_mark;
        dial_changed = true;
    }
    if local.protect_path.is_some() {
        dial.protect_path.clone_from(&local.protect_path);
        dial_changed = true;
    }
    if let Some(auto) = local.auto_detect_interface {
        dial.auto_detect_interface = auto;
        dial_changed = true;
    }
    if let Some(override_vpn) = local.override_android_vpn {
        dial.override_android_vpn = override_vpn;
        dial_changed = true;
    }
    let updated = if dial_changed {
        platform.clone().with_outbound_dial(dial)
    } else {
        platform.clone()
    };
    #[cfg(target_os = "linux")]
    let updated = {
        if local.bind_interface.is_some()
            || local.routing_mark != 0
            || local.auto_detect_interface.is_some()
            || local.override_android_vpn.is_some()
            || local.protect_path.is_some()
        {
            let mut lcfg = updated.linux_dial().cloned().unwrap_or_default();
            if local.bind_interface.is_some() {
                lcfg.bind_interface.clone_from(&local.bind_interface);
            }
            if local.routing_mark != 0 {
                lcfg.routing_mark = local.routing_mark;
            }
            if let Some(auto) = local.auto_detect_interface {
                lcfg.auto_detect_interface = auto;
            }
            if let Some(override_vpn) = local.override_android_vpn {
                lcfg.override_android_vpn = override_vpn;
            }
            if local.protect_path.is_some() {
                lcfg.protect_path.clone_from(&local.protect_path);
            }
            updated.with_linux_dial(lcfg)
        } else {
            updated
        }
    };
    updated
}

fn apply_native_server_dial_fields(
    cfg: &mut crate::platform_network::OutboundDialConfig,
    srv: &weneed_config_adapter::NativeDnsServer,
) {
    // `NativeDnsServer` stores extended dial fields directly on its `NativeDnsDialPlan`
    // rather than inside `outbound_dial_options()`; merge every configured field here so
    // anti-DPI, `networkSelection`, `happyEyeballs`, and socket tuning reach DNS dialers.
    if let Some(v4) = srv.bind_v4() {
        cfg.bind_v4 = Some(v4);
    }
    if let Some(v6) = srv.bind_v6() {
        cfg.bind_v6 = Some(v6);
    }
    if let Some(mode) = srv.bind_source_mode() {
        cfg.bind_source_mode = match mode {
            "inboundClient" => Some(weneed_config_adapter::NativeBindSourceMode::InboundClient),
            "inboundLocal" => Some(weneed_config_adapter::NativeBindSourceMode::InboundLocal),
            "none" => Some(weneed_config_adapter::NativeBindSourceMode::None),
            _ => cfg.bind_source_mode,
        };
    }
    if !srv.bind_address_no_port() {
        cfg.bind_address_no_port = Some(false);
    }
    if srv.reuse_addr() {
        cfg.reuse_addr = Some(true);
    }
    if !srv.udp_fragment() {
        cfg.udp_fragment = Some(false);
    }
    if !srv.tcp_no_delay() {
        cfg.tcp_no_delay = Some(false);
    }
    if let Some(ka) = srv.tcp_keep_alive() {
        cfg.tcp_keep_alive = Some(ka);
    }
    if srv.tcp_fast_open() {
        cfg.tcp_fast_open = Some(true);
    }
    if srv.tcp_multi_path() {
        cfg.tcp_multi_path = Some(true);
    }
    if let Some(cc) = srv.tcp_congestion() {
        cfg.tcp_congestion = Some(Box::from(cc));
    }
    if srv.tcp_user_timeout_ms() != 0 {
        cfg.tcp_user_timeout_ms = srv.tcp_user_timeout_ms();
    }
    if srv.tcp_window_clamp() != 0 {
        cfg.tcp_window_clamp = srv.tcp_window_clamp();
    }
    if srv.tcp_max_seg() != 0 {
        cfg.tcp_max_seg = srv.tcp_max_seg();
    }
    if srv.rx_buffer_bytes() != 0 {
        cfg.rx_buffer_bytes = Some(srv.rx_buffer_bytes());
    }
    if srv.tx_buffer_bytes() != 0 {
        cfg.tx_buffer_bytes = Some(srv.tx_buffer_bytes());
    }
    if let Some(strategy) = srv.dial_ip_strategy() {
        cfg.ip_strategy = Some(match strategy {
            weneed_config_adapter::NativeDnsIpStrategy::Dual => {
                weneed_routing_core::DnsIpStrategy::Dual
            }
            weneed_config_adapter::NativeDnsIpStrategy::PreferIpv4 => {
                weneed_routing_core::DnsIpStrategy::PreferIpv4
            }
            weneed_config_adapter::NativeDnsIpStrategy::PreferIpv6 => {
                weneed_routing_core::DnsIpStrategy::PreferIpv6
            }
            weneed_config_adapter::NativeDnsIpStrategy::Ipv4Only => {
                weneed_routing_core::DnsIpStrategy::Ipv4Only
            }
            weneed_config_adapter::NativeDnsIpStrategy::Ipv6Only => {
                weneed_routing_core::DnsIpStrategy::Ipv6Only
            }
        });
    }
    if let Some(he) = srv.happy_eyeballs() {
        cfg.happy_eyeballs = Some(he);
    }
    if let Some(ns) = srv.network_selection() {
        cfg.network_selection = Some(ns.clone());
    }
    if let Some(tf) = srv.tcp_fragment() {
        cfg.tcp_fragment = Some(tf.clone());
    }
    if let Some(un) = srv.udp_noise() {
        cfg.udp_noise = Some(un.clone());
    }
    if let Some(ts) = srv.tls_spoof() {
        cfg.tls_spoof = Some(ts.clone());
    }
}

fn inherit_base_dial_fallbacks(
    cfg: &mut crate::platform_network::OutboundDialConfig,
    base_dial: &crate::platform_network::OutboundDialConfig,
    override_android_vpn_unset: bool,
) {
    if cfg.bind_interface.is_none() {
        cfg.bind_interface.clone_from(&base_dial.bind_interface);
    }
    if cfg.routing_mark == 0 {
        cfg.routing_mark = base_dial.routing_mark;
    }
    if override_android_vpn_unset {
        cfg.override_android_vpn = base_dial.override_android_vpn;
    }
    if cfg.bind_v4.is_none() {
        cfg.bind_v4 = base_dial.bind_v4;
    }
    if cfg.bind_v6.is_none() {
        cfg.bind_v6 = base_dial.bind_v6;
    }
    if cfg.bind_source_mode.is_none() {
        cfg.bind_source_mode = base_dial.bind_source_mode;
    }
    if cfg.bind_address_no_port.is_none() {
        cfg.bind_address_no_port = base_dial.bind_address_no_port;
    }
    if cfg.reuse_addr.is_none() {
        cfg.reuse_addr = base_dial.reuse_addr;
    }
    if cfg.udp_fragment.is_none() {
        cfg.udp_fragment = base_dial.udp_fragment;
    }
    if cfg.tcp_no_delay.is_none() {
        cfg.tcp_no_delay = base_dial.tcp_no_delay;
    }
    if cfg.tcp_keep_alive.is_none() {
        cfg.tcp_keep_alive = base_dial.tcp_keep_alive;
    }
    if cfg.tcp_fast_open.is_none() {
        cfg.tcp_fast_open = base_dial.tcp_fast_open;
    }
    if cfg.tcp_multi_path.is_none() {
        cfg.tcp_multi_path = base_dial.tcp_multi_path;
    }
    if cfg.tcp_congestion.is_none() {
        cfg.tcp_congestion.clone_from(&base_dial.tcp_congestion);
    }
    if cfg.tcp_user_timeout_ms == 0 {
        cfg.tcp_user_timeout_ms = base_dial.tcp_user_timeout_ms;
    }
    if cfg.tcp_window_clamp == 0 {
        cfg.tcp_window_clamp = base_dial.tcp_window_clamp;
    }
    if cfg.tcp_max_seg == 0 {
        cfg.tcp_max_seg = base_dial.tcp_max_seg;
    }
    if cfg.rx_buffer_bytes.is_none() {
        cfg.rx_buffer_bytes = base_dial.rx_buffer_bytes;
    }
    if cfg.tx_buffer_bytes.is_none() {
        cfg.tx_buffer_bytes = base_dial.tx_buffer_bytes;
    }
    if cfg.ip_strategy.is_none() {
        cfg.ip_strategy = base_dial.ip_strategy;
    }
    if cfg.happy_eyeballs.is_none() {
        cfg.happy_eyeballs = base_dial.happy_eyeballs;
    }
    if cfg.network_selection.is_none() {
        cfg.network_selection.clone_from(&base_dial.network_selection);
        if let Some(fb) = base_dial.fallback_until_ms.clone() {
            cfg.fallback_until_ms = Some(fb);
        }
    }
    if cfg.tcp_fragment.is_none() {
        cfg.tcp_fragment.clone_from(&base_dial.tcp_fragment);
    }
    if cfg.udp_noise.is_none() {
        cfg.udp_noise.clone_from(&base_dial.udp_noise);
    }
    if cfg.tls_spoof.is_none() {
        cfg.tls_spoof.clone_from(&base_dial.tls_spoof);
    }
    if let Some(w) = base_dial.emitted_warnings.clone() {
        cfg.emitted_warnings = Some(w);
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_native_server_dial(
    mut updated: PlatformNetwork,
    srv: &weneed_config_adapter::NativeDnsServer,
) -> PlatformNetwork {
    let ob = srv.outbound_dial_options();
    if ob.bind_interface.is_some()
        || ob.routing_mark != 0
        || ob.auto_detect_interface.is_some()
        || ob.override_android_vpn.is_some()
        || ob.protect_path.is_some()
        || ob.netns.is_some()
    {
        let mut lcfg = updated.linux_dial().cloned().unwrap_or_default();
        if ob.bind_interface.is_some() {
            lcfg.bind_interface = ob.bind_interface.as_deref().map(Box::from);
        }
        if ob.routing_mark != 0 {
            lcfg.routing_mark = ob.routing_mark;
        }
        if let Some(auto) = ob.auto_detect_interface {
            lcfg.auto_detect_interface = auto;
        }
        if let Some(override_vpn) = ob.override_android_vpn {
            lcfg.override_android_vpn = override_vpn;
        }
        if ob.protect_path.is_some() {
            lcfg.protect_path = ob.protect_path.as_deref().map(Box::from);
        }
        if let Some(spec) = ob.netns.as_deref() {
            let path = weneed_config_adapter::resolve_linux_netns_path(spec);
            if let Ok(handle) =
                weneed_platform_net::netns_runtime::LinuxNetnsHandle::existing(&path)
            {
                lcfg.netns = Some(Arc::new(handle));
            }
            updated = updated.with_linux_netns_name(Some(Box::from(spec)));
        }
        updated = updated.with_linux_dial(lcfg);
    }
    updated
}

pub(super) fn platform_with_native_server_dial(
    platform: &PlatformNetwork,
    server: Option<&weneed_config_adapter::NativeDnsServer>,
    routing_table: Option<i32>,
    detour_index: Option<usize>,
) -> PlatformNetwork {
    let base_dial = platform.outbound_dial().cloned().unwrap_or_default();
    let updated_dial = if let Some(srv) = server {
        let ob = srv.outbound_dial_options();
        let effective_routing_table = routing_table
            .or(ob.routing_table)
            .or(base_dial.routing_table);
        let inherited_escape = if let Some(table) = routing_table {
            ob.routing_table == Some(table) && !ob.explicit_routing_table
        } else if ob.routing_table.is_some() {
            !ob.explicit_routing_table
        } else {
            base_dial.routing_table_inherited_escape
        };
        let protect_path = ob
            .protect_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(Box::from)
            .or_else(|| base_dial.protect_path.clone());
        let auto_detect_interface = ob
            .auto_detect_interface
            .unwrap_or(base_dial.auto_detect_interface);
        let mut cfg = crate::platform_network::OutboundDialConfig::from_adapter_options(
            &ob,
            effective_routing_table,
            inherited_escape,
            protect_path,
            auto_detect_interface,
            Arc::clone(&base_dial.excluded_ifnames),
        );
        apply_native_server_dial_fields(&mut cfg, srv);
        inherit_base_dial_fallbacks(&mut cfg, &base_dial, ob.override_android_vpn.is_none());
        Some(cfg)
    } else if let Some(table) = routing_table {
        let mut cfg = base_dial;
        cfg.routing_table = Some(table);
        cfg.routing_table_inherited_escape = false;
        Some(cfg)
    } else {
        None
    };
    let mut updated = if let Some(dial) = updated_dial {
        platform.clone().with_outbound_dial(dial)
    } else {
        platform.clone()
    };
    #[cfg(target_os = "linux")]
    if let Some(srv) = server {
        updated = apply_linux_native_server_dial(updated, srv);
    }
    let effective_detour = detour_index
        .or_else(|| server.and_then(|s| s.outbound_dial_options().detour_index));
    if effective_detour.is_some() {
        updated = updated.with_detour_index(effective_detour);
    }
    if let Some(secs) = server.and_then(weneed_config_adapter::NativeDnsServer::connect_timeout_secs)
    {
        let connect_timeout = Duration::from_secs(secs.max(1));
        let handshake_timeout = updated.handshake_timeout();
        updated = updated.with_phase_timeouts(Some(connect_timeout), handshake_timeout);
    }
    updated
}

impl ExecutionView {
    pub(super) fn application_candidate(
        &self,
        server_index: usize,
        domain: &str,
        query: ResolveQuery,
        fresh_generation: Option<EndpointGeneration>,
        native_client: Option<native::Client>,
    ) -> Result<ApplicationCandidateWork, LookupFailure> {
        let server = self
            .plan
            .servers
            .get(server_index)
            .cloned()
            .ok_or(LookupFailure::UnknownResolver)?;
        let mut view = self.clone();
        view.platform = platform_with_native_server_dial(
            &view.platform,
            server.native_server.as_ref(),
            server.routing_table,
            server.detour_index,
        );
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if server.transport.over_quic()
            && let Some(native) = &self.plan.native
            && let Some(tag) = native.plan.get_resolver_tag(server_index)
        {
            view.platform = view.platform.with_outbound_tag(tag);
        }
        Ok(ApplicationCandidateWork {
            view,
            server_index,
            server,
            bootstrap: self.plan.bootstraps.get(server_index).cloned().flatten(),
            domain: domain.into(),
            query,
            record: None,
            address_client_subnet: None,
            allow_optimistic: false,
            fresh_generation,
            native_client,
            path_evidence: None,
        })
    }
}

#[derive(Clone)]
pub(super) enum CacheIdentitySeed {
    Literal {
        transport: PreparedDnsTransport,
    },
    Domain {
        transport: PreparedDnsTransport,
        server_index: usize,
        generation: EndpointGeneration,
        remote_binding: Option<RemoteRouteBinding>,
    },
    Unix {
        transport: PreparedDnsTransport,
        identity_digest: [u8; 32],
        generation: u64,
    },
    Doh,
}

pub(super) struct ResolvedServer {
    pub(super) endpoints: Arc<[SocketAddr]>,
    pub(super) generation: EndpointGeneration,
    pub(super) valid_until: Option<Instant>,
    pub(super) bootstrap_actions: Vec<BootstrapCacheAction>,
    pub(super) bootstrap_source: Option<BootstrapSourceIdentity>,
    pub(super) fresh: bool,
}

impl ResolvedServer {
    pub(super) fn literal(endpoint: SocketAddr) -> Self {
        Self {
            endpoints: Arc::from([endpoint]),
            generation: EndpointGeneration::IMMUTABLE,
            valid_until: None,
            bootstrap_actions: Vec::new(),
            bootstrap_source: None,
            fresh: false,
        }
    }
}

pub(super) struct OwnerState {
    pub(super) plan: PreparedDnsPlan,
    pub(super) cache: Arc<AnswerCache>,
    pub(super) bootstrap_cache: Arc<BootstrapCache>,
    pub(super) random: Arc<SystemRandom>,
    pub(super) doh_pool: Option<ConfiguredDohPool>,
    pub(super) native_clients: Arc<[Option<native::Client>]>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(super) native_quic: Option<Arc<dyn crate::hooks::DnsQuicRegistry>>,
    pub(super) native_group_positions: Arc<Mutex<HashMap<usize, usize>>>,
    pub(super) native_path_health: Arc<health::PathHealth>,
    pub(super) local_ingress: Arc<loop_guard::LocalDnsIngressRegistry>,
    pub(super) edns_caps: Arc<Mutex<EdnsCapabilityRegistry>>,
    pub(super) shared_queries: Option<(Arc<singleflight::Queries>, Duration)>,
    pub(super) pending_refreshes: std::collections::VecDeque<Box<CacheRefresh>>,
    pub(super) refreshing: HashSet<CacheKey>,
    pub(super) platform: PlatformNetwork,
    pub(super) network_cancellation: CancellationToken,
    pub(super) next_generation: u64,
    pub(super) observed_tls_auth_gen: u64,
    pub(super) counters: Arc<SharedCounters>,
}

impl OwnerState {
    pub(super) fn observe_cache_retention(&self) {
        self.counters
            .answer_cache_retained_entries
            .store(self.cache.entries.len(), Ordering::Release);
        self.counters.bootstrap_cache_retained_entries.store(
            self.bootstrap_cache.entries.iter().flatten().count(),
            Ordering::Release,
        );
        self.counters.bootstrap_last_endpoint_sets.store(
            self.bootstrap_cache.last_endpoints.iter().flatten().count(),
            Ordering::Release,
        );
    }

    #[cfg(test)]
    pub(super) fn new(plan: PreparedDnsPlan, counters: Arc<SharedCounters>) -> Self {
        Self::with_doh_pool(
            plan,
            counters,
            None,
            PlatformNetwork::default(),
            CancellationToken::new(),
        )
    }

    pub(super) fn with_doh_pool(
        plan: PreparedDnsPlan,
        counters: Arc<SharedCounters>,
        doh_pool: Option<ConfiguredDohPool>,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> Self {
        let server_count = plan.servers.len();
        let cache_capacity = plan.native.as_deref().map_or(
            CACHE_CAPACITY,
            native::PreparedNativeDns::cache_capacity,
        );
        let mut cache =
            AnswerCache::new(cache_capacity).with_resource_budgets(plan.resource_budgets.clone());
        cache.expiry = plan.native.as_deref().map_or(
            NativeDnsCacheExpiry::Ttl,
            native::PreparedNativeDns::cache_expiry,
        );
        let shared_queries = plan.native.as_deref().map(|native| {
            (Arc::default(), native.timeout().min(MAX_DNS_COMMAND_TIMEOUT))
        });
        let random = Arc::new(SystemRandom::new());
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        let native_quic = plan
            .servers
            .iter()
            .any(|server| server.transport.over_quic())
            .then(|| {
                crate::hooks::dns_quic_backend().map(|backend| {
                    backend.create_registry(
                        MAX_DNS_SERVERS,
                        COMMAND_QUEUE_CAPACITY,
                        plan.resource_budgets.as_ref(),
                        plan.quic_limits,
                    )
                })
            })
            .flatten();
        let native_clients = Arc::from(plan.native.as_deref().map_or_else(
            || Box::<[Option<native::Client>]>::from([]),
            |native| {
                native.clients(
                    &plan.servers,
                    &random,
                    &platform,
                    &network_cancellation,
                    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                    native_quic.as_ref(),
                )
            },
        ));
        let local_ingress = Arc::new(plan.native.as_deref().map_or_else(
            loop_guard::LocalDnsIngressRegistry::empty,
            |n| loop_guard::LocalDnsIngressRegistry::from_plan(&n.plan),
        ));
        let observed_tls_auth_gen = plan
            .live_reload
            .as_ref()
            .map_or(0, |reg| reg.tls_auth_gen_handle().load(Ordering::Acquire));
        Self {
            plan,
            cache: Arc::new(cache),
            bootstrap_cache: Arc::new(BootstrapCache::new(server_count)),
            random,
            doh_pool,
            native_clients,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            native_quic,
            native_group_positions: Arc::default(),
            native_path_health: Arc::default(),
            local_ingress,
            edns_caps: Arc::default(),
            shared_queries,
            pending_refreshes: std::collections::VecDeque::new(),
            refreshing: HashSet::new(),
            platform,
            network_cancellation,
            next_generation: 1,
            observed_tls_auth_gen,
            counters,
        }
    }

    pub(super) fn sync_tls_auth_gen(&mut self) {
        let current = self
            .plan
            .live_reload
            .as_ref()
            .map_or(0, |reg| reg.tls_auth_gen_handle().load(Ordering::Acquire));
        if current != self.observed_tls_auth_gen {
            self.observed_tls_auth_gen = current;
            Arc::make_mut(&mut self.cache).clear();
            self.refreshing.clear();
            self.observe_cache_retention();
        }
    }

    pub(super) async fn retire_stale_doh_scopes(&self, current: crate::ResolverScope) -> bool {
        match self
            .platform
            .network_authority()
            .publish_resolution(current, ())
        {
            Ok(()) => {}
            Err(crate::NetworkAdmissionError::StaleResolverScope) => return false,
            Err(_) => return true,
        }
        // Keys are captured under the pool lock by the existing owner; actual
        // TLS/H2 close is outside that lock. A stale caller cannot pass the
        // authority check above and therefore cannot delete the current view.
        if let Some(pool) = self.doh_pool.as_ref() {
            pool.retire_matching(|key| key.resolver_scope != Some(current))
                .await;
        }
        for client in self.native_clients.iter().flatten() {
            if let native::Client::Http2(client) = client {
                client.retire_stale_scopes(current).await;
            }
        }
        true
    }
    pub(super) fn reserve_generation(&mut self) -> Result<EndpointGeneration, LookupFailure> {
        let generation = self.next_generation;
        self.next_generation = self
            .next_generation
            .checked_add(1)
            .ok_or(LookupFailure::GenerationExhausted)?;
        Ok(EndpointGeneration(generation))
    }

    pub(super) async fn retire_doh_generation(&self, server_index: usize, generation: EndpointGeneration) {
        let Some(pool) = self.doh_pool.as_ref() else {
            return;
        };
        pool.retire_matching(|key| {
            key.execution.server_index == server_index
                && key.execution.endpoint_generation == generation
        })
        .await;
    }

    pub(super) async fn discard_doh_publication(&mut self, outcome: &mut LookupOutcome) {
        let Some(scope) = outcome.doh_publication.take() else {
            return;
        };
        if !scope.fresh {
            return;
        }
        if scope.resolver_scope.is_some_and(|scope| {
            self.platform
                .network_authority()
                .publish_resolution(scope, ())
                .is_err()
        }) {
            self.retire_doh_generation(scope.server_index, scope.generation)
                .await;
            return;
        }
        Arc::make_mut(&mut self.cache)
            .remove_old_domain_generations(scope.server_index, scope.generation);
        let previous = self.bootstrap_cache.generation(scope.server_index);
        if let Some(previous) = previous {
            Arc::make_mut(&mut self.bootstrap_cache)
                .remove_generation(scope.server_index, previous);
            self.observe_cache_retention();
            if previous != scope.generation {
                self.retire_doh_generation(scope.server_index, previous)
                    .await;
            }
        }
        self.observe_cache_retention();
        self.retire_doh_generation(scope.server_index, scope.generation)
            .await;
    }

    pub(super) async fn prepare_doh_publication(
        &mut self,
        scope: Option<DohPublicationScope>,
        succeeded: bool,
        bootstrap_actions: &[BootstrapCacheAction],
    ) -> Option<DohPublicationScope> {
        let scope = scope?;
        if scope.resolver_scope.is_some_and(|scope| {
            self.platform
                .network_authority()
                .publish_resolution(scope, ())
                .is_err()
        }) {
            self.retire_doh_generation(scope.server_index, scope.generation)
                .await;
            return None;
        }
        if !scope.fresh {
            return None;
        }
        let now = Instant::now();
        let retain_current = succeeded
            && bootstrap_actions.iter().any(|action| {
                matches!(
                    action,
                    BootstrapCacheAction::Commit(update)
                        if update.server_index == scope.server_index
                            && update.generation == scope.generation
                            && update.expires.is_some_and(|expires| expires > now)
                )
            });
        let previous = self.bootstrap_cache.generation(scope.server_index);
        if let Some(previous) = previous {
            Arc::make_mut(&mut self.bootstrap_cache)
                .remove_generation(scope.server_index, previous);
            self.observe_cache_retention();
            if previous != scope.generation {
                self.retire_doh_generation(scope.server_index, previous)
                    .await;
            }
        }
        if retain_current {
            Some(scope)
        } else {
            self.retire_doh_generation(scope.server_index, scope.generation)
                .await;
            None
        }
    }

    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "legacy compatibility helper retained for transition"
    )]
    pub(super) async fn lookup(
        &mut self,
        domain: &str,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
    ) -> LookupOutcome {
        self.lookup_scoped(
            domain,
            query,
            LookupRoute::default(),
            deadline,
            None,
            cancellation,
        )
        .await
    }

    pub(super) async fn lookup_scoped(
        &mut self,
        domain: &str,
        query: ResolveQuery,
        route: LookupRoute,
        deadline: Instant,
        resolver_scope: Option<crate::ResolverScope>,
        cancellation: watch::Receiver<bool>,
    ) -> LookupOutcome {
        if let Some(native) = self.plan.native.clone() {
            return self
                .lookup_native(
                    &native,
                    native::NativeLookupCall {
                        domain,
                        query,
                        route,
                        deadline,
                        resolver_scope,
                        cancellation,
                    },
                )
                .await;
        }
        if route.resolver.is_some() {
            return LookupOutcome::failure(LookupFailure::UnknownResolver);
        }
        // Legacy DNS applies global/call family selection before static hosts. A
        // nameserver's per-server strategy is narrower and only applies after
        // hosts fall through to that upstream.
        let host_mask = self.plan.global_family_mask.constrain_call(query);
        if host_mask.is_empty() {
            return LookupOutcome::failure(LookupFailure::EmptyFamilyIntersection);
        }
        let canonical = normalize_query_domain(domain);
        let upstream_domain = match resolve_static_hosts(&self.plan.hosts, &canonical, host_mask) {
            Ok(HostResolution::Addresses(addresses)) => {
                return LookupOutcome {
                    result: Ok(addresses),
                    cache_actions: Vec::new(),
                    bootstrap_actions: Vec::new(),
                    observed_expiry: None,
                    bootstrap_source: None,
                    doh_publication: None,
                    metadata: FrontendDnsMetadata {
                        cnames: static_frontend_aliases(&self.plan.hosts, &canonical, host_mask),
                        ..FrontendDnsMetadata::default()
                    },
                };
            }
            Ok(HostResolution::Upstream(domain)) => domain,
            Err(error) => return LookupOutcome::failure(error),
        };
        if self.plan.servers.is_empty() {
            return LookupOutcome::failure(LookupFailure::NoUpstream);
        }
        if canonical_domain(&upstream_domain).is_err() {
            return LookupOutcome::failure(LookupFailure::InvalidDomain);
        }

        let candidates = select_server_candidates(&self.plan, &upstream_domain);
        let mut outcome = if self.plan.enable_parallel_query() && candidates.len() > 1 {
            self.lookup_parallel(
                &upstream_domain,
                query,
                &candidates,
                deadline,
                resolver_scope,
                cancellation,
            )
            .await
        } else {
            self.lookup_sequential(
                &upstream_domain,
                query,
                &candidates,
                deadline,
                resolver_scope,
                cancellation,
            )
            .await
        };
        let aliases = static_frontend_aliases(&self.plan.hosts, &canonical, host_mask);
        outcome.metadata.cnames.splice(0..0, aliases);
        outcome
    }

    pub(super) fn prepare_application_candidate(
        &mut self,
        server_index: usize,
        domain: &str,
        query: ResolveQuery,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> Result<ApplicationCandidateWork, LookupFailure> {
        let fresh_generation = matches!(
            self.plan.bootstraps.get(server_index),
            Some(Some(PreparedBootstrapPlan::LiteralRoots { .. }))
        )
        .then(|| self.reserve_generation())
        .transpose()?;
        self.execution_view(resolver_scope).application_candidate(
            server_index,
            domain,
            query,
            fresh_generation,
            self.native_clients.get(server_index).cloned().flatten(),
        )
    }

    pub(super) fn execution_view(&self, resolver_scope: Option<crate::ResolverScope>) -> ExecutionView {
        ExecutionView {
            plan: self.plan.clone(),
            answer_cache: Arc::clone(&self.cache),
            bootstrap_cache: Arc::clone(&self.bootstrap_cache),
            random: Arc::clone(&self.random),
            doh_pool: self.doh_pool.clone(),
            platform: self.platform.clone(),
            network_cancellation: self.network_cancellation.clone(),
            resolver_scope,
            shared_queries: self.shared_queries.clone(),
            local_ingress: Arc::clone(&self.local_ingress),
            edns_caps: Arc::clone(&self.edns_caps),
        }
    }

    pub(super) async fn lookup_sequential(
        &mut self,
        domain: &str,
        query: ResolveQuery,
        candidates: &[usize],
        deadline: Instant,
        resolver_scope: Option<crate::ResolverScope>,
        cancellation: watch::Receiver<bool>,
    ) -> LookupOutcome {
        let mut first_error = None;
        let mut first_metadata = None;
        let mut first_expiry = None;
        for (position, &index) in candidates.iter().enumerate() {
            if *cancellation.borrow() {
                return LookupOutcome::failure(LookupFailure::Cancelled);
            }
            if Instant::now() >= deadline {
                return LookupOutcome::failure(LookupFailure::DeadlineExceeded);
            }
            if position > 0 {
                saturating_increment(&self.counters.policy_fallbacks);
            }
            saturating_increment(&self.counters.server_attempts);
            let work =
                match self.prepare_application_candidate(index, domain, query, resolver_scope) {
                    Ok(work) => work,
                    Err(error) => return LookupOutcome::failure(error),
                };
            let timeout = work.server.timeout;
            let attempt_deadline = server_attempt_deadline(deadline, timeout);
            let outcome = execute_application_candidate(
                work,
                attempt_deadline,
                cancellation.clone(),
                Arc::clone(&self.counters),
            )
            .await;
            if outcome.result.is_ok() {
                return outcome;
            }
            if outcome.result == Err(LookupFailure::DohReplayUnsafe) {
                return outcome;
            }
            if let Some(error) = outcome.result.as_ref().err().copied() {
                if first_error.is_none() {
                    first_metadata = Some(outcome.metadata.clone());
                    first_expiry = outcome.observed_expiry;
                }
                first_error.get_or_insert(error);
            }
            let mut outcome = outcome;
            self.discard_doh_publication(&mut outcome).await;
        }
        LookupOutcome::failure(first_error.unwrap_or(LookupFailure::EmptyResponse))
            .with_metadata(first_metadata.unwrap_or_default())
            .with_expiry(first_expiry)
    }

    pub(super) async fn lookup_parallel(
        &mut self,
        domain: &str,
        query: ResolveQuery,
        candidates: &[usize],
        deadline: Instant,
        resolver_scope: Option<crate::ResolverScope>,
        cancellation: watch::Receiver<bool>,
    ) -> LookupOutcome {
        saturating_increment(&self.counters.parallel_lookups);
        let started = Instant::now();
        let mut policy_ids = Vec::with_capacity(candidates.len());
        let mut futures = Vec::<Option<ServerQueryFuture>>::with_capacity(candidates.len());
        for &index in candidates {
            let work =
                match self.prepare_application_candidate(index, domain, query, resolver_scope) {
                    Ok(work) => work,
                    Err(error) => return LookupOutcome::failure(error),
                };
            let attempt_deadline =
                server_attempt_deadline_at(started, deadline, work.server.timeout);
            policy_ids.push(work.server.policy_id);
            saturating_increment(&self.counters.server_attempts);
            futures.push(Some(Box::pin(execute_application_candidate(
                work,
                attempt_deadline,
                cancellation.clone(),
                Arc::clone(&self.counters),
            ))));
        }
        select_parallel_outcome(
            futures,
            policy_ids,
            deadline,
            cancellation,
            Arc::clone(&self.counters),
            ParallelKind::Application,
        )
        .await
    }

    pub(super) async fn dial(
        &mut self,
        target: Destination,
        deadline: Instant,
        resolver_scope: Option<crate::ResolverScope>,
        cancellation: watch::Receiver<bool>,
    ) -> DialOutcome {
        if target.network() != Network::Tcp {
            return DialOutcome {
                result: Err(LookupFailure::Network),
                cache_actions: Vec::new(),
                bootstrap_actions: Vec::new(),
                doh_publication: None,
                evaluations: Vec::new(),
            };
        }
        let (candidates, cache_actions, bootstrap_actions, doh_publication, evaluations) =
            match target.host() {
                Host::Ip(address) => (
                    vec![address.to_canonical()],
                    Vec::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                ),
                Host::Domain(domain) => {
                    let outcome = self
                        .lookup_scoped(
                            domain.as_str(),
                            ResolveQuery::BOTH,
                            LookupRoute::default(),
                            deadline,
                            resolver_scope,
                            cancellation.clone(),
                        )
                        .await;
                    match outcome.result {
                        Ok(addresses) => {
                            let ordered = interleave_dns_dial_candidates(&addresses);
                            if ordered.is_empty() {
                                return DialOutcome {
                                    result: Err(LookupFailure::EmptyResponse),
                                    cache_actions: outcome.cache_actions,
                                    bootstrap_actions: outcome.bootstrap_actions,
                                    doh_publication: outcome.doh_publication,
                                    evaluations: outcome.metadata.evaluations,
                                };
                            }
                            (
                                ordered,
                                outcome.cache_actions,
                                outcome.bootstrap_actions,
                                outcome.doh_publication,
                                outcome.metadata.evaluations,
                            )
                        }
                        Err(error) => {
                            return DialOutcome {
                                result: Err(error),
                                cache_actions: outcome.cache_actions,
                                bootstrap_actions: outcome.bootstrap_actions,
                                doh_publication: outcome.doh_publication,
                                evaluations: outcome.metadata.evaluations,
                            };
                        }
                    }
                }
            };
        let result = self
            .connect_dial_candidates(candidates, target.port(), deadline, cancellation)
            .await;
        DialOutcome {
            result,
            cache_actions,
            bootstrap_actions,
            doh_publication,
            evaluations,
        }
    }

    async fn connect_dial_candidates(
        &self,
        candidates: Vec<IpAddr>,
        port: u16,
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
    ) -> Result<TcpStream, LookupFailure> {
        const MAX_DIAL_ATTEMPTS: usize = 4;
        let total = candidates.len().min(MAX_DIAL_ATTEMPTS);
        let mut last_err = LookupFailure::Network;
        for (idx, address) in candidates.into_iter().take(total).enumerate() {
            if *cancellation.borrow() || self.network_cancellation.is_cancelled() {
                return Err(LookupFailure::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(LookupFailure::DeadlineExceeded);
            }
            let remaining_attempts = total.saturating_sub(idx).max(1);
            let attempt_deadline = if remaining_attempts <= 1 {
                deadline
            } else {
                let rem = deadline.saturating_duration_since(now);
                let divisor = u32::try_from(remaining_attempts).unwrap_or(u32::MAX).max(1);
                let slice = (rem / divisor).max(Duration::from_millis(1));
                now.checked_add(slice)
                    .map_or(deadline, |t| t.min(deadline))
            };
            let socket = SocketAddr::new(address, port);
            match connect_socket(
                &self.platform,
                &self.network_cancellation,
                socket,
                attempt_deadline,
                cancellation.clone(),
            )
            .await
            {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    last_err = error;
                    if matches!(error, LookupFailure::Cancelled | LookupFailure::NetworkScope) {
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    pub(super) fn apply_cache_actions(&mut self, actions: Vec<CacheAction>, counters: &SharedCounters) {
        self.sync_tls_auth_gen();
        let now = Instant::now();
        for action in actions {
            match action {
                CacheAction::Hit(key) | CacheAction::HitNegative(key) => {
                    Arc::make_mut(&mut self.cache).touch(&key, now);
                    saturating_increment(&counters.cache_hits);
                }
                CacheAction::Refresh(refresh) => {
                    Arc::make_mut(&mut self.cache).touch(&refresh.cached_key, now);
                    saturating_increment(&counters.cache_hits);
                    if self.refreshing.len() < COMMAND_QUEUE_CAPACITY
                        && self.refreshing.insert(refresh.key.clone())
                    {
                        self.pending_refreshes.push_back(refresh);
                    }
                }
                CacheAction::Insert {
                    key,
                    addresses,
                    expires,
                    metadata,
                } => {
                    if metadata
                        .tls_auth_gen
                        .is_some_and(|tls_gen| tls_gen != self.observed_tls_auth_gen)
                    {
                        continue;
                    }
                    if Arc::make_mut(&mut self.cache)
                        .insert_with_metadata(key, addresses, expires, now, metadata)
                    {
                        saturating_increment(&counters.cache_inserts);
                    }
                }
                CacheAction::InsertEntry { key, entry } => {
                    if entry
                        .metadata
                        .tls_auth_gen
                        .is_some_and(|tls_gen| tls_gen != self.observed_tls_auth_gen)
                    {
                        continue;
                    }
                    if Arc::make_mut(&mut self.cache).insert_entry(key, entry, now) {
                        saturating_increment(&counters.cache_inserts);
                    }
                }
            }
        }
        self.observe_cache_retention();
    }

    pub(super) fn apply_bootstrap_actions(
        &mut self,
        actions: Vec<BootstrapCacheAction>,
        counters: &SharedCounters,
    ) {
        let now = Instant::now();
        for action in actions {
            match action {
                BootstrapCacheAction::Hit {
                    server_index,
                    source,
                    remote_binding,
                } => {
                    if cfg!(debug_assertions) {
                        debug_assert!(source.index < self.plan.servers.len());
                        if let Some(source_server) = self.plan.servers.get(source.index) {
                            debug_assert_eq!(source.policy_id, source_server.policy_id);
                            debug_assert_eq!(source.transport, source_server.transport);
                            debug_assert_eq!(
                                Some(source.endpoint),
                                source_server.address.literal()
                            );
                            debug_assert!(match (source.doh.as_ref(), &source_server.address) {
                                (Some(identity), PreparedServerAddress::DohLiteral(endpoint)) => {
                                    identity.endpoint == *endpoint
                                        && identity.selected_endpoint == source.endpoint
                                        && identity.endpoint_generation
                                            == EndpointGeneration::IMMUTABLE
                                        && identity.source == DohEndpointSourceIdentity::Literal
                                }
                                (None, PreparedServerAddress::Literal(_)) => true,
                                _ => false,
                            });
                        }
                        if let Some(binding) = remote_binding {
                            debug_assert!(
                                self.plan.servers.get(server_index).is_some_and(|server| {
                                    match &server.address {
                                        PreparedServerAddress::Domain { host, port } => {
                                            host.as_ref() == binding.authority.as_ref()
                                                && *port == binding.port
                                                && binding.protocol == RemoteDnsProtocol::Dns
                                        }
                                        PreparedServerAddress::DohDomain(endpoint) => {
                                            endpoint.domain() == Some(binding.authority.as_ref())
                                                && endpoint.port() == binding.port
                                                && binding.protocol == RemoteDnsProtocol::Https
                                                && binding.literal_endpoint.is_none()
                                                && binding.routed_endpoint.is_none()
                                        }
                                        _ => false,
                                    }
                                })
                            );
                        }
                    }
                    saturating_increment(&counters.bootstrap_cache_hits);
                }
                BootstrapCacheAction::Commit(update) => {
                    let server_index = update.server_index;
                    let generation = update.generation;
                    Arc::make_mut(&mut self.cache)
                        .remove_old_domain_generations(server_index, generation);
                    let (inserted, rebound, _) =
                        Arc::make_mut(&mut self.bootstrap_cache).commit(update, now);
                    if inserted {
                        saturating_increment(&counters.bootstrap_cache_inserts);
                    }
                    if rebound {
                        saturating_increment(&counters.endpoint_rebinds);
                    }
                }
            }
        }
        self.observe_cache_retention();
    }

    pub(super) fn publish_refresh(&mut self, shared: &SharedOwner, key: &CacheKey, actions: Vec<CacheAction>) {
        self.refreshing.remove(key);
        if actions.is_empty() {
            return;
        }
        let _publication = lock_recover(&shared.publication);
        if shared.is_cancelled() {
            return;
        }
        let authority = self.platform.network_authority().clone();
        let counters = Arc::clone(&self.counters);
        let _ = authority.with_establishment_admission(None, key.resolver_scope, || {
            self.apply_cache_actions(actions, &counters);
        });
    }

    pub(super) async fn retire_doh_bootstrap_source(&self, source: DohBootstrapSource) {
        let Some(pool) = self.doh_pool.as_ref() else {
            return;
        };
        pool.retire_matching(|key| {
            key.execution == source.identity && key.resolver_scope == source.resolver_scope
        })
        .await;
    }

    fn commit_lookup_publication(
        &mut self,
        state: &RequestState,
        response: &LookupResponse,
        scope: Option<crate::ResolverScope>,
        retained: Option<DohPublicationScope>,
        outcome: LookupOutcome,
    ) -> (bool, bool) {
        let succeeded = outcome.result.is_ok();
        let failure = outcome.result.as_ref().err().copied();
        let recorded_rcode = match &outcome.result {
            Ok(_)
            | Err(LookupFailure::EmptyResponse | LookupFailure::EmptyFamilyIntersection) => 0,
            Err(LookupFailure::ResponseCode(code)) => *code,
            Err(_) => 255,
        };
        let delivered = state.complete() && {
            if !outcome.metadata.dependency_failure {
                state.record_delivery(
                    outcome.metadata.source,
                    outcome.metadata.server,
                    recorded_rcode,
                );
            }
            response.deliver(
                outcome.result,
                outcome.metadata,
                outcome.observed_expiry,
                scope,
            )
        };
        let mut retained_published = false;
        if delivered {
            let counters = Arc::clone(&self.counters);
            self.apply_bootstrap_actions(outcome.bootstrap_actions, &counters);
            self.apply_cache_actions(outcome.cache_actions, &counters);
            retained_published = retained.is_some_and(|scope| {
                self.bootstrap_cache.generation(scope.server_index) == Some(scope.generation)
            });
            record_terminal_failure(failure, &counters);
            saturating_increment(if succeeded {
                &counters.lookups_succeeded
            } else {
                &counters.lookups_failed
            });
        }
        (delivered, retained_published)
    }

    pub(super) async fn publish_lookup(
        &mut self,
        shared: &SharedOwner,
        state: &RequestState,
        response: &LookupResponse,
        mut outcome: LookupOutcome,
    ) {
        // Keep in-flight evaluations alive until the selected result is published.
        let _evaluations = std::mem::take(&mut outcome.metadata.evaluations);
        let authority = self.platform.network_authority().clone();
        let scope = request_network_scope(state);
        #[cfg(test)]
        shared.pause_before_publication_for_test();
        let mut retained = self
            .prepare_doh_publication(
                outcome.doh_publication,
                outcome.result.is_ok(),
                &outcome.bootstrap_actions,
            )
            .await;
        loop {
            if let Some(failure) = request_failure(shared, state)
                .or_else(|| request_network_failure(&self.platform, state))
            {
                outcome.result = Err(failure);
                outcome.cache_actions.clear();
                outcome.bootstrap_actions.clear();
                if let Some(scope) = retained.take() {
                    self.retire_doh_generation(scope.server_index, scope.generation)
                        .await;
                }
            }
            let bootstrap_sources = doh_bootstrap_sources(&outcome.bootstrap_actions);
            for source in bootstrap_sources {
                self.retire_doh_bootstrap_source(source).await;
            }
            let publication = lock_recover(&shared.publication);
            let invalidated = request_failure(shared, state)
                .or_else(|| request_network_failure(&self.platform, state));
            if invalidated.is_some()
                && (outcome.result.as_ref().err().copied() != invalidated
                    || !outcome.cache_actions.is_empty()
                    || !outcome.bootstrap_actions.is_empty()
                    || retained.is_some())
            {
                drop(publication);
                continue;
            }
            let mut pending = Some(outcome);
            let mut commit = || {
                let Some(outcome) = pending.take() else {
                    return (false, false);
                };
                self.commit_lookup_publication(state, response, scope, retained, outcome)
            };
            let committed = if scope.is_some() && invalidated.is_none() {
                authority.with_establishment_admission(None, scope, commit)
            } else {
                Ok(commit())
            };
            drop(publication);
            let Ok((delivered, retained_published)) = committed else {
                let Some(rejected) = pending.take() else {
                    if let Some(scope) = retained {
                        self.retire_doh_generation(scope.server_index, scope.generation)
                            .await;
                    }
                    return;
                };
                outcome = rejected;
                outcome.result = Err(LookupFailure::NetworkScope);
                outcome.cache_actions.clear();
                outcome.bootstrap_actions.clear();
                continue;
            };
            if let Some(scope) = retained.filter(|_| !delivered || !retained_published) {
                self.retire_doh_generation(scope.server_index, scope.generation)
                    .await;
            }
            return;
        }
    }

    pub(super) async fn publish_dial(
        &mut self,
        shared: &SharedOwner,
        state: &RequestState,
        response: &DialResponse,
        mut outcome: DialOutcome,
    ) {
        let _evaluations = std::mem::take(&mut outcome.evaluations);
        let authority = self.platform.network_authority().clone();
        let scope = request_network_scope(state);
        #[cfg(test)]
        shared.pause_before_publication_for_test();
        let mut retained = self
            .prepare_doh_publication(
                outcome.doh_publication,
                outcome.result.is_ok(),
                &outcome.bootstrap_actions,
            )
            .await;
        loop {
            if let Some(failure) = request_failure(shared, state)
                .or_else(|| request_network_failure(&self.platform, state))
            {
                outcome.result = Err(failure);
                outcome.cache_actions.clear();
                outcome.bootstrap_actions.clear();
                if let Some(scope) = retained.take() {
                    self.retire_doh_generation(scope.server_index, scope.generation)
                        .await;
                }
            }
            let bootstrap_sources = doh_bootstrap_sources(&outcome.bootstrap_actions);
            for source in bootstrap_sources {
                self.retire_doh_bootstrap_source(source).await;
            }
            let publication = lock_recover(&shared.publication);
            let invalidated = request_failure(shared, state)
                .or_else(|| request_network_failure(&self.platform, state));
            if invalidated.is_some() && (outcome.result.as_ref().err().copied() != invalidated
                || !outcome.cache_actions.is_empty() || !outcome.bootstrap_actions.is_empty() || retained.is_some())
            {
                drop(publication);
                continue;
            }
            let mut pending = Some(outcome);
            let mut commit = || {
                let Some(outcome) = pending.take() else {
                    return (false, false);
                };
                let succeeded = outcome.result.is_ok();
                let failure = outcome.result.as_ref().err().copied();
                let delivered = state.complete() && response.try_send(outcome.result).is_ok();
                let mut retained_published = false;
                if delivered {
                    let counters = Arc::clone(&self.counters);
                    self.apply_bootstrap_actions(outcome.bootstrap_actions, &counters);
                    self.apply_cache_actions(outcome.cache_actions, &counters);
                    retained_published = retained.is_some_and(|scope| {
                        self.bootstrap_cache.generation(scope.server_index) == Some(scope.generation)
                    });
                    record_terminal_failure(failure, &counters);
                    saturating_increment(if succeeded { &counters.dials_succeeded } else { &counters.dials_failed });
                }
                (delivered, retained_published)
            };
            let committed = if scope.is_some() && invalidated.is_none() {
                authority.with_establishment_admission(None, scope, commit)
            } else {
                Ok(commit())
            };
            drop(publication);
            let Ok((delivered, retained_published)) = committed else {
                let Some(rejected) = pending.take() else {
                    if let Some(scope) = retained {
                        self.retire_doh_generation(scope.server_index, scope.generation)
                            .await;
                    }
                    return;
                };
                outcome = rejected;
                outcome.result = Err(LookupFailure::NetworkScope);
                outcome.cache_actions.clear();
                outcome.bootstrap_actions.clear();
                continue;
            };
            if let Some(scope) = retained.filter(|_| !delivered || !retained_published) {
                self.retire_doh_generation(scope.server_index, scope.generation)
                    .await;
            }
            return;
        }
    }
}

fn interleave_dns_dial_candidates(addrs: &[IpAddr]) -> Vec<IpAddr> {
    let mut v4s = std::collections::VecDeque::new();
    let mut v6s = std::collections::VecDeque::new();
    let mut first_is_v6 = None;
    for raw in addrs {
        let ip = raw.to_canonical();
        if first_is_v6.is_none() {
            first_is_v6 = Some(ip.is_ipv6());
        }
        if ip.is_ipv6() {
            if !v6s.contains(&ip) {
                v6s.push_back(ip);
            }
        } else if !v4s.contains(&ip) {
            v4s.push_back(ip);
        }
    }
    let (mut primary, mut secondary) = if first_is_v6.unwrap_or(false) {
        (v6s, v4s)
    } else {
        (v4s, v6s)
    };
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    while !primary.is_empty() || !secondary.is_empty() {
        if let Some(ip) = primary.pop_front() {
            out.push(ip);
        }
        if let Some(ip) = secondary.pop_front() {
            out.push(ip);
        }
    }
    out
}

