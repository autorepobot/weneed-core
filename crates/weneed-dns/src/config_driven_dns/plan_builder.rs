// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[derive(Clone, Copy, Default)]
pub(super) struct PreparedDnsFlags(pub(super) u8);

impl PreparedDnsFlags {
    pub(super) const DISABLE_FALLBACK: u8 = 1 << 0;
    pub(super) const DISABLE_FALLBACK_IF_MATCH: u8 = 1 << 1;
    pub(super) const ENABLE_PARALLEL_QUERY: u8 = 1 << 2;

    pub(super) const fn with(mut self, flag: u8, enabled: bool) -> Self {
        if enabled {
            self.0 |= flag;
        }
        self
    }

    pub(super) const fn contains(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

impl fmt::Debug for PreparedDnsPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedDnsPlan")
            .field("effective", &self.effective)
            .field("servers", &self.servers.len())
            .field("host_mappings", &self.hosts.len())
            .field("query_timeout", &self.query_timeout())
            .finish_non_exhaustive()
    }
}

impl PreparedDnsPlan {
    pub(super) fn inactive() -> Self {
        Self {
            effective: false,
            global_family_mask: FamilyMask::BOTH,
            servers: Arc::from([]),
            hosts: Arc::from([]),
            bootstraps: Arc::from([]),
            remote_dispatcher: None,
            detour_clients: Arc::new(HashMap::new()),
            doh_roots: None,
            flags: PreparedDnsFlags::default(),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            live_reload: None,
            native: None,
        }
    }

    pub(super) const fn disable_fallback(&self) -> bool {
        self.flags.contains(PreparedDnsFlags::DISABLE_FALLBACK)
    }

    pub(super) const fn disable_fallback_if_match(&self) -> bool {
        self.flags
            .contains(PreparedDnsFlags::DISABLE_FALLBACK_IF_MATCH)
    }

    pub(super) const fn enable_parallel_query(&self) -> bool {
        self.flags.contains(PreparedDnsFlags::ENABLE_PARALLEL_QUERY)
    }

    /// Whether this exact plan requires the configured network owner.
    #[must_use]
    pub const fn is_effective(&self) -> bool {
        self.effective
    }

    /// Whether this exact plan is effective AND came from an explicit top-level `"dns"` section.
    #[must_use]
    pub fn is_explicit_effective(&self) -> bool {
        self.effective
            && self
                .native
                .as_deref()
                .is_none_or(|native| native.plan.is_explicit())
    }

    #[must_use]
    pub fn fake_ip_registry(&self) -> Option<&Arc<fake_ip::FakeIpRegistry>> {
        self.native.as_deref().and_then(|n| n.fake_ip.as_ref())
    }

    /// One absolute deadline used by DNS and configured TCP commands.
    #[must_use]
    pub fn query_timeout(&self) -> Duration {
        if let Some(native) = &self.native {
            return native.timeout();
        }
        if self.servers.is_empty() {
            return DEFAULT_DNS_TIMEOUT;
        }
        self.servers
            .iter()
            .fold(Duration::ZERO, |total, server| {
                total.saturating_add(server.timeout)
            })
            .min(MAX_DNS_COMMAND_TIMEOUT)
    }

    pub(super) fn attach_detour_clients_from_outbounds(&mut self, outbounds: &[OutboundHandlerPlan]) {
        let detour_indices: Vec<usize> = self
            .servers
            .iter()
            .filter_map(|server| server.detour_index)
            .collect();
        if detour_indices.is_empty() {
            return;
        }
        let platform = PlatformNetwork::default();
        if let Some(preparer) = crate::hooks::dns_detour_preparer()
            && let Ok(map) = preparer.prepare_dns_detours(outbounds, detour_indices, &platform)
        {
            self.detour_clients = Arc::new(map);
        }
    }

    pub(super) fn attach_detour_clients_for_config(
        &mut self,
        config: &weneed_config_adapter::CoreConfigPlan,
        platform: &PlatformNetwork,
        dns_slot: Option<&Arc<std::sync::OnceLock<ConfiguredDnsResolver>>>,
        outbound_groups: Option<&Arc<dyn std::any::Any + Send + Sync>>,
    ) {
        let detour_indices: Vec<usize> = self
            .servers
            .iter()
            .filter_map(|server| server.detour_index)
            .collect();
        if detour_indices.is_empty() {
            return;
        }
        if let Some(preparer) = crate::hooks::dns_detour_preparer()
            && let Ok(map) = preparer.prepare_dns_detours_full(
                config,
                detour_indices,
                platform,
                dns_slot,
                outbound_groups,
            )
        {
            self.detour_clients = Arc::new(map);
        }
    }

    /// Late-binds the runtime outbound-group registry into all prepared DNS detour clients.
    pub fn set_detour_outbound_groups(&self, groups: &Arc<dyn std::any::Any + Send + Sync>) {
        for client in self.detour_clients.values() {
            client.set_outbound_groups(groups);
        }
    }

    /// Attaches a remote DNS dispatcher and outbound detour clients to this plan.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigDrivenDnsCapabilityError`] when required remote DNS routing or
    /// outbound dispatchers cannot be constructed within the bounded capability profile.
    pub fn attach_remote_dispatcher(
        &mut self,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
    ) -> Result<(), ConfigDrivenDnsCapabilityError> {
        self.attach_detour_clients_from_outbounds(outbounds);
        self.attach_remote_dispatcher_only(outbounds, routing)
    }

    /// Full-config remote & detour attachment enabling dynamic outbound groups, `WireGuard`
    /// endpoints, and Linux network namespaces on TCP/`DoT`/`DoH` DNS `dial.detour` resolvers.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigDrivenDnsCapabilityError`] when required remote DNS routing or
    /// outbound dispatchers cannot be constructed within the bounded capability profile.
    pub fn attach_remote_dispatcher_for_config(
        &mut self,
        config: &weneed_config_adapter::CoreConfigPlan,
        platform: &PlatformNetwork,
        dns_slot: Option<&Arc<std::sync::OnceLock<ConfiguredDnsResolver>>>,
        outbound_groups: Option<&Arc<dyn std::any::Any + Send + Sync>>,
    ) -> Result<(), ConfigDrivenDnsCapabilityError> {
        self.attach_detour_clients_for_config(config, platform, dns_slot, outbound_groups);
        self.attach_remote_dispatcher_only(config.outbounds(), config.routing())
    }

    fn attach_remote_dispatcher_only(
        &mut self,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
    ) -> Result<(), ConfigDrivenDnsCapabilityError> {
        if self.servers.iter().all(|server| {
            !matches!(
                server.transport,
                PreparedDnsTransport::TcpRemote | PreparedDnsTransport::DohRemote
            )
        }) {
            return Ok(());
        }
        self.remote_dispatcher = Some(Arc::new(PreparedRemoteDispatcher::from_plans(
            outbounds, routing,
        )?));
        Ok(())
    }

    pub(super) fn requires_remote_dispatcher(&self) -> bool {
        self.servers.iter().any(|server| {
            matches!(
                server.transport,
                PreparedDnsTransport::TcpRemote | PreparedDnsTransport::DohRemote
            )
        })
    }

    pub(super) fn requires_doh_pool(&self) -> bool {
        self.servers
            .iter()
            .any(|server| server.transport == PreparedDnsTransport::DohRemote)
    }

    /// Attaches a TUN-scoped remote DNS dispatcher and outbound detour clients.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigDrivenDnsCapabilityError`] when required remote DNS routing or
    /// outbound dispatchers cannot be constructed within the bounded capability profile.
    pub fn attach_tun_remote_dispatcher(
        &mut self,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
    ) -> Result<(), ConfigDrivenDnsCapabilityError> {
        self.attach_detour_clients_from_outbounds(outbounds);
        self.attach_tun_remote_dispatcher_only(outbounds, routing)
    }

    /// Full-config TUN remote & detour attachment enabling dynamic outbound groups, `WireGuard`
    /// endpoints, and Linux network namespaces on TCP/`DoT`/`DoH` DNS `dial.detour` resolvers.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigDrivenDnsCapabilityError`] when required remote DNS routing or
    /// outbound dispatchers cannot be constructed within the bounded capability profile.
    pub fn attach_tun_remote_dispatcher_for_config(
        &mut self,
        config: &weneed_config_adapter::CoreConfigPlan,
        platform: &PlatformNetwork,
        dns_slot: Option<&Arc<std::sync::OnceLock<ConfiguredDnsResolver>>>,
        outbound_groups: Option<&Arc<dyn std::any::Any + Send + Sync>>,
    ) -> Result<(), ConfigDrivenDnsCapabilityError> {
        self.attach_detour_clients_for_config(config, platform, dns_slot, outbound_groups);
        self.attach_tun_remote_dispatcher_only(config.outbounds(), config.routing())
    }

    fn attach_tun_remote_dispatcher_only(
        &mut self,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
    ) -> Result<(), ConfigDrivenDnsCapabilityError> {
        if self.servers.iter().all(|server| {
            !matches!(
                server.transport,
                PreparedDnsTransport::TcpRemote | PreparedDnsTransport::DohRemote
            )
        }) {
            return Ok(());
        }
        // Application VLESS outbounds remain unchanged. The TUN DNS-only
        // dispatcher represents them as blocked so they cannot be selected
        // accidentally; an explicit Freedom route is required for remote DoH.
        self.remote_dispatcher = Some(Arc::new(PreparedRemoteDispatcher::from_tun_plans(
            outbounds, routing,
        )?));
        Ok(())
    }

    #[must_use]
    pub const fn has_remote_dispatcher(&self) -> bool {
        self.remote_dispatcher.is_some()
    }

    pub fn required_platform_purposes(&self) -> Box<[PlatformNetworkPurpose]> {
        let native_classic = self
            .native
            .as_deref()
            .is_some_and(native::PreparedNativeDns::needs_classic_dns);
        let needs_classic = native_classic
            || self
                .servers
                .iter()
                .any(|server| server.transport == PreparedDnsTransport::Classic);
        let needs_dns_tcp = native_classic
            || self.servers.iter().any(|server| {
                matches!(
                    server.transport,
                    PreparedDnsTransport::Classic
                        | PreparedDnsTransport::TcpLocal
                        | PreparedDnsTransport::TcpRemote
                )
            });
        let needs_doh = self.servers.iter().any(|server| {
            matches!(
                server.transport,
                PreparedDnsTransport::DohLocal | PreparedDnsTransport::DohRemote
            )
        });
        let mut purposes = Vec::with_capacity(4);
        if needs_classic {
            purposes.push(PlatformNetworkPurpose::DnsClassicUdp);
        }
        if needs_dns_tcp {
            purposes.push(PlatformNetworkPurpose::DnsTcp);
        }
        if needs_doh {
            purposes.push(PlatformNetworkPurpose::DohTcp);
        }
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if self.servers.iter().any(|server| server.transport.over_quic()) {
            purposes.push(PlatformNetworkPurpose::DnsQuicUdp);
        }
        purposes.into_boxed_slice()
    }
}

/// Compiles the bounded R7P configured-DNS profile without starting any resource.
///
/// R7P adds literal `tcp+local` transport while preserving the inherited
/// R7O/R7N Classic DNS behavior.
///
/// # Errors
///
/// Every effective field outside the frozen capability matrix is rejected.
pub fn prepare_dns_plan(
    plan: Option<&DnsPlan>,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    prepare_dns_plan_inner(
        plan,
        false,
        weneed_config_adapter::NativeQuicGeneralPlan::default(),
        weneed_config_adapter::GeneralQuicLimits::default(),
    )
}

/// Compiles a configured DNS plan with remote TCP/`DoH` transports enabled.
///
/// # Errors
///
/// Returns [`ConfigDrivenDnsCapabilityError`] if any effective field is outside the
/// bounded capability matrix.
pub fn prepare_dns_plan_with_remote(
    plan: Option<&DnsPlan>,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    prepare_dns_plan_inner(
        plan,
        true,
        weneed_config_adapter::NativeQuicGeneralPlan::default(),
        weneed_config_adapter::GeneralQuicLimits::default(),
    )
}

/// Compiles a configured DNS plan with remote transports and QUIC settings enabled.
///
/// # Errors
///
/// Returns [`ConfigDrivenDnsCapabilityError`] if any effective field is outside the
/// bounded capability matrix.
pub fn prepare_dns_plan_with_remote_and_quic(
    plan: Option<&DnsPlan>,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    let quic_limits = crate::connection_budget::current_resource_budgets()
        .map_or_else(weneed_config_adapter::GeneralQuicLimits::default, |budgets| {
            budgets.quic_limits()
        });
    prepare_dns_plan_inner(plan, true, quic, quic_limits)
}

/// Compiles a configured DNS plan with explicit QUIC settings and resource limits.
///
/// # Errors
///
/// Returns [`ConfigDrivenDnsCapabilityError`] if any effective field is outside the
/// bounded capability matrix.
pub fn prepare_dns_plan_with_remote_and_quic_limits(
    plan: Option<&DnsPlan>,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    prepare_dns_plan_inner(plan, true, quic, quic_limits)
}

#[allow(
    clippy::too_many_lines,
    reason = "keeps fail-closed DNS capability validation order linear and auditable"
)]
pub(super) fn prepare_dns_plan_inner(
    plan: Option<&DnsPlan>,
    allow_remote_tcp: bool,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    let Some(plan) = plan else {
        return Ok(PreparedDnsPlan::inactive());
    };
    if let Some(native) = plan.native() {
        return native::prepare_with_quic_limits(native, quic, quic_limits);
    }
    if plan == &DnsPlan::default() {
        return Ok(PreparedDnsPlan::inactive());
    }

    if plan.client_ip().is_some() {
        return Err(ConfigDrivenDnsCapabilityError::GlobalClientIp);
    }
    if !plan.tag().is_empty() {
        return Err(ConfigDrivenDnsCapabilityError::GlobalTag);
    }
    let Some(global_mask) = FamilyMask::from_strategy(plan.query_strategy()) else {
        return Err(ConfigDrivenDnsCapabilityError::GlobalUseSystem);
    };
    if plan.servers().len() > MAX_DNS_SERVERS {
        return Err(ConfigDrivenDnsCapabilityError::TooManyServers {
            actual: plan.servers().len(),
        });
    }

    let mut total_policy_rules = 0_usize;
    let mut servers = Vec::with_capacity(plan.servers().len());
    let mut seen_doh = false;
    let mut doh_roots = None;
    let mut doh_root_identity = None;
    for server in plan.servers() {
        let (address, transport) =
            prepare_server_address(server.address(), server.port(), allow_remote_tcp)?;
        if transport != PreparedDnsTransport::DohRemote && !server.root_certificates().is_empty() {
            return Err(ConfigDrivenDnsCapabilityError::NameserverDohRootsTransport);
        }
        if transport == PreparedDnsTransport::DohRemote {
            let current = load_doh_root_material(server.root_certificates())?;
            let current_identity = current.as_ref().map(|(_, identity)| identity.clone());
            if seen_doh && current_identity != doh_root_identity {
                return Err(ConfigDrivenDnsCapabilityError::NameserverDohRootsConflict);
            }
            if !seen_doh {
                doh_roots = current.map(|(roots, _)| roots);
                doh_root_identity = current_identity;
                seen_doh = true;
            }
        }
        if server.client_ip().is_some() {
            return Err(ConfigDrivenDnsCapabilityError::NameserverClientIp);
        }
        if server.domains().len() > MAX_DOMAIN_RULES_PER_SERVER {
            return Err(ConfigDrivenDnsCapabilityError::TooManyNameserverDomainRules);
        }
        if server.expected_ips().len() > MAX_IP_RULES_PER_SERVER
            || server.unexpected_ips().len() > MAX_IP_RULES_PER_SERVER
        {
            return Err(ConfigDrivenDnsCapabilityError::TooManyNameserverIpRules);
        }
        total_policy_rules = total_policy_rules
            .saturating_add(server.domains().len())
            .saturating_add(server.expected_ips().len())
            .saturating_add(server.unexpected_ips().len());
        if total_policy_rules > MAX_POLICY_RULES_TOTAL {
            return Err(ConfigDrivenDnsCapabilityError::TooManyPolicyRules);
        }
        let domains = server
            .domains()
            .iter()
            .map(|rule| {
                if rule.value().len() > MAX_DOMAIN_RULE_BYTES {
                    return Err(ConfigDrivenDnsCapabilityError::NameserverDomainRuleTooLong);
                }
                Ok(PreparedDomainRule {
                    kind: rule.kind(),
                    value: rule.value().to_lowercase().into_boxed_str(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !server.tag().is_empty() {
            return Err(ConfigDrivenDnsCapabilityError::NameserverTag);
        }

        let family_mask = match server.query_strategy() {
            DnsQueryStrategy::UseIp => global_mask,
            DnsQueryStrategy::UseIpv4 => global_mask.intersect(FamilyMask(FamilyMask::IPV4)),
            DnsQueryStrategy::UseIpv6 => global_mask.intersect(FamilyMask(FamilyMask::IPV6)),
            DnsQueryStrategy::UseSystem => {
                return Err(ConfigDrivenDnsCapabilityError::NameserverUseSystem);
            }
        };
        if family_mask.is_empty() {
            return Err(ConfigDrivenDnsCapabilityError::EmptyFamilyIntersection);
        }

        let timeout = match server.timeout_ms() {
            0 => DEFAULT_DNS_TIMEOUT,
            milliseconds @ 1..=60_000 => Duration::from_millis(milliseconds),
            _ => return Err(ConfigDrivenDnsCapabilityError::TimeoutOutOfRange),
        };
        let disable_cache = server.disable_cache().unwrap_or(plan.disable_cache());
        let serve_stale = server.serve_stale().unwrap_or(plan.serve_stale());
        if serve_stale {
            return Err(ConfigDrivenDnsCapabilityError::NameserverServeStale);
        }
        let serve_expired = server
            .serve_expired_ttl()
            .unwrap_or(plan.serve_expired_ttl());
        if serve_expired != 0 {
            return Err(ConfigDrivenDnsCapabilityError::NameserverServeExpired);
        }

        servers.push(PreparedServer {
            address,
            transport,
            family_mask,
            timeout,
            retries: 0,
            policy_id: server.policy_id(),
            routing_table: None,
            detour_index: None,
            unix_path: None,
            detour_domain: None,
            identity_digest: [0u8; 32],
            trusted_peer: None,
            native_server: None,
            domains: Arc::from(domains),
            expected_ips: server
                .expected_ips()
                .iter()
                .copied()
                .map(PreparedIpRule::from)
                .collect::<Vec<_>>()
                .into(),
            unexpected_ips: server
                .unexpected_ips()
                .iter()
                .copied()
                .map(PreparedIpRule::from)
                .collect::<Vec<_>>()
                .into(),
            flags: PreparedServerFlags::default()
                .with(PreparedServerFlags::DISABLE_CACHE, disable_cache)
                .with(PreparedServerFlags::SKIP_FALLBACK, server.skip_fallback())
                .with(PreparedServerFlags::ACT_PRIOR, server.act_prior())
                .with(PreparedServerFlags::ACT_UNPRIOR, server.act_unprior())
                .with(PreparedServerFlags::FINAL_QUERY, server.final_query()),
        });
    }

    if servers.is_empty() {
        if plan.serve_stale() {
            return Err(ConfigDrivenDnsCapabilityError::GlobalServeStale);
        }
        if plan.serve_expired_ttl() != 0 {
            return Err(ConfigDrivenDnsCapabilityError::GlobalServeExpired);
        }
    }

    let hosts = prepare_hosts(plan.hosts())?;
    if servers.is_empty() && hosts.is_empty() {
        return Err(ConfigDrivenDnsCapabilityError::MissingResolutionSource);
    }
    #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
    let _ = quic_limits;
    let mut prepared = PreparedDnsPlan {
        effective: !servers.is_empty() || !hosts.is_empty(),
        global_family_mask: global_mask,
        servers: Arc::from(servers),
        hosts: Arc::from(hosts),
        bootstraps: Arc::from([]),
        remote_dispatcher: None,
        detour_clients: Arc::new(HashMap::new()),
        doh_roots: doh_roots.map(Arc::new),
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        quic_limits,
        resource_budgets: crate::connection_budget::current_resource_budgets(),
        live_reload: crate::live_reload::current_registry(),
        native: None,
        flags: PreparedDnsFlags::default()
            .with(PreparedDnsFlags::DISABLE_FALLBACK, plan.disable_fallback())
            .with(
                PreparedDnsFlags::DISABLE_FALLBACK_IF_MATCH,
                plan.disable_fallback_if_match(),
            )
            .with(
                PreparedDnsFlags::ENABLE_PARALLEL_QUERY,
                plan.enable_parallel_query(),
            ),
    };
    prepared.bootstraps = compile_bootstrap_plans(&prepared)?.into();
    Ok(prepared)
}

pub(super) fn prepare_server_address(
    address: &AddressPlan,
    configured_port: u16,
    allow_remote_tcp: bool,
) -> Result<(PreparedServerAddress, PreparedDnsTransport), ConfigDrivenDnsCapabilityError> {
    let port = if configured_port == 0 {
        53
    } else {
        configured_port
    };
    match address {
        AddressPlan::Ip(address) => Ok((
            PreparedServerAddress::Literal(SocketAddr::new(*address, port)),
            PreparedDnsTransport::Classic,
        )),
        AddressPlan::Domain(value) => {
            if let Some(scheme) = uri_scheme(value) {
                if scheme.eq_ignore_ascii_case("tcp") {
                    if allow_remote_tcp {
                        return prepare_tcp_remote_address(value, configured_port);
                    }
                    return Err(ConfigDrivenDnsCapabilityError::NameserverRemoteTcp);
                }
                if scheme.eq_ignore_ascii_case("tcp+local") {
                    return prepare_tcp_local_address(value, configured_port);
                }
                if scheme.eq_ignore_ascii_case("https") {
                    if allow_remote_tcp {
                        return prepare_doh_remote_address(value, configured_port);
                    }
                    return Err(ConfigDrivenDnsCapabilityError::NameserverRemoteDoh);
                }
                return Err(ConfigDrivenDnsCapabilityError::NameserverScheme);
            }
            let host = canonical_domain(value)
                .map_err(|_| ConfigDrivenDnsCapabilityError::NameserverInvalidDomain)?;
            if host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("fakedns") {
                return Err(ConfigDrivenDnsCapabilityError::NameserverSpecialTarget);
            }
            Ok((
                PreparedServerAddress::Domain {
                    host: host.into_boxed_str(),
                    port,
                },
                PreparedDnsTransport::Classic,
            ))
        }
    }
}

pub(super) fn prepare_doh_remote_address(
    value: &str,
    configured_port: u16,
) -> Result<(PreparedServerAddress, PreparedDnsTransport), ConfigDrivenDnsCapabilityError> {
    let endpoint = prepare_doh_endpoint(value, configured_port).map_err(|error| match error {
        DohUriError::PortField => ConfigDrivenDnsCapabilityError::NameserverDohPortField,
        DohUriError::InvalidDomain => ConfigDrivenDnsCapabilityError::NameserverDohDomain,
        DohUriError::TooLong | DohUriError::Invalid => {
            ConfigDrivenDnsCapabilityError::NameserverDohUri
        }
    })?;
    let address = if endpoint.literal_socket().is_some() {
        PreparedServerAddress::DohLiteral(endpoint)
    } else {
        PreparedServerAddress::DohDomain(endpoint)
    };
    Ok((address, PreparedDnsTransport::DohRemote))
}

pub(super) type DohRootMaterial = (RootCertStore, BTreeSet<Vec<u8>>);

pub(super) fn load_doh_root_material(
    paths: &[Box<str>],
) -> Result<Option<DohRootMaterial>, ConfigDrivenDnsCapabilityError> {
    if paths.is_empty() {
        return Ok(None);
    }
    let mut roots = RootCertStore::empty();
    let mut identity = BTreeSet::new();
    let mut total = 0_usize;
    for path in paths {
        let mut bytes = Vec::new();
        let mut file = std::fs::File::open(std::path::Path::new(path.as_ref()))
            .map_err(|_| ConfigDrivenDnsCapabilityError::NameserverDohRootsMaterial)?;
        let read = file
            .by_ref()
            .take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(|_| ConfigDrivenDnsCapabilityError::NameserverDohRootsMaterial)?;
        if read > 1_048_576 {
            return Err(ConfigDrivenDnsCapabilityError::NameserverDohRootsMaterial);
        }
        let mut file_count = 0_usize;
        for certificate in CertificateDer::pem_slice_iter(&bytes) {
            let certificate = certificate
                .map_err(|_| ConfigDrivenDnsCapabilityError::NameserverDohRootsMaterial)?;
            total += 1;
            file_count += 1;
            if total > 64 {
                return Err(ConfigDrivenDnsCapabilityError::NameserverDohRootsMaterial);
            }
            if identity.insert(certificate.as_ref().to_vec()) {
                roots
                    .add(certificate)
                    .map_err(|_| ConfigDrivenDnsCapabilityError::NameserverDohRootsMaterial)?;
            }
        }
        if file_count == 0 {
            return Err(ConfigDrivenDnsCapabilityError::NameserverDohRootsMaterial);
        }
    }
    Ok(Some((roots, identity)))
}

pub(super) fn uri_scheme(value: &str) -> Option<&str> {
    let (scheme, _) = value.split_once(':')?;
    let mut bytes = scheme.bytes();
    (bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')))
    .then_some(scheme)
}

pub(super) fn prepare_tcp_local_address(
    value: &str,
    configured_port: u16,
) -> Result<(PreparedServerAddress, PreparedDnsTransport), ConfigDrivenDnsCapabilityError> {
    prepare_tcp_address(value, configured_port, PreparedTcpKind::Local)
}

pub(super) fn prepare_tcp_remote_address(
    value: &str,
    configured_port: u16,
) -> Result<(PreparedServerAddress, PreparedDnsTransport), ConfigDrivenDnsCapabilityError> {
    prepare_tcp_address(value, configured_port, PreparedTcpKind::Remote)
}

#[derive(Clone, Copy)]
pub(super) enum PreparedTcpKind {
    Local,
    Remote,
}

impl PreparedTcpKind {
    pub(super) const fn scheme(self) -> &'static str {
        match self {
            Self::Local => "tcp+local",
            Self::Remote => "tcp",
        }
    }

    pub(super) const fn transport(self) -> PreparedDnsTransport {
        match self {
            Self::Local => PreparedDnsTransport::TcpLocal,
            Self::Remote => PreparedDnsTransport::TcpRemote,
        }
    }

    pub(super) const fn domain_error(self) -> ConfigDrivenDnsCapabilityError {
        match self {
            Self::Local => ConfigDrivenDnsCapabilityError::NameserverTcpLocalDomain,
            Self::Remote => ConfigDrivenDnsCapabilityError::NameserverRemoteTcpDomain,
        }
    }

    pub(super) const fn uri_error(self) -> ConfigDrivenDnsCapabilityError {
        match self {
            Self::Local => ConfigDrivenDnsCapabilityError::NameserverTcpLocalUri,
            Self::Remote => ConfigDrivenDnsCapabilityError::NameserverRemoteTcpUri,
        }
    }

    pub(super) const fn port_field_error(self) -> ConfigDrivenDnsCapabilityError {
        match self {
            Self::Local => ConfigDrivenDnsCapabilityError::NameserverTcpLocalPortField,
            Self::Remote => ConfigDrivenDnsCapabilityError::NameserverRemoteTcpPortField,
        }
    }
}

pub(super) fn prepare_tcp_address(
    value: &str,
    configured_port: u16,
    kind: PreparedTcpKind,
) -> Result<(PreparedServerAddress, PreparedDnsTransport), ConfigDrivenDnsCapabilityError> {
    if configured_port != 0 {
        return Err(kind.port_field_error());
    }
    let (scheme, authority) = value.split_once("://").ok_or_else(|| kind.uri_error())?;
    if !scheme.eq_ignore_ascii_case(kind.scheme())
        || authority.is_empty()
        || authority.bytes().any(|byte| {
            byte.is_ascii_whitespace() || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'%')
        })
    {
        return Err(kind.uri_error());
    }

    let address = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']').ok_or_else(|| kind.uri_error())?;
        let address = host.parse::<Ipv6Addr>().map_err(|_| kind.uri_error())?;
        let port = parse_tcp_port_suffix(suffix, kind)?;
        PreparedServerAddress::Literal(SocketAddr::new(IpAddr::V6(address), port))
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, parse_tcp_port(port, kind)?),
            Some(_) => return Err(kind.uri_error()),
            None => (authority, 53),
        };
        if host.is_empty() {
            return Err(kind.uri_error());
        }
        match host.parse::<Ipv4Addr>() {
            Ok(address) => {
                PreparedServerAddress::Literal(SocketAddr::new(IpAddr::V4(address), port))
            }
            Err(_) if matches!(kind, PreparedTcpKind::Remote) => {
                let host = canonical_domain(host).map_err(|_| kind.domain_error())?;
                if host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("fakedns") {
                    return Err(ConfigDrivenDnsCapabilityError::NameserverSpecialTarget);
                }
                PreparedServerAddress::Domain {
                    host: host.into_boxed_str(),
                    port,
                }
            }
            Err(_) => return Err(kind.domain_error()),
        }
    };
    Ok((address, kind.transport()))
}

pub(super) fn parse_tcp_port_suffix(
    suffix: &str,
    kind: PreparedTcpKind,
) -> Result<u16, ConfigDrivenDnsCapabilityError> {
    if suffix.is_empty() {
        return Ok(53);
    }
    let port = suffix.strip_prefix(':').ok_or_else(|| kind.uri_error())?;
    parse_tcp_port(port, kind)
}

pub(super) fn parse_tcp_port(
    port: &str,
    kind: PreparedTcpKind,
) -> Result<u16, ConfigDrivenDnsCapabilityError> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(kind.uri_error());
    }
    let port = port.parse::<u16>().map_err(|_| kind.uri_error())?;
    (port != 0).then_some(port).ok_or_else(|| kind.uri_error())
}

pub(super) fn compile_bootstrap_plans(
    plan: &PreparedDnsPlan,
) -> Result<Vec<Option<PreparedBootstrapPlan>>, ConfigDrivenDnsCapabilityError> {
    let mut total_edges = 0_usize;
    let mut bootstraps = Vec::with_capacity(plan.servers.len());
    for server in plan.servers.iter() {
        let (host, port, doh_domain) = match &server.address {
            PreparedServerAddress::Domain { host, port } => (host.as_ref(), *port, false),
            PreparedServerAddress::DohDomain(endpoint) => (
                endpoint
                    .domain()
                    .ok_or(ConfigDrivenDnsCapabilityError::NameserverDohDomain)?,
                endpoint.port(),
                true,
            ),
            PreparedServerAddress::Literal(_) | PreparedServerAddress::DohLiteral(_) => {
                bootstraps.push(None);
                continue;
            }
        };
        if doh_domain && plan.enable_parallel_query() {
            return Err(ConfigDrivenDnsCapabilityError::NameserverDohDomainParallel);
        }
        if let Some(endpoints) =
            exact_static_bootstrap_endpoints(&plan.hosts, host, plan.global_family_mask, port)?
        {
            bootstraps.push(Some(PreparedBootstrapPlan::Static {
                endpoints: endpoints.into(),
            }));
            continue;
        }

        let candidates = select_server_candidates(plan, host);
        let mut roots = Vec::new();
        let mut saw_dependency = false;
        for index in candidates {
            let Some(candidate_server) = plan.servers.get(index) else {
                continue;
            };
            match &candidate_server.address {
                PreparedServerAddress::Literal(_) | PreparedServerAddress::DohLiteral(_) => {
                    roots.push(index);
                }
                PreparedServerAddress::Domain { .. } | PreparedServerAddress::DohDomain(_)
                    if plan.enable_parallel_query() =>
                {
                    return Err(
                        ConfigDrivenDnsCapabilityError::NameserverBootstrapParallelDependency,
                    );
                }
                PreparedServerAddress::Domain { .. } | PreparedServerAddress::DohDomain(_) => {
                    saw_dependency = true;
                    break;
                }
            }
        }
        if roots.is_empty() {
            return Err(if saw_dependency {
                ConfigDrivenDnsCapabilityError::NameserverBootstrapDependency
            } else {
                ConfigDrivenDnsCapabilityError::NameserverBootstrapSource
            });
        }
        total_edges = total_edges.saturating_add(roots.len());
        if total_edges > MAX_BOOTSTRAP_EDGES {
            return Err(ConfigDrivenDnsCapabilityError::TooManyBootstrapEdges);
        }
        bootstraps.push(Some(PreparedBootstrapPlan::LiteralRoots {
            roots: roots.into(),
        }));
    }
    Ok(bootstraps)
}

pub(super) fn exact_static_bootstrap_endpoints(
    hosts: &[PreparedHost],
    domain: &str,
    mask: FamilyMask,
    port: u16,
) -> Result<Option<Vec<SocketAddr>>, ConfigDrivenDnsCapabilityError> {
    let matches = hosts
        .iter()
        .filter(|mapping| host_rule_matches(mapping, domain))
        .collect::<Vec<_>>();
    if matches.is_empty() {
        return Ok(None);
    }
    let [mapping] = matches.as_slice() else {
        return Err(ConfigDrivenDnsCapabilityError::NameserverBootstrapHosts);
    };
    if mapping.kind != DnsDomainKind::Full || mapping.alias.is_some() || mapping.ips.is_empty() {
        return Err(ConfigDrivenDnsCapabilityError::NameserverBootstrapHosts);
    }
    let mut endpoints = Vec::new();
    for address in mapping.ips.iter().copied() {
        let accepted = match address {
            IpAddr::V4(_) => mask.wants(QueryFamily::Ipv4),
            IpAddr::V6(_) => mask.wants(QueryFamily::Ipv6),
        };
        let endpoint = SocketAddr::new(address, port);
        if accepted && !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    if endpoints.is_empty() {
        return Err(ConfigDrivenDnsCapabilityError::NameserverBootstrapHosts);
    }
    if endpoints.len() > MAX_BOOTSTRAP_ADDRESSES {
        return Err(ConfigDrivenDnsCapabilityError::TooManyBootstrapAddresses);
    }
    Ok(Some(endpoints))
}

pub(super) fn prepare_hosts(
    mappings: &[DnsHostMappingPlan],
) -> Result<Vec<PreparedHost>, ConfigDrivenDnsCapabilityError> {
    if mappings.len() > MAX_HOST_MAPPINGS {
        return Err(ConfigDrivenDnsCapabilityError::TooManyHostMappings);
    }
    let mut total_addresses = 0_usize;
    let mut prepared = Vec::with_capacity(mappings.len());
    for mapping in mappings {
        if mapping.domain().value().len() > MAX_HOST_RULE_BYTES {
            return Err(ConfigDrivenDnsCapabilityError::HostRuleTooLong);
        }
        if mapping.ips().len() > MAX_HOST_ADDRESSES_PER_MAPPING {
            return Err(ConfigDrivenDnsCapabilityError::TooManyHostAddresses);
        }
        total_addresses = total_addresses.saturating_add(mapping.ips().len());
        if total_addresses > MAX_HOST_ADDRESSES_TOTAL {
            return Err(ConfigDrivenDnsCapabilityError::TooManyHostAddresses);
        }
        let alias = mapping
            .proxied_domain()
            .map(|alias| canonical_domain(alias).map(|_| alias.to_lowercase()))
            .transpose()
            .map_err(|_| ConfigDrivenDnsCapabilityError::InvalidHostAlias)?;
        prepared.push(PreparedHost {
            kind: mapping.domain().kind(),
            rule: mapping.domain().value().to_lowercase().into_boxed_str(),
            ips: mapping.ips().to_vec().into_boxed_slice(),
            alias: alias.map(String::into_boxed_str),
        });
    }
    Ok(prepared)
}

