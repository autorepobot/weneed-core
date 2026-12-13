// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Standalone REALITY/H2 peer for lifecycle, interop and failure-injection tests.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[cfg(test)]
use weneed_config_adapter::RealityTargetPlan;
use weneed_config_adapter::{
    CoreConfigPlan, DomainStrategyPlan, InboundHandlerPlan, InboundListenPlan, OutboundHandlerPlan,
    OutboundProtocolPlan, RealityPlan, RealityServerPlan, RoutingDomainStrategy, RoutingNetwork,
    StreamNetwork, StreamSecurityPlan, XhttpPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, DialError, Dialer, DomainName, ResolveError, ResolveQuery,
    Resolver,
};

#[cfg(test)]
use crate::config_driven_dns::{
    ConfiguredDnsResolver, ConfiguredRealityTargetError, ConfiguredTcpDialer,
    spawn_configured_network,
};
use crate::config_driven_dns::{
    ConfiguredNetworkOwner, ConfiguredNetworkOwnerFailure, ConfiguredNetworkReport,
    PreparedDnsPlan, prepare_dns_plan_with_remote,
};
use crate::reality_server::validate_resolved_target;
#[cfg(test)]
use crate::{XhttpH2ConnectionError, XhttpH2ConnectionReport};
use crate::{
    RealityServer, RealityServerExecutionLimits, RealityServerRunReport, RealityServerServeError,
    VlessInboundRuntime, VlessTcpService, XhttpH2ConnectionService,
};

mod endpoint;
pub use endpoint::{
    RealityXhttpH2ConnectionError, RealityXhttpH2Endpoint, RealityXhttpH2EndpointBuildError,
    RealityXhttpH2EndpointPolicy, RealityXhttpH2EndpointReport,
};

mod errors_and_reports;
mod network_factory;

pub use errors_and_reports::{
    ConfigDrivenEndpointBuildFailure, ConfigDrivenH2ParentFailure, ConfigDrivenH2RunReport,
    ConfigDrivenNetworkContractError, ConfigDrivenRealityH2BuildError,
    ConfigDrivenRealityH2CapabilityError, ConfigDrivenRealityH2RunReport,
    ConfigDrivenRealityH2ShutdownError,
};
#[cfg(test)]
use network_factory::configured_target_resolution_failure;
pub use network_factory::{
    ConfigDrivenDnsNetworkFactory, ConfigDrivenNetworkBuildContext,
    ConfigDrivenNetworkBuildFailure, ConfigDrivenNetworkBuildResult,
    ConfigDrivenNetworkDependencies, ConfigDrivenNetworkFactory, ConfigDrivenResolver,
    ConfigDrivenTargetResolutionFailure, ConfigDrivenTcpDialer,
};

const MAX_INBOUND_TAG_BYTES: usize = 256;

/// Local resource policy for the REALITY H2 endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigDrivenRealityH2Policy {
    server: RealityServerExecutionLimits,
    endpoint: RealityXhttpH2EndpointPolicy,
}

impl ConfigDrivenRealityH2Policy {
    #[must_use]
    pub const fn new(
        server: RealityServerExecutionLimits,
        endpoint: RealityXhttpH2EndpointPolicy,
    ) -> Self {
        Self { server, endpoint }
    }

    #[must_use]
    pub const fn server(self) -> RealityServerExecutionLimits {
        self.server
    }

    #[must_use]
    pub const fn endpoint(self) -> RealityXhttpH2EndpointPolicy {
        self.endpoint
    }
}

/// Cloneable stop-admission handle. Logical endpoint cancellation happens only
/// after the physical server has drained and joined all connection workers.
#[derive(Clone)]
pub struct ConfigDrivenRealityH2Control {
    physical: CancellationToken,
    network: Weak<dyn NetworkShutdown>,
}

impl ConfigDrivenRealityH2Control {
    pub fn cancel(&self) {
        self.physical.cancel();
        if let Some(network) = self.network.upgrade() {
            network.cancel();
        }
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.physical.is_cancelled()
    }
}

impl fmt::Debug for ConfigDrivenRealityH2Control {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfigDrivenRealityH2Control")
            .field("cancelled", &self.physical.is_cancelled())
            .finish_non_exhaustive()
    }
}

/// Running exact-one VLESS/Reality/XHTTP-H2 endpoint assembled from a typed plan.
pub struct ConfigDrivenRealityH2Runtime {
    inbound_tag: Box<str>,
    local_addr: SocketAddr,
    public_key: [u8; 32],
    mldsa65_verify_key: Option<Box<[u8]>>,
    physical: CancellationToken,
    endpoint_cancellation: CancellationToken,
    network: Arc<dyn NetworkShutdown>,
    h2: Arc<Mutex<ConfigDrivenH2RunReport>>,
    supervisor: Option<JoinHandle<SupervisorResult>>,
    endpoint: Option<RealityXhttpH2Endpoint>,
}

impl ConfigDrivenRealityH2Runtime {
    pub fn h2_packet_backpressure_snapshot(&self) -> Option<crate::H2PacketBackpressureSnapshot> {
        self.endpoint
            .as_ref()
            .map(RealityXhttpH2Endpoint::h2_packet_backpressure_snapshot)
    }

    /// Validates the full typed plan, constructs dependencies and endpoint, then
    /// binds and supervises exactly one public listener transactionally.
    ///
    /// # Errors
    ///
    /// Returns a typed pre-bind capability, dependency, service, endpoint,
    /// listener, or supervisor failure. Any started endpoint is synchronously
    /// cancelled and joined before the error is returned.
    pub fn spawn<F: ConfigDrivenNetworkFactory>(
        plan: CoreConfigPlan,
        factory: F,
        policy: ConfigDrivenRealityH2Policy,
    ) -> Result<Self, ConfigDrivenRealityH2BuildError> {
        Self::spawn_with(
            plan,
            factory,
            policy,
            &SystemEndpointStarter,
            &SystemSupervisorSpawner,
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "keeps the transactional startup order linear and auditable"
    )]
    fn spawn_with<F, ES, SS>(
        plan: CoreConfigPlan,
        factory: F,
        policy: ConfigDrivenRealityH2Policy,
        endpoint_starter: &ES,
        supervisor_spawner: &SS,
    ) -> Result<Self, ConfigDrivenRealityH2BuildError>
    where
        F: ConfigDrivenNetworkFactory,
        ES: EndpointStarter<F::Resolver, F::Dialer, F::Selector>,
        SS: SupervisorSpawner,
    {
        let executable = ExecutablePlan::validate(&plan)?;
        let dependencies = factory
            .build_configured(ConfigDrivenNetworkBuildContext::new(
                executable.reality.target(),
                &executable.prepared_dns,
            ))
            .map_err(ConfigDrivenRealityH2BuildError::NetworkDependencies)?;
        let ConfigDrivenNetworkDependencies {
            resolved_reality_target,
            resolver,
            dialer,
            selector,
            configured_owner,
        } = dependencies;
        let resolver = Arc::new(resolver);
        let dialer = Arc::new(dialer);
        let network: Arc<dyn NetworkShutdown> = Arc::new(ManagedNetwork {
            resolver: Arc::clone(&resolver),
            dialer: Arc::clone(&dialer),
            configured_owner,
        });
        if let Err(error) = validate_network_contract(
            resolver.as_ref(),
            dialer.as_ref(),
            policy.endpoint().shutdown_timeout(),
        ) {
            let network_owner_rollback_failed = rollback_network(network.as_ref());
            return Err(ConfigDrivenRealityH2BuildError::NetworkContract {
                source: error,
                network_owner_rollback_failed,
            });
        }
        if let Err(source) =
            validate_resolved_target(executable.reality.target(), resolved_reality_target)
        {
            let network_owner_rollback_failed = rollback_network(network.as_ref());
            return Err(ConfigDrivenRealityH2BuildError::Server {
                source,
                endpoint_rollback_failed: false,
                network_owner_rollback_failed,
            });
        }
        let service = match VlessTcpService::from_plans(
            executable.inbound,
            plan.outbounds(),
            plan.routing(),
            SharedConfigResolver(resolver),
            SharedConfigDialer(dialer),
            selector,
        ) {
            Ok(service) => Arc::new(service),
            Err(error) => {
                let network_owner_rollback_failed = rollback_network(network.as_ref());
                return Err(ConfigDrivenRealityH2BuildError::Service {
                    source: error,
                    network_owner_rollback_failed,
                });
            }
        };

        let physical = CancellationToken::new();
        let endpoint_cancellation = CancellationToken::new();
        let endpoint = match endpoint_starter.start(
            executable.xhttp,
            service,
            endpoint_cancellation.clone(),
            policy.endpoint(),
        ) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                endpoint_cancellation.cancel();
                let network_owner_rollback_failed = rollback_network(network.as_ref());
                return Err(ConfigDrivenRealityH2BuildError::Endpoint {
                    source: endpoint_build_failure(&error),
                    network_owner_rollback_failed,
                });
            }
        };

        let listen_address = SocketAddr::new(executable.listen_ip, executable.port);
        let server = match RealityServer::bind(
            executable.reality,
            resolved_reality_target,
            listen_address,
        ) {
            Ok(server) => server,
            Err(source) => {
                let rollback =
                    rollback_endpoint(endpoint, &endpoint_cancellation, network.as_ref());
                return Err(ConfigDrivenRealityH2BuildError::Server {
                    source,
                    endpoint_rollback_failed: rollback.endpoint_failed,
                    network_owner_rollback_failed: rollback.network_owner_failed,
                });
            }
        };
        let local_addr = match server.local_addr() {
            Ok(address) => address,
            Err(source) => {
                drop(server);
                let rollback =
                    rollback_endpoint(endpoint, &endpoint_cancellation, network.as_ref());
                return Err(ConfigDrivenRealityH2BuildError::LocalAddress {
                    source,
                    endpoint_rollback_failed: rollback.endpoint_failed,
                    network_owner_rollback_failed: rollback.network_owner_failed,
                });
            }
        };
        let public_key = server.public_key();
        let mldsa65_verify_key = server.mldsa65_verify_key().map(Box::<[u8]>::from);
        let h2 = Arc::new(Mutex::new(ConfigDrivenH2RunReport::default()));
        let endpoint_handle = endpoint.handle();
        let worker_h2 = Arc::clone(&h2);
        let worker_physical = physical.clone();
        let worker_endpoint = endpoint_cancellation.clone();
        let worker_network = Arc::clone(&network);
        let task: SupervisorTask = Box::new(move || {
            let _cleanup = SupervisorCleanup {
                network: worker_network,
                endpoint: worker_endpoint,
            };
            server.serve_classified(
                policy.server(),
                &worker_physical,
                move |_peer, session, _connection_cancellation| match endpoint_handle.serve(session)
                {
                    Ok(report) => {
                        lock_recover(&worker_h2).complete(&report);
                        Ok(())
                    }
                    Err(error) => {
                        let cancelled = error.is_cancellation();
                        lock_recover(&worker_h2).fail(&error, cancelled);
                        Err(error)
                    }
                },
                RealityXhttpH2ConnectionError::is_cancellation,
            )
        });
        let supervisor = match supervisor_spawner.spawn(task) {
            Ok(supervisor) => supervisor,
            Err(source) => {
                physical.cancel();
                let rollback =
                    rollback_endpoint(endpoint, &endpoint_cancellation, network.as_ref());
                return Err(ConfigDrivenRealityH2BuildError::SupervisorThread {
                    source,
                    endpoint_rollback_failed: rollback.endpoint_failed,
                    network_owner_rollback_failed: rollback.network_owner_failed,
                });
            }
        };

        let inbound_tag = executable.inbound.tag().to_owned().into_boxed_str();
        drop(plan);
        Ok(Self {
            inbound_tag,
            local_addr,
            public_key,
            mldsa65_verify_key,
            physical,
            endpoint_cancellation,
            network,
            h2,
            supervisor: Some(supervisor),
            endpoint: Some(endpoint),
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Returns the configured server ML-DSA-65 verifying key, if enabled.
    #[must_use]
    pub fn mldsa65_verify_key(&self) -> Option<&[u8]> {
        self.mldsa65_verify_key.as_deref()
    }

    #[must_use]
    pub fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    #[must_use]
    pub fn control(&self) -> ConfigDrivenRealityH2Control {
        ConfigDrivenRealityH2Control {
            physical: self.physical.clone(),
            network: Arc::downgrade(&self.network),
        }
    }

    /// Returns whether the physical listener supervisor has exited. Logical
    /// endpoint ownership may still be draining until [`Self::shutdown`].
    #[must_use]
    pub fn is_accept_loop_finished(&self) -> bool {
        self.supervisor.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Executes the strict physical-then-logical shutdown order and returns all
    /// available accounting even when an owner reports a terminal failure.
    ///
    /// # Errors
    ///
    /// Returns an error containing the final aggregate when the server,
    /// supervisor, or persistent endpoint owner reports a terminal failure.
    pub fn shutdown(
        mut self,
    ) -> Result<ConfigDrivenRealityH2RunReport, ConfigDrivenRealityH2ShutdownError> {
        self.stop_and_join()
    }

    fn stop_and_join(
        &mut self,
    ) -> Result<ConfigDrivenRealityH2RunReport, ConfigDrivenRealityH2ShutdownError> {
        self.physical.cancel();
        // Wake bounded lookup/dial work immediately. Endpoint cancellation is
        // intentionally delayed until every physical parent has joined.
        self.network.cancel();
        let mut server_failed = false;
        let mut supervisor_panicked = false;
        let server_report = self
            .supervisor
            .take()
            .and_then(|supervisor| match supervisor.join() {
                Ok(Ok(report)) => Some(report.redact_diagnostics()),
                Ok(Err(error)) => {
                    server_failed = true;
                    Some(error.report().clone().redact_diagnostics())
                }
                Err(_panic) => {
                    supervisor_panicked = true;
                    None
                }
            });

        // The supervisor normally performs these after all physical workers
        // join. Repeating them here makes panic/error teardown idempotent.
        self.network.cancel();
        self.endpoint_cancellation.cancel();
        let mut endpoint_owner_panicked = false;
        let endpoint_report = self
            .endpoint
            .take()
            .and_then(|endpoint| match endpoint.shutdown() {
                Ok(report) => Some(report.redact_diagnostics()),
                Err(_error) => {
                    endpoint_owner_panicked = true;
                    None
                }
            });
        // The configured owner stays alive through logical endpoint shutdown,
        // then joins synchronously. A panic or typed owner failure is reported
        // independently from endpoint-owner failure.
        let (configured_network, network_owner_failed) = finish_network(self.network.as_ref());
        let report = ConfigDrivenRealityH2RunReport {
            inbound_tag: self.inbound_tag.clone(),
            local_addr: self.local_addr,
            server: server_report,
            h2: lock_recover(&self.h2).clone(),
            endpoint: endpoint_report,
            configured_network,
        };
        if !server_failed
            && !endpoint_owner_panicked
            && !supervisor_panicked
            && !network_owner_failed
        {
            Ok(report)
        } else {
            Err(ConfigDrivenRealityH2ShutdownError {
                report: Box::new(report),
                server_failed: server_failed.into(),
                endpoint_owner_panicked: endpoint_owner_panicked.into(),
                supervisor_panicked: supervisor_panicked.into(),
                network_owner_failed: network_owner_failed.into(),
            })
        }
    }
}

impl fmt::Debug for ConfigDrivenRealityH2Runtime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfigDrivenRealityH2Runtime")
            .field("inbound_tag", &"[configured]")
            .field("local_addr", &self.local_addr)
            .field("public_key", &"[public]")
            .field("physical_cancelled", &self.physical.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl Drop for ConfigDrivenRealityH2Runtime {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

struct ExecutablePlan<'a> {
    inbound: &'a InboundHandlerPlan,
    reality: &'a RealityServerPlan,
    xhttp: &'a XhttpPlan,
    listen_ip: IpAddr,
    port: u16,
    prepared_dns: PreparedDnsPlan,
}

impl<'a> ExecutablePlan<'a> {
    fn validate(plan: &'a CoreConfigPlan) -> Result<Self, ConfigDrivenRealityH2CapabilityError> {
        // DNS compilation is pure and owns its result. Complete it before a
        // caller-supplied factory, owner thread, socket, or listener can exist.
        let mut prepared_dns = prepare_dns_plan_with_remote(plan.dns())
            .map_err(ConfigDrivenRealityH2CapabilityError::Dns)?;
        let effective_dns = prepared_dns.is_effective();
        let [inbound] = plan.inbounds() else {
            return Err(ConfigDrivenRealityH2CapabilityError::InboundCount {
                actual: plan.inbounds().len(),
            });
        };
        if inbound.tag().len() > MAX_INBOUND_TAG_BYTES {
            return Err(ConfigDrivenRealityH2CapabilityError::InboundTagTooLong {
                bytes: inbound.tag().len(),
            });
        }
        let InboundListenPlan::Ip(listen_ip) = inbound.listen() else {
            return Err(ConfigDrivenRealityH2CapabilityError::UnsupportedListen);
        };
        let [ports] = inbound.ports() else {
            return Err(ConfigDrivenRealityH2CapabilityError::PortRangeCount {
                actual: inbound.ports().len(),
            });
        };
        if ports.from() != ports.to() {
            return Err(ConfigDrivenRealityH2CapabilityError::PortRange);
        }
        if ports.from() == 0 {
            return Err(ConfigDrivenRealityH2CapabilityError::ZeroPort);
        }
        if inbound.sniffing().is_some_and(|sniffing| {
            sniffing.enabled()
                || !sniffing.destination_override().is_empty()
                || sniffing.metadata_only()
                || sniffing.route_only()
        }) {
            return Err(ConfigDrivenRealityH2CapabilityError::UnsupportedSniffing);
        }
        let vless = inbound
            .vless()
            .ok_or(ConfigDrivenRealityH2CapabilityError::UnsupportedInboundProtocol)?;
        for (user_index, user) in vless.users().iter().enumerate() {
            if user.level() != 0 {
                return Err(ConfigDrivenRealityH2CapabilityError::UnsupportedUserLevel {
                    user_index,
                });
            }
        }
        VlessInboundRuntime::from_plan(vless)
            .map_err(ConfigDrivenRealityH2CapabilityError::Vless)?;

        let stream = inbound
            .stream()
            .ok_or(ConfigDrivenRealityH2CapabilityError::MissingStream)?;
        if stream.address().is_some() {
            return Err(ConfigDrivenRealityH2CapabilityError::StreamAddress);
        }
        if stream.port().is_some() {
            return Err(ConfigDrivenRealityH2CapabilityError::StreamPort);
        }
        if stream.network() != StreamNetwork::Xhttp {
            return Err(ConfigDrivenRealityH2CapabilityError::StreamNetwork);
        }
        let reality = match stream.security() {
            StreamSecurityPlan::None | StreamSecurityPlan::Tls(_) => {
                return Err(ConfigDrivenRealityH2CapabilityError::StreamSecurity);
            }
            StreamSecurityPlan::Reality(RealityPlan::Client(_)) => {
                return Err(ConfigDrivenRealityH2CapabilityError::RealityClientRole);
            }
            StreamSecurityPlan::Reality(RealityPlan::Server(plan)) => plan,
        };
        let xhttp = stream
            .xhttp()
            .ok_or(ConfigDrivenRealityH2CapabilityError::MissingXhttp)?;
        XhttpH2ConnectionService::validate_config(xhttp)
            .map_err(ConfigDrivenRealityH2CapabilityError::Xhttp)?;

        validate_outbounds(plan.outbounds(), effective_dns)?;
        validate_routing(plan, effective_dns)?;
        prepared_dns
            .attach_remote_dispatcher_for_config(plan, &crate::PlatformNetwork::default(), None, None)
            .map_err(ConfigDrivenRealityH2CapabilityError::Dns)?;
        Ok(Self {
            inbound,
            reality,
            xhttp,
            listen_ip: *listen_ip,
            port: ports.from(),
            prepared_dns,
        })
    }
}

fn validate_outbounds(
    outbounds: &[OutboundHandlerPlan],
    effective_dns: bool,
) -> Result<(), ConfigDrivenRealityH2CapabilityError> {
    if outbounds.is_empty() {
        return Err(ConfigDrivenRealityH2CapabilityError::NoOutbounds);
    }
    let mut tags = HashSet::new();
    for (outbound_index, outbound) in outbounds.iter().enumerate() {
        if !outbound.tag().is_empty() && !tags.insert(outbound.tag()) {
            return Err(ConfigDrivenRealityH2CapabilityError::DuplicateOutboundTag {
                outbound_index,
            });
        }
        if outbound.send_through().is_some() {
            return Err(unsupported_outbound(outbound_index, "sendThrough"));
        }
        if outbound.target_strategy() != DomainStrategyPlan::AsIs {
            return Err(unsupported_outbound(outbound_index, "targetStrategy"));
        }
        if outbound.stream().is_some() {
            return Err(unsupported_outbound(outbound_index, "streamSettings"));
        }
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported_outbound(outbound_index, "mux"));
        }
        match outbound.protocol() {
            OutboundProtocolPlan::Vless(_) => {
                return Err(unsupported_outbound(outbound_index, "vless"));
            }
            OutboundProtocolPlan::AnyTls(_) => {
                return Err(unsupported_outbound(outbound_index, "anytls"));
            }
            OutboundProtocolPlan::Hysteria2(_) => {
                return Err(unsupported_outbound(outbound_index, "hysteria2"));
            }
            OutboundProtocolPlan::Tuic(_) => {
                return Err(unsupported_outbound(outbound_index, "tuic"));
            }
            OutboundProtocolPlan::Trojan(_) => {
                return Err(unsupported_outbound(outbound_index, "trojan"));
            }
            OutboundProtocolPlan::Shadowsocks(_) => {
                return Err(unsupported_outbound(outbound_index, "shadowsocks"));
            }
            OutboundProtocolPlan::Vmess(_) => {
                return Err(unsupported_outbound(outbound_index, "vmess"));
            }
            OutboundProtocolPlan::Http(_) => {
                return Err(unsupported_outbound(outbound_index, "http"));
            }
            OutboundProtocolPlan::Socks(_) => {
                return Err(unsupported_outbound(outbound_index, "socks"));
            }
            OutboundProtocolPlan::Freedom(freedom) => {
                if freedom.user_level() != 0 {
                    return Err(unsupported_outbound(outbound_index, "freedom.userLevel"));
                }
                if !effective_dns && freedom.domain_strategy() != DomainStrategyPlan::AsIs {
                    return Err(unsupported_outbound(
                        outbound_index,
                        "freedom.domainStrategy",
                    ));
                }
            }
            OutboundProtocolPlan::Blackhole => {}
            OutboundProtocolPlan::Group(_) => {
                return Err(unsupported_outbound(outbound_index, "group"));
            }
            OutboundProtocolPlan::VlessReverse(_) => {
                return Err(unsupported_outbound(outbound_index, "vlessReverse"));
            }
            OutboundProtocolPlan::Wireguard(_) => {
                return Err(unsupported_outbound(outbound_index, "wireguard"));
            }
        }
    }
    Ok(())
}

const fn unsupported_outbound(
    outbound_index: usize,
    feature: &'static str,
) -> ConfigDrivenRealityH2CapabilityError {
    ConfigDrivenRealityH2CapabilityError::UnsupportedOutbound {
        outbound_index,
        feature,
    }
}

fn validate_routing(
    plan: &CoreConfigPlan,
    effective_dns: bool,
) -> Result<(), ConfigDrivenRealityH2CapabilityError> {
    let Some(routing) = plan.routing() else {
        return Ok(());
    };
    if !effective_dns && routing.strategy() != RoutingDomainStrategy::AsIs {
        return Err(ConfigDrivenRealityH2CapabilityError::UnsupportedRoutingDomainStrategy);
    }
    let tags = plan
        .outbounds()
        .iter()
        .map(OutboundHandlerPlan::tag)
        .collect::<HashSet<_>>();
    for (rule_index, rule) in routing.rules().iter().enumerate() {
        if rule.networks().contains(&RoutingNetwork::Udp) {
            return Err(ConfigDrivenRealityH2CapabilityError::UdpRoutingRule { rule_index });
        }
        if !tags.contains(rule.outbound_tag()) {
            return Err(
                ConfigDrivenRealityH2CapabilityError::UnknownRoutingOutbound { rule_index },
            );
        }
    }
    Ok(())
}

#[derive(Clone)]
struct SharedConfigResolver<R>(Arc<R>);

impl<R: ConfigDrivenResolver> Resolver for SharedConfigResolver<R> {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup(domain, query)
    }

    fn lookup_with_options(
        &self,
        resolver: Option<weneed_routing_core::DnsResolverId>,
        domain: &DomainName,
        query: ResolveQuery,
        options: weneed_routing_core::DnsQueryOptions,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_with_options(resolver, domain, query, options)
    }
}

#[derive(Clone)]
struct SharedConfigDialer<D>(Arc<D>);

impl<D: ConfigDrivenTcpDialer> Dialer for SharedConfigDialer<D> {
    type Connection = TcpStream;

    fn dial(&self, target: &Destination) -> Result<Self::Connection, DialError> {
        self.0.dial(target)
    }
}

trait NetworkShutdown: Send + Sync {
    fn cancel(&self);

    fn finish(&self) -> Result<Option<ConfiguredNetworkReport>, ConfiguredNetworkOwnerFailure> {
        Ok(None)
    }
}

struct SupervisorCleanup {
    network: Arc<dyn NetworkShutdown>,
    endpoint: CancellationToken,
}

impl Drop for SupervisorCleanup {
    fn drop(&mut self) {
        // On normal return the server has joined every physical worker. During
        // unwind its worker-set guard does the same before this outer guard
        // cancels network operations and the persistent application endpoint.
        self.network.cancel();
        self.endpoint.cancel();
    }
}

struct ManagedNetwork<R, D> {
    resolver: Arc<R>,
    dialer: Arc<D>,
    configured_owner: Option<ConfiguredNetworkOwner>,
}

impl<R: ConfigDrivenResolver, D: ConfigDrivenTcpDialer> NetworkShutdown for ManagedNetwork<R, D> {
    fn cancel(&self) {
        self.dialer.cancel();
        self.resolver.cancel();
        if let Some(owner) = &self.configured_owner {
            owner.cancel();
        }
    }

    fn finish(&self) -> Result<Option<ConfiguredNetworkReport>, ConfiguredNetworkOwnerFailure> {
        self.configured_owner
            .as_ref()
            .map(ConfiguredNetworkOwner::finish)
            .transpose()
    }
}

type SupervisorResult = Result<RealityServerRunReport, RealityServerServeError>;
type SupervisorTask = Box<dyn FnOnce() -> SupervisorResult + Send + 'static>;

trait SupervisorSpawner {
    fn spawn(&self, task: SupervisorTask) -> io::Result<JoinHandle<SupervisorResult>>;
}

struct SystemSupervisorSpawner;

impl SupervisorSpawner for SystemSupervisorSpawner {
    fn spawn(&self, task: SupervisorTask) -> io::Result<JoinHandle<SupervisorResult>> {
        thread::Builder::new()
            .name("weneed-reality-h2-supervisor".to_owned())
            .spawn(task)
    }
}

trait EndpointStarter<R, D, S> {
    fn start(
        &self,
        plan: &XhttpPlan,
        service: Arc<VlessTcpService<SharedConfigResolver<R>, SharedConfigDialer<D>, S>>,
        cancellation: CancellationToken,
        policy: RealityXhttpH2EndpointPolicy,
    ) -> Result<RealityXhttpH2Endpoint, RealityXhttpH2EndpointBuildError>;
}

struct SystemEndpointStarter;

impl<R, D, S> EndpointStarter<R, D, S> for SystemEndpointStarter
where
    R: ConfigDrivenResolver,
    D: ConfigDrivenTcpDialer,
    S: AddressSelector + Send + Sync + 'static,
{
    fn start(
        &self,
        plan: &XhttpPlan,
        service: Arc<VlessTcpService<SharedConfigResolver<R>, SharedConfigDialer<D>, S>>,
        cancellation: CancellationToken,
        policy: RealityXhttpH2EndpointPolicy,
    ) -> Result<RealityXhttpH2Endpoint, RealityXhttpH2EndpointBuildError> {
        RealityXhttpH2Endpoint::spawn(plan, service, cancellation, policy)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct StartupRollback {
    endpoint_failed: bool,
    network_owner_failed: bool,
}

fn rollback_endpoint(
    endpoint: RealityXhttpH2Endpoint,
    cancellation: &CancellationToken,
    network: &dyn NetworkShutdown,
) -> StartupRollback {
    network.cancel();
    cancellation.cancel();
    let endpoint_failed = endpoint.shutdown().is_err();
    let network_owner_failed = finish_network(network).1;
    StartupRollback {
        endpoint_failed,
        network_owner_failed,
    }
}

fn rollback_network(network: &dyn NetworkShutdown) -> bool {
    network.cancel();
    finish_network(network).1
}

fn finish_network(network: &dyn NetworkShutdown) -> (Option<ConfiguredNetworkReport>, bool) {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| network.finish())) {
        Ok(Ok(report)) => (report, false),
        Ok(Err(_)) | Err(_) => (None, true),
    }
}

fn finish_configured_owner(
    owner: &ConfiguredNetworkOwner,
) -> Result<ConfiguredNetworkReport, ConfiguredNetworkOwnerFailure> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| owner.finish())) {
        Ok(result) => result,
        Err(_) => Err(ConfiguredNetworkOwnerFailure::OwnerPanicked),
    }
}

fn endpoint_build_failure(
    error: &RealityXhttpH2EndpointBuildError,
) -> ConfigDrivenEndpointBuildFailure {
    match error {
        RealityXhttpH2EndpointBuildError::OwnerThread(_) => {
            ConfigDrivenEndpointBuildFailure::OwnerThread
        }
        RealityXhttpH2EndpointBuildError::Runtime(_) => ConfigDrivenEndpointBuildFailure::Runtime,
        RealityXhttpH2EndpointBuildError::ConnectionService(_) => {
            ConfigDrivenEndpointBuildFailure::ConnectionService
        }
        RealityXhttpH2EndpointBuildError::StartupChannelClosed => {
            ConfigDrivenEndpointBuildFailure::StartupChannelClosed
        }
        RealityXhttpH2EndpointBuildError::OwnerPanicked(_) => {
            ConfigDrivenEndpointBuildFailure::OwnerPanicked
        }
    }
}

fn validate_network_contract<R, D>(
    resolver: &R,
    dialer: &D,
    maximum: Duration,
) -> Result<(), ConfigDrivenNetworkContractError>
where
    R: ConfigDrivenResolver,
    D: ConfigDrivenTcpDialer,
{
    let resolver_bound = resolver.cancellation_bound();
    if resolver_bound.is_zero() {
        return Err(ConfigDrivenNetworkContractError::ZeroResolverCancellationBound);
    }
    if resolver_bound > maximum {
        return Err(
            ConfigDrivenNetworkContractError::ResolverCancellationBoundExceedsShutdown {
                reported: resolver_bound,
                maximum,
            },
        );
    }
    let dialer_bound = dialer.cancellation_bound();
    if dialer_bound.is_zero() {
        return Err(ConfigDrivenNetworkContractError::ZeroDialerCancellationBound);
    }
    if dialer_bound > maximum {
        return Err(
            ConfigDrivenNetworkContractError::DialerCancellationBoundExceedsShutdown {
                reported: dialer_bound,
                maximum,
            },
        );
    }
    Ok(())
}

fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
