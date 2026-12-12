// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundListenPlan, RealityPlan, StreamSecurityPlan,
};
use weneed_reality_server_runtime::RealityServerAlpnProfile;
use weneed_routing_core::{AddressSelector, Resolver};

use super::{
    CoreVlessServerPrepareError, CoreVlessServerStartError, PreparedVlessServerCore,
    UnscopedServerDialer, VlessServerCoreReport, VlessServerCoreServeFailure,
    VlessServerCoreService, VlessServerEngineKind,
};
use crate::http_upgrade_server::HttpUpgradeSecurity;
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::{RawAsyncServeFatal, serve_http_upgrade_async};
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::{CoreHostPolicy, PlainVlessServerBuildError, PlainVlessServerRunReport};

enum PendingSecurity {
    Plain,
    Tls(Arc<rustls::ServerConfig>),
    Reality(Box<super::http_reality::PreparedHttpReality>),
}

#[allow(
    clippy::too_many_lines,
    reason = "The validated plan is captured by the listener's single start transaction"
)]
pub(super) fn prepare<R, S>(
    config: &CoreConfigPlan,
    inbound: &InboundHandlerPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let stream = inbound.stream().ok_or(CoreVlessServerPrepareError::Plain(
        "HTTPUpgrade stream plan required",
    ))?;
    if stream.address().is_some() || stream.port().is_some() {
        return Err(CoreVlessServerPrepareError::Plain(
            "HTTPUpgrade stream address/port overrides are unsupported",
        ));
    }
    let port = match inbound.ports() {
        [port] if port.from() != 0 && port.from() == port.to() => port.from(),
        _ => {
            return Err(CoreVlessServerPrepareError::Plain(
                "HTTPUpgrade requires one nonzero listener port",
            ));
        }
    };
    let ip = match inbound.listen() {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let local_addr = SocketAddr::new(ip, port);
    let security = match stream.security() {
        StreamSecurityPlan::None => PendingSecurity::Plain,
        StreamSecurityPlan::Tls(plan) => {
            let plan = plan.raw_server().ok_or(CoreVlessServerPrepareError::Plain(
                "HTTPUpgrade requires a static TLS server plan",
            ))?;
            PendingSecurity::Tls(
                crate::raw_tls_config::prepared_server(plan)
                    .map_err(CoreVlessServerPrepareError::TlsConfig)?,
            )
        }
        StreamSecurityPlan::Reality(RealityPlan::Server(reality)) => PendingSecurity::Reality(
            Box::new(super::http_reality::PreparedHttpReality::new_with_alpn(
                reality,
                &network,
                RealityServerAlpnProfile::None,
            )?),
        ),
        StreamSecurityPlan::Reality(RealityPlan::Client(_)) => {
            return Err(CoreVlessServerPrepareError::Reality(
                "HTTPUpgrade inbound requires server REALITY settings",
            ));
        }
    };
    let (resource_budgets, inbound_budget) = network.inbound_listener_budgets();
    let plan = Arc::new(
        stream
            .http_upgrade()
            .ok_or(CoreVlessServerPrepareError::Plain(
                "HTTPUpgrade settings required",
            ))?
            .clone(),
    );
    let service = Arc::new(
        VlessTcpService::from_plans_with_network(
            inbound,
            config.outbounds(),
            config.routing(),
            resolver,
            UnscopedServerDialer,
            selector,
            Some(Arc::clone(&network)),
        )
        .map_err(|error| {
            CoreVlessServerPrepareError::Plain(
                PlainVlessServerBuildError::Service(error).describe(),
            )
        })?,
    );
    let limits = PlainVlessServerPolicy::new(
        policy.listener().max_active_sessions(),
        policy.listener().max_pending_handshakes(),
        policy.connect_poll_interval(),
    )
    .and_then(|limits| {
        limits.with_handshake_timeout(policy.listener().session().establishment_timeout())
    })
    .map_err(CoreVlessServerPrepareError::PlainPolicy)?;
    let observer = RawServerAsyncObserver::new(
        limits.max_active_connections(),
        limits.max_pending_handshakes(),
    );
    let drain_budget = policy.listener().shutdown_timeout();
    let access_control = inbound.access_control().cloned();
    let trusted_proxies = stream.trusted_proxies().cloned();
    Ok(PreparedVlessServerCore {
        listener: super::VlessListenerAddr::Tcp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let (listener, hu_security) = match security {
                PendingSecurity::Plain => (
                    TcpListener::bind(local_addr)
                        .map_err(CoreVlessServerStartError::HttpUpgradeBind)?,
                    HttpUpgradeSecurity::Plain,
                ),
                PendingSecurity::Tls(tls) => (
                    TcpListener::bind(local_addr)
                        .map_err(CoreVlessServerStartError::HttpUpgradeBind)?,
                    HttpUpgradeSecurity::Tls(tls),
                ),
                PendingSecurity::Reality(reality) => {
                    let (listener, runtime, target_endpoint) =
                        reality.bind(local_addr, &network, &parent)?;
                    (
                        listener,
                        HttpUpgradeSecurity::Reality {
                            runtime,
                            network: Arc::clone(&network),
                            target_endpoint,
                        },
                    )
                }
            };
            let addr = listener
                .local_addr()
                .map_err(CoreVlessServerStartError::LocalAddress)?;
            let serving = observer.clone();
            VlessServerCoreService::spawn_async(
                VlessServerEngineKind::HttpUpgrade,
                addr,
                &parent,
                observer,
                move |cancel| {
                    let listener =
                        crate::tcp_inbound::TcpInboundListener::new(listener, access_control)
                            .with_budgets(resource_budgets, inbound_budget);
                    let result = serve_http_upgrade_async(
                        listener,
                        service,
                        hu_security,
                        plan,
                        trusted_proxies,
                        limits,
                        drain_budget,
                        cancel,
                        &serving,
                    );
                    let report = VlessServerCoreReport::HttpUpgrade(
                        PlainVlessServerRunReport::from_async_observer(&serving),
                    );
                    match result {
                        Ok(()) => Ok(report),
                        Err(error) => {
                            let (kind, source) = match error {
                                RawAsyncServeFatal::Listener(error) => {
                                    ("httpupgrade-listener", error)
                                }
                                RawAsyncServeFatal::WorkerSpawn(error) => {
                                    ("httpupgrade-worker", error)
                                }
                            };
                            Err(VlessServerCoreServeFailure {
                                report: Box::new(report),
                                kind,
                                source: Box::new(source),
                            })
                        }
                    }
                },
            )
        }),
    })
}
