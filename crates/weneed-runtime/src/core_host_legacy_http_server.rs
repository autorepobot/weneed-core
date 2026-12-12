// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure preparation and start transaction for traditional HTTP VLESS listeners.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundListenPlan, StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Resolver};

use super::http_reality::PreparedHttpReality;
use super::{
    CoreVlessServerPrepareError, CoreVlessServerStartError, PreparedVlessServerCore,
    UnscopedServerDialer, VlessServerCoreReport, VlessServerCoreServeFailure,
    VlessServerCoreService, VlessServerEngineKind,
};
use crate::legacy_http_server::{LegacyHttpSecurity, Server};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::{RawAsyncServeFatal, serve_legacy_http};
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::{CoreHostPolicy, PlainVlessServerBuildError, PlainVlessServerRunReport};
use weneed_config_adapter::RealityPlan;
use weneed_reality_server_runtime::RealityServerAlpnProfile;

enum PendingSecurity {
    Plain,
    Tls {
        tls: crate::raw_tls_config::PreparedServerTls,
        reject_unknown_sni: bool,
    },
    Reality(Box<PreparedHttpReality>),
}

fn prepare_security(
    security: &StreamSecurityPlan,
    network: &Arc<ServerNetwork>,
) -> Result<PendingSecurity, CoreVlessServerPrepareError> {
    match security {
        StreamSecurityPlan::None => Ok(PendingSecurity::Plain),
        StreamSecurityPlan::Tls(tls) => {
            let plan = tls.raw_server().ok_or(CoreVlessServerPrepareError::Plain(
                "legacy HTTP TLS requires a static TLS server certificate",
            ))?;
            let prepared = crate::raw_tls_config::prepared_server_with_admission(plan)
                .map_err(CoreVlessServerPrepareError::TlsConfig)?;
            Ok(PendingSecurity::Tls {
                tls: prepared,
                reject_unknown_sni: plan.reject_unknown_sni(),
            })
        }
        StreamSecurityPlan::Reality(RealityPlan::Server(reality)) => Ok(PendingSecurity::Reality(
            Box::new(PreparedHttpReality::new_with_alpn(
                reality,
                network,
                RealityServerAlpnProfile::None,
            )?),
        )),
        StreamSecurityPlan::Reality(RealityPlan::Client(_)) => {
            Err(CoreVlessServerPrepareError::Reality(
                "legacy HTTP inbound requires server REALITY settings",
            ))
        }
    }
}

fn bind_security(
    security: PendingSecurity,
    local_addr: SocketAddr,
    network: &Arc<ServerNetwork>,
    parent: &CancellationToken,
) -> Result<(TcpListener, LegacyHttpSecurity), CoreVlessServerStartError> {
    match security {
        PendingSecurity::Plain => Ok((
            TcpListener::bind(local_addr).map_err(CoreVlessServerStartError::LegacyHttpBind)?,
            LegacyHttpSecurity::Plain,
        )),
        PendingSecurity::Tls {
            tls,
            reject_unknown_sni,
        } => Ok((
            TcpListener::bind(local_addr).map_err(CoreVlessServerStartError::LegacyHttpBind)?,
            LegacyHttpSecurity::Tls {
                tls,
                reject_unknown_sni,
            },
        )),
        PendingSecurity::Reality(reality) => {
            let (listener, runtime, target_endpoint) =
                reality.bind(local_addr, network, parent)?;
            Ok((
                listener,
                LegacyHttpSecurity::Reality {
                    runtime,
                    network: Arc::clone(network),
                    target_endpoint,
                },
            ))
        }
    }
}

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
        "legacy HTTP stream plan required",
    ))?;
    if stream.address().is_some() || stream.port().is_some() {
        return Err(CoreVlessServerPrepareError::Plain(
            "legacy HTTP stream address/port override unsupported",
        ));
    }
    let ip = match inbound.listen() {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let [port] = inbound.ports() else {
        return Err(CoreVlessServerPrepareError::Plain(
            "legacy HTTP requires one listener port",
        ));
    };
    if port.from() == 0 || port.from() != port.to() {
        return Err(CoreVlessServerPrepareError::Plain(
            "legacy HTTP requires one nonzero listener port",
        ));
    }
    let local_addr = SocketAddr::new(ip, port.from());
    let http_plan = stream
        .legacy_http()
        .ok_or(CoreVlessServerPrepareError::Plain(
            "legacy HTTP settings required",
        ))?
        .clone();
    let security = prepare_security(stream.security(), &network)?;
    let (resource_budgets, inbound_budget) = network.inbound_listener_budgets();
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
    let drain = policy.listener().shutdown_timeout();
    let access_control = inbound.access_control().cloned();
    let trusted_proxies = stream.trusted_proxies().cloned();
    Ok(PreparedVlessServerCore {
        listener: super::VlessListenerAddr::Tcp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let (listener, security) = bind_security(security, local_addr, &network, &parent)?;
            let server = Server::new(http_plan, security, limits, drain)
                .with_trusted_proxies(trusted_proxies);
            start(
                LegacyHttpStart {
                    listener,
                    service,
                    server,
                    limits,
                    drain,
                    access_control,
                    resource_budgets,
                    inbound_budget,
                },
                &parent,
            )
        }),
    })
}

struct LegacyHttpStart<R, S> {
    listener: TcpListener,
    service: Arc<VlessTcpService<R, UnscopedServerDialer, S>>,
    server: Server,
    limits: PlainVlessServerPolicy,
    drain: Duration,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    inbound_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
}

fn start<R, S>(
    args: LegacyHttpStart<R, S>,
    parent: &CancellationToken,
) -> Result<VlessServerCoreService, CoreVlessServerStartError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let LegacyHttpStart {
        listener,
        service,
        server,
        limits,
        drain,
        access_control,
        resource_budgets,
        inbound_budget,
    } = args;
    if parent.is_cancelled() {
        return Err(CoreVlessServerStartError::Cancelled);
    }
    let addr = listener
        .local_addr()
        .map_err(CoreVlessServerStartError::LocalAddress)?;
    let observer = RawServerAsyncObserver::new(
        limits.max_active_connections(),
        limits.max_pending_handshakes(),
    );
    let serving = observer.clone();
    VlessServerCoreService::spawn_async(
        VlessServerEngineKind::LegacyHttp,
        addr,
        parent,
        observer,
        move |cancel| {
            let listener = crate::tcp_inbound::TcpInboundListener::new(listener, access_control)
                .with_budgets(resource_budgets, inbound_budget);
            let result =
                serve_legacy_http(listener, service, server, limits, drain, cancel, &serving);
            let report = VlessServerCoreReport::LegacyHttp(
                PlainVlessServerRunReport::from_async_observer(&serving),
            );
            let (kind, source) = match result {
                Ok(()) => return Ok(report),
                Err(RawAsyncServeFatal::Listener(error)) => ("legacy-http-listener", error),
                Err(RawAsyncServeFatal::WorkerSpawn(error)) => ("legacy-http-worker", error),
            };
            Err(VlessServerCoreServeFailure {
                report: Box::new(report),
                kind,
                source: Box::new(source),
            })
        },
    )
}
