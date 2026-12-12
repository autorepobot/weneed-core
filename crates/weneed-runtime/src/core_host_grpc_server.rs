// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Config-driven gRPC server preparation. Included beneath `core_host_raw_server`
//! so the existing Core service/start transaction stays the sole owner.

use super::http_reality::PreparedHttpReality;
use super::{
    CoreVlessServerPrepareError, CoreVlessServerStartError, PreparedVlessServerCore,
    UnscopedServerDialer, VlessServerCoreReport, VlessServerCoreServeFailure,
    VlessServerCoreService, VlessServerEngineKind,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundListenPlan, RealityPlan, StreamNetwork,
    StreamSecurityPlan,
};
use weneed_routing_core::{AddressSelector, Resolver};

use crate::grpc_server::{
    GrpcServerObserver, GrpcServerOptions, GrpcServerSecurity, serve_grpc_async,
};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::RawAsyncServeFatal;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::{CoreHostPolicy, PlainVlessServerBuildError};

enum PendingSecurity {
    Plain,
    Tls(Arc<rustls::ServerConfig>),
    Reality(Box<PreparedHttpReality>),
}

#[allow(
    clippy::too_many_lines,
    reason = "All listener, transport and security validation precedes the captured start transaction"
)]
pub(super) fn prepare_grpc_server_core<R, S>(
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
        "gRPC stream plan required",
    ))?;
    if stream.network() != StreamNetwork::Grpc {
        return Err(CoreVlessServerPrepareError::Plain(
            "gRPC transport plan required",
        ));
    }
    if stream.address().is_some() || stream.port().is_some() {
        return Err(CoreVlessServerPrepareError::Plain(
            "gRPC stream address/port override unsupported",
        ));
    }
    let plan = stream
        .grpc()
        .ok_or(CoreVlessServerPrepareError::Plain("gRPC settings required"))?;
    let ip = match inbound.listen() {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let [port] = inbound.ports() else {
        return Err(CoreVlessServerPrepareError::Plain(
            "gRPC requires one listener port",
        ));
    };
    if port.from() == 0 || port.from() != port.to() {
        return Err(CoreVlessServerPrepareError::Plain(
            "gRPC requires one nonzero listener port",
        ));
    }
    let local_addr = SocketAddr::new(ip, port.from());
    let security = match stream.security() {
        StreamSecurityPlan::None => PendingSecurity::Plain,
        StreamSecurityPlan::Tls(tls) => {
            let tls = tls.raw_server().ok_or(CoreVlessServerPrepareError::Plain(
                "gRPC static TLS server plan required",
            ))?;
            let prepared = crate::raw_tls_config::prepared_server(tls)
                .map_err(CoreVlessServerPrepareError::TlsConfig)?;
            if prepared
                .alpn_protocols
                .iter()
                .any(|value| value.as_slice() != b"h2")
            {
                return Err(CoreVlessServerPrepareError::Plain(
                    "gRPC TLS ALPN must select h2",
                ));
            }
            let mut cloned = (*prepared).clone();
            cloned.alpn_protocols = vec![b"h2".to_vec()];
            let rebound = Arc::new(cloned);
            crate::raw_tls_config::rebind_acme_server_config(&prepared, &rebound);
            PendingSecurity::Tls(rebound)
        }
        StreamSecurityPlan::Reality(RealityPlan::Server(reality)) => {
            PendingSecurity::Reality(Box::new(PreparedHttpReality::new(reality, &network)?))
        }
        StreamSecurityPlan::Reality(RealityPlan::Client(_)) => {
            return Err(CoreVlessServerPrepareError::Reality(
                "gRPC inbound requires server REALITY settings",
            ));
        }
    };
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
    let options = GrpcServerOptions::from_plan(plan, limits, drain)
        .with_trusted_proxies(stream.trusted_proxies().cloned());
    let observer = RawServerAsyncObserver::new(
        limits.max_active_connections(),
        limits.max_pending_handshakes(),
    );
    let grpc = GrpcServerObserver::default();
    let (resource_budgets, inbound_budget) = network.inbound_listener_budgets();
    let access_control = inbound.access_control().cloned();
    Ok(PreparedVlessServerCore {
        listener: super::VlessListenerAddr::Tcp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let (listener, security) = match security {
                PendingSecurity::Plain => (
                    std::net::TcpListener::bind(local_addr)
                        .map_err(CoreVlessServerStartError::GrpcBind)?,
                    GrpcServerSecurity::Plain,
                ),
                PendingSecurity::Tls(tls) => (
                    std::net::TcpListener::bind(local_addr)
                        .map_err(CoreVlessServerStartError::GrpcBind)?,
                    GrpcServerSecurity::Tls(tls),
                ),
                PendingSecurity::Reality(reality) => {
                    let (listener, runtime, target_endpoint) =
                        reality.bind(local_addr, &network, &parent)?;
                    (
                        listener,
                        GrpcServerSecurity::Reality {
                            runtime,
                            network: Arc::clone(&network),
                            target_endpoint,
                        },
                    )
                }
            };
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let address = listener
                .local_addr()
                .map_err(CoreVlessServerStartError::LocalAddress)?;
            let serving = observer.clone();
            VlessServerCoreService::spawn_async(
                VlessServerEngineKind::Grpc,
                address,
                &parent,
                observer,
                move |stop| {
                    let result = serve_grpc_async(
                        crate::tcp_inbound::TcpInboundListener::new(listener, access_control)
                            .with_budgets(resource_budgets, inbound_budget),
                        service,
                        security,
                        options,
                        limits,
                        drain,
                        stop,
                        &serving,
                        &grpc,
                    );
                    let report = VlessServerCoreReport::Grpc(grpc.report(&serving));
                    match result {
                        Ok(()) => Ok(report),
                        Err(RawAsyncServeFatal::Listener(error)) => {
                            Err(VlessServerCoreServeFailure {
                                report: Box::new(report),
                                kind: "grpc-listener",
                                source: Box::new(error),
                            })
                        }
                        Err(RawAsyncServeFatal::WorkerSpawn(error)) => {
                            Err(VlessServerCoreServeFailure {
                                report: Box::new(report),
                                kind: "grpc-worker",
                                source: Box::new(error),
                            })
                        }
                    }
                },
            )
        }),
    })
}
