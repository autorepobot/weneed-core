// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundListenPlan, OutboundProtocolPlan, StreamSecurityPlan,
};
use weneed_routing_core::{AddressSelector, Resolver};

use super::{
    CoreVlessServerPrepareError as PrepareError, CoreVlessServerStartError,
    PreparedVlessServerCore, UnscopedServerDialer, VlessServerCoreReport,
    VlessServerCoreServeFailure, VlessServerCoreService, VlessServerEngineKind,
};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::RawAsyncServeFatal;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::vless_quic::server;
use crate::{CoreHostPolicy, PlainVlessServerBuildError, PlainVlessServerRunReport};

#[allow(
    clippy::too_many_lines,
    reason = "Preparation and startup form one listener transaction"
)]
pub(super) fn prepare<R, S>(
    config: &CoreConfigPlan,
    inbound: &InboundHandlerPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, PrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let stream = inbound.stream().ok_or(PrepareError::Plain(
        "QUIC transport stream plan required",
    ))?;
    if stream.address().is_some() || stream.port().is_some() {
        return Err(PrepareError::Plain(
            "QUIC transport does not support stream address/port overrides",
        ));
    }
    let address = match inbound.listen() {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let port = match inbound.ports() {
        [port] if port.from() != 0 && port.from() == port.to() => port.from(),
        _ => {
            return Err(PrepareError::Plain(
                "QUIC transport requires one nonzero listener port",
            ));
        }
    };
    let local_addr = SocketAddr::from((address, port));
    let StreamSecurityPlan::Tls(tls) = stream.security() else {
        return Err(PrepareError::Plain("QUIC transport requires TLS"));
    };
    let tls = tls.raw_server().ok_or(PrepareError::Plain(
        "QUIC transport requires a static TLS certificate",
    ))?;
    let tls = crate::raw_tls_config::prepared_server(tls).map_err(PrepareError::TlsConfig)?;
    if config
        .outbounds()
        .iter()
        .any(|outbound| matches!(outbound.protocol(), OutboundProtocolPlan::Freedom(_)))
    {
        network
            .validate_application_udp()
            .map_err(|_| PrepareError::PlatformCoverage)?;
    }
    let service = Arc::new(
        VlessTcpService::from_plans_with_network(
            inbound,
            config.outbounds(),
            config.routing(),
            resolver,
            UnscopedServerDialer,
            selector,
            Some(network),
        )
        .map_err(|error| {
            PrepareError::Plain(PlainVlessServerBuildError::Service(error).describe())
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
    .map_err(PrepareError::PlainPolicy)?;
    let quic_plan = stream
        .quic()
        .ok_or(PrepareError::Plain("QUIC transport settings required"))?;
    let quic = server::Config::new_with_quic_and_limits(
        tls,
        quic_plan,
        limits,
        config.is_native(),
        inbound.access_control().cloned(),
        config.quic(),
        config.quic_limits(),
        config.max_streams_per_connection(),
        crate::connection_budget::current_resource_budgets(),
    )
    .map_err(PrepareError::TlsConfig)?;
    let drain = policy.listener().shutdown_timeout();
    Ok(PreparedVlessServerCore {
        listener: super::VlessListenerAddr::Udp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let listener =
                UdpSocket::bind(local_addr).map_err(CoreVlessServerStartError::QuicBind)?;
            let observer = RawServerAsyncObserver::new(
                limits.max_active_connections(),
                limits.max_pending_handshakes(),
            );
            let serving = observer.clone();
            VlessServerCoreService::spawn_async(
                VlessServerEngineKind::Quic,
                local_addr,
                &parent,
                observer,
                move |cancel| {
                    let snapshot = quic.monitor();
                    let result =
                        server::serve(listener, service, quic, limits, drain, cancel, &serving);
                    let report = VlessServerCoreReport::Quic {
                        sessions: PlainVlessServerRunReport::from_async_observer(&serving),
                        transport: snapshot(),
                    };
                    let (kind, source) = match result {
                        Ok(()) => return Ok(report),
                        Err(RawAsyncServeFatal::Listener(error)) => ("quic-listener", error),
                        Err(RawAsyncServeFatal::WorkerSpawn(error)) => ("quic-worker", error),
                    };
                    Err(VlessServerCoreServeFailure {
                        report: Box::new(report),
                        kind,
                        source: Box::new(source),
                    })
                },
            )
        }),
    })
}
