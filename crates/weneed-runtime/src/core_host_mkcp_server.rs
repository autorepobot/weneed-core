// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundListenPlan, OutboundProtocolPlan,
};
use weneed_routing_core::{AddressSelector, Resolver};

use super::{
    CoreVlessServerPrepareError, CoreVlessServerStartError, PreparedVlessServerCore,
    UnscopedServerDialer, VlessServerCoreReport, VlessServerCoreServeFailure,
    VlessServerCoreService, VlessServerEngineKind,
};
use crate::mkcp::Options;
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::{RawAsyncServeFatal, serve_mkcp_async};
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::{CoreHostPolicy, PlainVlessServerBuildError, PlainVlessServerRunReport};

#[allow(
    clippy::too_many_lines,
    reason = "validate and capture one startup transaction before acquiring a listener"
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
        "mKCP stream plan required",
    ))?;
    if stream.address().is_some() || stream.port().is_some() {
        return Err(CoreVlessServerPrepareError::Plain(
            "mKCP stream address/port override unsupported",
        ));
    }
    let ip = match inbound.listen() {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let port = match inbound.ports() {
        [port] if port.from() != 0 && port.from() == port.to() => port.from(),
        _ => {
            return Err(CoreVlessServerPrepareError::Plain(
                "mKCP requires one nonzero listener port",
            ));
        }
    };
    let local_addr = SocketAddr::new(ip, port);
    let options = Options::from_plan(
        stream
            .mkcp()
            .ok_or(CoreVlessServerPrepareError::Plain("mKCP settings required"))?,
    );
    let tls = match stream.security() {
        weneed_config_adapter::StreamSecurityPlan::None => None,
        weneed_config_adapter::StreamSecurityPlan::Tls(tls_plan) => {
            let raw_tls = tls_plan.raw_server().ok_or(CoreVlessServerPrepareError::Plain(
                "mKCP TLS inbound requires static server TLS certificate",
            ))?;
            let prepared = crate::raw_tls_config::prepared_server_with_admission(raw_tls)
                .map_err(CoreVlessServerPrepareError::TlsConfig)?;
            Some((prepared, raw_tls.reject_unknown_sni()))
        }
        weneed_config_adapter::StreamSecurityPlan::Reality(_) => {
            return Err(CoreVlessServerPrepareError::Plain(
                "mKCP does not support REALITY security",
            ));
        }
    };
    if config
        .outbounds()
        .iter()
        .any(|outbound| matches!(outbound.protocol(), OutboundProtocolPlan::Freedom(_)))
    {
        network
            .validate_application_udp()
            .map_err(|_| CoreVlessServerPrepareError::PlatformCoverage)?;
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
    Ok(PreparedVlessServerCore {
        listener: super::VlessListenerAddr::Udp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let listener =
                UdpSocket::bind(local_addr).map_err(CoreVlessServerStartError::MkcpBind)?;
            let addr = listener
                .local_addr()
                .map_err(CoreVlessServerStartError::LocalAddress)?;
            let observer = RawServerAsyncObserver::new(
                limits.max_active_connections(),
                limits.max_pending_handshakes(),
            );
            let serving = observer.clone();
            let tls = tls.clone();
            VlessServerCoreService::spawn_async(
                VlessServerEngineKind::Mkcp,
                addr,
                &parent,
                observer,
                move |cancel| {
                    let result = serve_mkcp_async(
                        listener,
                        service,
                        options,
                        tls,
                        limits,
                        drain,
                        cancel,
                        &serving,
                        access_control.as_deref(),
                    );
                    let report = VlessServerCoreReport::Mkcp(
                        PlainVlessServerRunReport::from_async_observer(&serving),
                    );
                    if let Err(error) = result {
                        let (kind, source) = match error {
                            RawAsyncServeFatal::Listener(error) => ("mkcp-listener", error),
                            RawAsyncServeFatal::WorkerSpawn(error) => ("mkcp-worker", error),
                        };
                        return Err(VlessServerCoreServeFailure {
                            report: Box::new(report),
                            kind,
                            source: Box::new(source),
                        });
                    }
                    Ok(report)
                },
            )
        }),
    })
}
