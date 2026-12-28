// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncRead, AsyncWrite};
use weneed_config_adapter::HttpUpgradePlan;
use weneed_platform_net::RecordPlaintextBudget;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};
use weneed_vless_wire::Command;

use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_establish::read_and_accept_stream;
use crate::raw_server_async_observe::{
    ObservedAsyncIo, RawServerAsyncObserver, TlsBoundaryObserver,
};
use crate::raw_server_async_relay::relay_directions;
use crate::raw_server_async_session::{
    RawSessionContext, classify_accept_error, dispatch_respond_tail, is_raw_async_cancellation,
    record_relay_result, run_plain_encrypted_session, select_establishment,
};
use weneed_stream_transport::reality_async::RustlsAsyncStream;
use crate::reality_server_async_cpu::RealityCpuHandle;
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, RealityAsyncTargetEndpoint,
    handshake_accepted,
};
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::server_network::ServerNetwork;
use weneed_reality_server_runtime::{DeadlineError, RealityServerRuntime, RuntimeError};

#[derive(Clone)]
pub enum HttpUpgradeSecurity {
    Plain,
    Tls(Arc<ServerConfig>),
    Reality {
        runtime: Arc<RealityServerRuntime>,
        network: Arc<ServerNetwork>,
        target_endpoint: RealityAsyncTargetEndpoint,
    },
}

impl HttpUpgradeSecurity {
    #[must_use]
    pub fn is_reality(&self) -> bool {
        matches!(self, Self::Reality { .. })
    }

    #[must_use]
    pub fn reality_fallback_max_connections(&self) -> Option<u32> {
        match self {
            Self::Reality { runtime, .. } => runtime.fallback_limits().max_connections,
            Self::Plain | Self::Tls(_) => None,
        }
    }
}

trait Carrier: AsyncRead + AsyncWrite + RecordPlaintextBudget + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + RecordPlaintextBudget + Send + Unpin> Carrier for T {}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Public session entrypoint transfers prepared owners once"
)]
pub async fn run<R, D, S>(
    socket: tokio::net::TcpStream,
    service: Arc<VlessTcpService<R, D, S>>,
    security: HttpUpgradeSecurity,
    plan: &HttpUpgradePlan,
    trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    policy: PlainVlessServerPolicy,
    close_budget: Duration,
    context: RawSessionContext,
    cpu: Option<RealityCpuHandle>,
    reality: Option<RealityServerAsyncObserver>,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    if !context.configure_accepted_tcp(&socket, service.listener_tcp_no_delay()) {
        return;
    }
    let conn_local_addr = socket.local_addr().ok();
    let RawSessionContext {
        mut permits,
        accepted_at,
        peer,
        cancellation,
        observer,
        bridge,
    } = context;
    let Some(deadline) = policy
        .handshake_timeout()
        .and_then(|timeout| accepted_at.checked_add(timeout))
    else {
        observer.handshake_failure("HTTPUpgrade requires a finite establishment budget".to_owned());
        return;
    };
    let (carrier, boundary): (Box<dyn Carrier>, _) = match security {
        HttpUpgradeSecurity::Plain => (Box::new(ObservedAsyncIo::client(socket, &observer)), None),
        HttpUpgradeSecurity::Tls(config) => {
            match tls_carrier(socket, config, deadline, &cancellation, &observer).await {
                Ok((stream, boundary)) => (Box::new(stream), Some(boundary)),
                Err(error) => {
                    if is_raw_async_cancellation(&error) {
                        observer.handshakes_cancelled();
                        observer.tls_handshakes_cancelled();
                    } else {
                        observer.tls_handshake_failure();
                        observer.handshake_failure(error.to_string());
                    }
                    return;
                }
            }
        }
        HttpUpgradeSecurity::Reality {
            runtime,
            network,
            target_endpoint,
        } => {
            let (Some(cpu), Some(reality)) = (cpu, reality) else {
                observer.handshake_failure("HTTPUpgrade REALITY owner missing".to_owned());
                return;
            };
            let proxy_endpoints = socket
                .local_addr()
                .ok()
                .map(|local| (peer.or_else(|| socket.peer_addr().ok()), local));
            let hs_context = RealityAsyncHandshakeContext::new(
                runtime,
                network,
                cpu,
                cancellation.clone(),
                observer.clone(),
                reality.buffers(),
            )
            .with_target_endpoint(target_endpoint)
            .with_proxy_endpoints(proxy_endpoints);
            let outcome = tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    observer.handshakes_cancelled();
                    return;
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    observer.handshake_failure("HTTPUpgrade REALITY establishment deadline expired".to_owned());
                    return;
                }
                outcome = handshake_accepted(socket, &[], accepted_at, hs_context) => outcome,
            };
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. })) => {
                    observer.handshakes_cancelled();
                    return;
                }
                Err(error) => {
                    observer.handshake_failure(error.to_string());
                    return;
                }
            };
            match outcome {
                RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
                    let (stream, _, _proof, boundary) = handoff.into_parts();
                    if stream
                        .negotiated_server_alpn()
                        .is_some_and(|alpn| alpn != b"http/1.1")
                    {
                        observer.tls_handshake_failure();
                        observer.handshake_failure(
                            "HTTPUpgrade REALITY requires HTTP/1.1 when ALPN is negotiated"
                                .to_owned(),
                        );
                        return;
                    }
                    observer.tls_handshake_completed();
                    observer.record_alpn(stream.negotiated_server_alpn());
                    (Box::new(stream), Some(boundary))
                }
                RealityAsyncHandshakeOutcome::Fallback(handoff) => {
                    Box::pin(crate::reality_server_async_session::run_observed_fallback_relay(
                        handoff,
                        &reality,
                        || permits.release_handshake(),
                    ))
                    .await;
                    return;
                }
            }
        }
    };
    let (stream, xff_headers) = match select_establishment(
        weneed_stream_transport::http_upgrade::accept_with_xff(carrier, plan),
        Some(deadline),
        &cancellation,
    )
    .await
    {
        Ok(stream) => stream,
        Err(error) => {
            if is_raw_async_cancellation(&error) {
                observer.handshakes_cancelled();
            } else {
                observer.handshake_failure(error.to_string());
            }
            return;
        }
    };
    let resolved_peer = peer.and_then(|addr| {
        let local_addr = conn_local_addr.unwrap_or_else(|| {
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0)
        });
        weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, addr)
            .with_resolved_http_xff(
                trusted_proxies.as_deref(),
                xff_headers.iter().map(String::as_bytes),
                service
                    .log_runtime()
                    .map(|log| (log.as_ref(), service.inbound_tag())),
            )
            .verified_client()
    });
    if let Some(encryption) = service.server_encryption() {
        run_plain_encrypted_session(
            stream,
            encryption,
            &service,
            resolved_peer.into(),
            Some(deadline),
            || permits.release_handshake(),
            &cancellation,
            &observer,
            &bridge,
            #[cfg(feature = "transport-ws")]
            None,
            #[cfg(feature = "transport-grpc")]
            false,
            #[cfg(feature = "transport-grpc")]
            None,
            #[cfg(feature = "transport-grpc")]
            None,
        )
        .await;
        return;
    }
    let parsed = match read_and_accept_stream(stream, &service, Some(deadline), &cancellation, true).await {
        Ok(parsed) => parsed,
        Err(error) => {
            classify_accept_error(&error, &observer);
            return;
        }
    };
    if parsed.accepted.request().command() == Command::Udp {
        crate::vless_server_udp::serve(
            parsed,
            &service,
            crate::vless_server_udp::Session {
                bridge: &bridge,
                cancellation: &cancellation,
                observer: &observer,
                peer: resolved_peer,
                deadline,
                close_budget,
                tls_boundary: boundary.as_ref(),
                peer_close: None,
            },
            || {
                observer.vless_response_flushed();
                permits.release_handshake();
            },
        )
        .await;
        return;
    }
    let Some((stream, target)) = dispatch_respond_tail(
        parsed.accepted,
        "HTTPUpgrade without Encryption requires empty flow",
        &service,
        resolved_peer,
        Some(deadline),
        Some(deadline),
        &cancellation,
        &bridge,
        &observer,
    )
    .await
    else {
        return;
    };
    observer.vless_response_flushed();
    permits.release_handshake();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let target = ObservedAsyncIo::target(target, &observer);
    let (mut client_reader, mut client_writer) = tokio::io::split(stream);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    let result = crate::raw_server_async_relay::relay_with_revocation(
        revoke,
        relay_directions(
            &mut client_reader,
            &mut client_writer,
            &mut target_reader,
            &mut target_writer,
            &parsed.uplink_prefix,
            boundary.as_ref(),
            boundary.as_ref().map(|_| close_budget),
            &cancellation,
            &observer,
        ),
    )
    .await;
    record_relay_result(result, &observer);
}

async fn tls_carrier(
    socket: tokio::net::TcpStream,
    config: Arc<ServerConfig>,
    deadline: Instant,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> io::Result<(
    RustlsAsyncStream<ServerConnection, ObservedAsyncIo>,
    TlsBoundaryObserver,
)> {
    let local_addr = socket.local_addr().ok();
    let local_ip = local_addr.map(|a| a.ip());
    let peer_ip = socket.peer_addr().ok().map(|a| a.ip());
    let (socket, boundary) = ObservedAsyncIo::client_tls(socket, observer);
    let stream = match Box::pin(select_establishment(
        crate::tls_bridge::accept_server_tls_for_config_async(
            socket,
            &config,
            peer_ip,
            local_ip,
            local_addr,
        ),
        Some(deadline),
        cancellation,
    ))
    .await?
    {
        crate::tls_bridge::AcceptServerTlsOutcome::Established(stream) => stream,
        crate::tls_bridge::AcceptServerTlsOutcome::AcmeChallengeServed => {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "ACME tls-alpn-01 challenge completed",
            ));
        }
    };
    if stream
        .negotiated_server_alpn()
        .is_some_and(|alpn| alpn != b"http/1.1")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTPUpgrade requires HTTP/1.1 when ALPN is negotiated",
        ));
    }
    observer.tls_handshake_completed();
    observer.record_alpn(stream.negotiated_server_alpn());
    Ok((stream, boundary))
}

#[cfg(test)]
mod http_upgrade_edge_tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn resolved_xff_rewrites_peer_and_emits_unix_error_log_when_untrusted() {
        let json = r#"{
            "general": {
                "schema": {"major": 1, "minor": 0}
            },
            "inbound": [{
                "tag": "hu-b12",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18080},
                "transport": {
                    "type": "httpupgrade",
                    "settings": {"path": "/hu", "trustedXForwardedFor": ["127.0.0.0/8"]}
                },
                "settings": {
                    "users": [{"uuid": "11111111-1111-1111-1111-111111111111"}]
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let log_rt = crate::LogRuntime::new_prepared(parsed.log());
        let trusted = parsed.inbounds()[0].stream().unwrap().trusted_proxies().unwrap();
        let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18080);
        let proxy_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51234);

        // Positive: trusted proxy XFF rewrites resolved_peer to 203.0.113.7 (used by UDP & TCP).
        let xff = [b"203.0.113.7".as_slice()];
        let ep = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, proxy_peer)
            .with_resolved_http_xff(Some(trusted.as_ref()), xff.into_iter(), Some((log_rt.as_ref(), "hu-b12")));
        assert_eq!(
            ep.verified_client().map(|a| a.ip()),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        );

        // Negative: unverified UnixLocal + trusted_proxies + XFF fails closed (`verified_client == None`)
        // and exercises the `unix_error_log` logger+tag path without panicking.
        let unix_ep = weneed_stream_transport::proxy_protocol::InboundEndpointContext::unix_local(local_addr, false)
            .with_resolved_http_xff(
                Some(trusted.as_ref()),
                [b"203.0.113.7".as_slice()].into_iter(),
                Some((log_rt.as_ref(), "hu-b12")),
            );
        assert_eq!(unix_ep.verified_client(), None);
    }
}
