// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! WS is a carrier of the existing authenticated VLESS session, never a
//! bypass to the socket. One session task owns every layer and its permits.

use std::net::TcpStream;
use std::sync::Arc;

use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncRead, AsyncWrite};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_establish::read_and_accept;
use crate::raw_server_async_observe::ObservedAsyncIo;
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
use crate::ws_transport::{TlsClosureSnapshot, WsOptions, server_upgrade};
use weneed_reality_server_runtime::{DeadlineError, RealityServerRuntime, RuntimeError};

#[derive(Clone)]
pub enum WsSecurity {
    Plain,
    Tls(Arc<ServerConfig>),
    Reality {
        runtime: Arc<RealityServerRuntime>,
        network: Arc<ServerNetwork>,
        target_endpoint: RealityAsyncTargetEndpoint,
    },
}

impl WsSecurity {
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

trait Carrier: AsyncRead + AsyncWrite + Send + Unpin {
    fn tls_closure_snapshot(&self) -> Option<TlsClosureSnapshot>;
}

impl Carrier for ObservedAsyncIo {
    fn tls_closure_snapshot(&self) -> Option<TlsClosureSnapshot> {
        None
    }
}

impl Carrier for RustlsAsyncStream<ServerConnection, ObservedAsyncIo> {
    fn tls_closure_snapshot(&self) -> Option<TlsClosureSnapshot> {
        Some(self.closure_snapshot())
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Public session entrypoint transfers prepared owners once and owns the ordered handshake"
)]
pub async fn run_ws_session<R, D, S>(
    socket: tokio::net::TcpStream,
    service: Arc<VlessTcpService<R, D, S>>,
    security: WsSecurity,
    options: WsOptions,
    policy: PlainVlessServerPolicy,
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
        .and_then(|v| accepted_at.checked_add(v))
    else {
        observer.handshake_failure("WS requires a finite establishment budget".to_owned());
        return;
    };
    let conn_local_addr = socket.local_addr().ok();
    let carrier: Box<dyn Carrier> = match security {
        WsSecurity::Plain => Box::new(ObservedAsyncIo::client(socket, &observer)),
        WsSecurity::Tls(config) => {
            let local_addr = socket.local_addr().ok();
            let local_ip = local_addr.map(|a| a.ip());
            let peer_ip = peer.map(|a| a.ip());
            let (socket, _boundary) = ObservedAsyncIo::client_tls(socket, &observer);
            let outcome = match select_establishment(
                crate::tls_bridge::accept_server_tls_for_config_async(
                    socket,
                    &config,
                    peer_ip,
                    local_ip,
                    local_addr,
                ),
                Some(deadline),
                &cancellation,
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    if is_raw_async_cancellation(&error) {
                        observer.handshakes_cancelled();
                        observer.tls_handshakes_cancelled();
                        return;
                    }
                    observer.tls_handshake_failure();
                    observer.handshake_failure(error.to_string());
                    return;
                }
            };
            let tls = match outcome {
                crate::tls_bridge::AcceptServerTlsOutcome::Established(tls) => tls,
                crate::tls_bridge::AcceptServerTlsOutcome::AcmeChallengeServed => return,
            };
            if tls
                .negotiated_server_alpn()
                .is_some_and(|alpn| alpn != b"http/1.1")
            {
                observer.tls_handshake_failure();
                observer.handshake_failure("WSS requires HTTP/1.1 or empty ALPN".to_owned());
                return;
            }
            observer.tls_handshake_completed();
            observer.record_alpn(tls.negotiated_server_alpn());
            Box::new(tls)
        }
        WsSecurity::Reality {
            runtime,
            network,
            target_endpoint,
        } => {
            let (Some(cpu), Some(reality)) = (cpu, reality) else {
                observer.handshake_failure("WS REALITY owner missing".to_owned());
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
                    observer.handshake_failure("WS REALITY establishment deadline expired".to_owned());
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
                    let (stream, _, _proof, _boundary) = handoff.into_parts();
                    if stream
                        .negotiated_server_alpn()
                        .is_some_and(|alpn| alpn != b"http/1.1")
                    {
                        observer.tls_handshake_failure();
                        observer
                            .handshake_failure("WSS REALITY requires HTTP/1.1 or empty ALPN".to_owned());
                        return;
                    }
                    observer.tls_handshake_completed();
                    observer.record_alpn(stream.negotiated_server_alpn());
                    Box::new(stream)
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
    let trusted_proxies = options.trusted_proxies.clone();
    let stream = match server_upgrade(carrier, options, deadline, cancellation.clone()).await {
        Ok(stream) => stream.with_carrier_observer(|carrier| carrier.tls_closure_snapshot()),
        Err(error) => {
            if error.get_ref().is_some_and(
                <dyn std::error::Error + Send + Sync>::is::<crate::ws_transport::WsCancelled>,
            ) {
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
                stream.xff_headers().iter().map(String::as_bytes),
                None,
            )
            .verified_client()
    });
    let (stream, maintenance) = crate::ws_transport::shared_with_maintenance(stream);
    let close_budget = maintenance.close_budget();
    let serve = async {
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
                Some(&close_budget),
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
        let parsed = match read_and_accept(stream, &service, Some(deadline), &cancellation).await {
            Ok(parsed) => parsed,
            Err(error) => {
                classify_accept_error(&error, &observer);
                return;
            }
        };
        let Some((stream, target)) = dispatch_respond_tail(
            parsed.accepted,
            "WS without Encryption requires empty flow",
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
        permits.release_handshake();
        observer.sessions_started();
        let revoke = target.permit().revocation_watch();
        let target = ObservedAsyncIo::target(target, &observer);
        let client_preferred_write_chunk = stream.preferred_write_chunk();
        let (mut client_reader, mut client_writer) = tokio::io::split(stream);
        let (mut target_reader, mut target_writer) = tokio::io::split(target);
        let result = crate::raw_server_async_relay::relay_with_revocation(
            revoke,
            crate::raw_server_async_relay::relay_ws_directions_aligned(
                &mut client_reader,
                &mut client_writer,
                &mut target_reader,
                &mut target_writer,
                &parsed.uplink_prefix,
                &cancellation,
                &observer,
                &close_budget,
                client_preferred_write_chunk,
            ),
        )
        .await;
        record_relay_result(result, &observer);
    };
    tokio::pin!(serve, maintenance);
    tokio::select! {
        biased;
        () = &mut serve => {},
        () = &mut maintenance => observer.relay_failure("WS maintenance unexpectedly completed".to_owned()),
    }
    // The original session task retains the observed physical carrier until
    // this bounded join, independently of the already-recorded business end.
    let retirement = maintenance.as_mut().get_mut().join_retirement().await;
    observer.record_ws_retirement(retirement);
}
