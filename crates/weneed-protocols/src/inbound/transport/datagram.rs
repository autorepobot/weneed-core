// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A single owner drives each QUIC or mKCP socket, its streams and their admission.

use super::UdpCarrierListenerContext;
use super::session::{Negotiation, StreamRequest};
use crate::inbound::{HandshakeDropGuard, InboundServices, child_session::ChildSession};
use crate::native_socks_transport::NativeFrontendReport;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_config_adapter::NativeLogLevel;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

type Listener = Pin<Box<dyn Future<Output = Terminal> + Send>>;

pub(in crate::inbound) struct Terminal {
    pub result: io::Result<()>,
    #[cfg(feature = "transport-quic")]
    pub quic: Option<crate::QuicTransportSnapshot>,
}

struct Session {
    local_addr: SocketAddr,
    services: Arc<InboundServices>,
    observer: ChildSession,
    endpoint: InboundEndpointContext,
    admitted_at: Instant,
    deadline: Instant,
    cancellation: CancellationToken,
}

impl Session {
    fn request<'a, IO>(
        &'a self,
        io: IO,
        negotiated: Negotiation,
        report: &'a mut AsyncRawSocksSessionReport,
    ) -> StreamRequest<'a, IO> {
        StreamRequest {
            #[cfg(feature = "transport-xhttp")]
            upload_boundary: None,
            io,
            negotiated,
            endpoint: self.endpoint.clone(),
            local_addr: self.local_addr,
            deadline: self.deadline,
            services: &self.services,
            admitted_at: self.admitted_at,
            cancellation: &self.cancellation,
            observer: &self.observer,
            report,
            guard: HandshakeDropGuard::new(&self.observer),
        }
    }

    fn failed(&self, reason: &dyn std::fmt::Display) {
        if !self.cancellation.is_cancelled() {
            self.services.log_runtime.emit_runtime(
                NativeLogLevel::Debug,
                "inbound.stream",
                &format!("UDP carrier stream ended with {reason}"),
            );
        }
    }
}

struct Applications {
    services: Arc<InboundServices>,
    local_addr: SocketAddr,
    timeout: Duration,
}

impl Applications {
    fn session(
        &self,
        peer: SocketAddr,
        observer: ChildSession,
        admitted_at: Instant,
        cancellation: CancellationToken,
    ) -> Option<Session> {
        let Some(deadline) = admitted_at.checked_add(self.timeout) else {
            self.services.log_runtime.emit_runtime(
                NativeLogLevel::Error,
                "inbound.stream",
                "invalid establishment deadline",
            );
            return None;
        };
        Some(Session {
            services: Arc::clone(&self.services),
            local_addr: self.local_addr,
            admitted_at,
            deadline,
            observer,
            cancellation,
            endpoint: InboundEndpointContext::direct_udp_or_detour(self.local_addr, peer),
        })
    }
}

#[cfg(feature = "transport-quic")]
pub(in crate::inbound) fn start_quic(
    socket: UdpSocket,
    context: UdpCarrierListenerContext,
    quic: &super::QuicInbound,
    handler: Arc<dyn super::StreamHandler<crate::vless_quic::Stream>>,
    raw: Option<RawServerAsyncObserver>,
) -> io::Result<Listener> {
    use crate::vless_quic::server;

    let UdpCarrierListenerContext {
        local_addr,
        services,
        listener_budget,
        access_control,
        stop,
        admission_stop,
    } = context;
    let limits = quic.limits;
    let config = server::Config::new_with_prepared_tls_and_limits(
        quic.tls.clone(),
        &quic.quic_plan,
        limits,
        true,
        access_control,
        quic.general_quic,
        services.resource_budgets.quic_limits(),
        services.max_streams_per_connection,
        Some(Arc::clone(&services.resource_budgets)),
    )
    .map_err(io::Error::other)?
    .with_listener_budget(listener_budget);
    let observer = raw.unwrap_or_else(|| {
        RawServerAsyncObserver::new(
            limits.max_active_connections(),
            limits.max_pending_handshakes(),
        )
    });
    let monitor = config.monitor();
    let applications = Applications {
        local_addr,
        timeout: limits
            .handshake_timeout()
            .unwrap_or(services.establishment_timeout),
        services,
    };
    let serve = server::serve_accepted_streams(
        socket,
        config.with_admission_stop(admission_stop),
        limits,
        quic.drain_budget,
        stop,
        observer,
        move |stream, peer, permits, admitted_at, cancellation| {
            let handler = Arc::clone(&handler);
            let observer = ChildSession::with_permits(&applications.services.registry, permits);
            let session = applications.session(peer, observer, admitted_at, cancellation);
            async move {
                let Some(session) = session else {
                    return;
                };
                let mut report = AsyncRawSocksSessionReport::new_report();
                let request = session.request(stream, Negotiation::default(), &mut report);
                if let Err(error) = handler.serve(request).await {
                    session.failed(&error);
                }
            }
        },
    );
    Ok(Box::pin(async move {
        let result = serve.await.map_or(Ok(()), Err);
        Terminal {
            result,
            quic: Some(monitor()),
        }
    }))
}

#[cfg(feature = "transport-mkcp")]
pub(in crate::inbound) fn start_mkcp(
    socket: UdpSocket,
    context: UdpCarrierListenerContext,
    mkcp: &super::MkcpInbound,
    handler: Arc<dyn super::MkcpHandler>,
    security: crate::inbound::InboundSecurity,
    raw: Option<RawServerAsyncObserver>,
) -> io::Result<Listener> {
    let UdpCarrierListenerContext {
        local_addr,
        services,
        listener_budget,
        access_control,
        stop,
        admission_stop,
    } = context;
    let limits = mkcp.limits;
    let applications = Applications {
        local_addr,
        timeout: limits
            .handshake_timeout()
            .unwrap_or(services.establishment_timeout),
        services,
    };
    let budgets = Some((
        Arc::clone(&applications.services.resource_budgets),
        listener_budget,
    ));
    mkcp.options.apply_udp_socket_buffers(&socket);
    socket.set_nonblocking(true)?;
    let socket = tokio::net::UdpSocket::from_std(socket)?;
    let serve = crate::raw_server_async::serve_mkcp_streams_async(
        socket,
        mkcp.options.clone(),
        limits,
        mkcp.drain_budget,
        stop,
        admission_stop,
        access_control,
        budgets,
        move |stream, peer, cancellation, handshake, admitted_at| {
            if let Some(raw) = &raw {
                raw.connection_accepted();
            }
            let handler = Arc::clone(&handler);
            let observer = ChildSession::with_handshake(&applications.services.registry, handshake);
            let session = applications.session(peer, observer, admitted_at, cancellation);
            let security = security.clone();
            async move {
                let Some(session) = session else {
                    return;
                };
                session.serve_mkcp(handler.as_ref(), stream, security).await;
            }
        },
    );
    Ok(Box::pin(async move {
        Terminal {
            result: serve.await,
            #[cfg(feature = "transport-quic")]
            quic: None,
        }
    }))
}

#[cfg(feature = "transport-mkcp")]
impl Session {
    async fn serve_mkcp(
        mut self,
        handler: &dyn super::MkcpHandler,
        stream: crate::mkcp::Stream,
        security: crate::inbound::InboundSecurity,
    ) {
        use crate::inbound::InboundSecurity;
        use crate::raw_server_async_session::select_establishment;
        use crate::tls_bridge::{AcceptServerTlsOutcome, accept_server_tls_async};
        let mut report = AsyncRawSocksSessionReport::new_report();
        let result = match security {
            InboundSecurity::None => {
                let request = self.request(stream, Negotiation::default(), &mut report);
                handler.serve(request).await
            }
            InboundSecurity::Tls {
                tls,
                reject_unknown_sni,
            } => {
                let local = self.endpoint.route_local();
                let endpoint = tls.endpoint();
                let accept = accept_server_tls_async(
                    stream,
                    &endpoint,
                    self.endpoint.verified_client_ip(),
                    Some(local.ip()),
                    Some(local),
                );
                let tls_stream = match Box::pin(select_establishment(
                    accept,
                    Some(self.deadline),
                    &self.cancellation,
                ))
                .await
                {
                    Ok(AcceptServerTlsOutcome::Established(stream)) => stream,
                    Ok(AcceptServerTlsOutcome::AcmeChallengeServed) => return,
                    Err(error) => return self.failed(&error.kind()),
                };
                let Ok(admission) = tls.client_admission(tls_stream.peer_certificates()) else {
                    return self.failed(&"client certificate rejected");
                };
                if reject_unknown_sni
                    && !crate::tls_bridge::sni_or_local_ip_matches_cert(
                        &tls,
                        tls_stream.requested_server_name(),
                        Some(local.ip()),
                    )
                {
                    return self.failed(&"unrecognized TLS server name");
                }
                let (stop, _mtls) = weneed_tls_certs::tls_client_auth::bind_mtls_cancellation(
                    &self.cancellation,
                    &admission,
                );
                self.cancellation = stop;
                let negotiated = Negotiation {
                    tls13: tls_stream.negotiated_protocol_version()
                        == Some(rustls::ProtocolVersion::TLSv1_3),
                    server_name: tls_stream
                        .requested_server_name()
                        .unwrap_or_default()
                        .to_owned(),
                    alpn: tls_stream
                        .negotiated_server_alpn()
                        .map_or_else(String::new, |raw| String::from_utf8_lossy(raw).into_owned()),
                };
                handler
                    .serve_tls(self.request(tls_stream, negotiated, &mut report))
                    .await
            }
            InboundSecurity::Reality(_) => return self.failed(&"unsupported mKCP security"),
        };
        if let Err(error) = result {
            self.failed(&error);
        }
    }
}
