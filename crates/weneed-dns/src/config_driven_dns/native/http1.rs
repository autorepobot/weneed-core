// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_config_adapter::{NativeDnsHttpPlan, NativeDnsHttpsPlan};

use crate::configured_doh::http1::{encode_request, exchange};
use crate::configured_doh::{DohHttpResponse, DohSocketContext};
use crate::tls_stream::DnsTlsStream as RustlsAsyncStream;

use super::https::{PreparedHttp, PreparedTls, parse_response};
use super::*;

#[derive(Clone)]
pub(in crate::config_driven_dns) struct Client {
    http: PreparedHttp,
    tls: Option<PreparedTls>,
}

impl Client {
    pub(super) fn tls_identity(&self) -> Option<[u8; 32]> {
        self.tls.as_ref().map(|tls| tls.identity)
    }

    pub(in crate::config_driven_dns) fn uses_authenticated_tls(&self) -> bool {
        self.tls.as_ref().is_some_and(|tls| tls.authenticated)
    }

    pub(super) fn new_cleartext(
        plan: &NativeDnsHttpPlan,
        index: usize,
        default_user_agent: &str,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        Ok(Self {
            http: PreparedHttp::new(plan, index, true, default_user_agent)?,
            tls: None,
        })
    }

    pub(super) fn new_secure(
        plan: &NativeDnsHttpsPlan,
        index: usize,
        default_user_agent: &str,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        Ok(Self {
            http: PreparedHttp::new(&plan.http, index, false, default_user_agent)?,
            tls: Some(PreparedTls::new(&plan.tls, index)?),
        })
    }

    pub(in crate::config_driven_dns) async fn query(
        &self,
        query: &DnsQuery,
        endpoint: SocketAddr,
        io: &EndpointQueryIo<'_>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let padded = self.http.padding.then(|| query.with_padding());
        let wire = padded.as_ref().unwrap_or(query);
        saturating_increment(&io.counters.configured_tcp_queries);
        let response = Box::pin(self.exchange(&wire.domain, &wire.bytes, endpoint, io)).await;
        let parsed = match response {
            Ok((response, trusted_peer_authed)) => {
                let mut parsed = parse_response(&response.body, response.age, wire, io.deadline)?;
                if (trusted_peer_authed || self.uses_authenticated_tls())
                    && let Some(records) = parsed.records.as_mut()
                {
                    records.authenticated_by_transport();
                }
                Ok(parsed)
            }
            Err(error) => Err(error),
        };
        if parsed.is_err() {
            saturating_increment(&io.counters.configured_tcp_failures);
        }
        parsed
    }

    async fn exchange(
        &self,
        domain: &str,
        message: &[u8],
        endpoint: SocketAddr,
        io: &EndpointQueryIo<'_>,
    ) -> Result<(DohHttpResponse, bool), LookupFailure> {
        let request = encode_request(&self.http.endpoint, &self.http.request, message)
            .map_err(map_doh_failure)?;
        let scope = Some(
            io.resolver_scope
                .unwrap_or_else(|| io.platform.network_authority().resolver_scope()),
        );
        if let Some(tls) = &self.tls {
            let connected = connect_http1_tls(tls, endpoint, scope, io).await?;
            let _reservation = connected.reservation;
            let _in_flight = connected.local_tcp_addr.and_then(|laddr| {
                io.extra
                    .and_then(|e| e.local_ingress.as_ref())
                    .map(|reg| reg.register_in_flight(domain, false, laddr, endpoint))
            });
            let resp = Box::pin(exchange(
                connected.stream,
                &request,
                &self.http.request.method,
                &connected.path,
            ))
            .await
            .map_err(map_doh_failure)?;
            Ok((resp, false))
        } else {
            let dialed = dial_http1_transport(endpoint, scope, io).await?;
            let _reservation = dialed.reservation;
            let _in_flight = dialed.local_tcp_addr.and_then(|laddr| {
                io.extra
                    .and_then(|e| e.local_ingress.as_ref())
                    .map(|reg| reg.register_in_flight(domain, false, laddr, endpoint))
            });
            let resp = Box::pin(exchange(
                dialed.transport,
                &request,
                &self.http.request.method,
                &dialed.path,
            ))
            .await
            .map_err(map_doh_failure)?;
            Ok((resp, dialed.trusted_peer_authed))
        }
    }
}

struct DialedHttp1Transport<'a> {
    transport: DnsTcpTransportStream,
    local_tcp_addr: Option<SocketAddr>,
    reservation: Option<crate::connection_budget::ConnectionPermit>,
    path: DohSocketContext<'a>,
    trusted_peer_authed: bool,
}

struct ConnectedHttp1Tls<'a> {
    reservation: Option<crate::connection_budget::ConnectionPermit>,
    local_tcp_addr: Option<SocketAddr>,
    path: DohSocketContext<'a>,
    stream: RustlsAsyncStream<rustls::ClientConnection, DnsTcpTransportStream>,
}

async fn dial_http1_transport<'a>(
    endpoint: SocketAddr,
    scope: Option<crate::ResolverScope>,
    io: &EndpointQueryIo<'a>,
) -> Result<DialedHttp1Transport<'a>, LookupFailure> {
    let (transport, reservation, path_lease, _unix_gen, trusted_peer_authed) =
        connect_dns_tcp_transport(PlatformNetworkPurpose::DohTcp, endpoint, io, scope).await?;
    let local_tcp_addr = transport.local_tcp_addr();
    let path = DohSocketContext {
        deadline: io.deadline,
        cancellation: io.cancellation.clone(),
        platform: io.platform,
        scope,
        path_lease,
    };
    Ok(DialedHttp1Transport {
        transport,
        local_tcp_addr,
        reservation,
        path,
        trusted_peer_authed,
    })
}

async fn connect_http1_tls<'a>(
    tls: &PreparedTls,
    endpoint: SocketAddr,
    scope: Option<crate::ResolverScope>,
    io: &EndpointQueryIo<'a>,
) -> Result<ConnectedHttp1Tls<'a>, LookupFailure> {
    if let Some(ech) = &tls.ech {
        let attempt1 = ech
            .resolve_async(&tls.config, io.deadline)
            .await
            .map_err(|_| LookupFailure::Network)?;
        let dialed = dial_http1_transport(endpoint, scope, io).await?;
        match authenticate_http1_tls(
            dialed.transport,
            Arc::clone(&attempt1.config),
            tls.server_name.clone(),
            tls.require_tls13,
            &dialed.path,
            io,
        )
        .await
        {
            Ok(stream) => {
                attempt1.mark_authenticated();
                Ok(ConnectedHttp1Tls {
                    reservation: dialed.reservation,
                    local_tcp_addr: dialed.local_tcp_addr,
                    path: dialed.path,
                    stream,
                })
            }
            Err(first_err) => {
                if !*io.cancellation.borrow()
                    && Instant::now() < io.deadline
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                    && let Ok(attempt2) =
                        ech.build_retry_attempt(&tls.config, &retry_bytes, io.deadline)
                {
                    drop(dialed.path);
                    drop(dialed.reservation);
                    let dialed2 = dial_http1_transport(endpoint, scope, io).await?;
                    let stream = authenticate_http1_tls(
                        dialed2.transport,
                        Arc::clone(&attempt2.config),
                        tls.server_name.clone(),
                        tls.require_tls13,
                        &dialed2.path,
                        io,
                    )
                    .await?;
                    attempt2.mark_authenticated();
                    Ok(ConnectedHttp1Tls {
                        reservation: dialed2.reservation,
                        local_tcp_addr: dialed2.local_tcp_addr,
                        path: dialed2.path,
                        stream,
                    })
                } else {
                    Err(first_err)
                }
            }
        }
    } else {
        let dialed = dial_http1_transport(endpoint, scope, io).await?;
        let stream = authenticate_http1_tls(
            dialed.transport,
            Arc::clone(&tls.config),
            tls.server_name.clone(),
            tls.require_tls13,
            &dialed.path,
            io,
        )
        .await?;
        Ok(ConnectedHttp1Tls {
            reservation: dialed.reservation,
            local_tcp_addr: dialed.local_tcp_addr,
            path: dialed.path,
            stream,
        })
    }
}

async fn authenticate_http1_tls(
    transport: DnsTcpTransportStream,
    cfg: Arc<rustls::ClientConfig>,
    server_name: rustls::pki_types::ServerName<'static>,
    require_tls13: bool,
    path: &DohSocketContext<'_>,
    io: &EndpointQueryIo<'_>,
) -> Result<RustlsAsyncStream<rustls::ClientConnection, DnsTcpTransportStream>, LookupFailure> {
    let connection = rustls::ClientConnection::new(Arc::clone(&cfg), server_name)
        .map_err(|_| LookupFailure::Network)?;
    let mut stream = RustlsAsyncStream::new(transport, connection).with_client_config_ktls(&cfg);
    let mut cancel = io.cancellation.clone();
    let hs = async {
        cancel_or_timeout(
            stream.complete_client_handshake(),
            io.deadline,
            &mut cancel,
        )
        .await?
        .map_err(|_| LookupFailure::Network)
    };
    with_dns_path_admission(io.platform, path.path_lease.as_ref(), path.scope, hs).await?;
    if stream.negotiated_alpn().is_none_or(|alpn| alpn != b"http/1.1")
        || (require_tls13
            && stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3))
    {
        return Err(LookupFailure::Network);
    }
    Ok(stream)
}
