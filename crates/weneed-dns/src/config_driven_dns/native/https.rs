// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use base64ct::{Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE,
    PROXY_AUTHORIZATION, USER_AGENT,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Version};
use rustls::pki_types::ServerName;
use weneed_config_adapter::{NativeDnsHttpMethod, NativeDnsHttpPlan, NativeDnsHttpsPlan};

use crate::ResolverScope;
use crate::configured_doh::http1 as doh_http1;
use crate::configured_doh::{
    DohNativeProfile, DohRequestProfile, DohResponseBody, DohSocketContext,
    prepare_cleartext_doh_endpoint,
};
use crate::tls_stream::DnsTlsStream as RustlsAsyncStream;

use super::*;

#[cfg(all(windows, test))]
mod tfo_tests;

#[derive(Clone)]
pub(super) struct PreparedHttp {
    pub(super) endpoint: PreparedDohEndpoint,
    pub(super) authority: Box<str>,
    pub(super) path_and_query: Box<str>,
    pub(super) request: DohRequestProfile,
    pub(super) padding: bool,
}

impl PreparedHttp {
    pub(super) fn new(
        plan: &NativeDnsHttpPlan,
        resolver_index: usize,
        cleartext: bool,
        default_user_agent: &str,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        let https_error = |field| ConfigDrivenDnsCapabilityError::NativeHttps {
            resolver_index,
            field,
        };
        let endpoint = if cleartext {
            prepare_cleartext_doh_endpoint(&format!("http://{}{}", plan.authority, plan.path))
        } else {
            prepare_doh_endpoint(&format!("https://{}{}", plan.authority, plan.path), 0)
        }
        .map_err(|_| https_error("path"))?;
        let method = match plan.method {
            NativeDnsHttpMethod::Post => Method::POST,
            NativeDnsHttpMethod::Get => Method::GET,
        };
        let mut headers = HeaderMap::new();
        for (name, values) in &plan.headers {
            let name =
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| https_error("headers"))?;
            for value in values {
                let mut value = HeaderValue::from_bytes(value.as_bytes())
                    .map_err(|_| https_error("headers"))?;
                value.set_sensitive(
                    name == AUTHORIZATION || name == COOKIE || name == PROXY_AUTHORIZATION,
                );
                headers.append(name.clone(), value);
            }
        }
        if !headers.contains_key(USER_AGENT) && !default_user_agent.is_empty() {
            let ua_value =
                HeaderValue::from_str(default_user_agent).map_err(|_| https_error("headers"))?;
            headers.insert(USER_AGENT, ua_value);
        }
        Ok(Self {
            endpoint,
            authority: plan.authority.clone().into_boxed_str(),
            path_and_query: plan.path.clone().into_boxed_str(),
            request: DohRequestProfile { method, headers },
            padding: plan.padding,
        })
    }
}

pub(in crate::config_driven_dns) struct Prepared {
    http: PreparedHttp,
    security: Security,
}

enum Security {
    Cleartext,
    Tls(Box<PreparedTls>),
}

#[derive(Clone)]
pub(super) struct PreparedTls {
    pub(super) config: Arc<rustls::ClientConfig>,
    pub(super) tls_meta: crate::raw_tls_config::ClientTlsSessionTemplate,
    pub(super) server_name: ServerName<'static>,
    pub(super) require_tls13: bool,
    pub(super) authenticated: bool,
    trust: DohTrustIdentity,
    pub(super) identity: [u8; 32],
    pub(super) ech: Option<crate::ech_client::PreparedClientEch>,
}

impl PreparedTls {
    pub(super) fn new(
        plan: &weneed_config_adapter::RawTlsClientPlan,
        resolver_index: usize,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        let tls_error = |cause| ConfigDrivenDnsCapabilityError::NativeTls {
            resolver_index,
            cause,
        };
        let server_name =
            crate::client_tls_verifier::effective_client_server_name(plan, None).map_err(tls_error)?;
        let (meta, identity) =
            crate::raw_tls_config::prepared_dns_client_meta(plan).map_err(tls_error)?;
        let tls_meta = meta.session_template();
        let config = meta.config;
        let ech = crate::ech_client::PreparedClientEch::prepare_raw(plan, None, false, false)
            .map_err(tls_error)?;
        let trust = if plan.root_certificates().is_some()
            || plan.trust().is_some()
            || plan.insecure()
        {
            DohTrustIdentity::ConfiguredPemRoots
        } else {
            DohTrustIdentity::PublicWebPki
        };
        Ok(Self {
            config,
            tls_meta,
            server_name,
            require_tls13: plan.options().versions == weneed_config_adapter::TlsVersions::Tls13,
            authenticated: !plan.insecure(),
            trust,
            identity,
            ech,
        })
    }
}

impl Prepared {
    pub(super) fn tls_identity(&self) -> Option<[u8; 32]> {
        match &self.security {
            Security::Cleartext => None,
            Security::Tls(tls) => Some(tls.identity),
        }
    }

    pub(in crate::config_driven_dns) fn new(
        plan: &NativeDnsHttpsPlan,
        resolver_index: usize,
        default_user_agent: &str,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        Ok(Self {
            http: PreparedHttp::new(&plan.http, resolver_index, false, default_user_agent)?,
            security: Security::Tls(Box::new(PreparedTls::new(&plan.tls, resolver_index)?)),
        })
    }

    pub(in crate::config_driven_dns) fn new_cleartext(
        plan: &NativeDnsHttpPlan,
        resolver_index: usize,
        default_user_agent: &str,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        Ok(Self {
            http: PreparedHttp::new(plan, resolver_index, true, default_user_agent)?,
            security: Security::Cleartext,
        })
    }

    pub(in crate::config_driven_dns) fn client(
        &self,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> Client {
        let request = self.http.request.clone();
        let (tls, security) = match &self.security {
            Security::Cleartext => (
                None,
                DohConnectionPool::with_cleartext(platform, network_cancellation, request.clone()),
            ),
            Security::Tls(tls) => (
                Some(tls.as_ref().clone()),
                DohConnectionPool::with_client_config_and_tls_meta(
                    Arc::clone(&tls.config),
                    tls.trust.clone(),
                    platform,
                    network_cancellation,
                    Some(DohNativeProfile {
                        server_name: Some(tls.server_name.clone()),
                        require_tls13: tls.require_tls13,
                        allow_http1: tls
                            .config
                            .alpn_protocols
                            .iter()
                            .any(|alpn| alpn == b"http/1.1"),
                        request: request.clone(),
                        ech: tls.ech.clone(),
                    }),
                    Some(tls.tls_meta.clone()),
                ),
            ),
        };
        Client {
            endpoint: self.http.endpoint.clone(),
            authority: self.http.authority.clone(),
            path_and_query: self.http.path_and_query.clone(),
            request,
            tls,
            pool: security,
            direct_h2: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            padding: self.http.padding,
            authenticated_tls: matches!(&self.security, Security::Tls(tls) if tls.authenticated),
        }
    }
}

struct AbortH2Driver(tokio::task::AbortHandle);

impl Drop for AbortH2Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct H2DirectSlot {
    sender: h2::client::SendRequest<Bytes>,
    local_tcp_addr: Option<SocketAddr>,
    trusted_peer_authed: bool,
    lease: Option<crate::PathLease>,
    tls_guard: Option<crate::raw_tls_config::ClientTlsSessionGuard>,
    _permit: Option<crate::connection_budget::ConnectionPermit>,
    _driver: AbortH2Driver,
}

type DirectH2Key = (ResolverScope, u64, SocketAddr);
type DirectH2Pool = Arc<tokio::sync::Mutex<HashMap<DirectH2Key, H2DirectSlot>>>;

pub(in crate::config_driven_dns) struct Client {
    endpoint: PreparedDohEndpoint,
    authority: Box<str>,
    path_and_query: Box<str>,
    request: DohRequestProfile,
    tls: Option<PreparedTls>,
    pool: DohConnectionPool<(ResolverScope, SocketAddr)>,
    direct_h2: DirectH2Pool,
    padding: bool,
    authenticated_tls: bool,
}

impl Client {
    pub(in crate::config_driven_dns) const fn uses_authenticated_tls(&self) -> bool {
        self.authenticated_tls
    }

    pub(in crate::config_driven_dns) async fn retire_stale_scopes(&self, scope: ResolverScope) {
        self.pool.retire_matching(|key| key.0 != scope).await;
        self.direct_h2
            .lock()
            .await
            .retain(|key, _| key.0 == scope);
    }

    pub(super) async fn retain_endpoints(&self, scope: ResolverScope, endpoints: &[SocketAddr]) {
        self.pool
            .retire_matching(|(generation, endpoint)| {
                *generation != scope || !endpoints.contains(endpoint)
            })
            .await;
        self.direct_h2
            .lock()
            .await
            .retain(|key, _| key.0 == scope && endpoints.contains(&key.2));
    }

    pub(in crate::config_driven_dns) async fn shutdown(&self) {
        self.pool.shutdown().await;
        self.direct_h2.lock().await.clear();
    }

    pub(in crate::config_driven_dns) async fn query(
        &self,
        query: &DnsQuery,
        endpoint: SocketAddr,
        io: &EndpointQueryIo<'_>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let authority = io.platform.network_authority();
        let scope = io
            .resolver_scope
            .unwrap_or_else(|| authority.resolver_scope());
        authority
            .publish_resolution(scope, ())
            .map_err(|_| LookupFailure::NetworkScope)?;
        self.retire_stale_scopes(scope).await;
        let padded = self.padding.then(|| query.with_padding());
        let wire = padded.as_ref().unwrap_or(query);
        saturating_increment(&io.counters.configured_tcp_queries);
        if io.extra.is_some_and(|extra| {
            extra.unix_path.is_some() || extra.detour_domain.is_some() || extra.detour_client.is_some()
        }) {
            let res = self.query_direct_h2(wire, endpoint, scope, io).await;
            if res.is_err() {
                saturating_increment(&io.counters.configured_tcp_failures);
            }
            return res;
        }
        let result = Box::pin(self.pool.query_scoped(
            (scope, endpoint),
            &self.endpoint,
            endpoint,
            &wire.bytes,
            io.deadline,
            io.cancellation.clone(),
            Some(scope),
        ))
        .await;
        let parsed = match result {
            Ok(result) => {
                saturating_add(&io.counters.configured_tcp_connects, result.new_connections);
                parse_response(&result.body, result.age, wire, io.deadline)
            }
            Err(error) => {
                saturating_add(&io.counters.configured_tcp_connects, error.new_connections);
                Err(map_doh_failure(error.failure))
            }
        };
        if parsed.is_err() {
            saturating_increment(&io.counters.configured_tcp_failures);
        }
        parsed
    }

    async fn resolve_direct_h2_generation(
        &self,
        endpoint: SocketAddr,
        scope: ResolverScope,
        io: &EndpointQueryIo<'_>,
    ) -> Result<u64, LookupFailure> {
        let mut unix_gen = 0_u64;
        if let Some(extra) = io.extra
            && let Some(unix_path) = extra.unix_path.as_deref()
            && let Some(ingress) = extra.local_ingress.as_ref()
        {
            if ingress.screen_unix_upstream(unix_path) == loop_guard::EscapeProof::ProvenLocal {
                return Err(LookupFailure::SelfLoop);
            }
            if let Some((uid, gid, _)) = extra.trusted_peer {
                if let Ok(peer_gen) = ingress.recheck_unix_trusted_peer(unix_path, uid, gid) {
                    unix_gen = peer_gen;
                } else {
                    let current = ingress.unix_peer_generation(unix_path);
                    self.direct_h2
                        .lock()
                        .await
                        .retain(|k, _| k.0 == scope && k.1 == current);
                    unix_gen = current.saturating_add(1);
                }
            } else {
                unix_gen = ingress.unix_peer_generation(unix_path);
            }
        } else if let Some(detour) = io.extra.and_then(|e| e.detour_client.as_ref()) {
            let epoch = detour.selection_epoch();
            if epoch != 0 {
                self.direct_h2
                    .lock()
                    .await
                    .retain(|k, _| k.2 != endpoint || k.1 == epoch);
                unix_gen = epoch;
            }
        }
        Ok(unix_gen)
    }

    fn build_direct_h2_request(&self, wire: &DnsQuery) -> Result<Request<()>, LookupFailure> {
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        let path_q = self.path_and_query.as_ref();
        let authority = self.authority.as_ref();
        let uri = if self.request.method == Method::GET {
            let sep = if path_q.contains('?') {
                if path_q.ends_with('?') || path_q.ends_with('&') {
                    ""
                } else {
                    "&"
                }
            } else {
                "?"
            };
            let encoded = Base64UrlUnpadded::encode_string(&wire.bytes);
            format!("{scheme}://{authority}{path_q}{sep}dns={encoded}")
        } else {
            format!("{scheme}://{authority}{path_q}")
        };
        let mut req_builder = Request::builder()
            .method(self.request.method.clone())
            .uri(uri)
            .version(Version::HTTP_2)
            .header(ACCEPT, "application/dns-message")
            .header(ACCEPT_ENCODING, "identity");
        if self.request.method == Method::POST {
            req_builder = req_builder
                .header(CONTENT_TYPE, "application/dns-message")
                .header(CONTENT_LENGTH, wire.bytes.len());
        }
        if let Some(headers) = req_builder.headers_mut() {
            for (name, value) in &self.request.headers {
                headers.append(name.clone(), value.clone());
            }
        }
        req_builder
            .body(())
            .map_err(|_| LookupFailure::MalformedResponse)
    }

    async fn query_direct_h2(
        &self,
        wire: &DnsQuery,
        endpoint: SocketAddr,
        scope: ResolverScope,
        io: &EndpointQueryIo<'_>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let unix_gen = self.resolve_direct_h2_generation(endpoint, scope, io).await?;
        let key = (scope, unix_gen, endpoint);
        let (sender, local_tcp_addr, trusted_peer_authed, lease, active_key) = {
            let mut map = self.direct_h2.lock().await;
            let stale = map.get(&key).is_some_and(|slot| {
                slot.tls_guard
                    .as_ref()
                    .is_some_and(crate::raw_tls_config::ClientTlsSessionGuard::is_stale)
            });
            if stale {
                map.remove(&key);
            }
            if let Some(slot) = map.get(&key) {
                (
                    slot.sender.clone(),
                    slot.local_tcp_addr,
                    slot.trusted_peer_authed,
                    slot.lease.clone(),
                    key,
                )
            } else {
                drop(map);
                match self.open_direct_h2(endpoint, scope, io).await? {
                    DirectOpened::H2(slot, actual_gen) => {
                        // The dial may observe a newer Unix peer or detour generation than
                        // the lookup key; the connection is pooled and evicted under the
                        // generation it was actually opened with.
                        let actual_key = (scope, actual_gen, endpoint);
                        let sender = slot.sender.clone();
                        let local_tcp_addr = slot.local_tcp_addr;
                        let authed = slot.trusted_peer_authed;
                        let lease = slot.lease.clone();
                        self.direct_h2.lock().await.insert(actual_key, *slot);
                        (sender, local_tcp_addr, authed, lease, actual_key)
                    }
                    DirectOpened::Http1Fallback(fallback) => {
                        return self.exchange_direct_http1(*fallback, wire, endpoint, scope, io).await;
                    }
                }
            }
        };
        let request = self.build_direct_h2_request(wire)?;
        let mut cancellation = io.cancellation.clone();
        let do_send = async {
            let mut ready = cancel_or_timeout(sender.ready(), io.deadline, &mut cancellation)
                .await?
                .map_err(|_| LookupFailure::Network)?;
            let (resp_fut, mut send_stream) = ready
                .send_request(request, self.request.method != Method::POST)
                .map_err(|_| LookupFailure::Network)?;
            if self.request.method == Method::POST {
                send_stream
                    .send_data(Bytes::copy_from_slice(&wire.bytes), true)
                    .map_err(|_| LookupFailure::Network)?;
            }
            let response = cancel_or_timeout(resp_fut, io.deadline, &mut cancellation)
                .await?
                .map_err(|_| LookupFailure::Network)?;
            let mut output = DohResponseBody::new(response.status(), response.headers(), true)
                .map_err(map_doh_failure)?;
            let mut body_stream = response.into_body();
            while let Some(chunk) =
                cancel_or_timeout(body_stream.data(), io.deadline, &mut cancellation).await?
            {
                let chunk = chunk.map_err(|_| LookupFailure::Network)?;
                output.append(&chunk).map_err(map_doh_failure)?;
                let _ = body_stream.flow_control().release_capacity(chunk.len());
            }
            let doh_resp = output.finish().map_err(map_doh_failure)?;
            if cancel_or_timeout(body_stream.trailers(), io.deadline, &mut cancellation)
                .await?
                .map_err(|_| LookupFailure::Network)?
                .is_some()
            {
                return Err(LookupFailure::MalformedResponse);
            }
            let mut parsed = parse_response(&doh_resp.body, doh_resp.age, wire, io.deadline)?;
            if (trusted_peer_authed || self.authenticated_tls)
                && let Some(records) = parsed.records.as_mut()
            {
                records.authenticated_by_transport();
            }
            Ok(parsed)
        };
        let in_flight = local_tcp_addr.and_then(|laddr| {
            io.extra
                .and_then(|e| e.local_ingress.as_ref())
                .map(|reg| reg.register_in_flight(wire.domain.as_str(), false, laddr, endpoint))
        });
        let res = with_dns_path_admission(io.platform, lease.as_ref(), Some(scope), do_send).await;
        drop(in_flight);
        if matches!(res, Err(LookupFailure::Network)) {
            self.direct_h2.lock().await.remove(&active_key);
        }
        res
    }

    async fn exchange_direct_http1(
        &self,
        opened: DirectHttp1Fallback,
        wire: &DnsQuery,
        endpoint: SocketAddr,
        scope: ResolverScope,
        io: &EndpointQueryIo<'_>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let encoded = doh_http1::encode_request(&self.endpoint, &self.request, &wire.bytes)
            .map_err(map_doh_failure)?;
        let _permit = opened.permit;
        let _in_flight = opened.local_tcp_addr.and_then(|laddr| {
            io.extra
                .and_then(|e| e.local_ingress.as_ref())
                .map(|reg| reg.register_in_flight(wire.domain.as_str(), false, laddr, endpoint))
        });
        let path = DohSocketContext {
            deadline: io.deadline,
            cancellation: io.cancellation.clone(),
            platform: io.platform,
            scope: Some(scope),
            path_lease: opened.lease,
        };
        let doh_resp = Box::pin(doh_http1::exchange(
            opened.stream,
            &encoded,
            &self.request.method,
            &path,
        ))
        .await
        .map_err(map_doh_failure)?;
        let mut parsed = parse_response(&doh_resp.body, doh_resp.age, wire, io.deadline)?;
        if opened.authenticated_tls
            && let Some(records) = parsed.records.as_mut()
        {
            records.authenticated_by_transport();
        }
        Ok(parsed)
    }

    async fn open_direct_h2(
        &self,
        endpoint: SocketAddr,
        scope: ResolverScope,
        io: &EndpointQueryIo<'_>,
    ) -> Result<DirectOpened, LookupFailure> {
        let mut cancellation = io.cancellation.clone();
        let mut builder = h2::client::Builder::new();
        builder.max_header_list_size(16 * 1024);
        builder.enable_push(false);
        if let Some(tls) = &self.tls {
            let allow_http1 = tls
                .config
                .alpn_protocols
                .iter()
                .any(|alpn| alpn == b"http/1.1");
            let connected =
                connect_direct_tls(tls, allow_http1, endpoint, scope, io).await?;
            if connected.negotiated_http1 {
                return Ok(DirectOpened::Http1Fallback(Box::new(DirectHttp1Fallback {
                    stream: connected.stream,
                    local_tcp_addr: connected.local_tcp_addr,
                    lease: connected.lease,
                    permit: connected.permit,
                    authenticated_tls: tls.authenticated,
                })));
            }
            let tls_guard = Some(tls.tls_meta.capture(connected.stream.peer_certificates()));
            let (sender, driver) = with_dns_path_admission(
                io.platform,
                connected.lease.as_ref(),
                Some(scope),
                async {
                    cancel_or_timeout(
                        builder.handshake(connected.stream),
                        io.deadline,
                        &mut cancellation,
                    )
                    .await?
                    .map_err(|_| LookupFailure::Network)
                },
            )
            .await?;
            let driver_handle = tokio::spawn(async move {
                let _ = driver.await;
            });
            Ok(DirectOpened::H2(
                Box::new(H2DirectSlot {
                    sender,
                    local_tcp_addr: connected.local_tcp_addr,
                    trusted_peer_authed: tls.authenticated,
                    lease: connected.lease,
                    tls_guard,
                    _permit: connected.permit,
                    _driver: AbortH2Driver(driver_handle.abort_handle()),
                }),
                connected.unix_gen,
            ))
        } else {
            let (mut transport, permit, lease, unix_gen, trusted_peer_authed) =
                connect_dns_tcp_transport(PlatformNetworkPurpose::DohTcp, endpoint, io, Some(scope))
                    .await?;
            let local_tcp_addr = transport.local_tcp_addr();
            let deferred = match &mut transport {
                DnsTcpTransportStream::Tcp(weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream::Tfo(stream)) => {
                    stream.opening_receipt()
                }
                _ => None,
            };
            let hs = with_dns_path_admission(
                io.platform,
                lease.as_ref(),
                Some(scope),
                async {
                    let setup = async {
                        let (sender, mut driver) = builder.handshake(transport).await
                            .map_err(|_| LookupFailure::Network)?;
                        if let Some(receipt) = deferred {
                            receipt.confirm(&mut driver).await.map_err(|_| LookupFailure::Network)?;
                        }
                        Ok((sender, driver))
                    };
                    cancel_or_timeout(setup, io.deadline, &mut cancellation).await?
                },
            )
            .await?;
            let (sender, driver) = hs;
            let driver_handle = tokio::spawn(async move {
                let _ = driver.await;
            });
            Ok(DirectOpened::H2(
                Box::new(H2DirectSlot {
                    sender,
                    local_tcp_addr,
                    trusted_peer_authed,
                    lease,
                    tls_guard: None,
                    _permit: permit,
                    _driver: AbortH2Driver(driver_handle.abort_handle()),
                }),
                unix_gen,
            ))
        }
    }
}

enum DirectOpened {
    H2(Box<H2DirectSlot>, u64),
    Http1Fallback(Box<DirectHttp1Fallback>),
}

struct DirectHttp1Fallback {
    stream: RustlsAsyncStream<rustls::ClientConnection, DnsTcpTransportStream>,
    local_tcp_addr: Option<SocketAddr>,
    lease: Option<crate::PathLease>,
    permit: Option<crate::connection_budget::ConnectionPermit>,
    authenticated_tls: bool,
}

struct ConnectedDirectTls {
    stream: RustlsAsyncStream<rustls::ClientConnection, DnsTcpTransportStream>,
    local_tcp_addr: Option<SocketAddr>,
    lease: Option<crate::PathLease>,
    permit: Option<crate::connection_budget::ConnectionPermit>,
    unix_gen: u64,
    negotiated_http1: bool,
}

struct DirectTlsAuth<'a> {
    cfg: Arc<rustls::ClientConfig>,
    server_name: ServerName<'static>,
    require_tls13: bool,
    allow_http1: bool,
    lease: Option<&'a crate::PathLease>,
    scope: ResolverScope,
}

async fn authenticate_direct_tls(
    transport: DnsTcpTransportStream,
    auth: DirectTlsAuth<'_>,
    io: &EndpointQueryIo<'_>,
) -> Result<(RustlsAsyncStream<rustls::ClientConnection, DnsTcpTransportStream>, bool), LookupFailure>
{
    let DirectTlsAuth {
        cfg,
        server_name,
        require_tls13,
        allow_http1,
        lease,
        scope,
    } = auth;
    let allowed_alpn: &[&[u8]] = if allow_http1 {
        &[b"h2", b"http/1.1"]
    } else {
        &[b"h2"]
    };
    let mut cancellation = io.cancellation.clone();
    with_dns_path_admission(io.platform, lease, Some(scope), async {
        let conn = rustls::ClientConnection::new(Arc::clone(&cfg), server_name)
            .map_err(|_| LookupFailure::Network)?;
        let mut stream = RustlsAsyncStream::new(transport, conn).with_client_config_ktls(&cfg);
        cancel_or_timeout(
            stream.complete_client_handshake(),
            io.deadline,
            &mut cancellation,
        )
        .await?
        .map_err(|_| LookupFailure::Network)?;
        let negotiated = stream.negotiated_alpn();
        if negotiated.is_none_or(|alpn| !allowed_alpn.contains(&alpn)) {
            return Err(LookupFailure::Network);
        }
        if require_tls13
            && stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        {
            return Err(LookupFailure::Network);
        }
        let negotiated_http1 = negotiated == Some(b"http/1.1");
        Ok((stream, negotiated_http1))
    })
    .await
}

#[allow(
    clippy::too_many_lines,
    reason = "handles direct DoH TCP/detour TLS connection with single-shot ECH retry_configs reconnect and ALPN validation"
)]
async fn connect_direct_tls(
    tls: &PreparedTls,
    allow_http1: bool,
    endpoint: SocketAddr,
    scope: ResolverScope,
    io: &EndpointQueryIo<'_>,
) -> Result<ConnectedDirectTls, LookupFailure> {
    if let Some(ech) = &tls.ech {
        let attempt1 = ech
            .resolve_async(&tls.config, io.deadline)
            .await
            .map_err(|_| LookupFailure::Network)?;
        let (transport, permit, lease, unix_gen, _) =
            connect_dns_tcp_transport(PlatformNetworkPurpose::DohTcp, endpoint, io, Some(scope))
                .await?;
        let local_tcp_addr = transport.local_tcp_addr();
        match authenticate_direct_tls(
            transport,
            DirectTlsAuth {
                cfg: Arc::clone(&attempt1.config),
                server_name: tls.server_name.clone(),
                require_tls13: tls.require_tls13,
                allow_http1,
                lease: lease.as_ref(),
                scope,
            },
            io,
        )
        .await
        {
            Ok((stream, negotiated_http1)) => {
                attempt1.mark_authenticated();
                Ok(ConnectedDirectTls {
                    stream,
                    local_tcp_addr,
                    lease,
                    permit,
                    unix_gen,
                    negotiated_http1,
                })
            }
            Err(first_err) => {
                if !*io.cancellation.borrow()
                    && Instant::now() < io.deadline
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                    && let Ok(attempt2) =
                        ech.build_retry_attempt(&tls.config, &retry_bytes, io.deadline)
                {
                    drop(lease);
                    drop(permit);
                    let (transport2, permit2, lease2, unix_gen2, _) = connect_dns_tcp_transport(
                        PlatformNetworkPurpose::DohTcp,
                        endpoint,
                        io,
                        Some(scope),
                    )
                    .await?;
                    let local_tcp_addr2 = transport2.local_tcp_addr();
                    let (stream, negotiated_http1) = authenticate_direct_tls(
                        transport2,
                        DirectTlsAuth {
                            cfg: Arc::clone(&attempt2.config),
                            server_name: tls.server_name.clone(),
                            require_tls13: tls.require_tls13,
                            allow_http1,
                            lease: lease2.as_ref(),
                            scope,
                        },
                        io,
                    )
                    .await?;
                    attempt2.mark_authenticated();
                    Ok(ConnectedDirectTls {
                        stream,
                        local_tcp_addr: local_tcp_addr2,
                        lease: lease2,
                        permit: permit2,
                        unix_gen: unix_gen2,
                        negotiated_http1,
                    })
                } else {
                    Err(first_err)
                }
            }
        }
    } else {
        let (transport, permit, lease, unix_gen, _) =
            connect_dns_tcp_transport(PlatformNetworkPurpose::DohTcp, endpoint, io, Some(scope))
                .await?;
        let local_tcp_addr = transport.local_tcp_addr();
        let (stream, negotiated_http1) = authenticate_direct_tls(
            transport,
            DirectTlsAuth {
                cfg: Arc::clone(&tls.config),
                server_name: tls.server_name.clone(),
                require_tls13: tls.require_tls13,
                allow_http1,
                lease: lease.as_ref(),
                scope,
            },
            io,
        )
        .await?;
        Ok(ConnectedDirectTls {
            stream,
            local_tcp_addr,
            lease,
            permit,
            unix_gen,
            negotiated_http1,
        })
    }
}

pub(super) fn parse_response(
    body: &[u8],
    age: Duration,
    wire: &DnsQuery,
    deadline: Instant,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let mut parsed = parse_doh_response_with_deadline(body, wire, deadline, Instant::now)?;
    if let Some(records) = parsed.records.as_mut() {
        records.set_http_age(age);
    }
    parsed.ttl = parsed.ttl.saturating_sub(age);
    parsed.negative_ttl = parsed.negative_ttl.map(|ttl| ttl.saturating_sub(age));
    let age = u32::try_from(age.as_secs()).unwrap_or(u32::MAX);
    for cname in &mut parsed.cnames {
        cname.ttl = cname.ttl.saturating_sub(age);
    }
    Ok(parsed)
}
