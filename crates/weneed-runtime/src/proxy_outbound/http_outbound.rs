// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use base64ct::{Base64, Encoding};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{
    HttpOutboundPlan, HttpProxyVersion, OutboundHandlerPlan, OutboundProtocolPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Destination};

use crate::h2_client_receive_windows::apply_client_receive_windows;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_raw_async_session::RawUploadReady;
use crate::tcp_dispatcher::check_dispatch_lifetime;
#[cfg(unix)]
use crate::unix_outbound::UnixDialBuffers;
use crate::vless_raw_io::{self, EstablishmentAdmission, OwnedRawIo};
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::{CoreVlessClientConfig, PlatformNetwork};

use super::socks_udp::map_dispatch_deadline;
use super::{
    H2DriverHandle, MAX_HTTP_CONNECT_RESPONSE_BYTES, OuterTransportSecurity, ProxyH2Reader,
    ProxyH2Writer, ProxyPhysicalServer, ProxyPhysicalServerInit, ProxyRawReader, ProxyStreamReader,
    ProxyStreamWriter, ProxyTargetDial, ProxyUploadReady, format_target_authority, h2_to_io_error,
    prepare_legacy_source,
};

const H2_PROXY_MAX_HEADER_LIST_BYTES: u32 = 16 * 1024;

struct ReadyH2Client {
    sender: h2::client::SendRequest<Bytes>,
    driver: Arc<H2DriverHandle>,
    lease: Option<crate::PathLease>,
    scope: Option<crate::ResolverScope>,
    generation: u64,
}

pub(super) struct PooledH2Client {
    pub(super) generation: u64,
    pub(super) scope: Option<crate::ResolverScope>,
    pub(super) sender: h2::client::SendRequest<Bytes>,
    pub(super) driver: Arc<H2DriverHandle>,
    lease: Option<crate::PathLease>,
    pub(super) tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
}

#[derive(Clone)]
pub(crate) struct HttpOutboundEndpoint {
    pub(super) plan: HttpOutboundPlan,
    pub(super) server: ProxyPhysicalServer,
    #[cfg(unix)]
    pub(super) unix_buffers: UnixDialBuffers,
    pub(super) legacy_source: Option<IpAddr>,
    pub(super) security: OuterTransportSecurity,
    pub(super) platform: PlatformNetwork,
    pub(super) counters: Arc<RawCounters>,
    pub(super) basic_auth_header: Option<String>,
    pub(super) h2_cached: Arc<Mutex<Option<PooledH2Client>>>,
    pub(super) h2_dial_gate: Arc<tokio::sync::Mutex<u64>>,
}

impl HttpOutboundEndpoint {
    pub(crate) fn prepare(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        counters: Arc<RawCounters>,
        resolution_backend: Option<ServerResolutionBackend>,
        selector: Arc<dyn AddressSelector>,
    ) -> Result<Self, VlessRawPrepareError> {
        let OutboundProtocolPlan::Http(plan) = outbound.protocol() else {
            return Err(VlessRawPrepareError::Unsupported("non-HTTP outbound"));
        };
        let reality_alpn: &[&[u8]] = match plan.http_version() {
            HttpProxyVersion::H1 => &[b"http/1.1"],
            HttpProxyVersion::H2 => &[b"h2", b"http/1.1"],
        };
        let (security, purpose) =
            OuterTransportSecurity::prepare(outbound, &platform, client, reality_alpn)?;
        OuterTransportSecurity::validate_tcp_purpose(
            &platform,
            purpose,
            plan.endpoint().is_unix(),
        )?;
        let legacy_source = prepare_legacy_source(outbound)?;
        let server = ProxyPhysicalServer::prepare(ProxyPhysicalServerInit {
            endpoint: plan.endpoint(),
            dial_options: outbound.dial_options(),
            named_resolver: plan.domain_resolver(),
            backend: resolution_backend,
            selector,
            authority: platform.network_authority().clone(),
        })?;
        let basic_auth_header = plan.auth().map(|auth| {
            let creds = format!("{}:{}", auth.username(), auth.password());
            format!("Basic {}", Base64::encode_string(creds.as_bytes()))
        });
        Ok(Self {
            plan: plan.clone(),
            server,
            #[cfg(unix)]
            unix_buffers: UnixDialBuffers::from_dial_options(outbound.dial_options()),
            legacy_source,
            security,
            platform,
            counters,
            basic_auth_header,
            h2_cached: Arc::new(Mutex::new(None)),
            h2_dial_gate: Arc::new(tokio::sync::Mutex::new(1)),
        })
    }

    pub(crate) async fn shutdown_pool(&self) {
        let entry = self
            .h2_cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(pooled) = entry {
            drop(pooled.sender);
            pooled.driver.shutdown().await;
        }
    }

    pub(crate) async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        let _attempt = LiveGuard::new(&self.counters.attempts);
        check_dispatch_lifetime(deadline, cancel).map_err(map_dispatch_deadline)?;
        match self.plan.http_version() {
            HttpProxyVersion::H1 => {
                let dial = ProxyTargetDial {
                    server_plan: &self.server,
                    platform: &self.platform,
                    legacy_source: self.legacy_source,
                    dial_sources: self.plan.dial_sources(),
                    #[cfg(unix)]
                    unix_buffers: self.unix_buffers,
                    scope: expected_scope,
                    deadline,
                    cancel,
                    facts: &facts,
                    counters: &self.counters,
                };
                let (io, _, scope) = self
                    .security
                    .connect_target(&dial)
                    .await
                    .map_err(|f| facts.fail(f))?;

                if !http_outbound_alpn_is_compatible(
                    HttpProxyVersion::H1,
                    self.security.raw_security(),
                    io.negotiated_alpn(),
                ) {
                    return Err(facts.fail(VlessRawFailure::new(
                        Phase::Authentication,
                        Kind::ProtocolVersion,
                    )));
                }

                let lease = io.network_lease().cloned();
                let network_lease_id = lease.as_ref().map(crate::PathLease::id);
                #[cfg(feature = "tun-tcp")]
                if let Some(lease) = &lease {
                    facts.install_network_cancellation_probe(lease.cancellation_probe());
                }
                let admission = EstablishmentAdmission::new(
                    self.platform.network_authority().clone(),
                    scope,
                    lease,
                    true,
                );
                let mut owned = OwnedRawIo::new(io, Arc::clone(&facts), &self.counters)
                    .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
                    .with_establishment_admission(admission.clone());

                let prefix = self
                    .handshake_h1(&mut owned, target, deadline, cancel, &facts)
                    .await
                    .map_err(|f| facts.fail(f))?;
                admission.commit().map_err(|e| facts.fail(super::proxy_admission_failure(e)))?;
                let (reader, writer) = vless_raw_io::split_body(
                    owned,
                    vless_raw_io::RawResponseOwner::Direct,
                    vless_raw_io::RawBodyReader::Plain,
                    vless_raw_io::RawBodyWriter::Plain,
                    None,
                    Arc::clone(&facts),
                    Arc::clone(&self.counters),
                    self.security.raw_security(),
                );
                Ok(RawUploadReady::External(Box::new(ProxyUploadReady {
                    reader: ProxyStreamReader::Raw(Box::new(ProxyRawReader {
                        inner: reader,
                        prefix,
                        facts,
                    })),
                    writer: ProxyStreamWriter::Raw(Box::new(writer)),
                    network_lease_id,
                })))
            }
            HttpProxyVersion::H2 => self
                .begin_h2_pooled(target, deadline, cancel, facts, expected_scope)
                .await
                .map(|p| RawUploadReady::External(Box::new(p))),
        }
    }

    async fn try_take_ready_pooled_h2(
        &self,
        expected_scope: Option<crate::ResolverScope>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Option<ReadyH2Client>, VlessRawFailure> {
        let snapshot = {
            let mut guard = self
                .h2_cached
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.as_ref().is_some_and(|p| {
                p.driver.is_closed()
                    || p.tls_guard.as_ref().is_some_and(
                        weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard::is_stale,
                    )
            }) {
                *guard = None;
            }
            guard.as_ref().and_then(|p| {
                (!p.driver.is_closed()
                    && (expected_scope.is_none() || p.scope == expected_scope))
                    .then(|| ReadyH2Client {
                        sender: p.sender.clone(),
                        driver: Arc::clone(&p.driver),
                        lease: p.lease.clone(),
                        scope: p.scope,
                        generation: p.generation,
                    })
            })
        };
        let Some(mut client) = snapshot else {
            return Ok(None);
        };
        let authority = self.platform.network_authority();
        authority
            .begin_candidate_scoped(expected_scope)
            .map_err(super::proxy_admission_failure)?;
        if authority.with_establishment_admission(client.lease.as_ref(), client.scope, || ()).is_err() {
            self.evict_h2_generation(client.generation);
            return Ok(None);
        }
        let ready_fut = poll_fn(|cx| client.sender.poll_ready(cx));
        let res = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
            res = ready_fut => res,
        };
        if res.is_ok() {
            Ok(Some(client))
        } else {
            self.evict_h2_generation(client.generation);
            Ok(None)
        }
    }

    fn evict_h2_generation(&self, generation: u64) {
        let retired = self.h2_cached.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_if(|entry| entry.generation == generation);
        drop(retired);
    }

    fn record_pooled_h2_connected(&self, facts: &RawSessionFacts) {
        let now = Instant::now();
        facts.update(|s| {
            s.tcp_connected_at.get_or_insert(now);
            s.tcp_or_tls_ready_at.get_or_insert(now);
            s.security = Some(self.security.raw_security());
        });
    }

    async fn dial_fresh_h2_connection(
        &self,
        expected_scope: Option<crate::ResolverScope>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<
        (
            h2::client::SendRequest<Bytes>,
            Arc<H2DriverHandle>,
            Option<crate::PathLease>,
            Option<crate::ResolverScope>,
            Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
        ),
        VlessRawFailure,
    > {
        let conn_facts = Arc::new(RawSessionFacts::new());
        let dial = ProxyTargetDial {
            server_plan: &self.server,
            platform: &self.platform,
            legacy_source: self.legacy_source,
            dial_sources: self.plan.dial_sources(),
            #[cfg(unix)]
            unix_buffers: self.unix_buffers,
            scope: expected_scope,
            deadline,
            cancel,
            facts: &conn_facts,
            counters: &self.counters,
        };
        let (mut io, _, scope) = self
            .security
            .connect_target(&dial)
            .await
            .map_err(|f| facts.fail(f))?;

        if !http_outbound_alpn_is_compatible(
            HttpProxyVersion::H2,
            self.security.raw_security(),
            io.negotiated_alpn(),
        ) {
            return Err(facts.fail(VlessRawFailure::new(
                Phase::Authentication,
                Kind::ProtocolVersion,
            )));
        }

        let lease = io.network_lease().cloned();
        let tls_guard = io
            .effective_tls_session_guard()
            .or_else(|| conn_facts.tls_session_guard());
        let admission = EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            scope,
            lease.clone(),
            true,
        );
        let deferred = io.tcp_open_receipt();
        let owned = OwnedRawIo::new(io, Arc::clone(&conn_facts), &self.counters)
            .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
            .with_establishment_admission(admission.clone());

        let mut builder = h2::client::Builder::new();
        apply_client_receive_windows(&mut builder)
            .max_header_list_size(H2_PROXY_MAX_HEADER_LIST_BYTES);
        let data_cap = weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&owned)
            .and_then(|limit| limit.checked_sub(9))
            .filter(|&payload| payload >= 256)
            .map(|payload| payload.min(super::MAX_H2_DATA_CHUNK));
        if let Some(cap) = data_cap.and_then(|value| u32::try_from(value).ok())
        {
            builder.max_send_frame_size(cap);
        }
        let handshake = builder.handshake(owned);
        let (mut sender, mut conn) = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled))),
            () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline))),
            res = handshake => res.map_err(|e| facts.fail(VlessRawFailure::io(Phase::RequestHeader, &h2_to_io_error(&e))))?,
        };
        if let Some(receipt) = deferred {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Cancelled))),
                () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Deadline))),
                result = receipt.confirm(&mut conn) => result.map_err(|err| facts.fail(VlessRawFailure::io(Phase::Connect, &err)))?,
            }
        }
        // Drive the connection locally until promotion. No driver poll can
        // race the transition from candidate admission to bound-path IO.
        let ready_fut = poll_fn(|cx| sender.poll_ready(cx));
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled))),
            () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline))),
            result = &mut conn => {
                let error = result.err().map_or_else(
                    || io::Error::from(io::ErrorKind::UnexpectedEof),
                    |e| h2_to_io_error(&e),
                );
                return Err(facts.fail(VlessRawFailure::io(Phase::Connect, &error)));
            }
            res = ready_fut => res.map_err(|e| facts.fail(VlessRawFailure::io(Phase::RequestHeader, &h2_to_io_error(&e))))?,
        }
        admission.commit().map_err(|e| facts.fail(super::proxy_admission_failure(e)))?;
        let driver = H2DriverHandle::spawn(data_cap, async move {
            if let Err(error) = conn.await {
                crate::h2_diag_observe::note_lifecycle_event("http_proxy:h2_driver_error", || {
                    format!("remote={},reason={:?},io={}", error.is_remote(), error.reason(), error.is_io())
                });
            }
        });
        Ok((sender, driver, lease, scope, tls_guard))
    }

    pub(super) async fn begin_h2_pooled(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<ProxyUploadReady, VlessRawFailure> {
        if let Some(client) = self
            .try_take_ready_pooled_h2(expected_scope, deadline, cancel)
            .await
            .map_err(|f| facts.fail(f))?
        {
            self.record_pooled_h2_connected(&facts);
            return self
                .open_h2_connect_stream(client, target, deadline, cancel, facts)
                .await;
        }

        let mut next_gen = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Cancelled))),
            () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Deadline))),
            guard = self.h2_dial_gate.lock() => guard,
        };

        if let Some(client) = self
            .try_take_ready_pooled_h2(expected_scope, deadline, cancel)
            .await
            .map_err(|f| facts.fail(f))?
        {
            drop(next_gen);
            self.record_pooled_h2_connected(&facts);
            return self
                .open_h2_connect_stream(client, target, deadline, cancel, facts)
                .await;
        }

        let (sender, driver, lease, scope, tls_guard) = self
            .dial_fresh_h2_connection(expected_scope, deadline, cancel, &facts)
            .await?;

        let generation = *next_gen;
        *next_gen += 1;
        let candidate = PooledH2Client {
            generation,
            scope,
            sender: sender.clone(),
            driver: Arc::clone(&driver),
            lease: lease.clone(),
            tls_guard,
        };
        let evicted = {
            let mut guard = self
                .h2_cached
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.platform.network_authority()
                .with_establishment_admission(lease.as_ref(), scope, || guard.replace(candidate))
                .map_err(|e| facts.fail(super::proxy_admission_failure(e)))?
        };
        drop(next_gen);
        drop(evicted);

        self.record_pooled_h2_connected(&facts);
        let client = ReadyH2Client {
            sender,
            driver,
            lease,
            scope,
            generation,
        };
        self.open_h2_connect_stream(client, target, deadline, cancel, facts)
            .await
    }

    fn build_h1_connect_request(&self, target: &Destination) -> String {
        let authority = format_target_authority(target);
        let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(auth) = &self.basic_auth_header {
            req.push_str("Proxy-Authorization: ");
            req.push_str(auth);
            req.push_str("\r\n");
        }
        for (name, val) in self.plan.headers() {
            req.push_str(name);
            req.push_str(": ");
            req.push_str(val);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        req
    }

    pub(super) async fn handshake_h1(
        &self,
        io: &mut OwnedRawIo,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<Bytes, VlessRawFailure> {
        let req = self.build_h1_connect_request(target);

        let write_fut = async {
            io.write_all(req.as_bytes()).await?;
            io.flush().await
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
            res = write_fut => {
                if let Err(err) = res {
                    return Err(VlessRawFailure::io(Phase::RequestHeader, &err));
                }
            }
        }
        facts.update(|s| s.request_submitted_at = Some(Instant::now()));

        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 512];
        let hdr_end = loop {
            let read_fut = io.read(&mut chunk);
            let n = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::ResponseHeader, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::ResponseHeader, Kind::Deadline)),
                res = read_fut => match res {
                    Ok(0) => return Err(VlessRawFailure::new(Phase::ResponseHeader, Kind::HandshakeEof)),
                    Ok(n) => n,
                    Err(err) => return Err(VlessRawFailure::io(Phase::ResponseHeader, &err)),
                },
            };
            if buf.len().saturating_add(n) > MAX_HTTP_CONNECT_RESPONSE_BYTES {
                return Err(VlessRawFailure::new(
                    Phase::ResponseHeader,
                    Kind::Io(io::ErrorKind::InvalidData),
                ));
            }
            let Some(read_slice) = chunk.get(..n) else {
                return Err(VlessRawFailure::new(
                    Phase::ResponseHeader,
                    Kind::Io(io::ErrorKind::InvalidData),
                ));
            };
            buf.extend_from_slice(read_slice);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };

        let (header_slice, after_hdr) = buf.split_at_checked(hdr_end).ok_or_else(|| {
            VlessRawFailure::new(Phase::ResponseHeader, Kind::Io(io::ErrorKind::InvalidData))
        })?;
        validate_h1_connect_status(header_slice)?;
        facts.update(|s| s.response_validated_at = Some(Instant::now()));
        let prefix = after_hdr
            .get(4..)
            .filter(|rest| !rest.is_empty())
            .map_or_else(Bytes::new, Bytes::copy_from_slice);
        Ok(prefix)
    }

    async fn open_h2_connect_stream(
        &self,
        mut client: ReadyH2Client,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> Result<ProxyUploadReady, VlessRawFailure> {
        let authority = format_target_authority(target);
        let uri: Uri = authority
            .parse()
            .map_err(|_| facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)))?;
        let mut req_builder = Request::builder().method(Method::CONNECT).uri(uri);
        if let Some(auth) = &self.basic_auth_header
            && let Ok(val) = HeaderValue::from_str(auth)
        {
            req_builder = req_builder.header(http::header::PROXY_AUTHORIZATION, val);
        }
        for (name, value) in self.plan.headers() {
            if let (Ok(hdr), Ok(val)) = (
                HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes()),
                HeaderValue::from_str(value),
            ) {
                req_builder = req_builder.header(hdr, val);
            }
        }
        let request = req_builder
            .body(())
            .map_err(|_| facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)))?;
        #[cfg(feature = "tun-tcp")]
        if let Some(lease) = &client.lease {
            facts.install_network_cancellation_probe(lease.cancellation_probe());
        }
        // Readiness can race a topology change. Serialize the final CONNECT
        // submission against that change, not the lifetime of existing streams.
        let submitted = self.platform.network_authority().with_establishment_admission(
            client.lease.as_ref(), client.scope, || client.sender.send_request(request, false),
        );
        let (resp_fut, send_stream) = submitted
            .map_err(super::proxy_admission_failure)
            .and_then(|res| res.map_err(|e| VlessRawFailure::io(Phase::RequestHeader, &h2_to_io_error(&e))))
            .map_err(|error| {
                self.evict_h2_generation(client.generation);
                facts.fail(error)
            })?;
        facts.update(|s| s.request_submitted_at = Some(Instant::now()));

        let response = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::ResponseHeader, Kind::Cancelled))),
            () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::ResponseHeader, Kind::Deadline))),
            res = resp_fut => res.map_err(|e| facts.fail(VlessRawFailure::io(Phase::ResponseHeader, &h2_to_io_error(&e))))?,
        };
        if !response.status().is_success() {
            let status = response.status();
            let kind = if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED
                || status == StatusCode::UNAUTHORIZED
                || status == StatusCode::FORBIDDEN
            {
                Kind::Authentication
            } else {
                Kind::Io(io::ErrorKind::ConnectionRefused)
            };
            return Err(facts.fail(VlessRawFailure::new(Phase::ResponseHeader, kind)));
        }
        facts.update(|s| s.response_validated_at = Some(Instant::now()));
        let recv_stream = response.into_body();
        Ok(ProxyUploadReady {
            reader: ProxyStreamReader::H2(Box::new(ProxyH2Reader {
                recv: recv_stream,
                current: Bytes::new(),
                recv_closed: false,
                facts: Arc::clone(&facts),
                counters: Arc::clone(&self.counters),
                _driver: Arc::clone(&client.driver),
            })),
            writer: ProxyStreamWriter::H2(Box::new(ProxyH2Writer {
                send: Some(send_stream),
                facts,
                counters: Arc::clone(&self.counters),
                finished_upload: None,
                closed: false,
                driver: client.driver,
            })),
            network_lease_id: client.lease.as_ref().map(crate::PathLease::id),
        })
    }
}

fn validate_h1_connect_status(header_slice: &[u8]) -> Result<(), VlessRawFailure> {
    let first_line_end = header_slice
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(header_slice.len());
    let first_line = header_slice.get(..first_line_end).unwrap_or(header_slice);
    let Ok(status_line) = std::str::from_utf8(first_line) else {
        return Err(VlessRawFailure::new(
            Phase::ResponseHeader,
            Kind::Io(io::ErrorKind::InvalidData),
        ));
    };
    let mut parts = status_line.split_ascii_whitespace();
    let Some(version) = parts.next() else {
        return Err(VlessRawFailure::new(
            Phase::ResponseHeader,
            Kind::Io(io::ErrorKind::InvalidData),
        ));
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(VlessRawFailure::new(
            Phase::ResponseHeader,
            Kind::ProtocolVersion,
        ));
    }
    let Some(code_str) = parts.next() else {
        return Err(VlessRawFailure::new(
            Phase::ResponseHeader,
            Kind::Io(io::ErrorKind::InvalidData),
        ));
    };
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VlessRawFailure::new(Phase::ResponseHeader, Kind::Io(io::ErrorKind::InvalidData)));
    }
    let Ok(code) = code_str.parse::<u16>() else {
        return Err(VlessRawFailure::new(
            Phase::ResponseHeader,
            Kind::Io(io::ErrorKind::InvalidData),
        ));
    };
    if !(200..300).contains(&code) {
        let kind = if code == 407 || code == 401 || code == 403 {
            Kind::Authentication
        } else {
            Kind::Io(io::ErrorKind::ConnectionRefused)
        };
        return Err(VlessRawFailure::new(Phase::ResponseHeader, kind));
    }
    Ok(())
}


impl fmt::Debug for HttpOutboundEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpOutboundEndpoint")
            .field(
                "port",
                &self.plan.endpoint().network().map(|(_, port)| port),
            )
            .field("http_version", &self.plan.http_version())
            .finish_non_exhaustive()
    }
}

/// REALITY uses the configured HTTP proxy version even when the server omits
/// ALPN. Ordinary TLS checks the negotiated version before sending CONNECT.
#[must_use]
fn http_outbound_alpn_is_compatible(
    version: HttpProxyVersion,
    security: crate::VlessRawSecurity,
    alpn: Option<&[u8]>,
) -> bool {
    match security {
        crate::VlessRawSecurity::Plain | crate::VlessRawSecurity::Reality => true,
        crate::VlessRawSecurity::Tls => match version {
            HttpProxyVersion::H1 => matches!(alpn, None | Some(b"" | b"http/1.1")),
            HttpProxyVersion::H2 => alpn == Some(b"h2"),
        },
    }
}

#[cfg(all(windows, test))]
mod tfo_tests;

#[cfg(test)]
mod h2_admission_tests;

#[cfg(test)]
mod http_outbound_alpn_tests {
    use super::*;

    #[test]
    fn http_outbound_alpn_skips_post_auth_rejection_on_reality_and_keeps_tls_strict() {
        for (alpn, tls_h1, tls_h2) in [
            (None, true, false),
            (Some(b"".as_slice()), true, false),
            (Some(b"http/1.1".as_slice()), true, false),
            (Some(b"h2".as_slice()), false, true),
            (Some(b"h3".as_slice()), false, false),
        ] {
            assert!(http_outbound_alpn_is_compatible(
                HttpProxyVersion::H1,
                crate::VlessRawSecurity::Plain,
                alpn,
            ));
            assert!(http_outbound_alpn_is_compatible(
                HttpProxyVersion::H2,
                crate::VlessRawSecurity::Plain,
                alpn,
            ));
            assert!(http_outbound_alpn_is_compatible(
                HttpProxyVersion::H1,
                crate::VlessRawSecurity::Reality,
                alpn,
            ));
            assert!(http_outbound_alpn_is_compatible(
                HttpProxyVersion::H2,
                crate::VlessRawSecurity::Reality,
                alpn,
            ));
            assert_eq!(
                http_outbound_alpn_is_compatible(
                    HttpProxyVersion::H1,
                    crate::VlessRawSecurity::Tls,
                    alpn,
                ),
                tls_h1
            );
            assert_eq!(
                http_outbound_alpn_is_compatible(
                    HttpProxyVersion::H2,
                    crate::VlessRawSecurity::Tls,
                    alpn,
                ),
                tls_h2
            );
        }
    }
}

#[cfg(test)]
mod http_outbound_wire_window_tests {
    use tokio::sync::oneshot;
    use weneed_routing_core::{FirstAddress, Host, Network};

    use super::*;
    use crate::h2_client_receive_windows::test_support::{
        H2_FRAME_SETTINGS, H2_SETTING_ENABLE_PUSH, H2_SETTING_INITIAL_WINDOW_SIZE,
        H2_SETTING_MAX_CONCURRENT_STREAMS, H2_SETTING_MAX_HEADER_LIST_SIZE,
        RFC9113_DEFAULT_WINDOW_BYTES, WIRE_TEST_TIMEOUT, build_in_memory_h2_tls_fixture,
        serve_raw_h2_first_flight_inspector,
    };
    use crate::native_socks_transport::NativeSocksRead;

    #[tokio::test]
    async fn http_outbound_h2_connect_first_flight_advertises_receive_windows_and_disables_push() {
        let server_name = "h2connect.window.test";
        let (ca_pem, server_tls) = build_in_memory_h2_tls_fixture(
            "HTTP2-Proxy-Window-Test-CA",
            server_name,
            vec![b"h2".to_vec()],
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = listener
            .local_addr()
            .expect("query listener address")
            .port();
        let (client_done_tx, client_done_rx) = oneshot::channel();
        let server_task = tokio::spawn(serve_raw_h2_first_flight_inspector(
            listener,
            server_tls,
            b"tunnel-ready",
            client_done_rx,
        ));

        let config_json = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 1080 },
                "settings": { "udpRelay": false }
            }],
            "outbound": [{
                "tag": "h2-proxy-out",
                "protocol": "http",
                "server": { "address": "127.0.0.1", "port": port },
                "settings": { "httpVersion": "h2" },
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": server_name,
                        "alpn": ["h2"],
                        "trust": { "caCerts": [ca_pem] },
                        "trustAutoReload": false
                    }
                }
            }],
            "route": { "final": "h2-proxy-out" }
        });
        let plan = weneed_config_adapter::parse_native_config_json(
            &serde_json::to_string(&config_json).expect("serialize HTTP/2 outbound config"),
        )
        .expect("parse HTTP/2 outbound config");

        let platform = PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let endpoint = HttpOutboundEndpoint::prepare(
            &plan.outbounds()[0],
            platform,
            None,
            Arc::new(RawCounters::default()),
            None,
            Arc::new(FirstAddress),
        )
        .expect("prepare HTTP/2 outbound endpoint");

        let cancel = CancellationToken::new();
        let deadline = Instant::now() + WIRE_TEST_TIMEOUT;
        let target = Destination::new(
            Network::Tcp,
            Host::Ip("198.51.100.42".parse().expect("parse destination IPv4")),
            443,
        );

        let mut tunnel = tokio::time::timeout(
            WIRE_TEST_TIMEOUT,
            endpoint.begin_h2_pooled(
                &target,
                deadline,
                &cancel,
                Arc::new(RawSessionFacts::new()),
                None,
            ),
        )
        .await
        .expect("HTTP/2 CONNECT handshake must finish within timeout")
        .expect("HTTP/2 CONNECT handshake must succeed");

        assert_eq!(
            crate::native_socks_transport::NativeSocksWrite::preferred_write_chunk(&tunnel.writer),
            Some(16_384 - 9),
        );
        {
            let cached = endpoint.h2_cached.lock().expect("cached parent");
            let parent = cached.as_ref().expect("fresh connection entered pool");
            let ProxyStreamWriter::H2(writer) = &tunnel.writer else {
                panic!("CONNECT must use HTTP/2");
            };
            assert!(Arc::ptr_eq(&parent.driver, &writer.driver));
        }

        let mut received = [0_u8; 12];
        let read_len = tokio::time::timeout(
            WIRE_TEST_TIMEOUT,
            NativeSocksRead::read(&mut tunnel.reader, &mut received),
        )
        .await
        .expect("tunnel read within timeout")
        .expect("read tunnel greeting from raw HTTP/2 peer");
        assert_eq!(&received[..read_len], b"tunnel-ready");
        drop(tunnel);
        endpoint.shutdown_pool().await;
        client_done_tx
            .send(())
            .expect("signal raw HTTP/2 peer after client completion");

        let capture = tokio::time::timeout(WIRE_TEST_TIMEOUT, server_task)
            .await
            .expect("raw HTTP/2 peer must finish within timeout")
            .expect("join raw HTTP/2 peer task");

        assert_eq!(
            capture.first_frame_kind, H2_FRAME_SETTINGS,
            "client connection preface must immediately start with SETTINGS"
        );
        assert_eq!(capture.request_stream_id, 1);
        assert_eq!(
            capture
                .settings
                .get(&H2_SETTING_INITIAL_WINDOW_SIZE)
                .copied(),
            Some(2_097_152),
            "HTTP/2 CONNECT outbound must advertise 2 MiB SETTINGS_INITIAL_WINDOW_SIZE"
        );
        assert_eq!(
            capture.settings.get(&H2_SETTING_ENABLE_PUSH).copied(),
            Some(0),
            "HTTP/2 CONNECT outbound must advertise SETTINGS_ENABLE_PUSH = 0"
        );
        assert_eq!(
            capture
                .settings
                .get(&H2_SETTING_MAX_CONCURRENT_STREAMS)
                .copied(),
            Some(0),
            "HTTP/2 CONNECT outbound must advertise SETTINGS_MAX_CONCURRENT_STREAMS = 0"
        );
        assert_eq!(
            capture
                .settings
                .get(&H2_SETTING_MAX_HEADER_LIST_SIZE)
                .copied(),
            Some(H2_PROXY_MAX_HEADER_LIST_BYTES),
            "HTTP/2 CONNECT outbound must preserve 16 KiB SETTINGS_MAX_HEADER_LIST_SIZE"
        );
        assert_eq!(
            capture.connection_window_increment,
            4_194_304 - RFC9113_DEFAULT_WINDOW_BYTES,
            "HTTP/2 CONNECT outbound must send Stream 0 WINDOW_UPDATE increment 4_128_769 (4 MiB - 65,535)"
        );
        assert_eq!(capture.connection_window_increment, 4_128_769);
    }
}

#[cfg(test)]
#[path = "../unit_tests/proxy_connect_status_code_tests.rs"]
mod proxy_connect_status_code_tests;
