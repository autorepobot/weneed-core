// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Prepared `AnyTLS` RAW/TLS/PLAIN/REALITY/Unix endpoint and its per-outbound client registry.
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_anytls_session::{PaddingScheme, TargetAddress};
use weneed_config_adapter::{
    AnyTlsUdpEncoding, OutboundHandlerPlan, OutboundProtocolPlan, StreamNetwork,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host};

use crate::anytls_client::{AnyTlsClient, AnyTlsClientOptions, AnyTlsConnection, AnyTlsConnector};
use crate::anytls_client::{AnyTlsPoolObserver, AnyTlsPoolSnapshot};
use crate::anytls_stream::AnyTlsUploadReady;
use crate::vless_raw_io::{EstablishmentAdmission, OwnedRawIo, RawIo};
use crate::vless_raw_native::{
    PhysicalDial, RawEndpointPrepareContext, StreamSecurity, VlessRawPrepareError,
};
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase, VlessRawSecurity, record_protocol_failure,
};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

#[derive(Clone, Default)]
pub struct AnyTlsRegistry {
    clients: Vec<(usize, AnyTlsClient)>,
}

impl AnyTlsRegistry {
    #[must_use]
    pub fn idle_drain(&self) -> crate::anytls_client::IdleDrain {
        crate::anytls_client::IdleDrain::new(self.clients.iter().map(|(_, client)| client))
    }

    pub fn register(&mut self, outbound_index: usize, client: AnyTlsClient) {
        self.clients.push((outbound_index, client));
    }

    #[must_use]
    pub fn observers(&self) -> Vec<(usize, AnyTlsPoolObserver)> {
        self.clients
            .iter()
            .map(|(index, client)| (*index, client.observer()))
            .collect()
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<AnyTlsPoolSnapshot> {
        self.observers()
            .iter()
            .filter_map(|(index, observer)| observer.snapshot(*index))
            .collect()
    }

    /// Cancels and joins every physical owner before the shared runtime exits.
    pub async fn shutdown(&self) {
        for (_, client) in &self.clients {
            client.shutdown().await;
        }
    }
}

#[derive(Clone)]
pub struct AnyTlsEndpoint {
    client: AnyTlsClient,
    counters: Arc<RawCounters>,
    tcp_relay: bool,
    udp_relay: bool,
    udp_encoding: AnyTlsUdpEncoding,
    security: VlessRawSecurity,
}

impl AnyTlsEndpoint {
    /// Prepares an `AnyTLS` outbound endpoint from a validated handler plan.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if the transport, security, padding scheme, or platform coverage is unsupported or invalid.
    pub fn prepare(
        outbound: &OutboundHandlerPlan,
        ctx: RawEndpointPrepareContext<'_>,
    ) -> Result<Self, VlessRawPrepareError> {
        let unsupported = VlessRawPrepareError::Unsupported;
        if outbound
            .mux()
            .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
        {
            return Err(unsupported("outer mux"));
        }
        let OutboundProtocolPlan::AnyTls(anytls) = outbound.protocol() else {
            return Err(unsupported("non-AnyTLS outbound"));
        };
        if let Some(stream) = outbound.stream() {
            if stream.network() != StreamNetwork::Tcp || stream.xhttp().is_some() {
                return Err(unsupported("AnyTLS requires RAW transport"));
            }
            if stream.address().is_some() || stream.port().is_some() {
                return Err(unsupported("stream address/port override"));
            }
        }
        let security = StreamSecurity::prepare(
            outbound
                .stream()
                .map(weneed_config_adapter::StreamPlan::security),
            ctx.client,
            &ctx.platform,
            &[b"h2", b"http/1.1"],
        )?;
        let security_tag = security.kind();
        let physical = PhysicalDial::prepare_stream(
            outbound,
            &ctx,
            security,
            PlatformNetworkPurpose::AnyTlsTcp,
        )?;
        let scheme = Arc::new(
            PaddingScheme::parse_strict_lines(anytls.padding_scheme())
                .map_err(|_| VlessRawPrepareError::Configuration("invalid AnyTLS paddingScheme"))?,
        );
        let pool = anytls.session_pool();
        let mut client_metadata = Vec::new();
        if !anytls.client_metadata().is_empty() {
            client_metadata.push((Box::from("client"), Box::from(anytls.client_metadata())));
        }
        let options = AnyTlsClientOptions {
            scheme,
            accept_server_padding_update: anytls.accept_server_padding_update(),
            client_metadata,
            pool_enabled: pool.enabled,
            idle_check_interval: Duration::from_secs(pool.check_interval_secs),
            idle_timeout: Duration::from_secs(pool.idle_timeout_secs),
            min_idle: pool.min_idle_sessions,
            max_idle: (pool.max_idle_sessions > 0).then_some(pool.max_idle_sessions),
            ntp_clock: ctx
                .runtime
                .as_ref()
                .map(|owner| Arc::clone(owner.ntp_clock)),
        };

        let platform = ctx.platform;
        let counters = ctx.counters;
        let connector_counters = Arc::clone(&counters);
        let connector: AnyTlsConnector =
            Arc::new(move |deadline, cancel, facts, expected_scope| {
                let physical = Arc::clone(&physical);
                let counters = Arc::clone(&connector_counters);
                let platform = platform.clone();
                Box::pin(async move {
                    let result = physical
                        .connect_parent(deadline, &cancel, &facts, expected_scope)
                        .await;
                    result
                        .and_then(|(io, scope, meta)| {
                            build_anytls_connection(&platform, io, scope, &facts, &counters, meta)
                        })
                        .map_err(|failure| failure.with_protocol_if_unset("anytls"))
                })
            });
        let client = AnyTlsClient::new_with_options(
            connector,
            Arc::clone(&counters),
            anytls.password().as_bytes(),
            options,
        );
        Ok(Self {
            client,
            counters,
            tcp_relay: anytls.tcp_relay(),
            udp_relay: anytls.udp_relay(),
            udp_encoding: anytls.udp_encoding().unwrap_or_default(),
            security: security_tag,
        })
    }

    #[must_use]
    pub const fn supports_tcp(&self) -> bool {
        self.tcp_relay
    }

    #[must_use]
    pub const fn supports_udp(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn udp_encoding(&self) -> AnyTlsUdpEncoding {
        self.udp_encoding
    }

    #[must_use]
    pub fn client(&self) -> AnyTlsClient {
        self.client.clone()
    }

    pub fn set_ntp_clock(&mut self, clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>) {
        self.client.set_ntp_clock(clock);
    }

    /// Opens a scoped `AnyTLS` TCP stream to `target`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if TCP relay is disabled or opening the stream fails.
    pub async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<AnyTlsUploadReady, VlessRawFailure> {
        let _attempt = LiveGuard::new(&self.counters.attempts);
        if !self.supports_tcp() {
            return Err(record_protocol_failure(
                &facts,
                VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::Unsupported)),
                "anytls",
            ));
        }
        facts.update(|state| state.security = Some(self.security));
        let target = anytls_target(target)
            .map_err(|failure| record_protocol_failure(&facts, failure, "anytls"))?;
        self.client
            .open(target, deadline, cancel, Arc::clone(&facts), expected_scope)
            .await
            .map_err(|failure| record_protocol_failure(&facts, failure, "anytls"))
    }

    /// Opens a single-target `AnyTLS` UDP-over-TCP stream.
    ///
    /// # Errors
    /// Returns [`crate::udp_hooks::UdpDispatchError`] if UDP relay is disabled or stream setup fails.
    #[cfg(feature = "udp-relay")]
    pub async fn open_udp(
        &self,
        logical: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<crate::udp_hooks::UdpConnection, crate::udp_hooks::UdpDispatchError> {
        self.open_udp_with_mode(logical, false, deadline, cancel, expected_scope)
            .await
    }

    /// Opens an `AnyTLS` UDP-over-TCP stream.
    ///
    /// When `allow_multi_target` is true:
    /// - `SingUotV2` opens a multi-target Full-Cone `isConnect = 0` `UoT` v2 stream;
    /// - `SingUotV1` opens a multi-target Full-Cone `AddrParser` `UoT` v1 stream;
    ///
    /// Both convert cleanly via `try_into_multi_target()`.
    /// Single-target / `udpConnect` / `perTarget` sessions use `isConnect = 1` (v2) or fixed-addr
    /// single-target wrapping (v1).
    ///
    /// # Errors
    /// Returns [`crate::udp_hooks::UdpDispatchError`] if UDP relay is disabled, address encoding fails,
    /// or opening the underlying `AnyTLS` stream fails.
    #[cfg(feature = "udp-relay")]
    pub async fn open_udp_with_mode(
        &self,
        logical: &Destination,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<crate::udp_hooks::UdpConnection, crate::udp_hooks::UdpDispatchError> {
        use crate::anytls_uot::{
            AnyTlsUdpClientReader, AnyTlsUdpClientWriter, AnyTlsUdpMultiReader,
            AnyTlsUdpMultiWriter, encode_addr_parser_dest, encode_socks5_addr,
        };
        use crate::udp_hooks::{UdpConnection, UdpDispatchError};

        if !self.supports_udp() {
            return Err(UdpDispatchError::Unsupported);
        }
        let facts = Arc::new(RawSessionFacts::new());
        facts.update(|state| state.security = Some(self.security));
        let use_multi = allow_multi_target;
        let (target, initial_payload, fixed_addr) = match self.udp_encoding {
            AnyTlsUdpEncoding::SingUotV2 if use_multi => {
                let mut init = Vec::with_capacity(16);
                init.push(0x00); // isConnect = 0 (multi-target Full-Cone datagram mode)
                let dummy = Destination::new(
                    weneed_routing_core::Network::Udp,
                    Host::Ip(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    0,
                );
                encode_socks5_addr(&mut init, &dummy).map_err(|_| UdpDispatchError::Wire)?;
                (TargetAddress::uot_v2(), init, Vec::new())
            }
            AnyTlsUdpEncoding::SingUotV2 => {
                let mut init = Vec::with_capacity(64);
                init.push(0x01); // isConnect = 1
                encode_socks5_addr(&mut init, logical).map_err(|_| UdpDispatchError::Wire)?;
                (TargetAddress::uot_v2(), init, Vec::new())
            }
            AnyTlsUdpEncoding::SingUotV1 if use_multi => {
                (TargetAddress::uot_v1(), Vec::new(), Vec::new())
            }
            AnyTlsUdpEncoding::SingUotV1 => {
                let mut fixed_addr = Vec::with_capacity(64);
                encode_addr_parser_dest(&mut fixed_addr, logical)
                    .map_err(|_| UdpDispatchError::Wire)?;
                (TargetAddress::uot_v1(), Vec::new(), fixed_addr)
            }
        };
        let ready = self
            .client
            .open_with_initial_payload(target, &initial_payload, deadline, cancel, facts, expected_scope)
            .await
            .map_err(|failure| match failure.kind {
                Kind::Cancelled => UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled),
                Kind::Deadline => UdpDispatchError::Dispatch(crate::TcpDispatchError::DeadlineExceeded),
                Kind::Platform(err) => UdpDispatchError::Platform(err),
                _ => UdpDispatchError::Wire,
            })?;
        if use_multi {
            return Ok(UdpConnection::from_boxed(Box::new(AnyTlsMultiUdpConnection {
                reader: AnyTlsUdpMultiReader::new(ready.reader),
                writer: AnyTlsUdpMultiWriter::new(ready.writer),
                default_target: logical.clone(),
            })));
        }
        let (reader, writer) = match self.udp_encoding {
            AnyTlsUdpEncoding::SingUotV2 => (
                AnyTlsUdpClientReader::v2_connect(ready.reader),
                AnyTlsUdpClientWriter::v2_connect(ready.writer),
            ),
            AnyTlsUdpEncoding::SingUotV1 => (
                AnyTlsUdpClientReader::v1(ready.reader),
                AnyTlsUdpClientWriter::v1(ready.writer, fixed_addr),
            ),
        };
        Ok(UdpConnection::from_parts(
            Box::new(AnyTlsUdpReaderAdapter(reader)),
            Box::new(AnyTlsUdpWriterAdapter(writer)),
            None,
            #[cfg(feature = "transport-mkcp")]
            None,
        ))
    }
}

#[cfg(feature = "udp-relay")]
struct AnyTlsMultiReaderAdapter(crate::anytls_uot::AnyTlsUdpMultiReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolMultiTargetUdpReader for AnyTlsMultiReaderAdapter {
    fn recv_with_addr(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(Destination, Vec<u8>), crate::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async move { self.0.recv_with_addr().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct AnyTlsMultiWriterAdapter(crate::anytls_uot::AnyTlsUdpMultiWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolMultiTargetUdpWriter for AnyTlsMultiWriterAdapter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move { self.0.send_to(target, payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct AnyTlsMultiSingleReaderAdapter(crate::anytls_uot::AnyTlsUdpMultiReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpReader for AnyTlsMultiSingleReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<Vec<u8>, crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move {
            self.0
                .recv_with_addr()
                .await
                .map(|(_, payload)| payload)
                .map_err(Into::into)
        })
    }
}

#[cfg(feature = "udp-relay")]
struct AnyTlsMultiSingleWriterAdapter {
    writer: crate::anytls_uot::AnyTlsUdpMultiWriter,
    default_target: Destination,
}

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpWriter for AnyTlsMultiSingleWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move {
            self.writer
                .send_to(&self.default_target, payload)
                .await
                .map_err(Into::into)
        })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move { self.writer.close().await.map_err(Into::into) })
    }
    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move { self.writer.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct AnyTlsMultiUdpConnection {
    reader: crate::anytls_uot::AnyTlsUdpMultiReader,
    writer: crate::anytls_uot::AnyTlsUdpMultiWriter,
    default_target: Destination,
}

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpConnection for AnyTlsMultiUdpConnection {
    fn lease(&self) -> Option<crate::PathLease> {
        None
    }
    fn split_boxed(
        self: Box<Self>,
    ) -> (crate::udp_hooks::UdpReader, crate::udp_hooks::UdpWriter) {
        let conn = *self;
        (
            crate::udp_hooks::UdpReader::new(Box::new(AnyTlsMultiSingleReaderAdapter(
                conn.reader,
            ))),
            crate::udp_hooks::UdpWriter::new(Box::new(AnyTlsMultiSingleWriterAdapter {
                writer: conn.writer,
                default_target: conn.default_target,
            })),
        )
    }
    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<
        (
            Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpReader>,
            Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpWriter>,
        ),
        Box<dyn crate::udp_hooks::ProtocolUdpConnection>,
    > {
        let conn = *self;
        Ok((
            Box::new(AnyTlsMultiReaderAdapter(conn.reader)),
            Box::new(AnyTlsMultiWriterAdapter(conn.writer)),
        ))
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send) {
        self
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
        self
    }
}

#[cfg(feature = "udp-relay")]
struct AnyTlsUdpReaderAdapter(crate::anytls_uot::AnyTlsUdpClientReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpReader for AnyTlsUdpReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<Vec<u8>, crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move { self.0.recv().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct AnyTlsUdpWriterAdapter(crate::anytls_uot::AnyTlsUdpClientWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpWriter for AnyTlsUdpWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move { self.0.send(payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::udp_hooks::UdpDispatchError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

fn build_anytls_connection(
    platform: &PlatformNetwork,
    io: RawIo,
    scope: Option<crate::ResolverScope>,
    facts: &Arc<RawSessionFacts>,
    counters: &Arc<RawCounters>,
    meta: crate::vless_raw_native::TlsSessionMeta,
) -> Result<AnyTlsConnection, VlessRawFailure> {
    let lease = io
        .network_lease()
        .cloned()
        .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
    platform
        .network_authority()
        .publish_candidate(&lease)
        .map_err(|error| {
            VlessRawFailure::new(
                Phase::Connect,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            )
        })?;
    let admission = EstablishmentAdmission::new(
        platform.network_authority().clone(),
        scope,
        Some(lease.clone()),
        true,
    );
    let effective_max_plaintext =
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
    let owned = OwnedRawIo::new(io, Arc::clone(facts), counters)
        .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?
        .with_establishment_admission(admission.clone());
    let conn = AnyTlsConnection::new_with_network(
        Box::new(owned),
        Some(admission),
        platform.network_authority().clone(),
        lease,
    )
    .with_effective_max_plaintext(effective_max_plaintext);
    Ok(
        if meta.tls_auth_gen.is_some()
            || meta.client_cert_gen.is_some()
            || meta.cert_not_after_unix_secs.is_some()
        {
            conn.with_tls_meta(
                meta.tls_auth_gen,
                meta.client_cert_gen,
                meta.cert_not_after_unix_secs,
            )
        } else {
            conn
        },
    )
}

fn anytls_target(target: &Destination) -> Result<TargetAddress, VlessRawFailure> {
    match target.host() {
        Host::Ip(IpAddr::V4(address)) => Ok(TargetAddress::Ipv4 {
            address: address.octets(),
            port: target.port(),
        }),
        Host::Ip(IpAddr::V6(address)) => Ok(TargetAddress::Ipv6 {
            address: address.octets(),
            port: target.port(),
        }),
        Host::Domain(domain) => TargetAddress::domain(domain.as_str(), target.port())
            .map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)),
    }
}

#[cfg(test)]
mod protocol_label_tests {
    use super::*;
    use std::net::Ipv4Addr;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::Network;

    use crate::{AllowAllSocketPolicy, PlatformNetworkCoverage};

    #[tokio::test]
    async fn anytls_begin_scoped_tags_failures_with_anytls_protocol() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18299},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "proxy-anytls",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 1},
                "security": {"type": "none"},
                "settings": {"password": "unit-test-anytls-password"}
            }],
            "route": {"final": "proxy-anytls"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let outbound = &plan.outbounds()[0];
        let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::AnyTlsTcp);
        let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage);
        let endpoint = AnyTlsEndpoint::prepare(
            outbound,
            RawEndpointPrepareContext::standalone(platform, Arc::new(RawCounters::default())),
        )
        .expect("prepare local AnyTLS client");

        let dest = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let facts = Arc::new(RawSessionFacts::new());
        let cancel = CancellationToken::new();
        cancel.cancel();

        let failure = endpoint
            .begin_scoped(
                &dest,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Arc::clone(&facts),
                None,
            )
            .await
            .err()
            .expect("pre-cancelled AnyTLS begin_scoped must fail");
        assert_eq!(failure.protocol, Some("anytls"));
        assert_eq!(
            facts.snapshot().first_failure.unwrap().protocol,
            Some("anytls")
        );
        let rendered = failure.to_string();
        assert!(
            rendered.starts_with("anytls "),
            "expected 'anytls ' prefix, got: {rendered}"
        );
        assert!(
            !rendered.contains("VLESS raw"),
            "AnyTLS error must never emit 'VLESS raw': {rendered}"
        );
    }
}
