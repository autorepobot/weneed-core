// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Prepared `AnyTLS` RAW/TLS/PLAIN/REALITY/Unix endpoint and its per-outbound client registry.
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_anytls_session::{PaddingScheme, TargetAddress};
use weneed_config_adapter::{
    AnyTlsServerEndpoint, AnyTlsUdpEncoding, DirectDialSources, OutboundHandlerPlan,
    OutboundProtocolPlan, RealityPlan, SendThroughAddressPlan, StreamNetwork, StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Destination, Host};

use crate::anytls_client::{
    AnyTlsClient, AnyTlsClientOptions, AnyTlsConnection, AnyTlsConnector,
};
#[cfg(feature = "tun-tcp")]
use crate::anytls_client::{AnyTlsPoolObserver, AnyTlsPoolSnapshot};
use crate::anytls_stream::AnyTlsUploadReady;
#[cfg(unix)]
use crate::unix_outbound::UnixDialBuffers;
use crate::vless_raw_io::{EstablishmentAdmission, OwnedRawIo, RawIo};
#[cfg(unix)]
use crate::vless_raw_native::connect_unix_transport_with_ctx;
use crate::vless_raw_native::{
    PreparedTlsClient, RawTransportDialContext, TlsHandshakeContext, VlessRawPrepareError,
    connect_detour_destination_transport_with_ctx, connect_reality_client_io_candidates_with_ctx,
};
use crate::CoreVlessClientConfig;
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase, VlessRawSecurity, record_protocol_failure,
};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, RealityClientConnector};

#[derive(Clone, Default)]
pub struct AnyTlsRegistry {
    clients: Vec<(usize, AnyTlsClient)>,
}

impl AnyTlsRegistry {
    pub fn register(&mut self, outbound_index: usize, client: AnyTlsClient) {
        self.clients.push((outbound_index, client));
    }

    #[cfg(feature = "tun-tcp")]
    #[must_use]
    pub fn observers(&self) -> Vec<(usize, AnyTlsPoolObserver)> {
        self.clients
            .iter()
            .map(|(index, client)| (*index, client.observer()))
            .collect()
    }

    #[cfg(feature = "tun-tcp")]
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
    security: AnyTlsSecurityTag,
}

#[derive(Clone, Copy)]
enum AnyTlsSecurityTag {
    Plain,
    Tls,
    Reality,
}

impl From<AnyTlsSecurityTag> for VlessRawSecurity {
    fn from(tag: AnyTlsSecurityTag) -> Self {
        match tag {
            AnyTlsSecurityTag::Plain => Self::Plain,
            AnyTlsSecurityTag::Tls => Self::Tls,
            AnyTlsSecurityTag::Reality => Self::Reality,
        }
    }
}

impl AnyTlsEndpoint {
    /// Prepares an `AnyTLS` outbound endpoint from a validated handler plan.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if the transport, security, padding scheme, or platform coverage is unsupported or invalid.
    #[allow(
        clippy::too_many_lines,
        reason = "matches endpoint preparation ownership; the connector receives independent platform clones"
    )]
    pub fn prepare(
        outbound: &OutboundHandlerPlan,
        platform: PlatformNetwork,
        client_cfg: Option<&CoreVlessClientConfig>,
        counters: Arc<RawCounters>,
        resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
        selector: Arc<dyn AddressSelector>,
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
        let legacy_source = match outbound.send_through() {
            None => None,
            Some(source) if source.prefix().is_some() => {
                return Err(unsupported("sendThrough prefix"));
            }
            Some(source) => match source.address() {
                SendThroughAddressPlan::Ip(ip) => Some(*ip),
                _ => return Err(unsupported("sendThrough must be an IP literal")),
            },
        };

        let (
            target,
            native_sources,
            security,
            security_tag,
            options,
            tcp_relay,
            udp_relay,
            udp_encoding,
        ) = if let Some(native) = anytls.native() {
            let dial_opts = outbound.dial_options();
            let target = match native.endpoint() {
                AnyTlsServerEndpoint::Tcp { address, port } => {
                    let pass_domain_to_detour =
                        dial_opts.detour.is_some() && !dial_opts.has_explicit_domain_resolver;
                    let resolver = crate::server_resolution::ServerEndpointResolver::new(
                        address.clone(),
                        *port,
                        native.discovery().cloned(),
                        native.domain_resolver(),
                        pass_domain_to_detour,
                        true,
                        dial_opts.ip_strategy,
                        resolution_backend,
                        selector,
                        platform.network_authority().clone(),
                    );
                    PhysicalTarget::Tcp(PhysicalServer::Endpoint(resolver))
                }
                #[cfg(unix)]
                AnyTlsServerEndpoint::Unix { path } => PhysicalTarget::Unix(Box::from(path.as_ref())),
                #[cfg(not(unix))]
                AnyTlsServerEndpoint::Unix { .. } => {
                    return Err(unsupported("unixPath outbound requires Unix"));
                }
            };
            let (security, tag) = match outbound.stream().map(weneed_config_adapter::StreamPlan::security) {
                None | Some(StreamSecurityPlan::None) => {
                    (AnyTlsOutboundSecurity::Plain, AnyTlsSecurityTag::Plain)
                }
                Some(StreamSecurityPlan::Tls(tls)) => {
                    let raw = tls
                        .raw_client()
                        .ok_or(unsupported("raw TLS client configuration required"))?;
                    (
                        AnyTlsOutboundSecurity::Tls(Box::new(PreparedTlsClient::prepare(raw)?)),
                        AnyTlsSecurityTag::Tls,
                    )
                }
                Some(StreamSecurityPlan::Reality(RealityPlan::Client(plan))) => {
                    let cfg = client_cfg.ok_or(VlessRawPrepareError::Configuration(
                        "Reality client dependencies required",
                    ))?;
                    let connector = RealityClientConnector::from_plan_with_platform_and_alpn(
                        plan,
                        cfg.client_version(),
                        Arc::clone(cfg.crypto_provider()),
                        Arc::clone(cfg.fallback_verifier()),
                        cfg.reality_deadlines(),
                        platform.clone(),
                        &[b"h2", b"http/1.1"],
                    )
                    .map_err(|_| VlessRawPrepareError::Configuration("invalid Reality client plan"))?;
                    (
                        AnyTlsOutboundSecurity::Reality(Arc::new(connector)),
                        AnyTlsSecurityTag::Reality,
                    )
                }
                _ => return Err(unsupported("AnyTLS supports only none, tls, or client reality")),
            };
            let scheme = Arc::new(
                PaddingScheme::parse_strict_lines(native.padding_scheme()).map_err(|_| {
                    VlessRawPrepareError::Configuration("invalid AnyTLS paddingScheme")
                })?,
            );
            let pool = native.session_pool();
            let mut client_metadata = Vec::new();
            if !native.client_metadata().is_empty() {
                client_metadata.push((Box::from("client"), Box::from(native.client_metadata())));
            }
            let opts = AnyTlsClientOptions {
                scheme,
                accept_server_padding_update: native.accept_server_padding_update(),
                client_metadata,
                pool_enabled: pool.enabled,
                idle_check_interval: Duration::from_secs(pool.check_interval_secs),
                idle_timeout: Duration::from_secs(pool.idle_timeout_secs),
                min_idle: pool.min_idle_sessions,
                max_idle: (pool.max_idle_sessions > 0).then_some(pool.max_idle_sessions),
                ntp_clock: crate::live_reload::current_registry().map(|reg| reg.ntp_clock()),
            };
            (
                target,
                native.dial_sources(),
                security,
                tag,
                opts,
                native.tcp_relay(),
                native.udp_relay(),
                native.udp_encoding().unwrap_or_default(),
            )
        } else {
            let stream = outbound
                .stream()
                .ok_or(unsupported("AnyTLS requires RAW/TLS streamSettings"))?;
            let StreamSecurityPlan::Tls(tls) = stream.security() else {
                return Err(unsupported("AnyTLS requires ordinary TLS"));
            };
            let tls = tls
                .raw_client()
                .ok_or(unsupported("raw TLS client configuration required"))?;
            let tls = PreparedTlsClient::prepare(tls)?;
            let dial_opts = outbound.dial_options();
            let pass_domain_to_detour =
                dial_opts.detour.is_some() && !dial_opts.has_explicit_domain_resolver;
            let server = PhysicalServer::Endpoint(
                crate::server_resolution::ServerEndpointResolver::new(
                    anytls.address().clone(),
                    anytls.port(),
                    None,
                    None,
                    pass_domain_to_detour,
                    true,
                    dial_opts.ip_strategy,
                    resolution_backend,
                    selector,
                    platform.network_authority().clone(),
                ),
            );
            let scheme = Arc::new(
                PaddingScheme::default_scheme().map_err(|_| {
                    VlessRawPrepareError::Configuration("invalid built-in AnyTLS paddingScheme")
                })?,
            );
            let opts = AnyTlsClientOptions {
                scheme,
                accept_server_padding_update: true,
                client_metadata: Vec::new(),
                pool_enabled: true,
                idle_check_interval: anytls.idle_session_check_interval(),
                idle_timeout: anytls.idle_session_timeout(),
                min_idle: anytls.min_idle_session(),
                max_idle: None,
                ntp_clock: crate::live_reload::current_registry().map(|reg| reg.ntp_clock()),
            };
            (
                PhysicalTarget::Tcp(server),
                DirectDialSources::default(),
                AnyTlsOutboundSecurity::Tls(Box::new(tls)),
                AnyTlsSecurityTag::Tls,
                opts,
                anytls.tcp_relay(),
                anytls.udp_relay(),
                AnyTlsUdpEncoding::SingUotV2,
            )
        };

        if matches!(target, PhysicalTarget::Tcp(_)) {
            platform
                .validate_coverage(&[PlatformNetworkPurpose::AnyTlsTcp])
                .map_err(VlessRawPrepareError::Platform)?;
            if matches!(security_tag, AnyTlsSecurityTag::Reality) {
                platform
                    .validate_coverage(&[PlatformNetworkPurpose::RealityTcp])
                    .map_err(VlessRawPrepareError::Platform)?;
            }
        }

        let physical = PhysicalAnyTlsEndpoint {
            target,
            #[cfg(unix)]
            unix_buffers: UnixDialBuffers::from_dial_options(outbound.dial_options()),
            legacy_source,
            native_sources,
            security,
            platform,
        };
        let connector_counters = Arc::clone(&counters);
        let connector: AnyTlsConnector =
            Arc::new(move |deadline, cancel, facts, expected_scope| {
                let physical = physical.clone();
                let counters = Arc::clone(&connector_counters);
                Box::pin(async move {
                    physical
                        .connect(deadline, &cancel, &facts, expected_scope, &counters)
                        .await
                        .map_err(|failure| failure.with_protocol_if_unset("anytls"))
                })
            });
        let client =
            AnyTlsClient::new_with_options(connector, Arc::clone(&counters), anytls.password().as_bytes(), options);
        Ok(Self {
            client,
            counters,
            tcp_relay,
            udp_relay,
            udp_encoding,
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

    pub fn set_ntp_clock(&mut self, clock: Option<Arc<crate::ntp_sync::NtpClock>>) {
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
        facts.update(|state| state.security = Some(self.security.into()));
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
    /// Returns [`crate::tun_udp_outbound::TunUdpError`] if UDP relay is disabled or stream setup fails.
    #[cfg(feature = "tun-tcp")]
    pub async fn open_udp(
        &self,
        logical: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<crate::tun_udp_outbound::TunUdpConnection, crate::tun_udp_outbound::TunUdpError> {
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
    /// Returns [`crate::tun_udp_outbound::TunUdpError`] if UDP relay is disabled, address encoding fails,
    /// or opening the underlying `AnyTLS` stream fails.
    #[cfg(feature = "tun-tcp")]
    pub async fn open_udp_with_mode(
        &self,
        logical: &Destination,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<crate::tun_udp_outbound::TunUdpConnection, crate::tun_udp_outbound::TunUdpError> {
        use crate::anytls_uot::{
            AnyTlsUdpClientReader, AnyTlsUdpClientWriter, AnyTlsUdpMultiReader,
            AnyTlsUdpMultiWriter, encode_addr_parser_dest, encode_socks5_addr,
        };
        use crate::tun_udp_outbound::{TunUdpConnection, TunUdpError};

        if !self.supports_udp() {
            return Err(TunUdpError::Unsupported);
        }
        let facts = Arc::new(RawSessionFacts::new());
        facts.update(|state| state.security = Some(self.security.into()));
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
                encode_socks5_addr(&mut init, &dummy).map_err(|_| TunUdpError::Wire)?;
                (TargetAddress::uot_v2(), init, Vec::new())
            }
            AnyTlsUdpEncoding::SingUotV2 => {
                let mut init = Vec::with_capacity(64);
                init.push(0x01); // isConnect = 1
                encode_socks5_addr(&mut init, logical).map_err(|_| TunUdpError::Wire)?;
                (TargetAddress::uot_v2(), init, Vec::new())
            }
            AnyTlsUdpEncoding::SingUotV1 if use_multi => {
                (TargetAddress::uot_v1(), Vec::new(), Vec::new())
            }
            AnyTlsUdpEncoding::SingUotV1 => {
                let mut fixed_addr = Vec::with_capacity(64);
                encode_addr_parser_dest(&mut fixed_addr, logical)
                    .map_err(|_| TunUdpError::Wire)?;
                (TargetAddress::uot_v1(), Vec::new(), fixed_addr)
            }
        };
        let ready = self
            .client
            .open_with_initial_payload(target, &initial_payload, deadline, cancel, facts, expected_scope)
            .await
            .map_err(|failure| match failure.kind {
                Kind::Cancelled => TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled),
                Kind::Deadline => TunUdpError::Dispatch(crate::TcpDispatchError::DeadlineExceeded),
                Kind::Platform(err) => TunUdpError::Platform(err),
                _ => TunUdpError::Wire,
            })?;
        if use_multi {
            return Ok(TunUdpConnection::from_boxed(Box::new(AnyTlsMultiUdpConnection {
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
        Ok(TunUdpConnection::from_parts(
            Box::new(AnyTlsUdpReaderAdapter(reader)),
            Box::new(AnyTlsUdpWriterAdapter(writer)),
            None,
            #[cfg(feature = "transport-mkcp")]
            None,
        ))
    }
}

#[cfg(feature = "tun-tcp")]
struct AnyTlsMultiReaderAdapter(crate::anytls_uot::AnyTlsUdpMultiReader);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolMultiTargetUdpReader for AnyTlsMultiReaderAdapter {
    fn recv_with_addr(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(Destination, Vec<u8>), crate::tun_udp_outbound::TunUdpError>,
    > {
        Box::pin(async move { self.0.recv_with_addr().await.map_err(Into::into) })
    }
}

#[cfg(feature = "tun-tcp")]
struct AnyTlsMultiWriterAdapter(crate::anytls_uot::AnyTlsUdpMultiWriter);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolMultiTargetUdpWriter for AnyTlsMultiWriterAdapter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move { self.0.send_to(target, payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "tun-tcp")]
struct AnyTlsMultiSingleReaderAdapter(crate::anytls_uot::AnyTlsUdpMultiReader);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolUdpReader for AnyTlsMultiSingleReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<Vec<u8>, crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move {
            self.0
                .recv_with_addr()
                .await
                .map(|(_, payload)| payload)
                .map_err(Into::into)
        })
    }
}

#[cfg(feature = "tun-tcp")]
struct AnyTlsMultiSingleWriterAdapter {
    writer: crate::anytls_uot::AnyTlsUdpMultiWriter,
    default_target: Destination,
}

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolUdpWriter for AnyTlsMultiSingleWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move {
            self.writer
                .send_to(&self.default_target, payload)
                .await
                .map_err(Into::into)
        })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move { self.writer.close().await.map_err(Into::into) })
    }
    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move { self.writer.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "tun-tcp")]
struct AnyTlsMultiUdpConnection {
    reader: crate::anytls_uot::AnyTlsUdpMultiReader,
    writer: crate::anytls_uot::AnyTlsUdpMultiWriter,
    default_target: Destination,
}

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolUdpConnection for AnyTlsMultiUdpConnection {
    fn lease(&self) -> Option<crate::PathLease> {
        None
    }
    fn split_boxed(
        self: Box<Self>,
    ) -> (crate::udp_hooks::TunUdpReader, crate::udp_hooks::TunUdpWriter) {
        let conn = *self;
        (
            crate::udp_hooks::TunUdpReader::new(Box::new(AnyTlsMultiSingleReaderAdapter(
                conn.reader,
            ))),
            crate::udp_hooks::TunUdpWriter::new(Box::new(AnyTlsMultiSingleWriterAdapter {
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

#[cfg(feature = "tun-tcp")]
struct AnyTlsUdpReaderAdapter(crate::anytls_uot::AnyTlsUdpClientReader);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolUdpReader for AnyTlsUdpReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<Vec<u8>, crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move { self.0.recv().await.map_err(Into::into) })
    }
}

#[cfg(feature = "tun-tcp")]
struct AnyTlsUdpWriterAdapter(crate::anytls_uot::AnyTlsUdpClientWriter);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolUdpWriter for AnyTlsUdpWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move { self.0.send(payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), crate::tun_udp_outbound::TunUdpError>> {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[derive(Clone)]
enum PhysicalTarget {
    Tcp(PhysicalServer),
    #[cfg(unix)]
    Unix(Box<str>),
}

#[derive(Clone)]
enum AnyTlsOutboundSecurity {
    Plain,
    Tls(Box<PreparedTlsClient>),
    Reality(Arc<RealityClientConnector>),
}

#[derive(Clone)]
struct PhysicalAnyTlsEndpoint {
    target: PhysicalTarget,
    #[cfg(unix)]
    unix_buffers: UnixDialBuffers,
    legacy_source: Option<IpAddr>,
    native_sources: DirectDialSources,
    security: AnyTlsOutboundSecurity,
    platform: PlatformNetwork,
}

impl PhysicalAnyTlsEndpoint {
    fn security_refs(&self) -> (Option<&RealityClientConnector>, Option<&PreparedTlsClient>) {
        match &self.security {
            AnyTlsOutboundSecurity::Plain => (None, None),
            AnyTlsOutboundSecurity::Tls(tls) => (None, Some(tls.as_ref())),
            AnyTlsOutboundSecurity::Reality(connector) => (Some(connector.as_ref()), None),
        }
    }

    #[cfg(unix)]
    async fn connect_unix(
        &self,
        path: &str,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
        counters: &Arc<RawCounters>,
    ) -> Result<AnyTlsConnection, VlessRawFailure> {
        let (reality, tls) = self.security_refs();
        let io = connect_unix_transport_with_ctx(
            path,
            self.unix_buffers,
            RawTransportDialContext {
                platform: &self.platform,
                scope: expected_scope,
                deadline,
                cancel,
                facts,
                counters,
            },
            reality,
            tls,
        )
        .await?;
        let meta = tls.map_or_default(|prepared| prepared.capture_raw_io_meta(&io));
        build_anytls_connection(
            &self.platform,
            io,
            expected_scope,
            facts,
            counters,
            meta,
        )
    }

    async fn connect_detour_domain(
        &self,
        destination: weneed_routing_core::Destination,
        scope: Option<crate::ResolverScope>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        counters: &Arc<RawCounters>,
    ) -> Result<AnyTlsConnection, VlessRawFailure> {
        let (reality, tls) = self.security_refs();
        let (io, _) = connect_detour_destination_transport_with_ctx(
            destination,
            RawTransportDialContext {
                platform: &self.platform,
                scope,
                deadline,
                cancel,
                facts,
                counters,
            },
            reality,
            tls,
        )
        .await?;
        let meta = tls.map_or_default(|prepared| prepared.capture_raw_io_meta(&io));
        build_anytls_connection(&self.platform, io, scope, facts, counters, meta)
    }

    async fn connect(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
        counters: &Arc<RawCounters>,
    ) -> Result<AnyTlsConnection, VlessRawFailure> {
        if cancel.is_cancelled() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
        }
        #[cfg(unix)]
        let server = match &self.target {
            PhysicalTarget::Unix(path) => {
                return self
                    .connect_unix(path, deadline, cancel, facts, expected_scope, counters)
                    .await;
            }
            PhysicalTarget::Tcp(server) => server,
        };
        #[cfg(not(unix))]
        let PhysicalTarget::Tcp(server) = &self.target;
        let _ = self
            .platform
            .network_authority()
            .begin_candidate_scoped(expected_scope)
            .map_err(|error| {
                VlessRawFailure::new(
                    Phase::Connect,
                    Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
                )
            })?;
        let target = server.resolve(deadline, cancel, expected_scope).await?;
        let (candidates, scope) = match target {
            crate::server_resolution::ResolvedServerTarget::Socket {
                candidates, scope, ..
            } => (candidates, scope),
            crate::server_resolution::ResolvedServerTarget::DetourDomain {
                domain,
                port,
                scope,
            } => {
                let destination = weneed_routing_core::Destination::new(
                    weneed_routing_core::Network::Tcp,
                    Host::Domain(domain),
                    port,
                );
                return self
                    .connect_detour_domain(destination, scope, deadline, cancel, facts, counters)
                    .await;
            }
        };
        let paired: Vec<(std::net::SocketAddr, Option<IpAddr>)> = candidates
            .iter()
            .map(|&addr| {
                let src = self
                    .legacy_source
                    .filter(|s| s.is_ipv4() == addr.is_ipv4())
                    .or_else(|| self.native_sources.for_address(addr.ip()));
                (addr, src)
            })
            .collect();
        self.connect_tcp_candidates(&paired, scope, deadline, cancel, facts, counters)
            .await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Drives per-candidate TCP dial, TLS/ECH/REALITY handshake, and fallback error classification"
    )]
    async fn connect_tcp_candidates(
        &self,
        paired: &[(std::net::SocketAddr, Option<IpAddr>)],
        scope: Option<crate::ResolverScope>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        counters: &Arc<RawCounters>,
    ) -> Result<AnyTlsConnection, VlessRawFailure> {
        let (io, meta, lease_override) = match &self.security {
            AnyTlsOutboundSecurity::Plain => {
                let anti_dpi = self.platform.effective_tcp_anti_dpi(false, None, None);
                let (socket, lease, reservation) =
                    crate::raw_native::connect_plain_tcp_platform_candidates(
                        &self.platform,
                        PlatformNetworkPurpose::AnyTlsTcp,
                        paired,
                        deadline,
                        scope,
                        cancel,
                        facts,
                        anti_dpi.is_some(),
                    )
                    .await?;
                self.platform
                    .network_authority()
                    .publish_candidate(&lease)
                    .map_err(|error| {
                        VlessRawFailure::new(
                            Phase::Connect,
                            Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
                        )
                    })?;
                facts.update(|s| s.tcp_or_tls_ready_at = s.tcp_connected_at);
                let io = RawIo::with_tcp_socket(
                    RawIo::from_platform_tcp(socket, anti_dpi),
                    lease.clone(),
                    reservation,
                );
                (io, crate::vless_raw_native::TlsSessionMeta::default(), Some(lease))
            }
            AnyTlsOutboundSecurity::Tls(tls) => {
                let (io, lease, reservation, _) = tls
                    .connect_and_authenticate_candidates_with_ctx(
                        &self.platform,
                        PlatformNetworkPurpose::AnyTlsTcp,
                        paired,
                        scope,
                        TlsHandshakeContext {
                            deadline,
                            cancel,
                            facts,
                            counters,
                        },
                    )
                    .await?;
                let meta = tls.capture_raw_io_meta(&io);
                let io = RawIo::with_tcp_socket(io, lease.clone(), reservation);
                (io, meta, Some(lease))
            }
            AnyTlsOutboundSecurity::Reality(connector) => {
                let io = connect_reality_client_io_candidates_with_ctx(
                    connector,
                    paired,
                    RawTransportDialContext {
                        platform: &self.platform,
                        scope,
                        deadline,
                        cancel,
                        facts,
                        counters,
                    },
                )
                .await?;
                let lease = io
                    .network_lease()
                    .cloned()
                    .ok_or_else(|| VlessRawFailure::new(Phase::Authentication, Kind::Internal))?;
                (io, crate::vless_raw_native::TlsSessionMeta::default(), Some(lease))
            }
        };
        let lease = match lease_override {
            Some(lease) => lease,
            None => io
                .network_lease()
                .cloned()
                .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?,
        };
        let admission = EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            scope,
            Some(lease.clone()),
            true,
        );
        let owned = OwnedRawIo::new(io, Arc::clone(facts), counters)
            .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?
            .with_establishment_admission(admission.clone());
        let conn = AnyTlsConnection::new_with_network(
            Box::new(owned),
            Some(admission),
            self.platform.network_authority().clone(),
            lease,
        );
        Ok(if meta.tls_auth_gen.is_some()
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
        })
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
    let admission = EstablishmentAdmission::new(
        platform.network_authority().clone(),
        scope,
        Some(lease.clone()),
        true,
    );
    let owned = OwnedRawIo::new(io, Arc::clone(facts), counters)
        .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?
        .with_establishment_admission(admission.clone());
    let conn = AnyTlsConnection::new_with_network(
        Box::new(owned),
        Some(admission),
        platform.network_authority().clone(),
        lease,
    );
    Ok(if meta.tls_auth_gen.is_some()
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
    })
}

#[derive(Clone)]
enum PhysicalServer {
    Endpoint(crate::server_resolution::ServerEndpointResolver),
}

impl PhysicalServer {
    async fn resolve(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<crate::server_resolution::ResolvedServerTarget, VlessRawFailure> {
        match self {
            Self::Endpoint(resolver) => resolver
                .resolve_target(deadline, cancel, expected_scope)
                .await
                .map_err(|error| match error {
                    crate::TcpDispatchError::Cancelled => {
                        VlessRawFailure::new(Phase::Connect, Kind::Cancelled)
                    }
                    crate::TcpDispatchError::DeadlineExceeded => {
                        VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                    }
                    crate::TcpDispatchError::Platform(err) => {
                        VlessRawFailure::new(Phase::Connect, Kind::Platform(err))
                    }
                    _ => VlessRawFailure::new(Phase::Connect, Kind::Internal),
                }),
        }
    }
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
    use weneed_routing_core::{FirstAddress, Network};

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
            platform,
            None,
            Arc::new(RawCounters::default()),
            None,
            Arc::new(FirstAddress),
        )
        .unwrap();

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
        assert_eq!(facts.snapshot().first_failure.unwrap().protocol, Some("anytls"));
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
