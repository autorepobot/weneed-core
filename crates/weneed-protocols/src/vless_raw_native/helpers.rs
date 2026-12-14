// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
#[cfg(feature = "transport-grpc")]
use weneed_config_adapter::{
    AddressPlan, OutboundHandlerPlan, OutboundProtocolPlan, StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host};
use weneed_vless_wire::{Address, Destination as WireDestination};

#[cfg(all(feature = "transport-mkcp", feature = "tun-tcp"))]
use crate::dial_detour::PlatformNetworkDetourExt;
use crate::reality_client::{NativeRealityEstablished, RealityClientConnector};
#[cfg(feature = "tun-tcp")]
use crate::socks_raw_async_session::VlessRawUploadReady;
use crate::vless_raw_io::{OwnedRawIo, RawIo, observed};
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase, VlessRawSecurity,
};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::{
    PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, RealityClientDeadlineError,
    RealityClientRuntimeError,
};

use super::tls_client::{PreparedTlsClient, TlsHandshakeContext};

/// Shared platform, scoping, deadline, cancellation, and telemetry context for raw transport dialing.
#[derive(Clone, Copy)]
pub struct RawTransportDialContext<'a> {
    pub platform: &'a PlatformNetwork,
    pub scope: Option<crate::ResolverScope>,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
    pub facts: &'a Arc<RawSessionFacts>,
    pub counters: &'a Arc<RawCounters>,
}

impl<'a> RawTransportDialContext<'a> {
    #[must_use]
    pub fn tls_handshake(self) -> TlsHandshakeContext<'a> {
        TlsHandshakeContext {
            deadline: self.deadline,
            cancel: self.cancel,
            facts: self.facts,
            counters: self.counters,
        }
    }
}

#[cfg(feature = "transport-grpc")]
fn format_authority_host(raw: &str) -> String {
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => raw.to_owned(),
    }
}

#[cfg(feature = "transport-grpc")]
fn format_authority_host_port(host: &str, port: u16, default_port: u16) -> String {
    if port == 0 {
        return "localhost".to_owned();
    }
    let host_label = format_authority_host(host);
    if port == default_port {
        host_label
    } else {
        format!("{host_label}:{port}")
    }
}

#[cfg(feature = "transport-grpc")]
fn parse_endpoint_host_port(endpoint: &str) -> Option<(&str, u16)> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, port_str)) = rest.split_once("]:") {
            let port = port_str.parse::<u16>().ok()?;
            return Some((host, port));
        }
        return None;
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    Some((host, port))
}

#[cfg(feature = "transport-grpc")]
pub(super) fn grpc_default_authority(outbound: &OutboundHandlerPlan, endpoint: &str) -> String {
    // Fallback chain when explicit `grpc.authority` is omitted:
    // 1. TLS `serverName` or REALITY `serverName` (NOT `verifyServerNames`)
    // 2. `server.address` + optional `:port` (bracket IPv6 literals, omit default `:80`/`:443`)
    // 3. `server.unixPath` -> `"localhost"`
    let security = outbound
        .stream()
        .map(weneed_config_adapter::StreamPlan::security);
    let default_port = match security {
        None | Some(StreamSecurityPlan::None) => 80,
        Some(_) => 443,
    };
    match security {
        Some(StreamSecurityPlan::Tls(tls)) => {
            if let Some(name) = tls.server_name().filter(|name| !name.is_empty()) {
                return format_authority_host(name);
            }
        }
        Some(StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Client(reality))) => {
            let name = reality.server_name();
            if !name.is_empty() {
                return format_authority_host(name);
            }
        }
        None | Some(StreamSecurityPlan::Reality(_) | StreamSecurityPlan::None) => {}
    }
    let proto_endpoint: Option<(AddressPlan, u16)> = match outbound.protocol() {
        OutboundProtocolPlan::Vless(vless) => {
            if vless.is_unix() {
                return "localhost".to_owned();
            }
            Some((vless.address().clone(), vless.port()))
        }
        OutboundProtocolPlan::Trojan(trojan) => {
            if let Some(native) = trojan.native() {
                if let Some((addr, port)) = native.tcp_endpoint() {
                    Some((addr.clone(), port))
                } else {
                    return "localhost".to_owned();
                }
            } else {
                None
            }
        }
        OutboundProtocolPlan::Vmess(vmess) => {
            if let Some(native) = vmess.native() {
                if native.is_unix() {
                    return "localhost".to_owned();
                }
                Some((native.address().clone(), native.port()))
            } else {
                None
            }
        }
        OutboundProtocolPlan::Shadowsocks(ss) => {
            if let Some((addr, port)) = ss.tcp_endpoint() {
                Some((addr.clone(), port))
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some((address, port)) = proto_endpoint {
        return format_authority_host_port(&address.as_text(), port, default_port);
    }
    if let Some((host, port)) = parse_endpoint_host_port(endpoint) {
        return format_authority_host_port(host, port, default_port);
    }
    if endpoint.is_empty() {
        "localhost".to_owned()
    } else {
        format_authority_host(endpoint)
    }
}

pub struct VmessUdpIoReady {
    pub io: OwnedRawIo,
    pub encoder: weneed_vmess_wire::BodyEncoder,
    pub response: weneed_vmess_wire::ClientResponse,
    #[cfg(feature = "transport-ws")]
    pub maintenance: Option<
        crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>,
    >,
}

#[cfg(feature = "tun-tcp")]
pub struct VlessUdpIoReady {
    pub ready: VlessRawUploadReady,
    pub lease: Option<crate::PathLease>,
    #[cfg(feature = "transport-mkcp")]
    pub mkcp_peer_close: Option<CancellationToken>,
}

pub(super) fn vmess_wire_destination(target: &Destination) -> weneed_vmess_wire::Destination {
    let address = match target.host() {
        Host::Ip(IpAddr::V4(ip)) => weneed_vmess_wire::Address::Ipv4(*ip),
        Host::Ip(IpAddr::V6(ip)) => weneed_vmess_wire::Address::Ipv6(*ip),
        Host::Domain(domain) => weneed_vmess_wire::Address::Domain(domain.as_str().to_owned()),
    };
    weneed_vmess_wire::Destination::new(address, target.port())
}

pub(super) fn vmess_wire_destination_from_vless(
    target: &weneed_vless_wire::Destination,
) -> weneed_vmess_wire::Destination {
    let address = match &target.address {
        Address::Ipv4(ip) => weneed_vmess_wire::Address::Ipv4(*ip),
        Address::Ipv6(ip) => weneed_vmess_wire::Address::Ipv6(*ip),
        Address::Domain(domain) => weneed_vmess_wire::Address::Domain(domain.clone()),
    };
    weneed_vmess_wire::Destination::new(address, target.port)
}

pub(super) fn wire_destination(target: &Destination) -> WireDestination {
    let address = match target.host() {
        Host::Ip(IpAddr::V4(ip)) => Address::Ipv4(*ip),
        Host::Ip(IpAddr::V6(ip)) => Address::Ipv6(*ip),
        Host::Domain(domain) => Address::Domain(domain.as_str().to_owned()),
    };
    WireDestination {
        address,
        port: target.port(),
    }
}

/// Writes the full request header to the carrier and flushes it.
///
/// # Errors
/// Returns a [`VlessRawFailure`] if the carrier write or flush fails or returns zero bytes.
pub async fn send_header(
    io: &mut OwnedRawIo,
    header: &[u8],
    facts: &RawSessionFacts,
    counters: &RawCounters,
) -> Result<(), VlessRawFailure> {
    send_header_from(io, header, 0, facts, counters).await
}

pub(super) async fn send_header_from(
    io: &mut OwnedRawIo,
    header: &[u8],
    mut offset: usize,
    facts: &RawSessionFacts,
    counters: &RawCounters,
) -> Result<(), VlessRawFailure> {
    while let Some(remaining) = header.get(offset..).filter(|slice| !slice.is_empty()) {
        facts.update(|s| {
            s.carrier_write_observed = true;
            s.request_header_uncertain_bytes = Some(remaining.len());
        });
        let n = observed(io.write(remaining), &counters.writes)
            .await
            .map_err(|e| request_io_failure(facts, &e))?;
        if n == 0 {
            return Err(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::Io(io::ErrorKind::WriteZero),
            ));
        }
        offset = offset.saturating_add(n);
        facts.update(|s| {
            s.request_header_accepted_bytes = offset;
            s.request_header_uncertain_bytes = None;
        });
    }
    observed(io.flush(), &counters.writes)
        .await
        .map_err(|e| request_io_failure(facts, &e))
}

pub(super) fn request_io_failure(facts: &RawSessionFacts, error: &io::Error) -> VlessRawFailure {
    if facts.snapshot().security == Some(VlessRawSecurity::Tls) {
        VlessRawFailure::tls(Phase::RequestHeader, error)
    } else {
        VlessRawFailure::io(Phase::RequestHeader, error)
    }
}

async fn finish_reality_established<IO, F>(
    connector: &RealityClientConnector,
    established: NativeRealityEstablished<IO>,
    facts: &RawSessionFacts,
    lease: crate::PathLease,
    reservation: Option<crate::connection_budget::ConnectionPermit>,
    wrap_stream: F,
) -> Result<RawIo, VlessRawFailure>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(
        Box<
            crate::reality_async::EstablishedRealityAsyncStream<
                weneed_transport_core::PhysicalRealityClientConnection,
                IO,
            >,
        >,
    ) -> RawIo,
{
    match established {
        NativeRealityEstablished::RealityAuthenticated(stream) => {
            let version = stream.negotiated_protocol_version().map(u16::from);
            let alpn = stream
                .negotiated_alpn()
                .map(|bytes| bytes.escape_ascii().to_string());
            facts.update(|s| {
                s.authenticated_at = Some(Instant::now());
                s.tcp_or_tls_ready_at = s.authenticated_at;
                s.negotiated_alpn_escaped = alpn;
                s.negotiated_tls_version = version;
            });
            Ok(RawIo::with_tcp_socket(
                wrap_stream(Box::new(stream)),
                lease,
                reservation,
            ))
        }
        NativeRealityEstablished::WebPkiFallback(stream) => {
            connector.crawl_webpki_fallback_async(stream).await;
            Err(VlessRawFailure::new(
                Phase::Authentication,
                Kind::WebPkiFallback,
            ))
        }
    }
}

async fn handshake_reality_platform_socket(
    connector: &RealityClientConnector,
    socket: weneed_platform_net::PlatformTcpStream,
    anti_dpi: Option<crate::anti_dpi::AntiDpiTcpConfig>,
    ctx: TlsHandshakeContext<'_>,
    lease: crate::PathLease,
    reservation: Option<crate::connection_budget::ConnectionPermit>,
) -> Result<RawIo, VlessRawFailure> {
    let hs_deadline = ctx.deadline;
    let cancel = ctx.cancel;
    let facts = ctx.facts;
    match socket {
        weneed_platform_net::PlatformTcpStream::DeferredTfo(tfo) => {
            let _ = anti_dpi;
            let established = connector
                .handshake_connected_io(
                    *tfo,
                    Some(hs_deadline),
                    &lease,
                    XhttpRequestCancellation::single(cancel.clone()),
                )
                .await
                .map_err(|error| reality_failure(error, true))?;
            finish_reality_established(
                connector,
                established,
                facts,
                lease,
                reservation,
                RawIo::TfoReality,
            )
            .await
        }
        weneed_platform_net::PlatformTcpStream::Connected(tcp) => {
            if let Some(anti_dpi) = anti_dpi {
                let wrapped = crate::anti_dpi::AntiDpiTcpStream::new(tcp, anti_dpi);
                let established = connector
                    .handshake_connected_io(
                        wrapped,
                        Some(hs_deadline),
                        &lease,
                        XhttpRequestCancellation::single(cancel.clone()),
                    )
                    .await
                    .map_err(|error| reality_failure(error, true))?;
                return finish_reality_established(
                    connector,
                    established,
                    facts,
                    lease,
                    reservation,
                    RawIo::AntiDpiReality,
                )
                .await;
            }
            let established = connector
                .handshake_connected_io(
                    tcp,
                    Some(hs_deadline),
                    &lease,
                    XhttpRequestCancellation::single(cancel.clone()),
                )
                .await
                .map_err(|error| reality_failure(error, true))?;
            finish_reality_established(
                connector,
                established,
                facts,
                lease,
                reservation,
                RawIo::Reality,
            )
            .await
        }
    }
}

/// Connects to one of the candidate server addresses and performs a REALITY handshake.
///
/// # Errors
/// Returns a [`VlessRawFailure`] if no candidates are available, TCP dialing fails, or REALITY authentication fails.
pub async fn connect_reality_client_io_candidates_with_ctx(
    connector: &RealityClientConnector,
    candidates: &[(SocketAddr, Option<IpAddr>)],
    ctx: RawTransportDialContext<'_>,
) -> Result<RawIo, VlessRawFailure> {
    let Some(&(server, source)) = candidates.first() else {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::HostUnreachable),
        ));
    };
    let anti_dpi = ctx.platform.effective_tcp_anti_dpi(false, None, None);
    let needs_multi_or_hooks = candidates.len() > 1
        || anti_dpi.is_some()
        || ctx
            .platform
            .outbound_dial()
            .and_then(|c| c.network_selection.as_ref())
            .is_some();
    if needs_multi_or_hooks {
        let (socket, lease, reservation) =
            crate::raw_native::connect_plain_tcp_platform_candidates(
                ctx.platform,
                PlatformNetworkPurpose::RealityTcp,
                candidates,
                ctx.deadline,
                ctx.scope,
                ctx.cancel,
                ctx.facts,
                anti_dpi.is_some(),
            )
            .await?;
        let _handshake = LiveGuard::new(&ctx.counters.handshakes);
        let hs_deadline = ctx
            .platform
            .handshake_timeout()
            .and_then(|t| Instant::now().checked_add(t))
            .map_or(ctx.deadline, |capped| ctx.deadline.min(capped));
        let hs_ctx = TlsHandshakeContext {
            deadline: hs_deadline,
            ..ctx.tls_handshake()
        };
        return handshake_reality_platform_socket(
            connector,
            socket,
            anti_dpi,
            hs_ctx,
            lease,
            reservation,
        )
        .await;
    }
    connect_reality_client_io(connector, server, source, ctx).await
}

/// Connects to one of the candidate server addresses and performs a REALITY handshake.
/// Connects to a server socket address and performs a REALITY handshake.
///
/// # Errors
/// Returns a [`VlessRawFailure`] if TCP dialing, socket reservation, or REALITY authentication fails.
pub async fn connect_reality_client_io(
    connector: &RealityClientConnector,
    server: SocketAddr,
    source: Option<IpAddr>,
    ctx: RawTransportDialContext<'_>,
) -> Result<RawIo, VlessRawFailure> {
    let anti_dpi = ctx.platform.effective_tcp_anti_dpi(false, None, None);
    if anti_dpi.is_some() || ctx.platform.should_use_deferred_tfo(false, false) {
        let (socket, lease, reservation) = crate::raw_native::connect_plain_tcp_platform(
            ctx.platform,
            PlatformNetworkPurpose::RealityTcp,
            server,
            source,
            ctx.deadline,
            ctx.scope,
            ctx.cancel,
            ctx.facts,
            anti_dpi.is_some(),
        )
        .await?;
        let _handshake = LiveGuard::new(&ctx.counters.handshakes);
        let hs_deadline = ctx
            .platform
            .handshake_timeout()
            .and_then(|t| Instant::now().checked_add(t))
            .map_or(ctx.deadline, |capped| ctx.deadline.min(capped));
        let hs_ctx = TlsHandshakeContext {
            deadline: hs_deadline,
            ..ctx.tls_handshake()
        };
        return handshake_reality_platform_socket(
            connector,
            socket,
            anti_dpi,
            hs_ctx,
            lease,
            reservation,
        )
        .await;
    }
    let reservation = ctx
        .platform
        .reserve_outbound_socket()
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    let observation = Arc::clone(ctx.facts);
    let handshakes = Arc::clone(&ctx.counters.handshakes);
    let handshake = std::sync::Mutex::new(None);
    let (established, lease) = connector
        .connect_native_with_lease_scoped(
            server,
            source,
            Some(ctx.deadline),
            ctx.scope
                .unwrap_or_else(|| ctx.platform.network_authority().resolver_scope()),
            XhttpRequestCancellation::single(ctx.cancel.clone()),
            move |at| {
                observation.update(|s| s.tcp_connected_at = Some(at));
                let mut slot = handshake
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                slot.get_or_insert_with(|| LiveGuard::new(&handshakes));
            },
        )
        .await
        .map_err(|error| reality_failure(error, ctx.facts.snapshot().tcp_connected_at.is_some()))?;
    finish_reality_established(
        connector,
        established,
        ctx.facts,
        lease,
        reservation,
        RawIo::Reality,
    )
    .await
}

/// Connects to a Unix domain socket and performs a REALITY handshake.
///
/// # Errors
/// Returns a [`VlessRawFailure`] on non-Unix targets or if Unix socket connection or REALITY authentication fails.
pub async fn connect_reality_unix_io(
    connector: &RealityClientConnector,
    path: &str,
    buffers: crate::unix_outbound::UnixDialBuffers,
    ctx: RawTransportDialContext<'_>,
) -> Result<RawIo, VlessRawFailure> {
    #[cfg(not(unix))]
    {
        let _ = (connector, path, buffers, ctx);
        Err(VlessRawFailure::new(Phase::Connect, Kind::Internal))
    }
    #[cfg(unix)]
    {
        let (socket, lease) = crate::unix_outbound::connect_outbound_unix_stream(
            ctx.platform,
            path,
            buffers,
            ctx.deadline,
            ctx.cancel,
            ctx.scope,
        )
        .await?;
        let now = Instant::now();
        ctx.facts.update(|s| s.tcp_connected_at = Some(now));
        let _handshake = LiveGuard::new(&ctx.counters.handshakes);
        let hs_deadline = ctx
            .platform
            .handshake_timeout()
            .and_then(|t| Instant::now().checked_add(t))
            .map_or(ctx.deadline, |capped| ctx.deadline.min(capped));
        let established = connector
            .handshake_connected_io(
                socket,
                Some(hs_deadline),
                &lease,
                XhttpRequestCancellation::single(ctx.cancel.clone()),
            )
            .await
            .map_err(|error| reality_failure(error, true))?;
        finish_reality_established(
            connector,
            established,
            ctx.facts,
            lease,
            None,
            RawIo::UnixReality,
        )
        .await
    }
}

/// Connects to a Unix domain socket with optional TLS or REALITY security.
///
/// # Errors
/// Returns a [`VlessRawFailure`] on non-Unix targets or if connecting or authenticating fails.
pub async fn connect_unix_transport_with_ctx(
    path: &str,
    buffers: crate::unix_outbound::UnixDialBuffers,
    ctx: RawTransportDialContext<'_>,
    reality: Option<&RealityClientConnector>,
    tls: Option<&PreparedTlsClient>,
) -> Result<RawIo, VlessRawFailure> {
    #[cfg(not(unix))]
    {
        let _ = (path, buffers, ctx, reality, tls);
        Err(VlessRawFailure::new(Phase::Connect, Kind::Internal))
    }
    #[cfg(unix)]
    {
        if let Some(connector) = reality {
            return connect_reality_unix_io(connector, path, buffers, ctx).await;
        }
        if let Some(tls) = tls {
            let (stream, lease, _) = tls
                .connect_unix_and_authenticate(
                    ctx.platform,
                    path,
                    buffers,
                    ctx.scope,
                    ctx.tls_handshake(),
                )
                .await?;
            return Ok(RawIo::with_tcp_socket(RawIo::UnixTls(Box::new(stream)), lease, None));
        }
        let (socket, lease) = crate::unix_outbound::connect_outbound_unix_stream(
            ctx.platform,
            path,
            buffers,
            ctx.deadline,
            ctx.cancel,
            ctx.scope,
        )
        .await?;
        let now = Instant::now();
        ctx.facts.update(|s| {
            s.tcp_connected_at = Some(now);
            s.tcp_or_tls_ready_at = Some(now);
        });
        Ok(RawIo::with_tcp_socket(RawIo::Unix(socket), lease, None))
    }
}

/// Connects to a Unix domain socket with optional TLS or REALITY security.
///
/// Connects to a detour destination over TCP and performs a REALITY handshake.
///
/// # Errors
/// Returns a [`VlessRawFailure`] if detour dialing or REALITY authentication fails.
pub async fn connect_reality_destination_io(
    connector: &RealityClientConnector,
    target: weneed_routing_core::Destination,
    ctx: RawTransportDialContext<'_>,
) -> Result<(RawIo, usize), VlessRawFailure> {
    let (socket, lease, reservation, locked_member) = crate::raw_native::connect_detour_plain_tcp(
        ctx.platform,
        target,
        ctx.deadline,
        ctx.scope,
        ctx.cancel,
        ctx.facts,
    )
    .await?;
    let _handshake = LiveGuard::new(&ctx.counters.handshakes);
    let established = connector
        .handshake_connected_io(
            socket,
            Some(ctx.deadline),
            &lease,
            XhttpRequestCancellation::single(ctx.cancel.clone()),
        )
        .await
        .map_err(|error| reality_failure(error, true))?;
    let io = finish_reality_established(
        connector,
        established,
        ctx.facts,
        lease,
        reservation,
        RawIo::Reality,
    )
    .await?;
    Ok((io, locked_member))
}

/// Connects to a detour destination over TCP with optional TLS or REALITY security.
///
/// # Errors
/// Returns a [`VlessRawFailure`] if detour dialing or security authentication fails.
pub async fn connect_detour_destination_transport_with_ctx(
    target: weneed_routing_core::Destination,
    ctx: RawTransportDialContext<'_>,
    reality: Option<&RealityClientConnector>,
    tls: Option<&PreparedTlsClient>,
) -> Result<(RawIo, usize), VlessRawFailure> {
    if let Some(connector) = reality {
        return connect_reality_destination_io(connector, target, ctx).await;
    }
    if let Some(tls) = tls {
        let (io, lease, reservation, locked_member) = Box::pin(
            tls.connect_detour_and_authenticate(ctx.platform, target, ctx.scope, ctx.tls_handshake()),
        )
        .await?;
        return Ok((RawIo::with_tcp_socket(io, lease, reservation), locked_member));
    }
    let (socket, lease, reservation, locked_member) = crate::raw_native::connect_detour_plain_tcp(
        ctx.platform,
        target,
        ctx.deadline,
        ctx.scope,
        ctx.cancel,
        ctx.facts,
    )
    .await?;
    ctx.facts.update(|s| s.tcp_or_tls_ready_at = s.tcp_connected_at);
    Ok((
        RawIo::with_tcp_socket(RawIo::Plain(socket), lease, reservation),
        locked_member,
    ))
}

/// Connects to a resolved detour server target over TCP with optional TLS or
/// REALITY security, sequentially trying RFC 8305 ordered backup IPs when local
/// DNS resolution (`domainResolver`) produced multiple candidates.
///
/// Returns `(io, locked_detour_member, winning_effective_host)`.
///
/// # Errors
/// Returns a [`VlessRawFailure`] if every candidate fails, is cancelled, or expires.
pub async fn connect_detour_resolved_target_transport_with_ctx(
    target: &crate::server_resolution::ResolvedServerTarget,
    ctx: RawTransportDialContext<'_>,
    reality: Option<&RealityClientConnector>,
    tls: Option<&PreparedTlsClient>,
) -> Result<(RawIo, usize, Host), VlessRawFailure> {
    match target {
        crate::server_resolution::ResolvedServerTarget::DetourDomain { domain, port, .. } => {
            let host = Host::Domain(domain.clone());
            let dest = weneed_routing_core::Destination::new(
                weneed_routing_core::Network::Tcp,
                host.clone(),
                *port,
            );
            let (io, locked_member) =
                connect_detour_destination_transport_with_ctx(dest, ctx, reality, tls).await?;
            Ok((io, locked_member, host))
        }
        crate::server_resolution::ResolvedServerTarget::Socket { candidates, .. } => {
            let (_, _, he_interleave, _) = ctx.platform.happy_eyeballs_settings();
            let ip_strategy = ctx.platform.outbound_dial().and_then(|c| c.ip_strategy);
            let ordered = crate::raw_native::order_socket_addrs_rfc8305(
                candidates,
                ip_strategy,
                he_interleave,
            );
            if ordered.is_empty() {
                return Err(VlessRawFailure::new(
                    Phase::Connect,
                    Kind::Io(io::ErrorKind::HostUnreachable),
                ));
            }
            let total = ordered.len();
            let mut last_err: Option<VlessRawFailure> = None;
            for (idx, addr) in ordered.into_iter().enumerate() {
                if ctx.cancel.is_cancelled() {
                    return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
                }
                let now = Instant::now();
                if now >= ctx.deadline {
                    return Err(last_err.unwrap_or_else(|| {
                        VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                    }));
                }
                let remaining_attempts = total.saturating_sub(idx).max(1);
                let attempt_deadline = if remaining_attempts <= 1 {
                    ctx.deadline
                } else {
                    let rem = ctx.deadline.saturating_duration_since(now);
                    let divisor = u32::try_from(remaining_attempts).unwrap_or(u32::MAX).max(1);
                    let slice = (rem / divisor).max(Duration::from_millis(1));
                    now.checked_add(slice)
                        .map_or(ctx.deadline, |t| t.min(ctx.deadline))
                };
                let canonical_ip = addr.ip().to_canonical();
                let dest = weneed_routing_core::Destination::new(
                    weneed_routing_core::Network::Tcp,
                    Host::Ip(canonical_ip),
                    addr.port(),
                );
                let attempt_ctx = RawTransportDialContext {
                    platform: ctx.platform,
                    scope: ctx.scope,
                    deadline: attempt_deadline,
                    cancel: ctx.cancel,
                    facts: ctx.facts,
                    counters: ctx.counters,
                };
                match connect_detour_destination_transport_with_ctx(
                    dest,
                    attempt_ctx,
                    reality,
                    tls,
                )
                .await
                {
                    Ok((io, locked_member)) => {
                        return Ok((io, locked_member, Host::Ip(canonical_ip)));
                    }
                    Err(err) => {
                        let is_terminal = matches!(
                            err.kind,
                            Kind::Cancelled
                                | Kind::Platform(
                                    PlatformNetworkError::Cancelled
                                        | PlatformNetworkError::NetworkAdmission(_)
                                )
                        );
                        if is_terminal {
                            return Err(err);
                        }
                        last_err = Some(err);
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
            }))
        }
    }
}

#[cfg(feature = "transport-mkcp")]
#[derive(Clone, Copy, Debug, Default)]
pub struct MkcpDialSources {
    pub legacy: Option<IpAddr>,
    pub native: weneed_config_adapter::DirectDialSources,
}

#[cfg(feature = "transport-mkcp")]
impl MkcpDialSources {
    #[must_use]
    pub const fn new(
        legacy: Option<IpAddr>,
        native: weneed_config_adapter::DirectDialSources,
    ) -> Self {
        Self { legacy, native }
    }

    #[must_use]
    pub const fn from_single(source: Option<IpAddr>) -> Self {
        Self {
            legacy: source,
            native: weneed_config_adapter::DirectDialSources {
                ipv4: None,
                ipv6: None,
            },
        }
    }

    #[must_use]
    pub fn for_addr(self, server: SocketAddr) -> Option<IpAddr> {
        self.legacy.or_else(|| self.native.for_address(server.ip()))
    }
}

#[cfg(feature = "transport-mkcp")]
#[derive(Clone, Copy)]
pub(super) struct MkcpDialParams<'a> {
    pub(super) platform: &'a PlatformNetwork,
    pub(super) options: &'a crate::mkcp::Options,
    pub(super) deadline: Instant,
    pub(super) cancel: &'a CancellationToken,
}

#[cfg(feature = "transport-mkcp")]
pub(super) type PreparedMkcpAttempt = (
    crate::mkcp::Stream,
    crate::mkcp::BoxedDriver,
    crate::PathLease,
);

#[cfg(feature = "transport-mkcp")]
pub(super) fn mkcp_ordered_candidates(
    platform: &PlatformNetwork,
    candidates: &[SocketAddr],
) -> Vec<SocketAddr> {
    let ip_strategy = platform.outbound_dial().and_then(|c| c.ip_strategy);
    crate::dial_failover::select_failover_socket_addrs_with_strategy(candidates, ip_strategy)
}

#[cfg(all(feature = "transport-mkcp", feature = "tun-tcp"))]
pub(super) async fn prepare_mkcp_detour_destination(
    params: &MkcpDialParams<'_>,
    detour: &crate::dial_detour::DetourDialer,
    dest: Destination,
    scope: Option<crate::ResolverScope>,
) -> Result<PreparedMkcpAttempt, VlessRawFailure> {
    if params.cancel.is_cancelled() {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
    }
    if Instant::now() >= params.deadline {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
    }
    let authority = params.platform.network_authority();
    let candidate = authority
        .begin_candidate_scoped(scope)
        .map_err(|error| {
            VlessRawFailure::new(
                Phase::Connect,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            )
        })?;
    let lease = authority.commit_candidate(candidate).map_err(|error| {
        VlessRawFailure::new(
            Phase::Connect,
            Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
        )
    })?;
    let open = detour
        .open_udp(dest, params.deadline, params.cancel.clone())
        .await
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    let Some(conn) = open.connection else {
        return Err(VlessRawFailure::io(
            Phase::Connect,
            &io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "detour outbound blackholed mKCP UDP",
            ),
        ));
    };
    authority.publish_candidate(&lease).map_err(|error| {
        VlessRawFailure::new(
            Phase::Connect,
            Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
        )
    })?;
    let (reader, writer) = conn.split();
    let (io, driver) = crate::mkcp::prepare_dial_detour(
        reader,
        writer,
        authority.clone(),
        lease.clone(),
        open.stream,
        params.options.clone(),
        params.cancel.clone(),
    )
    .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
    Ok((io, driver, lease))
}

#[cfg(feature = "transport-mkcp")]
pub(super) fn prepare_mkcp_direct_candidate(
    params: &MkcpDialParams<'_>,
    server: SocketAddr,
    source: Option<IpAddr>,
    scope: Option<crate::ResolverScope>,
) -> Result<PreparedMkcpAttempt, VlessRawFailure> {
    if params.cancel.is_cancelled() {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
    }
    if Instant::now() >= params.deadline {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
    }
    let (socket, lease, udp_noise, peer_ip) = params
        .platform
        .connect_udp_with_lease(
            PlatformNetworkPurpose::VlessMkcpUdp,
            server,
            source,
            params.deadline,
            params.cancel,
            scope,
        )
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?
        .into_parts_with_udp_noise();
    params.options.apply_udp_socket_buffers(&*socket);
    let udp = crate::mkcp::LeasedUdp {
        socket,
        authority: params.platform.network_authority().clone(),
        lease: lease.clone(),
        udp_noise,
        peer_ip,
    };
    let (io, driver) = crate::mkcp::prepare_dial(udp, params.options.clone(), params.cancel.clone())
        .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
    Ok((io, driver, lease))
}

#[cfg(all(feature = "transport-mkcp", feature = "tun-tcp"))]
async fn dial_mkcp_detour_target(
    params: &MkcpDialParams<'_>,
    detour: &crate::dial_detour::DetourDialer,
    target: &crate::server_resolution::ResolvedServerTarget,
    owner: &crate::mkcp::client::ClientDriverHandle,
) -> Result<(crate::mkcp::Stream, crate::PathLease), VlessRawFailure> {
    match target {
        crate::server_resolution::ResolvedServerTarget::DetourDomain {
            domain,
            port,
            scope,
        } => {
            let dest = Destination::new(
                weneed_routing_core::Network::Udp,
                Host::Domain(domain.clone()),
                *port,
            );
            let (io, driver, lease) =
                prepare_mkcp_detour_destination(params, detour, dest, *scope).await?;
            owner
                .spawn(driver)
                .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
            Ok((io, lease))
        }
        crate::server_resolution::ResolvedServerTarget::Socket {
            candidates, scope, ..
        } => {
            let ordered = mkcp_ordered_candidates(params.platform, candidates);
            if ordered.is_empty() {
                return Err(VlessRawFailure::new(
                    Phase::Connect,
                    Kind::Io(io::ErrorKind::HostUnreachable),
                ));
            }
            let total = ordered.len();
            let mut last_err = None;
            for (idx, server) in ordered.into_iter().enumerate() {
                let dest = Destination::new(
                    weneed_routing_core::Network::Udp,
                    Host::Ip(server.ip().to_canonical()),
                    server.port(),
                );
                match prepare_mkcp_detour_destination(params, detour, dest, *scope).await {
                    Ok((io, driver, lease)) => {
                        owner
                            .spawn(driver)
                            .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
                        return Ok((io, lease));
                    }
                    Err(err) => {
                        if crate::dial_failover::is_local_unreachable_vless_failure(&err)
                            && idx + 1 < total
                        {
                            last_err = Some(err);
                            continue;
                        }
                        return Err(err);
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
            }))
        }
    }
}

#[cfg(feature = "transport-mkcp")]
fn dial_mkcp_direct_target(
    params: &MkcpDialParams<'_>,
    target: &crate::server_resolution::ResolvedServerTarget,
    sources: MkcpDialSources,
    owner: &crate::mkcp::client::ClientDriverHandle,
) -> Result<(crate::mkcp::Stream, crate::PathLease), VlessRawFailure> {
    let crate::server_resolution::ResolvedServerTarget::Socket {
        candidates, scope, ..
    } = target
    else {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
    };
    let ordered = mkcp_ordered_candidates(params.platform, candidates);
    if ordered.is_empty() {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::HostUnreachable),
        ));
    }
    let total = ordered.len();
    let mut last_err = None;
    for (idx, server) in ordered.into_iter().enumerate() {
        let source = sources.for_addr(server);
        match prepare_mkcp_direct_candidate(params, server, source, *scope) {
            Ok((io, driver, lease)) => {
                owner
                    .spawn(driver)
                    .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
                return Ok((io, lease));
            }
            Err(err) => {
                if crate::dial_failover::is_local_unreachable_vless_failure(&err)
                    && idx + 1 < total
                {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
    }))
}

#[cfg(feature = "transport-mkcp")]
pub(super) async fn dial_mkcp_target_with_sources(
    platform: &PlatformNetwork,
    target: &crate::server_resolution::ResolvedServerTarget,
    sources: MkcpDialSources,
    options: &crate::mkcp::Options,
    owner: &crate::mkcp::client::ClientDriverHandle,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(crate::mkcp::Stream, crate::PathLease), VlessRawFailure> {
    let _owner_stop = owner
        .check_admissible()
        .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
    let params = MkcpDialParams {
        platform,
        options,
        deadline,
        cancel,
    };
    #[cfg(feature = "tun-tcp")]
    if let Some(detour) = platform.detour_dialer() {
        return dial_mkcp_detour_target(&params, &detour, target, owner).await;
    }
    dial_mkcp_direct_target(&params, target, sources, owner)
}

pub(super) fn reality_failure(error: RealityClientRuntimeError, tcp_connected: bool) -> VlessRawFailure {
    let phase = if tcp_connected {
        Phase::Authentication
    } else {
        Phase::Connect
    };
    let kind = match error {
        RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Cancelled { .. }) => {
            Kind::Cancelled
        }
        RealityClientRuntimeError::Deadline(_) => Kind::Deadline,
        RealityClientRuntimeError::Io { source, .. } => {
            return VlessRawFailure::io(phase, &source);
        }
        RealityClientRuntimeError::Platform(e) => {
            return VlessRawFailure::new(Phase::Connect, Kind::Platform(e));
        }
        RealityClientRuntimeError::Authentication(_) => Kind::Authentication,
        RealityClientRuntimeError::Connection(_) => Kind::RealityConnection,
        RealityClientRuntimeError::Tls(error) => {
            return VlessRawFailure::tls(phase, &io::Error::new(io::ErrorKind::InvalidData, error));
        }
        RealityClientRuntimeError::UnexpectedHandshakeEof => Kind::HandshakeEof,
        RealityClientRuntimeError::HandshakeStalled => Kind::HandshakeStalled,
        RealityClientRuntimeError::UnsupportedProtocolVersion { .. } => Kind::ProtocolVersion,
        RealityClientRuntimeError::VerificationPending => Kind::VerificationPending,
    };
    VlessRawFailure::new(phase, kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use crate::platform_network::OutboundDialConfig;
    use weneed_config_adapter::{RealityClientPlan, RealityPlan, StreamSecurityPlan};
    use weneed_platform_net::{
        AllowAllSocketPolicy, PlatformNetworkCoverage, PlatformNetworkError,
    };
    use weneed_routing_core::{TcpFragmentMode, TcpFragmentPlan};

    fn test_reality_connector(platform: PlatformNetwork) -> RealityClientConnector {
        let json = r#"{
          "inbound": [{
            "tag": "in-socks",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 1080 }
          }],
          "outbound": [{
            "tag": "vless-reality",
            "protocol": "vless",
            "server": { "address": "127.0.0.1", "port": 443 },
            "settings": { "uuid": "22222222-2222-4222-8222-222222222222" },
            "security": {
              "type": "reality",
              "settings": {
                "serverName": "example.com",
                "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "shortId": "0123456789abcdef"
              }
            }
          }],
          "route": { "final": "vless-reality" }
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let StreamSecurityPlan::Reality(RealityPlan::Client(plan)) =
            parsed.outbounds()[0].stream().unwrap().security()
        else {
            panic!("expected Reality client plan");
        };
        let plan: &RealityClientPlan = plan;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cert = rcgen::generate_simple_self_signed(vec!["example.com".to_owned()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        RealityClientConnector::from_plan_with_platform_and_alpn(
            plan,
            [1, 0, 0],
            provider,
            verifier,
            crate::deadline::RealityClientDeadlinePolicy::new(
                Duration::from_secs(5),
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_millis(50),
            )
            .unwrap(),
            platform,
            &[b"h2", b"http/1.1"],
        )
        .unwrap()
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies RealityTcp purpose enforcement across multi-candidate and tcpFragment dial paths"
    )]
    async fn reality_multi_candidate_and_tcp_fragment_use_reality_tcp_purpose() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            // Accept two connections (multi-candidate + tcpFragment) and close immediately.
            for _ in 0..2 {
                if let Ok((sock, _)) = listener.accept().await {
                    drop(sock);
                }
            }
        });

        let reality_only_coverage =
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp);
        let vless_only_coverage =
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp);
        let frag_dial = OutboundDialConfig {
            tcp_fragment: Some(TcpFragmentPlan {
                enabled: true,
                mode: TcpFragmentMode::TlsSni {
                    split_packet: false,
                    split_record: true,
                    ack_fallback_ms: 50,
                },
            }),
            ..OutboundDialConfig::default()
        };

        // 1. Multi-candidate path: RealityTcp-only coverage passes purpose check (fails later at EOF),
        //    whereas VlessRawTcp-only coverage MUST fail with UnsupportedPurpose.
        let platform_ok = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), reality_only_coverage);
        let connector_ok = test_reality_connector(platform_ok.clone());
        let cancel = CancellationToken::new();
        let err_multi_ok = connect_reality_client_io_candidates_with_ctx(
            &connector_ok,
            &[(addr, None), (addr, None)],
            RawTransportDialContext {
                platform: &platform_ok,
                scope: None,
                deadline: Instant::now() + Duration::from_secs(5),
                cancel: &cancel,
                facts: &Arc::new(RawSessionFacts::new()),
                counters: &Arc::new(RawCounters::default()),
            },
        )
        .await
        .err()
        .expect("closed peer should fail handshake");
        assert!(
            !matches!(
                err_multi_ok.kind,
                Kind::Platform(PlatformNetworkError::UnsupportedPurpose { .. })
            ),
            "multi-candidate REALITY must use RealityTcp, not VlessRawTcp: {err_multi_ok:?}"
        );

        let platform_bad = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), vless_only_coverage);
        let err_multi_bad = connect_reality_client_io_candidates_with_ctx(
            &connector_ok,
            &[(addr, None), (addr, None)],
            RawTransportDialContext {
                platform: &platform_bad,
                scope: None,
                deadline: Instant::now() + Duration::from_secs(5),
                cancel: &cancel,
                facts: &Arc::new(RawSessionFacts::new()),
                counters: &Arc::new(RawCounters::default()),
            },
        )
        .await
        .err()
        .expect("VlessRawTcp-only coverage must reject RealityTcp");
        assert_eq!(
            err_multi_bad.kind,
            Kind::Platform(PlatformNetworkError::UnsupportedPurpose {
                purpose: PlatformNetworkPurpose::RealityTcp
            })
        );

        // 2. tcpFragment (anti_dpi) path in connect_reality_client_io: same strict purpose check.
        let platform_frag_ok = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            reality_only_coverage,
        )
        .with_outbound_dial(frag_dial.clone());
        let facts = Arc::new(RawSessionFacts::new());
        let counters = Arc::new(RawCounters::default());
        let err_frag_ok = connect_reality_client_io(
            &connector_ok,
            addr,
            None,
            RawTransportDialContext {
                platform: &platform_frag_ok,
                scope: None,
                deadline: Instant::now() + Duration::from_secs(5),
                cancel: &cancel,
                facts: &facts,
                counters: &counters,
            },
        )
        .await
        .err()
        .expect("closed peer should fail handshake");
        assert!(
            !matches!(
                err_frag_ok.kind,
                Kind::Platform(PlatformNetworkError::UnsupportedPurpose { .. })
            ),
            "tcpFragment REALITY must use RealityTcp, not VlessRawTcp: {err_frag_ok:?}"
        );

        let platform_frag_bad = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            vless_only_coverage,
        )
        .with_outbound_dial(frag_dial);
        let err_frag_bad = connect_reality_client_io(
            &connector_ok,
            addr,
            None,
            RawTransportDialContext {
                platform: &platform_frag_bad,
                scope: None,
                deadline: Instant::now() + Duration::from_secs(5),
                cancel: &cancel,
                facts: &facts,
                counters: &counters,
            },
        )
        .await
        .err()
        .expect("VlessRawTcp-only coverage must reject RealityTcp");
        assert_eq!(
            err_frag_bad.kind,
            Kind::Platform(PlatformNetworkError::UnsupportedPurpose {
                purpose: PlatformNetworkPurpose::RealityTcp
            })
        );

        let _ = tokio::time::timeout(Duration::from_secs(2), accept_task).await;
    }
}

