// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `HAProxy` PROXY protocol v1/v2 outbound encoder and inbound
//! async parser + 3-state client provenance.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt};
use weneed_reality_server_flight::CancellationToken;

const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const MAX_V1_HEADER_BYTES: usize = 107;
const MAX_V2_PAYLOAD_BYTES: usize = 2048;

/// Encoded PROXY protocol header together with an optional reason if it had to
/// fall back to an addressless `UNKNOWN` (v1) / `LOCAL` (v2) header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncodedProxyProtocol {
    pub bytes: Vec<u8>,
    pub fallback_reason: Option<&'static str>,
}

/// Encodes a PROXY protocol header (`version`: `0`, `1`, or `2`):
/// - Never substitutes proxy/relay peer IPs for missing verified client IPs.
/// - Emits `UNKNOWN` (v1) / `LOCAL` (v2) when `verified_source` is absent or its
///   canonicalized address family differs from `destination`.
/// - Supports `src_port == 0` when source IP was verified (e.g. via trusted XFF).
#[must_use]
pub fn encode_proxy_protocol_header(
    version: u8,
    verified_source: Option<SocketAddr>,
    destination: SocketAddr,
) -> EncodedProxyProtocol {
    if version == 0 {
        return EncodedProxyProtocol {
            bytes: Vec::new(),
            fallback_reason: None,
        };
    }

    let dst_ip = destination.ip().to_canonical();
    let dst_port = destination.port();

    let (normalized_pair, fallback_reason) = match verified_source {
        None => (None, Some("missing verified client source address")),
        Some(src) => {
            let src_ip = src.ip().to_canonical();
            if src_ip.is_unspecified() {
                (None, Some("unspecified verified client source IP"))
            } else if src_ip.is_ipv4() != dst_ip.is_ipv4() {
                (
                    None,
                    Some("client source and backend destination address families differ"),
                )
            } else {
                (Some((src_ip, src.port(), dst_ip, dst_port)), None)
            }
        }
    };

    let bytes = match version {
        1 => match normalized_pair {
            Some((IpAddr::V4(src_ip), src_port, IpAddr::V4(dst_ip), dst_port)) => {
                format!("PROXY TCP4 {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
            }
            Some((IpAddr::V6(src_ip), src_port, IpAddr::V6(dst_ip), dst_port)) => {
                format!("PROXY TCP6 {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
            }
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        2 => match normalized_pair {
            Some((IpAddr::V4(src_ip), src_port, IpAddr::V4(dst_ip), dst_port)) => {
                let mut out = Vec::with_capacity(28);
                out.extend_from_slice(&V2_SIGNATURE);
                out.extend_from_slice(&[0x21, 0x11, 0x00, 0x0C]);
                out.extend_from_slice(&src_ip.octets());
                out.extend_from_slice(&dst_ip.octets());
                out.extend_from_slice(&src_port.to_be_bytes());
                out.extend_from_slice(&dst_port.to_be_bytes());
                out
            }
            Some((IpAddr::V6(src_ip), src_port, IpAddr::V6(dst_ip), dst_port)) => {
                let mut out = Vec::with_capacity(52);
                out.extend_from_slice(&V2_SIGNATURE);
                out.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                out.extend_from_slice(&src_ip.octets());
                out.extend_from_slice(&dst_ip.octets());
                out.extend_from_slice(&src_port.to_be_bytes());
                out.extend_from_slice(&dst_port.to_be_bytes());
                out
            }
            _ => {
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(&V2_SIGNATURE);
                out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
                out
            }
        },
        _ => Vec::new(),
    };

    EncodedProxyProtocol {
        bytes,
        fallback_reason,
    }
}

/// Three-state verified client endpoint provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientProvenance {
    /// Physical socket peer normalized (`::ffff:a.b.c.d` unwrapped to IPv4).
    Direct(SocketAddr),
    /// Valid PROXY v1/v2 `PROXY` assertion with IPv4/IPv6 addresses.
    ProxyAsserted { src: SocketAddr, dst: SocketAddr },
    /// Valid PROXY v1 `UNKNOWN`, v2 `LOCAL`, or non-IP family (`AF_UNIX`): verified client IP is `None`.
    UnverifiedProxy,
    /// Unix domain socket without a PROXY header (`verified_fs` true only for ACL-verified filesystem UDS).
    UnixLocal { verified_fs: bool },
}

impl ClientProvenance {
    /// Returns `true` when the client source address was rewritten or invalidated by
    /// `acceptProxyProtocol` or `trustedXForwardedFor`.
    #[must_use]
    pub const fn is_source_rewritten(self) -> bool {
        matches!(self, Self::ProxyAsserted { .. } | Self::UnverifiedProxy)
    }
}

/// Non-owning slot carrying an optional physical TCP `BrutalTcpHandle` into `sing-mux` sessions.
#[derive(Clone, Default)]
pub struct BrutalTcpSlot(
    Option<std::sync::Arc<std::sync::Mutex<Option<crate::sing_mux::BrutalTcpHandle>>>>,
);

impl std::fmt::Debug for BrutalTcpSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("BrutalTcpSlot")
            .field(&self.0.is_some())
            .finish()
    }
}

impl PartialEq for BrutalTcpSlot {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for BrutalTcpSlot {}

/// Non-owning slot carrying an optional materialized Linux network namespace handle from
/// the physical inbound listener into SOCKS5 `UDP ASSOCIATE` / `BIND` temporary sockets.
#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
pub struct PhysicalNetnsSlot(
    Option<std::sync::Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>>,
);

#[cfg(target_os = "linux")]
impl std::fmt::Debug for PhysicalNetnsSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PhysicalNetnsSlot")
            .field(&self.0.is_some())
            .finish()
    }
}

#[cfg(target_os = "linux")]
impl PartialEq for PhysicalNetnsSlot {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => std::sync::Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}

#[cfg(target_os = "linux")]
impl Eq for PhysicalNetnsSlot {}

/// Formats a Linux `netns` name into the canonical `netns:{ns}` capture-domain key shared
/// across DNS hijack capture (`DnsHijackContext`), TUN DNS (`tun_core`), `loop_guard`, and
/// routing reverse-mapping lookups (`IngressRequest`).
#[must_use]
pub fn format_netns_capture_domain(ns: &str) -> Option<Box<str>> {
    let trimmed = ns.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("netns:") {
        Some(Box::from(trimmed))
    } else {
        Some(Box::from(format!("netns:{trimmed}")))
    }
}

/// Preserved client source & listening address metadata for an in-process loopback UDP detour bridge
/// (`inbound[].detour` carrying `mkcp`, `quic`, or `xhttp-h3`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DetourUdpPeerMeta {
    /// Original client source address from the outer inbound (`None` if unverified/absent).
    pub source: Option<SocketAddr>,
    /// Original outer listening local address (`when.{localIp, localPort}`), if known.
    pub route_local: Option<SocketAddr>,
}

static DETOUR_UDP_PEER_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static DETOUR_UDP_PEERS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(SocketAddr, SocketAddr), DetourUdpPeerMeta>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// RAII guard unregistering a loopback UDP detour peer entry when the bridge task exits.
pub struct DetourUdpPeerGuard {
    key: (SocketAddr, SocketAddr),
}

impl Drop for DetourUdpPeerGuard {
    fn drop(&mut self) {
        let mut map = DETOUR_UDP_PEERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.remove(&self.key).is_some() {
            DETOUR_UDP_PEER_COUNT.store(map.len(), std::sync::atomic::Ordering::Release);
        }
    }
}

/// Registers a loopback UDP detour bridge pair `(server_local, bridge_local)` with the real outer
/// client metadata so inner UDP listeners (`mkcp`/`quic`/`xhttp-h3`) preserve the original client IP
/// for routing, access logs, and `ipLimit`/`per_ip` accounting instead of observing `127.0.0.1`.
#[must_use]
pub fn register_detour_udp_peer(
    server_local: SocketAddr,
    bridge_local: SocketAddr,
    meta: DetourUdpPeerMeta,
) -> DetourUdpPeerGuard {
    let key = (
        InboundEndpointContext::canonical_addr(server_local),
        InboundEndpointContext::canonical_addr(bridge_local),
    );
    let normalized = DetourUdpPeerMeta {
        source: meta.source.map(InboundEndpointContext::canonical_addr),
        route_local: meta.route_local.map(InboundEndpointContext::canonical_addr),
    };
    let mut map = DETOUR_UDP_PEERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.insert(key, normalized);
    DETOUR_UDP_PEER_COUNT.store(map.len(), std::sync::atomic::Ordering::Release);
    DetourUdpPeerGuard { key }
}

/// Looks up preserved client metadata for a UDP packet received on `server_local` from `physical_peer`.
/// Fast-paths with a single atomic load when no UDP detour bridges are active.
#[must_use]
pub fn lookup_detour_udp_peer(
    server_local: SocketAddr,
    physical_peer: SocketAddr,
) -> Option<DetourUdpPeerMeta> {
    if DETOUR_UDP_PEER_COUNT.load(std::sync::atomic::Ordering::Acquire) == 0 {
        return None;
    }
    let key = (
        InboundEndpointContext::canonical_addr(server_local),
        InboundEndpointContext::canonical_addr(physical_peer),
    );
    DETOUR_UDP_PEERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied()
}

/// Resolves the effective client IP for UDP admission (`admit_outer_inbound`, ACL, `per_ip` migration).
/// Returns the preserved outer client IP for detour bridges (or `None` when outer source was absent,
/// never substituting `127.0.0.1`), or `Some(physical_peer.ip().to_canonical())` for direct traffic.
#[must_use]
pub fn effective_udp_peer_ip(
    server_local: SocketAddr,
    physical_peer: SocketAddr,
) -> Option<IpAddr> {
    if let Some(meta) = lookup_detour_udp_peer(server_local, physical_peer) {
        meta.source.map(|addr| addr.ip().to_canonical())
    } else {
        Some(physical_peer.ip().to_canonical())
    }
}

/// Preserved endpoint provenance and immutable physical listener socket identity across
/// `acceptProxyProtocol`, `sniRouter`, and `inbound[].detour`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundEndpointContext {
    pub physical_peer: Option<SocketAddr>,
    pub provenance: ClientProvenance,
    pub route_local: SocketAddr,
    pub socket_local: SocketAddr,
    pub outer_target:
        Option<(crate::hooks::SocksConnectHost, u16, weneed_routing_core::Network)>,
    #[cfg(unix)]
    pub unix_live_acl:
        Option<std::sync::Arc<(weneed_platform_net::listener_socket::UnixAclAnchor, std::path::PathBuf)>>,
    pub brutal_tcp: BrutalTcpSlot,
    pub physical_socket_options: Option<std::sync::Arc<weneed_config_adapter::InboundSocketOptions>>,
    #[cfg(target_os = "linux")]
    pub physical_netns: PhysicalNetnsSlot,
}

impl InboundEndpointContext {
    #[must_use]
    pub fn canonical_addr(addr: SocketAddr) -> SocketAddr {
        SocketAddr::new(addr.ip().to_canonical(), addr.port())
    }

    #[must_use]
    pub fn direct_tcp(socket_local: SocketAddr, physical_peer: SocketAddr) -> Self {
        let socket_local = Self::canonical_addr(socket_local);
        let physical_peer = Self::canonical_addr(physical_peer);
        Self {
            physical_peer: Some(physical_peer),
            provenance: ClientProvenance::Direct(physical_peer),
            route_local: socket_local,
            socket_local,
            outer_target: None,
            #[cfg(unix)]
            unix_live_acl: None,
            brutal_tcp: BrutalTcpSlot::default(),
            physical_socket_options: Some(std::sync::Arc::new(
                weneed_config_adapter::InboundSocketOptions::default(),
            )),
            #[cfg(target_os = "linux")]
            physical_netns: PhysicalNetnsSlot::default(),
        }
    }

    /// Builds endpoint context for a UDP-based inbound (`mkcp`, `quic`, `xhttp-h3`), restoring
    /// preserved outer client provenance when the datagram arrived via an in-process
    /// `inbound[].detour` loopback UDP bridge.
    #[must_use]
    pub fn direct_udp_or_detour(socket_local: SocketAddr, physical_peer: SocketAddr) -> Self {
        let mut ep = Self::direct_tcp(socket_local, physical_peer);
        if let Some(meta) = lookup_detour_udp_peer(socket_local, physical_peer) {
            let route_local = meta.route_local.unwrap_or(ep.socket_local);
            ep.route_local = route_local;
            ep.provenance = match meta.source {
                Some(src) => ClientProvenance::ProxyAsserted {
                    src,
                    dst: route_local,
                },
                None => ClientProvenance::UnverifiedProxy,
            };
        }
        ep
    }

    #[must_use]
    pub fn unix_local(socket_local: SocketAddr, verified_fs: bool) -> Self {
        let socket_local = Self::canonical_addr(socket_local);
        Self {
            physical_peer: None,
            provenance: ClientProvenance::UnixLocal { verified_fs },
            route_local: socket_local,
            socket_local,
            outer_target: None,
            #[cfg(unix)]
            unix_live_acl: None,
            brutal_tcp: BrutalTcpSlot::default(),
            physical_socket_options: None,
            #[cfg(target_os = "linux")]
            physical_netns: PhysicalNetnsSlot::default(),
        }
    }

    #[must_use]
    pub fn with_physical_socket_options(
        mut self,
        options: weneed_config_adapter::InboundSocketOptions,
    ) -> Self {
        self.physical_socket_options = Some(std::sync::Arc::new(options));
        self
    }

    #[must_use]
    pub fn without_physical_socket_options(mut self) -> Self {
        self.physical_socket_options = None;
        #[cfg(target_os = "linux")]
        {
            self.physical_netns = PhysicalNetnsSlot::default();
        }
        self
    }

    #[must_use]
    pub fn physical_socket_options(
        &self,
    ) -> Option<&weneed_config_adapter::InboundSocketOptions> {
        self.physical_socket_options.as_deref()
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_physical_netns(
        mut self,
        netns: Option<std::sync::Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>>,
    ) -> Self {
        self.physical_netns = PhysicalNetnsSlot(netns);
        self
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn physical_netns(
        &self,
    ) -> Option<&std::sync::Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>> {
        self.physical_netns.0.as_ref()
    }

    /// Returns the canonical `netns:{ns}` capture domain when the physical inbound listener
    /// carries `listen.socketOptions.netns`.
    #[must_use]
    pub fn netns_capture_domain(&self) -> Option<Box<str>> {
        self.physical_socket_options()
            .and_then(|o| o.netns.as_deref())
            .and_then(format_netns_capture_domain)
    }

    #[must_use]
    pub fn with_brutal_tcp(mut self, stream: &tokio::net::TcpStream) -> Self {
        self.brutal_tcp = BrutalTcpSlot(
            crate::sing_mux::BrutalTcpHandle::from_tokio_tcp(stream)
                .map(|h| std::sync::Arc::new(std::sync::Mutex::new(Some(h)))),
        );
        self
    }

    #[must_use]
    pub fn without_brutal_tcp(mut self) -> Self {
        self.brutal_tcp = BrutalTcpSlot::default();
        self
    }

    #[must_use]
    pub fn take_brutal_tcp(&self) -> Option<crate::sing_mux::BrutalTcpHandle> {
        self.brutal_tcp
            .0
            .as_ref()
            .and_then(|slot| {
                slot.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
            })
    }

    #[cfg(unix)]
    #[must_use]
    pub fn with_unix_live_acl(
        mut self,
        anchor: std::sync::Arc<weneed_platform_net::listener_socket::UnixAclAnchor>,
        path: std::path::PathBuf,
    ) -> Self {
        self.unix_live_acl = Some(std::sync::Arc::new((
            std::sync::Arc::unwrap_or_clone(anchor),
            path,
        )));
        self
    }

    #[must_use]
    pub fn with_proxy_header(mut self, parsed: ParsedProxyHeader) -> Self {
        match parsed {
            ParsedProxyHeader::Address { src, dst } => {
                let src = Self::canonical_addr(src);
                let dst = Self::canonical_addr(dst);
                self.provenance = ClientProvenance::ProxyAsserted { src, dst };
                self.route_local = dst;
            }
            ParsedProxyHeader::UnverifiedLocal => {
                self.provenance = ClientProvenance::UnverifiedProxy;
                self.route_local = self.socket_local;
            }
        }
        self
    }

    #[must_use]
    pub fn with_outer_target(
        mut self,
        host: crate::hooks::SocksConnectHost,
        port: u16,
        network: weneed_routing_core::Network,
    ) -> Self {
        self.outer_target = Some((host, port, network));
        self
    }

    #[must_use]
    pub fn verified_client(&self) -> Option<SocketAddr> {
        match self.provenance {
            ClientProvenance::Direct(addr) | ClientProvenance::ProxyAsserted { src: addr, .. } => {
                Some(Self::canonical_addr(addr))
            }
            ClientProvenance::UnverifiedProxy | ClientProvenance::UnixLocal { .. } => None,
        }
    }

    #[must_use]
    pub fn verified_client_ip(&self) -> Option<IpAddr> {
        self.verified_client().map(|addr| addr.ip().to_canonical())
    }

    #[must_use]
    pub const fn is_unverified_proxy(&self) -> bool {
        matches!(self.provenance, ClientProvenance::UnverifiedProxy)
    }

    #[must_use]
    pub const fn is_source_rewritten(&self) -> bool {
        self.provenance.is_source_rewritten()
    }

    #[must_use]
    pub const fn trusts_unix_xff(&self) -> bool {
        matches!(self.provenance, ClientProvenance::UnixLocal { verified_fs: true })
    }

    #[must_use]
    pub const fn route_local(&self) -> SocketAddr {
        self.route_local
    }

    #[must_use]
    pub const fn socket_local(&self) -> SocketAddr {
        self.socket_local
    }

    #[must_use]
    pub fn diagnostic_peer_or_route_local(&self) -> SocketAddr {
        self.verified_client()
            .or(self.physical_peer)
            .unwrap_or(self.socket_local)
    }

    /// Resolves `trustedXForwardedFor` against raw `X-Forwarded-For` header values in declaration order.
    ///
    /// Strictly decouples physical peer provenance from the authorizable client IP:
    /// when an outer trusted proxy omits `X-Forwarded-For`, supplies only trusted hops, or presents
    /// malformed/non-IP tokens before reaching an untrusted hop (or fails Unix ACL runtime
    /// verification), `provenance` transitions to `ClientProvenance::UnverifiedProxy` so
    /// `verified_client()` returns `None` while `physical_peer` remains intact for diagnostic logs.
    #[must_use]
    pub fn with_resolved_http_xff<'a, I>(
        &self,
        trusted_proxies: Option<&weneed_config_adapter::SourceList>,
        xff_lines: I,
        unix_error_log: Option<(&weneed_platform_net::log_runtime::LogRuntime, &str)>,
    ) -> Self
    where
        I: DoubleEndedIterator<Item = &'a [u8]>,
    {
        #[cfg(not(unix))]
        let _ = unix_error_log;
        let Some(proxies) = trusted_proxies else {
            return self.clone();
        };
        let fail_closed = |base: &Self| -> Self {
            let mut out = base.clone();
            out.provenance = ClientProvenance::UnverifiedProxy;
            out
        };
        match self.provenance {
            ClientProvenance::UnverifiedProxy => return self.clone(),
            ClientProvenance::Direct(addr) | ClientProvenance::ProxyAsserted { src: addr, .. } => {
                if !proxies.contains(addr.ip().to_canonical()) {
                    return self.clone();
                }
            }
            ClientProvenance::UnixLocal { verified_fs } => {
                if !verified_fs || !proxies.trusts_unix() {
                    return self.clone();
                }
                #[cfg(unix)]
                {
                    let Some(ref live) = self.unix_live_acl else {
                        return fail_closed(self);
                    };
                    if !live.0.verify_runtime(&live.1) {
                        if let Some((log, tag)) = unix_error_log {
                            log.emit_runtime(
                                weneed_config_adapter::NativeLogLevel::Error,
                                "inbound",
                                &format!(
                                    "inbound `{tag}` invalidated unix trusted proxy ACL on `{}`",
                                    live.1.display()
                                ),
                            );
                        }
                        return fail_closed(self);
                    }
                }
            }
        }
        match strip_trusted_xff_right_to_left(proxies, xff_lines) {
            Some(client_ip) => {
                let mut out = self.clone();
                out.provenance = ClientProvenance::ProxyAsserted {
                    src: SocketAddr::new(client_ip, 0),
                    dst: self.route_local,
                };
                out
            }
            None => fail_closed(self),
        }
    }

    #[must_use]
    pub fn with_resolved_header_map_xff(
        &self,
        trusted_proxies: Option<&weneed_config_adapter::SourceList>,
        headers: &http::HeaderMap,
        unix_error_log: Option<(&weneed_platform_net::log_runtime::LogRuntime, &str)>,
    ) -> Self {
        let lines: Vec<&[u8]> = headers
            .get_all("x-forwarded-for")
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect();
        self.with_resolved_http_xff(trusted_proxies, lines.into_iter(), unix_error_log)
    }
}

/// Strips trusted proxy hops right-to-left across merged `X-Forwarded-For` header values,
/// returning the first non-trusted canonicalized client IP or failing closed with `None`.
#[must_use]
pub fn strip_trusted_xff_right_to_left<'a, I>(
    trusted_proxies: &weneed_config_adapter::SourceList,
    xff_lines: I,
) -> Option<IpAddr>
where
    I: DoubleEndedIterator<Item = &'a [u8]>,
{
    for raw_line in xff_lines.rev() {
        let text = std::str::from_utf8(raw_line).ok()?;
        for hop in text.rsplit(',') {
            let ip = hop.trim().parse::<IpAddr>().ok()?;
            let canonical = ip.to_canonical();
            if !trusted_proxies.contains(canonical) {
                return Some(canonical);
            }
        }
    }
    None
}

/// Parsed inbound PROXY protocol v1/v2 header result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParsedProxyHeader {
    Address { src: SocketAddr, dst: SocketAddr },
    UnverifiedLocal,
}

/// Reads and validates an inbound `HAProxy` PROXY protocol v1 or v2 header without
/// over-reading past the end of the header.
///
/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub async fn read_proxy_protocol_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<ParsedProxyHeader> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => {
            Err(io::Error::new(io::ErrorKind::Interrupted, "proxy protocol read cancelled"))
        }
        () = tokio::time::sleep_until(deadline.into()) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "proxy protocol header timeout"))
        }
        res = read_proxy_protocol_inner(reader) => res,
    }
}

async fn read_proxy_protocol_inner<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<ParsedProxyHeader> {
    let mut head6 = [0u8; 6];
    reader.read_exact(&mut head6).await?;
    if head6 == V2_SIGNATURE[..6] {
        let mut tail10 = [0u8; 10];
        reader.read_exact(&mut tail10).await?;
        if tail10[..6] != V2_SIGNATURE[6..] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid PROXY v2 signature",
            ));
        }
        let ver_cmd = tail10[6];
        let fam_proto = tail10[7];
        let payload_len = usize::from(u16::from_be_bytes([tail10[8], tail10[9]]));
        if (ver_cmd & 0xF0) != 0x20 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported PROXY v2 protocol version",
            ));
        }
        let cmd = ver_cmd & 0x0F;
        if cmd > 0x01 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported PROXY v2 command",
            ));
        }
        if payload_len > MAX_V2_PAYLOAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PROXY v2 header exceeds maximum allowed size",
            ));
        }
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        return parse_v2_payload(cmd, fam_proto, &payload);
    }

    if &head6 == b"PROXY " {
        let mut line = Vec::with_capacity(64);
        let mut byte = [0u8; 1];
        loop {
            if line.len() + 6 >= MAX_V1_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PROXY v1 header exceeds 107 bytes",
                ));
            }
            reader.read_exact(&mut byte).await?;
            match byte[0] {
                b'\r' => {
                    if line.len() + 7 > MAX_V1_HEADER_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "PROXY v1 header exceeds 107 bytes",
                        ));
                    }
                    reader.read_exact(&mut byte).await?;
                    if byte[0] != b'\n' {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid CR without LF in PROXY v1 header",
                        ));
                    }
                    break;
                }
                b'\n' | 0x00 => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid control byte in PROXY v1 header",
                    ));
                }
                ch => line.push(ch),
            }
        }
        let text = std::str::from_utf8(&line).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 PROXY v1 header")
        })?;
        return parse_v1_line(text);
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing or unrecognized PROXY protocol header",
    ))
}

fn parse_v2_payload(cmd: u8, fam_proto: u8, payload: &[u8]) -> io::Result<ParsedProxyHeader> {
    if cmd == 0x00 {
        return Ok(ParsedProxyHeader::UnverifiedLocal);
    }
    match fam_proto {
        // AF_UNSPEC, AF_UNIX (STREAM/DGRAM), and unimplemented DGRAM over IPv4/IPv6
        // combinations fall back to UNSPEC mode (PROXY protocol v2 section 2.2).
        0x00 | 0x12 | 0x22 | 0x31 | 0x32 => {
            let min_addr_len: usize = match fam_proto {
                0x12 => 12,
                0x22 => 36,
                0x31 | 0x32 => 216,
                _ => 0,
            };
            if payload.len() < min_addr_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated PROXY v2 address block",
                ));
            }
            Ok(ParsedProxyHeader::UnverifiedLocal)
        }
        // AF_INET + STREAM
        0x11 => {
            let Some(block) = payload.first_chunk::<12>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated PROXY v2 IPv4 address block",
                ));
            };
            let src_ip = Ipv4Addr::new(block[0], block[1], block[2], block[3]);
            let dst_ip = Ipv4Addr::new(block[4], block[5], block[6], block[7]);
            if src_ip.is_unspecified() {
                return Ok(ParsedProxyHeader::UnverifiedLocal);
            }
            let src_port = u16::from_be_bytes([block[8], block[9]]);
            let dst_port = u16::from_be_bytes([block[10], block[11]]);
            Ok(ParsedProxyHeader::Address {
                src: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                dst: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
            })
        }
        // AF_INET6 + STREAM
        0x21 => {
            let Some(block) = payload.first_chunk::<36>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated PROXY v2 IPv6 address block",
                ));
            };
            let (src_raw, rest) = block.split_at(16);
            let (dst_raw, ports) = rest.split_at(16);
            let src_raw: [u8; 16] = src_raw.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated PROXY v2 IPv6 source address",
                )
            })?;
            let dst_raw: [u8; 16] = dst_raw.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated PROXY v2 IPv6 destination address",
                )
            })?;
            let ports: [u8; 4] = ports.try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated PROXY v2 IPv6 ports")
            })?;
            let src_ip = Ipv6Addr::from(src_raw).to_canonical();
            let dst_ip = Ipv6Addr::from(dst_raw).to_canonical();
            if src_ip.is_unspecified() {
                return Ok(ParsedProxyHeader::UnverifiedLocal);
            }
            let src_port = u16::from_be_bytes([ports[0], ports[1]]);
            let dst_port = u16::from_be_bytes([ports[2], ports[3]]);
            Ok(ParsedProxyHeader::Address {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported PROXY v2 address family/protocol",
        )),
    }
}

fn parse_strict_v4_token(token: &str) -> Option<Ipv4Addr> {
    let mut parts = token.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let part = parts.next()?;
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

fn parse_strict_v6_token(token: &str) -> Option<IpAddr> {
    if token.contains('[') || token.contains(']') || token.contains('%') {
        return None;
    }
    token.parse::<Ipv6Addr>().ok().map(|v6| v6.to_canonical())
}

fn parse_strict_port_token(token: &str) -> Option<u16> {
    if token.is_empty()
        || (token.len() > 1 && token.starts_with('0'))
        || !token.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    token.parse::<u16>().ok()
}

fn parse_v1_line(text: &str) -> io::Result<ParsedProxyHeader> {
    if text == "UNKNOWN" || text.starts_with("UNKNOWN ") {
        if !text.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid non-ASCII characters in PROXY v1 UNKNOWN header",
            ));
        }
        return Ok(ParsedProxyHeader::UnverifiedLocal);
    }
    let parts: Vec<&str> = text.split(' ').collect();
    let [family, src_token, dst_token, src_port_token, dst_port_token] = parts.as_slice() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed PROXY v1 field count",
        ));
    };
    let src_port = parse_strict_port_token(src_port_token).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 source port")
    })?;
    let dst_port = parse_strict_port_token(dst_port_token).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 destination port")
    })?;
    match *family {
        "TCP4" => {
            let src_ip = parse_strict_v4_token(src_token).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 TCP4 source IP")
            })?;
            let dst_ip = parse_strict_v4_token(dst_token).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 TCP4 dest IP")
            })?;
            if src_ip.is_unspecified() {
                return Ok(ParsedProxyHeader::UnverifiedLocal);
            }
            Ok(ParsedProxyHeader::Address {
                src: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                dst: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
            })
        }
        "TCP6" => {
            let src_ip = parse_strict_v6_token(src_token).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 TCP6 source IP")
            })?;
            let dst_ip = parse_strict_v6_token(dst_token).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 TCP6 dest IP")
            })?;
            if src_ip.is_unspecified() {
                return Ok(ParsedProxyHeader::UnverifiedLocal);
            }
            Ok(ParsedProxyHeader::Address {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported PROXY v1 transport family",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;

    use http::{HeaderMap, HeaderValue};
    use serde_json::json;
    use weneed_config_adapter::{SourceList, TunHostPlatform, parse_native_config_json_for_platform};

    use super::*;

    const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn parse_trusted_xff(items: &[&str], unix_listener: bool) -> Arc<SourceList> {
        let listen = if unix_listener {
            json!({ "unixPath": "/tmp/d42b-proxy-protocol-unit.sock" })
        } else {
            json!({ "address": "127.0.0.1", "port": 24001 })
        };
        let cfg = json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "in-ws",
                "protocol": "vless",
                "listen": listen,
                "settings": { "users": [{ "uuid": TEST_UUID }] },
                "transport": {
                    "type": "ws",
                    "settings": {
                        "path": "/ws",
                        "trustedXForwardedFor": items
                    }
                }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        })
        .to_string();
        let plan =
            parse_native_config_json_for_platform(&cfg, None, TunHostPlatform::Linux).unwrap();
        Arc::clone(
            plan.inbounds()[0]
                .stream()
                .and_then(weneed_config_adapter::StreamPlan::trusted_proxies)
                .expect("parsed ws inbound must retain trustedXForwardedFor"),
        )
    }

    #[test]
    fn xff_resolves_right_to_left_across_multiple_headers_and_commas() {
        let trusted = parse_trusted_xff(&["10.0.0.0/8", "172.16.0.0/12"], false);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 51234);
        let base = InboundEndpointContext::direct_tcp(local, peer);

        let lines = [
            b"198.51.100.1, 203.0.113.77".as_slice(),
            b"172.16.4.5, 10.9.8.7".as_slice(),
        ];
        let resolved = base.with_resolved_http_xff(Some(&trusted), lines.into_iter(), None);

        assert!(!resolved.is_unverified_proxy());
        assert_eq!(resolved.physical_peer, Some(peer));
        assert_eq!(
            resolved.verified_client_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)))
        );
        assert!(resolved.verified_client().is_some());
    }

    #[test]
    fn xff_canonicalizes_ipv4_mapped_ipv6_peer_and_header_hop() {
        let trusted = parse_trusted_xff(&["10.0.0.0/8"], false);
        let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let mapped_peer = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(10, 0, 0, 9).to_ipv6_mapped()),
            52000,
        );
        let base = InboundEndpointContext::direct_tcp(local, mapped_peer);

        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("::ffff:198.51.100.44, ::ffff:10.1.1.1"),
        );
        let resolved = base.with_resolved_header_map_xff(Some(&trusted), &headers, None);

        assert!(!resolved.is_unverified_proxy());
        assert_eq!(
            resolved.verified_client_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)))
        );
    }

    #[test]
    fn untrusted_physical_peer_ignores_spoofed_xff() {
        let trusted = parse_trusted_xff(&["10.0.0.0/8"], false);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let untrusted_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 61000);
        let base = InboundEndpointContext::direct_tcp(local, untrusted_peer);

        let lines = [b"198.51.100.1, 127.0.0.1".as_slice()];
        let resolved = base.with_resolved_http_xff(Some(&trusted), lines.into_iter(), None);

        assert!(!resolved.is_unverified_proxy());
        assert_eq!(
            resolved.verified_client_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
        );
        assert_eq!(resolved.physical_peer, Some(untrusted_peer));
    }

    #[test]
    fn trusted_peer_missing_all_trusted_or_malformed_xff_fails_closed_preserving_physical_peer() {
        let trusted = parse_trusted_xff(&["10.0.0.0/8"], false);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 51234);
        let base = InboundEndpointContext::direct_tcp(local, peer);

        // Missing header
        let missing = base.with_resolved_http_xff(Some(&trusted), std::iter::empty(), None);
        assert!(missing.is_unverified_proxy());
        assert_eq!(missing.verified_client(), None);
        assert_eq!(missing.verified_client_ip(), None);
        assert_eq!(missing.physical_peer, Some(peer));

        // All hops trusted
        let all_trusted = base.with_resolved_http_xff(
            Some(&trusted),
            [b"10.0.0.3, 10.0.0.4".as_slice()].into_iter(),
            None,
        );
        assert!(all_trusted.is_unverified_proxy());
        assert_eq!(all_trusted.verified_client(), None);
        assert_eq!(all_trusted.physical_peer, Some(peer));

        // Rightmost non-trusted hop malformed
        let malformed = base.with_resolved_http_xff(
            Some(&trusted),
            [b"198.51.100.5, not-an-ip, 10.0.0.4".as_slice()].into_iter(),
            None,
        );
        assert!(malformed.is_unverified_proxy());
        assert_eq!(malformed.verified_client(), None);
        assert_eq!(malformed.physical_peer, Some(peer));
    }

    #[test]
    fn unix_local_requires_verified_fs_and_live_acl_on_unix() {
        let trusted = parse_trusted_xff(&["unix", "10.0.0.0/8"], true);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

        let unverified_fs = InboundEndpointContext::unix_local(local, false);
        assert!(!unverified_fs.trusts_unix_xff());
        let res_unverified = unverified_fs.with_resolved_http_xff(
            Some(&trusted),
            [b"198.51.100.77, 10.0.0.1".as_slice()].into_iter(),
            None,
        );
        assert_eq!(res_unverified.verified_client(), None);
        assert!(!res_unverified.is_unverified_proxy());

        let verified_fs = InboundEndpointContext::unix_local(local, true);
        assert!(verified_fs.trusts_unix_xff());
        let res_verified = verified_fs.with_resolved_http_xff(
            Some(&trusted),
            [b"198.51.100.77, 10.0.0.1".as_slice()].into_iter(),
            None,
        );
        #[cfg(unix)]
        {
            // Missing live UnixAclAnchor/path on Unix fails closed.
            assert!(res_verified.is_unverified_proxy());
            assert_eq!(res_verified.verified_client(), None);
        }
        #[cfg(not(unix))]
        {
            assert!(!res_verified.is_unverified_proxy());
            assert_eq!(
                res_verified.verified_client_ip(),
                Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
            );
        }
    }

    #[test]
    fn detour_udp_peer_registry_preserves_client_ip_and_cleans_up_on_drop() {
        let srv: SocketAddr = "127.0.0.1:44101".parse().unwrap();
        let bridge: SocketAddr = "127.0.0.1:44102".parse().unwrap();
        let other_peer: SocketAddr = "127.0.0.1:44199".parse().unwrap();
        let real_client: SocketAddr = "203.0.113.88:51234".parse().unwrap();
        let outer_local: SocketAddr = "198.51.100.1:8443".parse().unwrap();

        // Positive: registered loopback bridge preserves original client IP & route_local.
        let guard = register_detour_udp_peer(
            srv,
            bridge,
            DetourUdpPeerMeta {
                source: Some(real_client),
                route_local: Some(outer_local),
            },
        );
        let ep = InboundEndpointContext::direct_udp_or_detour(srv, bridge);
        assert_eq!(ep.verified_client(), Some(real_client));
        assert_eq!(ep.verified_client_ip(), Some(real_client.ip()));
        assert_eq!(ep.route_local(), outer_local);
        assert!(ep.is_source_rewritten());
        assert_eq!(effective_udp_peer_ip(srv, bridge), Some(real_client.ip()));

        // Negative: unrelated loopback peer does not inherit detour metadata.
        let other_ep = InboundEndpointContext::direct_udp_or_detour(srv, other_peer);
        assert_eq!(other_ep.verified_client(), Some(other_peer));
        assert!(!other_ep.is_source_rewritten());
        assert_eq!(effective_udp_peer_ip(srv, other_peer), Some(other_peer.ip()));

        drop(guard);
        assert_eq!(lookup_detour_udp_peer(srv, bridge), None);
        let after_drop = InboundEndpointContext::direct_udp_or_detour(srv, bridge);
        assert_eq!(after_drop.verified_client(), Some(bridge));

        // Negative / fail-closed: detour with source=None must yield UnverifiedProxy (never 127.0.0.1).
        let unverified_guard = register_detour_udp_peer(
            srv,
            bridge,
            DetourUdpPeerMeta {
                source: None,
                route_local: Some(outer_local),
            },
        );
        let unverified_ep = InboundEndpointContext::direct_udp_or_detour(srv, bridge);
        assert!(unverified_ep.is_unverified_proxy());
        assert_eq!(unverified_ep.verified_client(), None);
        assert_eq!(effective_udp_peer_ip(srv, bridge), None);
        drop(unverified_guard);
    }
}

#[cfg(test)]
#[path = "unit_tests/proxy_v2_dgram_unspec_fallback_tests.rs"]
mod proxy_v2_dgram_unspec_fallback_tests;
