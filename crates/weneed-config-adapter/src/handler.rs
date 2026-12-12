// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use weneed_routing_core::{
    DnsResolverId, IpInterval, IpPrefix, Network, NetworkSelectionPlan, TcpFragmentPlan,
    TlsSpoofPlan, UdpNoisePlan,
};

use crate::{
    AddressPlan, AnyTlsOutboundPlan, HttpInboundPlan, InboundAccessControl, MixedInboundPlan,
    SocksInboundPlan, StreamPlan, TrojanOutboundPlan, VlessInboundPlan, VlessOutboundPlan,
    VmessOutboundPlan,
};

/// Validated listen address for the first executable inbound surface.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum InboundListenPlan {
    /// Official omitted-listen behavior: bind the platform wildcard address.
    #[default]
    Any,
    /// Bind one literal IP address.
    Ip(IpAddr),
    /// Bind the official special `localhost` name.
    Localhost,
}

/// One inclusive inbound port range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortRangePlan {
    from: u16,
    to: u16,
}

impl PortRangePlan {
    pub(crate) const fn new(from: u16, to: u16) -> Self {
        Self { from, to }
    }

    /// First port in the inclusive range.
    #[must_use]
    pub const fn from(self) -> u16 {
        self.from
    }

    /// Last port in the inclusive range.
    #[must_use]
    pub const fn to(self) -> u16 {
        self.to
    }
}

/// Sniffer protocol accepted by the official inbound wrapper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SniffingProtocol {
    Http,
    Tls,
    Quic,
    FakeDns,
}

/// Validated sniffing selection for one inbound.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SniffingPlan {
    enabled: bool,
    destination_override: Vec<SniffingProtocol>,
    metadata_only: bool,
    route_only: bool,
}

impl SniffingPlan {
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    #[must_use]
    pub fn destination_override(&self) -> &[SniffingProtocol] {
        &self.destination_override
    }

    #[must_use]
    pub const fn metadata_only(&self) -> bool {
        self.metadata_only
    }

    #[must_use]
    pub const fn route_only(&self) -> bool {
        self.route_only
    }
}

/// Official sender/freedom domain strategy spelling normalized to one plan.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DomainStrategyPlan {
    #[default]
    AsIs,
    UseIp,
    UseIpv4,
    UseIpv6,
    UseIpv4ThenIpv6,
    UseIpv6ThenIpv4,
    ForceIp,
    ForceIpv4,
    ForceIpv6,
    ForceIpv4ThenIpv6,
    ForceIpv6ThenIpv4,
}

/// Special or literal source address selected by `sendThrough`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SendThroughAddressPlan {
    Ip(IpAddr),
    Origin,
    SourceIp,
}

/// Validated source-bind request for one outbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SendThroughPlan {
    address: SendThroughAddressPlan,
    prefix: Option<u8>,
}

impl SendThroughPlan {
    #[must_use]
    pub const fn address(&self) -> &SendThroughAddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn prefix(&self) -> Option<u8> {
        self.prefix
    }
}

/// Official outer Mux.Cool settings, distinct from XHTTP XMUX.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionMuxPlan {
    enabled: bool,
    concurrency: i16,
    xudp_concurrency: i16,
    xudp_proxy_udp443: String,
}

impl SessionMuxPlan {
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    #[must_use]
    pub const fn concurrency(&self) -> i16 {
        self.concurrency
    }

    #[must_use]
    pub const fn xudp_concurrency(&self) -> i16 {
        self.xudp_concurrency
    }

    #[must_use]
    pub fn xudp_proxy_udp443(&self) -> &str {
        &self.xudp_proxy_udp443
    }
}

/// Supported direct-outbound settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FreedomOutboundPlan {
    domain_strategy: DomainStrategyPlan,
    domain_resolver: Option<DnsResolverId>,
    sources: DirectDialSources,
    user_level: u32,
    proxy_protocol: u8,
}

/// Optional literal source binds selected by the actual dial address family.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirectDialSources {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl DirectDialSources {
    #[must_use]
    pub fn for_address(self, address: IpAddr) -> Option<IpAddr> {
        match address.to_canonical() {
            IpAddr::V4(_) => self.ipv4.map(IpAddr::V4),
            IpAddr::V6(_) => self.ipv6.map(IpAddr::V6),
        }
    }
}

impl FreedomOutboundPlan {
    #[must_use]
    pub const fn domain_strategy(self) -> DomainStrategyPlan {
        self.domain_strategy
    }

    /// Named native resolver for this outbound's effective dial target.
    #[must_use]
    pub const fn domain_resolver(self) -> Option<DnsResolverId> {
        self.domain_resolver
    }

    #[must_use]
    pub const fn dial_sources(self) -> DirectDialSources {
        self.sources
    }

    #[must_use]
    pub const fn user_level(self) -> u32 {
        self.user_level
    }

    #[must_use]
    pub const fn proxy_protocol(self) -> u8 {
        self.proxy_protocol
    }
}

/// Protocol-specific outbound settings admitted by R6F.
#[derive(Debug)]
pub enum OutboundProtocolPlan {
    Vless(VlessOutboundPlan),
    AnyTls(AnyTlsOutboundPlan),
    Hysteria2(crate::native::NativeHysteria2OutboundPlan),
    Tuic(crate::native::NativeTuicOutboundPlan),
    Trojan(TrojanOutboundPlan),
    Shadowsocks(crate::native::NativeShadowsocksOutboundPlan),
    Vmess(VmessOutboundPlan),
    Freedom(FreedomOutboundPlan),
    Http(crate::native::HttpOutboundPlan),
    Socks(crate::native::SocksOutboundPlan),
    Blackhole,
    Group(crate::native::NativeOutboundGroupPlan),
    VlessReverse(crate::native::NativeVlessReverseOutboundPlan),
    Wireguard(Arc<crate::native::NativeWireguardEndpointPlan>),
}

impl OutboundProtocolPlan {
    /// Returns the node-level remote UDP association isolation mode.
    #[must_use]
    pub const fn udp_association_mode(&self) -> crate::UdpAssociationMode {
        match self {
            Self::Vless(p) => p.udp_association_mode(),
            Self::AnyTls(p) => p.udp_association_mode(),
            Self::Hysteria2(p) => p.udp_association_mode(),
            Self::Tuic(p) => p.udp_association_mode(),
            Self::Trojan(p) => p.udp_association_mode(),
            Self::Shadowsocks(p) => p.udp_association_mode(),
            Self::Vmess(p) => p.udp_association_mode(),
            Self::Socks(p) => p.udp_association_mode(),
            Self::Freedom(_)
            | Self::Http(_)
            | Self::Blackhole
            | Self::Group(_)
            | Self::VlessReverse(_)
            | Self::Wireguard(_) => crate::UdpAssociationMode::Auto,
        }
    }
}

/// Protocol-specific inbound settings admitted by the configuration adapter.
#[derive(Debug)]
pub enum InboundProtocolPlan {
    /// VLESS server settings used by the existing configuration-driven server.
    Vless(VlessInboundPlan),
    /// Native `VMess` server settings.
    Vmess(crate::native::NativeVmessInboundPlan),
    /// Native `AnyTLS` server settings.
    AnyTls(crate::native::NativeAnyTlsInboundPlan),
    /// Native Hysteria 2 server settings.
    Hysteria2(crate::native::NativeHysteria2InboundPlan),
    /// Native TUIC v5 server settings.
    Tuic(crate::native::NativeTuicInboundPlan),
    /// Native Hysteria Realm coordinator server settings.
    HysteriaRealm(crate::native::NativeHysteriaRealmInboundPlan),
    /// Native Trojan server settings.
    Trojan(crate::native::NativeTrojanInboundPlan),
    /// Native Shadowsocks / SS-2022 server settings.
    Shadowsocks(crate::native::NativeShadowsocksInboundPlan),
    /// SOCKS server settings.
    Socks(SocksInboundPlan),
    /// Native HTTP/1.1 proxy server settings.
    Http(HttpInboundPlan),
    /// Native Mixed (HTTP/1.1 + SOCKS) proxy server settings.
    Mixed(MixedInboundPlan),
    /// Native raw TCP/UDP port-forwarding inbound settings.
    Direct(crate::native::DirectInboundPlan),
    /// Native pre-TLS SNI demultiplexing router inbound settings.
    SniRouter(crate::native::SniRouterInboundPlan),
    /// Native VLESS reverse bridge inbound settings (`L898-914`).
    VlessReverse(crate::native::NativeVlessReverseInboundPlan),
    /// Native transparent REDIRECT TCP inbound settings (`P:L965-969`).
    Redirect(crate::native::RedirectInboundPlan),
    /// Native transparent TPROXY TCP/UDP inbound settings (`P:L970-979`).
    Tproxy(crate::native::TproxyInboundPlan),
}

impl InboundProtocolPlan {
    /// Returns the validated `settings.udpNat` policy for UDP-NAT-capable inbounds.
    #[must_use]
    pub const fn udp_nat(&self) -> Option<crate::NativeTunUdpNatPlan> {
        match self {
            Self::Vless(p) => Some(p.udp_nat()),
            Self::Vmess(p) => Some(p.udp_nat()),
            Self::AnyTls(p) => Some(p.udp_nat()),
            Self::Hysteria2(p) => Some(p.udp_nat()),
            Self::Tuic(p) => Some(p.udp_nat()),
            Self::Trojan(p) => Some(p.udp_nat()),
            Self::Shadowsocks(p) if !p.is_relay() => Some(p.udp_nat()),
            Self::Socks(p) => Some(p.udp_nat()),
            Self::Mixed(p) => Some(p.udp_nat()),
            Self::Tproxy(p) => Some(p.udp_nat()),
            Self::Shadowsocks(_)
            | Self::Http(_)
            | Self::Direct(_)
            | Self::SniRouter(_)
            | Self::VlessReverse(_)
            | Self::Redirect(_)
            | Self::HysteriaRealm(_) => None,
        }
    }
}

/// Optional physical socket binding parameters shared by inbound listeners (`P:L345`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InboundSocketOptions {
    pub bind_interface: Option<Box<str>>,
    pub routing_mark: u32,
    pub routing_table: Option<i32>,
    pub netns: Option<Box<str>>,
    pub reuse_addr: Option<bool>,
    pub udp_fragment: Option<bool>,
    pub tcp_no_delay: Option<bool>,
    pub tcp_keep_alive: Option<(bool, u64, u64)>,
    pub tcp_fast_open: Option<bool>,
    pub tcp_fast_open_queue_length: Option<u32>,
    pub tcp_multi_path: Option<bool>,
    pub tcp_congestion: Option<Box<str>>,
    pub tcp_user_timeout_ms: Option<u64>,
    pub tcp_window_clamp: Option<u64>,
    pub tcp_max_seg: Option<u64>,
    pub rx_buffer_bytes: Option<u64>,
    pub tx_buffer_bytes: Option<u64>,
    pub dual_stack: Option<bool>,
    pub accept_proxy_protocol: bool,
    pub allow_untrusted_proxy_protocol: bool,
}

impl InboundSocketOptions {
    #[must_use]
    pub const fn rx_buffer_bytes(&self) -> Option<u64> {
        self.rx_buffer_bytes
    }

    #[must_use]
    pub const fn tx_buffer_bytes(&self) -> Option<u64> {
        self.tx_buffer_bytes
    }
}

/// One normalized IP/CIDR/range/wildcard filter term in `inbound[].listen[].address` (`Spec L376, L407`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundHostSelectionTerm {
    pub interval: IpInterval,
    pub path: Box<str>,
}

/// Dynamic host-interface IP selection expression for `inbound[].listen[].address` (`Spec L407`).
#[derive(Clone, Debug)]
pub struct InboundHostSelectionPlan {
    pub terms: Box<[InboundHostSelectionTerm]>,
    pub networks: Box<[Network]>,
    pub ports: Box<[PortRangePlan]>,
    pub access_control: Option<Arc<InboundAccessControl>>,
    pub options: InboundSocketOptions,
}

/// Stream-oriented Unix domain socket endpoint bound by an inbound (`Spec L378-379`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundUnixSocketPlan {
    pub path: Box<str>,
    pub is_abstract: bool,
    pub mode: Option<u32>,
    pub handshake_timeout_secs: Option<u64>,
    pub options: InboundSocketOptions,
}

impl InboundUnixSocketPlan {
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[must_use]
    pub const fn mode(&self) -> Option<u32> {
        self.mode
    }

    #[must_use]
    pub const fn is_abstract(&self) -> bool {
        self.is_abstract
    }

    #[must_use]
    pub fn strict_owner_only(&self) -> bool {
        self.mode.is_none_or(|m| m.trailing_zeros() >= 6)
    }

    #[must_use]
    pub const fn options(&self) -> &InboundSocketOptions {
        &self.options
    }
}

/// Validated `inbound[].detour` target binding for in-memory plaintext stream injection (`Spec L366`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundDetourPlan {
    pub tag: Box<str>,
    pub inbound_index: usize,
    pub path: Box<str>,
    pub supports_tcp: bool,
    pub supports_udp: bool,
}

/// DNS discovery mechanism for dynamic `server.address`/`server.port` resolution (`Spec L1176`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ServerDiscoveryType {
    /// DNS `SRV` record (`QTYPE = 33`, RFC 2782 priority/weight selection).
    Srv,
    /// DNS `TXT` record (`QTYPE = 16`, concatenated character strings holding `host:port`).
    Txt,
    /// DNS `AAAA` `ip4p` encoding (`2001::/80` prefix embedding IPv4 + big-endian port).
    Ip4p,
}

impl ServerDiscoveryType {
    /// Parses a `server.discovery.type` JSON string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "srv" => Some(Self::Srv),
            "txt" => Some(Self::Txt),
            "ip4p" => Some(Self::Ip4p),
            _ => None,
        }
    }

    /// Returns the DNS query type number associated with this discovery mode.
    #[must_use]
    pub const fn qtype(self) -> u16 {
        match self {
            Self::Srv => 33,
            Self::Txt => 16,
            Self::Ip4p => 28,
        }
    }
}

/// Which endpoint component(s) `server.discovery` overwrites before physical dialing (`Spec L1176`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum ServerDiscoveryOverride {
    #[default]
    Both,
    Address,
    Port,
}

impl ServerDiscoveryOverride {
    /// Parses a `server.discovery.override` JSON string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "both" => Some(Self::Both),
            "address" => Some(Self::Address),
            "port" => Some(Self::Port),
            _ => None,
        }
    }

    /// Reports whether discovery replaces the dialed server host/address.
    #[must_use]
    pub const fn overrides_address(self) -> bool {
        matches!(self, Self::Both | Self::Address)
    }

    /// Reports whether discovery replaces the dialed server port.
    #[must_use]
    pub const fn overrides_port(self) -> bool {
        matches!(self, Self::Both | Self::Port)
    }
}

/// Validated `outbound[].server.discovery` configuration (`Spec L1176`).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ServerDiscoveryPlan {
    pub kind: ServerDiscoveryType,
    pub record_name: Box<str>,
    pub override_mode: ServerDiscoveryOverride,
}

/// Validated outbound remote network or Unix domain socket endpoint (`Spec L1176`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboundServerEndpointPlan {
    Tcp {
        address: AddressPlan,
        port: u16,
        discovery: Option<ServerDiscoveryPlan>,
    },
    Unix {
        path: Box<str>,
        is_abstract: bool,
    },
}

impl OutboundServerEndpointPlan {
    /// Returns the network address, or `127.0.0.1` sentinel when dialing a Unix socket.
    #[must_use]
    pub fn address(&self) -> AddressPlan {
        match self {
            Self::Tcp { address, .. } => address.clone(),
            Self::Unix { .. } => AddressPlan::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        }
    }

    /// Returns the TCP/UDP port, or `0` when dialing a Unix socket.
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Tcp { port, .. } => *port,
            Self::Unix { .. } => 0,
        }
    }

    /// Returns `Some(path)` when configured with `server.unixPath`.
    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        match self {
            Self::Unix { path, .. } => Some(path.as_ref()),
            Self::Tcp { .. } => None,
        }
    }

    /// Returns `Some(plan)` when `server.discovery` is enabled.
    #[must_use]
    pub const fn discovery(&self) -> Option<&ServerDiscoveryPlan> {
        match self {
            Self::Tcp { discovery, .. } => discovery.as_ref(),
            Self::Unix { .. } => None,
        }
    }

    /// Reports whether this endpoint dials a Unix domain socket.
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        matches!(self, Self::Unix { .. })
    }
}

/// Optional physical socket binding and dial parameters for outbound dials (`P:L1034-1043`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OutboundDialOptions {
    pub bind_interface: Option<Box<str>>,
    pub routing_mark: u32,
    pub routing_table: Option<i32>,
    pub netns: Option<Box<str>>,
    pub protect_path: Option<Box<str>>,
    pub auto_detect_interface: Option<bool>,
    pub override_android_vpn: Option<bool>,
    pub bind_v4: Option<IpPrefix>,
    pub bind_v6: Option<IpPrefix>,
    pub bind_source_mode: Option<crate::native::NativeBindSourceMode>,
    pub bind_address_no_port: Option<bool>,
    pub reuse_addr: Option<bool>,
    pub udp_fragment: Option<bool>,
    pub tcp_no_delay: Option<bool>,
    pub tcp_keep_alive: Option<(bool, u64, u64)>,
    pub tcp_fast_open: Option<bool>,
    pub tcp_multi_path: Option<bool>,
    pub tcp_congestion: Option<Box<str>>,
    pub tcp_user_timeout_ms: Option<u64>,
    pub tcp_window_clamp: Option<u64>,
    pub tcp_max_seg: Option<u64>,
    pub rx_buffer_bytes: Option<u64>,
    pub tx_buffer_bytes: Option<u64>,
    pub ip_strategy: Option<crate::native::NativeDnsIpStrategy>,
    pub happy_eyeballs: Option<(bool, u64, usize, usize)>,
    pub network_selection: Option<NetworkSelectionPlan>,
    pub tcp_fragment: Option<TcpFragmentPlan>,
    pub udp_noise: Option<UdpNoisePlan>,
    pub tls_spoof: Option<TlsSpoofPlan>,
    pub explicit_routing_mark: bool,
    pub explicit_routing_table: bool,
    pub has_explicit_domain_resolver: bool,
    pub detour: Option<Box<str>>,
    pub detour_index: Option<usize>,
    pub detour_path: Option<String>,
}

/// Bitflags describing the listener capabilities of an [`InboundHandlerPlan`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct InboundListenerCaps(u8);

impl InboundListenerCaps {
    pub(crate) const HAS_LISTENER: u8 = 1 << 0;
    pub(crate) const HAS_TCP: u8 = 1 << 1;
    pub(crate) const HAS_IP_TCP: u8 = 1 << 2;
    pub(crate) const HAS_UDP: u8 = 1 << 3;
    pub(crate) const PRIMARY_IS_UDP_ONLY: u8 = 1 << 4;

    pub(crate) const fn empty() -> Self {
        Self(0)
    }

    pub(crate) const fn native_tcp() -> Self {
        Self(Self::HAS_LISTENER | Self::HAS_TCP | Self::HAS_IP_TCP)
    }

    pub(crate) const fn with_flag(mut self, bit: u8, enabled: bool) -> Self {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
        self
    }

    pub(crate) const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }
}

/// Validated inbound handler wrapper.
#[derive(Debug)]
pub struct InboundHandlerPlan {
    tag: String,
    name: Option<Box<str>>,
    listen: InboundListenPlan,
    ports: Vec<PortRangePlan>,
    stream: Option<StreamPlan>,
    sniffing: Option<SniffingPlan>,
    protocol: InboundProtocolPlan,
    access_control: Option<Arc<InboundAccessControl>>,
    socket_options: InboundSocketOptions,
    additional_tcp_listeners: Box<[InboundSocketPlan]>,
    additional_udp_listeners: Box<[InboundSocketPlan]>,
    host_selections: Box<[InboundHostSelectionPlan]>,
    unix_listeners: Box<[InboundUnixSocketPlan]>,
    detour: Option<InboundDetourPlan>,
    policy: Option<Box<str>>,
    handshake_timeout_secs: Option<u64>,
    listener_caps: InboundListenerCaps,
}

/// One physical listener and its source policy.
#[derive(Debug)]
pub struct InboundSocketPlan {
    pub address: SocketAddr,
    pub access_control: Option<Arc<InboundAccessControl>>,
    pub options: InboundSocketOptions,
}

impl InboundHandlerPlan {
    pub(crate) fn native(
        tag: String,
        listen: IpAddr,
        port: u16,
        protocol: InboundProtocolPlan,
        stream: Option<StreamPlan>,
        access_control: Option<Arc<InboundAccessControl>>,
    ) -> Self {
        Self {
            tag,
            name: None,
            listen: InboundListenPlan::Ip(listen),
            ports: vec![PortRangePlan {
                from: port,
                to: port,
            }],
            stream,
            sniffing: None,
            protocol,
            access_control,
            socket_options: InboundSocketOptions::default(),
            additional_tcp_listeners: Box::default(),
            additional_udp_listeners: Box::default(),
            host_selections: Box::default(),
            unix_listeners: Box::default(),
            detour: None,
            policy: None,
            handshake_timeout_secs: None,
            listener_caps: InboundListenerCaps::native_tcp(),
        }
    }

    pub(crate) fn native_listenerless(
        tag: String,
        protocol: InboundProtocolPlan,
        stream: Option<StreamPlan>,
    ) -> Self {
        Self {
            tag,
            name: None,
            listen: InboundListenPlan::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ports: Vec::new(),
            stream,
            sniffing: None,
            protocol,
            access_control: None,
            socket_options: InboundSocketOptions::default(),
            additional_tcp_listeners: Box::default(),
            additional_udp_listeners: Box::default(),
            host_selections: Box::default(),
            unix_listeners: Box::default(),
            detour: None,
            policy: None,
            handshake_timeout_secs: None,
            listener_caps: InboundListenerCaps::empty(),
        }
    }

    /// Returns whether this inbound binds its own physical listener socket(s).
    #[must_use]
    pub const fn has_listener(&self) -> bool {
        self.listener_caps.has(InboundListenerCaps::HAS_LISTENER)
    }

    /// Returns whether this inbound binds any TCP or stream Unix listener socket.
    #[must_use]
    pub const fn has_tcp_listener(&self) -> bool {
        self.listener_caps.has(InboundListenerCaps::HAS_TCP)
    }

    /// Returns whether this inbound binds any external IP-based TCP listener socket.
    #[must_use]
    pub const fn has_ip_tcp_listener(&self) -> bool {
        self.listener_caps.has(InboundListenerCaps::HAS_IP_TCP)
    }

    /// Returns whether this inbound binds any UDP listener socket.
    #[must_use]
    pub const fn has_udp_listener(&self) -> bool {
        self.listener_caps.has(InboundListenerCaps::HAS_UDP)
    }

    /// Returns whether the primary listener slot carries a UDP-only literal address
    /// (for example, when a dual-L4 inbound's TCP listeners use `unixPath`/`hostSelection`
    /// while its only literal IP listener is UDP).
    #[must_use]
    pub const fn primary_is_udp_only(&self) -> bool {
        self.listener_caps
            .has(InboundListenerCaps::PRIMARY_IS_UDP_ONLY)
    }

    pub(crate) const fn with_listener_caps(mut self, caps: InboundListenerCaps) -> Self {
        self.listener_caps = caps;
        self
    }

    pub(crate) fn with_host_selections(
        mut self,
        selections: Vec<InboundHostSelectionPlan>,
    ) -> Self {
        self.host_selections = selections.into_boxed_slice();
        self
    }

    pub(crate) fn with_unix_listeners(mut self, unix: Vec<InboundUnixSocketPlan>) -> Self {
        self.unix_listeners = unix.into_boxed_slice();
        self
    }

    #[must_use]
    pub fn host_selections(&self) -> &[InboundHostSelectionPlan] {
        &self.host_selections
    }

    #[must_use]
    pub fn unix_listeners(&self) -> &[InboundUnixSocketPlan] {
        &self.unix_listeners
    }

    #[must_use]
    pub const fn detour(&self) -> Option<&InboundDetourPlan> {
        self.detour.as_ref()
    }

    pub(crate) fn set_detour(&mut self, detour: Option<InboundDetourPlan>) {
        self.detour = detour;
    }

    pub(crate) fn with_name(mut self, name: Option<Box<str>>) -> Self {
        self.name = name;
        self
    }

    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub(crate) fn with_policy(mut self, policy: Option<Box<str>>) -> Self {
        self.policy = policy;
        self
    }

    pub(crate) fn with_handshake_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.handshake_timeout_secs = secs;
        self
    }

    pub(crate) fn with_socket_options(mut self, options: InboundSocketOptions) -> Self {
        self.socket_options = options;
        self
    }

    /// Physical socket options (`bindInterface`, `routingMark`, `netns`) for the primary listener.
    #[must_use]
    pub const fn socket_options(&self) -> &InboundSocketOptions {
        &self.socket_options
    }

    /// Optional named `general.connectionPolicy.profiles` reference.
    #[must_use]
    pub fn policy(&self) -> Option<&str> {
        self.policy.as_deref()
    }

    /// Optional inbound security/protocol handshake timeout override (seconds).
    #[must_use]
    pub fn handshake_timeout_secs(&self) -> Option<u64> {
        self.handshake_timeout_secs
            .or_else(|| self.stream.as_ref().and_then(StreamPlan::handshake_timeout_secs))
    }

    pub(crate) fn with_additional_udp_listeners(
        mut self,
        listeners: Vec<InboundSocketPlan>,
    ) -> Self {
        self.additional_udp_listeners = listeners.into_boxed_slice();
        self
    }

    pub(crate) fn with_additional_tcp_listeners(mut self, listeners: Vec<InboundSocketPlan>) -> Self {
        self.additional_tcp_listeners = listeners.into_boxed_slice();
        self
    }

    #[must_use]
    pub fn additional_tcp_listeners(&self) -> &[InboundSocketPlan] {
        &self.additional_tcp_listeners
    }

    #[must_use]
    pub fn additional_udp_listener(&self) -> Option<&InboundSocketPlan> {
        self.additional_udp_listeners.first()
    }

    #[must_use]
    pub fn additional_udp_listeners(&self) -> &[InboundSocketPlan] {
        &self.additional_udp_listeners
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn listen(&self) -> &InboundListenPlan {
        &self.listen
    }

    /// Returns the physical peer IP policy when this listener has one.
    #[must_use]
    pub const fn access_control(&self) -> Option<&Arc<InboundAccessControl>> {
        self.access_control.as_ref()
    }

    #[must_use]
    pub fn ports(&self) -> &[PortRangePlan] {
        &self.ports
    }

    #[must_use]
    pub const fn stream(&self) -> Option<&StreamPlan> {
        self.stream.as_ref()
    }

    pub(crate) fn stream_mut(&mut self) -> Option<&mut StreamPlan> {
        self.stream.as_mut()
    }

    pub(crate) fn reality_server_mut(&mut self) -> Option<&mut crate::RealityServerPlan> {
        self.stream
            .as_mut()
            .and_then(|stream| stream.security_mut().reality_server_mut())
    }

    #[must_use]
    pub const fn sniffing(&self) -> Option<&SniffingPlan> {
        self.sniffing.as_ref()
    }

    #[must_use]
    pub const fn protocol(&self) -> &InboundProtocolPlan {
        &self.protocol
    }

    /// Returns VLESS settings when this is a VLESS inbound.
    #[must_use]
    pub const fn vless(&self) -> Option<&VlessInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Vless(plan) => Some(plan),
            InboundProtocolPlan::Vmess(_)
            | InboundProtocolPlan::Shadowsocks(_)
            | InboundProtocolPlan::AnyTls(_)
            | InboundProtocolPlan::Hysteria2(_)
            | InboundProtocolPlan::Tuic(_)
            | InboundProtocolPlan::HysteriaRealm(_)
            | InboundProtocolPlan::Trojan(_)
            | InboundProtocolPlan::Socks(_)
            | InboundProtocolPlan::Http(_)
            | InboundProtocolPlan::Mixed(_)
            | InboundProtocolPlan::Direct(_)
            | InboundProtocolPlan::SniRouter(_)
            | InboundProtocolPlan::VlessReverse(_)
            | InboundProtocolPlan::Redirect(_)
            | InboundProtocolPlan::Tproxy(_) => None,
        }
    }

    /// Returns native `VMess` inbound settings when this is a `VMess` inbound.
    #[must_use]
    pub const fn vmess(&self) -> Option<&crate::native::NativeVmessInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Vmess(plan) => Some(plan),
            InboundProtocolPlan::Vless(_)
            | InboundProtocolPlan::AnyTls(_)
            | InboundProtocolPlan::Hysteria2(_)
            | InboundProtocolPlan::Tuic(_)
            | InboundProtocolPlan::HysteriaRealm(_)
            | InboundProtocolPlan::Trojan(_)
            | InboundProtocolPlan::Shadowsocks(_)
            | InboundProtocolPlan::Socks(_)
            | InboundProtocolPlan::Http(_)
            | InboundProtocolPlan::Mixed(_)
            | InboundProtocolPlan::Direct(_)
            | InboundProtocolPlan::SniRouter(_)
            | InboundProtocolPlan::VlessReverse(_)
            | InboundProtocolPlan::Redirect(_)
            | InboundProtocolPlan::Tproxy(_) => None,
        }
    }

    /// Returns native `AnyTLS` inbound settings when this is an `AnyTLS` inbound.
    #[must_use]
    pub const fn anytls(&self) -> Option<&crate::native::NativeAnyTlsInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::AnyTls(plan) => Some(plan),
            InboundProtocolPlan::Vless(_)
            | InboundProtocolPlan::Vmess(_)
            | InboundProtocolPlan::Hysteria2(_)
            | InboundProtocolPlan::Tuic(_)
            | InboundProtocolPlan::HysteriaRealm(_)
            | InboundProtocolPlan::Trojan(_)
            | InboundProtocolPlan::Shadowsocks(_)
            | InboundProtocolPlan::Socks(_)
            | InboundProtocolPlan::Http(_)
            | InboundProtocolPlan::Mixed(_)
            | InboundProtocolPlan::Direct(_)
            | InboundProtocolPlan::SniRouter(_)
            | InboundProtocolPlan::VlessReverse(_)
            | InboundProtocolPlan::Redirect(_)
            | InboundProtocolPlan::Tproxy(_) => None,
        }
    }

    /// Returns native Trojan inbound settings when this is a Trojan inbound.
    #[must_use]
    pub const fn trojan(&self) -> Option<&crate::native::NativeTrojanInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Trojan(plan) => Some(plan),
            InboundProtocolPlan::Vless(_)
            | InboundProtocolPlan::Vmess(_)
            | InboundProtocolPlan::AnyTls(_)
            | InboundProtocolPlan::Hysteria2(_)
            | InboundProtocolPlan::Tuic(_)
            | InboundProtocolPlan::HysteriaRealm(_)
            | InboundProtocolPlan::Shadowsocks(_)
            | InboundProtocolPlan::Socks(_)
            | InboundProtocolPlan::Http(_)
            | InboundProtocolPlan::Mixed(_)
            | InboundProtocolPlan::Direct(_)
            | InboundProtocolPlan::SniRouter(_)
            | InboundProtocolPlan::VlessReverse(_)
            | InboundProtocolPlan::Redirect(_)
            | InboundProtocolPlan::Tproxy(_) => None,
        }
    }

    /// Returns native Shadowsocks inbound settings when this is a Shadowsocks inbound.
    #[must_use]
    pub const fn shadowsocks(&self) -> Option<&crate::native::NativeShadowsocksInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Shadowsocks(plan) => Some(plan),
            _ => None,
        }
    }

    /// Returns native Hysteria 2 inbound settings when this is a Hysteria 2 inbound.
    #[must_use]
    pub const fn hysteria2(&self) -> Option<&crate::native::NativeHysteria2InboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Hysteria2(plan) => Some(plan),
            _ => None,
        }
    }

    pub(crate) fn hysteria2_mut(&mut self) -> Option<&mut crate::native::NativeHysteria2InboundPlan> {
        match &mut self.protocol {
            InboundProtocolPlan::Hysteria2(plan) => Some(plan),
            _ => None,
        }
    }

    /// Returns native TUIC v5 inbound settings when this is a TUIC inbound.
    #[must_use]
    pub const fn tuic(&self) -> Option<&crate::native::NativeTuicInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Tuic(plan) => Some(plan),
            _ => None,
        }
    }

    /// Returns native `hysteriaRealm` coordinator inbound settings when applicable.
    #[must_use]
    pub const fn hysteria_realm(
        &self,
    ) -> Option<&crate::native::NativeHysteriaRealmInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::HysteriaRealm(plan) => Some(plan),
            _ => None,
        }
    }

    pub(crate) fn hysteria_realm_mut(
        &mut self,
    ) -> Option<&mut crate::native::NativeHysteriaRealmInboundPlan> {
        match &mut self.protocol {
            InboundProtocolPlan::HysteriaRealm(plan) => Some(plan),
            _ => None,
        }
    }

    pub(crate) fn vless_mut(&mut self) -> Option<&mut VlessInboundPlan> {
        match &mut self.protocol {
            InboundProtocolPlan::Vless(plan) => Some(plan),
            _ => None,
        }
    }

    /// Returns SOCKS settings when this is a pure SOCKS inbound.
    #[must_use]
    pub const fn socks(&self) -> Option<&SocksInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Socks(plan) => Some(plan),
            InboundProtocolPlan::Vless(_)
            | InboundProtocolPlan::Vmess(_)
            | InboundProtocolPlan::AnyTls(_)
            | InboundProtocolPlan::Hysteria2(_)
            | InboundProtocolPlan::Tuic(_)
            | InboundProtocolPlan::HysteriaRealm(_)
            | InboundProtocolPlan::Trojan(_)
            | InboundProtocolPlan::Shadowsocks(_)
            | InboundProtocolPlan::Http(_)
            | InboundProtocolPlan::Mixed(_)
            | InboundProtocolPlan::Direct(_)
            | InboundProtocolPlan::SniRouter(_)
            | InboundProtocolPlan::VlessReverse(_)
            | InboundProtocolPlan::Redirect(_)
            | InboundProtocolPlan::Tproxy(_) => None,
        }
    }

    /// Returns HTTP proxy settings when this is a pure HTTP inbound.
    #[must_use]
    pub const fn http(&self) -> Option<&HttpInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Http(plan) => Some(plan),
            InboundProtocolPlan::Vless(_)
            | InboundProtocolPlan::Vmess(_)
            | InboundProtocolPlan::AnyTls(_)
            | InboundProtocolPlan::Hysteria2(_)
            | InboundProtocolPlan::Tuic(_)
            | InboundProtocolPlan::HysteriaRealm(_)
            | InboundProtocolPlan::Trojan(_)
            | InboundProtocolPlan::Shadowsocks(_)
            | InboundProtocolPlan::Socks(_)
            | InboundProtocolPlan::Mixed(_)
            | InboundProtocolPlan::Direct(_)
            | InboundProtocolPlan::SniRouter(_)
            | InboundProtocolPlan::VlessReverse(_)
            | InboundProtocolPlan::Redirect(_)
            | InboundProtocolPlan::Tproxy(_) => None,
        }
    }

    /// Returns Mixed HTTP+SOCKS proxy settings when this is a Mixed inbound.
    #[must_use]
    pub const fn mixed(&self) -> Option<&MixedInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Mixed(plan) => Some(plan),
            InboundProtocolPlan::Vless(_)
            | InboundProtocolPlan::Vmess(_)
            | InboundProtocolPlan::AnyTls(_)
            | InboundProtocolPlan::Hysteria2(_)
            | InboundProtocolPlan::Tuic(_)
            | InboundProtocolPlan::HysteriaRealm(_)
            | InboundProtocolPlan::Trojan(_)
            | InboundProtocolPlan::Shadowsocks(_)
            | InboundProtocolPlan::Socks(_)
            | InboundProtocolPlan::Http(_)
            | InboundProtocolPlan::Direct(_)
            | InboundProtocolPlan::SniRouter(_)
            | InboundProtocolPlan::VlessReverse(_)
            | InboundProtocolPlan::Redirect(_)
            | InboundProtocolPlan::Tproxy(_) => None,
        }
    }

    /// Returns native `direct` inbound settings when applicable.
    #[must_use]
    pub const fn direct(&self) -> Option<&crate::native::DirectInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Direct(plan) => Some(plan),
            _ => None,
        }
    }

    /// Returns native `redirect` inbound settings when applicable.
    #[must_use]
    pub const fn redirect(&self) -> Option<&crate::native::RedirectInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Redirect(plan) => Some(plan),
            _ => None,
        }
    }

    /// Returns native `tproxy` inbound settings when applicable.
    #[must_use]
    pub const fn tproxy(&self) -> Option<&crate::native::TproxyInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::Tproxy(plan) => Some(plan),
            _ => None,
        }
    }

    /// Returns native `sniRouter` inbound settings when applicable.
    #[must_use]
    pub const fn sni_router(&self) -> Option<&crate::native::SniRouterInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::SniRouter(plan) => Some(plan),
            _ => None,
        }
    }

    pub(crate) fn sni_router_mut(&mut self) -> Option<&mut crate::native::SniRouterInboundPlan> {
        match &mut self.protocol {
            InboundProtocolPlan::SniRouter(plan) => Some(plan),
            _ => None,
        }
    }

    /// Returns native `vlessReverse` inbound settings when applicable.
    #[must_use]
    pub const fn vless_reverse(&self) -> Option<&crate::native::NativeVlessReverseInboundPlan> {
        match &self.protocol {
            InboundProtocolPlan::VlessReverse(plan) => Some(plan),
            _ => None,
        }
    }

    pub(crate) fn vless_reverse_mut(
        &mut self,
    ) -> Option<&mut crate::native::NativeVlessReverseInboundPlan> {
        match &mut self.protocol {
            InboundProtocolPlan::VlessReverse(plan) => Some(plan),
            _ => None,
        }
    }
}

/// Validated outbound wrapper for the first executable surface.
#[derive(Debug)]
pub struct OutboundHandlerPlan {
    tag: String,
    name: Option<Box<str>>,
    send_through: Option<SendThroughPlan>,
    target_strategy: DomainStrategyPlan,
    stream: Option<StreamPlan>,
    mux: Option<SessionMuxPlan>,
    protocol: OutboundProtocolPlan,
    egress_filter: Option<Arc<weneed_routing_core::EgressFilter>>,
    dial_options: OutboundDialOptions,
    policy: Option<Box<str>>,
    connect_timeout_secs: Option<u64>,
}

impl OutboundHandlerPlan {
    #[must_use]
    pub fn blackhole(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: None,
            mux: None,
            protocol: OutboundProtocolPlan::Blackhole,
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_vless(
        tag: String,
        settings: VlessOutboundPlan,
        stream: StreamPlan,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: Some(stream),
            mux: None,
            protocol: OutboundProtocolPlan::Vless(settings),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_vmess(
        tag: String,
        settings: VmessOutboundPlan,
        stream: StreamPlan,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: Some(stream),
            mux: None,
            protocol: OutboundProtocolPlan::Vmess(settings),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn direct_with_proxy_protocol(
        tag: String,
        domain_resolver: Option<DnsResolverId>,
        sources: DirectDialSources,
        egress_filter: Option<Arc<weneed_routing_core::EgressFilter>>,
        proxy_protocol: u8,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: None,
            mux: None,
            protocol: OutboundProtocolPlan::Freedom(FreedomOutboundPlan {
                domain_strategy: DomainStrategyPlan::AsIs,
                domain_resolver,
                sources,
                user_level: 0,
                proxy_protocol,
            }),
            egress_filter,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_http(
        tag: String,
        plan: crate::native::HttpOutboundPlan,
        stream: Option<StreamPlan>,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream,
            mux: None,
            protocol: OutboundProtocolPlan::Http(plan),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_socks(
        tag: String,
        plan: crate::native::SocksOutboundPlan,
        stream: Option<StreamPlan>,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream,
            mux: None,
            protocol: OutboundProtocolPlan::Socks(plan),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_anytls(
        tag: String,
        plan: crate::AnyTlsOutboundPlan,
        stream: Option<StreamPlan>,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream,
            mux: None,
            protocol: OutboundProtocolPlan::AnyTls(plan),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_hysteria2(
        tag: String,
        plan: crate::native::NativeHysteria2OutboundPlan,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: None,
            mux: None,
            protocol: OutboundProtocolPlan::Hysteria2(plan),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_tuic(tag: String, plan: crate::native::NativeTuicOutboundPlan) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: None,
            mux: None,
            protocol: OutboundProtocolPlan::Tuic(plan),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_trojan(
        tag: String,
        plan: crate::TrojanOutboundPlan,
        stream: Option<StreamPlan>,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream,
            mux: None,
            protocol: OutboundProtocolPlan::Trojan(plan),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_shadowsocks(
        tag: String,
        plan: crate::native::NativeShadowsocksOutboundPlan,
        stream: Option<StreamPlan>,
        mux: Option<SessionMuxPlan>,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream,
            mux,
            protocol: OutboundProtocolPlan::Shadowsocks(plan),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_group(
        tag: String,
        group: crate::native::NativeOutboundGroupPlan,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: None,
            mux: None,
            protocol: OutboundProtocolPlan::Group(group),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_vless_reverse(
        tag: String,
        reverse: crate::native::NativeVlessReverseOutboundPlan,
    ) -> Self {
        Self {
            tag,
            name: None,
            send_through: None,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: None,
            mux: None,
            protocol: OutboundProtocolPlan::VlessReverse(reverse),
            egress_filter: None,
            dial_options: OutboundDialOptions::default(),
            policy: None,
            connect_timeout_secs: None,
        }
    }

    pub(crate) fn native_wireguard(
        tag: String,
        endpoint: Arc<crate::native::NativeWireguardEndpointPlan>,
    ) -> Self {
        let name = endpoint.name.clone();
        let policy = endpoint.policy.clone();
        let connect_timeout_secs = endpoint.dial.connect_timeout_secs;
        let dial_options = endpoint.dial.options.clone();
        let send_through = endpoint.dial.bind_sources.ipv4.map(|ip| SendThroughPlan {
            address: SendThroughAddressPlan::Ip(IpAddr::V4(ip)),
            prefix: None,
        });
        Self {
            tag,
            name,
            send_through,
            target_strategy: DomainStrategyPlan::AsIs,
            stream: None,
            mux: None,
            protocol: OutboundProtocolPlan::Wireguard(endpoint),
            egress_filter: None,
            dial_options,
            policy,
            connect_timeout_secs,
        }
    }

    #[must_use]
    pub const fn wireguard(&self) -> Option<&Arc<crate::native::NativeWireguardEndpointPlan>> {
        match &self.protocol {
            OutboundProtocolPlan::Wireguard(plan) => Some(plan),
            _ => None,
        }
    }

    pub(crate) fn with_dial_options_mut(&mut self) -> &mut OutboundDialOptions {
        &mut self.dial_options
    }

    pub(crate) fn with_name(mut self, name: Option<Box<str>>) -> Self {
        self.name = name;
        self
    }

    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub(crate) fn with_policy(mut self, policy: Option<Box<str>>) -> Self {
        self.policy = policy;
        self
    }

    pub(crate) fn with_connect_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.connect_timeout_secs = secs;
        self
    }

    pub(crate) fn with_dial_options(mut self, options: OutboundDialOptions) -> Self {
        self.dial_options = options;
        self
    }

    /// Physical outbound dial options (`bindInterface`, `routingMark`, `netns`, `autoDetectInterface`).
    #[must_use]
    pub const fn dial_options(&self) -> &OutboundDialOptions {
        &self.dial_options
    }

    /// Optional named `general.connectionPolicy.profiles` reference.
    #[must_use]
    pub fn policy(&self) -> Option<&str> {
        self.policy.as_deref()
    }

    /// Optional `dial.connectTimeoutSecs` override.
    #[must_use]
    pub const fn connect_timeout_secs(&self) -> Option<u64> {
        self.connect_timeout_secs
    }

    #[must_use]
    pub const fn group(&self) -> Option<&crate::native::NativeOutboundGroupPlan> {
        match &self.protocol {
            OutboundProtocolPlan::Group(group) => Some(group),
            _ => None,
        }
    }

    pub(crate) fn group_mut(&mut self) -> Option<&mut crate::native::NativeOutboundGroupPlan> {
        match &mut self.protocol {
            OutboundProtocolPlan::Group(group) => Some(group),
            _ => None,
        }
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn send_through(&self) -> Option<&SendThroughPlan> {
        self.send_through.as_ref()
    }

    #[must_use]
    pub const fn target_strategy(&self) -> DomainStrategyPlan {
        self.target_strategy
    }

    #[must_use]
    pub const fn stream(&self) -> Option<&StreamPlan> {
        self.stream.as_ref()
    }

    pub(crate) fn stream_mut(&mut self) -> Option<&mut StreamPlan> {
        self.stream.as_mut()
    }

    #[must_use]
    pub const fn mux(&self) -> Option<&SessionMuxPlan> {
        self.mux.as_ref()
    }

    #[must_use]
    pub const fn protocol(&self) -> &OutboundProtocolPlan {
        &self.protocol
    }

    #[must_use]
    pub const fn egress_filter(&self) -> Option<&Arc<weneed_routing_core::EgressFilter>> {
        self.egress_filter.as_ref()
    }

    #[must_use]
    pub const fn http(&self) -> Option<&crate::native::HttpOutboundPlan> {
        match &self.protocol {
            OutboundProtocolPlan::Http(plan) => Some(plan),
            _ => None,
        }
    }

    #[must_use]
    pub const fn socks(&self) -> Option<&crate::native::SocksOutboundPlan> {
        match &self.protocol {
            OutboundProtocolPlan::Socks(plan) => Some(plan),
            _ => None,
        }
    }

    pub(crate) fn hysteria2_mut(
        &mut self,
    ) -> Option<&mut crate::native::NativeHysteria2OutboundPlan> {
        match &mut self.protocol {
            OutboundProtocolPlan::Hysteria2(plan) => Some(plan),
            _ => None,
        }
    }

    #[must_use]
    pub const fn vless_reverse(&self) -> Option<&crate::native::NativeVlessReverseOutboundPlan> {
        match &self.protocol {
            OutboundProtocolPlan::VlessReverse(plan) => Some(plan),
            _ => None,
        }
    }

    pub(crate) fn vless_reverse_mut(
        &mut self,
    ) -> Option<&mut crate::native::NativeVlessReverseOutboundPlan> {
        match &mut self.protocol {
            OutboundProtocolPlan::VlessReverse(plan) => Some(plan),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/handler_tests.rs"]
mod tests;
