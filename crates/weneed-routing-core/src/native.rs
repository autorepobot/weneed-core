// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use crate::dial_overrides::{
    HostNetworkType, NetworkSelectionPlan, TcpFragmentPlan, TlsSpoofPlan, UdpNoisePlan,
};
use crate::neighbor::{HostNetworkSnapshot, SharedRouteEnv, canonicalize_ip, format_mac_address};
use crate::sniff::{HttpRequestAttrs, SniffProtocol, SniffRulePlan};
use crate::tz::{RouteTime, TimeWindowRule};
use crate::{
    Destination, DnsQueryOptions, DnsRecordSection, DnsResolverId, DnsResourceRecord, DomainName,
    DomainPattern, DomainTrie, Host, IpPrefix, LiveRuleSet, MmdbSelection, Network, PortRange,
};

/// Canonical lowercase host OS identifier string for the compile target (`when.localOs`).
#[must_use]
pub const fn current_local_os() -> &'static str {
    if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else if cfg!(target_os = "freebsd") {
        "freebsd"
    } else {
        "linux"
    }
}

/// Transport network family including ICMP for `route.rules[].when.network` and ruleSets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum RouteNetwork {
    /// TCP stream (`"tcp"`).
    Tcp,
    /// UDP datagram (`"udp"`).
    Udp,
    /// ICMP / `ICMPv6` datagram (`"icmp"`).
    Icmp,
}

impl RouteNetwork {
    /// Parses `"tcp"`, `"udp"`, or `"icmp"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "icmp" => Some(Self::Icmp),
            _ => None,
        }
    }

    /// Canonical lowercase configuration string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }
}

impl From<Network> for RouteNetwork {
    fn from(value: Network) -> Self {
        match value {
            Network::Tcp => Self::Tcp,
            Network::Udp => Self::Udp,
        }
    }
}

/// Inclusive IP packet DSCP matcher (`0..=63`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct DscpRange {
    start: u8,
    end: u8,
}

impl DscpRange {
    /// Constructs a validated closed `[start, end]` DSCP range within `0..=63`.
    #[must_use]
    pub const fn new(start: u8, end: u8) -> Option<Self> {
        if start <= end && end <= 63 {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Constructs a single-value DSCP matcher (`value..=value`).
    #[must_use]
    pub const fn single(value: u8) -> Option<Self> {
        Self::new(value, value)
    }

    /// Inclusive range start.
    #[must_use]
    pub const fn start(&self) -> u8 {
        self.start
    }

    /// Inclusive range end.
    #[must_use]
    pub const fn end(&self) -> u8 {
        self.end
    }

    /// Returns whether `dscp` lies in `[start, end]`.
    #[must_use]
    pub const fn contains(&self, dscp: u8) -> bool {
        dscp >= self.start && dscp <= self.end
    }
}

/// Rejection behavior for `route.rules[].action` with `type: "reject"`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum RejectMethod {
    /// Protocol-standard active refusal (TCP RST, UDP unreachable, ICMP host unreachable).
    #[default]
    Default,
    /// Silent packet/connection drop (`"drop"`).
    Drop,
    /// ICMP Echo Reply directly synthesized for ICMP Echo Requests (`"reply"`).
    Reply,
}

impl RejectMethod {
    /// Parses `"default"`, `"drop"`, or `"reply"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "drop" => Some(Self::Drop),
            "reply" => Some(Self::Reply),
            _ => None,
        }
    }

    /// Canonical lowercase configuration string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Drop => "drop",
            Self::Reply => "reply",
        }
    }
}

/// Atomic runtime selector shared across `route.modes` rules and DNS rules.
#[derive(Debug)]
pub struct RouteModeState {
    modes: Box<[Box<str>]>,
    default_index: usize,
    active_index: AtomicUsize,
}

impl RouteModeState {
    /// Constructs mode state with validated non-empty unique names and default index.
    ///
    /// # Panics
    /// Panics if `modes` is empty or `default_index >= modes.len()`.
    #[must_use]
    pub fn new(modes: Box<[Box<str>]>, default_index: usize) -> Self {
        assert!(
            !modes.is_empty() && default_index < modes.len(),
            "route mode state requires non-empty modes and valid default index"
        );
        Self {
            modes,
            default_index,
            active_index: AtomicUsize::new(default_index),
        }
    }

    /// Declared mode names in declaration order.
    #[must_use]
    pub fn modes(&self) -> &[Box<str>] {
        &self.modes
    }

    /// Index of the configured `route.defaultMode`.
    #[must_use]
    pub const fn default_index(&self) -> usize {
        self.default_index
    }

    /// Canonical default mode name.
    #[must_use]
    pub fn default_mode(&self) -> &str {
        self.modes.get(self.default_index).map_or("", Box::as_ref)
    }

    /// Currently active mode index.
    #[must_use]
    pub fn active_index(&self) -> usize {
        self.active_index.load(Ordering::Acquire)
    }

    /// Currently active canonical mode name.
    #[must_use]
    pub fn active_mode(&self) -> &str {
        self.modes.get(self.active_index()).map_or("", Box::as_ref)
    }

    /// Looks up a mode name ASCII case-insensitively.
    #[must_use]
    pub fn find_index(&self, candidate: &str) -> Option<usize> {
        self.modes
            .iter()
            .position(|mode| mode.eq_ignore_ascii_case(candidate))
    }

    /// Switches active mode ASCII case-insensitively, returning `(index, changed)`.
    #[must_use]
    pub fn select_by_name(&self, candidate: &str) -> Option<(usize, bool)> {
        let index = self.find_index(candidate)?;
        let previous = self.active_index.swap(index, Ordering::AcqRel);
        Some((index, previous != index))
    }

    /// Resets the active mode back to `defaultMode`.
    pub fn reset_to_default(&self) {
        self.active_index
            .store(self.default_index, Ordering::Release);
    }
}

/// Lock-free condition leaf matching the currently active `route.modes` entry.
#[derive(Clone, Debug)]
pub struct RouteModeMatcher {
    state: Arc<RouteModeState>,
    allowed_indices: Box<[usize]>,
}

impl RouteModeMatcher {
    /// Builds a matcher testing whether active mode is in `allowed_indices`.
    #[must_use]
    pub fn new(state: Arc<RouteModeState>, allowed_indices: Box<[usize]>) -> Self {
        Self {
            state,
            allowed_indices,
        }
    }

    /// Evaluates against the current active mode index.
    #[must_use]
    pub fn matches(&self) -> bool {
        let current = self.state.active_index();
        self.allowed_indices.contains(&current)
    }
}

impl PartialEq for RouteModeMatcher {
    fn eq(&self, other: &Self) -> bool {
        (Arc::ptr_eq(&self.state, &other.state)
            || (self.state.modes == other.state.modes
                && self.state.default_index == other.state.default_index))
            && self.allowed_indices == other.allowed_indices
    }
}

impl Eq for RouteModeMatcher {}

/// Native rule truth value. Missing metadata survives negation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Truth {
    True,
    False,
    Unknown,
}

impl From<bool> for Truth {
    fn from(value: bool) -> Self {
        if value { Self::True } else { Self::False }
    }
}

impl Truth {
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

/// Closed interval within one IP family. Entirely mapped ranges are IPv4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpInterval {
    from: IpAddr,
    to: IpAddr,
}

impl IpInterval {
    /// Constructs a non-inverted interval whose endpoints are in one family.
    #[must_use]
    pub fn new(from: IpAddr, to: IpAddr) -> Option<Self> {
        if from.is_ipv4() != to.is_ipv4() || from > to {
            return None;
        }
        let canonical_from = from.to_canonical();
        let canonical_to = to.to_canonical();
        let (from, to) = if canonical_from.is_ipv4() == canonical_to.is_ipv4() {
            (canonical_from, canonical_to)
        } else {
            (from, to)
        };
        Some(Self { from, to })
    }

    /// Tests a normalized address without mixing address families.
    #[must_use]
    pub fn contains(self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        address.is_ipv4() == self.from.is_ipv4() && self.from <= address && address <= self.to
    }

    /// Returns canonical inclusive `(from, to)` endpoints of this interval.
    #[must_use]
    pub const fn bounds(self) -> (IpAddr, IpAddr) {
        (self.from, self.to)
    }

    /// Returns `true` iff every IP covered by this interval is a loopback address (`127.0.0.0/8` or `::1`).
    #[must_use]
    pub fn is_loopback_subset(self) -> bool {
        self.from.is_loopback() && self.to.is_loopback()
    }
}

/// Single `httpAttrs` normalized `(header_key, regex)` pair.
pub type HttpAttrRule = (Box<str>, DomainRegex);
/// Single `networkInterfaceAddress` `(host_network_type, ip_ranges)` entry.
pub type NetworkInterfaceAddressRule = (HostNetworkType, Box<[IpInterval]>);
/// Single `interfaceAddress` `(interface_name, ip_ranges)` entry.
pub type InterfaceAddressRule = (Box<str>, Box<[IpInterval]>);

/// Validated side-effect-free condition shared by native route and DNS plans.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Condition {
    All(Box<[Self]>),
    Any(Box<[Self]>),
    Not(Box<Self>),
    Domain(Box<[DomainPattern]>),
    DomainTrie(Arc<DomainTrie>),
    DomainRegex(Box<[DomainRegex]>),
    TargetIp(Box<[IpInterval]>),
    Mmdb(Arc<MmdbSelection>),
    TargetIpIsPrivate(bool),
    TargetPort(Box<[PortRange]>),
    SourceIp(Box<[IpInterval]>),
    SourceIpIsPrivate(bool),
    SourcePort(Box<[PortRange]>),
    Inbound(Box<[Box<str>]>),
    InboundProtocol(Box<[InboundProtocol]>),
    InboundUser(Box<[InboundUserRule]>),
    InboundRouteId(Box<[std::ops::RangeInclusive<u16>]>),
    DnsQueryType(Box<[u16]>),
    DnsQueryIpVersion { ipv4: bool, ipv6: bool },
    DnsQueryClientSubnet(Box<[IpPrefix]>),
    DnsQueryDnssec(bool),
    DnsPreferredBy(Box<[usize]>),
    DnsResponseIp(Box<[IpInterval]>),
    DnsResponseIpIsPrivate(bool),
    DnsResponseRuleSets(Box<[Arc<Self>]>),
    DnsResponseRcode(Box<[u16]>),
    DnsResponseHasAnswer(bool),
    DnsResponseRecords {
        section: DnsRecordSection,
        records: Box<[DnsResourceRecord]>,
    },
    Network(Box<[Network]>),
    RouteNetwork(Box<[RouteNetwork]>),
    TargetIpVersion { ipv4: bool, ipv6: bool },
    HasDomain(bool),
    InboundTargetType { domain: bool, ip: bool },
    RuleSets(Box<[Arc<Self>]>),
    SourceRuleSets(Box<[Arc<Self>]>),
    ProcessName(Box<[Box<str>]>),
    ProcessNameRegex(Box<[DomainRegex]>),
    ProcessPath(Box<[Box<str>]>),
    ProcessPathRegex(Box<[DomainRegex]>),
    PackageName(Box<[Box<str>]>),
    PackageNameRegex(Box<[DomainRegex]>),
    OsUser(Box<[Box<str>]>),
    OsUid(Box<[UidRange]>),
    Protocol(Box<[SniffProtocol]>),
    Client(Box<[Box<str>]>),
    Dscp(Box<[DscpRange]>),
    HttpAttrs(Box<[HttpAttrRule]>),
    LocalIp(Box<[IpInterval]>),
    LocalPort(Box<[PortRange]>),
    SourceMacAddress(Box<[[u8; 6]]>),
    SourceHostname(Box<[Box<str>]>),
    TimeWindow(Box<[TimeWindowRule]>),
    NetworkType(Box<[HostNetworkType]>),
    WifiSsid(Box<[Box<str>]>),
    WifiBssid(Box<[Box<str>]>),
    NetworkIsExpensive(bool),
    NetworkIsConstrained(bool),
    DefaultInterfaceAddress(Box<[IpInterval]>),
    NetworkInterfaceAddress(Box<[NetworkInterfaceAddressRule]>),
    InterfaceAddress(Box<[InterfaceAddressRule]>),
    Live(Arc<LiveRuleSet>),
    Constant(bool),
    Mode(RouteModeMatcher),
}

/// Inclusive local Unix/Android UID matcher (`0..=u32::MAX`, including `0` for `root`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UidRange {
    start: u32,
    end: u32,
}

impl UidRange {
    /// Constructs one inclusive UID range, rejecting reversed bounds (`start > end`).
    #[must_use]
    pub const fn new(start: u32, end: u32) -> Option<Self> {
        if start <= end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Constructs a single-UID matcher (`uid..=uid`), explicitly supporting `0` (`root`).
    #[must_use]
    pub const fn single(uid: u32) -> Self {
        Self { start: uid, end: uid }
    }

    /// Start of the inclusive range.
    #[must_use]
    pub const fn start(&self) -> u32 {
        self.start
    }

    /// End of the inclusive range.
    #[must_use]
    pub const fn end(&self) -> u32 {
        self.end
    }

    /// Returns whether `uid` lies inside `[start, end]`.
    #[must_use]
    pub const fn contains(&self, uid: u32) -> bool {
        uid >= self.start && uid <= self.end
    }
}

/// Compiled domain or process expression with equality based on the configured pattern.
#[derive(Clone, Debug)]
pub struct DomainRegex(regex::Regex);

impl DomainRegex {
    /// Compiles one regex within the native rule compiler's memory bound.
    ///
    /// # Errors
    /// Rejects invalid syntax or an expression with a compiled representation
    /// larger than the supported limit.
    pub fn new(pattern: &str) -> Result<Self, regex::Error> {
        Self::new_with_case(pattern, false)
    }

    /// Compiles one regex with configurable case sensitivity within the compiler's memory bound.
    ///
    /// # Errors
    /// Rejects invalid syntax or an expression with a compiled representation
    /// larger than the supported limit.
    pub fn new_with_case(pattern: &str, case_insensitive: bool) -> Result<Self, regex::Error> {
        regex::RegexBuilder::new(pattern)
            .case_insensitive(case_insensitive)
            .size_limit(1024 * 1024)
            .build()
            .map(Self)
    }

    /// Reports whether the compiled expression matches `text`.
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        self.0.is_match(text)
    }
}

impl PartialEq for DomainRegex {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for DomainRegex {}

/// Protocol of the frontend that admitted a business flow or DNS question.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundProtocol {
    Http,
    Socks,
    Mixed,
    Vless,
    Vmess,
    VlessReverse,
    AnyTls,
    Hysteria2,
    Tuic,
    HysteriaRealm,
    Trojan,
    Shadowsocks,
    Direct,
    Dns,
    Redirect,
    Tproxy,
    Tun,
    Wireguard,
}

/// Identity of the logical inbound that supplies the application metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundIdentity {
    tag: Box<str>,
    protocol: InboundProtocol,
}

impl InboundIdentity {
    #[must_use]
    pub fn new(tag: impl Into<Box<str>>, protocol: InboundProtocol) -> Self {
        Self { tag: tag.into(), protocol }
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn protocol(&self) -> InboundProtocol {
        self.protocol
    }
}

/// Verified application account metadata. Display names can be shared by VLESS accounts.
#[derive(Clone, Copy)]
pub enum InboundUser<'a> {
    Username(&'a str),
    Vless { uuid: [u8; 16], name: &'a str },
    Vmess { uuid: [u8; 16], name: &'a str },
    Tuic { uuid: [u8; 16], name: &'a str },
    AnyTls { account_id: &'a str, name: &'a str },
    Hysteria2 { account_id: &'a str, name: &'a str },
    Trojan { account_id: &'a str, name: &'a str },
    Shadowsocks { account_id: &'a str, name: &'a str },
    Wireguard { account_id: &'a str, name: &'a str },
}

/// Owned counterpart of [`InboundUser`] for cross-task ingress metadata (e.g. `DnsIngress`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum OwnedInboundUser {
    Username(Box<str>),
    Vless { uuid: [u8; 16], name: Box<str> },
    Vmess { uuid: [u8; 16], name: Box<str> },
    Tuic { uuid: [u8; 16], name: Box<str> },
    AnyTls { account_id: Box<str>, name: Box<str> },
    Hysteria2 { account_id: Box<str>, name: Box<str> },
    Trojan { account_id: Box<str>, name: Box<str> },
    Shadowsocks { account_id: Box<str>, name: Box<str> },
    Wireguard { account_id: Box<str>, name: Box<str> },
}

/// Authenticated account and optional independent routing metadata for one ingress.
/// A route identifier is never substituted for the stable account key.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct InboundPrincipal {
    pub user: Option<OwnedInboundUser>,
    pub route_id: Option<u16>,
}

impl InboundPrincipal {
    #[must_use]
    pub const fn authenticated(user: OwnedInboundUser) -> Self {
        Self {
            user: Some(user),
            route_id: None,
        }
    }

    #[must_use]
    pub fn username(username: Option<Box<str>>) -> Self {
        Self {
            user: username.map(OwnedInboundUser::Username),
            route_id: None,
        }
    }

    #[must_use]
    pub const fn with_route_id(mut self, route_id: Option<u16>) -> Self {
        self.route_id = route_id;
        self
    }
}

impl OwnedInboundUser {
    #[must_use]
    pub fn as_borrowed(&self) -> InboundUser<'_> {
        match self {
            Self::Username(name) => InboundUser::Username(name.as_ref()),
            Self::Vless { uuid, name } => InboundUser::Vless {
                uuid: *uuid,
                name: name.as_ref(),
            },
            Self::Vmess { uuid, name } => InboundUser::Vmess {
                uuid: *uuid,
                name: name.as_ref(),
            },
            Self::Tuic { uuid, name } => InboundUser::Tuic {
                uuid: *uuid,
                name: name.as_ref(),
            },
            Self::AnyTls { account_id, name } => InboundUser::AnyTls {
                account_id: account_id.as_ref(),
                name: name.as_ref(),
            },
            Self::Hysteria2 { account_id, name } => InboundUser::Hysteria2 {
                account_id: account_id.as_ref(),
                name: name.as_ref(),
            },
            Self::Trojan { account_id, name } => InboundUser::Trojan {
                account_id: account_id.as_ref(),
                name: name.as_ref(),
            },
            Self::Shadowsocks { account_id, name } => InboundUser::Shadowsocks {
                account_id: account_id.as_ref(),
                name: name.as_ref(),
            },
            Self::Wireguard { account_id, name } => InboundUser::Wireguard {
                account_id: account_id.as_ref(),
                name: name.as_ref(),
            },
        }
    }

    #[must_use]
    pub fn from_borrowed(user: InboundUser<'_>) -> Self {
        match user {
            InboundUser::Username(name) => Self::Username(Box::from(name)),
            InboundUser::Vless { uuid, name } => Self::Vless {
                uuid,
                name: Box::from(name),
            },
            InboundUser::Vmess { uuid, name } => Self::Vmess {
                uuid,
                name: Box::from(name),
            },
            InboundUser::Tuic { uuid, name } => Self::Tuic {
                uuid,
                name: Box::from(name),
            },
            InboundUser::AnyTls { account_id, name } => Self::AnyTls {
                account_id: Box::from(account_id),
                name: Box::from(name),
            },
            InboundUser::Hysteria2 { account_id, name } => Self::Hysteria2 {
                account_id: Box::from(account_id),
                name: Box::from(name),
            },
            InboundUser::Trojan { account_id, name } => Self::Trojan {
                account_id: Box::from(account_id),
                name: Box::from(name),
            },
            InboundUser::Shadowsocks { account_id, name } => Self::Shadowsocks {
                account_id: Box::from(account_id),
                name: Box::from(name),
            },
            InboundUser::Wireguard { account_id, name } => Self::Wireguard {
                account_id: Box::from(account_id),
                name: Box::from(name),
            },
        }
    }
}

/// A configured account matcher and its optional canonical UUID interpretation.
#[derive(Clone, Eq, PartialEq)]
pub struct InboundUserRule {
    value: Box<str>,
    uuid: Option<[u8; 16]>,
}

impl InboundUserRule {
    #[must_use]
    pub fn new(value: impl Into<Box<str>>, uuid: Option<[u8; 16]>) -> Self {
        Self { value: value.into(), uuid }
    }

    fn matches(&self, user: InboundUser<'_>) -> bool {
        match user {
            InboundUser::Username(username) => self.value.as_ref() == username,
            InboundUser::Vless { uuid, name }
            | InboundUser::Vmess { uuid, name }
            | InboundUser::Tuic { uuid, name } => match self.uuid {
                Some(expected) => uuid == expected,
                None => !name.is_empty() && self.value.as_ref() == name,
            },
            InboundUser::AnyTls { name, .. }
            | InboundUser::Hysteria2 { name, .. }
            | InboundUser::Trojan { name, .. }
            | InboundUser::Shadowsocks { name, .. }
            | InboundUser::Wireguard { name, .. } => {
                !name.is_empty() && self.value.as_ref() == name
            }
        }
    }
}

impl std::fmt::Debug for InboundUserRule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("InboundUserRule").finish_non_exhaustive()
    }
}

/// Metadata provided at the admitted application ingress.
#[derive(Clone, Copy, Default)]
pub struct IngressContext<'a> {
    pub source: Option<SocketAddr>,
    pub inbound: Option<&'a InboundIdentity>,
    pub user: Option<InboundUser<'a>>,
    pub route_id: Option<u16>,
    /// Optional explicit override preserving original inbound domain vs. IP target classification
    /// when a virtual IP (e.g., `FakeIP` or `reverseMapping`) is restored prior to routing.
    pub inbound_domain: Option<bool>,
    /// Marks that the inbound admitted the flow without any initial destination target (e.g.
    /// `direct` inbound with unassigned host), forcing `inboundTargetType` to evaluate `UNKNOWN`.
    pub inbound_target_unknown: bool,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
    pub package_name: Option<&'a str>,
    pub os_user: Option<&'a str>,
    pub os_uid: Option<u32>,
    /// Marks that the ingress source address was rewritten by `acceptProxyProtocol` or
    /// `trustedXForwardedFor`; all local process/package/OS user/UID predicates stay `UNKNOWN`.
    pub source_rewritten: bool,
    /// Local socket/interface address that admitted the connection (`when.localIp` / `when.localPort`).
    pub local_addr: Option<SocketAddr>,
    /// Original IP packet DSCP (`0..=63`) captured by TUN or `TProxy` (`when.dscp`).
    pub dscp: Option<u8>,
    /// Optional explicit route network override (e.g., `Some(RouteNetwork::Icmp)` for ICMP Echo).
    pub route_network: Option<RouteNetwork>,
    /// Sniffed L7/transport protocol (`when.protocol`).
    pub sniff_protocol: Option<SniffProtocol>,
    /// Sniffed client software tag (`when.client`).
    pub sniff_client: Option<&'a str>,
    /// On-demand captured plaintext HTTP request headers/pseudo-headers (`when.httpAttrs`).
    pub http_attrs: Option<&'a HttpRequestAttrs>,
    /// Discovered LAN client hardware MAC (`when.sourceMacAddress`).
    pub source_mac: Option<[u8; 6]>,
    /// Discovered LAN client DHCP hostname (`when.sourceHostname`).
    pub source_hostname: Option<&'a str>,
    /// Live host physical network interface snapshot (`networkType`, `wifiSsid`, `interfaceAddress`, etc.).
    pub host_env: Option<&'a HostNetworkSnapshot>,
    /// Effective POSIX timestamp and local offset fixed for this route decision.
    pub route_time: Option<RouteTime>,
    /// Optional non-destructive domain restored by `dns.reverseMapping` without mutating raw IP target.
    pub mapped_domain: Option<&'a DomainName>,
}

/// Metadata present at the start of native matching.
pub struct MatchTarget<'a> {
    domain: Option<&'a DomainName>,
    ip: Option<IpAddr>,
    port: Option<u16>,
    network: Option<Network>,
    route_network: Option<RouteNetwork>,
    resolved_ips: &'a [IpAddr],
    source: Option<SocketAddr>,
    inbound: Option<&'a InboundIdentity>,
    user: Option<InboundUser<'a>>,
    route_id: Option<u16>,
    query_type: Option<u16>,
    query_client_subnet: Option<IpPrefix>,
    query_dnssec: bool,
    preferred_resolvers: Option<&'a [usize]>,
    dns_response: Option<DnsResponseMatch<'a>>,
    inbound_domain: Option<bool>,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
    package_name: Option<&'a str>,
    os_user: Option<&'a str>,
    os_uid: Option<u32>,
    source_rewritten: bool,
    local_addr: Option<SocketAddr>,
    dscp: Option<u8>,
    sniff_protocol: Option<SniffProtocol>,
    sniff_client: Option<&'a str>,
    http_attrs: Option<&'a HttpRequestAttrs>,
    source_mac: Option<[u8; 6]>,
    source_hostname: Option<&'a str>,
    host_env: Option<&'a HostNetworkSnapshot>,
    route_time: Option<RouteTime>,
    matched_asn: std::sync::OnceLock<Box<str>>,
}

impl<'a> MatchTarget<'a> {
    /// Adapts the original business target, without DNS or address rewriting.
    #[must_use]
    pub fn flow(target: &'a Destination) -> Self {
        let (domain, ip) = match target.host() {
            Host::Domain(domain) => (Some(domain), None),
            Host::Ip(ip) => (None, Some(ip.to_canonical())),
        };
        Self {
            domain,
            ip,
            port: Some(target.port()),
            network: Some(target.network()),
            route_network: Some(RouteNetwork::from(target.network())),
            resolved_ips: &[],
            source: None,
            inbound: None,
            user: None,
            route_id: None,
            query_type: None,
            query_client_subnet: None,
            query_dnssec: false,
            preferred_resolvers: None,
            dns_response: None,
            inbound_domain: Some(domain.is_some()),
            process_name: None,
            process_path: None,
            package_name: None,
            os_user: None,
            os_uid: None,
            source_rewritten: false,
            local_addr: None,
            dscp: None,
            sniff_protocol: None,
            sniff_client: None,
            http_attrs: None,
            source_mac: None,
            source_hostname: None,
            host_env: None,
            route_time: None,
            matched_asn: std::sync::OnceLock::new(),
        }
    }

    /// Adapts an internal domain-only DNS query.
    #[must_use]
    pub const fn query(domain: &'a DomainName) -> Self {
        Self {
            domain: Some(domain),
            ip: None,
            port: None,
            network: None,
            route_network: None,
            resolved_ips: &[],
            source: None,
            inbound: None,
            user: None,
            route_id: None,
            query_type: None,
            query_client_subnet: None,
            query_dnssec: false,
            preferred_resolvers: None,
            dns_response: None,
            inbound_domain: None,
            process_name: None,
            process_path: None,
            package_name: None,
            os_user: None,
            os_uid: None,
            source_rewritten: false,
            local_addr: None,
            dscp: None,
            sniff_protocol: None,
            sniff_client: None,
            http_attrs: None,
            source_mac: None,
            source_hostname: None,
            host_env: None,
            route_time: None,
            matched_asn: std::sync::OnceLock::new(),
        }
    }

    /// Adapts a DNS question that arrived over a known transport.
    #[must_use]
    pub const fn query_on(domain: &'a DomainName, network: Network, port: Option<u16>) -> Self {
        let route_network = match network {
            Network::Tcp => RouteNetwork::Tcp,
            Network::Udp => RouteNetwork::Udp,
        };
        Self {
            domain: Some(domain),
            ip: None,
            port,
            network: Some(network),
            route_network: Some(route_network),
            resolved_ips: &[],
            source: None,
            inbound: None,
            user: None,
            route_id: None,
            query_type: None,
            query_client_subnet: None,
            query_dnssec: false,
            preferred_resolvers: None,
            dns_response: None,
            inbound_domain: None,
            process_name: None,
            process_path: None,
            package_name: None,
            os_user: None,
            os_uid: None,
            source_rewritten: false,
            local_addr: None,
            dscp: None,
            sniff_protocol: None,
            sniff_client: None,
            http_attrs: None,
            source_mac: None,
            source_hostname: None,
            host_env: None,
            route_time: None,
            matched_asn: std::sync::OnceLock::new(),
        }
    }

    /// Returns the diagnostic `"AS<num> <org>"` label captured when an ASN MMDB rule set matched.
    #[must_use]
    pub fn matched_asn(&self) -> Option<&str> {
        self.matched_asn.get().map(Box::as_ref)
    }

    /// Attaches the actual ingress peer when the frontend can supply it.
    #[must_use]
    pub fn with_source(mut self, source: Option<SocketAddr>) -> Self {
        self.source = source.map(|source| SocketAddr::new(source.ip().to_canonical(), source.port()));
        self
    }

    /// Attaches the logical inbound supplied by its runtime owner.
    #[must_use]
    pub const fn with_inbound(mut self, inbound: Option<&'a InboundIdentity>) -> Self {
        self.inbound = inbound;
        self
    }

    /// Attaches full ingress context onto this matching target.
    #[must_use]
    pub fn with_ingress(mut self, ingress: IngressContext<'a>) -> Self {
        self.user = ingress.user;
        self.route_id = ingress.route_id;
        if ingress.inbound_target_unknown {
            self.inbound_domain = None;
        } else if let Some(inbound_domain) = ingress.inbound_domain {
            self.inbound_domain = Some(inbound_domain);
        }
        self.source_rewritten = ingress.source_rewritten;
        if ingress.source_rewritten {
            self.process_name = None;
            self.process_path = None;
            self.package_name = None;
            self.os_user = None;
            self.os_uid = None;
        } else {
            self.process_name = ingress.process_name.filter(|s| !s.is_empty());
            self.process_path = ingress.process_path.filter(|s| !s.is_empty());
            self.package_name = ingress.package_name.filter(|s| !s.is_empty());
            self.os_user = ingress.os_user.filter(|s| !s.is_empty());
            self.os_uid = if cfg!(any(windows, target_os = "ios")) {
                None
            } else {
                ingress.os_uid
            };
        }
        self.local_addr = ingress
            .local_addr
            .map(|addr| SocketAddr::new(canonicalize_ip(addr.ip()), addr.port()));
        self.dscp = ingress.dscp.filter(|&d| d <= 63);
        if let Some(net) = ingress.route_network {
            self.route_network = Some(net);
            if matches!(net, RouteNetwork::Icmp) {
                self.network = None;
            }
        }
        if ingress.sniff_protocol.is_some() {
            self.sniff_protocol = ingress.sniff_protocol;
        }
        if ingress.sniff_client.is_some() {
            self.sniff_client = ingress.sniff_client.filter(|s| !s.is_empty());
        }
        if ingress.http_attrs.is_some() {
            self.http_attrs = ingress.http_attrs;
        }
        if ingress.source_mac.is_some() {
            self.source_mac = ingress.source_mac;
        }
        if ingress.source_hostname.is_some() {
            self.source_hostname = ingress.source_hostname.filter(|s| !s.is_empty());
        }
        if ingress.host_env.is_some() {
            self.host_env = ingress.host_env;
        }
        if ingress.route_time.is_some() {
            self.route_time = ingress.route_time;
        }
        if self.domain.is_none()
            && let Some(mapped) = ingress.mapped_domain
        {
            self.domain = Some(mapped);
        }
        self.with_source(ingress.source).with_inbound(ingress.inbound)
    }

    /// Overrides the effective domain view (used after `reverseMapping` or `sniff`).
    #[must_use]
    pub const fn with_domain_override(mut self, domain: Option<&'a DomainName>) -> Self {
        if domain.is_some() {
            self.domain = domain;
        }
        self
    }

    /// Attaches sniff metadata (`protocol`, `client`, `httpAttrs`) to this target.
    #[must_use]
    pub const fn with_sniff_metadata(
        mut self,
        protocol: Option<SniffProtocol>,
        client: Option<&'a str>,
        http_attrs: Option<&'a HttpRequestAttrs>,
    ) -> Self {
        if protocol.is_some() {
            self.sniff_protocol = protocol;
        }
        if client.is_some() {
            self.sniff_client = client;
        }
        if http_attrs.is_some() {
            self.http_attrs = http_attrs;
        }
        self
    }

    /// Attaches live host network environment metadata (`networkType`, `wifiSsid`, `interfaceAddress*`).
    #[must_use]
    pub const fn with_host_env(mut self, host_env: Option<&'a HostNetworkSnapshot>) -> Self {
        self.host_env = host_env;
        self
    }

    /// Sets the clock and optional local offset for all time windows.
    #[must_use]
    pub const fn with_route_time(mut self, time: RouteTime) -> Self {
        self.route_time = Some(time);
        self
    }

    /// Attaches the type of the question that triggered DNS policy matching.
    #[must_use]
    pub const fn with_query_type(mut self, query_type: Option<u16>) -> Self {
        self.query_type = query_type;
        self
    }

    /// Attaches EDNS metadata present in the original external question.
    #[must_use]
    pub const fn with_query_edns(mut self, client_subnet: Option<IpPrefix>, dnssec: bool) -> Self {
        self.query_client_subnet = client_subnet;
        self.query_dnssec = dnssec;
        self
    }

    /// Attaches the resolver indices currently claiming this query's domain (`when.preferredBy`).
    #[must_use]
    pub const fn with_preferred_resolvers(mut self, resolvers: &'a [usize]) -> Self {
        self.preferred_resolvers = Some(resolvers);
        self
    }

    /// Attaches a completed, validated response for a DNS rule's evaluation.
    #[must_use]
    pub const fn with_dns_response(mut self, response: Option<DnsResponseMatch<'a>>) -> Self {
        self.dns_response = response;
        self
    }

    fn response_ips(&self) -> Option<&[IpAddr]> {
        let response = self.dns_response?;
        (!response.addresses.is_empty()).then_some(response.addresses)
    }

    /// Attaches resolved IP addresses from route-time `resolve` steps onto this target.
    #[must_use]
    pub const fn with_resolved(mut self, ips: &'a [IpAddr]) -> Self {
        self.resolved_ips = ips;
        self
    }

    fn effective_ip_matches(&self, mut predicate: impl FnMut(IpAddr) -> bool) -> Truth {
        self.effective_ip_truth(|ip| Truth::from(predicate(ip)))
    }

    fn effective_ip_truth(&self, mut predicate: impl FnMut(IpAddr) -> Truth) -> Truth {
        if let Some(ip) = self.ip {
            predicate(ip)
        } else if self.resolved_ips.is_empty() {
            Truth::Unknown
        } else {
            fold_truth(
                self.resolved_ips.iter().map(|ip| predicate(ip.to_canonical())),
                Truth::True,
                Truth::False,
            )
        }
    }
}

/// Response facts that can be read by native DNS rules.
#[derive(Clone, Copy, Debug)]
pub struct DnsResponseMatch<'a> {
    pub rcode: u16,
    pub has_answer: bool,
    pub addresses: &'a [IpAddr],
    pub sections: Option<[&'a [DnsResourceRecord]; 3]>,
}

impl Condition {
    /// Whether a DNS rule reads an earlier evaluation result.
    #[must_use]
    pub fn uses_dns_response(&self) -> bool {
        match self {
            Self::All(children) | Self::Any(children) => children.iter().any(Self::uses_dns_response),
            Self::Not(child) => child.uses_dns_response(),
            Self::DnsResponseIp(_) | Self::DnsResponseIpIsPrivate(_) | Self::DnsResponseRuleSets(_)
            | Self::DnsResponseRcode(_) | Self::DnsResponseHasAnswer(_)
            | Self::DnsResponseRecords { .. } => true,
            _ => false,
        }
    }

    /// Reports whether the expression needs an explicitly extracted inbound route ID.
    #[must_use]
    pub fn uses_inbound_route_id(&self) -> bool {
        match self {
            Self::InboundRouteId(_) => true,
            Self::All(children) | Self::Any(children) => children.iter().any(Self::uses_inbound_route_id),
            Self::Not(condition) => condition.uses_inbound_route_id(),
            _ => false,
        }
    }

    /// Reports whether the expression inspects `when.preferredBy`.
    #[must_use]
    pub fn uses_dns_preferred_by(&self) -> bool {
        match self {
            Self::DnsPreferredBy(_) => true,
            Self::All(children) | Self::Any(children) => {
                children.iter().any(Self::uses_dns_preferred_by)
            }
            Self::Not(child) => child.uses_dns_preferred_by(),
            _ => false,
        }
    }

    /// Collects all resolver indices referenced by `when.preferredBy`.
    pub fn collect_dns_preferred_by(&self, out: &mut Vec<usize>) {
        match self {
            Self::DnsPreferredBy(indices) => {
                for &idx in indices {
                    if !out.contains(&idx) {
                        out.push(idx);
                    }
                }
            }
            Self::All(children) | Self::Any(children) => {
                for child in children {
                    child.collect_dns_preferred_by(out);
                }
            }
            Self::Not(child) => child.collect_dns_preferred_by(out),
            _ => {}
        }
    }

    /// Reports whether the condition (or any referenced rule set) uses local process, package, or OS user/UID predicates.
    #[must_use]
    pub fn uses_process_predicate(&self) -> bool {
        match self {
            Self::ProcessName(_)
            | Self::ProcessNameRegex(_)
            | Self::ProcessPath(_)
            | Self::ProcessPathRegex(_)
            | Self::PackageName(_)
            | Self::PackageNameRegex(_)
            | Self::OsUser(_)
            | Self::OsUid(_) => true,
            Self::All(conditions) | Self::Any(conditions) => {
                conditions.iter().any(Self::uses_process_predicate)
            }
            Self::Not(condition) => condition.uses_process_predicate(),
            Self::RuleSets(sets) => sets.iter().any(|set| set.uses_process_predicate()),
            Self::Live(live) => live.uses_process_predicate(),
            _ => false,
        }
    }

    /// Reports whether the condition (or any referenced rule set) uses LAN neighbor predicates.
    #[must_use]
    pub fn uses_neighbor_predicate(&self) -> bool {
        match self {
            Self::SourceMacAddress(_) | Self::SourceHostname(_) => true,
            Self::All(conditions) | Self::Any(conditions) => {
                conditions.iter().any(Self::uses_neighbor_predicate)
            }
            Self::Not(condition) => condition.uses_neighbor_predicate(),
            Self::RuleSets(sets) => sets.iter().any(|set| set.uses_neighbor_predicate()),
            Self::Live(live) => live.uses_neighbor_predicate(),
            _ => false,
        }
    }

    /// Reports whether the condition (or any referenced rule set) inspects HTTP request attributes.
    #[must_use]
    pub fn uses_http_attrs_predicate(&self) -> bool {
        match self {
            Self::HttpAttrs(_) => true,
            Self::All(conditions) | Self::Any(conditions) => {
                conditions.iter().any(Self::uses_http_attrs_predicate)
            }
            Self::Not(condition) => condition.uses_http_attrs_predicate(),
            Self::RuleSets(sets) => sets.iter().any(|set| set.uses_http_attrs_predicate()),
            Self::Live(live) => live.uses_http_attrs_predicate(),
            _ => false,
        }
    }

    /// Whether a neutral rule set has any IP predicates to project onto the source.
    #[must_use]
    pub fn has_ip_predicate(&self) -> bool {
        match self {
            Self::TargetIp(_) | Self::Mmdb(_) => true,
            Self::All(conditions) | Self::Any(conditions) => {
                conditions.iter().any(Self::has_ip_predicate)
            }
            Self::Not(condition) => condition.has_ip_predicate(),
            Self::RuleSets(sets) => sets.iter().any(|set| set.has_ip_predicate()),
            Self::Live(live) => live.has_ip_predicate(),
            _ => false,
        }
    }

    /// Reports whether this condition consists strictly of non-empty target-IP predicates.
    ///
    /// Used to warn when pure-IP ruleSets are referenced in `dns.rules[].when.ruleSet`
    /// or `route.rules[].action.excludeRuleSets` where target IPs are absent.
    #[must_use]
    pub fn has_only_ip_predicates_and_non_empty(&self) -> bool {
        match self {
            Self::TargetIp(ranges) => !ranges.is_empty(),
            Self::Mmdb(_) | Self::TargetIpIsPrivate(_) | Self::TargetIpVersion { .. } => true,
            Self::All(children) | Self::Any(children) => {
                !children.is_empty() && children.iter().all(Self::has_only_ip_predicates_and_non_empty)
            }
            Self::Not(inner) => inner.has_only_ip_predicates_and_non_empty(),
            Self::RuleSets(sets) => {
                !sets.is_empty() && sets.iter().all(|s| s.has_only_ip_predicates_and_non_empty())
            }
            Self::Live(live) => live.has_only_ip_predicates_and_non_empty(),
            _ => false,
        }
    }

    /// Conservatively projects a condition onto one known transport family.
    #[must_use]
    pub fn network_truth(&self, network: Network) -> Truth {
        self.route_network_truth(RouteNetwork::from(network))
    }

    /// Conservatively projects a condition onto a [`RouteNetwork`] (`tcp`, `udp`, or `icmp`).
    #[must_use]
    pub fn route_network_truth(&self, network: RouteNetwork) -> Truth {
        match self {
            Self::All(conditions) => fold_truth(
                conditions.iter().map(|item| item.route_network_truth(network)),
                Truth::False,
                Truth::True,
            ),
            Self::Any(conditions) => fold_truth(
                conditions.iter().map(|item| item.route_network_truth(network)),
                Truth::True,
                Truth::False,
            ),
            Self::RuleSets(sets) => fold_truth(
                sets.iter().map(|item| item.route_network_truth(network)),
                Truth::True,
                Truth::False,
            ),
            Self::Not(item) => item.route_network_truth(network).not(),
            Self::Live(live) => live.route_network_truth(network),
            Self::Network(networks) => Truth::from(match network {
                RouteNetwork::Tcp => networks.contains(&Network::Tcp),
                RouteNetwork::Udp => networks.contains(&Network::Udp),
                RouteNetwork::Icmp => false,
            }),
            Self::RouteNetwork(networks) => Truth::from(networks.contains(&network)),
            Self::Constant(value) => Truth::from(*value),
            _ => Truth::Unknown,
        }
    }

    /// Evaluates a condition strictly in domain-only mode (for `sniff.excludeRuleSets`).
    ///
    /// Non-domain predicates evaluate to [`Truth::Unknown`] while preserving Kleene 3-valued logic.
    #[must_use]
    pub fn evaluate_domain_only(&self, domain: &DomainName) -> Truth {
        match self {
            Self::All(conditions) => fold_truth(
                conditions.iter().map(|c| c.evaluate_domain_only(domain)),
                Truth::False,
                Truth::True,
            ),
            Self::Any(conditions) => fold_truth(
                conditions.iter().map(|c| c.evaluate_domain_only(domain)),
                Truth::True,
                Truth::False,
            ),
            Self::Not(inner) => inner.evaluate_domain_only(domain).not(),
            Self::RuleSets(sets) => fold_truth(
                sets.iter().map(|s| s.evaluate_domain_only(domain)),
                Truth::True,
                Truth::False,
            ),
            Self::Live(live) => live.evaluate_domain_only(domain),
            Self::Domain(patterns) => Truth::from(
                patterns
                    .iter()
                    .any(|p| p.matches_canonical(domain.canonical().trim_end_matches('.'))),
            ),
            Self::DomainTrie(matcher) => Truth::from(matcher.contains(domain.canonical())),
            Self::DomainRegex(patterns) => Truth::from(
                patterns
                    .iter()
                    .any(|p| p.0.is_match(domain.canonical().trim_end_matches('.'))),
            ),
            Self::HasDomain(expected) => Truth::from(*expected),
            Self::Constant(val) => Truth::from(*val),
            _ => Truth::Unknown,
        }
    }

    /// Evaluates a validated condition using only available metadata.
    #[must_use]
    pub fn evaluate(&self, target: &MatchTarget<'_>) -> Truth {
        self.evaluate_inner(target, true)
    }

    pub(crate) fn evaluate_inner(&self, target: &MatchTarget<'_>, record_asn: bool) -> Truth {
        match self {
            Self::All(conditions) => fold_truth(
                conditions
                    .iter()
                    .map(|condition| condition.evaluate_inner(target, record_asn)),
                Truth::False,
                Truth::True,
            ),
            Self::Any(conditions) => fold_truth(
                conditions
                    .iter()
                    .map(|condition| condition.evaluate_inner(target, record_asn)),
                Truth::True,
                Truth::False,
            ),
            Self::Not(condition) => condition.evaluate_inner(target, false).not(),
            Self::RuleSets(sets) => fold_truth(
                sets.iter().map(|set| set.evaluate_inner(target, record_asn)),
                Truth::True,
                Truth::False,
            ),
            Self::SourceRuleSets(sets) => {
                let ip = target.source.map(|source| source.ip());
                let sink = record_asn.then_some(&target.matched_asn);
                fold_truth(
                    sets.iter().map(|set| set.evaluate_ip_only_with_asn(ip, sink)),
                    Truth::True,
                    Truth::False,
                )
            }
            Self::Live(live) => live.evaluate_inner(target, record_asn),
            Self::Constant(value) => Truth::from(*value),
            Self::Mode(matcher) => Truth::from(matcher.matches()),
            _ => self
                .evaluate_target_or_inbound(target, record_asn)
                .or_else(|| self.evaluate_dns_or_network(target))
                .or_else(|| self.evaluate_process_or_os(target))
                .or_else(|| self.evaluate_extended_route(target))
                .unwrap_or(Truth::Unknown),
        }
    }

    fn evaluate_target_or_inbound(&self, target: &MatchTarget<'_>, record_asn: bool) -> Option<Truth> {
        let truth = match self {
            Self::Domain(patterns) => optional(target.domain, |domain| {
                patterns.iter().any(|pattern| {
                    pattern.matches_canonical(domain.canonical().trim_end_matches('.'))
                })
            }),
            Self::DomainTrie(matcher) => {
                optional(target.domain, |domain| matcher.contains(domain.canonical()))
            }
            Self::DomainRegex(patterns) => optional(target.domain, |domain| {
                patterns
                    .iter()
                    .any(|pattern| pattern.0.is_match(domain.canonical().trim_end_matches('.')))
            }),
            Self::TargetIp(ranges) => {
                target.effective_ip_matches(|ip| ranges.iter().any(|range| range.contains(ip)))
            }
            Self::Mmdb(selection) => {
                let sink = record_asn.then_some(&target.matched_asn);
                target.effective_ip_truth(|ip| selection.evaluate_with_asn(ip, sink))
            }
            Self::TargetIpIsPrivate(expected) => {
                let non_global = target.effective_ip_matches(crate::is_non_global);
                if *expected { non_global } else { non_global.not() }
            }
            Self::TargetPort(ranges) => {
                if matches!(target.route_network, Some(RouteNetwork::Icmp)) {
                    Truth::Unknown
                } else {
                    optional(target.port, |port| {
                        ranges.iter().any(|range| range.contains(port))
                    })
                }
            }
            Self::SourceIp(ranges) => optional(target.source.map(|source| source.ip()), |ip| {
                ranges.iter().any(|range| range.contains(ip))
            }),
            Self::SourceIpIsPrivate(expected) => {
                optional(target.source.map(|source| source.ip()), |ip| {
                    crate::is_non_global(ip) == *expected
                })
            }
            Self::SourcePort(ranges) => {
                if matches!(target.route_network, Some(RouteNetwork::Icmp)) {
                    Truth::Unknown
                } else {
                    optional(
                        target
                            .source
                            .map(|source| source.port())
                            .filter(|&port| port != 0),
                        |port| ranges.iter().any(|range| range.contains(port)),
                    )
                }
            }
            Self::Inbound(tags) => optional(target.inbound, |inbound| tags.contains(&inbound.tag)),
            Self::InboundProtocol(protocols) => optional(target.inbound, |inbound| {
                protocols.contains(&inbound.protocol)
            }),
            Self::InboundUser(users) => match target.user {
                Some(
                    InboundUser::AnyTls { name, .. }
                    | InboundUser::Hysteria2 { name, .. }
                    | InboundUser::Trojan { name, .. }
                    | InboundUser::Shadowsocks { name, .. }
                    | InboundUser::Wireguard { name, .. },
                ) if name.is_empty() => Truth::Unknown,
                Some(user) => Truth::from(users.iter().any(|rule| rule.matches(user))),
                None => Truth::Unknown,
            },
            Self::InboundRouteId(ranges) => optional(target.route_id, |route_id| {
                ranges.iter().any(|range| range.contains(&route_id))
            }),
            Self::TargetIpVersion { ipv4, ipv6 } => {
                target.effective_ip_matches(|ip| if ip.is_ipv4() { *ipv4 } else { *ipv6 })
            }
            Self::HasDomain(expected) => Truth::from(target.domain.is_some() == *expected),
            Self::InboundTargetType { domain, ip } => {
                optional(target.inbound_domain, |was_domain| {
                    if was_domain { *domain } else { *ip }
                })
            }
            _ => return None,
        };
        Some(truth)
    }

    fn evaluate_dns_or_network(&self, target: &MatchTarget<'_>) -> Option<Truth> {
        let truth = match self {
            Self::DnsQueryType(types) => optional(target.query_type, |kind| types.contains(&kind)),
            Self::DnsQueryClientSubnet(prefixes) => optional(target.query_client_subnet, |subnet| {
                prefixes.iter().any(|prefix| prefix.contains_prefix(subnet))
            }),
            Self::DnsQueryDnssec(expected) => Truth::from(target.query_dnssec == *expected),
            Self::DnsPreferredBy(expected) => optional(target.preferred_resolvers, |claims| {
                expected.iter().any(|idx| claims.contains(idx))
            }),
            Self::DnsResponseIp(ranges) => optional(target.response_ips(), |ips| {
                ips.iter().any(|ip| ranges.iter().any(|range| range.contains(*ip)))
            }),
            Self::DnsResponseIpIsPrivate(expected) => optional(target.response_ips(), |ips| {
                ips.iter().copied().any(crate::is_non_global) == *expected
            }),
            Self::DnsResponseRuleSets(sets) => target.response_ips().map_or(Truth::Unknown, |ips| {
                fold_truth(
                    ips.iter()
                        .flat_map(|ip| sets.iter().map(move |set| set.evaluate_ip_only(Some(*ip)))),
                    Truth::True,
                    Truth::False,
                )
            }),
            Self::DnsResponseRcode(codes) => {
                optional(target.dns_response, |response| codes.contains(&response.rcode))
            }
            Self::DnsResponseHasAnswer(expected) => {
                optional(target.dns_response, |response| response.has_answer == *expected)
            }
            Self::DnsResponseRecords { section, records } => {
                optional(target.dns_response.and_then(|response| response.sections), |sections| {
                    let candidates = match section {
                        DnsRecordSection::Answer => sections[0],
                        DnsRecordSection::Authority => sections[1],
                        DnsRecordSection::Additional => sections[2],
                    };
                    records
                        .iter()
                        .any(|record| candidates.iter().any(|candidate| record.matches_record(candidate)))
                })
            }
            Self::DnsQueryIpVersion { ipv4, ipv6 } => match target.query_type {
                Some(1) => Truth::from(*ipv4),
                Some(28) => Truth::from(*ipv6),
                _ => Truth::Unknown,
            },
            Self::Network(networks) => match target.route_network {
                Some(RouteNetwork::Tcp) => Truth::from(networks.contains(&Network::Tcp)),
                Some(RouteNetwork::Udp) => Truth::from(networks.contains(&Network::Udp)),
                Some(RouteNetwork::Icmp) => Truth::False,
                None => optional(target.network, |network| networks.contains(&network)),
            },
            Self::RouteNetwork(networks) => match target.route_network {
                Some(net) => Truth::from(networks.contains(&net)),
                None => optional(target.network.map(RouteNetwork::from), |net| {
                    networks.contains(&net)
                }),
            },
            _ => return None,
        };
        Some(truth)
    }

    fn evaluate_process_or_os(&self, target: &MatchTarget<'_>) -> Option<Truth> {
        let truth = match self {
            Self::ProcessName(names) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(
                        target.process_name.filter(|s| !s.is_empty()),
                        |name| names.iter().any(|pattern| matches_process_name(pattern, name)),
                    )
                }
            }
            Self::ProcessNameRegex(patterns) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(
                        target.process_name.filter(|s| !s.is_empty()),
                        |name| patterns.iter().any(|pattern| pattern.is_match(name)),
                    )
                }
            }
            Self::ProcessPath(paths) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(
                        target.process_path.filter(|s| !s.is_empty()),
                        |path| paths.iter().any(|pattern| matches_process_path(pattern, path)),
                    )
                }
            }
            Self::ProcessPathRegex(patterns) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(
                        target.process_path.filter(|s| !s.is_empty()),
                        |path| patterns.iter().any(|pattern| matches_process_path_regex(pattern, path)),
                    )
                }
            }
            Self::PackageName(names) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(
                        target.package_name.filter(|s| !s.is_empty()),
                        |pkg| names.iter().any(|pattern| pattern.as_ref() == pkg),
                    )
                }
            }
            Self::PackageNameRegex(patterns) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(
                        target.package_name.filter(|s| !s.is_empty()),
                        |pkg| patterns.iter().any(|pattern| pattern.is_match(pkg)),
                    )
                }
            }
            Self::OsUser(users) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(
                        target.os_user.filter(|s| !s.is_empty()),
                        |user| users.iter().any(|pattern| pattern.as_ref() == user),
                    )
                }
            }
            Self::OsUid(ranges) => {
                if cfg!(any(windows, target_os = "ios")) || target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(target.os_uid, |uid| {
                        ranges.iter().any(|range| range.contains(uid))
                    })
                }
            }
            _ => return None,
        };
        Some(truth)
    }

    fn evaluate_extended_route(&self, target: &MatchTarget<'_>) -> Option<Truth> {
        let truth = match self {
            Self::Protocol(protocols) => optional(target.sniff_protocol, |proto| {
                protocols.contains(&proto)
            }),
            Self::Client(clients) => {
                optional(target.sniff_client.filter(|s| !s.is_empty()), |actual| {
                    clients.iter().any(|pat| pat.eq_ignore_ascii_case(actual))
                })
            }
            Self::Dscp(ranges) => optional(target.dscp, |dscp| {
                ranges.iter().any(|range| range.contains(dscp))
            }),
            Self::HttpAttrs(entries) => optional(target.http_attrs, |attrs| {
                entries.iter().all(|(key, regex)| {
                    attrs
                        .values_for(key)
                        .is_some_and(|vals| vals.iter().any(|v| regex.is_match(v)))
                })
            }),
            Self::LocalIp(ranges) => optional(
                target.local_addr.map(|addr| canonicalize_ip(addr.ip())),
                |ip| ranges.iter().any(|range| range.contains(ip)),
            ),
            Self::LocalPort(ranges) => {
                if matches!(target.route_network, Some(RouteNetwork::Icmp)) {
                    Truth::Unknown
                } else {
                    optional(
                        target
                            .local_addr
                            .map(|addr| addr.port())
                            .filter(|&port| port != 0),
                        |port| ranges.iter().any(|range| range.contains(port)),
                    )
                }
            }
            Self::SourceMacAddress(macs) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(target.source_mac, |actual| macs.contains(&actual))
                }
            }
            Self::SourceHostname(names) => {
                if target.source_rewritten {
                    Truth::Unknown
                } else {
                    optional(
                        target.source_hostname.filter(|s| !s.is_empty()),
                        |actual| names.iter().any(|pat| pat.eq_ignore_ascii_case(actual)),
                    )
                }
            }
            Self::TimeWindow(windows) => {
                let time = target.route_time.unwrap_or_else(|| RouteTime::new(system_now_unix_ms(), None));
                fold_truth(
                    windows.iter().map(|w| w.matches_at(time).map_or(Truth::Unknown, Truth::from)),
                    Truth::True,
                    Truth::False,
                )
            }
            _ => return self.evaluate_host_env(target),
        };
        Some(truth)
    }

    fn evaluate_host_env(&self, target: &MatchTarget<'_>) -> Option<Truth> {
        let truth = match self {
            Self::NetworkType(types) => {
                optional(target.host_env.and_then(|e| e.network_type), |actual| {
                    types.contains(&actual)
                })
            }
            Self::WifiSsid(ssids) => optional(
                target
                    .host_env
                    .and_then(|e| e.wifi_ssid.as_deref())
                    .filter(|s| !s.is_empty()),
                |actual| ssids.iter().any(|pat| pat.as_ref() == actual),
            ),
            Self::WifiBssid(bssids) => optional(
                target
                    .host_env
                    .and_then(|e| e.wifi_bssid.as_deref())
                    .filter(|s| !s.is_empty()),
                |actual| {
                    let actual_mac = crate::neighbor::parse_mac_address(actual);
                    let actual_norm = actual_mac.map(format_mac_address);
                    bssids.iter().any(|pat| {
                        if let (Some(norm), Some(pat_mac)) =
                            (&actual_norm, crate::neighbor::parse_mac_address(pat))
                        {
                            *norm == format_mac_address(pat_mac)
                        } else {
                            pat.eq_ignore_ascii_case(actual)
                        }
                    })
                },
            ),
            Self::NetworkIsExpensive(expected) => optional(
                target.host_env.and_then(|e| e.network_is_expensive),
                |actual| actual == *expected,
            ),
            Self::NetworkIsConstrained(expected) => optional(
                target.host_env.and_then(|e| e.network_is_constrained),
                |actual| actual == *expected,
            ),
            Self::DefaultInterfaceAddress(ranges) => target
                .host_env
                .filter(|e| !e.default_interface_addresses.is_empty())
                .map_or(Truth::Unknown, |env| {
                    Truth::from(env.default_interface_addresses.iter().any(|ip| {
                        let ip = canonicalize_ip(*ip);
                        ranges.iter().any(|range| range.contains(ip))
                    }))
                }),
            Self::NetworkInterfaceAddress(entries) => target
                .host_env
                .filter(|e| !e.interfaces.is_empty())
                .map_or(Truth::Unknown, |env| {
                    Truth::from(entries.iter().any(|(net_type, ranges)| {
                        env.interfaces.iter().any(|iface| {
                            iface.network_type == *net_type
                                && iface.addresses.iter().any(|ip| {
                                    let ip = canonicalize_ip(*ip);
                                    ranges.iter().any(|range| range.contains(ip))
                                })
                        })
                    }))
                }),
            Self::InterfaceAddress(entries) => target
                .host_env
                .filter(|e| !e.interfaces.is_empty())
                .map_or(Truth::Unknown, |env| {
                    Truth::from(entries.iter().any(|(iface_name, ranges)| {
                        env.interfaces.iter().any(|iface| {
                            matches_iface_name(&iface.name, iface_name)
                                && iface.addresses.iter().any(|ip| {
                                    let ip = canonicalize_ip(*ip);
                                    ranges.iter().any(|range| range.contains(ip))
                                })
                        })
                    }))
                }),
            _ => return None,
        };
        Some(truth)
    }

    pub(crate) fn evaluate_ip_only(&self, ip: Option<IpAddr>) -> Truth {
        self.evaluate_ip_only_with_asn(ip, None)
    }

    pub(crate) fn evaluate_ip_only_with_asn(
        &self,
        ip: Option<IpAddr>,
        asn_sink: Option<&std::sync::OnceLock<Box<str>>>,
    ) -> Truth {
        match self {
            Self::All(conditions) => fold_truth(
                conditions
                    .iter()
                    .map(|condition| condition.evaluate_ip_only_with_asn(ip, asn_sink)),
                Truth::False,
                Truth::True,
            ),
            Self::Any(conditions) => fold_truth(
                conditions
                    .iter()
                    .map(|condition| condition.evaluate_ip_only_with_asn(ip, asn_sink)),
                Truth::True,
                Truth::False,
            ),
            Self::RuleSets(sets) => fold_truth(
                sets.iter()
                    .map(|set| set.evaluate_ip_only_with_asn(ip, asn_sink)),
                Truth::True,
                Truth::False,
            ),
            Self::Not(condition) => condition.evaluate_ip_only_with_asn(ip, None).not(),
            Self::TargetIp(ranges) => optional(ip, |ip| ranges.iter().any(|range| range.contains(ip))),
            Self::Mmdb(selection) => ip.map_or(Truth::Unknown, |ip| selection.evaluate_with_asn(ip, asn_sink)),
            Self::Live(live) => live.evaluate_ip_only_with_asn(ip, asn_sink),
            _ => Truth::Unknown,
        }
    }
}

fn matches_process_name(pattern: &str, actual: &str) -> bool {
    if cfg!(windows) {
        pattern.to_lowercase() == actual.to_lowercase()
    } else {
        pattern == actual
    }
}

fn normalize_windows_path(path: &str) -> String {
    let replaced = path.replace('/', "\\").to_lowercase();
    let trimmed = replaced.strip_prefix("\\\\?\\").unwrap_or(&replaced);
    trimmed.to_owned()
}

fn matches_process_path(pattern: &str, actual: &str) -> bool {
    if cfg!(windows) {
        normalize_windows_path(pattern) == normalize_windows_path(actual)
    } else {
        pattern == actual
    }
}

fn matches_process_path_regex(pattern: &DomainRegex, actual: &str) -> bool {
    if pattern.is_match(actual) {
        return true;
    }
    if cfg!(windows) && actual.contains('\\') {
        return pattern.is_match(&actual.replace('\\', "/"));
    }
    false
}

fn optional<T>(value: Option<T>, test: impl FnOnce(T) -> bool) -> Truth {
    value.map_or(Truth::Unknown, |value| Truth::from(test(value)))
}

fn fold_truth(values: impl Iterator<Item = Truth>, decisive: Truth, identity: Truth) -> Truth {
    let mut result = identity;
    for value in values {
        if value == decisive {
            return decisive;
        }
        if value == Truth::Unknown {
            result = Truth::Unknown;
        }
    }
    result
}

fn matches_iface_name(actual: &str, expected: &str) -> bool {
    if cfg!(windows) {
        actual.eq_ignore_ascii_case(expected)
    } else {
        actual == expected
    }
}

fn system_now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// RFC 4787 UDP NAT mapping/filtering policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum UdpNatPolicy {
    #[default]
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}

/// Partial route-level UDP NAT override (`route` / `setOptions` / `bypass`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct UdpNatOverride {
    pub mapping: Option<UdpNatPolicy>,
    pub filtering: Option<UdpNatPolicy>,
}

impl UdpNatOverride {
    /// Returns true when neither `mapping` nor `filtering` is specified.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.mapping.is_none() && self.filtering.is_none()
    }

    /// Returns true when any specified policy tightens beyond built-in Adaptive Full-Cone.
    #[must_use]
    pub const fn is_non_default(self) -> bool {
        matches!(
            self.mapping,
            Some(UdpNatPolicy::AddressDependent | UdpNatPolicy::AddressAndPortDependent)
        ) || matches!(
            self.filtering,
            Some(UdpNatPolicy::AddressDependent | UdpNatPolicy::AddressAndPortDependent)
        )
    }

    /// Merges subfield overrides (`mapping` / `filtering` independently).
    pub const fn apply(&mut self, other: Self) {
        if other.mapping.is_some() {
            self.mapping = other.mapping;
        }
        if other.filtering.is_some() {
            self.filtering = other.filtering;
        }
    }

    /// Resolves effective `(mapping, filtering)` against an inbound base policy.
    #[must_use]
    pub const fn resolve(
        self,
        base_mapping: UdpNatPolicy,
        base_filtering: UdpNatPolicy,
    ) -> (UdpNatPolicy, UdpNatPolicy) {
        (
            match self.mapping {
                Some(v) => v,
                None => base_mapping,
            },
            match self.filtering {
                Some(v) => v,
                None => base_filtering,
            },
        )
    }
}

/// Destination and dial policy overrides accumulated until a terminal routing decision.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RouteOptions {
    pub address: Option<Host>,
    pub port: Option<u16>,
    /// Override idle UDP NAT timeout in seconds (`Some(0)` disables timeout).
    pub udp_timeout_secs: Option<u64>,
    /// Partial UDP NAT mapping/filtering override.
    pub udp_nat: Option<UdpNatOverride>,
    /// Keep raw proxy/TUN IP on UDP responses instead of unmapping domain.
    pub udp_disable_domain_unmapping: Option<bool>,
    /// Force connected UDP socket when dialing direct.
    pub udp_connect: Option<bool>,
    /// Route-level TCP fragmentation plan (only applied to `direct` egress).
    pub tcp_fragment: Option<Arc<TcpFragmentPlan>>,
    /// Route-level fake SNI spoof plan (only applied to `direct` egress).
    pub tls_spoof: Option<Arc<TlsSpoofPlan>>,
    /// Route-level UDP noise prefix plan (only applied to `direct` egress).
    pub udp_noise: Option<Arc<UdpNoisePlan>>,
    /// Route-level multi-NIC strategy (only applied to `direct` egress).
    pub network_selection: Option<Arc<NetworkSelectionPlan>>,
}

impl RouteOptions {
    pub(crate) fn apply(&mut self, options: &Self) {
        if let Some(address) = &options.address {
            self.address = Some(address.clone());
        }
        if let Some(port) = options.port {
            self.port = Some(port);
        }
        if let Some(udp_timeout_secs) = options.udp_timeout_secs {
            self.udp_timeout_secs = Some(udp_timeout_secs);
        }
        if let Some(udp_nat) = options.udp_nat {
            self.udp_nat.get_or_insert_default().apply(udp_nat);
        }
        if let Some(val) = options.udp_disable_domain_unmapping {
            self.udp_disable_domain_unmapping = Some(val);
        }
        if let Some(val) = options.udp_connect {
            self.udp_connect = Some(val);
        }
        if let Some(plan) = &options.tcp_fragment {
            self.tcp_fragment = Some(Arc::clone(plan));
        }
        if let Some(plan) = &options.tls_spoof {
            self.tls_spoof = Some(Arc::clone(plan));
        }
        if let Some(plan) = &options.udp_noise {
            self.udp_noise = Some(Arc::clone(plan));
        }
        if let Some(plan) = &options.network_selection {
            self.network_selection = Some(Arc::clone(plan));
        }
    }

    #[must_use]
    pub fn destination(&self, target: &Destination) -> Option<Destination> {
        (self.address.is_some() || self.port.is_some()).then(|| {
            Destination::new(
                target.network(),
                self.address.as_ref().unwrap_or(target.host()).clone(),
                self.port.unwrap_or(target.port()),
            )
        })
    }
}

/// Extension metadata on [`NativeRouteRule`] preserving [`NativeRouteAction`] compatibility.
#[derive(Clone, Debug, Default)]
pub enum RouteRuleExt {
    /// Standard rule matching [`NativeRouteRule::action`] directly.
    #[default]
    Normal,
    /// Rejection behavior attached to `NativeRouteAction::Reject`.
    Reject(RejectMethod),
    /// Linux `autoRedirect` kernel bypass rule without `outbound` (skipped in userspace flow).
    BypassOnly,
    /// Linux `autoRedirect` kernel bypass rule with explicit `outbound` (acts as `route` in userspace).
    BypassWithOutbound,
    /// Non-terminal `sniff` action handled by the runtime sniffer driver.
    Sniff(Arc<SniffRulePlan>),
    /// Internal synthetic rule carrying [`SharedRouteEnv`] without changing parser signatures.
    EnvCarrier(Arc<SharedRouteEnv>),
}

impl PartialEq for RouteRuleExt {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Normal, Self::Normal) | (Self::BypassOnly, Self::BypassOnly)
            | (Self::BypassWithOutbound, Self::BypassWithOutbound) => true,
            (Self::Reject(a), Self::Reject(b)) => a == b,
            (Self::Sniff(a), Self::Sniff(b)) => a == b,
            (Self::EnvCarrier(a), Self::EnvCarrier(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for RouteRuleExt {}

/// A linked native routing action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeRouteAction {
    Outbound {
        tag: String,
        options: RouteOptions,
    },
    Reject,
    HijackDns,
    SetOptions(RouteOptions),
    Resolve {
        resolver: Option<DnsResolverId>,
        options: DnsQueryOptions,
        override_destination: bool,
    },
    SubRule {
        rules: Arc<[NativeRouteRule]>,
        always_terminates: bool,
    },
}

/// An ordered native route rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeRouteRule {
    pub when: Option<Condition>,
    pub audit_tag: Option<Box<str>>,
    pub action: NativeRouteAction,
    /// Extended behavior for `reject(method)`, `bypass`, `sniff`, and `SharedRouteEnv` carrier.
    pub ext: RouteRuleExt,
}

impl NativeRouteRule {
    pub(crate) fn matches(&self, target: &MatchTarget<'_>) -> bool {
        if matches!(self.ext, RouteRuleExt::EnvCarrier(_)) {
            return false;
        }
        self.when
            .as_ref()
            .is_none_or(|when| when.evaluate(target) == Truth::True)
    }

    /// Whether this rule unconditionally resolves the route in its table.
    #[must_use]
    pub fn unconditionally_terminates(&self) -> bool {
        if matches!(
            self.ext,
            RouteRuleExt::BypassOnly | RouteRuleExt::Sniff(_) | RouteRuleExt::EnvCarrier(_)
        ) {
            return false;
        }
        self.when.is_none()
            && match &self.action {
                NativeRouteAction::Outbound { .. }
                | NativeRouteAction::Reject
                | NativeRouteAction::HijackDns => true,
                NativeRouteAction::SetOptions(_) | NativeRouteAction::Resolve { .. } => false,
                NativeRouteAction::SubRule {
                    always_terminates, ..
                } => *always_terminates,
            }
    }

    /// Extracts an attached [`SharedRouteEnv`] from a route rule slice, if present.
    #[must_use]
    pub fn find_shared_route_env(rules: &[Self]) -> Option<&Arc<SharedRouteEnv>> {
        rules.iter().find_map(|rule| match &rule.ext {
            RouteRuleExt::EnvCarrier(env) => Some(env),
            _ => None,
        })
    }
}

#[cfg(test)]
mod anytls_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn anytls_inbound_user_and_protocol_evaluation() {
        let dest = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let id = InboundIdentity::new("anytls-in", InboundProtocol::AnyTls);

        let unnamed = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::AnyTls {
                account_id: "anytls:000000000001",
                name: "",
            }),
            ..Default::default()
        });
        let cond_proto = Condition::InboundProtocol(Box::new([InboundProtocol::AnyTls]));
        assert_eq!(cond_proto.evaluate(&unnamed), Truth::True);

        let cond_user = Condition::InboundUser(Box::new([InboundUserRule::new("alice", None)]));
        assert_eq!(cond_user.evaluate(&unnamed), Truth::Unknown);
        assert_eq!(Condition::Not(Box::new(cond_user.clone())).evaluate(&unnamed), Truth::Unknown);

        let alice = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::AnyTls {
                account_id: "anytls:000000000002",
                name: "alice",
            }),
            ..Default::default()
        });
        assert_eq!(cond_user.evaluate(&alice), Truth::True);

        let bob = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::AnyTls {
                account_id: "anytls:000000000003",
                name: "bob",
            }),
            ..Default::default()
        });
        assert_eq!(cond_user.evaluate(&bob), Truth::False);

        // A 36-char UUID-shaped AnyTLS user name still matches strictly by string `name`,
        // even when InboundUserRule::new carried a parsed `uuid`.
        let uuid_str = "6dec0654-6382-4dfd-a88c-99a21af56925";
        let cond_uuid_name = Condition::InboundUser(Box::new([InboundUserRule::new(
            uuid_str,
            Some([0x6d; 16]),
        )]));
        let uuid_user = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::AnyTls {
                account_id: "anytls:000000000004",
                name: uuid_str,
            }),
            ..Default::default()
        });
        assert_eq!(cond_uuid_name.evaluate(&uuid_user), Truth::True);
    }

    #[test]
    fn hysteria2_inbound_user_and_protocol_evaluation() {
        let dest = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let id = InboundIdentity::new("hy2-in", InboundProtocol::Hysteria2);

        let unnamed = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Hysteria2 {
                account_id: "hysteria2:000000000001",
                name: "",
            }),
            ..Default::default()
        });
        let cond_proto = Condition::InboundProtocol(Box::new([InboundProtocol::Hysteria2]));
        assert_eq!(cond_proto.evaluate(&unnamed), Truth::True);

        let cond_user = Condition::InboundUser(Box::new([InboundUserRule::new("alice", None)]));
        assert_eq!(cond_user.evaluate(&unnamed), Truth::Unknown);

        let alice = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Hysteria2 {
                account_id: "hysteria2:000000000002",
                name: "alice",
            }),
            ..Default::default()
        });
        assert_eq!(cond_user.evaluate(&alice), Truth::True);
        assert_eq!(
            Condition::InboundUser(Box::new([InboundUserRule::new("hysteria2:000000000002", None)]))
                .evaluate(&alice),
            Truth::False
        );
    }

    #[test]
    fn trojan_inbound_user_and_protocol_evaluation() {
        let dest = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let id = InboundIdentity::new("trojan-in", InboundProtocol::Trojan);

        let unnamed = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Trojan {
                account_id: "trojan:000000000001",
                name: "",
            }),
            ..Default::default()
        });
        let cond_proto = Condition::InboundProtocol(Box::new([InboundProtocol::Trojan]));
        assert_eq!(cond_proto.evaluate(&unnamed), Truth::True);

        let cond_user = Condition::InboundUser(Box::new([InboundUserRule::new("alice", None)]));
        assert_eq!(cond_user.evaluate(&unnamed), Truth::Unknown);
        assert_eq!(Condition::Not(Box::new(cond_user.clone())).evaluate(&unnamed), Truth::Unknown);

        let alice = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Trojan {
                account_id: "trojan:000000000002",
                name: "alice",
            }),
            ..Default::default()
        });
        assert_eq!(cond_user.evaluate(&alice), Truth::True);

        let bob = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Trojan {
                account_id: "trojan:000000000003",
                name: "bob",
            }),
            ..Default::default()
        });
        assert_eq!(cond_user.evaluate(&bob), Truth::False);
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "unit test verifies process, OS user, and UID Kleene logic and isolation"
    )]
    fn process_os_user_uid_kleene_and_isolation() {
        let dest = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443);
        let id = InboundIdentity::new("tun-in", InboundProtocol::Tun);

        // 1. UidRange preserves root UID 0 and closed ranges such as Android work-profile 1010000-1019999.
        let root_range = UidRange::single(0);
        assert!(root_range.contains(0));
        assert!(!root_range.contains(1000));
        assert!(UidRange::new(2000, 1000).is_none());
        let work_range = UidRange::new(1_010_000, 1_019_999).expect("valid closed UID range");
        assert!(work_range.contains(1_010_000));
        assert!(work_range.contains(1_015_432));
        assert!(work_range.contains(1_019_999));
        assert!(!work_range.contains(1_009_999));

        // 2. OsUid always yields Unknown on Windows/iOS, and Known on Unix/Android when populated.
        let root_cond = Condition::OsUid(Box::new([root_range]));
        let work_cond = Condition::OsUid(Box::new([work_range]));
        let root_target = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            os_uid: Some(0),
            os_user: Some("alice"),
            process_name: Some("Curl.EXE"),
            process_path: Some(r"C:\Program Files\Tools\Curl.EXE"),
            package_name: Some("com.example.work"),
            ..Default::default()
        });
        if cfg!(any(windows, target_os = "ios")) {
            assert_eq!(root_cond.evaluate(&root_target), Truth::Unknown);
            assert_eq!(Condition::Not(Box::new(root_cond.clone())).evaluate(&root_target), Truth::Unknown);
        } else {
            assert_eq!(root_cond.evaluate(&root_target), Truth::True);
            assert_eq!(work_cond.evaluate(&root_target), Truth::False);
        }

        // 3. osUser is isolated from InboundUser.
        let user_cond = Condition::OsUser(Box::new(["alice".into()]));
        assert_eq!(user_cond.evaluate(&root_target), Truth::True);
        assert_eq!(
            Condition::InboundUser(Box::new([InboundUserRule::new("alice", None)])).evaluate(&root_target),
            Truth::Unknown
        );
        let inbound_alice = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Username("alice")),
            ..Default::default()
        });
        assert_eq!(user_cond.evaluate(&inbound_alice), Truth::Unknown);

        // 4. processName and processPath host matching semantics.
        let proc_name_exact = Condition::ProcessName(Box::new(["curl.exe".into()]));
        let proc_path_slash = Condition::ProcessPath(Box::new(["c:/program files/tools/curl.exe".into()]));
        if cfg!(windows) {
            assert_eq!(proc_name_exact.evaluate(&root_target), Truth::True);
            assert_eq!(proc_path_slash.evaluate(&root_target), Truth::True);
        } else {
            assert_eq!(proc_name_exact.evaluate(&root_target), Truth::False);
            assert_eq!(proc_path_slash.evaluate(&root_target), Truth::False);
            assert_eq!(
                Condition::ProcessName(Box::new(["Curl.EXE".into()])).evaluate(&root_target),
                Truth::True
            );
            assert_eq!(
                Condition::ProcessPath(Box::new([r"C:\Program Files\Tools\Curl.EXE".into()]))
                    .evaluate(&root_target),
                Truth::True
            );
        }

        // 5. processNameRegex / processPathRegex / packageName / packageNameRegex.
        let name_regex = Condition::ProcessNameRegex(Box::new([
            DomainRegex::new_with_case(r"^curl\.exe$", cfg!(windows)).unwrap(),
        ]));
        assert_eq!(name_regex.evaluate(&root_target), Truth::from(cfg!(windows)));
        if !cfg!(windows) {
            let unix_exact_regex = Condition::ProcessNameRegex(Box::new([
                DomainRegex::new_with_case(r"^Curl\.EXE$", false).unwrap(),
            ]));
            assert_eq!(unix_exact_regex.evaluate(&root_target), Truth::True);
        }
        let path_regex = Condition::ProcessPathRegex(Box::new([
            DomainRegex::new_with_case(r"program files/tools/curl\.exe$", true).unwrap(),
        ]));
        if cfg!(windows) {
            assert_eq!(path_regex.evaluate(&root_target), Truth::True);
        }
        assert_eq!(
            Condition::PackageName(Box::new(["com.example.work".into()])).evaluate(&root_target),
            Truth::True
        );
        assert_eq!(
            Condition::PackageNameRegex(Box::new([DomainRegex::new(r"^com\.example\.").unwrap()]))
                .evaluate(&root_target),
            Truth::True
        );

        // 6. source_rewritten suppresses ALL local process/user/uid predicates to Unknown (including Not).
        let rewritten_target = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            os_uid: Some(0),
            os_user: Some("alice"),
            process_name: Some("Curl.EXE"),
            process_path: Some(r"C:\Program Files\Tools\Curl.EXE"),
            package_name: Some("com.example.work"),
            source_rewritten: true,
            ..Default::default()
        });
        for cond in [
            &proc_name_exact,
            &proc_path_slash,
            &name_regex,
            &path_regex,
            &user_cond,
            &root_cond,
        ] {
            assert_eq!(cond.evaluate(&rewritten_target), Truth::Unknown);
            assert_eq!(
                Condition::Not(Box::new(cond.clone().clone())).evaluate(&rewritten_target),
                Truth::Unknown
            );
        }

        // 7. LiveRuleSet tracks uses_process_predicate dynamically across commits.
        let live = Arc::new(LiveRuleSet::new_unloaded("dyn-proc"));
        assert!(!live.uses_process_predicate());
        assert!(!Condition::Live(Arc::clone(&live)).uses_process_predicate());
        live.commit(Arc::new(Condition::Constant(true)));
        assert!(!live.uses_process_predicate());
        live.commit(Arc::new(user_cond.clone()));
        assert!(live.uses_process_predicate());
        assert!(Condition::Live(Arc::clone(&live)).uses_process_predicate());
        live.commit(Arc::new(Condition::Constant(false)));
        assert!(!live.uses_process_predicate());
    }

    #[test]
    fn wireguard_inbound_user_and_protocol_evaluation() {
        let dest = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), 8080);
        let id = InboundIdentity::new("wg-srv", InboundProtocol::Wireguard);

        let unnamed = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Wireguard {
                account_id: "wireguard:000000000001",
                name: "",
            }),
            ..Default::default()
        });
        assert_eq!(
            Condition::InboundProtocol(Box::new([InboundProtocol::Wireguard])).evaluate(&unnamed),
            Truth::True
        );
        let cond_user = Condition::InboundUser(Box::new([InboundUserRule::new("laptop", None)]));
        assert_eq!(cond_user.evaluate(&unnamed), Truth::Unknown);
        assert_eq!(
            Condition::Not(Box::new(cond_user.clone())).evaluate(&unnamed),
            Truth::Unknown
        );

        let laptop = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Wireguard {
                account_id: "wireguard:000000000002",
                name: "laptop",
            }),
            ..Default::default()
        });
        assert_eq!(cond_user.evaluate(&laptop), Truth::True);

        let wrong_case = MatchTarget::flow(&dest).with_ingress(IngressContext {
            inbound: Some(&id),
            user: Some(InboundUser::Wireguard {
                account_id: "wireguard:000000000003",
                name: "Laptop",
            }),
            ..Default::default()
        });
        assert_eq!(cond_user.evaluate(&wrong_case), Truth::False);
    }
}
