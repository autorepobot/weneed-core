// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use weneed_routing_core::{IpPrefix, IpSet};

use super::rules::{RuleSets, TunRouteRuleSetSource, array_entries, nonempty_array, string};
use super::system_proxy::NativeSystemProxyPlan;
use super::{empty_object, integer, invalid, optional_bool, optional_string, take_object};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, InboundDetourPlan};


mod group;
mod linux_rules;
mod platform;

pub(super) use group::validate_group;
pub use linux_rules::NativeTunLinuxRules;

use platform::{parse_dns, parse_filter, parse_platform};

/// Host platform profile governing TUN platform/mode admission checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunHostPlatform {
    Windows,
    Linux,
    Android,
    MacOs,
    Ios,
    FreeBsd,
    Other,
}

impl TunHostPlatform {
    /// Returns the compile-time target OS as a TUN validation profile.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "android") {
            Self::Android
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "ios") {
            Self::Ios
        } else if cfg!(target_os = "freebsd") {
            Self::FreeBsd
        } else {
            Self::Other
        }
    }

    const fn is_mobile(self) -> bool {
        matches!(self, Self::Android | Self::Ios)
    }

    const fn supports_external_device(self) -> bool {
        matches!(self, Self::Linux | Self::FreeBsd)
    }
}

/// L3-to-L4 user-space packet stack implementation requested by `tun.settings.stack`
/// or `endpoints[type = "wireguard"].settings.stack`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeTunStack {
    #[default]
    Weneed,
    Smoltcp,
}

impl NativeTunStack {
    /// Canonical schema token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Weneed => "weneed",
            Self::Smoltcp => "smoltcp",
        }
    }
}

/// Parses an optional `settings.stack` field shared symmetrically by TUN and `WireGuard`.
///
/// Defaults to [`NativeTunStack::Weneed`] across all platforms. Rejects retired `"system"`,
/// `"mixed"`, and `"gvisor"` values as well as unknown strings fail-closed.
pub(super) fn parse_stack(settings: &mut JsonObject) -> Result<NativeTunStack, ConfigError> {
    let stack_path = settings.field_path("stack");
    match optional_string(settings, "stack")?.as_deref() {
        None => Ok(NativeTunStack::default()),
        Some(name) if name == NativeTunStack::Weneed.as_str() => Ok(NativeTunStack::Weneed),
        Some(name) if name == NativeTunStack::Smoltcp.as_str() => Ok(NativeTunStack::Smoltcp),
        Some("mixed" | "system" | "gvisor") => Err(invalid(
            &stack_path,
            "\"system\", \"mixed\", and \"gvisor\" TUN stacks are retired; use \"weneed\" or \"smoltcp\"",
        )),
        Some(_) => Err(invalid(
            &stack_path,
            "TUN stack must be \"weneed\" or \"smoltcp\"",
        )),
    }
}

/// `tun.settings.icmp` forwarding and session timeout policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeTunIcmpPlan {
    pub forwarding: bool,
    pub timeout_secs: u64,
}

impl Default for NativeTunIcmpPlan {
    fn default() -> Self {
        Self {
            forwarding: true,
            timeout_secs: 30,
        }
    }
}

/// `tun.settings.udpNat` mapping/filtering policy aligned with `tproxy` and route overrides.
pub use weneed_routing_core::UdpNatPolicy as NativeTunUdpNatPolicy;

/// Node-level remote UDP association isolation policy for forward proxy outbounds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum UdpAssociationMode {
    /// Follow effective inbound/route `udpNat.mapping` (zero extra overhead).
    #[default]
    Auto,
    /// Isolate each `Host::Domain` target to `(client_session, normalized_domain, dst_port)`
    /// while preserving `Host::Ip` EIM sharing.
    PerDomain,
    /// Isolate every target (`Host::Domain` and `Host::Ip`) per `(client_session, target_host, dst_port)`.
    PerTarget,
}

/// Validated `settings.udpNat` settings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeTunUdpNatPlan {
    pub mapping: NativeTunUdpNatPolicy,
    pub filtering: NativeTunUdpNatPolicy,
    pub max_sessions: Option<usize>,
}

/// Validated `tun.settings.route` auto-routing and bypass policy.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeTunRoutePlan {
    auto_route: bool,
    auto_detect_interface: bool,
    strict_route: bool,
    include_addresses: Box<[IpPrefix]>,
    exclude_addresses: Box<[IpPrefix]>,
    include_rule_sets: Box<[Box<str>]>,
    exclude_rule_sets: Box<[Box<str>]>,
    include_rule_set_sources: Box<[TunRouteRuleSetSource]>,
    exclude_rule_set_sources: Box<[TunRouteRuleSetSource]>,
    loopback_addresses: Box<[IpAddr]>,
    table_index: u32,
    rule_index: u32,
    static_exclude_rule_set_ips: Box<[Arc<IpSet>]>,
}

impl NativeTunRoutePlan {
    #[must_use]
    pub const fn auto_route(&self) -> bool {
        self.auto_route
    }

    #[must_use]
    pub const fn auto_detect_interface(&self) -> bool {
        self.auto_detect_interface
    }

    #[must_use]
    pub const fn strict_route(&self) -> bool {
        self.strict_route
    }

    #[must_use]
    pub fn include_addresses(&self) -> &[IpPrefix] {
        &self.include_addresses
    }

    #[must_use]
    pub fn exclude_addresses(&self) -> &[IpPrefix] {
        &self.exclude_addresses
    }

    #[must_use]
    pub fn include_rule_sets(&self) -> &[Box<str>] {
        &self.include_rule_sets
    }

    #[must_use]
    pub fn exclude_rule_sets(&self) -> &[Box<str>] {
        &self.exclude_rule_sets
    }

    #[must_use]
    pub fn include_rule_set_sources(&self) -> &[TunRouteRuleSetSource] {
        &self.include_rule_set_sources
    }

    #[must_use]
    pub fn exclude_rule_set_sources(&self) -> &[TunRouteRuleSetSource] {
        &self.exclude_rule_set_sources
    }

    #[must_use]
    pub fn loopback_addresses(&self) -> &[IpAddr] {
        &self.loopback_addresses
    }

    #[must_use]
    pub const fn table_index(&self) -> u32 {
        self.table_index
    }

    #[must_use]
    pub const fn rule_index(&self) -> u32 {
        self.rule_index
    }

    pub(crate) fn excludes_ip(&self, ip: IpAddr) -> bool {
        self.exclude_addresses
            .iter()
            .any(|prefix| prefix.contains(ip))
            || self
                .static_exclude_rule_set_ips
                .iter()
                .any(|set| set.contains(ip))
    }
}

/// Four-mode orthogonal DNS handling policy for `tun.settings.dns.mode`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeTunDnsMode {
    Disabled,
    Native,
    SystemAndHijack,
    HijackOnly,
}

/// Port-53 IPv4/IPv6 fast-path interception before normal TUN routing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeTunDnsPlan {
    Disabled,
    HijackAll,
    HijackAddresses(Arc<[IpAddr]>),
}

/// Inclusive integer range for UID or port filters in `tun.settings.filter`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeTunFilterRange {
    pub start: u32,
    pub end: u32,
}

impl NativeTunFilterRange {
    #[must_use]
    pub const fn contains(self, value: u32) -> bool {
        self.start <= value && value <= self.end
    }
}

/// Validated `tun.settings.filter` capture policy.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeTunFilterPlan {
    pub include_interfaces: Box<[Box<str>]>,
    pub exclude_interfaces: Box<[Box<str>]>,
    pub include_uids: Box<[NativeTunFilterRange]>,
    pub exclude_uids: Box<[NativeTunFilterRange]>,
    pub include_android_users: Box<[u32]>,
    pub include_packages: Box<[Box<str>]>,
    pub exclude_packages: Box<[Box<str>]>,
    pub include_mac_addresses: Box<[[u8; 6]]>,
    pub exclude_mac_addresses: Box<[[u8; 6]]>,
    pub exclude_src_ports: Box<[NativeTunFilterRange]>,
    pub exclude_dst_ports: Box<[NativeTunFilterRange]>,
    pub exclude_mptcp: bool,
}

impl NativeTunFilterPlan {
    #[must_use]
    pub fn is_empty_for_tier4(&self) -> bool {
        self.include_interfaces.is_empty()
            && self.exclude_interfaces.is_empty()
            && self.include_uids.is_empty()
            && self.exclude_uids.is_empty()
            && self.include_android_users.is_empty()
            && self.include_packages.is_empty()
            && self.exclude_packages.is_empty()
            && self.include_mac_addresses.is_empty()
            && self.exclude_mac_addresses.is_empty()
            && self.exclude_src_ports.is_empty()
            && self.exclude_dst_ports.is_empty()
            && !self.exclude_mptcp
    }

    #[must_use]
    pub fn excludes_dst_port(&self, port: u16) -> bool {
        let p = u32::from(port);
        self.exclude_dst_ports.iter().any(|r| r.contains(p))
    }
}

/// Validated `tun.settings.autoRedirect` configuration (Linux nftables/iptables).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeTunAutoRedirectPlan {
    pub enabled: bool,
    pub input_mark: u32,
    pub output_mark: u32,
    pub reset_mark: u32,
    pub nf_queue: u32,
    pub fallback_rule_index: u32,
}

impl Default for NativeTunAutoRedirectPlan {
    fn default() -> Self {
        Self {
            enabled: false,
            input_mark: 8227,
            output_mark: 8228,
            reset_mark: 8229,
            nf_queue: 100,
            fallback_rule_index: 32768,
        }
    }
}

/// Protocol/scope token inside `tun.settings.platform.windows.wfpBlockLeak`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WfpBlockLeakProtocol {
    All,
    AllExceptLan,
    Dns,
    WinDnsClient,
    MisconfigTun,
    Icmp,
    Tcp,
    Udp,
    TcpAndUdp,
}

/// Parsed WFP leak-blocking rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeWfpBlockLeakRule {
    pub cidr: Option<IpPrefix>,
    pub protocol: WfpBlockLeakProtocol,
    pub port_range: Option<(u16, u16)>,
}

/// Validated `tun.settings.platform.darwin` options.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeTunDarwinPlan {
    pub recv_msg_x: bool,
    pub send_msg_x: bool,
    pub packet_information: Option<bool>,
}

/// FreeBSD escape FIB population policy (`mirror` vs `readOnly`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeTunFreeBsdEscapeMode {
    #[default]
    Mirror,
    ReadOnly,
}

/// Validated `tun.settings.platform.freebsd` options.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeTunFreeBsdPlan {
    pub escape_routing_table: u32,
    pub escape_mode: NativeTunFreeBsdEscapeMode,
}

impl Default for NativeTunFreeBsdPlan {
    fn default() -> Self {
        Self {
            escape_routing_table: 1,
            escape_mode: NativeTunFreeBsdEscapeMode::Mirror,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TunPlanFlags(u8);

impl TunPlanFlags {
    const EXTERNAL_DEVICE: u8 = 1 << 0;
    const MTU_EXPLICIT: u8 = 1 << 1;
    const TCP_ENABLED: u8 = 1 << 2;
    const UDP_ENABLED: u8 = 1 << 3;
    const UDP_NAT_UNLIMITED: u8 = 1 << 4;

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    const fn set(&mut self, bit: u8, enabled: bool) {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TunDeviceOrigin {
    Managed,
    External,
    FileDescriptor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TunL4Mask {
    tcp: bool,
    udp: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TunModeContext {
    platform: TunHostPlatform,
    device: TunDeviceOrigin,
    auto_route: bool,
    auto_detect_interface: bool,
    l4: TunL4Mask,
}

impl TunModeContext {
    const fn is_external(self) -> bool {
        matches!(self.device, TunDeviceOrigin::External)
    }

    const fn has_fd(self) -> bool {
        matches!(self.device, TunDeviceOrigin::FileDescriptor)
    }

    const fn is_managed_auto_route(self) -> bool {
        matches!(self.device, TunDeviceOrigin::Managed) && self.auto_route
    }
}

/// Validated Native JSON `tun` inbound plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTunPlan {
    tag: String,
    name: Option<Box<str>>,
    policy: Option<Box<str>>,
    host_platform: TunHostPlatform,
    interface_name: Option<String>,
    file_descriptor: Option<u32>,
    netns: Option<String>,
    ipv4_addresses: Box<[(Ipv4Addr, u8)]>,
    ipv6_addresses: Box<[(Ipv6Addr, u8)]>,
    mtu: u16,
    stack: NativeTunStack,
    flags: TunPlanFlags,
    icmp: NativeTunIcmpPlan,
    udp_timeout_secs: Option<u64>,
    udp_nat: Option<NativeTunUdpNatPlan>,
    route: NativeTunRoutePlan,
    dns_mode: NativeTunDnsMode,
    dns: NativeTunDnsPlan,
    published_dns_ips: Box<[IpAddr]>,
    virtual_dns_ips: Box<[IpAddr]>,
    external_dns_ips: Box<[IpAddr]>,
    filter: NativeTunFilterPlan,
    auto_redirect: NativeTunAutoRedirectPlan,
    platform_http_proxy: Option<NativeSystemProxyPlan>,
    platform_http_proxy_bypass_domains: Option<Box<[String]>>,
    platform_http_proxy_match_domains: Option<Box<[String]>>,
    wfp_block_leak: Box<[NativeWfpBlockLeakRule]>,
    darwin: Option<NativeTunDarwinPlan>,
    freebsd: Option<NativeTunFreeBsdPlan>,
    detour_tag: Option<Box<str>>,
    detour_path: Option<Box<str>>,
    detour: Option<InboundDetourPlan>,
}

impl NativeTunPlan {
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    #[must_use]
    pub fn policy(&self) -> Option<&str> {
        self.policy.as_deref()
    }

    #[must_use]
    pub const fn host_platform(&self) -> TunHostPlatform {
        self.host_platform
    }

    #[must_use]
    pub fn ipv4_addresses(&self) -> &[(Ipv4Addr, u8)] {
        &self.ipv4_addresses
    }

    #[must_use]
    pub fn ipv6_addresses(&self) -> &[(Ipv6Addr, u8)] {
        &self.ipv6_addresses
    }

    #[must_use]
    pub fn interface_name(&self) -> Option<&str> {
        self.interface_name.as_deref()
    }

    /// Returns the unit to request when opening a managed Darwin utun device.
    /// Host-provided packet channels and FDs have separate naming contracts.
    ///
    /// # Errors
    /// Returns a diagnostic for non-canonical names or units beyond XNU's signed short limit.
    pub fn darwin_managed_unit(&self) -> Result<Option<u16>, &'static str> {
        if self.file_descriptor().is_some() || self.is_ios_embedded_packet_flow() {
            return Ok(None);
        }
        let Some(name) = self.interface_name() else {
            return Ok(None);
        };
        // The DNS overlay and interface binding compare the configured spelling directly.
        let digits = name.strip_prefix("utun")
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .filter(|s| !s.starts_with('0') || *s == "0")
            .ok_or("Darwin TUN interfaceName must be canonical utun<N>")?;
        digits.parse::<u16>().ok()
            .filter(|unit| i16::try_from(*unit).is_ok())
            .map(Some)
            .ok_or("Darwin TUN interfaceName unit must be in 0..=32767")
    }

    /// Returns whether this plan requests a Linux name template, or `None` if invalid.
    #[must_use]
    pub fn linux_tun_name_template(&self) -> Option<bool> {
        // Linux dev_valid_name() uses byte-level whitespace rules.
        const INVALID: &[u8] = b"\0/: \t\n\x0b\x0c\r\xa0";
        let Some(name) = self.interface_name() else {
            return Some(false);
        };
        let template = name
            .split_once('%')
            .filter(|_| !self.external_device() && self.file_descriptor().is_none());
        (!name.is_empty()
            && name.len() <= 15
            && !matches!(name, "." | "..")
            && !name.as_bytes().iter().any(|b| INVALID.contains(b))
            && template.is_none_or(|(_, tail)| tail.starts_with('d') && !tail.contains('%')))
        .then_some(template.is_some() && self.host_platform() == TunHostPlatform::Linux)
    }

    #[must_use]
    pub const fn external_device(&self) -> bool {
        self.flags.has(TunPlanFlags::EXTERNAL_DEVICE)
    }

    #[must_use]
    pub const fn file_descriptor(&self) -> Option<u32> {
        self.file_descriptor
    }

    #[must_use]
    pub fn netns(&self) -> Option<&str> {
        self.netns.as_deref()
    }

    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    #[must_use]
    pub const fn mtu_explicit(&self) -> bool {
        self.flags.has(TunPlanFlags::MTU_EXPLICIT)
    }

    #[must_use]
    pub const fn stack(&self) -> NativeTunStack {
        self.stack
    }

    #[must_use]
    pub const fn dns(&self) -> &NativeTunDnsPlan {
        &self.dns
    }

    #[must_use]
    pub const fn dns_mode(&self) -> NativeTunDnsMode {
        self.dns_mode
    }

    #[must_use]
    pub fn published_dns_ips(&self) -> &[IpAddr] {
        &self.published_dns_ips
    }

    #[must_use]
    pub fn virtual_dns_ips(&self) -> &[IpAddr] {
        &self.virtual_dns_ips
    }

    #[must_use]
    pub fn external_dns_ips(&self) -> &[IpAddr] {
        &self.external_dns_ips
    }

    #[must_use]
    pub const fn tcp_enabled(&self) -> bool {
        self.flags.has(TunPlanFlags::TCP_ENABLED)
    }

    #[must_use]
    pub const fn udp_enabled(&self) -> bool {
        self.flags.has(TunPlanFlags::UDP_ENABLED)
    }

    #[must_use]
    pub const fn icmp(&self) -> NativeTunIcmpPlan {
        self.icmp
    }

    #[must_use]
    pub const fn udp_timeout_secs(&self) -> Option<u64> {
        self.udp_timeout_secs
    }

    #[must_use]
    pub const fn udp_nat(&self) -> Option<&NativeTunUdpNatPlan> {
        self.udp_nat.as_ref()
    }

    #[must_use]
    pub const fn udp_nat_max_sessions_unlimited(&self) -> bool {
        self.flags.has(TunPlanFlags::UDP_NAT_UNLIMITED)
    }

    #[must_use]
    pub const fn route(&self) -> &NativeTunRoutePlan {
        &self.route
    }

    #[must_use]
    pub const fn filter(&self) -> &NativeTunFilterPlan {
        &self.filter
    }

    #[must_use]
    pub const fn auto_redirect(&self) -> &NativeTunAutoRedirectPlan {
        &self.auto_redirect
    }

    #[must_use]
    pub const fn platform_http_proxy(&self) -> Option<&NativeSystemProxyPlan> {
        self.platform_http_proxy.as_ref()
    }

    #[must_use]
    pub const fn platform_http_proxy_enabled(&self) -> bool {
        self.platform_http_proxy.is_some()
    }

    #[must_use]
    pub fn platform_http_proxy_bypass_domains(&self) -> Option<&[String]> {
        self.platform_http_proxy_bypass_domains.as_deref()
    }

    #[must_use]
    pub fn platform_http_proxy_match_domains(&self) -> Option<&[String]> {
        self.platform_http_proxy_match_domains.as_deref()
    }

    #[must_use]
    pub fn wfp_block_leak(&self) -> &[NativeWfpBlockLeakRule] {
        &self.wfp_block_leak
    }

    #[must_use]
    pub const fn darwin(&self) -> Option<&NativeTunDarwinPlan> {
        self.darwin.as_ref()
    }

    #[must_use]
    pub const fn freebsd(&self) -> Option<&NativeTunFreeBsdPlan> {
        self.freebsd.as_ref()
    }

    #[must_use]
    pub fn detour_tag(&self) -> Option<&str> {
        self.detour_tag.as_deref()
    }

    #[must_use]
    pub fn detour_path(&self) -> Option<&str> {
        self.detour_path.as_deref()
    }

    #[must_use]
    pub const fn detour(&self) -> Option<&InboundDetourPlan> {
        self.detour.as_ref()
    }

    pub(crate) fn set_detour(&mut self, detour: Option<InboundDetourPlan>) {
        self.detour = detour;
    }

    /// Returns `true` when this TUN uses the iOS embedded FFI `PacketFlow` path
    /// on iOS without `externalDevice`, `fileDescriptor`, or `autoRoute`.
    #[must_use]
    pub const fn is_ios_embedded_packet_flow(&self) -> bool {
        matches!(self.host_platform, TunHostPlatform::Ios)
            && !self.external_device()
            && self.file_descriptor.is_none()
            && !self.route.auto_route
    }

    /// Checks whether this TUN plan is valid for an embedded iOS `NEPacketTunnelFlow`
    /// (`PacketFlow`) channel where prefixes come from either config or FFI handoff.
    ///
    /// # Errors
    /// Returns a static diagnostic reason when the configuration violates iOS `PacketFlow` rules.
    pub fn validate_ios_packet_flow(&self) -> Result<(), &'static str> {
        if !self.is_ios_embedded_packet_flow() {
            return Err("iOS PacketFlow channel requires iOS platform, no externalDevice, no fileDescriptor, and route.autoRoute false");
        }
        let total_prefixes = self.ipv4_addresses.len() + self.ipv6_addresses.len();
        if total_prefixes > 8 {
            return Err("iOS PacketFlow channel supports at most 8 interface prefixes");
        }
        if !self.ipv6_addresses.is_empty() && self.mtu < 1280 {
            return Err("iOS PacketFlow channel requires mtu >= 1280 when IPv6 is enabled");
        }
        if !self.wfp_block_leak.is_empty() {
            return Err("iOS PacketFlow channel rejects platform.windows.wfpBlockLeak");
        }
        Ok(())
    }

    /// Checks whether this TUN plan is valid for an embedded host-supplied packet
    /// channel (such as FFI `PacketChannel` with single/multi-CIDR prefix and host-owned routes).
    ///
    /// # Errors
    /// Returns a static diagnostic reason when the configuration requires OS TUN management.
    pub fn validate_embedded_packet_channel(&self) -> Result<(), &'static str> {
        if self.external_device() {
            return Err("embedded packet channel rejects externalDevice");
        }
        if self.file_descriptor.is_some() {
            return Err("embedded packet channel rejects fileDescriptor");
        }
        let total_prefixes = self.ipv4_addresses.len() + self.ipv6_addresses.len();
        if !(1..=8).contains(&total_prefixes) {
            return Err(
                "embedded packet channel requires between 1 and 8 total interface prefixes",
            );
        }
        if !self.ipv6_addresses.is_empty() && self.mtu < 1280 {
            return Err("embedded packet channel requires mtu >= 1280 when IPv6 is enabled");
        }
        if self.route.auto_route {
            return Err("embedded packet channel requires route.autoRoute false");
        }
        if !matches!(
            self.dns_mode,
            NativeTunDnsMode::Disabled | NativeTunDnsMode::HijackOnly
        ) {
            return Err("embedded packet channel supports dns.mode disabled or hijackOnly");
        }
        if !self.wfp_block_leak.is_empty() {
            return Err("embedded packet channel rejects platform.windows.wfpBlockLeak");
        }
        Ok(())
    }
}

pub(super) struct TunIdentity {
    pub(super) tag: String,
    pub(super) name: Option<Box<str>>,
    pub(super) policy: Option<Box<str>>,
}

#[allow(
    clippy::too_many_lines,
    reason = "single-pass validation keeps TUN sub-objects and cross-field platform contracts adjacent"
)]
pub(super) fn parse(
    object: &mut JsonObject,
    identity: TunIdentity,
    platform: TunHostPlatform,
    default_udp_nat: Option<(NativeTunUdpNatPlan, bool)>,
    rule_sets: &mut RuleSets,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTunPlan, ConfigError> {
    let TunIdentity { tag, name, policy } = identity;
    let detour_path = object.field_path("detour");
    let detour_tag = optional_string(object, "detour")?
        .map(|s| {
            if s.is_empty() {
                return Err(invalid(&detour_path, "inbound detour cannot be empty"));
            }
            Ok(s.into_boxed_str())
        })
        .transpose()?;
    let detour_path_box = detour_tag
        .as_ref()
        .map(|_| detour_path.into_boxed_str());
    let mut settings = take_object(object, "settings")?
        .unwrap_or_else(|| empty_object(object.field_path("settings")));

    let ifname_path = settings.field_path("interfaceName");
    let interface_name = optional_string(&mut settings, "interfaceName")?;
    if interface_name.as_deref().is_some_and(str::is_empty) {
        return Err(invalid(&ifname_path, "tun interfaceName cannot be empty"));
    }

    let ext_path = settings.field_path("externalDevice");
    let external_device = optional_bool(&mut settings, "externalDevice")?.unwrap_or(false);
    if external_device && !platform.supports_external_device() {
        return Err(invalid(
            &ext_path,
            "externalDevice is supported only on Linux and FreeBSD",
        ));
    }
    if external_device && interface_name.is_none() {
        return Err(invalid(
            &ifname_path,
            "externalDevice requires non-empty interfaceName",
        ));
    }

    let fd_path = settings.field_path("fileDescriptor");
    let file_descriptor = settings
        .take_exact("fileDescriptor")
        .map(|v| {
            let n = integer(&fd_path, &v)?;
            u32::try_from(n)
                .map_err(|_| invalid(&fd_path, "fileDescriptor must be a non-negative integer"))
        })
        .transpose()?;
    if file_descriptor.is_some() && platform == TunHostPlatform::Windows {
        return Err(invalid(
            &fd_path,
            "fileDescriptor is not supported on Windows",
        ));
    }
    if external_device && file_descriptor.is_some() {
        return Err(invalid(
            &fd_path,
            "fileDescriptor and externalDevice are mutually exclusive",
        ));
    }

    let netns_path = settings.field_path("netns");
    let netns = optional_string(&mut settings, "netns")?;
    if let Some(ref ns) = netns {
        if ns.is_empty() {
            return Err(invalid(&netns_path, "tun netns cannot be empty"));
        }
        if platform != TunHostPlatform::Linux {
            return Err(invalid(&netns_path, "tun netns is supported only on Linux"));
        }
        if file_descriptor.is_some() {
            return Err(invalid(
                &netns_path,
                "tun netns and fileDescriptor are mutually exclusive",
            ));
        }
    }

    let address_path = settings.field_path("address");
    let (ipv4_addresses, ipv6_addresses) = parse_addresses(&mut settings, &address_path)?;

    let mtu_path = settings.field_path("mtu");
    let explicit_mtu = settings
        .take_exact("mtu")
        .map(|value| integer(&mtu_path, &value))
        .transpose()?;
    let mtu_explicit = explicit_mtu.is_some();
    let mtu = explicit_mtu.unwrap_or(1500);
    let mtu = u16::try_from(mtu)
        .ok()
        .filter(|value| *value >= 576)
        .ok_or_else(|| invalid(&mtu_path, "TUN MTU must be in 576..=65535"))?;
    if !ipv6_addresses.is_empty() && mtu < 1280 {
        return Err(invalid(
            &mtu_path,
            "TUN MTU with IPv6 address must be in 1280..=65535",
        ));
    }

    let stack = parse_stack(&mut settings)?;

    let tcp_enabled = optional_bool(&mut settings, "tcpEnabled")?.unwrap_or(true);
    let udp_enabled = optional_bool(&mut settings, "udpEnabled")?.unwrap_or(true);
    let icmp = parse_icmp(take_object(&mut settings, "icmp")?, warnings)?;
    if !tcp_enabled && !udp_enabled && !icmp.forwarding {
        return Err(invalid(
            settings.field_path("tcpEnabled"),
            "enable tcpEnabled, udpEnabled, or icmp.forwarding on TUN",
        ));
    }

    let udp_timeout_path = settings.field_path("udpTimeoutSecs");
    let udp_timeout_secs = settings
        .take_exact("udpTimeoutSecs")
        .map(|v| integer(&udp_timeout_path, &v))
        .transpose()?;
    let udp_nat_path = settings.field_path("udpNat");
    let (explicit_udp_nat, explicit_udp_nat_unlimited) =
        parse_udp_nat_detailed(take_object(&mut settings, "udpNat")?)?;
    let (udp_nat, udp_nat_max_sessions_unlimited) = if !udp_enabled {
        if explicit_udp_nat.is_some() {
            warnings.push(ConfigWarning {
                path: udp_nat_path,
                message: "TUN settings.udpNat is ignored when udpEnabled is false".into(),
            });
        }
        (None, false)
    } else if let Some(plan) = explicit_udp_nat {
        (Some(plan), explicit_udp_nat_unlimited)
    } else if let Some((default_plan, default_unlimited)) = default_udp_nat {
        (Some(default_plan), default_unlimited)
    } else {
        (None, false)
    };

    let route = parse_route(
        take_object(&mut settings, "route")?,
        platform,
        external_device,
        file_descriptor.is_some(),
        netns.is_some(),
        rule_sets,
    )?;

    let is_ios_embedded_packet_flow = platform == TunHostPlatform::Ios
        && !external_device
        && file_descriptor.is_none()
        && !route.auto_route;
    if !external_device
        && file_descriptor.is_none()
        && !is_ios_embedded_packet_flow
        && ipv4_addresses.is_empty()
        && ipv6_addresses.is_empty()
    {
        return Err(invalid(
            &address_path,
            "self-built TUN requires non-empty tun.settings.address CIDR array",
        ));
    }

    let auto_redirect = parse_auto_redirect(
        take_object(&mut settings, "autoRedirect")?,
        platform,
        route.auto_route,
    )?;

    let device_origin = if external_device {
        TunDeviceOrigin::External
    } else if file_descriptor.is_some() {
        TunDeviceOrigin::FileDescriptor
    } else {
        TunDeviceOrigin::Managed
    };
    let mode_ctx = TunModeContext {
        platform,
        device: device_origin,
        auto_route: route.auto_route,
        auto_detect_interface: route.auto_detect_interface,
        l4: TunL4Mask {
            tcp: tcp_enabled,
            udp: udp_enabled,
        },
    };

    let filter = parse_filter(
        take_object(&mut settings, "filter")?,
        mode_ctx,
        auto_redirect.enabled,
    )?;

    let dns_obj = take_object(&mut settings, "dns")?;
    let (dns_mode, dns, published_dns_ips, virtual_dns_ips, external_dns_ips) = parse_dns(
        dns_obj,
        mode_ctx,
        (&ipv4_addresses, &ipv6_addresses),
        &route,
        &filter,
        warnings,
    )?;

    let (
        platform_http_proxy,
        platform_http_proxy_bypass_domains,
        platform_http_proxy_match_domains,
        wfp_block_leak,
        darwin,
        freebsd,
    ) = parse_platform(
        take_object(&mut settings, "platform")?,
        &tag,
        mode_ctx,
        dns_mode,
        &published_dns_ips,
        warnings,
    )?;

    let mut flags = TunPlanFlags::default();
    flags.set(TunPlanFlags::EXTERNAL_DEVICE, external_device);
    flags.set(TunPlanFlags::MTU_EXPLICIT, mtu_explicit);
    flags.set(TunPlanFlags::TCP_ENABLED, tcp_enabled);
    flags.set(TunPlanFlags::UDP_ENABLED, udp_enabled);
    flags.set(TunPlanFlags::UDP_NAT_UNLIMITED, udp_nat_max_sessions_unlimited);

    settings.finish()?;
    Ok(NativeTunPlan {
        tag,
        name,
        policy,
        host_platform: platform,
        interface_name,
        file_descriptor,
        netns,
        ipv4_addresses,
        ipv6_addresses,
        mtu,
        stack,
        flags,
        icmp,
        udp_timeout_secs,
        udp_nat,
        route,
        dns_mode,
        dns,
        published_dns_ips,
        virtual_dns_ips,
        external_dns_ips,
        filter,
        auto_redirect,
        platform_http_proxy,
        platform_http_proxy_bypass_domains,
        platform_http_proxy_match_domains,
        wfp_block_leak,
        darwin,
        freebsd,
        detour_tag,
        detour_path: detour_path_box,
        detour: None,
    })
}

#[allow(clippy::type_complexity, reason = "returns validated IPv4 and IPv6 interface prefix tuples")]
fn parse_addresses(
    settings: &mut JsonObject,
    address_path: &str,
) -> Result<(Box<[(Ipv4Addr, u8)]>, Box<[(Ipv6Addr, u8)]>), ConfigError> {
    let Some(raw) = settings.take_exact("address") else {
        return Ok((Box::new([]), Box::new([])));
    };
    let items = nonempty_array(raw, address_path)?;
    let mut seen_text = HashSet::with_capacity(items.len());
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        let entry_path = format!("{address_path}[{index}]");
        let text = string(item, &entry_path)?;
        let (ip_str, mask_str) = text
            .split_once('/')
            .ok_or_else(|| invalid(&entry_path, "TUN address entry must be IP/prefix CIDR"))?;
        let ip = ip_str
            .parse::<IpAddr>()
            .map_err(|_| invalid(&entry_path, "invalid IP address in TUN address"))?;
        match ip {
            IpAddr::V4(addr) => {
                let plen = mask_str
                    .parse::<u8>()
                    .ok()
                    .filter(|p| *p <= 32)
                    .ok_or_else(|| invalid(&entry_path, "invalid IPv4 prefix length"))?;
                if addr.is_unspecified()
                    || addr.is_multicast()
                    || addr.is_broadcast()
                    || addr.is_loopback()
                {
                    return Err(invalid(&entry_path, "TUN IPv4 address must be unicast"));
                }
                if !seen_text.insert(IpAddr::V4(addr)) {
                    return Err(invalid(&entry_path, "duplicate TUN interface IP"));
                }
                v4.push((addr, plen));
            }
            IpAddr::V6(addr) => {
                if addr.to_ipv4_mapped().is_some() {
                    return Err(invalid(
                        &entry_path,
                        "IPv4-mapped IPv6 address is disallowed in TUN address",
                    ));
                }
                let plen = mask_str
                    .parse::<u8>()
                    .ok()
                    .filter(|p| *p <= 128)
                    .ok_or_else(|| invalid(&entry_path, "invalid IPv6 prefix length"))?;
                if addr.is_unspecified() || addr.is_multicast() || addr.is_loopback() {
                    return Err(invalid(&entry_path, "TUN IPv6 address must be unicast"));
                }
                if !seen_text.insert(IpAddr::V6(addr)) {
                    return Err(invalid(&entry_path, "duplicate TUN interface IP"));
                }
                v6.push((addr, plen));
            }
        }
    }
    Ok((v4.into_boxed_slice(), v6.into_boxed_slice()))
}

fn parse_icmp(
    icmp: Option<JsonObject>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTunIcmpPlan, ConfigError> {
    let Some(mut icmp) = icmp else {
        return Ok(NativeTunIcmpPlan::default());
    };
    let forwarding = optional_bool(&mut icmp, "forwarding")?.unwrap_or(true);
    let timeout_path = icmp.field_path("timeoutSecs");
    let raw_timeout = icmp.take_exact("timeoutSecs");
    let timeout_secs = if let Some(v) = raw_timeout {
        let parsed = integer(&timeout_path, &v)?;
        if parsed == 0 {
            return Err(invalid(&timeout_path, "icmp.timeoutSecs must be positive"));
        }
        if !forwarding {
            warnings.push(ConfigWarning {
                path: timeout_path,
                message: "icmp.timeoutSecs is ignored while icmp.forwarding is false".into(),
            });
        }
        parsed
    } else {
        30
    };
    icmp.finish()?;
    Ok(NativeTunIcmpPlan {
        forwarding,
        timeout_secs,
    })
}

pub(super) fn parse_udp_nat(
    udp_nat: Option<JsonObject>,
) -> Result<Option<NativeTunUdpNatPlan>, ConfigError> {
    Ok(parse_udp_nat_detailed(udp_nat)?.0)
}

pub(super) fn parse_udp_nat_detailed(
    udp_nat: Option<JsonObject>,
) -> Result<(Option<NativeTunUdpNatPlan>, bool), ConfigError> {
    let Some(mut nat) = udp_nat else {
        return Ok((None, false));
    };
    let mapping = parse_nat_policy(&mut nat, "mapping")?;
    let filtering = parse_nat_policy(&mut nat, "filtering")?;
    let max_path = nat.field_path("maxSessions");
    let mut explicit_unlimited = false;
    let max_sessions = if let Some(v) = nat.take_exact("maxSessions") {
        let n = integer(&max_path, &v)?;
        if n == 0 {
            explicit_unlimited = true;
            None
        } else {
            Some(
                usize::try_from(n)
                    .map_err(|_| invalid(&max_path, "udpNat.maxSessions overflow"))?,
            )
        }
    } else {
        None
    };
    nat.finish()?;
    Ok((
        Some(NativeTunUdpNatPlan {
            mapping,
            filtering,
            max_sessions,
        }),
        explicit_unlimited,
    ))
}

/// Resolves `settings.udpNat` on UDP-NAT-capable inbounds with `general.defaults.inbound.udpNat`
/// whole-object inheritance, `{}` reset, Iron Law 4 skip when inactive, and explicit-inactive warning.
pub(super) fn parse_inbound_udp_nat(
    settings: &mut JsonObject,
    udp_active: bool,
    inactive_reason: &'static str,
    default_udp_nat: Option<NativeTunUdpNatPlan>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTunUdpNatPlan, ConfigError> {
    let udp_nat_path = settings.field_path("udpNat");
    let explicit = parse_udp_nat(take_object(settings, "udpNat")?)?;
    match (udp_active, explicit) {
        (true, Some(plan)) => Ok(plan),
        (true, None) => Ok(default_udp_nat.unwrap_or_default()),
        (false, Some(_)) => {
            warnings.push(ConfigWarning {
                path: udp_nat_path,
                message: inactive_reason.into(),
            });
            Ok(NativeTunUdpNatPlan::default())
        }
        (false, None) => Ok(NativeTunUdpNatPlan::default()),
    }
}

/// Parses a partial route/setOptions/bypass `udpNat` override (`{ mapping?, filtering? }`).
pub(super) fn parse_route_udp_nat(
    action: &mut JsonObject,
) -> Result<Option<weneed_routing_core::UdpNatOverride>, ConfigError> {
    let Some(mut nat) = take_object(action, "udpNat")? else {
        return Ok(None);
    };
    let nat_path = nat.path().to_owned();
    if nat.take_exact("maxSessions").is_some() {
        return Err(invalid(
            nat.field_path("maxSessions"),
            "route udpNat override cannot specify maxSessions",
        ));
    }
    let mapping = parse_optional_nat_policy(&mut nat, "mapping")?;
    let filtering = parse_optional_nat_policy(&mut nat, "filtering")?;
    nat.finish()?;
    let parsed = weneed_routing_core::UdpNatOverride { mapping, filtering };
    if parsed.is_empty() {
        return Err(invalid(
            nat_path,
            "route udpNat override requires at least one of mapping or filtering",
        ));
    }
    Ok(Some(parsed))
}

/// Parses forward proxy outbound `settings.udpAssociationMode`.
pub(super) fn parse_udp_association_mode(
    settings: &mut JsonObject,
    udp_relay: bool,
    extra_disallow_reason: Option<&'static str>,
    is_reverse_bound: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<UdpAssociationMode, ConfigError> {
    parse_udp_association_mode_with_reverse_warning(
        settings,
        udp_relay,
        extra_disallow_reason,
        is_reverse_bound
            .then_some("udpAssociationMode is ignored on vless outbounds bound by vlessReverse"),
        warnings,
    )
}

/// Parses forward proxy outbound `settings.udpAssociationMode` with an explicit
/// protocol-specific reverse-bound warning message when applicable.
pub(super) fn parse_udp_association_mode_with_reverse_warning(
    settings: &mut JsonObject,
    udp_relay: bool,
    extra_disallow_reason: Option<&'static str>,
    reverse_bound_warning: Option<&'static str>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<UdpAssociationMode, ConfigError> {
    let path = settings.field_path("udpAssociationMode");
    let Some(raw) = optional_string(settings, "udpAssociationMode")? else {
        return Ok(UdpAssociationMode::Auto);
    };
    let mode = match raw.as_str() {
        "auto" => UdpAssociationMode::Auto,
        "perDomain" => UdpAssociationMode::PerDomain,
        "perTarget" => UdpAssociationMode::PerTarget,
        _ => {
            return Err(invalid(
                &path,
                "udpAssociationMode must be \"auto\", \"perDomain\", or \"perTarget\"",
            ));
        }
    };
    if let Some(warning_msg) = reverse_bound_warning {
        warnings.push(ConfigWarning {
            path,
            message: warning_msg.into(),
        });
        return Ok(UdpAssociationMode::Auto);
    }
    if let Some(reason) = extra_disallow_reason {
        return Err(invalid(&path, reason));
    }
    if !udp_relay {
        return Err(invalid(&path, "udpAssociationMode requires udpRelay enabled"));
    }
    Ok(mode)
}

fn parse_optional_nat_policy(
    obj: &mut JsonObject,
    field: &str,
) -> Result<Option<NativeTunUdpNatPolicy>, ConfigError> {
    let fp = obj.field_path(field);
    match optional_string(obj, field)?.as_deref() {
        None => Ok(None),
        Some("endpointIndependent") => Ok(Some(NativeTunUdpNatPolicy::EndpointIndependent)),
        Some("addressDependent") => Ok(Some(NativeTunUdpNatPolicy::AddressDependent)),
        Some("addressAndPortDependent") => Ok(Some(NativeTunUdpNatPolicy::AddressAndPortDependent)),
        Some(_) => Err(invalid(fp, "unsupported udpNat policy")),
    }
}

fn parse_nat_policy(obj: &mut JsonObject, field: &str) -> Result<NativeTunUdpNatPolicy, ConfigError> {
    Ok(parse_optional_nat_policy(obj, field)?.unwrap_or_default())
}

fn parse_cidr_list(
    route: &mut JsonObject,
    field: &str,
) -> Result<Box<[IpPrefix]>, ConfigError> {
    let Some(raw) = route.take_exact(field) else {
        return Ok(Box::new([]));
    };
    let path = route.field_path(field);
    array_entries(raw, &path, |val, ep| {
        parse_cidr_string(&string(val, ep)?, ep)
    })
}

pub(super) fn parse_cidr_string(text: &str, path: &str) -> Result<IpPrefix, ConfigError> {
    let (ip_str, mask_str) = text
        .split_once('/')
        .ok_or_else(|| invalid(path, "expected CIDR address/prefix"))?;
    let ip = ip_str
        .parse::<IpAddr>()
        .map_err(|_| invalid(path, "invalid IP in CIDR"))?;
    if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
        return Err(invalid(path, "IPv4-mapped IPv6 CIDR is disallowed"));
    }
    let plen = mask_str
        .parse::<u8>()
        .map_err(|_| invalid(path, "invalid CIDR prefix length"))?;
    IpPrefix::new(ip, plen).map_err(|_| invalid(path, "invalid CIDR prefix length"))
}

#[allow(
    clippy::too_many_lines,
    reason = "TUN route parser validates autoRoute, strictRoute, and platform-specific include/exclude address and rule-set tables"
)]
fn parse_route(
    route_obj: Option<JsonObject>,
    platform: TunHostPlatform,
    external_device: bool,
    has_fd: bool,
    has_netns: bool,
    rule_sets: &mut RuleSets,
) -> Result<NativeTunRoutePlan, ConfigError> {
    let Some(mut route) = route_obj else {
        return Ok(NativeTunRoutePlan::default());
    };
    let auto_path = route.field_path("autoRoute");
    let auto_route = optional_bool(&mut route, "autoRoute")?.unwrap_or(false);
    if auto_route && (external_device || has_fd) {
        return Err(invalid(
            &auto_path,
            "route.autoRoute cannot be enabled with externalDevice or fileDescriptor",
        ));
    }

    let auto_detect_interface =
        optional_bool(&mut route, "autoDetectInterface")?.unwrap_or(auto_route && !has_netns);

    let strict_path = route.field_path("strictRoute");
    let strict_route = optional_bool(&mut route, "strictRoute")?.unwrap_or(false);
    if strict_route {
        if !auto_route {
            return Err(invalid(
                &strict_path,
                "route.strictRoute requires route.autoRoute true",
            ));
        }
        if platform == TunHostPlatform::FreeBsd {
            return Err(invalid(
                &strict_path,
                "route.strictRoute is disallowed on FreeBSD",
            ));
        }
    }

    let include_addresses = parse_cidr_list(&mut route, "includeAddresses")?;
    let exclude_addresses = parse_cidr_list(&mut route, "excludeAddresses")?;

    let mut include_rule_set_sources = Vec::new();
    let include_rule_sets = if let Some(raw) = route.take_exact("includeRuleSets") {
        let p = route.field_path("includeRuleSets");
        array_entries(raw, &p, |val, item_path| {
            let tag = string(val, item_path)?;
            let (source, _) = rule_sets.resolve_tun_route_rule_set(&tag, item_path)?;
            include_rule_set_sources.push(source);
            Ok(tag.into_boxed_str())
        })?
    } else {
        Box::new([])
    };

    let mut exclude_rule_set_sources = Vec::new();
    let mut static_exclude_rule_set_ips = Vec::new();
    let exclude_rule_sets = if let Some(raw) = route.take_exact("excludeRuleSets") {
        let p = route.field_path("excludeRuleSets");
        array_entries(raw, &p, |val, item_path| {
            let tag = string(val, item_path)?;
            let (source, static_set) = rule_sets.resolve_tun_route_rule_set(&tag, item_path)?;
            exclude_rule_set_sources.push(source);
            if let Some(static_set) = static_set {
                static_exclude_rule_set_ips.push(static_set);
            }
            Ok(tag.into_boxed_str())
        })?
    } else {
        Box::new([])
    };

    let loopback_path = route.field_path("loopbackAddresses");
    let loopback_addresses = route
        .take_exact("loopbackAddresses")
        .map(|raw| {
            array_entries(raw, &loopback_path, |val, ep| {
                let s = string(val, ep)?;
                let ip = s
                    .parse::<IpAddr>()
                    .map_err(|_| invalid(ep, "loopbackAddresses requires literal unicast IPs"))?
                    .to_canonical();
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
                {
                    return Err(invalid(ep, "loopbackAddresses entry must be unicast"));
                }
                Ok(ip)
            })
        })
        .transpose()?
        .unwrap_or_else(|| Box::new([]));

    let table_path = route.field_path("tableIndex");
    let table_index = take_nonneg_u32(&mut route, "tableIndex", &table_path)?.unwrap_or(0);
    if table_index != 0 && (!auto_route || platform != TunHostPlatform::Linux) {
        return Err(invalid(
            &table_path,
            "non-zero route.tableIndex requires Linux host with route.autoRoute true",
        ));
    }

    let rule_path = route.field_path("ruleIndex");
    let rule_index = take_nonneg_u32(&mut route, "ruleIndex", &rule_path)?.unwrap_or(0);
    if rule_index != 0 && (!auto_route || platform != TunHostPlatform::Linux) {
        return Err(invalid(
            &rule_path,
            "non-zero route.ruleIndex requires Linux host with route.autoRoute true",
        ));
    }

    route.finish()?;
    Ok(NativeTunRoutePlan {
        auto_route,
        auto_detect_interface,
        strict_route,
        include_addresses,
        exclude_addresses,
        include_rule_sets,
        exclude_rule_sets,
        include_rule_set_sources: include_rule_set_sources.into_boxed_slice(),
        exclude_rule_set_sources: exclude_rule_set_sources.into_boxed_slice(),
        loopback_addresses,
        table_index,
        rule_index,
        static_exclude_rule_set_ips: static_exclude_rule_set_ips.into_boxed_slice(),
    })
}

fn take_nonneg_u32(
    obj: &mut JsonObject,
    field: &str,
    path: &str,
) -> Result<Option<u32>, ConfigError> {
    obj.take_exact(field)
        .map(|val| {
            let n = integer(path, &val)?;
            u32::try_from(n).map_err(|_| invalid(path, "expected non-negative 32-bit integer"))
        })
        .transpose()
}

fn parse_positive_u32(obj: &mut JsonObject, field: &str, default: u32) -> Result<u32, ConfigError> {
    let path = obj.field_path(field);
    match obj.take_exact(field) {
        None => Ok(default),
        Some(val) => {
            let n = integer(&path, &val)?;
            if n == 0 {
                return Err(invalid(&path, "expected a positive integer"));
            }
            u32::try_from(n).map_err(|_| invalid(&path, "expected a positive 32-bit integer"))
        }
    }
}

fn parse_auto_redirect(
    auto_obj: Option<JsonObject>,
    platform: TunHostPlatform,
    auto_route: bool,
) -> Result<NativeTunAutoRedirectPlan, ConfigError> {
    let Some(mut obj) = auto_obj else {
        return Ok(NativeTunAutoRedirectPlan::default());
    };
    let enabled_path = obj.field_path("enabled");
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    if enabled {
        if platform != TunHostPlatform::Linux {
            return Err(invalid(
                &enabled_path,
                "tun.settings.autoRedirect is supported only on Linux",
            ));
        }
        if !auto_route {
            return Err(invalid(
                &enabled_path,
                "tun.settings.autoRedirect requires route.autoRoute true",
            ));
        }
    }
    let input_mark = parse_positive_u32(&mut obj, "inputMark", 8227)?;
    let output_mark = parse_positive_u32(&mut obj, "outputMark", 8228)?;
    let reset_mark = parse_positive_u32(&mut obj, "resetMark", 8229)?;
    if input_mark == output_mark || input_mark == reset_mark || output_mark == reset_mark {
        return Err(invalid(
            obj.field_path("outputMark"),
            "autoRedirect inputMark, outputMark, and resetMark must be pairwise distinct",
        ));
    }
    let nf_path = obj.field_path("nfQueue");
    let nf_queue = take_nonneg_u32(&mut obj, "nfQueue", &nf_path)?.unwrap_or(100);
    let fallback_rule_index = parse_positive_u32(&mut obj, "fallbackRuleIndex", 32768)?;
    obj.finish()?;
    Ok(NativeTunAutoRedirectPlan {
        enabled,
        input_mark,
        output_mark,
        reset_mark,
        nf_queue,
        fallback_rule_index,
    })
}

#[cfg(test)]
mod group_tests;
#[cfg(test)]
mod routing_tests;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::parse_native_config_json_for_platform;

    #[test]
    fn managed_utun_names_match_kernel_spelling_and_exempt_supplied_devices() {
        let raw = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun", "protocol": "tun", "settings": {
                "address": ["172.19.0.1/30"], "dns": {"mode": "disabled"},
                "route": {"autoRoute": false}
            }}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json_for_platform(&raw.to_string(), None, TunHostPlatform::MacOs)
            .expect("Darwin system TUN plan");
        let mut tun = plan.tun().expect("native TUN").clone();
        assert_eq!(tun.darwin_managed_unit(), Ok(None));
        for unit in [0, 1, 10, 32767] {
            tun.interface_name = Some(format!("utun{unit}"));
            assert_eq!(tun.darwin_managed_unit(), Ok(Some(unit)));
        }
        for name in [
            "tun1", "utun", "UTUN1", "utun00", "utun010", "utun+10", "utun-1", "utun1 ",
            "utun\u{ff11}", "utun32768", "utun4294967295", "utun4294967296",
        ] {
            tun.interface_name = Some(name.to_owned());
            assert!(tun.darwin_managed_unit().is_err(), "{name:?}");
        }
        tun.interface_name = Some("host-channel".to_owned());
        tun.file_descriptor = Some(3);
        assert_eq!(tun.darwin_managed_unit(), Ok(None));
        tun.file_descriptor = None;
        tun.host_platform = TunHostPlatform::Ios;
        assert!(tun.is_ios_embedded_packet_flow());
        assert_eq!(tun.darwin_managed_unit(), Ok(None));
    }

    #[test]
    fn linux_tun_name_templates_follow_kernel_byte_rules() {
        let raw = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun", "protocol": "tun", "settings": {
                "address": ["172.19.0.1/30"],
                "dns": {"mode": "disabled"},
                "route": {"autoRoute": false}
            }}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan =
            parse_native_config_json_for_platform(&raw.to_string(), None, TunHostPlatform::Linux)
                .expect("valid Linux TUN config");
        let mut tun = plan.tun().expect("tun plan").clone();
        assert_eq!(tun.linux_tun_name_template(), Some(false));
        for name in [
            "", ".", "..", "a\0b", "office tunnel", "tun/0", "tun:0", "tun\t0",
            "tun\n0", "tun\x0b0", "tun\x0c0", "tun\r0", "tun\u{4f60}", "1234567890123456",
        ] {
            tun.interface_name = Some(name.to_owned());
            assert_eq!(tun.linux_tun_name_template(), None, "{name:?}");
        }
        for name in [
            "office-tunnel", "office_tunnel", "tuné", "123456789012345", "tun%d", "tun%dtail",
        ] {
            tun.interface_name = Some(name.to_owned());
            assert_eq!(
                tun.linux_tun_name_template(),
                Some(name.contains('%')),
                "{name:?}"
            );
        }
        for name in ["tun%", "tun%s", "tun%02d", "tun%%", "tun%d%d", "tun%d"] {
            tun.interface_name = Some(name.to_owned());
            tun.flags.set(TunPlanFlags::EXTERNAL_DEVICE, false);
            assert_eq!(
                tun.linux_tun_name_template(),
                (name == "tun%d").then_some(true),
                "{name:?}"
            );
            tun.flags.set(TunPlanFlags::EXTERNAL_DEVICE, true);
            assert_eq!(tun.linux_tun_name_template(), Some(false), "{name:?}");
        }
        tun.flags.set(TunPlanFlags::EXTERNAL_DEVICE, false);
        tun.file_descriptor = Some(3);
        assert_eq!(tun.linux_tun_name_template(), Some(false));
        tun.file_descriptor = None;
        tun.host_platform = TunHostPlatform::FreeBsd;
        assert_eq!(tun.linux_tun_name_template(), Some(false));
    }

    #[test]
    fn tun_allows_zero_udp_timeout_zero_max_sessions_multi_cidr_and_match_domains() {
        let raw = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-gap",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/30", "172.19.1.1/30", "fd00:19::1/126", "fd00:20::1/126"],
                    "udpTimeoutSecs": 0,
                    "udpNat": {
                        "mapping": "endpointIndependent",
                        "filtering": "endpointIndependent",
                        "maxSessions": 0
                    },
                    "route": {"autoRoute": false},
                    "platform": {
                        "httpProxy": {
                            "enabled": true,
                            "address": "127.0.0.1",
                            "port": 18080,
                            "bypassDomains": ["localhost"],
                            "matchDomains": ["corp.internal", ".example.org"]
                        }
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan =
            parse_native_config_json_for_platform(&raw.to_string(), None, TunHostPlatform::Windows)
                .expect("tun multi-cidr + 0 timeouts + matchDomains should parse");
        let tun = plan.tun().expect("tun plan");
        assert_eq!(tun.udp_timeout_secs(), Some(0));
        let nat = tun.udp_nat().expect("udpNat");
        assert_eq!(nat.max_sessions, None);
        assert!(tun.udp_nat_max_sessions_unlimited());
        assert_eq!(tun.ipv4_addresses().len(), 2);
        assert_eq!(tun.ipv6_addresses().len(), 2);
        assert_eq!(
            tun.platform_http_proxy_bypass_domains(),
            Some(&["localhost".to_owned()][..])
        );
        assert_eq!(
            tun.platform_http_proxy_match_domains(),
            Some(&["corp.internal".to_owned(), ".example.org".to_owned()][..])
        );
        tun.validate_embedded_packet_channel()
            .expect("multi-cidr embedded packet channel <= 8 must succeed");
    }

    #[test]
    fn ios_embedded_packet_flow_permits_omitted_address_and_mobile_managed_dns() {
        let ios_omitted = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-ios",
                "protocol": "tun",
                "settings": {
                    "route": {"autoRoute": false},
                    "dns": {"mode": "native", "addresses": ["172.25.0.2"]}
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let ios_plan = parse_native_config_json_for_platform(
            &ios_omitted.to_string(),
            None,
            TunHostPlatform::Ios,
        )
        .expect("iOS embedded PacketFlow should allow omitted address with explicit DNS");
        let tun = ios_plan.tun().expect("tun plan");
        assert!(tun.is_ios_embedded_packet_flow());
        assert_eq!(tun.dns_mode(), NativeTunDnsMode::Native);
        assert_eq!(tun.ipv4_addresses(), &[]);
        assert_eq!(tun.ipv6_addresses(), &[]);
        tun.validate_ios_packet_flow()
            .expect("valid iOS PacketFlow contract");

        // Same config on Linux or Android without fileDescriptor/autoRoute must still be rejected.
        for platform in [TunHostPlatform::Linux, TunHostPlatform::Android] {
            assert!(
                parse_native_config_json_for_platform(&ios_omitted.to_string(), None, platform)
                    .is_err(),
                "non-iOS host without address/fd/autoRoute must still reject"
            );
        }

        // iOS embedded PacketFlow still rejects native DNS when BOTH address and dns.addresses are omitted.
        let both_omitted = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-ios-missing",
                "protocol": "tun",
                "settings": {
                    "route": {"autoRoute": false},
                    "dns": {"mode": "native"}
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(
            parse_native_config_json_for_platform(
                &both_omitted.to_string(),
                None,
                TunHostPlatform::Ios
            )
            .is_err(),
            "native DNS without both address and dns.addresses must still error"
        );
    }
}
