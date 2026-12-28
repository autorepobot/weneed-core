// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use weneed_routing_core::{
    DnsResolverId, DomainName, IpPrefix, NetworkSelectionPlan, NetworkSelectionStrategy,
    TcpFragmentMode, TcpFragmentPlan, TlsSpoofPlan, UdpNoisePlan,
};

use super::{
    NativeDnsIpStrategy, NativeDnsServer, NativeLocalDnsDialPlan, find_resolver, parse_ip_strategy,
    qname,
};
use crate::handler::{DirectDialSources, OutboundDialOptions};
use crate::json::JsonObject;
use crate::native::api::canonical_unix_socket_key;
use crate::native::connection_policy::{sha256_bytes, take_positive_timeout};
use crate::native::dns_inbound::{NativeDnsInboundPlan, NativeDnsInboundTransport};
use crate::native::rules::{
    parse_network_selection, parse_tcp_fragment, parse_tls_spoof, parse_udp_noise,
};
use crate::native::sni_router::{SniPattern, SniRouterTarget};
use crate::native::tun::{NativeTunDnsMode, NativeTunDnsPlan, NativeTunPlan, TunHostPlatform, parse_cidr_string};
use crate::native::{integer, invalid, optional_bool, optional_string, required_string, take_object};
use crate::{
    AddressPlan, ConfigError, ConfigWarning, InboundHandlerPlan, InboundListenPlan,
    InboundProtocolPlan, RawTlsClientPlan,
};

/// Dynamic local source IP selection policy for remote DNS resolvers (`dial.bindSourceMode`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativeBindSourceMode {
    #[default]
    None,
    InboundLocal,
    InboundClient,
}

impl NativeBindSourceMode {
    #[must_use]
    pub fn as_opt_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::InboundLocal => Some("inboundLocal"),
            Self::InboundClient => Some("inboundClient"),
        }
    }
}

/// Expected OS peer credential policy for local Unix-socket recursive DNS resolvers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTrustedPeerPlan {
    pub expected_uid: Option<u32>,
    pub expected_gid: Option<u32>,
    pub policy_digest: [u8; 32],
}

impl NativeTrustedPeerPlan {
    #[must_use]
    pub const fn as_tuple(&self) -> (Option<u32>, Option<u32>, [u8; 32]) {
        (self.expected_uid, self.expected_gid, self.policy_digest)
    }
}

/// Optional settings and physical dial configuration for `type: "system"` resolvers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeSystemDnsPlan {
    pub native_cache_secs: u64,
    pub neighbor_domain: Option<Box<str>>,
    pub dial: NativeLocalDnsDialPlan,
}

/// Socket-level boolean options for remote DNS dialing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsDialSocketFlags {
    pub bind_address_no_port: bool,
    pub reuse_addr: bool,
    pub udp_fragment: bool,
}

impl Default for DnsDialSocketFlags {
    fn default() -> Self {
        Self {
            bind_address_no_port: true,
            reuse_addr: false,
            udp_fragment: true,
        }
    }
}

/// TCP-specific boolean options for remote DNS dialing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DnsDialTcpFlags {
    pub fast_open: bool,
    pub multi_path: bool,
}

/// Complete remote DNS dial configuration parsed from `dns.resolvers[].dial`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeRemoteDnsDialPlan {
    pub outbound: OutboundDialOptions,
    pub domain_resolver: Option<DnsResolverId>,
    pub bind_v4: Option<IpPrefix>,
    pub bind_v6: Option<IpPrefix>,
    pub bind_source_mode: NativeBindSourceMode,
    pub socket: DnsDialSocketFlags,
    pub connect_timeout_secs: Option<u64>,
    pub tcp: DnsDialTcpFlags,
    pub tcp_keep_alive: Option<(bool, u64, u64)>,
    pub tcp_congestion: Option<Box<str>>,
    pub tcp_user_timeout_ms: u64,
    pub tcp_window_clamp: u64,
    pub tcp_max_seg: u64,
    pub rx_buffer_bytes: u64,
    pub tx_buffer_bytes: u64,
    pub ip_strategy: Option<NativeDnsIpStrategy>,
    pub happy_eyeballs: Option<(bool, u64, usize, usize)>,
    pub network_selection: Option<NetworkSelectionPlan>,
    pub tcp_fragment: Option<TcpFragmentPlan>,
    pub udp_noise: Option<UdpNoisePlan>,
    pub tls_spoof: Option<TlsSpoofPlan>,
}

impl NativeRemoteDnsDialPlan {
    #[must_use]
    pub fn fixed_dial_sources(&self) -> DirectDialSources {
        let ipv4 = self.bind_v4.and_then(|prefix| match prefix.network() {
            IpAddr::V4(v4) if prefix.prefix_len() == 32 => Some(v4),
            _ => None,
        });
        let ipv6 = self.bind_v6.and_then(|prefix| match prefix.network() {
            IpAddr::V6(v6) if prefix.prefix_len() == 128 => Some(v6),
            _ => None,
        });
        DirectDialSources { ipv4, ipv6 }
    }
}

/// Snapshot of active TUN network boundaries captured during `validate_tun_overlap`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTunDnsOverlayEntry {
    pub tag: Box<str>,
    pub netns: Option<Box<str>>,
    pub interface_name: Option<Box<str>>,
    pub is_darwin_utun: bool,
    pub dns_mode: NativeTunDnsMode,
    pub output_mark: u32,
    pub ipv4_addresses: Box<[(Ipv4Addr, u8)]>,
    pub ipv6_addresses: Box<[(Ipv6Addr, u8)]>,
    pub published_dns_ips: Box<[IpAddr]>,
    pub virtual_dns_ips: Box<[IpAddr]>,
    pub external_dns_ips: Box<[IpAddr]>,
}

/// Parse `settings.neighborDomain` into a canonical lowercase suffix without leading/trailing dots.
pub(super) fn parse_neighbor_domain(
    raw: &str,
    path: &str,
) -> Result<Box<str>, ConfigError> {
    let trimmed = raw.trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
        || trimmed.contains('*')
        || trimmed.parse::<IpAddr>().is_ok()
    {
        return Err(invalid(
            path,
            "system settings.neighborDomain must be a valid non-empty domain suffix",
        ));
    }
    let normalized = qname(trimmed, path)?;
    if DomainName::from_hostname(&normalized).is_err() {
        return Err(invalid(
            path,
            "system settings.neighborDomain must be a valid domain suffix",
        ));
    }
    Ok(normalized.into_boxed_str())
}

#[allow(
    clippy::too_many_lines,
    reason = "validates trustedPeer platform constraints, uid/user and gid/group mutual exclusion, and policy digest"
)]
pub(super) fn parse_trusted_peer(
    mut obj: JsonObject,
    kind: &str,
    unix_path: Option<&str>,
    tun_platform: TunHostPlatform,
) -> Result<NativeTrustedPeerPlan, ConfigError> {
    let base_path = obj.path().to_owned();
    if !matches!(kind, "tcp" | "http") {
        return Err(invalid(
            &base_path,
            "settings.trustedPeer is only supported on tcp and http DNS resolvers",
        ));
    }
    let Some(unix) = unix_path else {
        return Err(invalid(
            &base_path,
            "settings.trustedPeer requires server.unixPath",
        ));
    };
    if unix.starts_with('@') {
        return Err(invalid(
            &base_path,
            "settings.trustedPeer is not supported with abstract Unix sockets",
        ));
    }
    if tun_platform == TunHostPlatform::Windows {
        return Err(invalid(
            &base_path,
            "settings.trustedPeer is not supported on Windows",
        ));
    }

    let uid_path = obj.field_path("uid");
    let raw_uid = match obj.take_exact("uid") {
        Some(val) => {
            let n = integer(&uid_path, &val)?;
            let uid = u32::try_from(n).map_err(|_| {
                invalid(&uid_path, "trustedPeer.uid must fit in platform uid_t (u32)")
            })?;
            Some(uid)
        }
        None => None,
    };
    let user_path = obj.field_path("user");
    let raw_user = optional_string(&mut obj, "user")?;
    if raw_uid.is_some() && raw_user.is_some() {
        return Err(invalid(
            &user_path,
            "trustedPeer.uid and trustedPeer.user are mutually exclusive",
        ));
    }
    let expected_uid = if let Some(user) = &raw_user {
        if user.is_empty() || user.contains(':') || user.contains('\0') {
            return Err(invalid(&user_path, "trustedPeer.user must be a valid username"));
        }
        Some(resolve_unix_user(user, &user_path)?)
    } else {
        raw_uid
    };

    let gid_path = obj.field_path("gid");
    let parsed_group_id = match obj.take_exact("gid") {
        Some(val) => {
            let n = integer(&gid_path, &val)?;
            let gid = u32::try_from(n).map_err(|_| {
                invalid(&gid_path, "trustedPeer.gid must fit in platform gid_t (u32)")
            })?;
            Some(gid)
        }
        None => None,
    };
    let group_path = obj.field_path("group");
    let raw_group = optional_string(&mut obj, "group")?;
    if parsed_group_id.is_some() && raw_group.is_some() {
        return Err(invalid(
            &group_path,
            "trustedPeer.gid and trustedPeer.group are mutually exclusive",
        ));
    }
    let resolved_group_id = if let Some(group) = &raw_group {
        if group.is_empty() || group.contains(':') || group.contains('\0') {
            return Err(invalid(
                &group_path,
                "trustedPeer.group must be a valid group name",
            ));
        }
        Some(resolve_unix_group(group, &group_path)?)
    } else {
        parsed_group_id
    };

    obj.finish()?;
    if expected_uid.is_none() && resolved_group_id.is_none() {
        return Err(invalid(
            &base_path,
            "settings.trustedPeer cannot be an empty object; specify uid/user and/or gid/group",
        ));
    }

    let mut digest_input = Vec::from(b"trusted-peer-policy-v1\0" as &[u8]);
    match expected_uid {
        Some(uid) => {
            digest_input.push(1);
            digest_input.extend_from_slice(&uid.to_le_bytes());
        }
        None => digest_input.push(0),
    }
    match resolved_group_id {
        Some(gid) => {
            digest_input.push(1);
            digest_input.extend_from_slice(&gid.to_le_bytes());
        }
        None => digest_input.push(0),
    }
    let policy_digest = sha256_bytes(&digest_input);

    Ok(NativeTrustedPeerPlan {
        expected_uid,
        expected_gid: resolved_group_id,
        policy_digest,
    })
}

fn resolve_unix_user(user: &str, path: &str) -> Result<u32, ConfigError> {
    let content = std::fs::read_to_string("/etc/passwd")
        .map_err(|_| invalid(path, "cannot read /etc/passwd to resolve trustedPeer.user"))?;
    parse_passwd_uid(&content, user)
        .ok_or_else(|| invalid(path, "trustedPeer.user does not exist on this system"))
}

fn resolve_unix_group(group: &str, path: &str) -> Result<u32, ConfigError> {
    let content = std::fs::read_to_string("/etc/group")
        .map_err(|_| invalid(path, "cannot read /etc/group to resolve trustedPeer.group"))?;
    parse_group_gid(&content, group)
        .ok_or_else(|| invalid(path, "trustedPeer.group does not exist on this system"))
}

pub(super) fn parse_passwd_uid(passwd_contents: &str, username: &str) -> Option<u32> {
    for line in passwd_contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let uid_str = fields.next()?;
        if name == username {
            return uid_str.parse::<u32>().ok();
        }
    }
    None
}

pub(super) fn parse_group_gid(group_contents: &str, groupname: &str) -> Option<u32> {
    for line in group_contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let gid_str = fields.next()?;
        if name == groupname {
            return gid_str.parse::<u32>().ok();
        }
    }
    None
}

pub(super) struct ParsedRemoteServer {
    pub address: AddressPlan,
    pub port: u16,
    pub unix_path: Option<Box<str>>,
}

pub(super) fn parse_remote_dns_server(
    mut server: JsonObject,
    kind: &str,
    tun_platform: TunHostPlatform,
) -> Result<ParsedRemoteServer, ConfigError> {
    if server.get_exact("discovery").is_some() {
        return Err(invalid(
            server.field_path("discovery"),
            "DNS server does not support server.discovery in v1.0",
        ));
    }
    let default_port = match kind {
        "tls" | "quic" => 853,
        "http" => 80,
        "https" | "h3" => 443,
        _ => 53,
    };

    if server.get_exact("unixPath").is_some() {
        let unix_path_field = server.field_path("unixPath");
        if server.get_exact("address").is_some() || server.get_exact("port").is_some() {
            return Err(invalid(
                unix_path_field,
                "DNS server.unixPath cannot be combined with address or port",
            ));
        }
        if !matches!(kind, "tcp" | "tls" | "http" | "https") {
            return Err(invalid(
                unix_path_field,
                "DNS server.unixPath is only supported for tcp, tls, http, and https resolvers",
            ));
        }
        if tun_platform == TunHostPlatform::Windows {
            return Err(invalid(
                unix_path_field,
                "DNS server.unixPath is only supported on Unix platforms",
            ));
        }
        let unix = required_string(&mut server, "unixPath")?;
        if unix.contains('\0') {
            return Err(invalid(
                unix_path_field,
                "DNS server.unixPath must not contain NUL bytes",
            ));
        }
        if unix.starts_with('@')
            && !matches!(
                tun_platform,
                TunHostPlatform::Linux | TunHostPlatform::Android
            )
        {
            return Err(invalid(
                unix_path_field,
                "abstract Unix socket addresses (@/@@) are only supported on Linux and Android",
            ));
        }
        server.finish()?;
        return Ok(ParsedRemoteServer {
            address: AddressPlan::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: default_port,
            unix_path: Some(unix.into_boxed_str()),
        });
    }

    let address_path = server.field_path("address");
    let address = match super::super::rules::host(&required_string(&mut server, "address")?, &address_path)? {
        weneed_routing_core::Host::Ip(ip) => AddressPlan::Ip(ip.to_canonical()),
        weneed_routing_core::Host::Domain(domain) => AddressPlan::Domain(domain.as_str().to_owned()),
    };
    let port = server
        .take_exact("port")
        .map(|value| crate::native::rules::port(&value, &server.field_path("port")))
        .transpose()?
        .unwrap_or(default_port);
    server.finish()?;
    Ok(ParsedRemoteServer {
        address,
        port,
        unix_path: None,
    })
}

pub(in crate::native) fn parse_bind_prefix(
    raw: &str,
    expect_v4: bool,
    path: &str,
) -> Result<IpPrefix, ConfigError> {
    if raw.contains('/') {
        let prefix = parse_cidr_string(raw, path)?;
        return match (expect_v4, prefix.network()) {
            (true, IpAddr::V4(_)) | (false, IpAddr::V6(_)) => Ok(prefix),
            _ => Err(invalid(
                path,
                if expect_v4 {
                    "bindAddress4 must be an IPv4 address or CIDR"
                } else {
                    "bindAddress6 must be an IPv6 address or CIDR"
                },
            )),
        };
    }
    let ip: IpAddr = raw.parse().map_err(|_| {
        invalid(
            path,
            if expect_v4 {
                "expected literal IPv4 address or CIDR"
            } else {
                "expected literal IPv6 address or CIDR"
            },
        )
    })?;
    match (expect_v4, ip) {
        (true, IpAddr::V4(v4)) => IpPrefix::new(IpAddr::V4(v4), 32)
            .map_err(|_| invalid(path, "invalid IPv4 /32 bind prefix")),
        (false, IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none() => {
            IpPrefix::new(IpAddr::V6(v6), 128)
                .map_err(|_| invalid(path, "invalid IPv6 /128 bind prefix"))
        }
        _ => Err(invalid(
            path,
            if expect_v4 {
                "expected literal IPv4 address or CIDR"
            } else {
                "expected literal non-mapped IPv6 address or CIDR"
            },
        )),
    }
}

pub(in crate::native) fn parse_happy_eyeballs_opt(
    dial: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<(bool, u64, usize, usize)>, ConfigError> {
    let Some(mut he) = take_object(dial, "happyEyeballs")? else {
        return Ok(None);
    };
    let he_path = he.path().to_owned();
    let enabled = optional_bool(&mut he, "enabled")?.unwrap_or(true);
    let delay_p = he.field_path("delayMs");
    let has_delay = he.get_exact("delayMs").is_some();
    let delay_ms = match he.take_exact("delayMs") {
        Some(v) => {
            let n = integer(&delay_p, &v)?;
            if n == 0 {
                return Err(invalid(delay_p, "happyEyeballs.delayMs must be > 0"));
            }
            n
        }
        None => 300,
    };
    let int_p = he.field_path("interleave");
    let has_int = he.get_exact("interleave").is_some();
    let interleave = match he.take_exact("interleave") {
        Some(v) => usize::try_from(integer(&int_p, &v)?)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| invalid(int_p, "happyEyeballs.interleave must be >= 1"))?,
        None => 1,
    };
    let max_p = he.field_path("maxConcurrentTry");
    let has_max = he.get_exact("maxConcurrentTry").is_some();
    let max_try = match he.take_exact("maxConcurrentTry") {
        Some(v) => usize::try_from(integer(&max_p, &v)?)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| invalid(max_p, "happyEyeballs.maxConcurrentTry must be >= 1"))?,
        None => 4,
    };
    he.finish()?;
    if !enabled && (has_delay || has_int || has_max) {
        warnings.push(ConfigWarning {
            path: he_path,
            message: "happyEyeballs parameters are ignored when enabled is false".into(),
        });
    }
    Ok(Some((enabled, delay_ms, interleave, max_try)))
}

pub(in crate::native) fn parse_bind_source_mode_opt(
    dial: &mut JsonObject,
) -> Result<(bool, NativeBindSourceMode), ConfigError> {
    let bsm_path = dial.field_path("bindSourceMode");
    let has_bsm = dial.get_exact("bindSourceMode").is_some();
    let bind_source_mode = match optional_string(dial, "bindSourceMode")? {
        None => NativeBindSourceMode::None,
        Some(raw) => match raw.as_str() {
            "none" => NativeBindSourceMode::None,
            "inboundLocal" => NativeBindSourceMode::InboundLocal,
            "inboundClient" => NativeBindSourceMode::InboundClient,
            _ => {
                return Err(invalid(
                    &bsm_path,
                    "bindSourceMode must be none, inboundLocal, or inboundClient",
                ));
            }
        },
    };
    Ok((has_bsm, bind_source_mode))
}

pub(in crate::native) fn parse_tcp_keep_alive_opt(
    obj: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<(bool, u64, u64)>, ConfigError> {
    let Some(mut ka) = take_object(obj, "tcpKeepAlive")? else {
        return Ok(None);
    };
    let ka_path = ka.path().to_owned();
    let enabled = optional_bool(&mut ka, "enabled")?.unwrap_or(true);
    let has_idle = ka.get_exact("idleSecs").is_some();
    let idle = take_positive_timeout(&mut ka, "idleSecs")?.unwrap_or(300);
    let has_int = ka.get_exact("intervalSecs").is_some();
    let interval = take_positive_timeout(&mut ka, "intervalSecs")?.unwrap_or(75);
    ka.finish()?;
    if !enabled && (has_idle || has_int) {
        warnings.push(ConfigWarning {
            path: ka_path,
            message: "tcpKeepAlive intervals are ignored when enabled is false".into(),
        });
    }
    Ok(Some((enabled, idle, interval)))
}

/// Explicit field-presence bits controlling how default escape dial fields apply.
#[derive(Clone, Copy, Default)]
pub(in crate::native) struct EscapeDefaultContext(u8);

impl EscapeDefaultContext {
    pub(in crate::native) const EXPLICIT_TABLE: u8 = 1 << 0;
    pub(in crate::native) const EXPLICIT_AUTO_DETECT: u8 = 1 << 1;
    pub(in crate::native) const EXPLICIT_PROTECT: u8 = 1 << 2;
    pub(in crate::native) const EXPLICIT_OVERRIDE_ANDROID_VPN: u8 = 1 << 3;
    pub(in crate::native) const HAS_BIND_IP: u8 = 1 << 4;
    pub(in crate::native) const HAS_NON_DEFAULT_NET_SEL: u8 = 1 << 5;

    pub(in crate::native) const fn with(mut self, bit: u8, enabled: bool) -> Self {
        if enabled {
            self.0 |= bit;
        }
        self
    }

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }
}

pub(in crate::native) fn apply_escape_defaults_to_outbound(
    local: &mut OutboundDialOptions,
    default_escape: &OutboundDialOptions,
    ctx: EscapeDefaultContext,
) {
    if local.detour.is_some() {
        return;
    }
    if !local.explicit_routing_mark {
        local.routing_mark = default_escape.routing_mark;
    }
    if !ctx.has(EscapeDefaultContext::EXPLICIT_PROTECT) {
        local.protect_path.clone_from(&default_escape.protect_path);
    }
    if !ctx.has(EscapeDefaultContext::EXPLICIT_AUTO_DETECT) {
        if local.bind_interface.is_some()
            || ctx.has(EscapeDefaultContext::HAS_BIND_IP)
            || local.netns.is_some()
            || local.routing_table.is_some()
        {
            local.auto_detect_interface = None;
        } else {
            local.auto_detect_interface = default_escape.auto_detect_interface;
        }
    }
    if !ctx.has(EscapeDefaultContext::EXPLICIT_OVERRIDE_ANDROID_VPN) {
        local.override_android_vpn = if local.auto_detect_interface == Some(false) {
            None
        } else {
            default_escape.override_android_vpn
        };
    }
    if !ctx.has(EscapeDefaultContext::EXPLICIT_TABLE) {
        let conflicts = (local.explicit_routing_mark && local.routing_mark > 0)
            || local.bind_interface.is_some()
            || local.netns.is_some()
            || local.auto_detect_interface == Some(true)
            || (ctx.has(EscapeDefaultContext::EXPLICIT_PROTECT) && local.protect_path.is_some())
            || ctx.has(EscapeDefaultContext::HAS_NON_DEFAULT_NET_SEL);
        local.routing_table = if conflicts {
            None
        } else {
            default_escape.routing_table
        };
    }
}

pub(super) fn default_remote_dns_dial(
    unix_path: Option<&str>,
    default_escape: &OutboundDialOptions,
) -> NativeRemoteDnsDialPlan {
    let mut plan = NativeRemoteDnsDialPlan::default();
    if unix_path.is_none() {
        apply_escape_defaults_to_outbound(
            &mut plan.outbound,
            default_escape,
            EscapeDefaultContext::default(),
        );
    }
    plan
}

pub(super) type ParsedRemoteDnsDial =
    (NativeRemoteDnsDialPlan, Option<Box<str>>, Option<String>);

#[allow(
    clippy::too_many_lines,
    reason = "parses and cross-validates all remote DNS dial options and detour/platform interactions"
)]
pub(super) fn parse_remote_dns_dial(
    mut dial: JsonObject,
    kind: &str,
    unix_path: Option<&str>,
    indices: &std::collections::HashMap<String, usize>,
    default_escape: &OutboundDialOptions,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedRemoteDnsDial, ConfigError> {
    let base_path = dial.path().to_owned();
    let dr_path = dial.field_path("domainResolver");
    let domain_resolver = optional_string(&mut dial, "domainResolver")?
        .map(|tag| find_resolver(&tag, &dr_path, indices).map(DnsResolverId::from_index))
        .transpose()?;
    let ip_strategy = parse_ip_strategy(&mut dial)?;
    let connect_timeout_secs = take_positive_timeout(&mut dial, "connectTimeoutSecs")?;

    let happy_eyeballs = parse_happy_eyeballs_opt(&mut dial, warnings)?;

    let bind_v4_path = dial.field_path("bindAddress4");
    let bind_v4 = optional_string(&mut dial, "bindAddress4")?
        .map(|s| parse_bind_prefix(&s, true, &bind_v4_path))
        .transpose()?;
    let bind_v6_path = dial.field_path("bindAddress6");
    let bind_v6 = optional_string(&mut dial, "bindAddress6")?
        .map(|s| parse_bind_prefix(&s, false, &bind_v6_path))
        .transpose()?;

    let bsm_path = dial.field_path("bindSourceMode");
    let (has_bsm, bind_source_mode) = parse_bind_source_mode_opt(&mut dial)?;

    let banp_path = dial.field_path("bindAddressNoPort");
    let explicit_bind_address_no_port = dial.get_exact("bindAddressNoPort").is_some();
    let bind_address_no_port = optional_bool(&mut dial, "bindAddressNoPort")?.unwrap_or(true);
    let has_reuse_addr = dial.get_exact("reuseAddr").is_some();
    let reuse_addr = optional_bool(&mut dial, "reuseAddr")?.unwrap_or(false);

    let udp_frag_path = dial.field_path("udpFragment");
    let explicit_udp_fragment = dial.get_exact("udpFragment").is_some();
    let udp_fragment = optional_bool(&mut dial, "udpFragment")?.unwrap_or(true);
    if explicit_udp_fragment && !udp_fragment && !matches!(tun_platform, TunHostPlatform::Linux | TunHostPlatform::Android) {
        warnings.push(ConfigWarning {
            path: udp_frag_path.clone(),
            message: "udpFragment: false may not be supported on this platform".into(),
        });
    }

    let explicit_tcp_no_delay = dial.get_exact("tcpNoDelay").is_some();
    let tcp_no_delay = optional_bool(&mut dial, "tcpNoDelay")?;
    let tcp_keep_alive = parse_tcp_keep_alive_opt(&mut dial, warnings)?;
    let explicit_tcp_fast_open = dial.get_exact("tcpFastOpen").is_some();
    let tcp_fast_open = optional_bool(&mut dial, "tcpFastOpen")?.unwrap_or(false);
    let explicit_tcp_multi_path = dial.get_exact("tcpMultiPath").is_some();
    let tcp_multi_path = optional_bool(&mut dial, "tcpMultiPath")?.unwrap_or(false);
    let tcp_cong_path = dial.field_path("tcpCongestion");
    let tcp_congestion = optional_string(&mut dial, "tcpCongestion")?
        .map(|s| {
            if s.trim().is_empty() || s.contains('\0') {
                return Err(invalid(&tcp_cong_path, "tcpCongestion cannot be empty"));
            }
            Ok(s.into_boxed_str())
        })
        .transpose()?;
    let tcp_ut_path = dial.field_path("tcpUserTimeoutMs");
    let explicit_tcp_user_timeout = dial.get_exact("tcpUserTimeoutMs").is_some();
    let tcp_user_timeout_ms = match dial.take_exact("tcpUserTimeoutMs") {
        Some(v) => integer(&tcp_ut_path, &v)?,
        None => 0,
    };
    if tcp_user_timeout_ms > 0 && tun_platform != TunHostPlatform::Linux {
        warnings.push(ConfigWarning {
            path: tcp_ut_path,
            message: "tcpUserTimeoutMs > 0 is ignored on non-Linux hosts".into(),
        });
    }
    let wc_path = dial.field_path("tcpWindowClamp");
    let explicit_tcp_window_clamp = dial.get_exact("tcpWindowClamp").is_some();
    let tcp_window_clamp = match dial.take_exact("tcpWindowClamp") {
        Some(v) => integer(&wc_path, &v)?,
        None => 0,
    };
    let mss_path = dial.field_path("tcpMaxSeg");
    let explicit_tcp_max_seg = dial.get_exact("tcpMaxSeg").is_some();
    let tcp_max_seg = match dial.take_exact("tcpMaxSeg") {
        Some(v) => integer(&mss_path, &v)?,
        None => 0,
    };
    let rx_p = dial.field_path("rxBufferBytes");
    let has_rx = dial.get_exact("rxBufferBytes").is_some();
    let rx_buffer_bytes = match dial.take_exact("rxBufferBytes") {
        Some(v) => integer(&rx_p, &v)?,
        None => 0,
    };
    let tx_p = dial.field_path("txBufferBytes");
    let has_tx = dial.get_exact("txBufferBytes").is_some();
    let tx_buffer_bytes = match dial.take_exact("txBufferBytes") {
        Some(v) => integer(&tx_p, &v)?,
        None => 0,
    };

    let net_sel_path = dial.field_path("networkSelection");
    let network_selection = take_object(&mut dial, "networkSelection")?
        .map(|obj| parse_network_selection(obj, warnings))
        .transpose()?;
    let tcp_frag_path = dial.field_path("tcpFragment");
    let tcp_fragment = take_object(&mut dial, "tcpFragment")?
        .map(|obj| parse_tcp_fragment(obj, warnings))
        .transpose()?;
    let udp_noise_path = dial.field_path("udpNoise");
    let udp_noise = take_object(&mut dial, "udpNoise")?
        .map(|obj| parse_udp_noise(obj, warnings))
        .transpose()?;
    let tls_spoof_path = dial.field_path("tlsSpoof");
    let tls_spoof = take_object(&mut dial, "tlsSpoof")?
        .map(|obj| parse_tls_spoof(obj, tun_platform, warnings))
        .transpose()?;

    let explicit_auto_detect = dial.get_exact("autoDetectInterface").is_some();
    let explicit_override_android = dial.get_exact("overrideAndroidVpn").is_some();
    let explicit_routing_table = dial.get_exact("routingTable").is_some();
    let explicit_routing_mark = dial.get_exact("routingMark").is_some();
    let explicit_protect = dial.get_exact("protectPath").is_some();
    let mut outbound = super::super::parse_outbound_dial_raw(&mut dial, tun_platform, warnings)?;
    // Only an omitted resolver option inherits the host's TCP_NODELAY.
    outbound.tcp_no_delay = tcp_no_delay;
    dial.finish()?;

    let detour_tag = outbound.detour.clone();
    let detour_path = outbound.detour_path.clone();

    if outbound.detour.is_some() {
        let has_physical = explicit_auto_detect
            || outbound.bind_interface.is_some()
            || network_selection.is_some()
            || bind_v4.is_some()
            || bind_v6.is_some()
            || has_bsm
            || explicit_bind_address_no_port
            || explicit_routing_mark
            || explicit_routing_table
            || has_reuse_addr
            || outbound.netns.is_some()
            || explicit_protect
            || explicit_udp_fragment
            || explicit_tcp_no_delay
            || tcp_keep_alive.is_some()
            || explicit_tcp_fast_open
            || explicit_tcp_multi_path
            || tcp_congestion.is_some()
            || explicit_tcp_user_timeout
            || explicit_tcp_window_clamp
            || explicit_tcp_max_seg
            || has_rx
            || has_tx
            || tcp_fragment.is_some()
            || udp_noise.is_some()
            || tls_spoof.is_some();
        if has_physical {
            return Err(invalid(
                &base_path,
                "DNS dial.detour cannot be combined with local physical socket parameters",
            ));
        }
    }

    if unix_path.is_some()
        && (explicit_auto_detect
            || outbound.bind_interface.is_some()
            || network_selection.is_some()
            || bind_v4.is_some()
            || bind_v6.is_some()
            || bind_source_mode != NativeBindSourceMode::None
            || outbound.routing_mark > 0
            || explicit_routing_table
            || (explicit_udp_fragment && !udp_fragment)
            || udp_noise.as_ref().is_some_and(|n| n.enabled)
            || tls_spoof.as_ref().is_some_and(|s| s.enabled))
    {
        return Err(invalid(
            &base_path,
            "DNS server.unixPath cannot be combined with IP, interface, routingTable, udpNoise, or tlsSpoof dial options",
        ));
    }

    if outbound.auto_detect_interface == Some(true)
        && (outbound.bind_interface.is_some()
            || outbound.netns.is_some()
            || network_selection
                .as_ref()
                .is_some_and(|ns| ns.strategy != NetworkSelectionStrategy::Default)
            || explicit_routing_table)
    {
        return Err(invalid(
            &base_path,
            "dial.autoDetectInterface cannot be combined with bindInterface, netns, non-default networkSelection, or routingTable",
        ));
    }

    if let Some(ns) = &network_selection {
        if ns.strategy != NetworkSelectionStrategy::Default
            && (outbound.bind_interface.is_some()
                || bind_v4.is_some()
                || bind_v6.is_some()
                || bind_source_mode != NativeBindSourceMode::None
                || outbound.netns.is_some())
        {
            return Err(invalid(
                &net_sel_path,
                "dial.networkSelection strategy hybrid/fallback cannot be combined with bindInterface, bindAddress4/6, bindSourceMode, or netns",
            ));
        }
        if explicit_routing_table && ns.strategy != NetworkSelectionStrategy::Default {
            return Err(invalid(
                &net_sel_path,
                "dial.networkSelection strategy hybrid/fallback cannot be combined with routingTable",
            ));
        }
        if explicit_tcp_fast_open
            && tcp_fast_open
            && matches!(
                ns.strategy,
                NetworkSelectionStrategy::Hybrid | NetworkSelectionStrategy::Fallback
            )
        {
            return Err(invalid(
                &net_sel_path,
                "dial.networkSelection strategy hybrid/fallback cannot be combined with explicit tcpFastOpen: true",
            ));
        }
    }

    if bind_source_mode != NativeBindSourceMode::None
        && (bind_v4.is_some() || bind_v6.is_some())
    {
        return Err(invalid(
            &bsm_path,
            "dial.bindSourceMode cannot be combined with bindAddress4/bindAddress6",
        ));
    }

    let is_pure_udp = matches!(kind, "udp" | "quic" | "h3");
    if is_pure_udp {
        if tls_spoof.as_ref().is_some_and(|s| s.enabled) {
            return Err(invalid(
                &tls_spoof_path,
                "pure UDP DNS resolvers do not support dial.tlsSpoof",
            ));
        }
        if explicit_tcp_no_delay
            || tcp_keep_alive.is_some()
            || (explicit_tcp_fast_open && tcp_fast_open)
            || (explicit_tcp_multi_path && tcp_multi_path)
            || tcp_congestion.is_some()
            || (explicit_tcp_user_timeout && tcp_user_timeout_ms > 0)
            || (explicit_tcp_window_clamp && tcp_window_clamp > 0)
            || (explicit_tcp_max_seg && tcp_max_seg > 0)
            || tcp_fragment.as_ref().is_some_and(|f| f.enabled)
        {
            warnings.push(ConfigWarning {
                path: base_path.clone(),
                message: if kind == "udp" {
                    "TCP-specific dial options do not affect UDP datagrams but may apply to TCP fallback after a truncated DNS response"
                } else {
                    "TCP-specific dial options on pure UDP DNS resolver are ignored"
                }
                .into(),
            });
        }
    } else {
        if matches!(kind, "tcp" | "http") {
            if let Some(frag) = &tcp_fragment
                && frag.enabled
                && !matches!(frag.mode, TcpFragmentMode::TcpSegment { .. })
            {
                return Err(invalid(
                    &tcp_frag_path,
                    "plaintext TCP/HTTP DNS resolver only supports tcpFragment mode \"tcpSegment\"",
                ));
            }
            if tls_spoof.as_ref().is_some_and(|s| s.enabled) {
                return Err(invalid(
                    &tls_spoof_path,
                    "plaintext TCP/HTTP DNS resolver does not support dial.tlsSpoof",
                ));
            }
        }
        if (explicit_udp_fragment && !udp_fragment) || udp_noise.as_ref().is_some_and(|n| n.enabled)
        {
            let warn_path = if udp_noise.as_ref().is_some_and(|n| n.enabled) {
                udp_noise_path
            } else {
                udp_frag_path
            };
            warnings.push(ConfigWarning {
                path: warn_path,
                message: "UDP-specific dial options on TCP-based DNS resolver are ignored"
                    .into(),
            });
        }
    }

    if explicit_bind_address_no_port
        && bind_address_no_port
        && (tun_platform != TunHostPlatform::Linux
            || is_pure_udp
            || (bind_v4.is_none()
                && bind_v6.is_none()
                && bind_source_mode == NativeBindSourceMode::None))
    {
        warnings.push(ConfigWarning {
            path: banp_path,
            message: "dial.bindAddressNoPort: true requires Linux, TCP, and a configured source bind; ignored".into(),
        });
    }

    if reuse_addr
        && !matches!(
            tun_platform,
            TunHostPlatform::Linux
                | TunHostPlatform::MacOs
                | TunHostPlatform::Ios
                | TunHostPlatform::FreeBsd
                | TunHostPlatform::Android
                | TunHostPlatform::Windows
        )
    {
        warnings.push(ConfigWarning {
            path: base_path,
            message: "reuseAddr may not be supported on this platform".into(),
        });
    }

    if unix_path.is_none() {
        let has_non_default_net_sel = network_selection
            .as_ref()
            .is_some_and(|ns| ns.strategy != NetworkSelectionStrategy::Default);
        let ctx = EscapeDefaultContext::default()
            .with(EscapeDefaultContext::EXPLICIT_TABLE, explicit_routing_table)
            .with(EscapeDefaultContext::EXPLICIT_AUTO_DETECT, explicit_auto_detect)
            .with(EscapeDefaultContext::EXPLICIT_PROTECT, explicit_protect)
            .with(
                EscapeDefaultContext::EXPLICIT_OVERRIDE_ANDROID_VPN,
                explicit_override_android,
            )
            .with(
                EscapeDefaultContext::HAS_BIND_IP,
                bind_v4.is_some() || bind_v6.is_some(),
            )
            .with(
                EscapeDefaultContext::HAS_NON_DEFAULT_NET_SEL,
                has_non_default_net_sel,
            );
        apply_escape_defaults_to_outbound(&mut outbound, default_escape, ctx);
    }

    Ok((
        NativeRemoteDnsDialPlan {
            outbound,
            domain_resolver,
            bind_v4,
            bind_v6,
            bind_source_mode,
            socket: DnsDialSocketFlags {
                bind_address_no_port,
                reuse_addr,
                udp_fragment,
            },
            connect_timeout_secs,
            tcp: DnsDialTcpFlags {
                fast_open: tcp_fast_open,
                multi_path: tcp_multi_path,
            },
            tcp_keep_alive,
            tcp_congestion,
            tcp_user_timeout_ms,
            tcp_window_clamp,
            tcp_max_seg,
            rx_buffer_bytes,
            tx_buffer_bytes,
            ip_strategy,
            happy_eyeballs,
            network_selection,
            tcp_fragment,
            udp_noise,
            tls_spoof,
        },
        detour_tag,
        detour_path,
    ))
}

pub(super) fn validate_tls_spoof_for_encrypted_dns(
    server: &NativeDnsServer,
    tls: &RawTlsClientPlan,
    path: &str,
) -> Result<(), ConfigError> {
    let Some(spoof) = &server.dial.tls_spoof else {
        return Ok(());
    };
    if !spoof.enabled {
        return Ok(());
    }
    if tls.ech().is_some() {
        return Err(invalid(
            path,
            "dial.tlsSpoof cannot be combined with tls.ech",
        ));
    }
    let effective_sni = tls.server_name();
    if effective_sni.is_empty() || effective_sni.parse::<IpAddr>().is_ok() {
        return Err(invalid(
            path,
            "dial.tlsSpoof requires a valid domain SNI on encrypted DNS resolver",
        ));
    }
    if let Some(decoy) = spoof.server_name.as_deref()
        && decoy.eq_ignore_ascii_case(effective_sni)
    {
        return Err(invalid(
            path,
            "dial.tlsSpoof.serverName must differ from the effective TLS serverName",
        ));
    }
    Ok(())
}

/// Scoped physical endpoint for a local DNS ingress entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::native) enum LocalDnsIngressEndpoint {
    Ip {
        address: SocketAddr,
        dual_stack: bool,
        netns: Option<Box<str>>,
    },
    Unix {
        canonical_key: Box<[u8]>,
        is_abstract: bool,
        netns: Option<Box<str>>,
    },
}

/// Protocol and `DoH` path discriminator for a local DNS ingress entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::native) enum LocalDnsIngressProtocol {
    PlainUdp,
    PlainTcp,
    PlainBoth,
    Dot,
    Doh { path: Box<str>, tls: bool },
    Doq,
    Doh3 { path: Box<str> },
    HijackTcp,
    HijackUdp,
}

/// Optional `sniRouter` SNI discrimination filter for a local DNS ingress entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::native) enum LocalDnsSniFilter {
    Any,
    Matches(Box<[SniPattern]>),
    DefaultExcluding(Box<[SniPattern]>),
}

/// Structured local DNS ingress descriptor used for static self-loop checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::native) struct LocalDnsIngressEntry {
    pub(in crate::native) endpoint: LocalDnsIngressEndpoint,
    pub(in crate::native) protocol: LocalDnsIngressProtocol,
    pub(in crate::native) sni_filter: LocalDnsSniFilter,
}

fn ingress_protocol_matches(
    protocol: &LocalDnsIngressProtocol,
    kind_name: &str,
    doh_path: Option<&str>,
) -> bool {
    match protocol {
        LocalDnsIngressProtocol::PlainUdp => kind_name == "udp",
        LocalDnsIngressProtocol::PlainTcp => kind_name == "tcp",
        LocalDnsIngressProtocol::PlainBoth => matches!(kind_name, "udp" | "tcp"),
        LocalDnsIngressProtocol::Dot => kind_name == "tls",
        LocalDnsIngressProtocol::Doh { path, tls } => {
            let expected_kind = if *tls { "https" } else { "http" };
            kind_name == expected_kind && doh_path.unwrap_or("/dns-query") == path.as_ref()
        }
        LocalDnsIngressProtocol::Doq => kind_name == "quic",
        LocalDnsIngressProtocol::Doh3 { path } => {
            kind_name == "h3" && doh_path.unwrap_or("/dns-query") == path.as_ref()
        }
        LocalDnsIngressProtocol::HijackTcp => matches!(kind_name, "tcp" | "tls" | "http" | "https"),
        LocalDnsIngressProtocol::HijackUdp => matches!(kind_name, "udp" | "quic" | "h3"),
    }
}

fn ingress_sni_matches(filter: &LocalDnsSniFilter, tls_sni: Option<&str>) -> bool {
    let normalized_sni = tls_sni
        .map(|s| s.trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    match filter {
        LocalDnsSniFilter::Any => true,
        LocalDnsSniFilter::Matches(patterns) => normalized_sni
            .as_deref()
            .is_some_and(|sni| patterns.iter().any(|p| p.specificity(sni).is_some())),
        LocalDnsSniFilter::DefaultExcluding(excluded) => normalized_sni
            .as_deref()
            .is_none_or(|sni| !excluded.iter().any(|p| p.specificity(sni).is_some())),
    }
}

fn dns_inbound_stream_protocol(transport: &NativeDnsInboundTransport) -> Option<LocalDnsIngressProtocol> {
    match transport {
        NativeDnsInboundTransport::Plain => Some(LocalDnsIngressProtocol::PlainTcp),
        NativeDnsInboundTransport::Dot(_) => Some(LocalDnsIngressProtocol::Dot),
        NativeDnsInboundTransport::Doh(doh) => Some(LocalDnsIngressProtocol::Doh {
            path: doh.path().into(),
            tls: doh.tls().is_some(),
        }),
        NativeDnsInboundTransport::Doq(_) | NativeDnsInboundTransport::Doh3(_) => None,
    }
}

fn push_inbound_tcp_and_unix_entries(
    out: &mut Vec<LocalDnsIngressEntry>,
    inbound: &InboundHandlerPlan,
    protocol: &LocalDnsIngressProtocol,
    sni_filter: &LocalDnsSniFilter,
) {
    let primary_opts = inbound.socket_options();
    if inbound.has_listener() && !inbound.primary_is_udp_only() {
        let ip = match inbound.listen() {
            InboundListenPlan::Ip(ip) => *ip,
            InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
            InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        for range in inbound.ports() {
            for port in range.from()..=range.to() {
                out.push(LocalDnsIngressEntry {
                    endpoint: LocalDnsIngressEndpoint::Ip {
                        address: SocketAddr::new(ip, port),
                        dual_stack: primary_opts.dual_stack.unwrap_or(false),
                        netns: primary_opts.netns.clone(),
                    },
                    protocol: protocol.clone(),
                    sni_filter: sni_filter.clone(),
                });
            }
        }
    }
    for sock in inbound.additional_tcp_listeners() {
        out.push(LocalDnsIngressEntry {
            endpoint: LocalDnsIngressEndpoint::Ip {
                address: sock.address,
                dual_stack: sock.options.dual_stack.unwrap_or(false),
                netns: sock.options.netns.clone(),
            },
            protocol: protocol.clone(),
            sni_filter: sni_filter.clone(),
        });
    }
    for unix in inbound.unix_listeners() {
        out.push(LocalDnsIngressEntry {
            endpoint: LocalDnsIngressEndpoint::Unix {
                canonical_key: canonical_unix_socket_key(unix.path(), unix.is_abstract)
                    .into_boxed_slice(),
                is_abstract: unix.is_abstract,
                netns: unix.options.netns.clone(),
            },
            protocol: protocol.clone(),
            sni_filter: sni_filter.clone(),
        });
    }
}

/// Collects structured local DNS ingress entries across DNS inbounds (TCP/UDP/Unix), TUN DNS
/// overlays, `sniRouter -> dns` / `sniRouter -> hijackDns` chains, and `hijackDns`-capable
/// `direct`/`redirect`/`tproxy` inbounds.
#[allow(
    clippy::too_many_lines,
    reason = "collects all four local DNS ingress classes (DNS inbounds, TUN overlays, sniRouter chains, hijackDns inbounds) in one pass"
)]
pub(in crate::native) fn collect_structured_local_dns_ingress(
    dns_inbounds: &[NativeDnsInboundPlan],
    inbounds: &[InboundHandlerPlan],
    tuns: &[NativeTunPlan],
    routing_hijacks_dns: bool,
) -> Box<[LocalDnsIngressEntry]> {
    let mut entries = Vec::new();

    // 1. Direct protocol: "dns" inbounds (TCP, UDP, and Unix listeners).
    for dns_in in dns_inbounds {
        let tcp_proto = dns_inbound_stream_protocol(dns_in.transport());
        let udp_proto = match dns_in.transport() {
            NativeDnsInboundTransport::Plain => Some(LocalDnsIngressProtocol::PlainUdp),
            NativeDnsInboundTransport::Doq(_) => Some(LocalDnsIngressProtocol::Doq),
            NativeDnsInboundTransport::Doh3(doh) => Some(LocalDnsIngressProtocol::Doh3 {
                path: doh.path().into(),
            }),
            NativeDnsInboundTransport::Dot(_) | NativeDnsInboundTransport::Doh(_) => None,
        };
        if let Some(proto) = &tcp_proto {
            for sock in dns_in.tcp() {
                entries.push(LocalDnsIngressEntry {
                    endpoint: LocalDnsIngressEndpoint::Ip {
                        address: sock.address,
                        dual_stack: sock.options.dual_stack.unwrap_or(false),
                        netns: sock.options.netns.clone(),
                    },
                    protocol: proto.clone(),
                    sni_filter: LocalDnsSniFilter::Any,
                });
            }
            for unix in dns_in.unix_listeners() {
                entries.push(LocalDnsIngressEntry {
                    endpoint: LocalDnsIngressEndpoint::Unix {
                        canonical_key: canonical_unix_socket_key(unix.path(), unix.is_abstract)
                            .into_boxed_slice(),
                        is_abstract: unix.is_abstract,
                        netns: unix.options.netns.clone(),
                    },
                    protocol: proto.clone(),
                    sni_filter: LocalDnsSniFilter::Any,
                });
            }
        }
        if let Some(proto) = &udp_proto {
            for sock in dns_in.udp() {
                entries.push(LocalDnsIngressEntry {
                    endpoint: LocalDnsIngressEndpoint::Ip {
                        address: sock.address,
                        dual_stack: sock.options.dual_stack.unwrap_or(false),
                        netns: sock.options.netns.clone(),
                    },
                    protocol: proto.clone(),
                    sni_filter: LocalDnsSniFilter::Any,
                });
            }
        }
    }

    // 2. TUN local DNS endpoints (published + HijackAll virtual/+1 gateway IPs).
    for tun in tuns {
        let netns = tun.netns().map(Box::<str>::from);
        for &ip in tun.published_dns_ips() {
            entries.push(LocalDnsIngressEntry {
                endpoint: LocalDnsIngressEndpoint::Ip {
                    address: SocketAddr::new(ip, 53),
                    dual_stack: false,
                    netns: netns.clone(),
                },
                protocol: LocalDnsIngressProtocol::PlainBoth,
                sni_filter: LocalDnsSniFilter::Any,
            });
        }
        if matches!(tun.dns(), NativeTunDnsPlan::HijackAll) {
            for &(addr, prefix_len) in tun.ipv4_addresses() {
                entries.push(LocalDnsIngressEntry {
                    endpoint: LocalDnsIngressEndpoint::Ip {
                        address: SocketAddr::new(IpAddr::V4(addr), 53),
                        dual_stack: false,
                        netns: netns.clone(),
                    },
                    protocol: LocalDnsIngressProtocol::PlainBoth,
                    sni_filter: LocalDnsSniFilter::Any,
                });
                if prefix_len <= 30 {
                    let gw = Ipv4Addr::from(u32::from(addr).saturating_add(1));
                    entries.push(LocalDnsIngressEntry {
                        endpoint: LocalDnsIngressEndpoint::Ip {
                            address: SocketAddr::new(IpAddr::V4(gw), 53),
                            dual_stack: false,
                            netns: netns.clone(),
                        },
                        protocol: LocalDnsIngressProtocol::PlainBoth,
                        sni_filter: LocalDnsSniFilter::Any,
                    });
                }
            }
            for &(addr6, prefix_len) in tun.ipv6_addresses() {
                entries.push(LocalDnsIngressEntry {
                    endpoint: LocalDnsIngressEndpoint::Ip {
                        address: SocketAddr::new(IpAddr::V6(addr6), 53),
                        dual_stack: false,
                        netns: netns.clone(),
                    },
                    protocol: LocalDnsIngressProtocol::PlainBoth,
                    sni_filter: LocalDnsSniFilter::Any,
                });
                if prefix_len <= 126 {
                    let gw6 = Ipv6Addr::from(u128::from(addr6).saturating_add(1));
                    entries.push(LocalDnsIngressEntry {
                        endpoint: LocalDnsIngressEndpoint::Ip {
                            address: SocketAddr::new(IpAddr::V6(gw6), 53),
                            dual_stack: false,
                            netns: netns.clone(),
                        },
                        protocol: LocalDnsIngressProtocol::PlainBoth,
                        sni_filter: LocalDnsSniFilter::Any,
                    });
                }
            }
        }
    }

    // 3. sniRouter -> dns inbound and sniRouter -> hijackDns-capable inbound.
    let resolve_sni_target_proto = |target: &SniRouterTarget| -> Option<LocalDnsIngressProtocol> {
        match target {
            SniRouterTarget::DnsInbound { dns_index, .. } => dns_inbounds
                .get(*dns_index)
                .and_then(|d| dns_inbound_stream_protocol(d.transport())),
            SniRouterTarget::Inbound { inbound_index, .. } if routing_hijacks_dns => {
                inbounds.get(*inbound_index).and_then(|target_in| {
                    matches!(
                        target_in.protocol(),
                        InboundProtocolPlan::Direct(_)
                            | InboundProtocolPlan::Redirect(_)
                            | InboundProtocolPlan::Tproxy(_)
                    )
                    .then_some(LocalDnsIngressProtocol::HijackTcp)
                })
            }
            SniRouterTarget::Inbound { .. } | SniRouterTarget::Dest(_) => None,
        }
    };
    for inbound in inbounds {
        let InboundProtocolPlan::SniRouter(sni_plan) = inbound.protocol() else {
            continue;
        };
        let mut all_rule_patterns = Vec::new();
        for rule in sni_plan.rules() {
            all_rule_patterns.extend(rule.patterns().iter().cloned());
            if let Some(proto) = resolve_sni_target_proto(rule.target()) {
                let filter =
                    LocalDnsSniFilter::Matches(rule.patterns().to_vec().into_boxed_slice());
                push_inbound_tcp_and_unix_entries(&mut entries, inbound, &proto, &filter);
            }
        }
        if let Some(default_target) = sni_plan.default_target()
            && let Some(proto) = resolve_sni_target_proto(default_target)
        {
            let filter = if all_rule_patterns.is_empty() {
                LocalDnsSniFilter::Any
            } else {
                LocalDnsSniFilter::DefaultExcluding(all_rule_patterns.into_boxed_slice())
            };
            push_inbound_tcp_and_unix_entries(&mut entries, inbound, &proto, &filter);
        }
    }

    // 4. direct/redirect/tproxy inbounds when routing contains hijackDns.
    if routing_hijacks_dns {
        for inbound in inbounds {
            if !matches!(
                inbound.protocol(),
                InboundProtocolPlan::Direct(_)
                    | InboundProtocolPlan::Redirect(_)
                    | InboundProtocolPlan::Tproxy(_)
            ) {
                continue;
            }
            push_inbound_tcp_and_unix_entries(
                &mut entries,
                inbound,
                &LocalDnsIngressProtocol::HijackTcp,
                &LocalDnsSniFilter::Any,
            );
            let primary_opts = inbound.socket_options();
            if inbound.has_listener() && inbound.primary_is_udp_only() {
                let ip = match inbound.listen() {
                    InboundListenPlan::Ip(ip) => *ip,
                    InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                };
                for range in inbound.ports() {
                    for port in range.from()..=range.to() {
                        entries.push(LocalDnsIngressEntry {
                            endpoint: LocalDnsIngressEndpoint::Ip {
                                address: SocketAddr::new(ip, port),
                                dual_stack: primary_opts.dual_stack.unwrap_or(false),
                                netns: primary_opts.netns.clone(),
                            },
                            protocol: LocalDnsIngressProtocol::HijackUdp,
                            sni_filter: LocalDnsSniFilter::Any,
                        });
                    }
                }
            }
            for sock in inbound.additional_udp_listeners() {
                entries.push(LocalDnsIngressEntry {
                    endpoint: LocalDnsIngressEndpoint::Ip {
                        address: sock.address,
                        dual_stack: sock.options.dual_stack.unwrap_or(false),
                        netns: sock.options.netns.clone(),
                    },
                    protocol: LocalDnsIngressProtocol::HijackUdp,
                    sni_filter: LocalDnsSniFilter::Any,
                });
            }
        }
    }

    entries.into_boxed_slice()
}

pub(super) struct LocalDnsIngressSnapshot<'a> {
    pub(super) local_endpoints: &'a [SocketAddr],
    pub(super) tun_overlays: &'a [NativeTunDnsOverlayEntry],
    pub(super) structured_entries: &'a [LocalDnsIngressEntry],
}

/// Checks if a remote resolver statically self-loops into local DNS ingress endpoints, with full
/// `unixPath`, `netns`, `dualStack`, protocol, SNI, and DoH-path discrimination.
#[allow(
    clippy::too_many_lines,
    reason = "handles Unix abstract/filesystem sockets, structured IP/SNI/DoH-path entries, and legacy SocketAddr fallback together"
)]
pub(super) fn static_self_loop_error_with_ingress(
    resolver_idx: usize,
    server: &NativeDnsServer,
    kind_name: &str,
    doh_path: Option<&str>,
    tls_sni: Option<&str>,
    ingress: &LocalDnsIngressSnapshot<'_>,
) -> Option<ConfigError> {
    let LocalDnsIngressSnapshot {
        local_endpoints,
        tun_overlays,
        structured_entries,
    } = *ingress;
    if server.detour.is_some() {
        return None;
    }
    let path = format!("$.dns.resolvers[{resolver_idx}].server");
    let target_netns = server.dial.outbound.netns.as_deref();

    if let Some(unix) = server.unix_path.as_deref() {
        let is_abstract = unix.starts_with('@');
        let resolver_key = canonical_unix_socket_key(unix, is_abstract);
        for entry in structured_entries {
            let LocalDnsIngressEndpoint::Unix {
                canonical_key,
                is_abstract: ep_abstract,
                netns,
            } = &entry.endpoint
            else {
                continue;
            };
            if *ep_abstract != is_abstract || canonical_key.as_ref() != resolver_key.as_slice() {
                continue;
            }
            if is_abstract && netns.as_deref() != target_netns {
                continue;
            }
            if !ingress_protocol_matches(&entry.protocol, kind_name, doh_path) {
                continue;
            }
            if !ingress_sni_matches(&entry.sni_filter, tls_sni) {
                continue;
            }
            return Some(invalid(
                path,
                "DNS remote resolver unixPath statically points to a local DNS ingress endpoint",
            ));
        }
        return None;
    }

    let AddressPlan::Ip(target_ip) = &server.address else {
        return None;
    };
    let target_ip = target_ip.to_canonical();
    let target_port = server.port;

    if structured_entries
        .iter()
        .any(|entry| matches!(entry.endpoint, LocalDnsIngressEndpoint::Ip { .. }))
    {
        for entry in structured_entries {
            let LocalDnsIngressEndpoint::Ip {
                address,
                dual_stack,
                netns,
            } = &entry.endpoint
            else {
                continue;
            };
            if address.port() != target_port || netns.as_deref() != target_netns {
                continue;
            }
            let ep_ip = address.ip().to_canonical();
            let ip_matches = match (ep_ip, target_ip) {
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V4(_))
                | (IpAddr::V6(Ipv6Addr::UNSPECIFIED), IpAddr::V6(_)) => true,
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), IpAddr::V4(_)) => *dual_stack,
                (a, b) => a == b,
            };
            if !ip_matches {
                continue;
            }
            if !ingress_protocol_matches(&entry.protocol, kind_name, doh_path) {
                continue;
            }
            if !ingress_sni_matches(&entry.sni_filter, tls_sni) {
                continue;
            }
            return Some(invalid(
                path,
                "DNS remote resolver statically points to a local DNS ingress endpoint",
            ));
        }
        return None;
    }

    let endpoint_matches = |ep: SocketAddr| {
        if ep.port() != target_port {
            return false;
        }
        match (ep.ip().to_canonical(), target_ip) {
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V4(_))
            | (IpAddr::V6(Ipv6Addr::UNSPECIFIED), _) => true,
            (a, b) => a == b,
        }
    };

    if let Some(ns) = target_netns {
        // Explicit Linux netns only self-loops into a local TUN/DNS domain inside the same netns.
        for tun in tun_overlays {
            if tun.netns.as_deref() != Some(ns) {
                continue;
            }
            for &ip in tun
                .published_dns_ips
                .iter()
                .chain(tun.virtual_dns_ips.iter())
            {
                if endpoint_matches(SocketAddr::new(ip, 53)) {
                    return Some(invalid(
                        path,
                        "DNS remote resolver statically points to a TUN DNS endpoint in the same netns",
                    ));
                }
            }
        }
        return None;
    }

    // Host default netns: exclude virtual/published TUN IPs owned exclusively by non-default netns TUNs.
    let isolated_tun_ips: Vec<IpAddr> = tun_overlays
        .iter()
        .filter(|tun| tun.netns.is_some())
        .flat_map(|tun| {
            tun.published_dns_ips
                .iter()
                .chain(tun.virtual_dns_ips.iter())
        })
        .map(IpAddr::to_canonical)
        .collect();
    let shared_default_tun_ips: Vec<IpAddr> = tun_overlays
        .iter()
        .filter(|tun| tun.netns.is_none())
        .flat_map(|tun| {
            tun.published_dns_ips
                .iter()
                .chain(tun.virtual_dns_ips.iter())
        })
        .map(IpAddr::to_canonical)
        .collect();

    for &ep in local_endpoints {
        if !endpoint_matches(ep) {
            continue;
        }
        let canonical = ep.ip().to_canonical();
        if ep.port() == 53
            && isolated_tun_ips.contains(&canonical)
            && !shared_default_tun_ips.contains(&canonical)
        {
            continue;
        }
        return Some(invalid(
            path,
            "DNS remote resolver statically points to a local DNS ingress endpoint",
        ));
    }
    None
}

pub(super) fn is_public_cleartext_http_target(address: &AddressPlan) -> bool {
    match address {
        AddressPlan::Domain(_) => true,
        AddressPlan::Ip(IpAddr::V4(ip)) => {
            !ip.is_loopback() && !ip.is_private() && !ip.is_link_local() && !ip.is_unspecified()
        }
        AddressPlan::Ip(IpAddr::V6(ip)) => {
            !ip.is_loopback()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && !ip.is_unspecified()
        }
    }
}

fn push_usize_u32_le(buf: &mut Vec<u8>, value: usize) {
    let encoded = u32::try_from(value).unwrap_or(u32::MAX);
    buf.extend_from_slice(&encoded.to_le_bytes());
}

#[allow(
    clippy::too_many_lines,
    reason = "serializes every resolver kind and TLS/HTTP/dial identity field into a deterministic SHA-256 digest"
)]
pub(super) fn compute_resolver_identity_digest(resolver: &super::NativeDnsResolverKind) -> [u8; 32] {
    let mut buf = Vec::from(b"weneed-dns-resolver-id-v1\0" as &[u8]);
    let push_opt_str = |buf: &mut Vec<u8>, s: Option<&str>| match s {
        Some(v) => {
            buf.push(1);
            push_usize_u32_le(buf, v.len());
            buf.extend_from_slice(v.as_bytes());
        }
        None => buf.push(0),
    };
    let push_server = |buf: &mut Vec<u8>, s: &NativeDnsServer| {
        if let Some(unix) = s.unix_path() {
            buf.push(b'U');
            push_opt_str(buf, Some(unix));
        } else {
            buf.push(b'N');
            let addr_text = s.address.as_text();
            push_opt_str(buf, Some(&addr_text));
            buf.extend_from_slice(&s.port.to_le_bytes());
        }
        push_opt_str(buf, s.detour.as_deref());
        let bootstrap_id = s
            .bootstrap
            .and_then(|id| u32::try_from(id.index()).ok())
            .unwrap_or(u32::MAX);
        buf.extend_from_slice(&bootstrap_id.to_le_bytes());
        let domain_resolver_id = s
            .dial
            .domain_resolver
            .and_then(|id| u32::try_from(id.index()).ok())
            .unwrap_or(u32::MAX);
        buf.extend_from_slice(&domain_resolver_id.to_le_bytes());
        push_opt_str(buf, s.dial.outbound.bind_interface.as_deref());
        buf.extend_from_slice(&s.dial.outbound.routing_mark.to_le_bytes());
        buf.extend_from_slice(&s.dial.outbound.routing_table.unwrap_or(-1).to_le_bytes());
        push_opt_str(buf, s.dial.outbound.netns.as_deref());
        push_opt_str(buf, s.dial.outbound.protect_path.as_deref());
        buf.push(u8::from(s.dial.outbound.auto_detect_interface.unwrap_or(false)));
        if let Some(ip4) = s.dial.bind_v4 {
            let formatted = format!("{}/{}", ip4.network(), ip4.prefix_len());
            push_opt_str(buf, Some(&formatted));
        } else {
            buf.push(0);
        }
        if let Some(ip6) = s.dial.bind_v6 {
            let formatted = format!("{}/{}", ip6.network(), ip6.prefix_len());
            push_opt_str(buf, Some(&formatted));
        } else {
            buf.push(0);
        }
        push_opt_str(buf, s.dial.bind_source_mode.as_opt_str());
    };
    let push_tls = |buf: &mut Vec<u8>, tls: &RawTlsClientPlan| {
        push_opt_str(buf, Some(tls.server_name()));
        buf.push(u8::from(tls.insecure()));
        buf.push(u8::from(tls.disable_sni()));
        buf.push(u8::from(tls.trust_auto_reload()));
        buf.push(match tls.options().versions {
            crate::TlsVersions::Tls12 => 12,
            crate::TlsVersions::Tls13 => 13,
            crate::TlsVersions::Tls12And13 => 23,
        });
        buf.push(u8::from(tls.options().session_tickets));
        buf.push(match tls.fingerprint() {
            None => 0,
            Some(crate::BrowserFingerprint::Chrome133) => 1,
            Some(crate::BrowserFingerprint::Firefox148) => 2,
            Some(crate::BrowserFingerprint::Safari26_3) => 3,
            Some(crate::BrowserFingerprint::Golang1_26_8) => 4,
            Some(crate::BrowserFingerprint::Randomized) => 5,
            Some(crate::BrowserFingerprint::RandomizedStrongShare) => 6,
        });
        match tls.verify_server_names() {
            None => buf.push(0),
            Some(names) => {
                buf.push(1);
                push_usize_u32_le(buf, names.len());
                for name in names {
                    push_opt_str(buf, Some(name));
                }
            }
        }
        match tls.trust() {
            None => buf.push(0),
            Some(expr) => {
                buf.push(1);
                expr.encode_identity(buf);
            }
        }
        push_usize_u32_le(buf, tls.alpn().len());
        for a in tls.alpn() {
            push_opt_str(buf, Some(a));
        }
        if let Some(roots) = tls.root_certificates() {
            buf.push(1);
            for r in roots {
                push_opt_str(buf, Some(r));
            }
        } else {
            buf.push(0);
        }
        buf.push(u8::from(tls.client_cert().is_some()));
        if let Some(cert) = tls.client_cert() {
            match cert.certificate() {
                crate::TlsMaterial::File(p) => {
                    buf.push(1);
                    push_opt_str(buf, Some(p));
                }
                crate::TlsMaterial::Inline(pem) => {
                    buf.push(2);
                    let h = sha256_bytes(pem.as_bytes());
                    buf.extend_from_slice(&h);
                }
            }
        }
        buf.push(u8::from(tls.ech().is_some()));
    };
    let push_http = |buf: &mut Vec<u8>, kind: &str, h: &super::https::NativeDnsHttpPlan| {
        push_opt_str(buf, Some(kind));
        push_server(buf, &h.server);
        push_opt_str(buf, Some(&h.authority));
        push_opt_str(buf, Some(&h.path));
        buf.push(match h.method {
            super::https::NativeDnsHttpMethod::Post => 1,
            super::https::NativeDnsHttpMethod::Get => 2,
        });
        buf.push(u8::from(h.padding));
        push_usize_u32_le(buf, h.headers.len());
        for (k, vals) in &h.headers {
            // Headers map already uses normalized ASCII lowercase keys; hash values rather than
            // emitting plaintext credentials downstream (`resolverIdentityDigest`).
            push_opt_str(buf, Some(k));
            let mut val_hasher = Vec::from(b"dns-hdr-v1\0" as &[u8]);
            val_hasher.extend_from_slice(k.as_bytes());
            for v in vals {
                val_hasher.push(0);
                val_hasher.extend_from_slice(v.as_bytes());
            }
            let hval = sha256_bytes(&val_hasher);
            buf.extend_from_slice(&hval);
        }
        if let Some(tp) = h.trusted_peer() {
            buf.push(1);
            buf.extend_from_slice(&tp.2);
        } else {
            buf.push(0);
        }
    };

    match resolver {
        super::NativeDnsResolverKind::System(sys) => {
            push_opt_str(&mut buf, Some("system"));
            buf.extend_from_slice(&sys.native_cache_secs.to_le_bytes());
            push_opt_str(&mut buf, sys.neighbor_domain.as_deref());
            push_opt_str(&mut buf, sys.dial.bind_interface.as_deref());
            buf.extend_from_slice(&sys.dial.routing_mark.to_le_bytes());
            buf.extend_from_slice(&sys.dial.routing_table.unwrap_or(-1).to_le_bytes());
        }
        super::NativeDnsResolverKind::Hosts(h) => {
            push_opt_str(&mut buf, Some("hosts"));
            buf.extend_from_slice(&h.ttl_secs().to_le_bytes());
            buf.push(u8::from(h.use_system_hosts()));
        }
        super::NativeDnsResolverKind::FakeIp(f) => {
            push_opt_str(&mut buf, Some("fakeIp"));
            push_opt_str(&mut buf, Some(&f.tag));
        }
        super::NativeDnsResolverKind::Dhcp(d) => {
            push_opt_str(&mut buf, Some("dhcp"));
            push_opt_str(&mut buf, d.interface.as_deref());
            push_opt_str(&mut buf, d.dial.bind_interface.as_deref());
            buf.extend_from_slice(&d.dial.routing_mark.to_le_bytes());
            buf.extend_from_slice(&d.dial.routing_table.unwrap_or(-1).to_le_bytes());
        }
        super::NativeDnsResolverKind::Mdns(m) => {
            push_opt_str(&mut buf, Some("mdns"));
            for iface in &m.interfaces {
                push_opt_str(&mut buf, Some(iface));
            }
            push_opt_str(&mut buf, m.dial.bind_interface.as_deref());
            buf.extend_from_slice(&m.dial.routing_mark.to_le_bytes());
            buf.extend_from_slice(&m.dial.routing_table.unwrap_or(-1).to_le_bytes());
        }
        super::NativeDnsResolverKind::Resolved(r) => {
            push_opt_str(&mut buf, Some("resolved"));
            push_opt_str(&mut buf, Some(&r.tag));
            buf.push(u8::from(r.accept_default_resolvers));
            buf.extend_from_slice(&r.dial.routing_mark.to_le_bytes());
            buf.extend_from_slice(&r.dial.routing_table.unwrap_or(-1).to_le_bytes());
        }
        super::NativeDnsResolverKind::Udp { server, retries } => {
            push_opt_str(&mut buf, Some("udp"));
            push_server(&mut buf, server);
            buf.extend_from_slice(&retries.to_le_bytes());
        }
        super::NativeDnsResolverKind::Tcp {
            server,
            retries,
            idle_timeout,
            trusted_peer,
        } => {
            push_opt_str(&mut buf, Some("tcp"));
            push_server(&mut buf, server);
            buf.extend_from_slice(&retries.to_le_bytes());
            buf.extend_from_slice(&idle_timeout.map_or(0, |d| d.as_secs()).to_le_bytes());
            if let Some(tp) = trusted_peer {
                buf.push(1);
                buf.extend_from_slice(&tp.policy_digest);
            } else {
                buf.push(0);
            }
        }
        super::NativeDnsResolverKind::Tls {
            server,
            retries,
            idle_timeout,
            tls,
            padding,
        } => {
            push_opt_str(&mut buf, Some("tls"));
            push_server(&mut buf, server);
            push_tls(&mut buf, tls);
            buf.extend_from_slice(&retries.to_le_bytes());
            buf.extend_from_slice(&idle_timeout.map_or(0, |d| d.as_secs()).to_le_bytes());
            buf.push(u8::from(*padding));
        }
        super::NativeDnsResolverKind::Http(h) => push_http(&mut buf, "http", h),
        super::NativeDnsResolverKind::Http2c(h) => push_http(&mut buf, "http2c", h),
        super::NativeDnsResolverKind::Https(h) => {
            push_http(&mut buf, "https", &h.http);
            push_tls(&mut buf, &h.tls);
        }
        super::NativeDnsResolverKind::Http3(h) => {
            push_http(&mut buf, "h3", &h.http);
            push_tls(&mut buf, &h.tls);
        }
        super::NativeDnsResolverKind::Quic {
            server,
            retries,
            tls,
            padding,
        } => {
            push_opt_str(&mut buf, Some("quic"));
            push_server(&mut buf, server);
            push_tls(&mut buf, tls);
            buf.extend_from_slice(&retries.to_le_bytes());
            buf.push(u8::from(*padding));
        }
        super::NativeDnsResolverKind::Group(g) => {
            push_opt_str(&mut buf, Some("group"));
            for m in g.members() {
                push_usize_u32_le(&mut buf, m.index());
            }
        }
    }
    sha256_bytes(&buf)
}
