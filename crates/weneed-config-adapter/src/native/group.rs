// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashMap, HashSet};

use http::Uri;

use crate::{ConfigError, ConfigWarning, OutboundHandlerPlan, OutboundProtocolPlan};

use super::{
    JsonObject, integer, invalid, optional_bool, optional_string, take_array, take_object,
};

pub const DEFAULT_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_HEALTH_CHECK_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_HEALTH_CHECK_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_HEALTH_CHECK_IDLE_TIMEOUT_SECS: u64 = 1800;
pub const DEFAULT_HEALTH_CHECK_MAX_FAILED_TIMES: u32 = 1;
pub const DEFAULT_URL_TEST_TOLERANCE_MS: u64 = 50;
pub const DEFAULT_STICKY_TTL_SECS: u64 = 600;

/// Kind of native `outbound[].group` policy router.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum NativeOutboundGroupKind {
    Selector,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl NativeOutboundGroupKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Selector => "selector",
            Self::UrlTest => "urlTest",
            Self::Fallback => "fallback",
            Self::LoadBalance => "loadBalance",
        }
    }
}

/// Optional UI presentation hints allowed only on group entries.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeGroupUi {
    pub hidden: bool,
    pub icon: Option<String>,
}

/// HTTP probe method used by outbound group `healthCheck`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativeHealthCheckMethod {
    #[default]
    Get,
    Head,
}

impl NativeHealthCheckMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
        }
    }
}

/// Closed HTTP status code range `[min, max]` in `100..=599`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct NativeStatusRange {
    pub min: u16,
    pub max: u16,
}

impl NativeStatusRange {
    #[must_use]
    pub const fn matches(self, status: u16) -> bool {
        status >= self.min && status <= self.max
    }
}

/// Validated reusable `healthCheck` plan for `urlTest`, `fallback`, and `loadBalance`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeHealthCheckPlan {
    pub url: String,
    pub method: NativeHealthCheckMethod,
    pub unified_delay: bool,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub max_latency_ms: u64,
    pub idle_timeout_secs: u64,
    pub expected_status: Vec<NativeStatusRange>,
    pub max_failed_times: u32,
}

impl Default for NativeHealthCheckPlan {
    fn default() -> Self {
        Self {
            url: DEFAULT_HEALTH_CHECK_URL.to_owned(),
            method: NativeHealthCheckMethod::Get,
            unified_delay: false,
            interval_secs: DEFAULT_HEALTH_CHECK_INTERVAL_SECS,
            timeout_secs: DEFAULT_HEALTH_CHECK_TIMEOUT_SECS,
            max_latency_ms: 0,
            idle_timeout_secs: DEFAULT_HEALTH_CHECK_IDLE_TIMEOUT_SECS,
            expected_status: Vec::new(),
            max_failed_times: DEFAULT_HEALTH_CHECK_MAX_FAILED_TIMES,
        }
    }
}

impl NativeHealthCheckPlan {
    #[must_use]
    pub fn status_matches(&self, status: u16) -> bool {
        if self.expected_status.is_empty() {
            (200..=599).contains(&status)
        } else {
            self.expected_status.iter().any(|range| range.matches(status))
        }
    }
}

/// Dispatch strategy for `group: "loadBalance"`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativeLoadBalanceStrategy {
    #[default]
    ConsistentHashing,
    StickySessions,
    RoundRobin,
    Random,
}

impl NativeLoadBalanceStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConsistentHashing => "consistentHashing",
            Self::StickySessions => "stickySessions",
            Self::RoundRobin => "roundRobin",
            Self::Random => "random",
        }
    }

    #[must_use]
    pub const fn default_hash_key(self) -> Option<NativeLoadBalanceHashKey> {
        match self {
            Self::ConsistentHashing => Some(NativeLoadBalanceHashKey::Dst),
            Self::StickySessions => Some(NativeLoadBalanceHashKey::SrcAndDst),
            Self::RoundRobin | Self::Random => None,
        }
    }
}

/// Key selector for `consistentHashing` / `stickySessions`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum NativeLoadBalanceHashKey {
    Dst,
    SrcIp,
    SrcAndDst,
    InboundUser,
}

impl NativeLoadBalanceHashKey {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dst => "dst",
            Self::SrcIp => "srcIp",
            Self::SrcAndDst => "srcAndDst",
            Self::InboundUser => "inboundUser",
        }
    }
}

/// Public Suffix List scope for `loadBalance` domain eTLD+1 extraction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativePublicSuffixScope {
    /// Use both ICANN and Private sections of the Mozilla Public Suffix List.
    #[default]
    All,
    /// Use only the ICANN section of the Mozilla Public Suffix List.
    Icann,
}

impl NativePublicSuffixScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Icann => "icann",
        }
    }
}

/// Variant-specific settings for a native outbound group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeOutboundGroupVariant {
    Selector {
        default_member: String,
        default_index: usize,
        interrupt_existing: bool,
    },
    UrlTest {
        health_check: NativeHealthCheckPlan,
        tolerance_ms: u64,
        interrupt_existing: bool,
        fallback_outbound: Option<String>,
        fallback_outbound_index: Option<usize>,
    },
    Fallback {
        health_check: NativeHealthCheckPlan,
        interrupt_existing: bool,
        fallback_outbound: Option<String>,
        fallback_outbound_index: Option<usize>,
    },
    LoadBalance {
        health_check: NativeHealthCheckPlan,
        strategy: NativeLoadBalanceStrategy,
        hash_key: Option<NativeLoadBalanceHashKey>,
        public_suffix_scope: NativePublicSuffixScope,
        sticky_ttl_secs: Option<u64>,
        sticky_idle_secs: Option<u64>,
        weights: BTreeMap<String, u32>,
        member_weights: Vec<u32>,
        fallback_outbound: Option<String>,
        fallback_outbound_index: Option<usize>,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct GroupRelayCaps(u8);

impl GroupRelayCaps {
    const TCP_RELAY: u8 = 1 << 0;
    const UDP_RELAY: u8 = 1 << 1;
    const PROJECTED_TCP: u8 = 1 << 2;
    const PROJECTED_UDP: u8 = 1 << 3;
    const PROJECTED_ICMP: u8 = 1 << 4;

    const fn new(tcp_relay: bool, udp_relay: bool) -> Self {
        let mut bits = 0u8;
        if tcp_relay {
            bits |= Self::TCP_RELAY | Self::PROJECTED_TCP;
        }
        if udp_relay {
            bits |= Self::UDP_RELAY | Self::PROJECTED_UDP;
        }
        Self(bits)
    }

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    const fn set_projected(&mut self, tcp: bool, udp: bool, icmp: bool) {
        self.0 &= !(Self::PROJECTED_TCP | Self::PROJECTED_UDP | Self::PROJECTED_ICMP);
        if tcp {
            self.0 |= Self::PROJECTED_TCP;
        }
        if udp {
            self.0 |= Self::PROJECTED_UDP;
        }
        if icmp {
            self.0 |= Self::PROJECTED_ICMP;
        }
    }
}

/// Validated `outbound[].group` plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeOutboundGroupPlan {
    tag: String,
    kind: NativeOutboundGroupKind,
    ui: Option<NativeGroupUi>,
    members: Vec<String>,
    member_indices: Vec<usize>,
    caps: GroupRelayCaps,
    variant: NativeOutboundGroupVariant,
    settings_path: String,
    members_path: String,
    fallback_path: Option<String>,
}

impl NativeOutboundGroupPlan {
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn kind(&self) -> NativeOutboundGroupKind {
        self.kind
    }

    #[must_use]
    pub const fn ui(&self) -> Option<&NativeGroupUi> {
        self.ui.as_ref()
    }

    #[must_use]
    pub fn members(&self) -> &[String] {
        &self.members
    }

    #[must_use]
    pub fn member_indices(&self) -> &[usize] {
        &self.member_indices
    }

    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.caps.has(GroupRelayCaps::TCP_RELAY)
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.caps.has(GroupRelayCaps::UDP_RELAY)
    }

    #[must_use]
    pub const fn supports_tcp(&self) -> bool {
        self.caps.has(GroupRelayCaps::PROJECTED_TCP)
    }

    #[must_use]
    pub const fn supports_udp(&self) -> bool {
        self.caps.has(GroupRelayCaps::PROJECTED_UDP)
    }

    #[must_use]
    pub const fn supports_icmp(&self) -> bool {
        self.caps.has(GroupRelayCaps::PROJECTED_ICMP)
    }

    #[must_use]
    pub const fn variant(&self) -> &NativeOutboundGroupVariant {
        &self.variant
    }

    #[must_use]
    pub const fn health_check(&self) -> Option<&NativeHealthCheckPlan> {
        match &self.variant {
            NativeOutboundGroupVariant::Selector { .. } => None,
            NativeOutboundGroupVariant::UrlTest { health_check, .. }
            | NativeOutboundGroupVariant::Fallback { health_check, .. }
            | NativeOutboundGroupVariant::LoadBalance { health_check, .. } => Some(health_check),
        }
    }

    #[must_use]
    pub const fn interrupt_existing(&self) -> bool {
        match &self.variant {
            NativeOutboundGroupVariant::Selector {
                interrupt_existing, ..
            }
            | NativeOutboundGroupVariant::UrlTest {
                interrupt_existing, ..
            }
            | NativeOutboundGroupVariant::Fallback {
                interrupt_existing, ..
            } => *interrupt_existing,
            NativeOutboundGroupVariant::LoadBalance { .. } => false,
        }
    }

    #[must_use]
    pub fn fallback_outbound(&self) -> Option<&str> {
        match &self.variant {
            NativeOutboundGroupVariant::Selector { .. } => None,
            NativeOutboundGroupVariant::UrlTest {
                fallback_outbound, ..
            }
            | NativeOutboundGroupVariant::Fallback {
                fallback_outbound, ..
            }
            | NativeOutboundGroupVariant::LoadBalance {
                fallback_outbound, ..
            } => fallback_outbound.as_deref(),
        }
    }

    #[must_use]
    pub const fn fallback_outbound_index(&self) -> Option<usize> {
        match &self.variant {
            NativeOutboundGroupVariant::Selector { .. } => None,
            NativeOutboundGroupVariant::UrlTest {
                fallback_outbound_index,
                ..
            }
            | NativeOutboundGroupVariant::Fallback {
                fallback_outbound_index,
                ..
            }
            | NativeOutboundGroupVariant::LoadBalance {
                fallback_outbound_index,
                ..
            } => *fallback_outbound_index,
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "outbound group parser validates all four strategy kinds (selector, urlTest, fallback, loadBalance) in one pass"
)]
pub(super) fn parse_group_outbound(
    tag: String,
    kind_str: &str,
    kind_path: &str,
    mut outbound: JsonObject,
) -> Result<NativeOutboundGroupPlan, ConfigError> {
    let kind = match kind_str {
        "selector" => NativeOutboundGroupKind::Selector,
        "urlTest" => NativeOutboundGroupKind::UrlTest,
        "fallback" => NativeOutboundGroupKind::Fallback,
        "loadBalance" => NativeOutboundGroupKind::LoadBalance,
        _ => {
            return Err(invalid(
                kind_path,
                "unsupported outbound group type (expected selector, urlTest, fallback, or loadBalance)",
            ));
        }
    };

    for forbidden in ["policy", "server", "dial", "transport", "security", "multiplex"] {
        if outbound.contains_key_ignore_case(forbidden) || outbound.get_exact(forbidden).is_some() {
            return Err(invalid(
                outbound.field_path(forbidden),
                "outbound groups cannot specify protocol, server, dial, transport, security, multiplex, or policy fields",
            ));
        }
    }

    let ui = take_object(&mut outbound, "ui")?
        .map(parse_group_ui)
        .transpose()?;

    let mut settings = take_object(&mut outbound, "settings")?.ok_or_else(|| {
        invalid(
            outbound.field_path("settings"),
            "outbound group requires settings object",
        )
    })?;
    let settings_path = settings.path().to_owned();
    outbound.finish()?;

    let members_path = settings.field_path("members");
    let raw_members = take_array(&mut settings, "members")?;
    if raw_members.is_empty() {
        return Err(invalid(
            &members_path,
            "outbound group members must contain at least one outbound tag",
        ));
    }
    let mut members = Vec::with_capacity(raw_members.len());
    let mut seen = HashSet::with_capacity(raw_members.len());
    for (idx, item) in raw_members.into_iter().enumerate() {
        let item_path = format!("{members_path}[{idx}]");
        let member = super::rules::string(item, &item_path)?;
        if member.is_empty() {
            return Err(invalid(item_path, "outbound group member tag cannot be empty"));
        }
        if member == tag {
            return Err(invalid(
                item_path,
                "outbound group cannot list itself in members",
            ));
        }
        if !seen.insert(member.clone()) {
            return Err(invalid(
                item_path,
                "duplicate outbound tag in group members",
            ));
        }
        members.push(member);
    }

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            &settings_path,
            "tcpRelay and udpRelay cannot both be false",
        ));
    }

    let (variant, fallback_path) = match kind {
        NativeOutboundGroupKind::Selector => {
            let default_path = settings.field_path("default");
            let default_member = match optional_string(&mut settings, "default")? {
                Some(default) => {
                    if !members.iter().any(|member| member == &default) {
                        return Err(invalid(
                            default_path,
                            "selector default must be one of the group's direct members",
                        ));
                    }
                    default
                }
                None => members
                    .first()
                    .cloned()
                    .ok_or_else(|| {
                        invalid(
                            &members_path,
                            "outbound group members must contain at least one outbound tag",
                        )
                    })?,
            };
            let interrupt_existing =
                optional_bool(&mut settings, "interruptExisting")?.unwrap_or(false);
            settings.finish()?;
            (
                NativeOutboundGroupVariant::Selector {
                    default_member,
                    default_index: 0,
                    interrupt_existing,
                },
                None,
            )
        }
        NativeOutboundGroupKind::UrlTest => {
            let health_check = take_object(&mut settings, "healthCheck")?
                .map(parse_health_check)
                .transpose()?
                .unwrap_or_default();
            let tolerance_ms = match settings.take_exact("toleranceMs") {
                Some(value) => integer(&settings.field_path("toleranceMs"), &value)?,
                None => DEFAULT_URL_TEST_TOLERANCE_MS,
            };
            let interrupt_existing =
                optional_bool(&mut settings, "interruptExisting")?.unwrap_or(false);
            let fb_path = settings.field_path("fallbackOutbound");
            let fallback_outbound = parse_optional_fallback_outbound(&mut settings, &tag)?;
            let has_fb = fallback_outbound.is_some();
            settings.finish()?;
            (
                NativeOutboundGroupVariant::UrlTest {
                    health_check,
                    tolerance_ms,
                    interrupt_existing,
                    fallback_outbound,
                    fallback_outbound_index: None,
                },
                has_fb.then_some(fb_path),
            )
        }
        NativeOutboundGroupKind::Fallback => {
            let health_check = take_object(&mut settings, "healthCheck")?
                .map(parse_health_check)
                .transpose()?
                .unwrap_or_default();
            let interrupt_existing =
                optional_bool(&mut settings, "interruptExisting")?.unwrap_or(false);
            let fb_path = settings.field_path("fallbackOutbound");
            let fallback_outbound = parse_optional_fallback_outbound(&mut settings, &tag)?;
            let has_fb = fallback_outbound.is_some();
            settings.finish()?;
            (
                NativeOutboundGroupVariant::Fallback {
                    health_check,
                    interrupt_existing,
                    fallback_outbound,
                    fallback_outbound_index: None,
                },
                has_fb.then_some(fb_path),
            )
        }
        NativeOutboundGroupKind::LoadBalance => {
            let health_check = take_object(&mut settings, "healthCheck")?
                .map(parse_health_check)
                .transpose()?
                .unwrap_or_default();
            let strategy_path = settings.field_path("strategy");
            let strategy = match optional_string(&mut settings, "strategy")? {
                None => NativeLoadBalanceStrategy::ConsistentHashing,
                Some(raw) => match raw.as_str() {
                    "consistentHashing" => NativeLoadBalanceStrategy::ConsistentHashing,
                    "stickySessions" => NativeLoadBalanceStrategy::StickySessions,
                    "roundRobin" => NativeLoadBalanceStrategy::RoundRobin,
                    "random" => NativeLoadBalanceStrategy::Random,
                    _ => {
                        return Err(invalid(
                            strategy_path,
                            "unsupported loadBalance strategy (expected consistentHashing, stickySessions, roundRobin, or random)",
                        ));
                    }
                },
            };

            let hash_key_path = settings.field_path("hashKey");
            let hash_key = match optional_string(&mut settings, "hashKey")? {
                Some(raw) => {
                    if matches!(
                        strategy,
                        NativeLoadBalanceStrategy::RoundRobin | NativeLoadBalanceStrategy::Random
                    ) {
                        return Err(invalid(
                            hash_key_path,
                            "hashKey is only valid for consistentHashing and stickySessions strategies",
                        ));
                    }
                    match raw.as_str() {
                        "" => strategy.default_hash_key(),
                        "dst" => Some(NativeLoadBalanceHashKey::Dst),
                        "srcIp" => Some(NativeLoadBalanceHashKey::SrcIp),
                        "srcAndDst" => Some(NativeLoadBalanceHashKey::SrcAndDst),
                        "inboundUser" => Some(NativeLoadBalanceHashKey::InboundUser),
                        _ => {
                            return Err(invalid(
                                hash_key_path,
                                "unsupported hashKey (expected \"\", dst, srcIp, srcAndDst, or inboundUser)",
                            ));
                        }
                    }
                }
                None => strategy.default_hash_key(),
            };

            let public_suffix_scope_path = settings.field_path("publicSuffixScope");
            let public_suffix_scope = match optional_string(&mut settings, "publicSuffixScope")? {
                Some(raw) => {
                    let parsed = match raw.as_str() {
                        "all" => NativePublicSuffixScope::All,
                        "icann" => NativePublicSuffixScope::Icann,
                        _ => {
                            return Err(invalid(
                                public_suffix_scope_path,
                                "unsupported publicSuffixScope (expected \"all\" or \"icann\")",
                            ));
                        }
                    };
                    if !matches!(
                        strategy,
                        NativeLoadBalanceStrategy::ConsistentHashing
                            | NativeLoadBalanceStrategy::StickySessions
                    ) {
                        return Err(invalid(
                            public_suffix_scope_path,
                            "publicSuffixScope is only valid for consistentHashing and stickySessions strategies",
                        ));
                    }
                    if !matches!(
                        hash_key,
                        Some(
                            NativeLoadBalanceHashKey::Dst
                                | NativeLoadBalanceHashKey::SrcAndDst
                                | NativeLoadBalanceHashKey::InboundUser
                        )
                    ) {
                        return Err(invalid(
                            public_suffix_scope_path,
                            "publicSuffixScope is only valid when hashKey uses destination domain (omitted, \"\", dst, srcAndDst, or inboundUser)",
                        ));
                    }
                    parsed
                }
                None => NativePublicSuffixScope::All,
            };

            let sticky_ttl_path = settings.field_path("stickyTtlSecs");
            let sticky_ttl_raw = settings
                .take_exact("stickyTtlSecs")
                .map(|v| integer(&sticky_ttl_path, &v))
                .transpose()?;
            let sticky_idle_path = settings.field_path("stickyIdleSecs");
            let sticky_idle_raw = settings
                .take_exact("stickyIdleSecs")
                .map(|v| integer(&sticky_idle_path, &v))
                .transpose()?;

            let (sticky_ttl_secs, sticky_idle_secs) =
                if strategy == NativeLoadBalanceStrategy::StickySessions {
                    if sticky_ttl_raw.is_some() && sticky_idle_raw.is_some() {
                        return Err(invalid(
                            sticky_idle_path,
                            "stickyTtlSecs and stickyIdleSecs are mutually exclusive",
                        ));
                    }
                    if let Some(ttl) = sticky_ttl_raw {
                        if ttl == 0 {
                            return Err(invalid(
                                sticky_ttl_path,
                                "stickyTtlSecs must be a positive integer",
                            ));
                        }
                        (Some(ttl), None)
                    } else if let Some(idle) = sticky_idle_raw {
                        if idle == 0 {
                            return Err(invalid(
                                sticky_idle_path,
                                "stickyIdleSecs must be a positive integer",
                            ));
                        }
                        (None, Some(idle))
                    } else {
                        (Some(DEFAULT_STICKY_TTL_SECS), None)
                    }
                } else {
                    if sticky_ttl_raw.is_some() {
                        return Err(invalid(
                            sticky_ttl_path,
                            "stickyTtlSecs is only valid for stickySessions strategy",
                        ));
                    }
                    if sticky_idle_raw.is_some() {
                        return Err(invalid(
                            sticky_idle_path,
                            "stickyIdleSecs is only valid for stickySessions strategy",
                        ));
                    }
                    (None, None)
                };

            let weights_path = settings.field_path("weights");
            let weights = match take_object(&mut settings, "weights")? {
                Some(obj) => parse_weights(obj, &members, &weights_path)?,
                None => BTreeMap::new(),
            };
            let member_weights = members
                .iter()
                .map(|member| *weights.get(member).unwrap_or(&1))
                .collect();

            let fb_path = settings.field_path("fallbackOutbound");
            let fallback_outbound = parse_optional_fallback_outbound(&mut settings, &tag)?;
            let has_fb = fallback_outbound.is_some();
            settings.finish()?;
            (
                NativeOutboundGroupVariant::LoadBalance {
                    health_check,
                    strategy,
                    hash_key,
                    public_suffix_scope,
                    sticky_ttl_secs,
                    sticky_idle_secs,
                    weights,
                    member_weights,
                    fallback_outbound,
                    fallback_outbound_index: None,
                },
                has_fb.then_some(fb_path),
            )
        }
    };

    Ok(NativeOutboundGroupPlan {
        tag,
        kind,
        ui,
        members,
        member_indices: Vec::new(),
        caps: GroupRelayCaps::new(tcp_relay, udp_relay),
        variant,
        settings_path,
        members_path,
        fallback_path,
    })
}

fn parse_group_ui(mut ui: JsonObject) -> Result<NativeGroupUi, ConfigError> {
    let hidden = optional_bool(&mut ui, "hidden")?.unwrap_or(false);
    let icon_path = ui.field_path("icon");
    let icon = match optional_string(&mut ui, "icon")? {
        Some(value) => {
            if value.is_empty()
                || value != value.trim()
                || value.chars().any(char::is_control)
                || !(value.starts_with("https://")
                    || value.starts_with("http://")
                    || value.starts_with("data:image/"))
            {
                return Err(invalid(
                    icon_path,
                    "ui.icon must be an https://, http://, or data:image/ URI without whitespace padding or control characters",
                ));
            }
            if value.starts_with("data:image/") {
                if value.len() <= "data:image/".len() {
                    return Err(invalid(icon_path, "ui.icon data:image/ URI cannot be empty"));
                }
            } else {
                if value.chars().any(char::is_whitespace) {
                    return Err(invalid(
                        icon_path,
                        "ui.icon http:// or https:// URI must not contain whitespace",
                    ));
                }
                let uri: http::Uri = value.parse().map_err(|_| {
                    invalid(
                        &icon_path,
                        "ui.icon must be a valid http:// or https:// URI",
                    )
                })?;
                if !matches!(uri.scheme_str(), Some("http" | "https")) {
                    return Err(invalid(
                        &icon_path,
                        "ui.icon http:// or https:// URI must include a valid host",
                    ));
                }
                let Some(authority) = uri.authority() else {
                    return Err(invalid(
                        &icon_path,
                        "ui.icon http:// or https:// URI must include a valid host",
                    ));
                };
                validate_strict_http_authority(authority, &icon_path)?;
            }
            Some(value)
        }
        None => None,
    };
    ui.finish()?;
    Ok(NativeGroupUi { hidden, icon })
}

fn parse_optional_fallback_outbound(
    settings: &mut JsonObject,
    self_tag: &str,
) -> Result<Option<String>, ConfigError> {
    let path = settings.field_path("fallbackOutbound");
    let Some(fb) = optional_string(settings, "fallbackOutbound")? else {
        return Ok(None);
    };
    if fb.is_empty() {
        return Err(invalid(path, "fallbackOutbound cannot be empty"));
    }
    if fb == self_tag {
        return Err(invalid(path, "fallbackOutbound cannot reference itself"));
    }
    Ok(Some(fb))
}

fn parse_weights(
    weights_obj: JsonObject,
    members: &[String],
    weights_path: &str,
) -> Result<BTreeMap<String, u32>, ConfigError> {
    // Re-serialize through JsonObject keys via take loop: `JsonObject` supports
    // extracting from a Value map only when converted, wait — let's inspect keys via
    // Value conversion through serde_json? `weights_obj` hides `fields`, so parse via
    // direct lookup on known members plus `weights_obj.finish()`! Wait: if we look up
    // each direct member in `weights_obj`, any leftover key caught by `weights_obj.finish()`
    // means either an unknown member or unsupported field!
    // Even better: check if an unknown member exists so we return InvalidValue rather than UnsupportedField.
    let _ = weights_path;
    let mut obj = weights_obj;
    let mut out = BTreeMap::new();
    for member in members {
        if let Some(value) = obj.take_exact(member) {
            let entry_path = obj.field_path(member);
            let raw = integer(&entry_path, &value)?;
            let weight = u32::try_from(raw)
                .ok()
                .filter(|&w| w >= 1)
                .ok_or_else(|| invalid(&entry_path, "weight must be a positive 32-bit integer"))?;
            out.insert(member.clone(), weight);
        }
    }
    if let Err(err) = obj.finish() {
        return Err(invalid(
            err.path().to_owned(),
            "loadBalance weight keys must refer to direct group members",
        ));
    }
    Ok(out)
}

fn parse_health_check(mut hc: JsonObject) -> Result<NativeHealthCheckPlan, ConfigError> {
    let mut plan = NativeHealthCheckPlan::default();

    let url_path = hc.field_path("url");
    if let Some(url) = optional_string(&mut hc, "url")? {
        validate_health_check_url(&url_path, &url)?;
        plan.url = url;
    }

    let method_path = hc.field_path("method");
    if let Some(method) = optional_string(&mut hc, "method")? {
        plan.method = if method.eq_ignore_ascii_case("GET") {
            NativeHealthCheckMethod::Get
        } else if method.eq_ignore_ascii_case("HEAD") {
            NativeHealthCheckMethod::Head
        } else {
            return Err(invalid(
                method_path,
                "healthCheck.method must be \"GET\" or \"HEAD\"",
            ));
        };
    }

    if let Some(unified_delay) = optional_bool(&mut hc, "unifiedDelay")? {
        plan.unified_delay = unified_delay;
    }

    let interval_path = hc.field_path("intervalSecs");
    if let Some(value) = hc.take_exact("intervalSecs") {
        let secs = integer(&interval_path, &value)?;
        if secs == 0 {
            return Err(invalid(
                &interval_path,
                "healthCheck.intervalSecs must be greater than 0",
            ));
        }
        plan.interval_secs = secs;
    }

    let timeout_path = hc.field_path("timeoutSecs");
    if let Some(value) = hc.take_exact("timeoutSecs") {
        let secs = integer(&timeout_path, &value)?;
        if secs == 0 {
            return Err(invalid(
                &timeout_path,
                "healthCheck.timeoutSecs must be greater than 0",
            ));
        }
        plan.timeout_secs = secs;
    }
    if plan.timeout_secs > plan.interval_secs {
        return Err(invalid(
            &timeout_path,
            "healthCheck.timeoutSecs cannot exceed healthCheck.intervalSecs",
        ));
    }

    if let Some(value) = hc.take_exact("maxLatencyMs") {
        plan.max_latency_ms = integer(&hc.field_path("maxLatencyMs"), &value)?;
    }

    let idle_path = hc.field_path("idleTimeoutSecs");
    if let Some(value) = hc.take_exact("idleTimeoutSecs") {
        let secs = integer(&idle_path, &value)?;
        if secs != 0 && secs < plan.interval_secs {
            return Err(invalid(
                &idle_path,
                "healthCheck.idleTimeoutSecs must be 0 or >= intervalSecs",
            ));
        }
        plan.idle_timeout_secs = secs;
    } else if plan.idle_timeout_secs != 0 && plan.idle_timeout_secs < plan.interval_secs {
        // Default 1800s may fall below a custom large intervalSecs unless raised or zeroed.
        plan.idle_timeout_secs = plan.interval_secs;
    }

    let expected_path = hc.field_path("expectedStatus");
    if let Some(raw) = optional_string(&mut hc, "expectedStatus")? {
        plan.expected_status = parse_expected_status(&expected_path, &raw)?;
    }

    let max_failed_path = hc.field_path("maxFailedTimes");
    if let Some(value) = hc.take_exact("maxFailedTimes") {
        let raw = integer(&max_failed_path, &value)?;
        let times = u32::try_from(raw)
            .ok()
            .filter(|&v| v >= 1)
            .ok_or_else(|| {
                invalid(
                    &max_failed_path,
                    "healthCheck.maxFailedTimes must be a positive 32-bit integer",
                )
            })?;
        plan.max_failed_times = times;
    }

    hc.finish()?;
    Ok(plan)
}

fn validate_health_check_url(path: &str, raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid(
            path,
            "healthCheck.url must be a valid HTTP or HTTPS URL without whitespace or control characters",
        ));
    }
    let uri: Uri = raw
        .parse()
        .map_err(|_| invalid(path, "healthCheck.url is not a valid URI"))?;
    let Some(scheme) = uri.scheme_str() else {
        return Err(invalid(path, "healthCheck.url must include http:// or https://"));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(invalid(path, "healthCheck.url must use http:// or https://"));
    }
    let Some(authority) = uri.authority() else {
        return Err(invalid(path, "healthCheck.url must include a host"));
    };
    validate_strict_http_authority(authority, path)
}

fn parse_nonzero_ascii_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&port| port != 0)
}

fn validate_strict_http_authority(
    authority: &http::uri::Authority,
    path: &str,
) -> Result<(), ConfigError> {
    let raw = authority.as_str();
    if raw.contains('@') || authority.host().is_empty() {
        return Err(invalid(
            path,
            "URI must have a valid host and must not embed userinfo",
        ));
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let Some((ip_text, tail)) = after_open.split_once(']') else {
            return Err(invalid(path, "URI contains a malformed IPv6 host"));
        };
        if ip_text.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid(path, "URI contains an invalid IPv6 host"));
        }
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                return Err(invalid(path, "URI contains an invalid host suffix"));
            };
            if parse_nonzero_ascii_port(port_str).is_none() {
                return Err(invalid(path, "URI contains an invalid port"));
            }
        }
        return Ok(());
    }
    if raw.contains(['[', ']']) {
        return Err(invalid(path, "URI contains a malformed host"));
    }
    if let Some((host, port_str)) = raw.split_once(':') {
        if host.is_empty() {
            return Err(invalid(path, "URI must include a valid host"));
        }
        if parse_nonzero_ascii_port(port_str).is_none() {
            return Err(invalid(path, "URI contains an invalid port"));
        }
    }
    Ok(())
}

fn parse_expected_status(path: &str, raw: &str) -> Result<Vec<NativeStatusRange>, ConfigError> {
    if raw.trim().is_empty() {
        return Err(invalid(path, "expectedStatus cannot be empty"));
    }
    let mut ranges = Vec::new();
    for token in raw.split(',') {
        let part = token.trim();
        if part.is_empty() {
            return Err(invalid(
                path,
                "expectedStatus contains an empty status token",
            ));
        }
        let range = if let Some((start_s, end_s)) = part.split_once('-') {
            let min = parse_status_code(path, start_s.trim())?;
            let max = parse_status_code(path, end_s.trim())?;
            if min > max {
                return Err(invalid(
                    path,
                    "expectedStatus range lower bound cannot exceed upper bound",
                ));
            }
            NativeStatusRange { min, max }
        } else {
            let code = parse_status_code(path, part)?;
            NativeStatusRange {
                min: code,
                max: code,
            }
        };
        ranges.push(range);
    }
    Ok(ranges)
}

fn parse_status_code(path: &str, token: &str) -> Result<u16, ConfigError> {
    let code: u16 = token
        .parse()
        .map_err(|_| invalid(path, "expectedStatus contains an invalid HTTP status code"))?;
    if !(100..=599).contains(&code) {
        return Err(invalid(
            path,
            "expectedStatus codes must be in 100..=599",
        ));
    }
    Ok(code)
}

/// Validates and resolves all `outbound[].group` references, runs global 3-color DFS
/// cycle detection, and computes transitive `(supports_tcp, supports_udp)` projections.
#[allow(
    clippy::too_many_lines,
    reason = "three-pass group linker resolves member/fallback indices, runs 3-color cycle DFS, and computes transitive capability projections"
)]
pub(super) fn resolve_and_validate_groups(
    outbounds: &mut [OutboundHandlerPlan],
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let tag_to_index: HashMap<String, usize> = outbounds
        .iter()
        .enumerate()
        .map(|(index, outbound)| (outbound.tag().to_owned(), index))
        .collect();

    // Pass 1: resolve direct tag indices and forbid referencing blackhole.
    for index in 0..outbounds.len() {
        let Some(group) = outbounds.get(index).and_then(OutboundHandlerPlan::group) else {
            continue;
        };
        let members_path = group.members_path.clone();
        let fallback_path = group.fallback_path.clone();

        let mut member_indices = Vec::with_capacity(group.members.len());
        for (member_pos, member_tag) in group.members.iter().enumerate() {
            let Some(&target_idx) = tag_to_index.get(member_tag.as_str()) else {
                return Err(invalid(
                    format!("{members_path}[{member_pos}]"),
                    "outbound group member tag does not exist",
                ));
            };
            if outbounds
                .get(target_idx)
                .is_some_and(|ob| matches!(ob.protocol(), OutboundProtocolPlan::Blackhole))
            {
                return Err(invalid(
                    format!("{members_path}[{member_pos}]"),
                    "outbound group cannot reference blackhole outbound",
                ));
            }
            member_indices.push(target_idx);
        }

        let fallback_idx = if let Some(fb_tag) = group.fallback_outbound() {
            let Some(&target_idx) = tag_to_index.get(fb_tag) else {
                return Err(invalid(
                    fallback_path.as_deref().unwrap_or(&members_path),
                    "fallbackOutbound tag does not exist",
                ));
            };
            if outbounds
                .get(target_idx)
                .is_some_and(|ob| matches!(ob.protocol(), OutboundProtocolPlan::Blackhole))
            {
                return Err(invalid(
                    fallback_path.as_deref().unwrap_or(&members_path),
                    "fallbackOutbound cannot reference blackhole outbound",
                ));
            }
            Some(target_idx)
        } else {
            None
        };

        let Some(group_mut) = outbounds
            .get_mut(index)
            .and_then(OutboundHandlerPlan::group_mut)
        else {
            continue;
        };
        group_mut.member_indices = member_indices;
        match &mut group_mut.variant {
            NativeOutboundGroupVariant::Selector {
                default_member,
                default_index,
                ..
            } => {
                let Some(resolved_default) = group_mut
                    .members
                    .iter()
                    .position(|m| m == default_member)
                    .and_then(|pos| group_mut.member_indices.get(pos))
                    .copied()
                else {
                    return Err(invalid(
                        &members_path,
                        "selector default must be one of the group's direct members",
                    ));
                };
                *default_index = resolved_default;
            }
            NativeOutboundGroupVariant::UrlTest {
                fallback_outbound_index,
                ..
            }
            | NativeOutboundGroupVariant::Fallback {
                fallback_outbound_index,
                ..
            }
            | NativeOutboundGroupVariant::LoadBalance {
                fallback_outbound_index,
                ..
            } => {
                *fallback_outbound_index = fallback_idx;
            }
        }
    }

    // Pass 2: Global 3-color DFS cycle detection across members + fallbackOutbound.
    let mut color = vec![0u8; outbounds.len()];
    for start in 0..outbounds.len() {
        if color.get(start).copied() == Some(0) {
            dfs_cycle_check(start, outbounds, &mut color)?;
        }
    }

    // Pass 3: Compute memoized (supports_tcp, supports_udp, supports_icmp, members_tcp) projection in DAG order.
    let mut caps: Vec<Option<ProjectedCaps>> = vec![None; outbounds.len()];
    for idx in 0..outbounds.len() {
        let projected = compute_caps(idx, outbounds, &mut caps);
        if let Some(group_mut) = outbounds
            .get_mut(idx)
            .and_then(OutboundHandlerPlan::group_mut)
        {
            group_mut
                .caps
                .set_projected(projected.tcp(), projected.udp(), projected.icmp());
            if group_mut.kind == NativeOutboundGroupKind::UrlTest
                && (!group_mut.tcp_relay() || !projected.members_tcp())
            {
                warnings.push(ConfigWarning {
                    path: group_mut.settings_path.clone(),
                    message: "urlTest group has no TCP-capable member and cannot forward TCP traffic"
                        .into(),
                });
            }
        }
    }

    // Pass 4: Emit gentle startup warning for WireGuard endpoints whose omitted mtu defaults to 1408
    // over a non-direct dial.detour.
    super::wireguard::warn_wireguard_detour_default_mtu(outbounds, warnings);

    Ok(())
}

fn dfs_cycle_check(
    node: usize,
    outbounds: &[OutboundHandlerPlan],
    color: &mut [u8],
) -> Result<(), ConfigError> {
    let Some(outbound) = outbounds.get(node) else {
        return Ok(());
    };
    if let Some(slot) = color.get_mut(node) {
        *slot = 1;
    }
    if let Some(detour_idx) = outbound.dial_options().detour_index {
        if color.get(detour_idx).copied() == Some(1) {
            return Err(invalid(
                outbound
                    .dial_options()
                    .detour_path
                    .as_deref()
                    .unwrap_or("$.outbound[].dial.detour"),
                "dial.detour dependency cycle detected",
            ));
        }
        if color.get(detour_idx).copied() == Some(0) {
            dfs_cycle_check(detour_idx, outbounds, color)?;
        }
    }
    if let OutboundProtocolPlan::Group(group) = outbound.protocol() {
        for (pos, &next) in group.member_indices.iter().enumerate() {
            if color.get(next).copied() == Some(1) {
                return Err(invalid(
                    format!("{}[{pos}]", group.members_path),
                    "outbound group dependency cycle detected",
                ));
            }
            if color.get(next).copied() == Some(0) {
                dfs_cycle_check(next, outbounds, color)?;
            }
        }
        if let Some(fb) = group.fallback_outbound_index() {
            if color.get(fb).copied() == Some(1) {
                return Err(invalid(
                    group
                        .fallback_path
                        .as_deref()
                        .unwrap_or(&group.members_path),
                    "outbound group fallbackOutbound dependency cycle detected",
                ));
            }
            if color.get(fb).copied() == Some(0) {
                dfs_cycle_check(fb, outbounds, color)?;
            }
        }
    } else if let OutboundProtocolPlan::Hysteria2(hy2) = outbound.protocol()
        && let Some(realm) = hy2.realm()
        && let Some(detour_idx) = realm.detour_index()
    {
        if color.get(detour_idx).copied() == Some(1) {
            return Err(invalid(
                realm
                    .detour_path()
                    .unwrap_or("$.outbound[].settings.realm.detour"),
                "hysteria2 realm.detour dependency cycle detected",
            ));
        }
        if color.get(detour_idx).copied() == Some(0) {
            dfs_cycle_check(detour_idx, outbounds, color)?;
        }
    }
    if let Some(slot) = color.get_mut(node) {
        *slot = 2;
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct ProjectedCaps(u8);

impl ProjectedCaps {
    const TCP: u8 = 1 << 0;
    const UDP: u8 = 1 << 1;
    const ICMP: u8 = 1 << 2;
    const MEMBERS_TCP: u8 = 1 << 3;

    const fn with(mut self, bit: u8, enabled: bool) -> Self {
        if enabled {
            self.0 |= bit;
        }
        self
    }

    const fn leaf(tcp: bool, udp: bool, icmp: bool) -> Self {
        Self(0)
            .with(Self::TCP, tcp)
            .with(Self::UDP, udp)
            .with(Self::ICMP, icmp)
            .with(Self::MEMBERS_TCP, tcp)
    }

    const fn tcp(self) -> bool {
        (self.0 & Self::TCP) != 0
    }

    const fn udp(self) -> bool {
        (self.0 & Self::UDP) != 0
    }

    const fn icmp(self) -> bool {
        (self.0 & Self::ICMP) != 0
    }

    const fn members_tcp(self) -> bool {
        (self.0 & Self::MEMBERS_TCP) != 0
    }
}

fn compute_caps(
    node: usize,
    outbounds: &[OutboundHandlerPlan],
    memo: &mut [Option<ProjectedCaps>],
) -> ProjectedCaps {
    if let Some(cached) = memo.get(node).copied().flatten() {
        return cached;
    }
    let Some(outbound) = outbounds.get(node) else {
        return ProjectedCaps::default();
    };
    let projected = match outbound.protocol() {
        OutboundProtocolPlan::Freedom(_) => ProjectedCaps::leaf(true, true, true),
        OutboundProtocolPlan::Vless(vless) => {
            ProjectedCaps::leaf(vless.tcp_relay(), vless.udp_relay(), false)
        }
        OutboundProtocolPlan::Trojan(trojan) => {
            ProjectedCaps::leaf(trojan.tcp_relay(), trojan.udp_relay(), false)
        }
        OutboundProtocolPlan::Vmess(vmess) => {
            ProjectedCaps::leaf(vmess.tcp_relay(), vmess.udp_relay(), false)
        }
        OutboundProtocolPlan::Shadowsocks(ss) => {
            ProjectedCaps::leaf(ss.tcp_relay(), ss.udp_relay(), false)
        }
        OutboundProtocolPlan::AnyTls(anytls) => {
            ProjectedCaps::leaf(anytls.tcp_relay(), anytls.udp_relay(), false)
        }
        OutboundProtocolPlan::Hysteria2(hy2) => {
            ProjectedCaps::leaf(hy2.tcp_relay(), hy2.udp_relay(), false)
        }
        OutboundProtocolPlan::Tuic(tuic) => {
            ProjectedCaps::leaf(tuic.tcp_relay(), tuic.udp_relay(), false)
        }
        OutboundProtocolPlan::Http(_) => ProjectedCaps::leaf(true, false, false),
        OutboundProtocolPlan::Socks(socks) => {
            ProjectedCaps::leaf(socks.tcp_relay(), socks.udp_relay(), false)
        }
        OutboundProtocolPlan::Blackhole => ProjectedCaps::default(),
        OutboundProtocolPlan::VlessReverse(rev) => {
            ProjectedCaps::leaf(rev.tcp_relay(), rev.udp_relay(), false)
        }
        OutboundProtocolPlan::Wireguard(wg) => {
            ProjectedCaps::leaf(wg.settings.tcp_relay, wg.settings.udp_relay, wg.settings.icmp_relay)
        }
        OutboundProtocolPlan::Group(group) => {
            let mut m_tcp = false;
            let mut m_udp = false;
            let mut m_icmp = false;
            for &m in &group.member_indices {
                let c = compute_caps(m, outbounds, memo);
                m_tcp |= c.tcp();
                m_udp |= c.udp();
                m_icmp |= c.icmp();
            }
            let (fb_tcp, fb_udp, fb_icmp) = match group.fallback_outbound_index() {
                Some(fb) => {
                    let f = compute_caps(fb, outbounds, memo);
                    (f.tcp(), f.udp(), f.icmp())
                }
                None => (false, false, false),
            };
            ProjectedCaps::default()
                .with(ProjectedCaps::TCP, group.tcp_relay() && (m_tcp || fb_tcp))
                .with(ProjectedCaps::UDP, group.udp_relay() && (m_udp || fb_udp))
                .with(ProjectedCaps::ICMP, m_icmp || fb_icmp)
                .with(ProjectedCaps::MEMBERS_TCP, m_tcp)
        }
    };
    if let Some(slot) = memo.get_mut(node) {
        *slot = Some(projected);
    }
    projected
}

#[must_use]
pub fn outbound_supports_tcp(index: usize, outbounds: &[OutboundHandlerPlan]) -> bool {
    match outbounds.get(index).map(OutboundHandlerPlan::protocol) {
        Some(OutboundProtocolPlan::Blackhole) | None => false,
        Some(OutboundProtocolPlan::AnyTls(anytls)) => anytls.tcp_relay(),
        Some(OutboundProtocolPlan::Hysteria2(hy2)) => hy2.tcp_relay(),
        Some(OutboundProtocolPlan::Tuic(tuic)) => tuic.tcp_relay(),
        Some(OutboundProtocolPlan::Trojan(trojan)) => trojan.tcp_relay(),
        Some(OutboundProtocolPlan::Vmess(vmess)) => vmess.tcp_relay(),
        Some(OutboundProtocolPlan::Shadowsocks(ss)) => ss.tcp_relay(),
        Some(OutboundProtocolPlan::Socks(socks)) => socks.tcp_relay(),
        Some(OutboundProtocolPlan::VlessReverse(rev)) => rev.tcp_relay(),
        Some(OutboundProtocolPlan::Wireguard(wg)) => wg.settings.tcp_relay,
        Some(OutboundProtocolPlan::Vless(vless)) => vless.tcp_relay(),
        Some(OutboundProtocolPlan::Group(group)) => group.supports_tcp(),
        Some(_) => true,
    }
}

#[must_use]
pub fn outbound_supports_udp(index: usize, outbounds: &[OutboundHandlerPlan]) -> bool {
    match outbounds.get(index).map(OutboundHandlerPlan::protocol) {
        Some(OutboundProtocolPlan::Freedom(_)) => true,
        Some(OutboundProtocolPlan::Trojan(trojan)) => trojan.udp_relay(),
        Some(OutboundProtocolPlan::Vmess(vmess)) => vmess.udp_relay(),
        Some(OutboundProtocolPlan::Shadowsocks(ss)) => ss.udp_relay(),
        Some(OutboundProtocolPlan::Vless(vless)) => vless.udp_relay(),
        Some(OutboundProtocolPlan::AnyTls(anytls)) => anytls.udp_relay(),
        Some(OutboundProtocolPlan::Hysteria2(hy2)) => hy2.udp_relay(),
        Some(OutboundProtocolPlan::Tuic(tuic)) => tuic.udp_relay(),
        Some(OutboundProtocolPlan::Socks(socks)) => socks.udp_relay(),
        Some(OutboundProtocolPlan::VlessReverse(rev)) => rev.udp_relay(),
        Some(OutboundProtocolPlan::Wireguard(wg)) => wg.settings.udp_relay,
        Some(OutboundProtocolPlan::Http(_) | OutboundProtocolPlan::Blackhole) | None => false,
        Some(OutboundProtocolPlan::Group(group)) => group.supports_udp(),
    }
}

#[must_use]
pub fn outbound_supports_icmp(index: usize, outbounds: &[OutboundHandlerPlan]) -> bool {
    match outbounds.get(index).map(OutboundHandlerPlan::protocol) {
        Some(OutboundProtocolPlan::Freedom(_)) => true,
        Some(OutboundProtocolPlan::Wireguard(wg)) => wg.settings.icmp_relay,
        Some(OutboundProtocolPlan::Group(group)) => group.supports_icmp(),
        _ => false,
    }
}

/// Collects all outbound indices reachable from `root_index` (including `root_index` itself),
/// stopping at leaf protocol outbounds cleanly.
pub(super) fn collect_reachable_outbounds(
    root_index: usize,
    outbounds: &[OutboundHandlerPlan],
) -> Vec<usize> {
    let mut visited = vec![false; outbounds.len()];
    let mut stack = vec![root_index];
    let mut order = Vec::new();
    while let Some(idx) = stack.pop() {
        let Some(slot) = visited.get_mut(idx) else {
            continue;
        };
        if *slot {
            continue;
        }
        *slot = true;
        order.push(idx);
        if let Some(OutboundProtocolPlan::Group(group)) =
            outbounds.get(idx).map(OutboundHandlerPlan::protocol)
        {
            for &member in &group.member_indices {
                if visited.get(member).copied() == Some(false) {
                    stack.push(member);
                }
            }
            if let Some(fb) = group.fallback_outbound_index()
                && visited.get(fb).copied() == Some(false)
            {
                stack.push(fb);
            }
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use crate::{NativeHealthCheckMethod, parse_native_config_json};
    use serde_json::json;

    #[test]
    fn group_ui_hidden_and_health_check_method_case_insensitive() {
        let inbound = json!([{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"versions": ["5"], "udpRelay": false}
        }]);
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [
                {"tag": "d0", "protocol": "direct"},
                {
                    "tag": "u-lower",
                    "group": "urlTest",
                    "ui": {"hidden": true, "icon": "https://example.com/i.png"},
                    "settings": {
                        "members": ["d0"],
                        "healthCheck": {"method": "head"}
                    }
                },
                {
                    "tag": "u-mixed",
                    "group": "fallback",
                    "ui": {},
                    "settings": {
                        "members": ["d0"],
                        "healthCheck": {"method": "gEt"}
                    }
                }
            ],
            "route": {"final": "u-lower"}
        });
        let plan = parse_native_config_json(&doc.to_string()).unwrap();
        let u_lower = plan.outbounds()[1].group().unwrap();
        assert!(u_lower.ui().unwrap().hidden);
        assert_eq!(
            u_lower.ui().unwrap().icon.as_deref(),
            Some("https://example.com/i.png")
        );
        assert_eq!(
            u_lower.health_check().unwrap().method,
            NativeHealthCheckMethod::Head
        );

        let u_mixed = plan.outbounds()[2].group().unwrap();
        assert!(!u_mixed.ui().unwrap().hidden);
        assert_eq!(u_mixed.ui().unwrap().icon, None);
        assert_eq!(
            u_mixed.health_check().unwrap().method,
            NativeHealthCheckMethod::Get
        );

        let bad_hidden = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [
                {"tag": "d0", "protocol": "direct"},
                {"tag": "g", "group": "selector", "ui": {"hidden": "yes"}, "settings": {"members": ["d0"]}}
            ],
            "route": {"final": "g"}
        });
        let err_hidden = parse_native_config_json(&bad_hidden.to_string()).unwrap_err();
        assert!(err_hidden.to_string().contains("hidden"), "unexpected error: {err_hidden}");

        let bad_method = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [
                {"tag": "d0", "protocol": "direct"},
                {"tag": "g", "group": "urlTest", "settings": {"members": ["d0"], "healthCheck": {"method": "POST"}}}
            ],
            "route": {"final": "g"}
        });
        let err_method = parse_native_config_json(&bad_method.to_string()).unwrap_err();
        assert!(err_method.to_string().contains("method"), "unexpected error: {err_method}");
    }

    fn lb_config_doc(group_obj: &serde_json::Value) -> String {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [
                {"tag": "d0", "protocol": "direct"},
                group_obj
            ],
            "route": {"final": "g"}
        })
        .to_string()
    }

    #[test]
    fn load_balance_public_suffix_scope_defaults_and_valid_combinations() {
        use crate::{NativeOutboundGroupVariant, NativePublicSuffixScope};

        assert_eq!(NativePublicSuffixScope::All.as_str(), "all");
        assert_eq!(NativePublicSuffixScope::Icann.as_str(), "icann");

        // Omitted publicSuffixScope defaults to All across all strategies (including roundRobin/random/srcIp).
        for settings in [
            json!({"members": ["d0"]}),
            json!({"members": ["d0"], "strategy": "consistentHashing", "hashKey": "srcIp"}),
            json!({"members": ["d0"], "strategy": "stickySessions"}),
            json!({"members": ["d0"], "strategy": "roundRobin"}),
            json!({"members": ["d0"], "strategy": "random"}),
        ] {
            let doc = lb_config_doc(&json!({"tag": "g", "group": "loadBalance", "settings": settings}));
            let plan = parse_native_config_json(&doc).unwrap();
            let NativeOutboundGroupVariant::LoadBalance {
                public_suffix_scope,
                ..
            } = plan.outbounds()[1].group().unwrap().variant()
            else {
                panic!("expected LoadBalance variant");
            };
            assert_eq!(*public_suffix_scope, NativePublicSuffixScope::All);
        }

        // Explicit "all" and "icann" accepted for consistentHashing (including omitted strategy)
        // and stickySessions with omitted / "" / "dst" / "srcAndDst" / "inboundUser" hashKey.
        for (scope_str, expected_scope) in [
            ("all", NativePublicSuffixScope::All),
            ("icann", NativePublicSuffixScope::Icann),
        ] {
            for strategy in [None, Some("consistentHashing"), Some("stickySessions")] {
                for hash_key in [None, Some(""), Some("dst"), Some("srcAndDst"), Some("inboundUser")]
                {
                    let mut settings = serde_json::Map::new();
                    settings.insert("members".to_owned(), json!(["d0"]));
                    settings.insert("publicSuffixScope".to_owned(), json!(scope_str));
                    if let Some(s) = strategy {
                        settings.insert("strategy".to_owned(), json!(s));
                    }
                    if let Some(hk) = hash_key {
                        settings.insert("hashKey".to_owned(), json!(hk));
                    }
                    let doc = lb_config_doc(&json!({
                        "tag": "g",
                        "group": "loadBalance",
                        "settings": serde_json::Value::Object(settings)
                    }));
                    let plan = parse_native_config_json(&doc).unwrap_or_else(|e| {
                        panic!(
                            "expected valid config for scope={scope_str} strategy={strategy:?} hashKey={hash_key:?}: {e}"
                        )
                    });
                    let NativeOutboundGroupVariant::LoadBalance {
                        public_suffix_scope,
                        ..
                    } = plan.outbounds()[1].group().unwrap().variant()
                    else {
                        panic!("expected LoadBalance variant");
                    };
                    assert_eq!(*public_suffix_scope, expected_scope);
                }
            }
        }
    }

    #[test]
    fn load_balance_public_suffix_scope_fail_closed_rejections() {
        // 1. Unknown string values & non-string types rejected at publicSuffixScope path.
        for bad_val in [
            json!("private"),
            json!(""),
            json!("ICANN"),
            json!("ALL"),
            json!(1),
            json!(true),
            json!(null),
            json!(["all"]),
        ] {
            let doc = lb_config_doc(&json!({
                "tag": "g",
                "group": "loadBalance",
                "settings": {"members": ["d0"], "publicSuffixScope": bad_val}
            }));
            let err = parse_native_config_json(&doc).unwrap_err();
            assert!(
                err.to_string().contains("publicSuffixScope"),
                "expected publicSuffixScope path in error for {bad_val}, got: {err}"
            );
        }

        // 2. Explicit publicSuffixScope rejected with roundRobin/random strategies or hashKey: "srcIp".
        for scope in ["all", "icann"] {
            for bad_settings in [
                json!({"members": ["d0"], "strategy": "roundRobin", "publicSuffixScope": scope}),
                json!({"members": ["d0"], "strategy": "random", "publicSuffixScope": scope}),
                json!({"members": ["d0"], "hashKey": "srcIp", "publicSuffixScope": scope}),
                json!({"members": ["d0"], "strategy": "consistentHashing", "hashKey": "srcIp", "publicSuffixScope": scope}),
                json!({"members": ["d0"], "strategy": "stickySessions", "hashKey": "srcIp", "publicSuffixScope": scope}),
            ] {
                let doc = lb_config_doc(&json!({
                    "tag": "g",
                    "group": "loadBalance",
                    "settings": bad_settings
                }));
                let err = parse_native_config_json(&doc).unwrap_err();
                assert!(
                    err.to_string().contains("publicSuffixScope"),
                    "expected publicSuffixScope error for {bad_settings}, got: {err}"
                );
            }
        }

        // 3. Explicit publicSuffixScope rejected on selector / urlTest / fallback groups.
        for group_kind in ["selector", "urlTest", "fallback"] {
            let doc = lb_config_doc(&json!({
                "tag": "g",
                "group": group_kind,
                "settings": {"members": ["d0"], "publicSuffixScope": "all"}
            }));
            let err = parse_native_config_json(&doc).unwrap_err();
            assert!(
                err.to_string().contains("publicSuffixScope"),
                "expected publicSuffixScope rejection on {group_kind}, got: {err}"
            );
        }
    }

    #[test]
    fn group_vless_udp_only_projects_tcp_false_and_warns_url_test() {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in0", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [
                {
                    "tag": "vless-udp-only",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "settings": {
                        "uuid": "11111111-1111-4111-8111-111111111111",
                        "tcpRelay": false,
                        "udpRelay": true
                    }
                },
                {
                    "tag": "ut-udp-only",
                    "group": "urlTest",
                    "settings": { "members": ["vless-udp-only"] }
                }
            ],
            "route": {"final": "ut-udp-only"}
        })
        .to_string();
        let parsed = parse_native_config_json(&doc).expect("valid udp-only vless group");
        let grp = parsed
            .outbounds()
            .iter()
            .find(|o| o.tag() == "ut-udp-only")
            .and_then(super::OutboundHandlerPlan::group)
            .expect("urlTest group");
        assert!(!grp.supports_tcp());
        assert!(grp.supports_udp());
        assert!(
            parsed
                .warnings()
                .iter()
                .any(|w| w.message.contains("no TCP-capable member")),
            "expected urlTest non-TCP warning, got: {:?}",
            parsed.warnings()
        );
    }

    #[test]
    fn group_ui_icon_validates_http_uri_host_and_whitespace() {
        for ok_icon in [
            "https://example.com/icon.png",
            "http://127.0.0.1:8080/a.svg",
            "https://[::1]:8443/icon.png",
            "https://[2001:db8::1]/icon.png",
            "data:image/png;base64,iVBOR",
        ] {
            let doc = lb_config_doc(&json!({
                "tag": "g",
                "group": "selector",
                "ui": {"icon": ok_icon},
                "settings": {"members": ["d0"]}
            }));
            parse_native_config_json(&doc)
                .unwrap_or_else(|e| panic!("expected valid ui.icon {ok_icon:?}, got: {e}"));
        }

        for bad_icon in [
            "https://",
            "http://",
            "https:///missing-host.png",
            "https://:443/no-host.png",
            "https://example.com/has space.png",
            "http://example.com/has\tspace.png",
            "https://[invalid-host/icon.png",
            "https://[not-ipv6]/icon.png",
            "https://[::1]garbage:443/icon.png",
            "https://example.com:0/icon.png",
            "https://example.com:65536/icon.png",
            "https://example.com:abc/icon.png",
            "https://example.com:+443/icon.png",
            "https://example.com:/icon.png",
            "https://user:pass@example.com/icon.png",
        ] {
            let doc = lb_config_doc(&json!({
                "tag": "g",
                "group": "selector",
                "ui": {"icon": bad_icon},
                "settings": {"members": ["d0"]}
            }));
            let err = parse_native_config_json(&doc).unwrap_err();
            assert!(
                err.to_string().contains("ui.icon"),
                "expected ui.icon error for {bad_icon:?}, got: {err}"
            );
        }
    }

    #[test]
    fn health_check_url_validates_strict_ports_ipv6_and_userinfo() {
        for ok_url in [
            "http://example.com/generate_204",
            "https://example.com:8443/generate_204",
            "http://127.0.0.1:8080/ping",
            "https://[::1]/generate_204",
            "http://[2001:db8::1]:8080/ping",
        ] {
            let doc = lb_config_doc(&json!({
                "tag": "g",
                "group": "urlTest",
                "settings": {
                    "members": ["d0"],
                    "healthCheck": {"url": ok_url}
                }
            }));
            parse_native_config_json(&doc)
                .unwrap_or_else(|e| panic!("expected valid healthCheck.url {ok_url:?}, got: {e}"));
        }

        for bad_url in [
            "http://example.com:0/ping",
            "http://example.com:65536/ping",
            "http://example.com:abc/ping",
            "http://example.com:+80/ping",
            "http://example.com:/ping",
            "http://[::1]:0/ping",
            "http://[::1]:65536/ping",
            "http://[::1]:+80/ping",
            "http://[::1]garbage/ping",
            "http://[::1]garbage:80/ping",
            "http://[not-ipv6]/ping",
            "http://user@example.com/ping",
            "http://user@example.com:80/ping",
        ] {
            let doc = lb_config_doc(&json!({
                "tag": "g",
                "group": "urlTest",
                "settings": {
                    "members": ["d0"],
                    "healthCheck": {"url": bad_url}
                }
            }));
            let err = parse_native_config_json(&doc).unwrap_err();
            assert!(
                err.to_string().contains("healthCheck.url"),
                "expected healthCheck.url error for {bad_url:?}, got: {err}"
            );
        }
    }
}
