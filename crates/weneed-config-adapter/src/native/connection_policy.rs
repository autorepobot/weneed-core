// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

use super::{integer, invalid, optional_bool, optional_string, take_object};

pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_CONN_IDLE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_UPLINK_ONLY_SECS: u64 = 5;
pub const DEFAULT_DOWNLINK_ONLY_SECS: u64 = 10;
pub const DEFAULT_UDP_IDLE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_BIND_WAIT_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_IPV6_PREFIX_LEN: u8 = 64;

/// Action taken when `general.connectionPolicy.ipLimit.maxIps` is exceeded.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativeIpLimitAction {
    #[default]
    EvictOldest,
    Reject,
}

impl NativeIpLimitAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EvictOldest => "evictOldest",
            Self::Reject => "reject",
        }
    }
}

/// Validated `ipLimit` sub-object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeIpLimitPlan {
    pub max_ips: usize,
    pub action: NativeIpLimitAction,
    pub grace_secs: u64,
    pub ipv6_prefix_len: u8,
}

impl Default for NativeIpLimitPlan {
    fn default() -> Self {
        Self {
            max_ips: 0,
            action: NativeIpLimitAction::EvictOldest,
            grace_secs: 0,
            ipv6_prefix_len: DEFAULT_IPV6_PREFIX_LEN,
        }
    }
}

/// Validated `rateLimit` token-bucket sub-object.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeRateLimitPlan {
    pub upload_bytes_per_sec: u64,
    pub download_bytes_per_sec: u64,
    pub upload_burst_bytes: u64,
    pub download_burst_bytes: u64,
}

impl NativeRateLimitPlan {
    #[must_use]
    pub const fn effective_upload_burst(self) -> u64 {
        if self.upload_bytes_per_sec == 0 {
            0
        } else if self.upload_burst_bytes == 0 {
            self.upload_bytes_per_sec
        } else {
            self.upload_burst_bytes
        }
    }

    #[must_use]
    pub const fn effective_download_burst(self) -> u64 {
        if self.download_bytes_per_sec == 0 {
            0
        } else if self.download_burst_bytes == 0 {
            self.download_bytes_per_sec
        } else {
            self.download_burst_bytes
        }
    }
}

/// Complete set of scalar/object connection-policy parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativePolicyValues {
    pub connect_timeout_secs: u64,
    pub handshake_timeout_secs: u64,
    pub conn_idle_timeout_secs: u64,
    pub uplink_only_secs: u64,
    pub downlink_only_secs: u64,
    pub udp_idle_timeout_secs: u64,
    pub bind_wait_timeout_secs: u64,
    pub buffer_bytes: usize,
    pub max_user_connections: usize,
    /// Additional routed echo concurrency per authenticated `WireGuard` peer.
    pub max_icmp_echo_tasks: Option<super::IcmpEchoLimit>,
    pub ip_limit: NativeIpLimitPlan,
    pub rate_limit: NativeRateLimitPlan,
}

impl Default for NativePolicyValues {
    fn default() -> Self {
        Self {
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            handshake_timeout_secs: DEFAULT_HANDSHAKE_TIMEOUT_SECS,
            conn_idle_timeout_secs: DEFAULT_CONN_IDLE_TIMEOUT_SECS,
            uplink_only_secs: DEFAULT_UPLINK_ONLY_SECS,
            downlink_only_secs: DEFAULT_DOWNLINK_ONLY_SECS,
            udp_idle_timeout_secs: DEFAULT_UDP_IDLE_TIMEOUT_SECS,
            bind_wait_timeout_secs: DEFAULT_BIND_WAIT_TIMEOUT_SECS,
            buffer_bytes: 0,
            max_user_connections: 0,
            max_icmp_echo_tasks: None,
            ip_limit: NativeIpLimitPlan::default(),
            rate_limit: NativeRateLimitPlan::default(),
        }
    }
}

/// Resolved named profile plus explicit non-zero fields for outbound `minNonZero` tightening.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativePolicyProfile {
    pub values: NativePolicyValues,
    pub explicit_handshake_secs: Option<NonZeroU64>,
    pub explicit_conn_idle_secs: Option<NonZeroU64>,
    pub explicit_uplink_only_secs: Option<NonZeroU64>,
    pub explicit_downlink_only_secs: Option<NonZeroU64>,
    pub explicit_udp_idle_secs: Option<NonZeroU64>,
    pub explicit_buffer_bytes: Option<NonZeroUsize>,
}

/// Effective idle/half-close/buffer baseline after `minNonZero(inbound, outbound)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MergedSessionPolicy {
    pub conn_idle_timeout_secs: u64,
    pub uplink_only_secs: u64,
    pub downlink_only_secs: u64,
    pub udp_idle_timeout_secs: u64,
    pub buffer_bytes: usize,
}

/// Validated `general.connectionPolicy` plan.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeConnectionPolicyPlan {
    pub global: NativePolicyValues,
    pub explicit_global_handshake_secs: Option<NonZeroU64>,
    pub profiles: BTreeMap<Box<str>, NativePolicyProfile>,
}

impl NativeConnectionPolicyPlan {
    #[must_use]
    pub fn profile(&self, name: &str) -> Option<&NativePolicyProfile> {
        self.profiles.get(name)
    }

    #[must_use]
    pub fn inbound_values(
        &self,
        inbound_policy: Option<&str>,
        user_policy: Option<&str>,
    ) -> &NativePolicyValues {
        user_policy
            .and_then(|name| self.profiles.get(name))
            .or_else(|| inbound_policy.and_then(|name| self.profiles.get(name)))
            .map_or(&self.global, |profile| &profile.values)
    }

    #[must_use]
    pub fn inbound_handshake_timeout(
        &self,
        inbound_policy: Option<&str>,
        security_handshake_secs: Option<u64>,
    ) -> Duration {
        let secs = security_handshake_secs.unwrap_or_else(|| {
            inbound_policy
                .and_then(|name| self.profiles.get(name))
                .map_or(self.global.handshake_timeout_secs, |p| {
                    p.values.handshake_timeout_secs
                })
        });
        Duration::from_secs(secs.max(1))
    }

    /// Returns an explicitly configured `handshakeTimeoutSecs` from the referenced
    /// inbound profile or `general.connectionPolicy`, or `None` when both omitted it.
    #[must_use]
    pub fn explicit_inbound_handshake_timeout_secs(
        &self,
        inbound_policy: Option<&str>,
    ) -> Option<u64> {
        inbound_policy
            .and_then(|name| self.profiles.get(name))
            .and_then(|p| p.explicit_handshake_secs)
            .or(self.explicit_global_handshake_secs)
            .map(NonZeroU64::get)
    }

    /// Returns an explicitly configured `handshakeTimeoutSecs` from the referenced
    /// outbound profile or `general.connectionPolicy`, or `None` when both omitted it.
    #[must_use]
    pub fn explicit_outbound_handshake_timeout_secs(
        &self,
        outbound_policy: Option<&str>,
    ) -> Option<u64> {
        outbound_policy
            .and_then(|name| self.profiles.get(name))
            .and_then(|p| p.explicit_handshake_secs)
            .or(self.explicit_global_handshake_secs)
            .map(NonZeroU64::get)
    }

    #[must_use]
    pub fn outbound_connect_timeout(
        &self,
        outbound_policy: Option<&str>,
        dial_connect_secs: Option<u64>,
    ) -> Duration {
        let secs = dial_connect_secs.unwrap_or_else(|| {
            outbound_policy
                .and_then(|name| self.profiles.get(name))
                .map_or(self.global.connect_timeout_secs, |p| {
                    p.values.connect_timeout_secs
                })
        });
        Duration::from_secs(secs.max(1))
    }

    #[must_use]
    pub fn outbound_handshake_timeout(
        &self,
        outbound_policy: Option<&str>,
        security_handshake_secs: Option<u64>,
    ) -> Duration {
        let secs = security_handshake_secs.unwrap_or_else(|| {
            outbound_policy
                .and_then(|name| self.profiles.get(name))
                .map_or(self.global.handshake_timeout_secs, |p| {
                    p.values.handshake_timeout_secs
                })
        });
        Duration::from_secs(secs.max(1))
    }

    #[must_use]
    pub fn merge_session_policy(
        &self,
        inbound_policy: Option<&str>,
        user_policy: Option<&str>,
        outbound_policy: Option<&str>,
    ) -> MergedSessionPolicy {
        let base = self.inbound_values(inbound_policy, user_policy);
        self.tighten_admitted_policy(base, outbound_policy)
    }

    /// Apply the selected outbound's explicit restrictions to the exact
    /// inbound policy retained at admission, even across live user updates.
    #[must_use]
    pub fn tighten_admitted_policy(
        &self,
        base: &NativePolicyValues,
        outbound_policy: Option<&str>,
    ) -> MergedSessionPolicy {
        let Some(out_prof) = outbound_policy.and_then(|name| self.profiles.get(name)) else {
            return MergedSessionPolicy {
                conn_idle_timeout_secs: base.conn_idle_timeout_secs,
                uplink_only_secs: base.uplink_only_secs,
                downlink_only_secs: base.downlink_only_secs,
                udp_idle_timeout_secs: base.udp_idle_timeout_secs,
                buffer_bytes: base.buffer_bytes,
            };
        };
        MergedSessionPolicy {
            conn_idle_timeout_secs: min_non_zero_u64(
                base.conn_idle_timeout_secs,
                out_prof.explicit_conn_idle_secs,
            ),
            uplink_only_secs: min_non_zero_u64(
                base.uplink_only_secs,
                out_prof.explicit_uplink_only_secs,
            ),
            downlink_only_secs: min_non_zero_u64(
                base.downlink_only_secs,
                out_prof.explicit_downlink_only_secs,
            ),
            udp_idle_timeout_secs: min_non_zero_u64(
                base.udp_idle_timeout_secs,
                out_prof.explicit_udp_idle_secs,
            ),
            buffer_bytes: min_non_zero_usize(base.buffer_bytes, out_prof.explicit_buffer_bytes),
        }
    }
}

const fn min_non_zero_u64(baseline: u64, outbound_explicit: Option<NonZeroU64>) -> u64 {
    match outbound_explicit {
        None => baseline,
        Some(o) if baseline == 0 => o.get(),
        Some(o) => {
            if baseline < o.get() {
                baseline
            } else {
                o.get()
            }
        }
    }
}

const fn min_non_zero_usize(baseline: usize, outbound_explicit: Option<NonZeroUsize>) -> usize {
    match outbound_explicit {
        None => baseline,
        Some(o) if baseline == 0 => o.get(),
        Some(o) => {
            if baseline < o.get() {
                baseline
            } else {
                o.get()
            }
        }
    }
}

/// Shared per-account admission/validity controls on `users[]` (SOCKS / VLESS).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAccountControl {
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
    pub policy: Option<Box<str>>,
}

impl Default for NativeAccountControl {
    fn default() -> Self {
        Self {
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
        }
    }
}

impl NativeAccountControl {
    #[must_use]
    pub const fn is_active_at(&self, now_unix_ms: i64) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(nb) = self.not_before_unix_ms
            && now_unix_ms < nb
        {
            return false;
        }
        if let Some(exp) = self.expires_at_unix_ms
            && now_unix_ms >= exp
        {
            return false;
        }
        true
    }
}

/// Validates referenced `policy` profile names and emits warnings for unused profiles.
#[derive(Debug, Default)]
pub(super) struct PolicyReferences {
    declared: BTreeMap<Box<str>, String>,
    used: HashSet<Box<str>>,
}

impl PolicyReferences {
    pub(super) fn from_plan(plan: &NativeConnectionPolicyPlan) -> Self {
        let declared = plan
            .profiles
            .keys()
            .map(|name| {
                (
                    name.clone(),
                    format!("$.general.connectionPolicy.profiles.{name}"),
                )
            })
            .collect();
        Self {
            declared,
            used: HashSet::new(),
        }
    }

    pub(super) fn link_optional(
        &mut self,
        object: &mut JsonObject,
    ) -> Result<Option<Box<str>>, ConfigError> {
        let path = object.field_path("policy");
        let Some(name) = optional_string(object, "policy")? else {
            return Ok(None);
        };
        if name.is_empty() || !self.declared.contains_key(name.as_str()) {
            return Err(invalid(&path, "unknown connectionPolicy profile name"));
        }
        let boxed: Box<str> = name.into_boxed_str();
        self.used.insert(boxed.clone());
        Ok(Some(boxed))
    }

    pub(super) fn warn_unused(&self, warnings: &mut Vec<ConfigWarning>) {
        for (name, path) in &self.declared {
            if !self.used.contains(name) {
                warnings.push(ConfigWarning {
                    path: path.clone(),
                    message: format!("connectionPolicy profile '{name}' is declared but unused").into(),
                });
            }
        }
    }
}

pub(super) fn parse(
    general: &mut JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeConnectionPolicyPlan, ConfigError> {
    let Some(mut obj) = take_object(general, "connectionPolicy")? else {
        return Ok(NativeConnectionPolicyPlan::default());
    };
    let parsed_global = parse_values(&mut obj, NativePolicyValues::default(), true, warnings)?;
    let global = parsed_global.values;

    let mut profiles = BTreeMap::new();
    if let Some(profiles_obj) = take_object(&mut obj, "profiles")? {
        let (profiles_path, profiles_map) = profiles_obj.into_fields();
        for (name, val) in profiles_map {
            let entry_path = crate::json::field_path(&profiles_path, &name);
            if name.is_empty() {
                return Err(invalid(&entry_path, "profile name cannot be empty"));
            }
            let mut prof_obj = JsonObject::from_value(val, entry_path)?;
            if prof_obj.get_exact("profiles").is_some()
                || prof_obj.contains_key_ignore_case("profiles")
            {
                return Err(invalid(
                    prof_obj.field_path("profiles"),
                    "nested profiles are not allowed inside a connectionPolicy profile",
                ));
            }
            let parsed = parse_values(&mut prof_obj, global, false, warnings)?;
            prof_obj.finish()?;
            profiles.insert(
                name.into_boxed_str(),
                NativePolicyProfile {
                    values: parsed.values,
                    explicit_handshake_secs: parsed.explicit_handshake_secs,
                    explicit_conn_idle_secs: parsed.explicit_conn_idle_secs,
                    explicit_uplink_only_secs: parsed.explicit_uplink_only_secs,
                    explicit_downlink_only_secs: parsed.explicit_downlink_only_secs,
                    explicit_udp_idle_secs: parsed.explicit_udp_idle_secs,
                    explicit_buffer_bytes: parsed.explicit_buffer_bytes,
                },
            );
        }
    }

    obj.finish()?;
    Ok(NativeConnectionPolicyPlan {
        global,
        explicit_global_handshake_secs: parsed_global.explicit_handshake_secs,
        profiles,
    })
}

struct ParsedValues {
    values: NativePolicyValues,
    explicit_handshake_secs: Option<NonZeroU64>,
    explicit_conn_idle_secs: Option<NonZeroU64>,
    explicit_uplink_only_secs: Option<NonZeroU64>,
    explicit_downlink_only_secs: Option<NonZeroU64>,
    explicit_udp_idle_secs: Option<NonZeroU64>,
    explicit_buffer_bytes: Option<NonZeroUsize>,
}

fn take_positive_secs(
    obj: &mut JsonObject,
    field: &str,
    default: u64,
) -> Result<u64, ConfigError> {
    let path = obj.field_path(field);
    let Some(val) = obj.take_exact(field) else {
        return Ok(default);
    };
    let v = integer(&path, &val)?;
    if v == 0 {
        return Err(invalid(&path, "timeout must be greater than 0"));
    }
    Ok(v)
}

fn take_nonneg_u64(
    obj: &mut JsonObject,
    field: &str,
    default: u64,
) -> Result<(u64, Option<u64>), ConfigError> {
    let path = obj.field_path(field);
    let Some(val) = obj.take_exact(field) else {
        return Ok((default, None));
    };
    let v = integer(&path, &val)?;
    Ok((v, Some(v)))
}

fn take_nonneg_usize(
    obj: &mut JsonObject,
    field: &str,
    default: usize,
) -> Result<(usize, Option<usize>), ConfigError> {
    let path = obj.field_path(field);
    let Some(val) = obj.take_exact(field) else {
        return Ok((default, None));
    };
    let raw = integer(&path, &val)?;
    let v = usize::try_from(raw).map_err(|_| invalid(&path, "value exceeds platform usize"))?;
    Ok((v, Some(v)))
}

fn parse_values(
    obj: &mut JsonObject,
    base: NativePolicyValues,
    _is_global: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedValues, ConfigError> {
    let connect_timeout_secs =
        take_positive_secs(obj, "connectTimeoutSecs", base.connect_timeout_secs)?;
    let explicit_hs = obj.get_exact("handshakeTimeoutSecs").is_some();
    let handshake_timeout_secs =
        take_positive_secs(obj, "handshakeTimeoutSecs", base.handshake_timeout_secs)?;
    let (conn_idle_timeout_secs, exp_idle) =
        take_nonneg_u64(obj, "connIdleTimeoutSecs", base.conn_idle_timeout_secs)?;
    let (uplink_only_secs, exp_uplink) =
        take_nonneg_u64(obj, "uplinkOnlySecs", base.uplink_only_secs)?;
    let (downlink_only_secs, exp_downlink) =
        take_nonneg_u64(obj, "downlinkOnlySecs", base.downlink_only_secs)?;
    let (udp_idle_timeout_secs, exp_udp) =
        take_nonneg_u64(obj, "udpIdleTimeoutSecs", base.udp_idle_timeout_secs)?;
    let bind_wait_timeout_secs =
        take_positive_secs(obj, "bindWaitTimeoutSecs", base.bind_wait_timeout_secs)?;
    let (buffer_bytes, exp_buf) = take_nonneg_usize(obj, "bufferBytes", base.buffer_bytes)?;
    if let Some(explicit) = exp_buf
        && explicit != 0
        && !(1024..=4 * 1024 * 1024).contains(&explicit)
    {
        return Err(invalid(
            obj.field_path("bufferBytes"),
            "bufferBytes must be 0 (auto) or in 1024..=4194304 bytes",
        ));
    }
    let (max_user_connections, _) =
        take_nonneg_usize(obj, "maxUserConnections", base.max_user_connections)?;
    let max_icmp_echo_tasks = super::IcmpEchoLimit::policy(obj, base.max_icmp_echo_tasks)?;

    let ip_limit = if let Some(ip_obj) = take_object(obj, "ipLimit")? {
        parse_ip_limit(ip_obj, warnings)?
    } else {
        base.ip_limit
    };
    let rate_limit = if let Some(rate_obj) = take_object(obj, "rateLimit")? {
        parse_rate_limit(rate_obj, warnings)?
    } else {
        base.rate_limit
    };

    Ok(ParsedValues {
        values: NativePolicyValues {
            connect_timeout_secs,
            handshake_timeout_secs,
            conn_idle_timeout_secs,
            uplink_only_secs,
            downlink_only_secs,
            udp_idle_timeout_secs,
            bind_wait_timeout_secs,
            buffer_bytes,
            max_user_connections,
            max_icmp_echo_tasks,
            ip_limit,
            rate_limit,
        },
        explicit_handshake_secs: explicit_hs
            .then(|| NonZeroU64::new(handshake_timeout_secs))
            .flatten(),
        explicit_conn_idle_secs: exp_idle.and_then(NonZeroU64::new),
        explicit_uplink_only_secs: exp_uplink.and_then(NonZeroU64::new),
        explicit_downlink_only_secs: exp_downlink.and_then(NonZeroU64::new),
        explicit_udp_idle_secs: exp_udp.and_then(NonZeroU64::new),
        explicit_buffer_bytes: exp_buf.and_then(NonZeroUsize::new),
    })
}

fn parse_ip_limit(
    mut obj: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeIpLimitPlan, ConfigError> {
    let max_path = obj.field_path("maxIps");
    let max_ips = if let Some(val) = obj.take_exact("maxIps") {
        let raw = integer(&max_path, &val)?;
        usize::try_from(raw).map_err(|_| invalid(&max_path, "maxIps exceeds platform usize"))?
    } else {
        0
    };

    let mut other_explicit = false;
    let action_path = obj.field_path("action");
    let action = match optional_string(&mut obj, "action")? {
        Some(raw) => {
            other_explicit = true;
            match raw.as_str() {
                "evictOldest" => NativeIpLimitAction::EvictOldest,
                "reject" => NativeIpLimitAction::Reject,
                _ => {
                    return Err(invalid(
                        &action_path,
                        "ipLimit.action must be \"evictOldest\" or \"reject\"",
                    ));
                }
            }
        }
        None => NativeIpLimitAction::EvictOldest,
    };

    let grace_path = obj.field_path("graceSecs");
    let grace_secs = if let Some(val) = obj.take_exact("graceSecs") {
        other_explicit = true;
        integer(&grace_path, &val)?
    } else {
        0
    };

    let prefix_path = obj.field_path("ipv6PrefixLen");
    let ipv6_prefix_len = if let Some(val) = obj.take_exact("ipv6PrefixLen") {
        other_explicit = true;
        let raw = integer(&prefix_path, &val)?;
        u8::try_from(raw)
            .ok()
            .filter(|&len| (1..=128).contains(&len))
            .ok_or_else(|| invalid(&prefix_path, "ipv6PrefixLen must be in 1..=128"))?
    } else {
        DEFAULT_IPV6_PREFIX_LEN
    };

    obj.finish()?;

    if max_ips == 0 && other_explicit {
        warnings.push(ConfigWarning {
            path: max_path,
            message: "ipLimit.maxIps is 0 (disabled); sibling ipLimit fields are ignored".into(),
        });
    }

    Ok(NativeIpLimitPlan {
        max_ips,
        action,
        grace_secs,
        ipv6_prefix_len,
    })
}

fn parse_rate_limit(
    mut obj: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeRateLimitPlan, ConfigError> {
    let up_rate_path = obj.field_path("uploadBytesPerSec");
    let upload_bytes_per_sec = obj
        .take_exact("uploadBytesPerSec")
        .map(|v| integer(&up_rate_path, &v))
        .transpose()?
        .unwrap_or(0);

    let dn_rate_path = obj.field_path("downloadBytesPerSec");
    let download_bytes_per_sec = obj
        .take_exact("downloadBytesPerSec")
        .map(|v| integer(&dn_rate_path, &v))
        .transpose()?
        .unwrap_or(0);

    let up_burst_path = obj.field_path("uploadBurstBytes");
    let up_burst_opt = obj
        .take_exact("uploadBurstBytes")
        .map(|v| integer(&up_burst_path, &v))
        .transpose()?;
    let upload_burst_bytes = up_burst_opt.unwrap_or(0);

    let dn_burst_path = obj.field_path("downloadBurstBytes");
    let dn_burst_opt = obj
        .take_exact("downloadBurstBytes")
        .map(|v| integer(&dn_burst_path, &v))
        .transpose()?;
    let download_burst_bytes = dn_burst_opt.unwrap_or(0);

    obj.finish()?;

    if upload_bytes_per_sec == 0 && up_burst_opt.is_some_and(|b| b > 0) {
        warnings.push(ConfigWarning {
            path: up_burst_path.clone(),
            message: "uploadBurstBytes has no effect when uploadBytesPerSec is 0".into(),
        });
    } else if upload_bytes_per_sec > 0 && matches!(up_burst_opt, Some(b) if b > 0 && b < 1500) {
        warnings.push(ConfigWarning {
            path: up_burst_path,
            message: "uploadBurstBytes below 1500 bytes may drop standard MTU UDP datagrams".into(),
        });
    }

    if download_bytes_per_sec == 0 && dn_burst_opt.is_some_and(|b| b > 0) {
        warnings.push(ConfigWarning {
            path: dn_burst_path.clone(),
            message: "downloadBurstBytes has no effect when downloadBytesPerSec is 0".into(),
        });
    } else if download_bytes_per_sec > 0 && matches!(dn_burst_opt, Some(b) if b > 0 && b < 1500) {
        warnings.push(ConfigWarning {
            path: dn_burst_path,
            message: "downloadBurstBytes below 1500 bytes may drop standard MTU UDP datagrams".into(),
        });
    }

    Ok(NativeRateLimitPlan {
        upload_bytes_per_sec,
        download_bytes_per_sec,
        upload_burst_bytes,
        download_burst_bytes,
    })
}

pub(super) fn take_positive_timeout(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<u64>, ConfigError> {
    let path = object.field_path(field);
    let Some(val) = object.take_exact(field) else {
        return Ok(None);
    };
    let raw = integer(&path, &val)?;
    if raw == 0 {
        return Err(invalid(&path, "timeout must be greater than 0"));
    }
    Ok(Some(raw))
}

pub(super) fn parse_account_control(
    user: &mut JsonObject,
    policy_refs: &mut PolicyReferences,
    startup_now_ms: i64,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeAccountControl, ConfigError> {
    let enabled_path = user.field_path("enabled");
    let enabled = optional_bool(user, "enabled")?.unwrap_or(true);
    let policy = policy_refs.link_optional(user)?;

    let nb_path = user.field_path("notBefore");
    let not_before_unix_ms = optional_string(user, "notBefore")?
        .map(|s| parse_rfc3339_unix_ms(&s).map_err(|msg| invalid(&nb_path, msg)))
        .transpose()?;

    let exp_path = user.field_path("expiresAt");
    let expires_at_unix_ms = optional_string(user, "expiresAt")?
        .map(|s| parse_rfc3339_unix_ms(&s).map_err(|msg| invalid(&exp_path, msg)))
        .transpose()?;

    if let (Some(nb), Some(exp)) = (not_before_unix_ms, expires_at_unix_ms)
        && exp <= nb
    {
        return Err(invalid(
            &exp_path,
            "account expiresAt must be strictly after notBefore",
        ));
    }

    if !enabled {
        warnings.push(ConfigWarning {
            path: enabled_path,
            message: "account is disabled".into(),
        });
    } else if expires_at_unix_ms.is_some_and(|exp| exp <= startup_now_ms) {
        warnings.push(ConfigWarning {
            path: exp_path,
            message: "account expiresAt is already in the past at startup".into(),
        });
    }

    Ok(NativeAccountControl {
        enabled,
        not_before_unix_ms,
        expires_at_unix_ms,
        policy,
    })
}

pub(super) fn current_system_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Parses an RFC 3339 timestamp with explicit `Z` or `[+-]HH:MM` offset into Unix milliseconds.
///
/// # Errors
/// Returns a static diagnostic string if the timestamp syntax, calendar date/time fields, or timezone offset are invalid.
pub fn parse_rfc3339_unix_ms(input: &str) -> Result<i64, &'static str> {
    if input.len() < 20 {
        return Err("RFC 3339 timestamp requires date, time, and timezone offset");
    }
    let Some((head, mut rest)) = input.as_bytes().split_first_chunk::<19>() else {
        return Err("RFC 3339 timestamp requires date, time, and timezone offset");
    };
    let [
        y0, y1, y2, y3, year_dash, mo0, mo1, month_dash, d0, d1,
        time_marker, h0, h1, hour_colon, mi0, mi1, minute_colon, sc0, sc1,
    ] = *head;
    if year_dash != b'-' || month_dash != b'-' || !matches!(time_marker, b'T' | b't') {
        return Err("invalid RFC 3339 date/time separator");
    }
    if hour_colon != b':' || minute_colon != b':' {
        return Err("invalid RFC 3339 time separator");
    }
    let year: i64 = i64::from(parse_digits(&[y0, y1, y2, y3])?);
    let month: u32 = parse_digits(&[mo0, mo1])?;
    let day: u32 = parse_digits(&[d0, d1])?;
    let hour: u32 = parse_digits(&[h0, h1])?;
    let minute: u32 = parse_digits(&[mi0, mi1])?;
    let second: u32 = parse_digits(&[sc0, sc1])?;

    if !(1..=12).contains(&month) {
        return Err("RFC 3339 month out of range");
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err("RFC 3339 day out of range for month");
    }
    if hour > 23 || minute > 59 || second > 60 {
        return Err("RFC 3339 hour/minute/second out of range");
    }
    let effective_sec = i64::from(second.min(59));

    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let mut frac_ms = 0_i64;
        let mut mul = 100_i64;
        let mut digits = 0usize;
        let mut cur = after_dot;
        while let Some((&b, tail)) = cur.split_first() {
            if !b.is_ascii_digit() {
                break;
            }
            if mul > 0 {
                frac_ms += i64::from(b - b'0') * mul;
                mul /= 10;
            }
            digits += 1;
            cur = tail;
        }
        if digits == 0 {
            return Err("RFC 3339 fractional second requires digits");
        }
        millis = frac_ms;
        rest = cur;
    }

    let Some((&tz_tag, after_tz)) = rest.split_first() else {
        return Err("RFC 3339 timestamp requires an explicit timezone offset");
    };

    let (offset_secs, trailing): (i64, &[u8]) = match tz_tag {
        b'Z' | b'z' => (0, after_tz),
        b'+' | b'-' => {
            let sign: i64 = if tz_tag == b'+' { 1 } else { -1 };
            let Some((&[oh0, oh1, b':', om0, om1], tail)) = after_tz.split_first_chunk::<5>() else {
                return Err("RFC 3339 numeric offset must be +HH:MM or -HH:MM");
            };
            if !tail.is_empty() {
                return Err("RFC 3339 numeric offset must be +HH:MM or -HH:MM");
            }
            let oh: u32 = parse_digits(&[oh0, oh1])?;
            let om: u32 = parse_digits(&[om0, om1])?;
            if oh > 23 || om > 59 {
                return Err("RFC 3339 offset hour/minute out of range");
            }
            (sign * (i64::from(oh) * 3600 + i64::from(om) * 60), tail)
        }
        _ => return Err("RFC 3339 timestamp requires an explicit timezone offset"),
    };

    if !trailing.is_empty() {
        return Err("unexpected trailing characters in RFC 3339 timestamp");
    }

    let days = days_from_civil(year, i64::from(month), i64::from(day));
    if second == 60 {
        let leap_base_secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + 59
            - offset_secs;
        let utc_day = leap_base_secs.div_euclid(86_400);
        let utc_tod = leap_base_secs.rem_euclid(86_400);
        // RFC 3339 section 5.7 specifies UTC month ends. This checks
        // placement only, independently of announced leap-second dates.
        let is_leap_day = (year - 1..=year + 1).any(|y| {
            (1..=12).any(|m| utc_day + 1 == days_from_civil(y, m, 1))
        });
        if utc_tod != 86_399 || !is_leap_day {
            return Err("RFC 3339 leap second is only valid at a month-end UTC leap second point");
        }
    }
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + effective_sec
        - offset_secs;
    Ok(secs * 1000 + millis)
}

fn parse_digits(slice: &[u8]) -> Result<u32, &'static str> {
    let mut val = 0_u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err("expected ASCII digits in RFC 3339 timestamp");
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Ok(val)
}

const fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

const fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

const fn days_from_civil(mut y: i64, m: i64, d: i64) -> i64 {
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const ACCOUNT_ID_HEX: &[u8; 16] = b"0123456789abcdef";

fn append_hex_prefix_6(out: &mut String, digest: &[u8; 32]) {
    for &b in digest.iter().take(6) {
        if let (Some(&hi), Some(&lo)) = (
            ACCOUNT_ID_HEX.get(usize::from(b >> 4)),
            ACCOUNT_ID_HEX.get(usize::from(b & 0x0f)),
        ) {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
}

/// Derives non-credential stable VLESS `accountId`: `vless:<sha256_hex_12>`.
#[must_use]
pub fn vless_account_id(uuid: &[u8; 16]) -> Box<str> {
    let digest = sha256_bytes(uuid);
    let mut out = String::with_capacity(6 + 12);
    out.push_str("vless:");
    append_hex_prefix_6(&mut out, &digest);
    out.into_boxed_str()
}

/// Derives non-credential stable `VMess` `accountId`: `vmess:<sha256_hex_12>`.
#[must_use]
pub fn vmess_account_id(uuid: &[u8; 16]) -> Box<str> {
    let canonical = crate::vless::format_canonical_vless_uuid(uuid);
    let preimage = format!("weneed-account-id:vmess:{canonical}");
    let digest = sha256_bytes(preimage.as_bytes());
    let mut out = String::with_capacity(6 + 12);
    out.push_str("vmess:");
    append_hex_prefix_6(&mut out, &digest);
    out.into_boxed_str()
}

pub(crate) fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
        0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
        0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
        0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
        0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
        0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];
    // Keep the final one or two padding blocks on the stack, including for large rule files.
    let (blocks, remainder) = input.as_chunks::<64>();
    let mut tail = [0_u8; 128];
    let end = if remainder.len() < 56 { 64 } else { 128 };
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    let bit_len = (input.len() as u64).wrapping_mul(8);
    tail[end - 8..end].copy_from_slice(&bit_len.to_be_bytes());
    let mut schedule = [0u32; 64];
    for block in blocks.iter().chain(tail[..end].as_chunks::<64>().0) {
        for (dst, &word_bytes) in schedule.iter_mut().zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(word_bytes);
        }
        for i in 16..64 {
            if let (Some(&w15), Some(&w2), Some(&w16), Some(&w7)) = (
                schedule.get(i - 15),
                schedule.get(i - 2),
                schedule.get(i - 16),
                schedule.get(i - 7),
            ) {
                let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
                let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
                if let Some(slot) = schedule.get_mut(i) {
                    *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
                }
            }
        }
        let [
            mut h0,
            mut h1,
            mut h2,
            mut h3,
            mut h4,
            mut h5,
            mut h6,
            mut h7,
        ] = state;
        for (&k_word, &w_word) in K.iter().zip(&schedule) {
            let s1 = h4.rotate_right(6) ^ h4.rotate_right(11) ^ h4.rotate_right(25);
            let ch = (h4 & h5) ^ ((!h4) & h6);
            let temp1 = h7
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_word)
                .wrapping_add(w_word);
            let s0 = h0.rotate_right(2) ^ h0.rotate_right(13) ^ h0.rotate_right(22);
            let maj = (h0 & h1) ^ (h0 & h2) ^ (h1 & h2);
            let temp2 = s0.wrapping_add(maj);
            h7 = h6;
            h6 = h5;
            h5 = h4;
            h4 = h3.wrapping_add(temp1);
            h3 = h2;
            h2 = h1;
            h1 = h0;
            h0 = temp1.wrapping_add(temp2);
        }
        for (dst, add) in state.iter_mut().zip([h0, h1, h2, h3, h4, h5, h6, h7]) {
            *dst = dst.wrapping_add(add);
        }
    }
    let mut out = [0u8; 32];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *dst = word.to_be_bytes();
    }
    out
}

#[cfg(test)]
#[path = "../unit_tests/rfc3339_leap_instant_validation_tests.rs"]
mod rfc3339_leap_instant_validation_tests;
