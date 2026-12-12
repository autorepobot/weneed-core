// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, SocksAuthPlan, SocksInboundPlan, SocksVersions};

use super::connection_policy::NativeAccountControl;
use super::listen::parse_nonzero_u16_digits;
use super::tun::NativeTunUdpNatPlan;
use super::{
    access_control, connection_policy, integer, invalid, missing, optional_bool, optional_string,
    required_string, rules, take_array, take_object, tun,
};

fn parse_connect_reply(settings: &mut JsonObject) -> Result<crate::ConnectReplyMode, ConfigError> {
    let path = settings.field_path("connectReply");
    match optional_string(settings, "connectReply")?.as_deref() {
        None | Some("onDial") => Ok(crate::ConnectReplyMode::OnDial),
        Some("onRoute") => Ok(crate::ConnectReplyMode::OnRoute),
        Some(_) => Err(invalid(
            path,
            "supported CONNECT reply policy is onDial or onRoute",
        )),
    }
}

pub(super) fn parse_http(
    tag: &str,
    mut settings: JsonObject,
    rule_sets: &mut rules::RuleSets,
    policy_refs: &mut connection_policy::PolicyReferences,
    startup_now_ms: i64,
    default_udp_nat: Option<NativeTunUdpNatPlan>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<crate::HttpInboundPlan, ConfigError> {
    let users_path = settings.field_path("users");
    let users = take_array(&mut settings, "users")?;
    let accounts = parse_http_users(users, &users_path, policy_refs, startup_now_ms, warnings)?;
    let exemptions = access_control::take_skip_auth_ips(
        &mut settings,
        rule_sets,
        warnings,
        !accounts.is_empty(),
    )?;
    let allow_transparent = optional_bool(&mut settings, "allowTransparent")?.unwrap_or(false);
    let connect_reply = parse_connect_reply(&mut settings)?;
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    let udp_nat = tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "HTTP settings.udpNat is ignored when udpRelay is false",
        default_udp_nat,
        warnings,
    )?;
    settings.finish()?;
    Ok(crate::HttpInboundPlan::native(
        tag,
        accounts,
        exemptions,
        allow_transparent,
        connect_reply,
        udp_relay,
        udp_nat,
    ))
}

type ParsedHttpUser = (Zeroizing<String>, Zeroizing<String>, NativeAccountControl);

fn parse_http_users(
    users: Vec<Value>,
    path: &str,
    policy_refs: &mut connection_policy::PolicyReferences,
    startup_now_ms: i64,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Vec<ParsedHttpUser>, ConfigError> {
    if users.is_empty() {
        return Ok(Vec::new());
    }
    if users.len() > crate::socks::MAX_SOCKS_ACCOUNTS {
        return Err(invalid(
            path,
            "HTTP account count exceeds the runtime limit",
        ));
    }
    let mut seen: Vec<Zeroizing<String>> = Vec::new();
    let mut accounts = Vec::with_capacity(users.len());
    for (index, value) in users.into_iter().enumerate() {
        let mut user = JsonObject::from_value(value, format!("{path}[{index}]"))?;
        let username = Zeroizing::new(required_string(&mut user, "username")?);
        let password_path = user.field_path("password");
        let password = Zeroizing::new(
            optional_string(&mut user, "password")?.ok_or_else(|| missing(&user, "password"))?,
        );
        if password.is_empty() {
            return Err(invalid(
                password_path,
                "HTTP inbound users require a non-empty password",
            ));
        }
        if username.contains(':') {
            return Err(invalid(
                user.field_path("username"),
                "HTTP Basic usernames cannot contain ':'",
            ));
        }
        if username.bytes().any(|b| b <= 0x1f || b == 0x7f) {
            return Err(invalid(
                user.field_path("username"),
                "HTTP Basic usernames cannot contain ASCII control characters",
            ));
        }
        if password.bytes().any(|b| b <= 0x1f || b == 0x7f) {
            return Err(invalid(
                password_path,
                "HTTP Basic passwords cannot contain ASCII control characters",
            ));
        }
        if seen
            .iter()
            .any(|existing| existing.as_bytes() == username.as_bytes())
        {
            return Err(invalid(
                user.field_path("username"),
                "duplicate HTTP username",
            ));
        }
        seen.push(username.clone());
        let control = connection_policy::parse_account_control(
            &mut user,
            policy_refs,
            startup_now_ms,
            warnings,
        )?;
        accounts.push((username, password, control));
        user.finish()?;
    }
    Ok(accounts)
}

pub(super) fn parse_mixed(
    tag: &str,
    mut settings: JsonObject,
    rule_sets: &mut rules::RuleSets,
    policy_refs: &mut connection_policy::PolicyReferences,
    startup_now_ms: i64,
    default_udp_nat: Option<NativeTunUdpNatPlan>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<crate::MixedInboundPlan, ConfigError> {
    let users_path = settings.field_path("users");
    let users = take_array(&mut settings, "users")?;
    let ParsedProxyUsers {
        mut plan,
        available,
        non_empty_pw_count,
        empty_pw_count,
        overlong_pw_path,
    } = parse_proxy_users_with_protocol(
        users,
        &users_path,
        crate::ProxyProtocolKind::Mixed,
        policy_refs,
        startup_now_ms,
        warnings,
    )?;
    if non_empty_pw_count == 0 && empty_pw_count > 0 {
        return Err(invalid(
            &users_path,
            "mixed inbound with users requires at least one non-empty-password account for HTTP Basic auth",
        ));
    }
    let versions = take_socks_versions(&mut settings, available)?;
    enforce_socks_credential_reachability(
        &users_path,
        versions,
        empty_pw_count > 0,
        false, // HTTP branch always receives non-empty-password credentials
    )?;
    if versions.v5 {
        for view in plan.user_store().list_users() {
            if view.has_password && view.username.len() > usize::from(u8::MAX) {
                return Err(invalid(
                    &users_path,
                    "SOCKS5 usernames on mixed inbound must fit in 255 UTF-8 bytes",
                ));
            }
        }
        if let Some(pw_path) = overlong_pw_path {
            return Err(invalid(
                pw_path,
                "SOCKS5 passwords on mixed inbound must fit in 255 UTF-8 bytes",
            ));
        }
    }
    let exemptions = access_control::take_skip_auth_ips(
        &mut settings,
        rule_sets,
        warnings,
        plan.auth() == SocksAuthPlan::Password,
    )?;
    let udp_opt = optional_bool(&mut settings, "udpRelay")?;
    // On `mixed`, `udpRelay` also controls HTTP-branch `sing-uot` v1/v2 even when SOCKS
    // `versions` omits `"5"` (Spec L780); only SOCKS5-specific `udpAdvertiseAddress` and
    // `udpPort` are ignored with a warning when version 5 is not enabled.
    let udp_relay = udp_opt.unwrap_or(true);
    let mut udp_advertise_host = parse_udp_advertise_host(&mut settings, "udpAdvertiseAddress")?;
    let mut udp_port_ranges = if let Some(val) = settings.take_exact("udpPort") {
        Some(parse_bind_port_ranges(&val, &settings.field_path("udpPort"))?)
    } else {
        None
    };
    if udp_opt == Some(false) && (udp_advertise_host.is_some() || udp_port_ranges.is_some()) {
        return Err(invalid(
            settings.field_path("udpRelay"),
            "mixed udpAdvertiseAddress and udpPort require udpRelay: true",
        ));
    }
    if !versions.v5 && (udp_advertise_host.is_some() || udp_port_ranges.is_some()) {
        warnings.push(ConfigWarning {
            path: if udp_advertise_host.is_some() {
                settings.field_path("udpAdvertiseAddress")
            } else {
                settings.field_path("udpPort")
            },
            message: "mixed udpAdvertiseAddress and udpPort are ignored when version 5 is not enabled".into(),
        });
        udp_advertise_host = None;
        udp_port_ranges = None;
    }
    let udp_nat = tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "mixed settings.udpNat is ignored when udpRelay is false",
        default_udp_nat,
        warnings,
    )?;
    let allow_transparent = optional_bool(&mut settings, "allowTransparent")?.unwrap_or(false);
    let connect_reply = parse_connect_reply(&mut settings)?;
    let bind = parse_socks_bind(&mut settings, versions, warnings)?;
    settings.finish()?;
    plan = plan
        .with_native_tag_and_protocol(tag, weneed_routing_core::InboundProtocol::Mixed)
        .with_versions(versions)
        .with_auth_exemptions(exemptions)
        .with_connect_reply(connect_reply)
        .with_bind(bind)
        .with_udp_relay(udp_relay)
        .with_udp_advertise_host(udp_advertise_host)
        .with_udp_port_ranges(udp_port_ranges)
        .with_udp_nat(udp_nat);
    Ok(crate::MixedInboundPlan::native(plan, allow_transparent))
}

fn parse_socks_bind(
    settings: &mut JsonObject,
    versions: SocksVersions,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<crate::SocksBindPlan, ConfigError> {
    let Some(mut bind) = take_object(settings, "bind")? else {
        return Ok(crate::SocksBindPlan::default());
    };
    let bind_path = bind.path().to_owned();
    let enabled = optional_bool(&mut bind, "enabled")?.unwrap_or(false);
    let listen_address = parse_bind_ip(&mut bind, "listenAddress")?;
    let advertise_address = parse_bind_ip(&mut bind, "advertiseAddress")?;
    let port_val = bind.take_exact("port");
    let port_ranges = if let Some(val) = port_val {
        Some(parse_bind_port_ranges(&val, &bind.field_path("port"))?)
    } else {
        None
    };
    let allow_any_peer = optional_bool(&mut bind, "allowAnyPeer")?;
    bind.finish()?;
    if !enabled {
        if listen_address.is_some()
            || advertise_address.is_some()
            || port_ranges.is_some()
            || allow_any_peer.is_some()
        {
            warnings.push(ConfigWarning {
                path: bind_path,
                message: "settings.bind fields are ignored when bind.enabled is false".into(),
            });
        }
        return Ok(crate::SocksBindPlan::default());
    }
    if !versions.v5 {
        if let Some(ip) = listen_address
            && ip.is_ipv6()
        {
            return Err(invalid(
                format!("{bind_path}.listenAddress"),
                "IPv6 bind listenAddress requires SOCKS5 enabled",
            ));
        }
        if let Some(ip) = advertise_address
            && ip.is_ipv6()
        {
            return Err(invalid(
                format!("{bind_path}.advertiseAddress"),
                "IPv6 bind advertiseAddress requires SOCKS5 enabled",
            ));
        }
    }
    Ok(crate::SocksBindPlan {
        enabled: true,
        listen_address,
        advertise_address,
        port_ranges: port_ranges.unwrap_or_default().into_boxed_slice(),
        allow_any_peer: allow_any_peer.unwrap_or(false),
    })
}

fn parse_bind_ip(bind: &mut JsonObject, key: &str) -> Result<Option<IpAddr>, ConfigError> {
    let Some(raw) = optional_string(bind, key)? else {
        return Ok(None);
    };
    let path = bind.field_path(key);
    let ip = raw
        .parse::<IpAddr>()
        .map_err(|_| invalid(&path, "expected a valid IPv4 or IPv6 literal address"))?
        .to_canonical();
    let is_broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    if ip.is_unspecified() || ip.is_multicast() || is_broadcast {
        return Err(invalid(
            &path,
            "SOCKS bind IP address cannot be unspecified, multicast, or broadcast",
        ));
    }
    Ok(Some(ip))
}

fn parse_udp_advertise_host(
    settings: &mut JsonObject,
    key: &str,
) -> Result<Option<crate::AddressPlan>, ConfigError> {
    let Some(raw) = optional_string(settings, key)? else {
        return Ok(None);
    };
    let path = settings.field_path(key);
    let stripped = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&raw);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        let is_broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
        if ip.is_unspecified() || ip.is_multicast() || is_broadcast {
            return Err(invalid(
                &path,
                "SOCKS udpAdvertiseAddress IP cannot be unspecified, multicast, or broadcast",
            ));
        }
        return Ok(Some(crate::AddressPlan::Ip(ip)));
    }
    match rules::host(&raw, &path)? {
        weneed_routing_core::Host::Ip(ip) => {
            let ip = ip.to_canonical();
            let is_broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
            if ip.is_unspecified() || ip.is_multicast() || is_broadcast {
                return Err(invalid(
                    &path,
                    "SOCKS udpAdvertiseAddress IP cannot be unspecified, multicast, or broadcast",
                ));
            }
            Ok(Some(crate::AddressPlan::Ip(ip)))
        }
        weneed_routing_core::Host::Domain(domain) => {
            if domain.as_str().len() > usize::from(u8::MAX) {
                return Err(invalid(
                    &path,
                    "SOCKS udpAdvertiseAddress domain exceeds 255 bytes",
                ));
            }
            Ok(Some(crate::AddressPlan::Domain(domain.as_str().to_owned())))
        }
    }
}

fn parse_bind_port_ranges(val: &Value, path: &str) -> Result<Vec<(u16, u16)>, ConfigError> {
    match val {
        Value::Number(_) => Ok(vec![parse_single_port_range(val, path)?]),
        Value::String(spec) => {
            if spec.is_empty() {
                return Err(invalid(path, "bind.port string cannot be empty"));
            }
            let mut out = Vec::new();
            for part in spec.split(',') {
                if part.is_empty() {
                    return Err(invalid(path, "invalid bind.port list syntax"));
                }
                let range = if let Some((a, b)) = part.split_once('-') {
                    let start = parse_nonzero_u16_digits(a, path)?;
                    let end = parse_nonzero_u16_digits(b, path)?;
                    if start > end {
                        return Err(invalid(path, "port range start cannot exceed end"));
                    }
                    (start, end)
                } else {
                    let p = parse_nonzero_u16_digits(part, path)?;
                    (p, p)
                };
                out.push(range);
            }
            let mut sorted = out.clone();
            sorted.sort_unstable();
            for (prev, next) in sorted.iter().zip(sorted.iter().skip(1)) {
                if prev.1 >= next.0 {
                    return Err(invalid(path, "duplicate or overlapping port range in bind.port"));
                }
            }
            Ok(out)
        }
        _ => Err(invalid(path, "expected port integer or comma/range string")),
    }
}

fn parse_single_port_range(val: &Value, path: &str) -> Result<(u16, u16), ConfigError> {
    match val {
        Value::Number(_) => {
            let p = u16::try_from(integer(path, val)?)
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| invalid(path, "port must be in 1..=65535"))?;
            Ok((p, p))
        }
        Value::String(s) => {
            if let Some((a, b)) = s.split_once('-') {
                if a.is_empty()
                    || b.is_empty()
                    || !a.bytes().all(|c| c.is_ascii_digit())
                    || !b.bytes().all(|c| c.is_ascii_digit())
                {
                    return Err(invalid(path, "expected port range \"start-end\""));
                }
                let start = a
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p != 0)
                    .ok_or_else(|| invalid(path, "port range start must be in 1..=65535"))?;
                let end = b
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p != 0)
                    .ok_or_else(|| invalid(path, "port range end must be in 1..=65535"))?;
                if start > end {
                    return Err(invalid(path, "port range start cannot exceed end"));
                }
                Ok((start, end))
            } else if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) {
                let p = s
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p != 0)
                    .ok_or_else(|| invalid(path, "port must be in 1..=65535"))?;
                Ok((p, p))
            } else {
                Err(invalid(path, "expected port integer or \"start-end\" range"))
            }
        }
        _ => Err(invalid(path, "expected port integer, range string, or array")),
    }
}

pub(super) fn parse_socks(
    mut settings: JsonObject,
    rule_sets: &mut rules::RuleSets,
    policy_refs: &mut connection_policy::PolicyReferences,
    startup_now_ms: i64,
    default_udp_nat: Option<NativeTunUdpNatPlan>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<SocksInboundPlan, ConfigError> {
    let users_path = settings.field_path("users");
    let users = take_array(&mut settings, "users")?;
    let ParsedProxyUsers {
        plan,
        available,
        non_empty_pw_count,
        empty_pw_count,
        ..
    } = parse_proxy_users_with_protocol(
        users,
        &users_path,
        crate::ProxyProtocolKind::Socks,
        policy_refs,
        startup_now_ms,
        warnings,
    )?;
    let versions = take_socks_versions(&mut settings, available)?;
    enforce_socks_credential_reachability(
        &users_path,
        versions,
        empty_pw_count > 0,
        non_empty_pw_count > 0,
    )?;
    let exemptions = access_control::take_skip_auth_ips(
        &mut settings,
        rule_sets,
        warnings,
        plan.auth() == SocksAuthPlan::Password,
    )?;
    let udp_opt = optional_bool(&mut settings, "udpRelay")?;
    if !versions.v5 && udp_opt == Some(true) {
        warnings.push(ConfigWarning {
            path: settings.field_path("udpRelay"),
            message: "SOCKS settings.udpRelay is ignored when version 5 is not enabled".into(),
        });
    }
    let udp_relay = versions.v5 && udp_opt.unwrap_or(true);
    let mut udp_advertise_host = parse_udp_advertise_host(&mut settings, "udpAdvertiseAddress")?;
    let mut udp_port_ranges = if let Some(val) = settings.take_exact("udpPort") {
        Some(parse_bind_port_ranges(&val, &settings.field_path("udpPort"))?)
    } else {
        None
    };
    if udp_opt == Some(false) && (udp_advertise_host.is_some() || udp_port_ranges.is_some()) {
        return Err(invalid(
            settings.field_path("udpRelay"),
            "SOCKS udpAdvertiseAddress and udpPort require udpRelay: true",
        ));
    }
    if !versions.v5 && (udp_advertise_host.is_some() || udp_port_ranges.is_some()) {
        warnings.push(ConfigWarning {
            path: if udp_advertise_host.is_some() {
                settings.field_path("udpAdvertiseAddress")
            } else {
                settings.field_path("udpPort")
            },
            message: "SOCKS udpAdvertiseAddress and udpPort are ignored when version 5 is not enabled".into(),
        });
        udp_advertise_host = None;
        udp_port_ranges = None;
    }
    let udp_nat = tun::parse_inbound_udp_nat(
        &mut settings,
        udp_relay,
        "SOCKS settings.udpNat is ignored when udpRelay is false or version 5 is not enabled",
        default_udp_nat,
        warnings,
    )?;
    let connect_reply = parse_connect_reply(&mut settings)?;
    let bind = parse_socks_bind(&mut settings, versions, warnings)?;
    settings.finish()?;
    Ok(plan
        .with_versions(versions)
        .with_auth_exemptions(exemptions)
        .with_connect_reply(connect_reply)
        .with_bind(bind)
        .with_udp_relay(udp_relay)
        .with_udp_advertise_host(udp_advertise_host)
        .with_udp_port_ranges(udp_port_ranges)
        .with_udp_nat(udp_nat))
}

fn enforce_socks_credential_reachability(
    users_path: &str,
    versions: SocksVersions,
    has_empty_pw: bool,
    enforce_v5_for_non_empty: bool,
) -> Result<(), ConfigError> {
    if has_empty_pw && !versions.v4 && !versions.v4a {
        return Err(invalid(
            users_path,
            "empty-password SOCKS accounts require versions 4 or 4a",
        ));
    }
    if enforce_v5_for_non_empty && !versions.v5 {
        return Err(invalid(
            users_path,
            "non-empty-password SOCKS accounts require version 5",
        ));
    }
    Ok(())
}

fn take_socks_versions(
    settings: &mut JsonObject,
    available: SocksVersions,
) -> Result<SocksVersions, ConfigError> {
    let Some(value) = settings.take_exact("versions") else {
        return Ok(available);
    };
    let path = settings.field_path("versions");
    let mut versions = SocksVersions::default();
    for value in rules::nonempty_array(value, &path)? {
        let (selected, supported) = match value.as_str() {
            Some("4") => (&mut versions.v4, available.v4),
            Some("4a") => (&mut versions.v4a, available.v4a),
            Some("5") => (&mut versions.v5, available.v5),
            _ => return Err(invalid(&path, "expected SOCKS versions 4, 4a or 5")),
        };
        if !supported {
            return Err(invalid(
                &path,
                "selected SOCKS version has no compatible configured account",
            ));
        }
        if *selected {
            return Err(invalid(&path, "duplicate SOCKS version"));
        }
        *selected = true;
    }
    Ok(versions)
}

struct ParsedProxyUsers {
    plan: SocksInboundPlan,
    available: SocksVersions,
    non_empty_pw_count: usize,
    empty_pw_count: usize,
    overlong_pw_path: Option<String>,
}

#[allow(
    clippy::too_many_lines,
    reason = "parses and validates SOCKS/Mixed accounts, length limits, control chars, and connection policies"
)]
fn parse_proxy_users_with_protocol(
    users: Vec<Value>,
    path: &str,
    protocol: crate::ProxyProtocolKind,
    policy_refs: &mut connection_policy::PolicyReferences,
    startup_now_ms: i64,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedProxyUsers, ConfigError> {
    if users.is_empty() {
        return Ok(ParsedProxyUsers {
            plan: SocksInboundPlan::no_auth_with_protocol(protocol),
            available: SocksVersions {
                v4: true,
                v4a: true,
                v5: true,
            },
            non_empty_pw_count: 0,
            empty_pw_count: 0,
            overlong_pw_path: None,
        });
    }
    if users.len() > crate::socks::MAX_SOCKS_ACCOUNTS {
        return Err(invalid(
            path,
            "SOCKS account count exceeds the runtime limit",
        ));
    }
    let mut seen = Vec::new();
    let mut accounts = Vec::new();
    let mut available = SocksVersions::default();
    let mut non_empty_pw_count = 0usize;
    let mut empty_pw_count = 0usize;
    let mut overlong_pw_path = None;
    for (index, value) in users.into_iter().enumerate() {
        let mut user = JsonObject::from_value(value, format!("{path}[{index}]"))?;
        let username = Zeroizing::new(required_string(&mut user, "username")?);
        let password_path = user.field_path("password");
        let password = Zeroizing::new(
            optional_string(&mut user, "password")?.ok_or_else(|| missing(&user, "password"))?,
        );
        if protocol == crate::ProxyProtocolKind::Socks {
            for (field, value) in [("username", &username), ("password", &password)] {
                if value.len() > usize::from(u8::MAX) {
                    return Err(invalid(
                        user.field_path(field),
                        "SOCKS credentials must fit in 255 UTF-8 bytes",
                    ));
                }
            }
        } else if password.is_empty() && username.len() > usize::from(u8::MAX) {
            return Err(invalid(
                user.field_path("username"),
                "SOCKS4 user IDs must fit in 255 UTF-8 bytes",
            ));
        }
        if password.is_empty() {
            if username.as_bytes().contains(&0) {
                return Err(invalid(
                    user.field_path("username"),
                    "SOCKS4 user IDs cannot contain NUL",
                ));
            }
            available.v4 = true;
            available.v4a = true;
            empty_pw_count += 1;
        } else {
            if protocol == crate::ProxyProtocolKind::Mixed {
                if username.contains(':') {
                    return Err(invalid(
                        user.field_path("username"),
                        "HTTP Basic usernames on mixed inbound cannot contain ':'",
                    ));
                }
                if username.bytes().any(|b| b <= 0x1f || b == 0x7f) {
                    return Err(invalid(
                        user.field_path("username"),
                        "HTTP Basic usernames cannot contain ASCII control characters",
                    ));
                }
                if password.bytes().any(|b| b <= 0x1f || b == 0x7f) {
                    return Err(invalid(
                        password_path,
                        "HTTP Basic passwords cannot contain ASCII control characters",
                    ));
                }
                if password.len() > usize::from(u8::MAX) && overlong_pw_path.is_none() {
                    overlong_pw_path = Some(password_path);
                }
            }
            available.v5 = true;
            non_empty_pw_count += 1;
        }
        if seen
            .iter()
            .any(|existing: &Zeroizing<String>| existing.as_bytes() == username.as_bytes())
        {
            return Err(invalid(
                user.field_path("username"),
                "duplicate username",
            ));
        }
        seen.push(username.clone());
        let control = connection_policy::parse_account_control(
            &mut user,
            policy_refs,
            startup_now_ms,
            warnings,
        )?;
        accounts.push((username, password, control));
        user.finish()?;
    }
    Ok(ParsedProxyUsers {
        plan: SocksInboundPlan::native_password_with_protocol(protocol, accounts),
        available,
        non_empty_pw_count,
        empty_pw_count,
        overlong_pw_path,
    })
}
