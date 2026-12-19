// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use weneed_routing_core::{DnsResolverId, NetworkSelectionStrategy, TcpFragmentMode};

use crate::handler::{DirectDialSources, OutboundDialOptions};
use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, NativeBindSourceMode, OutboundHandlerPlan, OutboundProtocolPlan,
    SocksUdpEncoding, StreamNetwork, StreamPlan, StreamSecurityPlan,
};

use super::listen::parse_u64_opt;
use super::tun::TunHostPlatform;
use super::wireguard::DialFieldPresence;
use super::{
    connection_policy, dns, integer, invalid, optional_bool, optional_string, rules, shadowsocks,
    take_object, wireguard, xhttp,
};

#[allow(
    clippy::too_many_lines,
    reason = "merges explicit local outbound dial options with defaults while enforcing detour and FreeBSD routingTable conflict rules"
)]
pub(super) fn merge_outbound_dial_options(
    local_dial: OutboundDialOptions,
    defaults: &OutboundDialOptions,
    flags: wireguard::DialFieldPresence,
) -> OutboundDialOptions {
    let routing_mark = if flags.has(DialFieldPresence::MARK) {
        local_dial.routing_mark
    } else {
        defaults.routing_mark
    };
    let explicit_routing_mark = flags.has(DialFieldPresence::MARK) || defaults.explicit_routing_mark;
    let bind_interface = local_dial
        .bind_interface
        .or_else(|| defaults.bind_interface.clone());
    let netns = local_dial.netns.or_else(|| defaults.netns.clone());
    let protect_path = if flags.has(DialFieldPresence::PROTECT) {
        local_dial.protect_path
    } else {
        defaults.protect_path.clone()
    };
    let (detour, detour_path) = if flags.has(DialFieldPresence::DETOUR) {
        (local_dial.detour, local_dial.detour_path)
    } else {
        (None, None)
    };
    let has_detour = detour.is_some();

    let bind_v4 = if has_detour {
        None
    } else if flags.has(DialFieldPresence::BIND_V4) {
        local_dial.bind_v4
    } else {
        defaults.bind_v4
    };
    let bind_v6 = if has_detour {
        None
    } else if flags.has(DialFieldPresence::BIND_V6) {
        local_dial.bind_v6
    } else {
        defaults.bind_v6
    };

    let auto_detect_interface = if has_detour {
        None
    } else if flags.has(DialFieldPresence::AUTO_DETECT) {
        local_dial.auto_detect_interface
    } else if (flags.has(DialFieldPresence::TABLE) && local_dial.routing_table.is_some())
        || bind_interface.is_some()
        || bind_v4.is_some()
        || bind_v6.is_some()
        || (flags.has(DialFieldPresence::BIND_SOURCE_MODE)
            && local_dial
                .bind_source_mode
                .is_some_and(|m| m != NativeBindSourceMode::None))
        || netns.is_some()
    {
        None
    } else {
        defaults.auto_detect_interface
    };

    let override_android_vpn = if has_detour {
        None
    } else if flags.has(DialFieldPresence::OVERRIDE_ANDROID) {
        local_dial.override_android_vpn
    } else if auto_detect_interface == Some(false) {
        None
    } else {
        defaults.override_android_vpn
    };

    // FreeBSD redline: bindAddress4/6 and bindSourceMode NEVER suppress inherited routingTable.
    let local_conflicts_inherited_table = has_detour
        || (flags.has(DialFieldPresence::MARK) && local_dial.routing_mark > 0)
        || (bind_interface.is_some() && !flags.has(DialFieldPresence::TABLE))
        || (netns.is_some() && !flags.has(DialFieldPresence::TABLE))
        || local_dial.auto_detect_interface == Some(true)
        || (flags.has(DialFieldPresence::PROTECT) && protect_path.is_some())
        || local_dial
            .network_selection
            .as_ref()
            .is_some_and(|ns| ns.strategy != NetworkSelectionStrategy::Default);
    let routing_table = if flags.has(DialFieldPresence::TABLE) {
        local_dial.routing_table
    } else if local_conflicts_inherited_table {
        None
    } else {
        defaults.routing_table
    };

    let network_selection = if has_detour {
        None
    } else if flags.has(DialFieldPresence::NETWORK_SELECTION) {
        local_dial.network_selection.filter(|ns| {
            ns.strategy != NetworkSelectionStrategy::Default
                || ns.types.is_some()
                || ns.fallback_types.is_some()
        })
    } else if bind_interface.is_some()
        || bind_v4.is_some()
        || bind_v6.is_some()
        || (flags.has(DialFieldPresence::BIND_SOURCE_MODE)
            && local_dial
                .bind_source_mode
                .is_some_and(|m| m != NativeBindSourceMode::None))
        || netns.is_some()
        || routing_table.is_some()
    {
        None
    } else {
        defaults.network_selection.clone()
    };

    let bind_source_mode = if has_detour {
        None
    } else if flags.has(DialFieldPresence::BIND_SOURCE_MODE) {
        local_dial.bind_source_mode
    } else if bind_v4.is_some()
        || bind_v6.is_some()
        || network_selection.as_ref().is_some_and(|ns| {
            ns.strategy != NetworkSelectionStrategy::Default
                || ns.types.is_some()
                || ns.fallback_types.is_some()
        })
    {
        None
    } else {
        defaults.bind_source_mode
    };

    let tcp_fast_open = if has_detour {
        None
    } else if flags.has(DialFieldPresence::TCP_FAST_OPEN) {
        local_dial.tcp_fast_open
    } else if network_selection.as_ref().is_some_and(|ns| {
        matches!(
            ns.strategy,
            NetworkSelectionStrategy::Hybrid | NetworkSelectionStrategy::Fallback
        )
    }) {
        None
    } else {
        defaults.tcp_fast_open
    };

    let tcp_keep_alive = if has_detour {
        None
    } else if flags.has(DialFieldPresence::TCP_KEEP_ALIVE) {
        local_dial.tcp_keep_alive.filter(|(en, _, _)| *en)
    } else {
        defaults.tcp_keep_alive.filter(|(en, _, _)| *en)
    };

    let happy_eyeballs = if flags.has(DialFieldPresence::HAPPY_EYEBALLS) {
        local_dial.happy_eyeballs
    } else {
        defaults.happy_eyeballs
    };

    let tcp_fragment = if has_detour {
        None
    } else if flags.has(DialFieldPresence::TCP_FRAGMENT) {
        local_dial.tcp_fragment.filter(|p| p.enabled)
    } else {
        defaults.tcp_fragment.clone().filter(|p| p.enabled)
    };

    let udp_noise = if has_detour {
        None
    } else if flags.has(DialFieldPresence::UDP_NOISE) {
        local_dial.udp_noise.filter(|p| p.enabled)
    } else {
        defaults.udp_noise.clone().filter(|p| p.enabled)
    };

    let tls_spoof = if has_detour {
        None
    } else if flags.has(DialFieldPresence::TLS_SPOOF) {
        local_dial.tls_spoof.filter(|p| p.enabled)
    } else {
        defaults.tls_spoof.clone().filter(|p| p.enabled)
    };

    OutboundDialOptions {
        bind_interface: if has_detour { None } else { bind_interface },
        routing_mark: if has_detour { 0 } else { routing_mark },
        routing_table: if has_detour { None } else { routing_table },
        netns: if has_detour { None } else { netns },
        protect_path: if has_detour { None } else { protect_path },
        auto_detect_interface,
        override_android_vpn,
        bind_v4,
        bind_v6,
        bind_source_mode,
        bind_address_no_port: if has_detour {
            None
        } else {
            local_dial
                .bind_address_no_port
                .or(defaults.bind_address_no_port)
        },
        reuse_addr: if has_detour {
            None
        } else {
            local_dial.reuse_addr.or(defaults.reuse_addr)
        },
        udp_fragment: if has_detour {
            None
        } else {
            local_dial.udp_fragment.or(defaults.udp_fragment)
        },
        tcp_no_delay: if has_detour {
            None
        } else {
            local_dial.tcp_no_delay.or(defaults.tcp_no_delay)
        },
        tcp_keep_alive,
        tcp_fast_open,
        tcp_multi_path: if has_detour {
            None
        } else {
            local_dial.tcp_multi_path.or(defaults.tcp_multi_path)
        },
        tcp_congestion: if has_detour {
            None
        } else {
            local_dial
                .tcp_congestion
                .or_else(|| defaults.tcp_congestion.clone())
        },
        tcp_user_timeout_ms: if has_detour {
            None
        } else {
            local_dial
                .tcp_user_timeout_ms
                .or(defaults.tcp_user_timeout_ms)
        },
        tcp_window_clamp: if has_detour {
            None
        } else {
            local_dial.tcp_window_clamp.or(defaults.tcp_window_clamp)
        },
        tcp_max_seg: if has_detour {
            None
        } else {
            local_dial.tcp_max_seg.or(defaults.tcp_max_seg)
        },
        rx_buffer_bytes: if has_detour {
            None
        } else {
            local_dial.rx_buffer_bytes.or(defaults.rx_buffer_bytes)
        },
        tx_buffer_bytes: if has_detour {
            None
        } else {
            local_dial.tx_buffer_bytes.or(defaults.tx_buffer_bytes)
        },
        ip_strategy: local_dial.ip_strategy.or(defaults.ip_strategy),
        happy_eyeballs,
        network_selection,
        tcp_fragment,
        udp_noise,
        tls_spoof,
        explicit_routing_mark: if has_detour {
            false
        } else {
            explicit_routing_mark
        },
        explicit_routing_table: if has_detour {
            false
        } else {
            flags.has(DialFieldPresence::TABLE)
        },
        has_explicit_domain_resolver: false,
        detour,
        detour_index: None,
        detour_path,
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct OutboundDialExplicit {
    pub(super) base: wireguard::DialFieldPresence,
    pub(super) bind_interface: bool,
    pub(super) netns: bool,
}

impl std::ops::Deref for OutboundDialExplicit {
    type Target = wireguard::DialFieldPresence;
    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

pub(super) type ParsedOutboundDial = (
    Option<DnsResolverId>,
    DirectDialSources,
    Option<u64>,
    OutboundDialOptions,
    OutboundDialExplicit,
    bool,
);

pub(super) fn parse_outbound_dial(
    mut dial: JsonObject,
    dns: &mut dns::DnsReferences,
    defaults: &(Option<DnsResolverId>, DirectDialSources, OutboundDialOptions),
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedOutboundDial, ConfigError> {
    let explicit_resolver_opt = take_dial_resolver(&mut dial, dns)?;
    let explicit_resolver = explicit_resolver_opt.is_some();
    let (local_sources, flags, local_dial) =
        parse_full_outbound_dial_options(&mut dial, tun_platform, true, warnings)?;
    let connect_timeout_secs =
        connection_policy::take_positive_timeout(&mut dial, "connectTimeoutSecs")?;
    dial.finish()?;
    let mut merged = merge_outbound_dial_options(local_dial, &defaults.2, flags.base);
    merged.has_explicit_domain_resolver = explicit_resolver;
    let resolver = if explicit_resolver {
        explicit_resolver_opt
    } else if merged.detour.is_some() {
        None
    } else {
        defaults.0
    };
    let sources = if merged.detour.is_some() {
        DirectDialSources::default()
    } else {
        DirectDialSources {
            ipv4: if flags.has(DialFieldPresence::BIND_V4) {
                local_sources.ipv4
            } else {
                defaults.1.ipv4
            },
            ipv6: if flags.has(DialFieldPresence::BIND_V6) {
                local_sources.ipv6
            } else {
                defaults.1.ipv6
            },
        }
    };
    Ok((
        resolver,
        sources,
        connect_timeout_secs,
        merged,
        flags,
        explicit_resolver,
    ))
}

#[derive(Clone, Copy)]
pub(super) enum DialTargetRole {
    Direct,
    PureUdp,
    Proxy { supports_udp_socket: bool },
}

#[derive(Clone, Copy)]
pub(super) struct DialTargetSpec {
    pub(super) role: DialTargetRole,
    pub(super) unix_server: bool,
    pub(super) explicit_resolver: bool,
}

impl DialTargetSpec {
    const fn is_direct(self) -> bool {
        matches!(self.role, DialTargetRole::Direct)
    }

    const fn is_pure_udp(self) -> bool {
        matches!(self.role, DialTargetRole::PureUdp)
    }

    const fn is_pure_tcp_proxy(self) -> bool {
        !self.unix_server
            && matches!(
                self.role,
                DialTargetRole::Proxy {
                    supports_udp_socket: false
                }
            )
    }
}

enum DialSecurityKind {
    None,
    Reality,
    Tls { has_ech: bool, sni: Option<String> },
}

impl DialSecurityKind {
    fn from_plan(security: Option<&StreamSecurityPlan>) -> Self {
        match security {
            Some(StreamSecurityPlan::Tls(tls)) => {
                let has_ech = tls.raw_client().is_some_and(|c| c.ech().is_some());
                let sni = tls
                    .raw_client()
                    .map(|c| c.server_name().to_owned())
                    .or_else(|| tls.server_name().map(str::to_owned));
                Self::Tls { has_ech, sni }
            }
            Some(StreamSecurityPlan::Reality(_)) => Self::Reality,
            None | Some(StreamSecurityPlan::None) => Self::None,
        }
    }
}

pub(super) struct DialFinalizeCtx<'a> {
    pub(super) dial_path: &'a str,
    pub(super) tun_platform: TunHostPlatform,
    pub(super) flags: OutboundDialExplicit,
}

#[allow(
    clippy::too_many_lines,
    reason = "derives protocol/transport L4 and TLS flags before invoking finalize_dial_options_core"
)]
pub(super) fn finalize_outbound_dial_for_node(
    handler: &mut OutboundHandlerPlan,
    is_unix_server: bool,
    explicit_resolver: bool,
    flags: OutboundDialExplicit,
    outbound_path: &str,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let dial_path = format!("{outbound_path}.dial");
    let is_direct = matches!(handler.protocol(), OutboundProtocolPlan::Freedom(_));
    let is_pure_udp = matches!(
        handler.protocol(),
        OutboundProtocolPlan::Hysteria2(_) | OutboundProtocolPlan::Tuic(_)
    ) || matches!(
        handler.protocol(),
        OutboundProtocolPlan::Nowhere(nw)
            if nw.carrier() == super::nowhere::NowhereCarrier::Quic
    ) || matches!(
        handler.protocol(),
        OutboundProtocolPlan::Shadowsocks(ss)
            if !ss.tcp_relay()
                && ss.udp_encoding() == shadowsocks::ShadowsocksUdpEncoding::Native
                && !ss.multiplex().is_some_and(|m| m.enabled)
    ) || handler.stream().is_some_and(|s| {
        matches!(s.network(), StreamNetwork::Mkcp | StreamNetwork::Quic)
            || s.xhttp()
                .and_then(crate::XhttpPlan::native)
                .is_some_and(|p| match p {
                    xhttp::NativeXhttpPlan::Outbound { version, .. } => {
                        version == xhttp::XhttpHttpVersion::H3
                    }
                    xhttp::NativeXhttpPlan::Negotiated { .. }
                    | xhttp::NativeXhttpPlan::Inbound { .. } => false,
                })
    });
    let supports_udp_socket = is_direct
        || is_pure_udp
        || matches!(
            handler.protocol(),
            OutboundProtocolPlan::Socks(s)
                if s.udp_relay() && s.udp_encoding() == Some(SocksUdpEncoding::Native)
        )
        || matches!(
            handler.protocol(),
            OutboundProtocolPlan::Shadowsocks(ss)
                if ss.udp_relay() && ss.udp_encoding() == shadowsocks::ShadowsocksUdpEncoding::Native
        );
    let role = if is_direct {
        DialTargetRole::Direct
    } else if is_pure_udp {
        DialTargetRole::PureUdp
    } else {
        DialTargetRole::Proxy {
            supports_udp_socket,
        }
    };
    let security = DialSecurityKind::from_plan(handler.stream().map(StreamPlan::security));
    let opts = handler.with_dial_options_mut();
    finalize_dial_options_core(
        DialTargetSpec {
            role,
            unix_server: is_unix_server,
            explicit_resolver,
        },
        &security,
        &DialFinalizeCtx {
            dial_path: &dial_path,
            tun_platform,
            flags,
        },
        opts,
        warnings,
    )
}

pub(super) fn finalize_dial_options_for_target(
    target: DialTargetSpec,
    security: &StreamSecurityPlan,
    ctx: &DialFinalizeCtx<'_>,
    opts: &mut OutboundDialOptions,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let security_kind = DialSecurityKind::from_plan(Some(security));
    finalize_dial_options_core(target, &security_kind, ctx, opts, warnings)
}

#[allow(
    clippy::too_many_lines,
    reason = "enforces Unix/TCP/UDP/TLS dial compatibility rules and platform warnings across all dial options"
)]
fn finalize_dial_options_core(
    target: DialTargetSpec,
    security: &DialSecurityKind,
    ctx: &DialFinalizeCtx<'_>,
    opts: &mut OutboundDialOptions,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let flags = ctx.flags;
    let dial_path = ctx.dial_path;
    let tun_platform = ctx.tun_platform;
    let is_direct = target.is_direct();
    let is_pure_udp = target.is_pure_udp();
    let is_pure_tcp_proxy = target.is_pure_tcp_proxy();
    if target.unix_server {
        let explicit_non_unix_dial = target.explicit_resolver
            || flags.any_non_unix()
            || flags.bind_interface
            || flags.netns;
        if explicit_non_unix_dial {
            return Err(invalid(
                dial_path,
                "server.unixPath only allows connectTimeoutSecs, rxBufferBytes, and txBufferBytes in dial",
            ));
        }
        let rx = opts.rx_buffer_bytes;
        let tx = opts.tx_buffer_bytes;
        *opts = OutboundDialOptions {
            rx_buffer_bytes: rx,
            tx_buffer_bytes: tx,
            ..OutboundDialOptions::default()
        };
        return Ok(());
    }

    if let Some(spoof) = opts.tls_spoof.clone().filter(|s| s.enabled) {
        let invalid_reason: Option<&'static str> = if is_pure_udp {
            Some("dial.tlsSpoof cannot be enabled on pure UDP transports")
        } else if !is_direct {
            match security {
                DialSecurityKind::None => {
                    Some("dial.tlsSpoof requires security.type \"tls\" on proxy outbounds")
                }
                DialSecurityKind::Reality => {
                    Some("dial.tlsSpoof cannot be combined with REALITY security")
                }
                DialSecurityKind::Tls { has_ech, sni } => {
                    if *has_ech {
                        Some("dial.tlsSpoof cannot be combined with tls.ech")
                    } else if let Some(sni) = sni.as_deref() {
                        if sni.is_empty() || sni.parse::<IpAddr>().is_ok() {
                            Some("dial.tlsSpoof requires a valid domain SNI on proxy outbounds")
                        } else if spoof
                            .server_name
                            .as_deref()
                            .is_some_and(|decoy| decoy.eq_ignore_ascii_case(sni))
                        {
                            Some(
                                "dial.tlsSpoof.serverName must differ from the effective TLS serverName",
                            )
                        } else {
                            None
                        }
                    } else {
                        Some("dial.tlsSpoof requires a valid domain SNI on proxy outbounds")
                    }
                }
            }
        } else {
            None
        };
        if let Some(reason) = invalid_reason {
            if flags.has(DialFieldPresence::TLS_SPOOF) {
                return Err(invalid(format!("{dial_path}.tlsSpoof"), reason));
            }
            opts.tls_spoof = None;
        }
    }

    if let Some(frag) = opts.tcp_fragment.clone().filter(|f| f.enabled) {
        if is_pure_udp {
            if flags.has(DialFieldPresence::TCP_FRAGMENT) {
                warnings.push(ConfigWarning {
                    path: format!("{dial_path}.tcpFragment"),
                    message: "dial.tcpFragment on a pure UDP transport is ignored".into(),
                });
            }
            opts.tcp_fragment = None;
        } else if !is_direct
            && matches!(security, DialSecurityKind::None)
            && !matches!(frag.mode, TcpFragmentMode::TcpSegment { .. })
        {
            if flags.has(DialFieldPresence::TCP_FRAGMENT) {
                return Err(invalid(
                    format!("{dial_path}.tcpFragment.mode"),
                    "security.type \"none\" only allows tcpFragment mode \"tcpSegment\"",
                ));
            }
            opts.tcp_fragment = None;
        }
    }

    if opts.udp_noise.as_ref().is_some_and(|n| n.enabled) && is_pure_tcp_proxy {
        if flags.has(DialFieldPresence::UDP_NOISE) {
            warnings.push(ConfigWarning {
                path: format!("{dial_path}.udpNoise"),
                message: "dial.udpNoise on a TCP-only proxy outbound is ignored".into(),
            });
        }
        opts.udp_noise = None;
    }

    if is_pure_udp {
        if flags.has(DialFieldPresence::TCP_NO_DELAY)
            || flags.has(DialFieldPresence::TCP_KEEP_ALIVE)
            || (flags.has(DialFieldPresence::TCP_FAST_OPEN) && opts.tcp_fast_open == Some(true))
            || (flags.has(DialFieldPresence::TCP_MULTI_PATH) && opts.tcp_multi_path == Some(true))
            || flags.has(DialFieldPresence::TCP_CONGESTION)
            || (flags.has(DialFieldPresence::TCP_USER_TIMEOUT)
                && opts.tcp_user_timeout_ms.is_some_and(|v| v > 0))
            || (flags.has(DialFieldPresence::TCP_WINDOW_CLAMP)
                && opts.tcp_window_clamp.is_some_and(|v| v > 0))
            || (flags.has(DialFieldPresence::TCP_MAX_SEG)
                && opts.tcp_max_seg.is_some_and(|v| v > 0))
        {
            warnings.push(ConfigWarning {
                path: dial_path.to_owned(),
                message: "TCP-only dial options on a pure UDP outbound are ignored".into(),
            });
        }
        opts.tcp_no_delay = None;
        opts.tcp_keep_alive = None;
        opts.tcp_fast_open = None;
        opts.tcp_multi_path = None;
        opts.tcp_congestion = None;
        opts.tcp_user_timeout_ms = None;
        opts.tcp_window_clamp = None;
        opts.tcp_max_seg = None;
    }

    if is_pure_tcp_proxy {
        if flags.has(DialFieldPresence::UDP_FRAGMENT) && opts.udp_fragment == Some(false) {
            warnings.push(ConfigWarning {
                path: format!("{dial_path}.udpFragment"),
                message: "dial.udpFragment: false on a TCP-only proxy outbound is ignored".into(),
            });
        }
        opts.udp_fragment = None;
    }

    if flags.has(DialFieldPresence::BIND_ADDRESS_NO_PORT)
        && opts.bind_address_no_port == Some(true)
        && (tun_platform != TunHostPlatform::Linux
            || is_pure_udp
            || (opts.bind_v4.is_none()
                && opts.bind_v6.is_none()
                && opts.bind_source_mode.unwrap_or_default() == NativeBindSourceMode::None))
    {
        warnings.push(ConfigWarning {
            path: format!("{dial_path}.bindAddressNoPort"),
            message: "dial.bindAddressNoPort: true requires Linux, TCP, and a configured source bind; ignored".into(),
        });
    }

    Ok(())
}

pub(super) fn parse_bind_interface_opt(
    obj: &mut JsonObject,
    tun_platform: TunHostPlatform,
) -> Result<Option<Box<str>>, ConfigError> {
    let path = obj.field_path("bindInterface");
    let iface = optional_string(obj, "bindInterface")?;
    if let Some(ref iface_name) = iface {
        if iface_name.trim().is_empty() || iface_name.contains('\0') {
            return Err(invalid(&path, "bindInterface cannot be empty"));
        }
        if tun_platform == TunHostPlatform::FreeBsd {
            return Err(invalid(&path, "bindInterface is not supported on FreeBSD"));
        }
    }
    Ok(iface.map(String::into_boxed_str))
}

pub(super) fn parse_routing_mark_opt(
    obj: &mut JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<u32, ConfigError> {
    let mark_path = obj.field_path("routingMark");
    let mark = match obj.take_exact("routingMark") {
        None => 0,
        Some(value) => u32::try_from(integer(&mark_path, &value)?)
            .map_err(|_| invalid(&mark_path, "routingMark must fit in u32"))?,
    };
    if mark > 0 && !matches!(tun_platform, TunHostPlatform::Linux | TunHostPlatform::Android) {
        warnings.push(ConfigWarning {
            path: mark_path,
            message: "routingMark > 0 is ignored on non-Linux/Android hosts".into(),
        });
    }
    Ok(mark)
}

pub(super) fn parse_routing_table_opt(
    obj: &mut JsonObject,
    tun_platform: TunHostPlatform,
) -> Result<Option<i32>, ConfigError> {
    let table_path = obj.field_path("routingTable");
    let Some(val) = obj.take_exact("routingTable") else {
        return Ok(None);
    };
    let table = i32::try_from(integer(&table_path, &val)?)
        .map_err(|_| invalid(&table_path, "routingTable must be in 0..=2147483647"))?;
    if tun_platform != TunHostPlatform::FreeBsd {
        return Err(invalid(
            &table_path,
            "routingTable (SO_SETFIB) is only supported on FreeBSD",
        ));
    }
    Ok(Some(table))
}

pub(super) fn parse_protect_path_opt(
    obj: &mut JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<Box<str>>, ConfigError> {
    let path_field = obj.field_path("protectPath");
    let Some(raw) = optional_string(obj, "protectPath")? else {
        return Ok(None);
    };
    if raw.contains('\0') {
        return Err(invalid(&path_field, "protectPath must not contain NUL bytes"));
    }
    if raw.is_empty() {
        return Ok(None);
    }
    if tun_platform != TunHostPlatform::Android {
        warnings.push(ConfigWarning {
            path: path_field,
            message: "protectPath is ignored on non-Android platforms".into(),
        });
    }
    Ok(Some(raw.into_boxed_str()))
}

pub(super) fn parse_netns_opt(
    obj: &mut JsonObject,
    is_linux_platform: bool,
) -> Result<Option<Box<str>>, ConfigError> {
    let netns_path = obj.field_path("netns");
    let netns = optional_string(obj, "netns")?;
    if let Some(ref value) = netns {
        if value.trim().is_empty() || value.contains('\0') {
            return Err(invalid(&netns_path, "netns cannot be empty"));
        }
        if !is_linux_platform {
            return Err(invalid(&netns_path, "netns is supported only on Linux"));
        }
    }
    Ok(netns.map(String::into_boxed_str))
}

pub(super) fn parse_outbound_dial_raw(
    dial: &mut JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<OutboundDialOptions, ConfigError> {
    parse_outbound_dial_raw_impl(dial, tun_platform, true, warnings)
}

fn parse_outbound_dial_raw_impl(
    dial: &mut JsonObject,
    tun_platform: TunHostPlatform,
    allow_detour: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<OutboundDialOptions, ConfigError> {
    let table_path = dial.field_path("routingTable");
    let bind_interface = parse_bind_interface_opt(dial, tun_platform)?;
    let explicit_routing_mark = dial.get_exact("routingMark").is_some();
    let routing_mark = parse_routing_mark_opt(dial, tun_platform, warnings)?;
    let explicit_routing_table = dial.get_exact("routingTable").is_some();
    let routing_table = parse_routing_table_opt(dial, tun_platform)?;
    let netns = parse_netns_opt(dial, tun_platform == TunHostPlatform::Linux)?;
    let protect_path = parse_protect_path_opt(dial, tun_platform, warnings)?;
    let auto_detect_interface = optional_bool(dial, "autoDetectInterface")?;
    let override_path = dial.field_path("overrideAndroidVpn");
    let override_android_vpn = optional_bool(dial, "overrideAndroidVpn")?;
    if override_android_vpn == Some(true)
        && (tun_platform != TunHostPlatform::Android || auto_detect_interface == Some(false))
    {
        warnings.push(ConfigWarning {
            path: override_path,
            message:
                "overrideAndroidVpn: true requires Android and autoDetectInterface: true; ignored"
                    .into(),
        });
    }
    let (detour, detour_path) = if allow_detour {
        let detour_fp = dial.field_path("detour");
        match optional_string(dial, "detour")? {
            None => (None, None),
            Some(tag) => {
                if tag.is_empty() {
                    return Err(invalid(&detour_fp, "dial.detour cannot be empty"));
                }
                (Some(tag.into_boxed_str()), Some(detour_fp))
            }
        }
    } else {
        (None, None)
    };
    if routing_table.is_some()
        && (bind_interface.is_some()
            || routing_mark > 0
            || netns.is_some()
            || protect_path.is_some()
            || auto_detect_interface == Some(true))
    {
        return Err(invalid(
            &table_path,
            "routingTable cannot be combined with bindInterface, routingMark, netns, protectPath, or autoDetectInterface: true",
        ));
    }
    Ok(OutboundDialOptions {
        bind_interface,
        routing_mark,
        routing_table,
        netns,
        protect_path,
        auto_detect_interface,
        override_android_vpn,
        explicit_routing_mark,
        explicit_routing_table,
        detour,
        detour_index: None,
        detour_path,
        ..OutboundDialOptions::default()
    })
}

pub(super) fn extract_escape_defaults(opts: &OutboundDialOptions) -> OutboundDialOptions {
    OutboundDialOptions {
        routing_mark: opts.routing_mark,
        explicit_routing_mark: opts.explicit_routing_mark,
        routing_table: opts.routing_table,
        protect_path: opts.protect_path.clone(),
        auto_detect_interface: opts.auto_detect_interface,
        override_android_vpn: opts.override_android_vpn,
        ..OutboundDialOptions::default()
    }
}

pub(super) fn append_outbound_dial_defaults_digest(buf: &mut Vec<u8>, opts: &OutboundDialOptions) {
    let encoded = format!("{opts:?}");
    buf.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    buf.extend_from_slice(encoded.as_bytes());
}

#[allow(
    clippy::too_many_lines,
    reason = "parses all outbound dial fields, tracks explicit field presence, and checks mutual exclusions"
)]
pub(super) fn parse_full_outbound_dial_options(
    dial: &mut JsonObject,
    tun_platform: TunHostPlatform,
    allow_detour: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(DirectDialSources, OutboundDialExplicit, OutboundDialOptions), ConfigError> {
    let dial_path = dial.path().to_owned();
    let flags = OutboundDialExplicit {
        base: DialFieldPresence::from_json(dial, allow_detour),
        bind_interface: dial.get_exact("bindInterface").is_some(),
        netns: dial.get_exact("netns").is_some(),
    };

    let mut opts = parse_outbound_dial_raw_impl(dial, tun_platform, allow_detour, warnings)?;

    let bind_v4_path = dial.field_path("bindAddress4");
    opts.bind_v4 = optional_string(dial, "bindAddress4")?
        .map(|s| dns::peer::parse_bind_prefix(&s, true, &bind_v4_path))
        .transpose()?;
    let bind_v6_path = dial.field_path("bindAddress6");
    opts.bind_v6 = optional_string(dial, "bindAddress6")?
        .map(|s| dns::peer::parse_bind_prefix(&s, false, &bind_v6_path))
        .transpose()?;
    let local_sources = DirectDialSources {
        ipv4: opts.bind_v4.and_then(|prefix| match prefix.network() {
            IpAddr::V4(v4) if prefix.prefix_len() == 32 => Some(v4),
            _ => None,
        }),
        ipv6: opts.bind_v6.and_then(|prefix| match prefix.network() {
            IpAddr::V6(v6) if prefix.prefix_len() == 128 => Some(v6),
            _ => None,
        }),
    };

    let bsm_path = dial.field_path("bindSourceMode");
    let (has_bsm, bsm) = dns::peer::parse_bind_source_mode_opt(dial)?;
    opts.bind_source_mode = has_bsm.then_some(bsm);
    opts.bind_address_no_port = optional_bool(dial, "bindAddressNoPort")?;
    opts.reuse_addr = optional_bool(dial, "reuseAddr")?;

    let udp_frag_path = dial.field_path("udpFragment");
    opts.udp_fragment = optional_bool(dial, "udpFragment")?;
    if opts.udp_fragment == Some(false) && tun_platform == TunHostPlatform::Windows {
        warnings.push(ConfigWarning {
            path: udp_frag_path,
            message: "udpFragment: false may not be supported on this platform".into(),
        });
    }

    opts.tcp_no_delay = optional_bool(dial, "tcpNoDelay")?;
    opts.tcp_keep_alive = dns::peer::parse_tcp_keep_alive_opt(dial, warnings)?;
    opts.tcp_fast_open = optional_bool(dial, "tcpFastOpen")?;
    opts.tcp_multi_path = optional_bool(dial, "tcpMultiPath")?;

    let cong_path = dial.field_path("tcpCongestion");
    opts.tcp_congestion = optional_string(dial, "tcpCongestion")?
        .map(|s| {
            if s.trim().is_empty() || s.contains('\0') {
                return Err(invalid(&cong_path, "tcpCongestion cannot be empty"));
            }
            Ok(s.into_boxed_str())
        })
        .transpose()?;

    let tcp_ut_path = dial.field_path("tcpUserTimeoutMs");
    opts.tcp_user_timeout_ms = parse_u64_opt(dial, "tcpUserTimeoutMs")?;
    if opts.tcp_user_timeout_ms.is_some_and(|v| v > 0) && tun_platform != TunHostPlatform::Linux {
        warnings.push(ConfigWarning {
            path: tcp_ut_path,
            message: "tcpUserTimeoutMs > 0 is ignored on non-Linux hosts".into(),
        });
    }
    opts.tcp_window_clamp = parse_u64_opt(dial, "tcpWindowClamp")?;
    opts.tcp_max_seg = parse_u64_opt(dial, "tcpMaxSeg")?;
    opts.rx_buffer_bytes = parse_u64_opt(dial, "rxBufferBytes")?;
    opts.tx_buffer_bytes = parse_u64_opt(dial, "txBufferBytes")?;
    opts.ip_strategy = dns::parse_ip_strategy(dial)?;
    opts.happy_eyeballs = dns::peer::parse_happy_eyeballs_opt(dial, warnings)?;

    let net_sel_path = dial.field_path("networkSelection");
    opts.network_selection = take_object(dial, "networkSelection")?
        .map(|obj| rules::parse_network_selection(obj, warnings))
        .transpose()?;
    opts.tcp_fragment = take_object(dial, "tcpFragment")?
        .map(|obj| rules::parse_tcp_fragment(obj, warnings))
        .transpose()?;
    opts.udp_noise = take_object(dial, "udpNoise")?
        .map(|obj| rules::parse_udp_noise(obj, warnings))
        .transpose()?;
    opts.tls_spoof = take_object(dial, "tlsSpoof")?
        .map(|obj| rules::parse_tls_spoof(obj, tun_platform, warnings))
        .transpose()?;

    if opts.detour.is_some() {
        let has_physical =
            flags.any_physical() || opts.bind_interface.is_some() || opts.netns.is_some();
        if has_physical {
            return Err(invalid(
                &dial_path,
                "dial.detour cannot be combined with local physical socket parameters",
            ));
        }
    }

    let active_net_sel = opts.network_selection.as_ref().is_some_and(|ns| {
        ns.strategy != NetworkSelectionStrategy::Default
            || ns.types.is_some()
            || ns.fallback_types.is_some()
    });
    if opts.auto_detect_interface == Some(true)
        && (opts.bind_interface.is_some()
            || active_net_sel
            || opts.netns.is_some()
            || opts.routing_table.is_some())
    {
        return Err(invalid(
            &dial_path,
            "dial.autoDetectInterface cannot be combined with bindInterface, networkSelection, netns, or routingTable",
        ));
    }

    if opts
        .bind_source_mode
        .is_some_and(|m| m != NativeBindSourceMode::None)
        && (opts.bind_v4.is_some() || opts.bind_v6.is_some())
    {
        return Err(invalid(
            &bsm_path,
            "dial.bindSourceMode cannot be combined with bindAddress4/bindAddress6",
        ));
    }

    if let Some(ns) = &opts.network_selection {
        if active_net_sel
            && (opts.bind_interface.is_some()
                || opts.bind_v4.is_some()
                || opts.bind_v6.is_some()
                || opts
                    .bind_source_mode
                    .is_some_and(|m| m != NativeBindSourceMode::None)
                || opts.netns.is_some()
                || opts.routing_table.is_some())
        {
            return Err(invalid(
                &net_sel_path,
                "dial.networkSelection cannot be combined with bindInterface, bindAddress4/6, bindSourceMode, netns, or routingTable",
            ));
        }
        if opts.tcp_fast_open == Some(true)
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

    Ok((local_sources, flags, opts))
}

pub(super) fn take_default_outbound_dial_options(
    dial: &mut JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(DirectDialSources, OutboundDialOptions), ConfigError> {
    let (sources, _, options) =
        parse_full_outbound_dial_options(dial, tun_platform, false, warnings)?;
    Ok((sources, options))
}

pub(super) fn take_dial_resolver(
    dial: &mut JsonObject,
    dns: &mut dns::DnsReferences,
) -> Result<Option<DnsResolverId>, ConfigError> {
    optional_string(dial, "domainResolver")?
        .map(|tag| dns.link(&tag, &dial.field_path("domainResolver")))
        .transpose()
}

pub(super) fn parse_no_security(object: &mut JsonObject) -> Result<Option<u64>, ConfigError> {
    if let Some(mut security) = take_object(object, "security")? {
        let hs_path = security.field_path("handshakeTimeoutSecs");
        let handshake_timeout =
            connection_policy::take_positive_timeout(&mut security, "handshakeTimeoutSecs")?;
        let type_path = security.field_path("type");
        if optional_string(&mut security, "type")?.as_deref().unwrap_or("none") != "none" {
            return Err(invalid(type_path, "supported security is none"));
        }
        let settings = take_object(&mut security, "settings")?;
        security.finish()?;
        if handshake_timeout.is_some() {
            return Err(invalid(
                hs_path,
                "handshakeTimeoutSecs is forbidden when security.type is \"none\"",
            ));
        }
        if let Some(settings) = settings {
            return Err(invalid(
                settings.path(),
                "security.settings is forbidden when security.type is \"none\"",
            ));
        }
        return Ok(None);
    }
    Ok(None)
}
