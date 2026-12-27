// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use weneed_config_adapter::{CoreConfigPlan, OutboundHandlerPlan, OutboundProtocolPlan};
use weneed_platform_net::netns_runtime::tun_excluded_ifnames;

use crate::PlatformNetwork;

use super::{ActiveTunSubnets, CoreNativeRawSocksPrepareError};

#[cfg(target_os = "linux")]
use weneed_platform_net::netns_runtime::LinuxNetnsMapError;
#[cfg(target_os = "linux")]
pub(crate) use weneed_platform_net::netns_runtime::{
    LinuxNetnsHandle, LinuxNetnsMap, current_linux_external_excluded_ifname,
    current_linux_netns_map, enter_linux_netns_map_scope,
};

#[cfg(target_os = "linux")]
impl From<LinuxNetnsMapError> for CoreNativeRawSocksPrepareError {
    fn from(err: LinuxNetnsMapError) -> Self {
        Self::Unsupported(err.0)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn resolve_linux_netns_for_config(
    config: &CoreConfigPlan,
    spec: &str,
) -> Result<Arc<LinuxNetnsHandle>, CoreNativeRawSocksPrepareError> {
    weneed_platform_net::netns_runtime::resolve_linux_netns_for_config(config, spec)
        .map_err(Into::into)
}

pub(super) struct PreparedDialPlatform {
    pub(super) platform: PlatformNetwork,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<LinuxNetnsHandle>>,
}

#[derive(Clone, Debug)]
pub(super) struct TunNetnsInheritance<'a> {
    pub(super) netns: Option<&'a str>,
    pub(super) auto_detect: bool,
    pub(super) escape_fib: Option<i32>,
    #[cfg(any(target_os = "linux", test))]
    pub(super) auto_redirect_output_mark: Option<u32>,
}

impl<'a> TunNetnsInheritance<'a> {
    pub(super) fn from_config(config: &'a CoreConfigPlan) -> Vec<Self> {
        config
            .tuns()
            .iter()
            .map(|tun| {
                let auto_detect = tun.route().auto_detect_interface();
                let escape_fib = auto_detect
                    .then(|| {
                        tun.freebsd()
                            .map(|fb| i32::try_from(fb.escape_routing_table).unwrap_or(i32::MAX))
                            .or(if cfg!(target_os = "freebsd") {
                                Some(1)
                            } else {
                                None
                            })
                    })
                    .flatten();
                #[cfg(any(target_os = "linux", test))]
                let auto_redirect_output_mark = tun
                    .auto_redirect()
                    .enabled
                    .then(|| tun.auto_redirect().output_mark);
                Self {
                    netns: tun.netns(),
                    auto_detect,
                    escape_fib,
                    #[cfg(any(target_os = "linux", test))]
                    auto_redirect_output_mark,
                }
            })
            .collect()
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn resolve_auto_redirect_routing_mark(
    dial_routing_mark: u32,
    dial_netns: Option<&str>,
    tun_entries: &[TunNetnsInheritance<'_>],
) -> u32 {
    if dial_routing_mark != 0 {
        dial_routing_mark
    } else {
        tun_entries
            .iter()
            .filter(|tun| tun.netns == dial_netns)
            .find_map(|tun| tun.auto_redirect_output_mark)
            .unwrap_or(0)
    }
}

pub(super) struct DialPlatformBuilder<'a> {
    pub(super) base: &'a PlatformNetwork,
    pub(super) tun_entries: Vec<TunNetnsInheritance<'a>>,
    tuns: &'a [weneed_config_adapter::NativeTunPlan],
    pub(super) active_tun_subnets: ActiveTunSubnets,
    #[cfg(target_os = "linux")]
    pub(super) netns_map: LinuxNetnsMap,
    #[cfg(target_os = "linux")]
    pub(super) extra_excluded_ifname: Option<weneed_platform_net::netns_runtime::LinuxTunExclusionSlot>,
}

impl<'a> DialPlatformBuilder<'a> {
    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            clippy::unnecessary_wraps,
            reason = "Linux netns map construction returns Err(CoreNativeRawSocksPrepareError) on target_os = \"linux\""
        )
    )]
    pub(super) fn new(
        config: &'a CoreConfigPlan,
        base: &'a PlatformNetwork,
    ) -> Result<Self, CoreNativeRawSocksPrepareError> {
        let tun_entries = TunNetnsInheritance::from_config(config);
        let active_tun_subnets = base.tun_subnets_for(config);
        #[cfg(target_os = "linux")]
        let scoped_map = current_linux_netns_map();
        #[cfg(target_os = "linux")]
        let netns_map = match scoped_map {
            Some(map) => map,
            None => LinuxNetnsMap::from_config(config)?,
        };
        #[cfg(target_os = "linux")]
        let extra_excluded_ifname = current_linux_external_excluded_ifname();
        Ok(Self {
            base,
            tun_entries,
            tuns: config.tuns(),
            active_tun_subnets,
            #[cfg(target_os = "linux")]
            netns_map,
            #[cfg(target_os = "linux")]
            extra_excluded_ifname,
        })
    }

    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            clippy::unnecessary_wraps,
            reason = "Linux netns resolution returns Err(CoreNativeRawSocksPrepareError) on target_os = \"linux\""
        )
    )]
    pub(super) fn build(
        &self,
        dial: &weneed_config_adapter::OutboundDialOptions,
        apply_detour_index: bool,
    ) -> Result<PreparedDialPlatform, CoreNativeRawSocksPrepareError> {
        let matching_tun = self
            .tun_entries
            .iter()
            .find(|tun| tun.netns == dial.netns.as_deref());
        let suppressed = crate::outbound_group::dial_suppresses_tun_auto_detect(dial);
        let auto_detect_interface = dial
            .auto_detect_interface
            .unwrap_or_else(|| !suppressed && matching_tun.is_some_and(|tun| tun.auto_detect));
        let protect_path = dial
            .protect_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(Box::from);
        let matching_escape_fib = matching_tun.and_then(|tun| tun.escape_fib);
        let inherited_escape = !suppressed
            && dial.routing_table.is_none()
            && dial.auto_detect_interface != Some(false)
            && auto_detect_interface
            && matching_escape_fib.is_some();
        let routing_table = dial
            .routing_table
            .or(if inherited_escape { matching_escape_fib } else { None });
        let routing_table_inherited_escape =
            routing_table.is_some() && !dial.explicit_routing_table;
        let excluded_ifnames = tun_excluded_ifnames(self.tuns, dial.netns.as_deref());
        let generic_cfg = crate::platform_network::OutboundDialConfig::from_adapter_options(
            dial,
            routing_table,
            routing_table_inherited_escape,
            protect_path.clone(),
            auto_detect_interface,
            Arc::clone(&excluded_ifnames),
        );
        let platform = self
            .base
            .clone()
            .with_outbound_dial(generic_cfg)
            .with_active_tun_subnets(self.active_tun_subnets.clone());
        let platform = if apply_detour_index {
            platform.with_detour_index(dial.detour_index)
        } else {
            platform
        };
        #[cfg(target_os = "linux")]
        let (platform, ep_netns) = {
            let netns = match dial.netns.as_deref() {
                Some(spec) => Some(self.netns_map.resolve(spec)?),
                None => None,
            };
            let routing_mark = resolve_auto_redirect_routing_mark(
                dial.routing_mark,
                dial.netns.as_deref(),
                &self.tun_entries,
            );
            let cfg = crate::platform_network::LinuxOutboundDialConfig {
                bind_interface: dial.bind_interface.as_deref().map(Box::from),
                routing_mark,
                netns: netns.clone(),
                auto_detect_interface,
                override_android_vpn: dial.override_android_vpn.unwrap_or(false),
                excluded_ifnames,
                extra_excluded_ifname: self.extra_excluded_ifname.clone(),
                protect_path,
            };
            (
                platform
                    .with_linux_dial(cfg)
                    .with_linux_netns_name(dial.netns.as_deref().map(Box::from)),
                netns,
            )
        };
        Ok(PreparedDialPlatform {
            platform,
            #[cfg(target_os = "linux")]
            netns: ep_netns,
        })
    }
}

pub(super) fn outbound_explicit_handshake_timeout_secs(
    outbound: &OutboundHandlerPlan,
) -> Option<u64> {
    outbound
        .stream()
        .and_then(weneed_config_adapter::StreamPlan::handshake_timeout_secs)
        .or_else(|| match outbound.protocol() {
            OutboundProtocolPlan::Hysteria2(plan) => plan.handshake_timeout_secs(),
            OutboundProtocolPlan::Tuic(plan) => plan.handshake_timeout_secs(),
            OutboundProtocolPlan::Nowhere(plan) => plan.handshake_timeout_secs(),
            _ => None,
        })
}

pub(super) fn build_outbound_platforms(
    config: &CoreConfigPlan,
    outbounds: &[OutboundHandlerPlan],
    builder: &DialPlatformBuilder<'_>,
) -> Result<Arc<[PlatformNetwork]>, CoreNativeRawSocksPrepareError> {
    let mut platforms = Vec::with_capacity(outbounds.len());
    for outbound in outbounds {
        let connect_timeout = config.connection_policy().outbound_connect_timeout(
            outbound.policy(),
            outbound.connect_timeout_secs(),
        );
        let handshake_timeout = config.connection_policy().outbound_handshake_timeout(
            outbound.policy(),
            outbound_explicit_handshake_timeout_secs(outbound),
        );
        let prepared = builder.build(outbound.dial_options(), true)?;
        platforms.push(
            prepared
                .platform
                .with_outbound_tag(outbound.tag())
                .with_phase_timeouts(Some(connect_timeout), Some(handshake_timeout)),
        );
    }
    Ok(platforms.into())
}

pub(super) fn build_xhttp_download_platforms(
    config: &CoreConfigPlan,
    outbounds: &[OutboundHandlerPlan],
    builder: &DialPlatformBuilder<'_>,
) -> Result<Vec<Option<PlatformNetwork>>, CoreNativeRawSocksPrepareError> {
    let mut platforms = Vec::with_capacity(outbounds.len());
    for outbound in outbounds {
        let dl_platform = if let Some(leg) = outbound
            .stream()
            .and_then(weneed_config_adapter::StreamPlan::xhttp_download)
        {
            let connect_timeout = config.connection_policy().outbound_connect_timeout(
                outbound.policy(),
                leg.connect_timeout_secs
                    .or_else(|| outbound.connect_timeout_secs()),
            );
            let handshake_timeout = config
                .connection_policy()
                .outbound_handshake_timeout(outbound.policy(), leg.handshake_timeout_secs);
            Some(
                builder
                    .build(&leg.dial_options, true)?
                    .platform
                    .with_outbound_tag(outbound.tag())
                    .with_phase_timeouts(Some(connect_timeout), Some(handshake_timeout)),
            )
        } else {
            None
        };
        platforms.push(dl_platform);
    }
    Ok(platforms)
}

#[cfg(test)]
mod multi_tun_netns_tests {
    use crate::PlatformNetwork;

    #[cfg(target_os = "linux")]
    use super::LinuxNetnsMap;
    use super::{
        ActiveTunSubnets, DialPlatformBuilder, TunNetnsInheritance,
        resolve_auto_redirect_routing_mark,
    };

    #[test]
    fn multi_tun_netns_inheritance_matches_corresponding_tun_not_first() {
        let base = PlatformNetwork::default();
        let builder = DialPlatformBuilder {
            base: &base,
            tun_entries: vec![
                TunNetnsInheritance {
                    netns: Some("ns-alpha"),
                    auto_detect: false,
                    escape_fib: None,
                    auto_redirect_output_mark: None,
                },
                TunNetnsInheritance {
                    netns: Some("ns-beta"),
                    auto_detect: true,
                    escape_fib: Some(7),
                    auto_redirect_output_mark: Some(0x1234),
                },
            ],
            tuns: &[],
            active_tun_subnets: ActiveTunSubnets::default(),
            #[cfg(target_os = "linux")]
            netns_map: LinuxNetnsMap::default(),
            #[cfg(target_os = "linux")]
            extra_excluded_ifname: None,
        };

        // Positive: outbound in `ns-beta` inherits from the second TUN (auto_detect=true, fib=7),
        // NOT from the first TUN (`ns-alpha`, auto_detect=false).
        #[cfg(not(target_os = "linux"))]
        {
            let assert_no_inheritance = |dial: &weneed_config_adapter::OutboundDialOptions| {
                let built = builder.build(dial, false).unwrap();
                assert!(
                    !built
                        .platform
                        .outbound_dial()
                        .is_some_and(|c| c.auto_detect_interface)
                );
                assert_eq!(
                    built
                        .platform
                        .outbound_dial()
                        .and_then(|c| c.routing_table),
                    None
                );
            };
            let dial_beta = weneed_config_adapter::OutboundDialOptions {
                netns: Some(Box::from("ns-beta")),
                ..weneed_config_adapter::OutboundDialOptions::default()
            };
            let built_beta = builder.build(&dial_beta, false).unwrap();
            let cfg_beta = built_beta.platform.outbound_dial().unwrap();
            assert!(cfg_beta.auto_detect_interface);
            assert_eq!(cfg_beta.routing_table, Some(7));

            // Negative: outbound in `ns-alpha` matches TUN 1 (`auto_detect = false`, `fib = None`).
            assert_no_inheritance(&weneed_config_adapter::OutboundDialOptions {
                netns: Some(Box::from("ns-alpha")),
                ..weneed_config_adapter::OutboundDialOptions::default()
            });

            // Negative: outbound in an unmatched netns (or host None) inherits from neither TUN.
            assert_no_inheritance(&weneed_config_adapter::OutboundDialOptions {
                netns: Some(Box::from("ns-unmatched")),
                ..weneed_config_adapter::OutboundDialOptions::default()
            });

            // Positive explicit override: explicit `autoDetectInterface: false` overrides TUN 2.
            assert_no_inheritance(&weneed_config_adapter::OutboundDialOptions {
                netns: Some(Box::from("ns-beta")),
                auto_detect_interface: Some(false),
                ..weneed_config_adapter::OutboundDialOptions::default()
            });
        }
        #[cfg(target_os = "linux")]
        {
            // Verify lookup table selection directly on Linux where opening real netns files requires privileges.
            let matched = builder
                .tun_entries
                .iter()
                .find(|t| t.netns == Some("ns-beta"))
                .unwrap();
            assert!(matched.auto_detect);
            assert_eq!(matched.escape_fib, Some(7));
            assert_eq!(matched.auto_redirect_output_mark, Some(0x1234));
            assert!(
                !builder
                    .tun_entries
                    .iter()
                    .any(|t| t.netns == Some("ns-unmatched"))
            );
        }
    }

    #[test]
    fn auto_redirect_injects_output_mark_not_reset_mark_scoped_by_netns() {
        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "networkNamespaces": [
                    {"tag": "ns-tun", "type": "existing", "settings": {"path": "/var/run/netns/ns-tun"}}
                ]
            },
            "inbound": [
                {
                    "tag": "tun-host-no-ar",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "wntun0",
                        "address": ["172.20.0.1/30"],
                        "route": {"autoRoute": false}
                    }
                },
                {
                    "tag": "tun-host-ar",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "wntun1",
                        "address": ["172.20.1.1/30"],
                        "route": {"autoRoute": true},
                        "autoRedirect": {"enabled": true, "inputMark": 9101, "outputMark": 9102, "resetMark": 9103}
                    }
                },
                {
                    "tag": "tun-ns-ar",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "wntun2",
                        "netns": "ns-tun",
                        "address": ["172.20.2.1/30"],
                        "route": {"autoRoute": true},
                        "autoRedirect": {"enabled": true, "inputMark": 9201, "outputMark": 9202, "resetMark": 9203}
                    }
                }
            ],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan = weneed_config_adapter::parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            weneed_config_adapter::TunHostPlatform::Linux,
        )
        .unwrap();
        let entries = TunNetnsInheritance::from_config(&plan);
        // Host netns skips the earlier non-autoRedirect TUN and injects outputMark=9102 (NEVER resetMark=9103).
        assert_eq!(resolve_auto_redirect_routing_mark(0, None, &entries), 9102);
        // Named netns injects its own outputMark=9202 (NEVER host mark or resetMark=9203).
        assert_eq!(
            resolve_auto_redirect_routing_mark(0, Some("ns-tun"), &entries),
            9202
        );
        // Unrelated netns gets 0 (no cross-netns leakage).
        assert_eq!(
            resolve_auto_redirect_routing_mark(0, Some("ns-other"), &entries),
            0
        );
        // Explicit routingMark on dial is preserved.
        assert_eq!(
            resolve_auto_redirect_routing_mark(9102, None, &entries),
            9102
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "verifies independent xhttp.download timeouts and multi-level fallback chain"
    )]
    fn xhttp_download_platforms_apply_independent_timeouts_and_fallback_chain() {
        use std::time::Duration;
        use super::{build_outbound_platforms, build_xhttp_download_platforms};

        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "connectTimeoutSecs": 30,
                    "handshakeTimeoutSecs": 18,
                    "profiles": {
                        "tight": {
                            "connectTimeoutSecs": 25,
                            "handshakeTimeoutSecs": 20
                        }
                    }
                }
            },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080}
            }],
            "outbound": [
                {
                    "tag": "xh-override",
                    "protocol": "vless",
                    "policy": "tight",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "dial": {"connectTimeoutSecs": 15},
                    "settings": {"uuid": "11111111-2222-3333-4444-555555555555"},
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "mode": "packet-up",
                            "path": "/up",
                            "download": {
                                "path": "/dl",
                                "dial": {"connectTimeoutSecs": 6},
                                "security": {
                                    "type": "tls",
                                    "handshakeTimeoutSecs": 4,
                                    "settings": {"serverName": "example.com", "insecure": true}
                                }
                            }
                        }
                    },
                    "security": {
                        "type": "tls",
                        "handshakeTimeoutSecs": 12,
                        "settings": {"serverName": "example.com", "insecure": true}
                    }
                },
                {
                    "tag": "xh-inherit",
                    "protocol": "vless",
                    "policy": "tight",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "dial": {"connectTimeoutSecs": 15},
                    "settings": {"uuid": "11111111-2222-3333-4444-555555555555"},
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "mode": "packet-up",
                            "path": "/up",
                            "download": {
                                "path": "/dl"
                            }
                        }
                    },
                    "security": {
                        "type": "tls",
                        "handshakeTimeoutSecs": 12,
                        "settings": {"serverName": "example.com", "insecure": true}
                    }
                },
                {
                    "tag": "xh-policy-fallback",
                    "protocol": "vless",
                    "policy": "tight",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "settings": {"uuid": "11111111-2222-3333-4444-555555555555"},
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "mode": "packet-up",
                            "path": "/up",
                            "download": {
                                "path": "/dl",
                                "security": {
                                    "type": "tls",
                                    "settings": {"serverName": "example.com", "insecure": true}
                                }
                            }
                        }
                    },
                    "security": {
                        "type": "tls",
                        "handshakeTimeoutSecs": 12,
                        "settings": {"serverName": "example.com", "insecure": true}
                    }
                },
                {
                    "tag": "xh-global-fallback",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "settings": {"uuid": "11111111-2222-3333-4444-555555555555"},
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "mode": "packet-up",
                            "path": "/up",
                            "download": {
                                "path": "/dl",
                                "dial": {"connectTimeoutSecs": 7}
                            }
                        }
                    },
                    "security": {
                        "type": "tls",
                        "settings": {"serverName": "example.com", "insecure": true}
                    }
                }
            ],
            "route": {"final": "xh-override"}
        });

        let plan = weneed_config_adapter::parse_native_config_json(&cfg.to_string()).unwrap();
        let base = PlatformNetwork::default();
        let builder = DialPlatformBuilder::new(&plan, &base).expect("generation platform builder");
        let main_platforms = build_outbound_platforms(&plan, plan.outbounds(), &builder)
            .expect("main dial platforms");
        let dl_platforms = build_xhttp_download_platforms(&plan, plan.outbounds(), &builder)
            .expect("download dial platforms");
        let target = std::net::Ipv4Addr::new(192, 0, 2, 9);
        let download = dl_platforms[0].as_ref().expect("separate download leg");
        for platform in [&main_platforms[0], download] {
            assert!(platform.check_tun_self_loop(target.into()).is_ok());
        }
        builder.active_tun_subnets.set_runtime(
            "adopted", None, &[(std::net::Ipv4Addr::new(192, 0, 2, 1), 24)], &[],
        );
        for platform in [&main_platforms[0], download] {
            assert!(matches!(
                platform.check_tun_self_loop(target.into()),
                Err(crate::PlatformNetworkError::PolicyDenied { .. })
            ));
        }
        assert!(base.check_tun_self_loop(target.into()).is_ok(), "no cross-generation mutation");

        // 0: explicit download override (6s connect, 4s handshake) while main stays (15s, 12s).
        assert_eq!(main_platforms[0].connect_timeout(), Some(Duration::from_secs(15)));
        assert_eq!(main_platforms[0].handshake_timeout(), Some(Duration::from_secs(12)));
        let dl0 = dl_platforms[0].as_ref().expect("xh-override download platform");
        assert_eq!(dl0.connect_timeout(), Some(Duration::from_secs(6)));
        assert_eq!(dl0.handshake_timeout(), Some(Duration::from_secs(4)));

        // 1: download omits dial & security -> inherits main (15s connect, 12s handshake).
        let dl1 = dl_platforms[1].as_ref().expect("xh-inherit download platform");
        assert_eq!(dl1.connect_timeout(), Some(Duration::from_secs(15)));
        assert_eq!(dl1.handshake_timeout(), Some(Duration::from_secs(12)));

        // 2: download overrides security without handshakeTimeoutSecs & omits connectTimeoutSecs
        // -> falls back to outbound policy "tight" (25s connect, 20s handshake).
        let dl2 = dl_platforms[2].as_ref().expect("xh-policy-fallback download platform");
        assert_eq!(dl2.connect_timeout(), Some(Duration::from_secs(25)));
        assert_eq!(dl2.handshake_timeout(), Some(Duration::from_secs(20)));

        // 3: download overrides only connectTimeoutSecs=7; handshake falls back to global policy (18s).
        let dl3 = dl_platforms[3].as_ref().expect("xh-global-fallback download platform");
        assert_eq!(dl3.connect_timeout(), Some(Duration::from_secs(7)));
        assert_eq!(dl3.handshake_timeout(), Some(Duration::from_secs(18)));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "A-32 test covers all 9 TUN autoDetectInterface and FreeBSD escape FIB suppression triggers"
    )]
    fn dial_platform_builder_suppresses_tun_auto_detect_and_escape_fib() {
        use std::net::{IpAddr, Ipv4Addr};
        use weneed_config_adapter::{NativeBindSourceMode, OutboundDialOptions};
        use weneed_routing_core::{IpPrefix, NetworkSelectionPlan, NetworkSelectionStrategy};

        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/30"],
                    "route": {"autoDetectInterface": true},
                    "platform": {"freebsd": {"escapeRoutingTable": 9}}
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = weneed_config_adapter::parse_native_config_json(&cfg.to_string()).unwrap();
        let base = PlatformNetwork::default();
        let builder = DialPlatformBuilder::new(&plan, &base).unwrap();

        // Positive: unsuppressed dial inherits TUN autoDetectInterface + escapeRoutingTable=9.
        let ok = builder
            .build(&OutboundDialOptions::default(), false)
            .unwrap();
        let ok_cfg = ok.platform.outbound_dial().expect("outbound_dial");
        assert!(ok_cfg.auto_detect_interface);
        assert_eq!(ok_cfg.routing_table, Some(9));
        assert!(ok_cfg.routing_table_inherited_escape);

        // Negative: all 9 suppression triggers keep autoDetectInterface=false and escape FIB off.
        let cases: [(&str, OutboundDialOptions); 9] = [
            (
                "bind_interface",
                OutboundDialOptions {
                    bind_interface: Some(Box::from("eth0")),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "bind_v4",
                OutboundDialOptions {
                    bind_v4: Some(
                        IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 32).unwrap(),
                    ),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "bind_v6",
                OutboundDialOptions {
                    bind_v6: Some(IpPrefix::new("2001:db8::1".parse().unwrap(), 128).unwrap()),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "bind_source_mode",
                OutboundDialOptions {
                    bind_source_mode: Some(NativeBindSourceMode::InboundLocal),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "routing_table",
                OutboundDialOptions {
                    routing_table: Some(4),
                    explicit_routing_table: true,
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "network_selection",
                OutboundDialOptions {
                    network_selection: Some(NetworkSelectionPlan {
                        strategy: NetworkSelectionStrategy::Default,
                        types: Some(Box::from([weneed_routing_core::HostNetworkType::Wifi])),
                        fallback_types: None,
                        fallback_delay_ms: 0,
                    }),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "detour_index",
                OutboundDialOptions {
                    detour_index: Some(0),
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "routing_mark",
                OutboundDialOptions {
                    routing_mark: 100,
                    ..OutboundDialOptions::default()
                },
            ),
            (
                "protect_path",
                OutboundDialOptions {
                    protect_path: Some(Box::from("/var/run/protect.sock")),
                    ..OutboundDialOptions::default()
                },
            ),
        ];
        for (name, dial) in cases {
            let built = builder.build(&dial, false).unwrap();
            assert!(
                !built.platform.outbound_dial().is_some_and(|c| c.auto_detect_interface),
                "{name} must suppress autoDetectInterface"
            );
            assert!(
                !built
                    .platform
                    .outbound_dial()
                    .is_some_and(|c| c.routing_table_inherited_escape),
                "{name} must suppress escape FIB"
            );
            assert_ne!(
                built.platform.outbound_dial().and_then(|c| c.routing_table),
                Some(9),
                "{name} must not inherit escape FIB 9"
            );
        }
    }
}
