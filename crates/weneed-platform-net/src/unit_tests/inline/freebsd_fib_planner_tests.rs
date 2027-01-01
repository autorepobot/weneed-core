// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

fn parse_freebsd(settings: &serde_json::Value) -> NativeTunPlan {
    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "tun-fb", "protocol": "tun", "settings": settings}],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
            "final": "local"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::FreeBsd)
        .unwrap()
        .tun()
        .unwrap()
        .clone()
}

fn check_setup_pairs(plan: &FreeBsdFibPlan) {
    let mut paired = std::collections::BTreeSet::new();
    for inverse in &plan.teardown_steps {
        if inverse.phase == FreeBsdTeardownPhase::CloseFdAndDestroyInterface {
            assert!(inverse.setup_index.is_none());
            continue;
        }
        let index = inverse.setup_index.expect("setup index");
        assert!(paired.insert(index), "duplicate inverse for {index}");
        let (program, args, _) = &plan.setup_commands[index];
        assert_eq!(program, &inverse.program);
        if inverse.phase == FreeBsdTeardownPhase::RemoveDns {
            assert_eq!(args[0], "-a");
            assert_eq!(inverse.args, ["-f", "-d", &args[1]]);
        } else {
            assert_eq!(args[..3], inverse.args[..3]);
            assert_eq!(args[3], "add");
            assert_eq!(inverse.args[3], "delete");
            assert!(args[4..].starts_with(&inverse.args[4..]));
            let expected = if inverse.phase == FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes {
                plan.escape_fib
            } else {
                plan.capture_fib
            };
            assert_eq!(args[0], expected.to_string());
        }
    }
    for (index, (program, args, _)) in plan.setup_commands.iter().enumerate() {
        let capture_loopback = program == "/usr/sbin/setfib"
            && args[0] == plan.capture_fib.to_string()
            && args.last().is_some_and(|iface| iface == "lo0");
        assert_eq!(
            paired.contains(&index),
            program != "/sbin/ifconfig" && !capture_loopback,
            "setup {index}: {program} {args:?}"
        );
    }
}

#[test]
fn freebsd_fib_planner_validates_bounds_and_bind_all_fibs() {
    let tun = parse_freebsd(&serde_json::json!({
        "address": ["172.19.0.1/30", "fd00:19::1/126"],
        "route": {"autoRoute": true, "autoDetectInterface": true},
        "dns": {"mode": "native"},
        "platform": {"freebsd": {"escapeRoutingTable": 2, "escapeMode": "mirror"}}
    }));

    // escape_fib >= host_fibs rejected
    let err_fibs = build_freebsd_fib_plan(
        &tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 2,
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap_err();
    assert!(err_fibs.contains("net.fibs"));

    // escape == capture rejected when autoRoute + autoDetectInterface
    let err_same = build_freebsd_fib_plan(
        &tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            capture_fib: 2,
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap_err();
    assert!(err_same.contains("differ from capture FIB"));

    // bind_all_fibs == 0 rejects listener or interface in another FIB
    let err_bind = build_freebsd_fib_plan(
        &tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 0,
            capture_fib: 0,
            existing_interface_fib: Some(1),
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap_err();
    assert!(err_bind.contains("SIOCGIFFIB"));

    let err_listener = build_freebsd_fib_plan(
        &tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 0,
            capture_fib: 0,
            inbound_listener_fibs: vec![1],
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap_err();
    assert!(err_listener.contains("inbound listener"));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end FreeBSD FIB planner assertions cover split routes, loopback, and teardown together"
)]
fn freebsd_fib_planner_emits_no_dad_split_routes_loopback_rule_and_4_step_teardown() {
    let tun = parse_freebsd(&serde_json::json!({
        "address": ["172.19.0.1/30", "fd00:19::1/126"],
        "mtu": 1500,
        "route": {
            "autoRoute": true,
            "autoDetectInterface": true,
            "excludeAddresses": ["198.51.100.0/24", "2001:db8:dead::/48"]
        },
        "dns": {"mode": "native"},
        "platform": {"freebsd": {"escapeRoutingTable": 1, "escapeMode": "mirror"}}
    }));

    // my_fibnum == 0 skips loopback route addition on escape FIB
    let p_fib0 = build_freebsd_fib_plan(
        &tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 1,
            my_fibnum: 0,
            capture_fib: 0,
            escape_v4_gateway: Some("192.0.2.1".to_owned()),
            escape_v6_gateway: Some("fe80::1%vtnet0".to_owned()),
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap();
    assert!(!p_fib0.add_loopback_route_on_escape_fib);
    assert!(p_fib0.capture_v4_routes.contains(&"0.0.0.0/1".to_owned()));
    // 2001:db8:dead::/48 falls inside ::/1, so ::/1 splits around it while 8000::/1 remains intact.
    assert!(!p_fib0.capture_v6_routes.contains(&"::/1".to_owned()));
    assert!(!p_fib0.capture_v6_routes.contains(&"2001:db8:dead::/48".to_owned()));
    assert!(p_fib0.capture_v6_routes.contains(&"::/3".to_owned()));
    assert!(p_fib0.capture_v6_routes.contains(&"4000::/2".to_owned()));
    assert!(p_fib0.capture_v6_routes.contains(&"8000::/1".to_owned()));
    assert!(
        p_fib0
            .setup_commands
            .iter()
            .any(|(prog, args, _)| prog == "/sbin/ifconfig"
                && args == &["tun0", "inet6", "-ifdisabled", "no_dad"])
    );
    assert!(
        p_fib0
            .setup_commands
            .iter()
            .any(|(prog, args, _)| prog == "/sbin/ifconfig"
                && args.contains(&"no_dad".to_owned()))
    );

    // Strict 4-step teardown order: RemoveDns -> DeleteCaptureRoutesWhileTunOpen -> DeleteOwnedEscapeRoutes -> CloseFdAndDestroyInterface
    let phases: Vec<FreeBsdTeardownPhase> =
        p_fib0.teardown_steps.iter().map(|s| s.phase).collect();
    assert_eq!(phases.first(), Some(&FreeBsdTeardownPhase::RemoveDns));
    check_setup_pairs(&p_fib0);
    assert_eq!(p_fib0.teardown_steps[0].program, "/sbin/resolvconf");
    assert_eq!(p_fib0.teardown_steps[0].args, vec!["-f", "-d", "tun0"]);
    assert!(
        phases
            .windows(2)
            .all(|w| (w[0] as u8) <= (w[1] as u8)),
        "teardown phases out of order: {phases:?}"
    );
    assert_eq!(
        phases.last(),
        Some(&FreeBsdTeardownPhase::CloseFdAndDestroyInterface)
    );

    // my_fibnum != 0 enables loopback route on escape FIB
    let p_fib1 = build_freebsd_fib_plan(
        &tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 0,
            my_fibnum: 1,
            capture_fib: 0,
            escape_v4_gateway: Some("192.0.2.1".to_owned()),
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap();
    assert!(p_fib1.add_loopback_route_on_escape_fib);

    // autoRoute=true + autoDetectInterface=false installs capture routes without touching escape FIB routes
    let custom_route_tun = parse_freebsd(&serde_json::json!({
        "interfaceName": "tun1",
        "address": ["172.19.2.1/30", "fd00:19:2::1/126"],
        "mtu": 1500,
        "route": {
            "autoRoute": true,
            "autoDetectInterface": false,
            "includeAddresses": ["198.51.100.0/24", "2001:db8:fb5d::/48"]
        },
        "dns": {"mode": "hijackOnly"},
        "platform": {"freebsd": {"escapeRoutingTable": 1, "escapeMode": "mirror"}}
    }));
    let p_ext_route = build_freebsd_fib_plan(
        &custom_route_tun,
        "tun1",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 1,
            my_fibnum: 0,
            capture_fib: 0,
            escape_v4_gateway: Some("192.0.2.1".to_owned()),
            escape_v6_gateway: Some("fe80::1%vtnet0".to_owned()),
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap();
    assert!(
        p_ext_route
            .teardown_steps
            .iter()
            .any(|s| s.phase == FreeBsdTeardownPhase::DeleteCaptureRoutesWhileTunOpen)
    );
    assert!(
        p_ext_route
            .teardown_steps
            .iter()
            .all(|s| s.phase != FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes)
    );

    // externalDevice preserves device on teardown (no destroy command)
    let ext_tun = parse_freebsd(&serde_json::json!({
        "interfaceName": "tun3",
        "externalDevice": true,
        "route": {"autoRoute": false},
        "dns": {"mode": "disabled"},
        "platform": {"freebsd": {"escapeRoutingTable": 1, "escapeMode": "readOnly"}}
    }));
    let p_ext = build_freebsd_fib_plan(&ext_tun, "tun3", &FreeBsdHostFibState::default()).unwrap();
    assert_eq!(p_ext.teardown_steps, Vec::<FreeBsdPlannedCommand>::new());
}

#[test]
fn freebsd_fib_planner_handles_p2p_peer_pinned_dns_fd_handoff_and_add_verb() {
    let tun = parse_freebsd(&serde_json::json!({
        "address": ["172.19.0.1/30", "fd00:19::1/126"],
        "mtu": 1500,
        "route": {"autoRoute": true, "autoDetectInterface": true},
        "dns": {"mode": "native"},
        "platform": {"freebsd": {"escapeRoutingTable": 1, "escapeMode": "mirror"}}
    }));
    let plan = build_freebsd_fib_plan(
        &tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 1,
            my_fibnum: 0,
            capture_fib: 0,
            escape_v4_gateway: Some("10.0.2.2".to_owned()),
            escape_v6_gateway: Some("fe80::1%vtnet0".to_owned()),
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap();

    assert!(plan.setup_commands.iter().any(|(prog, args, _)| {
        prog == "/sbin/ifconfig"
            && args == &["tun0", "inet", "172.19.0.1/30", "172.19.0.2", "up"]
    }));
    assert!(!plan.capture_v4_routes.iter().any(|r| r == "172.19.0.2/32"));
    assert!(!plan.capture_v6_routes.iter().any(|r| r == "fd00:19::2/128"));
    assert!(
        plan.setup_commands
            .iter()
            .all(|(_, args, _)| !args.iter().any(|a| a == "replace"))
    );
    assert!(
        plan.teardown_steps
            .iter()
            .all(|s| !s.args.iter().any(|a| a == "replace"))
    );

    let ext_dns_tun = parse_freebsd(&serde_json::json!({
        "address": ["172.19.0.1/30", "fd00:19::1/126"],
        "mtu": 1500,
        "route": {
            "autoRoute": true,
            "autoDetectInterface": true,
            "includeAddresses": ["198.51.100.0/24"]
        },
        "dns": {"mode": "systemAndHijack", "addresses": ["8.8.8.8", "2001:4860:4860::8888"]},
        "platform": {"freebsd": {"escapeRoutingTable": 1, "escapeMode": "mirror"}}
    }));
    let ext_dns_plan =
        build_freebsd_fib_plan(&ext_dns_tun, "tun0", &FreeBsdHostFibState::default()).unwrap();
    assert!(ext_dns_plan.capture_v4_routes.contains(&"8.8.8.8/32".to_owned()));
    assert!(
        ext_dns_plan
            .capture_v6_routes
            .contains(&"2001:4860:4860::8888/128".to_owned())
    );

    let fd_tun = parse_freebsd(&serde_json::json!({
        "fileDescriptor": 7,
        "address": ["172.19.3.1/30", "fd00:19:3::1/126"],
        "mtu": 1500,
        "route": {"autoRoute": false},
        "dns": {"mode": "hijackOnly"}
    }));
    let fd_plan =
        build_freebsd_fib_plan(&fd_tun, "tun-fd", &FreeBsdHostFibState::default()).unwrap();
    assert_eq!(fd_plan.setup_commands, Vec::new());
    assert_eq!(fd_plan.teardown_steps, Vec::new());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies all FreeBSD CI config scenarios against one shared host fixture"
)]
fn freebsd_ci_scenarios_parse_and_plan_cleanly() {
    let host = FreeBsdHostFibState {
        host_fibs: 4,
        bind_all_fibs: 1,
        my_fibnum: 0,
        capture_fib: 0,
        escape_v4_gateway: Some("198.18.200.1".to_owned()),
        escape_v6_gateway: Some("fd00:200::1".to_owned()),
        escape_v4_iface: Some("epair0a".to_owned()),
        escape_v6_iface: Some("epair0a".to_owned()),
        ..FreeBsdHostFibState::default()
    };

    let scen1 = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-chk", "protocol": "tun",
            "settings": {
                "interfaceName": "tun0",
                "address": ["172.19.0.1/30", "fd00:19::1/126"],
                "mtu": 1500, "stack": "weneed",
                "route": {"autoRoute": true, "autoDetectInterface": true, "includeAddresses": ["198.51.100.0/24", "2001:db8:fb5d::/48"]},
                "dns": {"mode": "native"},
                "platform": {"freebsd": {"escapeRoutingTable": 1, "escapeMode": "mirror"}}
            }
        }],
        "dns": {"resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"chk.test": ["127.0.0.1"]}}}], "final": "h"},
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let p1 = parse_native_config_json_for_platform(&scen1.to_string(), None, TunHostPlatform::FreeBsd)
        .expect("scen1 parses");
    build_freebsd_fib_plan(p1.tun().unwrap(), "tun0", &host).expect("scen1 plans");

    for emode in ["mirror", "readOnly"] {
        let scen2 = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-fb", "protocol": "tun",
                "settings": {
                    "interfaceName": "tun0",
                    "address": ["172.19.0.1/30", "fd00:19::1/126"],
                    "mtu": 1500, "stack": "weneed",
                    "route": {
                        "autoRoute": true, "autoDetectInterface": true,
                        "includeAddresses": ["198.51.100.0/24", "2001:db8:fb5d::/48"]
                    },
                    "dns": {"mode": "native"},
                    "platform": {"freebsd": {"escapeRoutingTable": 1, "escapeMode": emode}}
                }
            }],
            "dns": {
                "resolvers": [{
                    "tag": "up-dns", "type": "udp",
                    "server": {"address": "198.18.200.1", "port": 5353},
                    "dial": {"routingTable": 1}
                }],
                "final": "up-dns"
            },
            "outbound": [
                {
                    "tag": "socks-escape", "protocol": "socks",
                    "server": {"address": "198.18.200.1", "port": 1080},
                    "settings": {"udpRelay": true}
                },
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [{"when": {"dstIp": ["198.18.200.0/24"]}, "action": {"type": "route", "outbound": "direct"}}],
                "final": "socks-escape"
            }
        });
        let p2 = parse_native_config_json_for_platform(&scen2.to_string(), None, TunHostPlatform::FreeBsd)
            .expect("scen2 parses");
        build_freebsd_fib_plan(p2.tun().unwrap(), "tun0", &host).expect("scen2 plans");
    }

    let scen3_ext = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-ext", "protocol": "tun",
            "settings": {
                "interfaceName": "tun1", "externalDevice": true,
                "address": ["172.19.2.1/30", "fd00:19:2::1/126"],
                "mtu": 1500, "stack": "weneed",
                "route": {"autoRoute": false},
                "dns": {"mode": "hijackOnly", "addresses": ["172.19.2.2", "fd00:19:2::2"]}
            }
        }],
        "dns": {"resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"ext.test": ["198.51.100.42", "2001:db8:fb5d::42"]}}}], "final": "h"},
        "outbound": [{"tag": "socks-ext", "protocol": "socks", "server": {"address": "198.18.200.1", "port": 1080}, "dial": {"protectPath": "/tmp/fb-protect.sock"}}],
        "route": {"final": "socks-ext"}
    });
    let p3_ext = parse_native_config_json_for_platform(&scen3_ext.to_string(), None, TunHostPlatform::FreeBsd)
        .expect("scen3 ext parses");
    let plan3_ext = build_freebsd_fib_plan(p3_ext.tun().unwrap(), "tun1", &host).expect("scen3 ext plans");
    assert_eq!(plan3_ext.setup_commands, Vec::new());
    assert_eq!(plan3_ext.teardown_steps, Vec::new());

    let scen3_fd = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-fd", "protocol": "tun",
            "settings": {
                "fileDescriptor": 7,
                "address": ["172.19.3.1/30", "fd00:19:3::1/126"],
                "mtu": 1500, "stack": "weneed",
                "route": {"autoRoute": false},
                "dns": {"mode": "hijackOnly"}
            }
        }],
        "dns": {"resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"fd.test": ["127.0.0.1"]}}}], "final": "h"},
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let p3_fd = parse_native_config_json_for_platform(&scen3_fd.to_string(), None, TunHostPlatform::FreeBsd)
        .expect("scen3 fd parses");
    let plan3_fd = build_freebsd_fib_plan(p3_fd.tun().unwrap(), "tun-fd", &host).expect("scen3 fd plans");
    assert_eq!(plan3_fd.setup_commands, Vec::new());
    assert_eq!(plan3_fd.teardown_steps, Vec::new());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end FreeBSD multi-FIB test covers udp.bind_all_fibs, resolvconf -x, mirror conflict scan, IPv6 loopback, direct routes, and escape-FIB loopback diagnostics together"
)]
fn freebsd_fib_planner_checks_udp_bind_all_fibs_dns_mirror_conflicts_and_loopback_routes()
{
    let mirror_tun = parse_freebsd(&serde_json::json!({
        "address": ["172.19.0.1/30", "fd00:19::1/126"],
        "mtu": 1500,
        "route": {"autoRoute": true, "autoDetectInterface": true},
        "dns": {"mode": "native"},
        "platform": {"freebsd": {"escapeRoutingTable": 2, "escapeMode": "mirror"}}
    }));

    // 1. udp.bind_all_fibs == 0 rejects physical egress NIC FIB != escapeRoutingTable.
    let err_egress = build_freebsd_fib_plan(
        &mirror_tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 0,
            capture_fib: 0,
            physical_egress_nic_fib: Some(0),
            escape_v4_gateway: Some("192.0.2.1".to_owned()),
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap_err();
    assert!(err_egress.contains("net.inet.udp.bind_all_fibs=0"));
    assert!(err_egress.contains("escapeRoutingTable"));

    // 2a. Stock FreeBSD kernel IPv6 `lo0` reject routes (`UGRS lo0`) must NOT trigger foreign conflicts!
    let netstat_stock_ipv6_lo0 = "\
Routing tables (fib: 2)

Internet:
Destination        Gateway            Flags     Netif Expire
127.0.0.1          link#2             UHS       lo0

Internet6:
Destination                       Gateway                       Flags     Netif Expire
::/96                             ::1                           UGRS      lo0
::1                               link#2                        UHS       lo0
::ffff:0.0.0.0/96                 ::1                           UGRS      lo0
fe80::/10                         ::1                           UGRS      lo0
ff02::/16                         ::1                           UGRS      lo0
";
    let parsed_stock = parse_freebsd_netstat_fib_routes(netstat_stock_ipv6_lo0);
    assert!(parsed_stock.has_loopback_v4);
    assert!(parsed_stock.has_loopback_v6);
    assert!(
        parsed_stock.foreign_conflicts.is_empty(),
        "stock kernel IPv6 lo0 UGRS routes must not trigger conflicts: {:?}",
        parsed_stock.foreign_conflicts
    );

    // 2b. escapeMode "mirror" rejects foreign RTF_GATEWAY / RTF_STATIC routes on non-lo0 interfaces instead of overwriting.
    let netstat_with_conflict = "\
Routing tables (fib: 2)

Internet:
Destination        Gateway            Flags     Netif Expire
default            198.51.100.1       UGS       vtnet0
10.20.0.0/16       link#1             US        vtnet0
127.0.0.1          link#2             UHS       lo0

Internet6:
Destination                       Gateway                       Flags     Netif Expire
::/96                             ::1                           UGRS      lo0
::1                               link#2                        UHS       lo0
";
    let parsed_conflict = parse_freebsd_netstat_fib_routes(netstat_with_conflict);
    assert!(parsed_conflict.has_loopback_v4);
    assert!(parsed_conflict.has_loopback_v6);
    assert_eq!(parsed_conflict.foreign_conflicts.len(), 2);
    assert!(parsed_conflict.foreign_conflicts[0].contains("default"));
    assert!(parsed_conflict.foreign_conflicts[1].contains("10.20.0.0/16"));

    let err_conflict = build_freebsd_fib_plan(
        &mirror_tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 1,
            escape_v4_gateway: Some("192.0.2.1".to_owned()),
            escape_fib_foreign_conflicts: parsed_conflict.foreign_conflicts,
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap_err();
    assert!(err_conflict.contains("foreign"));

    // 3. resolvconf passes `-x`, mirror installs IPv6 `::1` alongside `127.0.0.1`, and mirrors non-TUN IFF_UP direct routes.
    let mirror_plan = build_freebsd_fib_plan(
        &mirror_tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 1,
            my_fibnum: 1,
            capture_fib: 1,
            escape_v4_gateway: Some("192.0.2.1".to_owned()),
            escape_v6_gateway: Some("fe80::1%vtnet0".to_owned()),
            mirror_direct_routes: vec![
                FreeBsdDirectRoute {
                    cidr: "192.0.2.0/24".to_owned(),
                    is_ipv6: false,
                    ifname: "vtnet0".to_owned(),
                },
                FreeBsdDirectRoute {
                    cidr: "2001:db8:1::/64".to_owned(),
                    is_ipv6: true,
                    ifname: "vtnet0".to_owned(),
                },
                // TUN interface itself and lo0 must not be mirrored as direct routes.
                FreeBsdDirectRoute {
                    cidr: "172.19.0.0/30".to_owned(),
                    is_ipv6: false,
                    ifname: "tun0".to_owned(),
                },
            ],
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap();
    check_setup_pairs(&mirror_plan);
    assert!(
        mirror_plan
            .setup_commands
            .iter()
            .any(|(prog, args, _)| prog == "/sbin/resolvconf" && args == &["-a", "tun0", "-x"]),
        "resolvconf must pass -x for exclusive DNS precedence"
    );
    assert!(mirror_plan.setup_commands.iter().any(|(prog, args, _)| {
        prog == "/usr/sbin/setfib"
            && args == &["2", "/sbin/route", "-q", "add", "-inet6", "-host", "::1", "-iface", "lo0"]
    }));
    assert!(mirror_plan.setup_commands.iter().any(|(prog, args, _)| {
        prog == "/usr/sbin/setfib"
            && args == &["1", "/sbin/route", "-q", "add", "-inet6", "-host", "::1", "-iface", "lo0"]
    }));
    assert!(mirror_plan.setup_commands.iter().any(|(prog, args, _)| {
        prog == "/usr/sbin/setfib"
            && args
                == &[
                    "2",
                    "/sbin/route",
                    "-q",
                    "add",
                    "-net",
                    "192.0.2.0/24",
                    "-interface",
                    "vtnet0"
                ]
    }));
    assert!(mirror_plan.setup_commands.iter().any(|(prog, args, _)| {
        prog == "/usr/sbin/setfib"
            && args
                == &[
                    "2",
                    "/sbin/route",
                    "-q",
                    "add",
                    "-inet6",
                    "-net",
                    "2001:db8:1::/64",
                    "-interface",
                    "vtnet0"
                ]
    }));
    assert!(
        !mirror_plan
            .setup_commands
            .iter()
            .any(|(_, args, _)| args.iter().any(|a| a == "172.19.0.0/30")),
        "TUN's own subnet must not be mirrored onto escape FIB"
    );

    // 4. In "readOnly" mode, warn at high severity if my_fibnum and escapeRoutingTable are nonzero and the escape FIB lacks lo0.
    let ro_tun = parse_freebsd(&serde_json::json!({
        "address": ["172.19.0.1/30", "fd00:19::1/126"],
        "mtu": 1500,
        "route": {"autoRoute": true, "autoDetectInterface": true},
        "dns": {"mode": "disabled"},
        "platform": {"freebsd": {"escapeRoutingTable": 2, "escapeMode": "readOnly"}}
    }));
    let no_lo_netstat = "\
Routing tables (fib: 2)
Internet:
Destination        Gateway            Flags     Netif Expire
default            192.0.2.1          UGS       vtnet0
";
    let no_lo = parse_freebsd_netstat_fib_routes(no_lo_netstat);
    assert!(!no_lo.has_loopback_v4);
    assert!(!no_lo.has_loopback_v6);
    let ro_plan = build_freebsd_fib_plan(
        &ro_tun,
        "tun0",
        &FreeBsdHostFibState {
            host_fibs: 4,
            bind_all_fibs: 1,
            my_fibnum: 1,
            capture_fib: 1,
            escape_v4_gateway: Some("192.0.2.1".to_owned()),
            escape_fib_has_loopback_v4: no_lo.has_loopback_v4,
            escape_fib_has_loopback_v6: no_lo.has_loopback_v6,
            ..FreeBsdHostFibState::default()
        },
    )
    .unwrap();
    assert!(
        ro_plan
            .warnings
            .iter()
            .any(|w| w.contains("lacks lo0 loopback route(s)") && w.contains("127.0.0.1") && w.contains("::1")),
        "expected loopback reachability warning, got {:?}",
        ro_plan.warnings
    );

    // 5. Post-write resolvconf verification covers /etc/resolv.conf and local_unbound forward.conf.
    let pub_ips = vec![
        IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)),
        IpAddr::V6("fd00:19::2".parse().unwrap()),
    ];
    verify_freebsd_resolvconf_applied(
        &pub_ips,
        Some("# Generated by resolvconf\nnameserver 172.19.0.2\nnameserver fd00:19::2\n"),
        None,
    )
    .unwrap();
    verify_freebsd_resolvconf_applied(
        &pub_ips,
        Some("nameserver 127.0.0.1\n"),
        Some("forward-zone:\n  name: .\n  forward-addr: 172.19.0.2@53\n  forward-addr: fd00:19::2\n"),
    )
    .unwrap();
    let err_res = verify_freebsd_resolvconf_applied(
        &pub_ips,
        Some("nameserver 8.8.8.8\n"),
        None,
    )
    .unwrap_err();
    assert!(err_res.contains("172.19.0.2"));
    assert!(err_res.contains("fd00:19::2"));
}
