// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::Ipv4Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use weneed_config_adapter::{outbound_supports_icmp, parse_native_config_json};

fn write_temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "weneed-group-unit-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn selector_commit_preserves_connections_and_snapshot_on_failure() {
    use std::fs;

    let root = write_temp_dir("selector-commit");
    let config = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0},
            "state": {"enabled": true, "dir": root, "storeSelected": true}},
        "inbound": [{"tag": "in", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10910},
            "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [
            {"tag": "a", "protocol": "direct"},
            {"tag": "b", "protocol": "direct"},
            {"tag": "first", "group": "selector", "settings": {
                "members": ["a", "b"], "default": "a", "interruptExisting": true}},
            {"tag": "second", "group": "selector", "settings": {
                "members": ["a", "b"], "default": "a"}}
        ],
        "route": {"final": "first"}
    });
    let plan = parse_native_config_json(&config.to_string()).expect("two selectors");
    let store = crate::config_driven_dns::state_store::open_or_reuse(
        plan.state().expect("state enabled"),
    ).expect("open selector state");
    let registry = OutboundGroupRegistry::from_config(&plan);
    registry.attach_state_store(Arc::clone(&store));
    let bus = Arc::new(crate::EventBus::new());
    registry.set_event_bus(Arc::clone(&bus));
    assert_eq!(registry.select_member("first", "b"), Ok(true));
    let tokens = [Network::Tcp, Network::Udp].map(|network| {
        let target = Destination::new(network, Host::Ip(Ipv4Addr::LOCALHOST.into()), 80);
        let (index, token) = registry.resolve_outbound(2, &target, &IngressContext::default())
            .expect("resolve selected member");
        assert_eq!(index, 1);
        token.expect("interruptible generation")
    });
    let epoch = registry.selection_epoch();
    let seq = bus.current_seq();
    let file = store.directory().join("selected-groups.bin");
    let saved = store.directory().join("saved");
    fs::rename(&file, &saved).expect("preserve committed state");
    fs::create_dir(&file).expect("block replacement");
    assert_eq!(registry.select_member("first", "a"), Err(OutboundGroupSelectError::PersistenceFailed));
    assert_eq!(registry.selection_epoch(), epoch);
    assert_eq!(bus.current_seq(), seq);
    assert!(tokens.iter().all(|token| !token.is_cancelled()));
    assert!(registry.snapshots().iter().any(|s| s.tag == "first" && s.selected == "b"));
    fs::remove_dir(&file).expect("unblock replacement");
    fs::rename(saved, &file).expect("restore committed state");
    assert_eq!(registry.select_member("second", "b"), Ok(true));
    let disk = load_selected_groups(store.directory());
    assert_eq!(disk["first"], "b");
    assert_eq!(disk["second"], "b");
    assert_eq!(registry.select_member("first", "a"), Ok(true));
    assert!(tokens.iter().all(GroupCancellation::is_cancelled));
    assert_concurrent_selections(&registry, &store, &bus);
    drop(registry);
    drop(store);
    fs::remove_dir_all(root).expect("remove selector fixture");
}

fn assert_concurrent_selections(registry: &OutboundGroupRegistry, store: &StateStore, bus: &Arc<crate::EventBus>) {
    let mut events = bus.subscribe(None);
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for (tag, member) in [("first", "a"), ("first", "b"), ("second", "a"), ("second", "b")] {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                registry.select_member(tag, member).expect("concurrent selector commit");
            });
        }
    });
    let mut published = BTreeMap::new();
    for _ in 0..4 {
        let Some(crate::EventDelivery::Event(event)) = events.try_next() else {
            panic!("missing selector event");
        };
        let data: serde_json::Value = serde_json::from_str(&event.data_json).expect("selection event");
        published.insert(data["group"].as_str().expect("group").to_owned(),
            data["selected"].as_str().expect("selection").to_owned());
    }
    let disk = load_selected_groups(store.directory());
    assert_eq!(disk, published);
    for active in registry.snapshots() {
        assert_eq!(disk[&active.tag], active.selected);
    }
}

#[test]
fn selector_persistence_and_interrupt() {
    let state_dir = write_temp_dir("selector");
    let json = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "state": {"enabled": true, "dir": state_dir.to_string_lossy(), "storeSelected": true}
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10910},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "direct-a", "protocol": "direct"},
            {"tag": "direct-b", "protocol": "direct"},
            {
                "tag": "sel",
                "group": "selector",
                "settings": {
                    "members": ["direct-a", "direct-b"],
                    "default": "direct-a",
                    "interruptExisting": true
                }
            }
        ],
        "route": {"final": "sel"}
    });
    let plan = parse_native_config_json(&json.to_string()).unwrap();
    let store =
        crate::config_driven_dns::state_store::open_or_reuse(plan.state().unwrap()).unwrap();
    let reg1 = OutboundGroupRegistry::from_config(&plan);
    reg1.attach_state_store(Arc::clone(&store));

    let dst = Destination::new(
        Network::Tcp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        80,
    );
    let (idx1, cancel1) = reg1.resolve_outbound(2, &dst, &IngressContext::default()).unwrap();
    assert_eq!(idx1, 0);
    let tok1 = cancel1.unwrap();
    assert!(!tok1.is_cancelled());

    assert!(reg1.select_member("sel", "direct-b").unwrap());
    assert!(tok1.is_cancelled());
    let (idx2, _) = reg1.resolve_outbound(2, &dst, &IngressContext::default()).unwrap();
    assert_eq!(idx2, 1);

    // Reload registry on the same StateStore and verify persistence of `direct-b`.
    let reg2 = OutboundGroupRegistry::from_config(&plan);
    reg2.attach_state_store(store);
    let (idx_reloaded, _) = reg2.resolve_outbound(2, &dst, &IngressContext::default()).unwrap();
    assert_eq!(idx_reloaded, 1);

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn urltest_unified_delay_and_fallback() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
                .await
                .unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let url = parse_probe_url(&format!("http://{addr}/generate_204")).unwrap();
        let hc = NativeHealthCheckPlan {
            unified_delay: true,
            timeout_secs: 3,
            ..NativeHealthCheckPlan::default()
        };
        let tcp = TcpStream::connect(addr).await.unwrap();
        let cancel = CancellationToken::new();
        let rtt = Box::pin(run_http_probe(
            ProbeStream::Direct(tcp),
            &url,
            &hc,
            "weneed-test/1",
            Instant::now(),
            Instant::now() + Duration::from_secs(3),
            &cancel,
        ))
        .await
        .unwrap();
        assert!(rtt >= 15, "expected unifiedDelay 2nd-request RTT >= 15ms, got {rtt}");
        srv.await.unwrap();
    });
}

#[test]
fn load_balance_strategies() {
    let json = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10911},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "d0", "protocol": "direct"},
            {"tag": "d1", "protocol": "direct"},
            {
                "tag": "lb-rr",
                "group": "loadBalance",
                "settings": {
                    "members": ["d0", "d1"],
                    "strategy": "roundRobin",
                    "weights": {"d0": 2, "d1": 1}
                }
            },
            {
                "tag": "lb-sticky",
                "group": "loadBalance",
                "settings": {
                    "members": ["d0", "d1"],
                    "strategy": "stickySessions",
                    "hashKey": "srcAndDst",
                    "stickyIdleSecs": 30
                }
            }
        ],
        "route": {"final": "lb-rr"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&json.to_string()).unwrap();
    let reg = OutboundGroupRegistry::from_config(&plan);
    let dst = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("sub.example.com").unwrap()),
        443,
    );
    let mut counts = [0usize; 2];
    for _ in 0..6 {
        let (idx, _) = reg.resolve_outbound(2, &dst, &IngressContext::default()).unwrap();
        counts[idx] += 1;
    }
    assert_eq!(counts, [4, 2]);

    let ingress = IngressContext {
        source: Some("127.0.0.1:5000".parse().unwrap()),
        ..IngressContext::default()
    };
    let (first, _) = reg.resolve_outbound(3, &dst, &ingress).unwrap();
    for _ in 0..5 {
        let (again, _) = reg.resolve_outbound(3, &dst, &ingress).unwrap();
        assert_eq!(again, first);
    }
}

#[test]
fn psl_etld_plus_one_rules() {
    use weneed_config_adapter::NativePublicSuffixScope::{All, Icann};

    // ASCII fast path: trailing dots, uppercase, whitespace, and ICANN multi-label suffixes.
    assert_eq!(etld_plus_one("a.b.example.com.", All), "example.com");
    assert_eq!(etld_plus_one("a.b.example.com.", Icann), "example.com");
    assert_eq!(etld_plus_one("  SUB.SHOP.CO.UK..  ", All), "shop.co.uk");
    assert_eq!(etld_plus_one("SUB.SHOP.CO.UK", Icann), "shop.co.uk");
    assert_eq!(etld_plus_one("api.service.com.cn", All), "service.com.cn");
    assert_eq!(etld_plus_one("api.service.com.cn", Icann), "service.com.cn");

    // Private suffix (`github.io`) diverges between All and Icann scopes.
    assert_eq!(etld_plus_one("a.b.github.io", All), "b.github.io");
    assert_eq!(etld_plus_one("a.b.github.io", Icann), "github.io");
    assert_eq!(etld_plus_one("tenant-a.github.io", All), "tenant-a.github.io");
    assert_eq!(etld_plus_one("tenant-a.github.io", Icann), "github.io");

    // Non-ASCII UTF-8 IDN path via `DomainName::from_hostname` (UTS#46 Punycode).
    assert_eq!(etld_plus_one("测试.co.uk", All), "xn--0zwm56d.co.uk");
    assert_eq!(etld_plus_one("sub.测试.co.uk", All), "xn--0zwm56d.co.uk");
    assert_eq!(etld_plus_one("SUB.测试.CO.UK.", Icann), "xn--0zwm56d.co.uk");
    assert_eq!(etld_plus_one("sub.测试.github.io", All), "xn--0zwm56d.github.io");
    assert_eq!(etld_plus_one("sub.测试.github.io", Icann), "github.io");
    assert_eq!(etld_plus_one("a.测试.com.cn", All), "xn--0zwm56d.com.cn");
    assert_eq!(etld_plus_one("测试", All), "xn--0zwm56d");
    // Invalid UTS#46/STD3 non-ASCII falls back cleanly without panicking or returning empty.
    assert_eq!(etld_plus_one("测试_bad.example.com", All), "测试_bad.example.com");

    // Unknown TLD follows implicit `*` rule.
    assert_eq!(etld_plus_one("a.b.corp", All), "b.corp");
    assert_eq!(etld_plus_one("a.b.corp", Icann), "b.corp");

    // Single-label hostnames, bare public suffixes, and malformed dots NEVER return "".
    assert_eq!(etld_plus_one("localhost", All), "localhost");
    assert_eq!(etld_plus_one("LOCALHOST", Icann), "localhost");
    assert_eq!(etld_plus_one("nas", All), "nas");
    assert_eq!(etld_plus_one("co.uk", All), "co.uk");
    assert_eq!(etld_plus_one("CO.UK.", Icann), "co.uk");
    assert_eq!(etld_plus_one("com.cn", All), "com.cn");
    assert_eq!(etld_plus_one("github.io", All), "github.io");
    assert_eq!(etld_plus_one("github.io", Icann), "github.io");
    assert_eq!(etld_plus_one(".example.com", All), ".example.com");
    assert_eq!(etld_plus_one("a..b.com", All), "a..b.com");
    assert_eq!(etld_plus_one("", All), "");
    assert_eq!(etld_plus_one("...", All), "");

    // IPv4 and IPv6 literals are preserved and normalized to lowercase, never empty.
    assert_eq!(etld_plus_one("203.0.113.5", All), "203.0.113.5");
    assert_eq!(etld_plus_one("203.0.113.5", Icann), "203.0.113.5");
    assert_eq!(etld_plus_one("2001:DB8::1", All), "2001:db8::1");
    assert_eq!(etld_plus_one("2001:DB8::1", Icann), "2001:db8::1");
    assert_eq!(etld_plus_one("::1", All), "::1");
}

#[test]
fn load_balance_compute_hash_key_respects_public_suffix_scope() {
    use weneed_config_adapter::{
        NativeLoadBalanceHashKey as HashKey, NativeLoadBalanceStrategy as Strategy,
        NativePublicSuffixScope::{All, Icann},
    };
    use weneed_routing_core::InboundUser;

    let dst_a = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("sub.a.github.io").unwrap()),
        443,
    );
    let dst_b = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("sub.b.github.io").unwrap()),
        443,
    );
    let unauth_ingress = IngressContext {
        source: Some("10.0.0.1:40000".parse().unwrap()),
        ..IngressContext::default()
    };
    let auth_ingress = IngressContext {
        source: Some("10.0.0.1:40000".parse().unwrap()),
        user: Some(InboundUser::Username("alice")),
        ..IngressContext::default()
    };

    // Dst key: All separates tenants, Icann collapses to github.io.
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::Dst, Strategy::ConsistentHashing, All, &dst_a, &unauth_ingress),
        "a.github.io"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::Dst, Strategy::ConsistentHashing, All, &dst_b, &unauth_ingress),
        "b.github.io"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::Dst, Strategy::ConsistentHashing, Icann, &dst_a, &unauth_ingress),
        "github.io"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::Dst, Strategy::ConsistentHashing, Icann, &dst_b, &unauth_ingress),
        "github.io"
    );

    // SrcAndDst key: All vs Icann.
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::SrcAndDst, Strategy::StickySessions, All, &dst_a, &unauth_ingress),
        "10.0.0.1|a.github.io"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::SrcAndDst, Strategy::StickySessions, Icann, &dst_a, &unauth_ingress),
        "10.0.0.1|github.io"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::SrcAndDst, Strategy::StickySessions, Icann, &dst_b, &unauth_ingress),
        "10.0.0.1|github.io"
    );

    // InboundUser unauthenticated fallback delegates to strategy default key with scope.
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::InboundUser, Strategy::ConsistentHashing, All, &dst_a, &unauth_ingress),
        "a.github.io"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::InboundUser, Strategy::ConsistentHashing, Icann, &dst_a, &unauth_ingress),
        "github.io"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::InboundUser, Strategy::StickySessions, All, &dst_b, &unauth_ingress),
        "10.0.0.1|b.github.io"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::InboundUser, Strategy::StickySessions, Icann, &dst_b, &unauth_ingress),
        "10.0.0.1|github.io"
    );

    // Authenticated InboundUser uses user identity regardless of scope.
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::InboundUser, Strategy::StickySessions, All, &dst_a, &auth_ingress),
        "socks:alice"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(HashKey::InboundUser, Strategy::StickySessions, Icann, &dst_b, &auth_ingress),
        "socks:alice"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end loadBalance publicSuffixScope routing and stickiness verification across consistentHashing, stickySessions, and inboundUser fallback"
)]
fn load_balance_public_suffix_scope_routing_and_stickiness() {
    use weneed_routing_core::InboundUser;

    let json = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10949},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "d0", "protocol": "direct"},
            {"tag": "d1", "protocol": "direct"},
            {"tag": "d2", "protocol": "direct"},
            {"tag": "d3", "protocol": "direct"},
            {
                "tag": "lb-ch-default",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "consistentHashing"}
            },
            {
                "tag": "lb-ch-all",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "consistentHashing", "publicSuffixScope": "all"}
            },
            {
                "tag": "lb-ch-icann",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "consistentHashing", "publicSuffixScope": "icann"}
            },
            {
                "tag": "lb-sticky-all",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "stickySessions", "publicSuffixScope": "all"}
            },
            {
                "tag": "lb-sticky-icann",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "stickySessions", "publicSuffixScope": "icann"}
            },
            {
                "tag": "lb-ch-user-all",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "consistentHashing", "hashKey": "inboundUser", "publicSuffixScope": "all"}
            },
            {
                "tag": "lb-ch-user-icann",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "consistentHashing", "hashKey": "inboundUser", "publicSuffixScope": "icann"}
            },
            {
                "tag": "lb-sticky-user-all",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "stickySessions", "hashKey": "inboundUser", "publicSuffixScope": "all"}
            },
            {
                "tag": "lb-sticky-user-icann",
                "group": "loadBalance",
                "settings": {"members": ["d0", "d1", "d2", "d3"], "strategy": "stickySessions", "hashKey": "inboundUser", "publicSuffixScope": "icann"}
            }
        ],
        "route": {"final": "lb-ch-default"}
    });
    let plan = parse_native_config_json(&json.to_string()).unwrap();
    let reg = OutboundGroupRegistry::from_config(&plan);
    let idx_of = |tag: &str| plan.outbounds().iter().position(|o| o.tag() == tag).unwrap();
    let domain_dst = |host: &str| {
        Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new(host).unwrap()),
            443,
        )
    };
    let unauth_ingress = IngressContext {
        source: Some("127.0.0.1:5000".parse().unwrap()),
        ..IngressContext::default()
    };

    // 1. consistentHashing: All (and omitted default) spreads distinct *.github.io tenants across
    //    backends while keeping sub1.a.github.io == sub2.a.github.io; Icann collapses all to 1 backend.
    let ch_def = idx_of("lb-ch-default");
    let ch_all = idx_of("lb-ch-all");
    let ch_icann = idx_of("lb-ch-icann");
    let icann_anchor = reg.resolve_outbound(ch_icann, &domain_dst("a.github.io"), &unauth_ingress).unwrap().0;
    let mut all_backends = std::collections::HashSet::new();
    for i in 0..16 {
        let d = domain_dst(&format!("tenant-{i}.github.io"));
        let b_def = reg.resolve_outbound(ch_def, &d, &unauth_ingress).unwrap().0;
        let b_all = reg.resolve_outbound(ch_all, &d, &unauth_ingress).unwrap().0;
        let b_icann = reg.resolve_outbound(ch_icann, &d, &unauth_ingress).unwrap().0;
        assert_eq!(b_def, b_all, "omitted publicSuffixScope must match explicit all");
        assert_eq!(b_icann, icann_anchor, "icann scope must collapse all *.github.io to one backend");
        all_backends.insert(b_all);
    }
    assert!(
        all_backends.len() >= 2,
        "all scope must distribute distinct *.github.io tenants across multiple backends, got {all_backends:?}"
    );
    assert_eq!(
        reg.resolve_outbound(ch_all, &domain_dst("sub1.a.github.io"), &unauth_ingress).unwrap().0,
        reg.resolve_outbound(ch_all, &domain_dst("sub2.a.github.io"), &unauth_ingress).unwrap().0
    );

    // 2. stickySessions: Icann shares a single sticky entry & backend for a.github.io and b.github.io;
    //    All creates independent sticky entries per tenant while sharing sub.a.github.io with a.github.io.
    let sticky_all = idx_of("lb-sticky-all");
    let sticky_icann = idx_of("lb-sticky-icann");
    let sticky_icann_pick = reg.resolve_outbound(sticky_icann, &domain_dst("a.github.io"), &unauth_ingress).unwrap().0;
    for host in ["b.github.io", "c.github.io", "deep.d.github.io"] {
        assert_eq!(
            reg.resolve_outbound(sticky_icann, &domain_dst(host), &unauth_ingress).unwrap().0,
            sticky_icann_pick,
            "stickySessions icann scope must pin {host} to the same backend as a.github.io"
        );
    }
    {
        let st = reg.slots[sticky_icann].as_ref().unwrap().state.lock().unwrap();
        assert_eq!(st.sticky.map.len(), 1);
        assert!(st.sticky.map.contains_key("127.0.0.1|github.io"));
    }

    let sticky_a_pick = reg.resolve_outbound(sticky_all, &domain_dst("a.github.io"), &unauth_ingress).unwrap().0;
    assert_eq!(
        reg.resolve_outbound(sticky_all, &domain_dst("sub.a.github.io"), &unauth_ingress).unwrap().0,
        sticky_a_pick
    );
    let _ = reg.resolve_outbound(sticky_all, &domain_dst("b.github.io"), &unauth_ingress).unwrap();
    {
        let st = reg.slots[sticky_all].as_ref().unwrap().state.lock().unwrap();
        assert_eq!(st.sticky.map.len(), 2);
        assert!(st.sticky.map.contains_key("127.0.0.1|a.github.io"));
        assert!(st.sticky.map.contains_key("127.0.0.1|b.github.io"));
    }

    // 3. inboundUser unauthenticated fallback respects publicSuffixScope on both consistentHashing and stickySessions.
    let ch_user_all = idx_of("lb-ch-user-all");
    let ch_user_icann = idx_of("lb-ch-user-icann");
    let ch_user_icann_anchor = reg
        .resolve_outbound(ch_user_icann, &domain_dst("a.github.io"), &unauth_ingress)
        .unwrap()
        .0;
    let mut ch_user_all_backends = std::collections::HashSet::new();
    for i in 0..16 {
        let d = domain_dst(&format!("tenant-{i}.github.io"));
        assert_eq!(
            reg.resolve_outbound(ch_user_icann, &d, &unauth_ingress).unwrap().0,
            ch_user_icann_anchor
        );
        ch_user_all_backends.insert(reg.resolve_outbound(ch_user_all, &d, &unauth_ingress).unwrap().0);
    }
    assert!(
        ch_user_all_backends.len() >= 2,
        "unauthenticated inboundUser fallback with all scope must distribute across backends"
    );

    let sticky_user_all = idx_of("lb-sticky-user-all");
    let sticky_user_icann = idx_of("lb-sticky-user-icann");
    let su_icann_pick = reg
        .resolve_outbound(sticky_user_icann, &domain_dst("a.github.io"), &unauth_ingress)
        .unwrap()
        .0;
    assert_eq!(
        reg.resolve_outbound(sticky_user_icann, &domain_dst("b.github.io"), &unauth_ingress)
            .unwrap()
            .0,
        su_icann_pick
    );
    {
        let st = reg.slots[sticky_user_icann].as_ref().unwrap().state.lock().unwrap();
        assert_eq!(st.sticky.map.len(), 1);
        assert!(st.sticky.map.contains_key("127.0.0.1|github.io"));
    }

    let _ = reg.resolve_outbound(sticky_user_all, &domain_dst("a.github.io"), &unauth_ingress).unwrap();
    let _ = reg.resolve_outbound(sticky_user_all, &domain_dst("b.github.io"), &unauth_ingress).unwrap();
    {
        let st = reg.slots[sticky_user_all].as_ref().unwrap().state.lock().unwrap();
        assert_eq!(st.sticky.map.len(), 2);
        assert!(st.sticky.map.contains_key("127.0.0.1|a.github.io"));
        assert!(st.sticky.map.contains_key("127.0.0.1|b.github.io"));
    }

    // Authenticated user pins on user key regardless of publicSuffixScope.
    let auth_ingress = IngressContext {
        source: Some("127.0.0.1:5000".parse().unwrap()),
        user: Some(InboundUser::Username("alice")),
        ..IngressContext::default()
    };
    let auth_pick = reg
        .resolve_outbound(sticky_user_all, &domain_dst("a.github.io"), &auth_ingress)
        .unwrap()
        .0;
    assert_eq!(
        reg.resolve_outbound(sticky_user_all, &domain_dst("b.github.io"), &auth_ingress)
            .unwrap()
            .0,
        auth_pick
    );
    {
        let st = reg.slots[sticky_user_all].as_ref().unwrap().state.lock().unwrap();
        assert!(st.sticky.map.contains_key("socks:alice"));
    }
}

#[test]
fn snapshot_ui_hidden_and_independent_tcp_udp_health() {
    let json = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10912},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "d0", "protocol": "direct"},
            {"tag": "d1", "protocol": "direct"},
            {
                "tag": "auto",
                "group": "urlTest",
                "ui": {"hidden": true},
                "settings": {
                    "members": ["d0", "d1"],
                    "healthCheck": {"maxFailedTimes": 1}
                }
            }
        ],
        "route": {"final": "auto"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&json.to_string()).unwrap();
    let reg = OutboundGroupRegistry::from_config(&plan);
    let snaps = reg.snapshots();
    assert_eq!(snaps.len(), 1);
    assert!(snaps[0].ui_hidden);

    reg.record_probe_result("auto", 0, Ok(20));
    reg.record_probe_result("auto", 1, Ok(40));
    // Degrade UDP on leaf 0 (`d0`); TCP still picks `d0` while UDP moves to `d1`.
    reg.record_udp_result(0, false);

    let tcp_dst = Destination::new(Network::Tcp, Host::Ip("8.8.8.8".parse().unwrap()), 443);
    let udp_dst = Destination::new(Network::Udp, Host::Ip("8.8.8.8".parse().unwrap()), 53);
    assert_eq!(reg.resolve_outbound(2, &tcp_dst, &IngressContext::default()).unwrap().0, 0);
    assert_eq!(reg.resolve_outbound(2, &udp_dst, &IngressContext::default()).unwrap().0, 1);

    // Routine TCP success preserves independent UDP degradation until UDP recovers or full node recovers.
    reg.record_probe_result("auto", 0, Ok(18));
    assert_eq!(reg.resolve_outbound(2, &udp_dst, &IngressContext::default()).unwrap().0, 1);
    reg.record_udp_result(0, true);
    assert_eq!(reg.resolve_outbound(2, &udp_dst, &IngressContext::default()).unwrap().0, 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "unified delay drain cap and fail-closed DNS egress test"
)]
fn unified_delay_body_cap_and_direct_fail_closed_dns_egress() {
    struct FailingResolver;
    impl Resolver for FailingResolver {
        fn lookup(
            &self,
            _: &DomainName,
            _: ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            Err(weneed_routing_core::ResolveError::EmptyResponse)
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        // >64 KiB body causes drain_http_body to return false -> fallback to paired 1st RTT.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                MAX_UNIFIED_DELAY_DRAIN_BYTES + 1
            );
            let _ = s.write_all(resp.as_bytes()).await;
        });
        let stream = ProbeStream::Direct(TcpStream::connect(addr).await.unwrap());
        let hc = NativeHealthCheckPlan {
            unified_delay: true,
            timeout_secs: 2,
            ..NativeHealthCheckPlan::default()
        };
        let url = parse_probe_url(&format!("http://{addr}/")).unwrap();
        let cancel = CancellationToken::new();
        let rtt = Box::pin(run_http_probe(
            stream,
            &url,
            &hc,
            "weneed-test/1",
            Instant::now(),
            Instant::now() + Duration::from_secs(2),
            &cancel,
        ))
        .await
        .unwrap();
        assert!(rtt < 2000);
        srv.await.unwrap();

        // Fail-closed Core DNS backend never falls back to system OS DNS.
        let json = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10913},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "d0",
                "protocol": "direct",
                "settings": {
                    "egressFilter": {
                        "defaultAction": "allow",
                        "rules": [{"action": "deny", "ips": ["203.0.113.0/24"], "networks": ["tcp"]}]
                    }
                }
            }],
            "route": {"final": "d0"}
        });
        let plan = weneed_config_adapter::parse_native_config_json(&json.to_string()).unwrap();
        let reg = Arc::new(OutboundGroupRegistry::from_config(&plan));
        let empty_core_slot = Arc::new(OnceLock::new());
        let platform = PlatformNetwork::default();
        let prepared = PreparedHealthCheck::from_config(
            &plan,
            HealthCheckConfigInputs {
                registry: reg,
                platform: &platform,
                live_reload: None,
                raw_endpoints: &BTreeMap::new(),
                resolution_backend: Some(ServerResolutionBackend::configured(empty_core_slot)),
                fallback_resolver: Some(Arc::new(FailingResolver) as Arc<dyn Resolver + Send + Sync>),
                dns_slot: None,
            },
        );
        let dns_err = resolve_direct_probe_addrs(
            &prepared,
            "localhost",
            80,
            DomainStrategyPlan::AsIs,
            None,
            Instant::now() + Duration::from_secs(1),
            &cancel,
        )
        .await
        .unwrap_err();
        assert!(
            dns_err.to_string().contains("core DNS") || dns_err.to_string().contains("fallback resolver"),
            "unexpected DNS error: {dns_err}"
        );

        let denied_url = parse_probe_url("http://203.0.113.7:80/").unwrap();
        let err = connect_leaf_probe_stream(
            &prepared,
            &prepared.leaves[0],
            &denied_url,
            Instant::now() + Duration::from_secs(1),
            &cancel,
        )
        .await
        .err()
        .expect("egressFilter should reject probe");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(super::health_check::local_probe_rejection(&err));
    });
}

#[tokio::test]
async fn local_probe_policy_rejection_preserves_history_but_remote_failure_counts() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("probe listener");
    let addr = listener.local_addr().expect("local probe address");
    let doc = serde_json::json!({
        "general": {"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[
            {"tag":"restricted","protocol":"direct","settings":{"egressFilter":{
                "defaultAction":"allow",
                "rules":[{"action":"deny","ips":["127.0.0.0/8"],"networks":["tcp"]}]
            }}},
            {"tag":"reachable","protocol":"direct"},
            {"tag":"checked","group":"fallback","settings":{
                "members":["restricted","reachable"],
                "healthCheck":{"url":format!("http://{addr}/status"),"intervalSecs":60,
                    "timeoutSecs":20,"maxFailedTimes":1,"expectedStatus":"204"}
            }}
        ],
        "route":{"final":"checked"}
    });
    assert!(NativeHealthCheckPlan::default().status_matches(503));
    let plan = parse_native_config_json(&doc.to_string()).expect("probe policy and direct leaf");
    let registry = Arc::new(OutboundGroupRegistry::from_config(&plan));
    let platform = PlatformNetwork::default();
    let prepared = Arc::new(PreparedHealthCheck::from_config(
        &plan,
        HealthCheckConfigInputs {
            registry: Arc::clone(&registry),
            platform: &platform,
            live_reload: None,
            raw_endpoints: &BTreeMap::new(),
            resolution_backend: None,
            fallback_resolver: None,
            dns_slot: None,
        },
    ));
    registry.record_probe_result("checked", 0, Ok(17));
    registry.record_probe_result("checked", 1, Ok(23));
    let before = registry.snapshots();
    let slot = Arc::clone(registry.slots[2].as_ref().expect("fallback slot"));
    let hc = slot.plan.health_check().expect("health plan").clone();
    let schedule = GroupSchedule {
        slot,
        parsed_url: parse_probe_url(&hc.url).expect("probe URL"),
        hc,
        interval_started_at: Instant::now(),
        initial_run: true,
    };
    let stop = CancellationToken::new();
    let parent = CancellationToken::new();
    let remote = async {
        let (mut socket, _) = listener.accept().await.expect("one allowed probe");
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 8192, "unexpected HTTP request");
            request.push(socket.read_u8().await.expect("complete HTTP head"));
        }
        assert!(request.windows(8).any(|bytes| bytes == b" /status"));
        socket
            .write_all(
                b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("send failure status");
        socket.shutdown().await.expect("close response");
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(probe_group(&prepared, &schedule, &stop, &parent), remote);
    })
    .await
    .expect("probe group should finish");
    let after = registry.snapshots();
    assert_eq!(after[0].members[0], before[0].members[0]);
    assert_eq!(after[0].members[0].last_rtt_ms, Some(17));
    assert!(!after[0].members[1].healthy);
    assert_eq!(after[0].members[1].consecutive_failures, 1);
    assert_eq!(platform.report().connects_completed(), 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end pure-UDP outbound group health-check and failover test"
)]
fn pure_udp_member_skips_tcp_probe_and_stays_eligible_for_udp_selection() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_port = probe_listener.local_addr().unwrap().port();
        let probe_server = tokio::spawn(async move {
            while let Ok((mut s, _)) = probe_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = s.shutdown().await;
            }
        });
        let probe_url = format!("http://127.0.0.1:{probe_port}/generate_204");
        let json = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10918},
                "settings": {"versions": ["5"], "udpRelay": true}
            }],
            "outbound": [
                {
                    "tag": "udp-only",
                    "protocol": "socks",
                    "server": {"address": "127.0.0.1", "port": 1},
                    "settings": {"version": "5", "tcpRelay": false, "udpRelay": true}
                },
                {
                    "tag": "direct-backup",
                    "protocol": "direct"
                },
                {
                    "tag": "fb",
                    "group": "fallback",
                    "settings": {
                        "members": ["udp-only", "direct-backup"],
                        "healthCheck": {
                            "url": probe_url,
                            "intervalSecs": 60,
                            "timeoutSecs": 2,
                            "maxFailedTimes": 1
                        }
                    }
                }
            ],
            "route": {"final": "fb"}
        });
        let plan = parse_native_config_json(&json.to_string()).unwrap();
        let reg = Arc::new(OutboundGroupRegistry::from_config(&plan));
        let platform = PlatformNetwork::default();
        let prepared = Arc::new(PreparedHealthCheck::from_config(
            &plan,
            HealthCheckConfigInputs {
                registry: Arc::clone(&reg),
                platform: &platform,
                live_reload: None,
                raw_endpoints: &BTreeMap::new(),
                resolution_backend: None,
                fallback_resolver: None,
                dns_slot: None,
            },
        ));
        let slot = Arc::clone(reg.slots[2].as_ref().unwrap());
        let hc = slot.plan.health_check().unwrap().clone();
        let sched = GroupSchedule {
            slot: Arc::clone(&slot),
            hc: hc.clone(),
            parsed_url: parse_probe_url(&hc.url).unwrap(),
            interval_started_at: Instant::now(),
            initial_run: true,
        };
        let stop = CancellationToken::new();
        let parent = CancellationToken::new();

        // Run a health-check probe pass. Member 0 (`udp-only`) must skip TCP probing cleanly
        // without failing or being marked unhealthy, while member 1 probes normally.
        probe_group(&prepared, &sched, &stop, &parent).await;
        {
            let st = slot.state.lock().unwrap();
            assert_eq!(
                slot.member_caps.as_ref(),
                &[
                    RelayCapabilities {
                        tcp: false,
                        udp: true,
                        icmp: false,
                    },
                    RelayCapabilities {
                        tcp: true,
                        udp: true,
                        icmp: true,
                    },
                ]
            );
            assert!(
                !st.health[0].probed_once && st.health[0].tcp.healthy && st.health[0].udp.healthy,
                "pure-UDP member must not be TCP-probed: {:?}",
                st.health
            );
            assert!(
                st.health[1].probed_once && st.health[1].tcp.healthy && st.health[1].udp.healthy,
                "direct backup member probe failed unexpectedly: {:?}",
                st.health
            );
        }

        let udp_dst = Destination::new(
            Network::Udp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            53,
        );
        let (chosen_after_probe, _) = reg
            .resolve_outbound(2, &udp_dst, &IngressContext::default())
            .unwrap();
        assert_eq!(
            chosen_after_probe, 0,
            "pure-UDP member must stay selected for UDP after TCP health probe pass"
        );

        // Even if `tcp_healthy` is manually forced false on the pure-UDP member, UDP selection
        // must still NOT be blocked by `tcp_healthy`.
        {
            let mut st = slot.state.lock().unwrap();
            st.health[0].tcp.healthy = false;
        }
        reg.record_probe_result("fb", 0, Err(()));
        let (chosen_with_tcp_false, _) = reg
            .resolve_outbound(2, &udp_dst, &IngressContext::default())
            .unwrap();
        assert_eq!(
            chosen_with_tcp_false, 0,
            "UDP selection for a pure-UDP member must not be gated by tcp_healthy"
        );

        // UDP failure tracking (`record_udp_result`) still governs UDP failover cleanly.
        reg.record_udp_result(0, false);
        let (chosen_after_udp_fail, _) = reg
            .resolve_outbound(2, &udp_dst, &IngressContext::default())
            .unwrap();
        assert_eq!(
            chosen_after_udp_fail, 1,
            "UDP failure on pure-UDP member must still fail over to healthy backup"
        );
        probe_server.abort();
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end health-check probe TLS verification with NTP time provider test"
)]
fn health_check_probe_tls_config_uses_ntp_time_provider() {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, date_time_ymd,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConnection, ServerConfig, ServerConnection};

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = date_time_ymd(2020, 1, 1);
    ca_params.not_after = date_time_ymd(2050, 1, 1);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Probe-NTP-CA");
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(issuer.der().as_ref());
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

    let mut leaf_params = CertificateParams::new(vec!["probe.ntp.test".to_owned()]).unwrap();
    leaf_params.not_before = date_time_ymd(2040, 1, 1);
    leaf_params.not_after = date_time_ymd(2040, 12, 31);
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let leaf_der = leaf_cert.der().clone();
    let leaf_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let cfg_json = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "ntp": {"enabled": true},
            "trust": {
                "store": "none",
                "caCerts": [ca_pem]
            }
        },
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18081},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "d1", "protocol": "direct"},
            {"tag": "grp", "group": "fallback", "settings": {
                "members": ["d1"],
                "healthCheck": {"url": "https://probe.ntp.test/204", "intervalSecs": 60, "timeoutSecs": 2}
            }}
        ],
        "route": {"final": "grp"}
    });
    let plan = weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap();
    let live_reload = crate::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();
    live_reload.set_ntp_enabled(true);
    let reg = Arc::new(OutboundGroupRegistry::from_config(&plan));
    let platform = PlatformNetwork::default();
    let prepared = PreparedHealthCheck::from_config(
        &plan,
        HealthCheckConfigInputs {
            registry: Arc::clone(&reg),
            platform: &platform,
            live_reload: Some(Arc::clone(&live_reload)),
            raw_endpoints: &BTreeMap::new(),
            resolution_backend: None,
            fallback_resolver: None,
            dns_slot: None,
        },
    );
    let client_cfg = build_probe_tls_config(&prepared).unwrap();

    let try_hs = |cfg: &Arc<rustls::ClientConfig>| -> Result<(), rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der.clone()], leaf_key_der.clone_key())
                .unwrap(),
        );
        let mut client = ClientConnection::new(
            Arc::clone(cfg),
            ServerName::try_from("probe.ntp.test".to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                server.read_tls(&mut cursor).unwrap();
                server.process_new_packets()?;
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                client.read_tls(&mut cursor).unwrap();
                client.process_new_packets()?;
            }
        }
        assert!(!client.is_handshaking());
        Ok(())
    };

    assert!(
        try_hs(&client_cfg).is_err(),
        "2040-valid cert must fail healthCheck TLS verification before NTP shift"
    );
    let target_2040_ms: i64 = 2_223_331_200_000;
    let offset_ms = target_2040_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
    live_reload
        .ntp_clock()
        .apply_sample(offset_ms, target_2040_ms, 4);
    try_hs(&client_cfg)
        .expect("healthCheck build_probe_tls_config must use NtpTimeProvider and verify 2040 cert");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end network change debounce waking active health-check groups test"
)]
fn network_change_event_wakes_active_health_checks_after_debounce_and_skips_idle_group() {
    use std::sync::atomic::AtomicUsize;
    use weneed_platform_net::{NetworkPath, NetworkSourceSnapshot, PathId};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let active_hits = Arc::new(AtomicUsize::new(0));
        let idle_hits = Arc::new(AtomicUsize::new(0));
        let active_hits_srv = Arc::clone(&active_hits);
        let idle_hits_srv = Arc::clone(&idle_hits);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("GET /active ") {
                    active_hits_srv.fetch_add(1, Ordering::AcqRel);
                } else if req.contains("GET /idle ") {
                    idle_hits_srv.fetch_add(1, Ordering::AcqRel);
                }
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let cfg_json = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18089},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [
                {"tag": "d1", "protocol": "direct"},
                {"tag": "grp-active", "group": "fallback", "settings": {
                    "members": ["d1"],
                    "healthCheck": {
                        "url": format!("http://127.0.0.1:{port}/active"),
                        "intervalSecs": 300,
                        "timeoutSecs": 2,
                        "idleTimeoutSecs": 600
                    }
                }},
                {"tag": "grp-idle", "group": "fallback", "settings": {
                    "members": ["d1"],
                    "healthCheck": {
                        "url": format!("http://127.0.0.1:{port}/idle"),
                        "intervalSecs": 300,
                        "timeoutSecs": 2,
                        "idleTimeoutSecs": 300
                    }
                }}
            ],
            "route": {"final": "grp-active"}
        });
        let plan = weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap();
        let reg = Arc::new(OutboundGroupRegistry::from_config(&plan));
        let platform = PlatformNetwork::default();
        let authority = platform.network_authority().clone();
        let snap = |seq: u64, path_id: u64| NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: seq,
            default_ipv4: Some(PathId(path_id)),
            paths: vec![NetworkPath::new(
                PathId(path_id),
                Some(std::net::Ipv4Addr::LOCALHOST.into()),
            )],
            resolver_view: seq,
        };
        authority.apply_snapshot(snap(1, 1)).unwrap();

        let prepared = PreparedHealthCheck::from_config(
            &plan,
            HealthCheckConfigInputs {
                registry: Arc::clone(&reg),
                platform: &platform,
                live_reload: None,
                raw_endpoints: &BTreeMap::new(),
                resolution_backend: None,
                fallback_resolver: None,
                dns_slot: None,
            },
        );
        // Verify the default 1.5s debounce before shortening it for a deterministic test.
        assert_eq!(prepared.network_change_debounce, Duration::from_millis(1500));
        let prepared = prepared.with_network_change_debounce(Duration::from_millis(80));

        let parent_cancel = CancellationToken::new();
        let mgr = HealthCheckManager::start(prepared, parent_cancel.clone()).unwrap();

        // Wait for initial probes on both groups.
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while (active_hits.load(Ordering::Acquire) < 1 || idle_hits.load(Ordering::Acquire) < 1)
            && Instant::now() < wait_deadline
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(active_hits.load(Ordering::Acquire), 1);
        assert_eq!(idle_hits.load(Ordering::Acquire), 1);

        // Put `grp-idle` into idle-paused state (last traffic > 300s ago).
        {
            let idle_slot = reg.tag_to_slot.get("grp-idle").unwrap();
            let mut st = idle_slot.state.lock().unwrap();
            st.last_traffic_at = Instant::now()
                .checked_sub(Duration::from_secs(400))
                .unwrap_or(st.last_traffic_at);
        }

        // Trigger a burst of 2 OS network changes -> must coalesce via debounce and wake active group once!
        authority.apply_snapshot(snap(2, 2)).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        authority.apply_snapshot(snap(3, 3)).unwrap();

        let wake_deadline = Instant::now() + Duration::from_secs(3);
        while active_hits.load(Ordering::Acquire) < 2 && Instant::now() < wake_deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            active_hits.load(Ordering::Acquire),
            2,
            "OS network change burst must coalesce and wake active health check before intervalSecs"
        );
        // Allow brief settling window and confirm idle group was NOT woken by network change.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            idle_hits.load(Ordering::Acquire),
            1,
            "idle-paused group must NOT be woken by OS network change events"
        );

        parent_cancel.cancel();
        mgr.finish().expect("join health check worker");
        server.abort();
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "G-08 covers transitive ICMP projection, mixed groups, health degradation, and rejection"
)]
fn outbound_group_icmp_projection_and_selection() {
    use base64ct::Encoding as _;
    let wg_priv_a = base64ct::Base64::encode_string(&[0x11u8; 32]);
    let wg_pub_a = base64ct::Base64::encode_string(&[0x22u8; 32]);
    let wg_priv_b = base64ct::Base64::encode_string(&[0x33u8; 32]);
    let wg_pub_b = base64ct::Base64::encode_string(&[0x44u8; 32]);
    let json = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10941},
            "settings": {"versions": ["5"], "udpRelay": true}
        }],
        "endpoints": [
            {
                "tag": "wg-icmp",
                "type": "wireguard",
                "settings": {
                    "privateKey": wg_priv_a,
                    "address": ["10.77.0.2/32"],
                    "tcpRelay": true,
                    "udpRelay": true,
                    "icmpRelay": true,
                    "peers": [{
                        "publicKey": wg_pub_a,
                        "endpoint": {"address": "198.51.100.1", "port": 51820},
                        "allowedIps": ["0.0.0.0/0"]
                    }]
                }
            },
            {
                "tag": "wg-no-icmp",
                "type": "wireguard",
                "settings": {
                    "privateKey": wg_priv_b,
                    "address": ["10.77.1.2/32"],
                    "tcpRelay": true,
                    "udpRelay": true,
                    "icmpRelay": false,
                    "peers": [{
                        "publicKey": wg_pub_b,
                        "endpoint": {"address": "198.51.100.2", "port": 51820},
                        "allowedIps": ["0.0.0.0/0"]
                    }]
                }
            }
        ],
        "outbound": [
            {
                "tag": "vless-udp",
                "protocol": "vless",
                "server": {"address": "198.51.100.10", "port": 443},
                "settings": {"uuid": "11111111-1111-1111-1111-111111111111", "udpRelay": true}
            },
            {
                "tag": "http-only",
                "protocol": "http",
                "server": {"address": "198.51.100.11", "port": 8080}
            },
            {
                "tag": "direct-out",
                "protocol": "direct"
            },
            {
                "tag": "grp-mixed-fb",
                "group": "fallback",
                "settings": {
                    "members": ["vless-udp", "direct-out", "wg-icmp"],
                    "healthCheck": {"maxFailedTimes": 1}
                }
            },
            {
                "tag": "grp-mixed-ut",
                "group": "urlTest",
                "settings": {
                    "members": ["vless-udp", "direct-out", "wg-icmp"],
                    "healthCheck": {"maxFailedTimes": 1}
                }
            },
            {
                "tag": "grp-no-icmp",
                "group": "fallback",
                "settings": {
                    "members": ["vless-udp", "http-only", "wg-no-icmp"]
                }
            },
            {
                "tag": "grp-nested-inner",
                "group": "fallback",
                "settings": {
                    "members": ["http-only", "wg-icmp"]
                }
            },
            {
                "tag": "grp-nested-outer",
                "group": "fallback",
                "settings": {
                    "members": ["vless-udp", "grp-nested-inner"]
                }
            },
            {
                "tag": "grp-sel",
                "group": "selector",
                "settings": {
                    "members": ["vless-udp", "direct-out"],
                    "default": "vless-udp"
                }
            }
        ],
        "route": {"final": "grp-mixed-fb"}
    });
    let plan = parse_native_config_json(&json.to_string()).unwrap();
    let idx_of = |tag: &str| {
        plan.outbounds()
            .iter()
            .position(|o| o.tag() == tag)
            .expect(tag)
    };
    let vless_idx = idx_of("vless-udp");
    let direct_idx = idx_of("direct-out");
    let wg_icmp_idx = idx_of("wg-icmp");
    let wg_no_icmp_idx = idx_of("wg-no-icmp");
    let fb_idx = idx_of("grp-mixed-fb");
    let ut_idx = idx_of("grp-mixed-ut");
    let no_icmp_idx = idx_of("grp-no-icmp");
    let nested_inner_idx = idx_of("grp-nested-inner");
    let nested_outer_idx = idx_of("grp-nested-outer");
    let sel_idx = idx_of("grp-sel");

    // Verify transitive projected_supports_icmp flags on outbounds and nested groups.
    assert!(!outbound_supports_icmp(vless_idx, plan.outbounds()));
    assert!(outbound_supports_icmp(direct_idx, plan.outbounds()));
    assert!(outbound_supports_icmp(wg_icmp_idx, plan.outbounds()));
    assert!(!outbound_supports_icmp(wg_no_icmp_idx, plan.outbounds()));
    assert!(outbound_supports_icmp(fb_idx, plan.outbounds()));
    assert!(outbound_supports_icmp(ut_idx, plan.outbounds()));
    assert!(!outbound_supports_icmp(no_icmp_idx, plan.outbounds()));
    assert!(outbound_supports_icmp(nested_inner_idx, plan.outbounds()));
    assert!(outbound_supports_icmp(nested_outer_idx, plan.outbounds()));

    let reg = OutboundGroupRegistry::from_config(&plan);
    let icmp_dst = Destination::new(Network::Udp, Host::Ip("1.1.1.1".parse().unwrap()), 0);
    let udp_dst = Destination::new(Network::Udp, Host::Ip("1.1.1.1".parse().unwrap()), 53);
    let icmp_ingress = IngressContext {
        route_network: Some(RouteNetwork::Icmp),
        ..IngressContext::default()
    };

    // Fallback group: UDP picks vless-udp (first member), ICMP skips vless-udp and picks direct-out.
    assert_eq!(
        reg.resolve_outbound(fb_idx, &udp_dst, &IngressContext::default())
            .unwrap()
            .0,
        vless_idx
    );
    assert_eq!(
        reg.resolve_outbound(fb_idx, &icmp_dst, &icmp_ingress)
            .unwrap()
            .0,
        direct_idx
    );

    // ICMP-only degradation on direct-out moves ICMP to wg-icmp without disturbing direct UDP/TCP.
    reg.record_icmp_result(direct_idx, false);
    assert_eq!(
        reg.resolve_outbound(fb_idx, &icmp_dst, &icmp_ingress)
            .unwrap()
            .0,
        wg_icmp_idx
    );
    reg.record_icmp_result(direct_idx, true);
    assert_eq!(
        reg.resolve_outbound(fb_idx, &icmp_dst, &icmp_ingress)
            .unwrap()
            .0,
        direct_idx
    );

    // UrlTest group: even when vless-udp has lowest RTT, ICMP picks fastest ICMP-capable member (wg-icmp).
    reg.record_probe_result("grp-mixed-ut", 0, Ok(5));
    reg.record_probe_result("grp-mixed-ut", 1, Ok(80));
    reg.record_probe_result("grp-mixed-ut", 2, Ok(25));
    assert_eq!(
        reg.resolve_outbound(ut_idx, &udp_dst, &IngressContext::default())
            .unwrap()
            .0,
        vless_idx
    );
    assert_eq!(
        reg.resolve_outbound(ut_idx, &icmp_dst, &icmp_ingress)
            .unwrap()
            .0,
        wg_icmp_idx
    );

    // Nested group transitively selects wg-icmp through grp-nested-inner.
    assert_eq!(
        reg.resolve_outbound(nested_outer_idx, &icmp_dst, &icmp_ingress)
            .unwrap()
            .0,
        wg_icmp_idx
    );

    // Negative: group with zero ICMP-capable members rejects ICMP fail-closed.
    assert_eq!(
        reg.resolve_outbound(no_icmp_idx, &icmp_dst, &icmp_ingress)
            .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    // Negative: selector pointing at vless-udp rejects ICMP; switching to direct-out succeeds.
    assert_eq!(
        reg.resolve_outbound(sel_idx, &icmp_dst, &icmp_ingress)
            .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    assert!(reg.select_member("grp-sel", "direct-out").unwrap());
    assert_eq!(
        reg.resolve_outbound(sel_idx, &icmp_dst, &icmp_ingress)
            .unwrap()
            .0,
        direct_idx
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "G-18 test verifies fallbackOutbound fail-closed semantics and stickySessions weighted-random distribution"
)]
fn fallback_outbound_fail_closed_and_sticky_sessions_weighted_random() {
    let json = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10942},
            "settings": {"versions": ["5"], "udpRelay": true}
        }],
        "outbound": [
            {"tag": "d0", "protocol": "direct"},
            {"tag": "d1", "protocol": "direct"},
            {
                "tag": "http-fb",
                "protocol": "http",
                "server": {"address": "198.51.100.20", "port": 8080}
            },
            {
                "tag": "fb-with-http-fallback",
                "group": "fallback",
                "settings": {
                    "members": ["d0"],
                    "fallbackOutbound": "http-fb",
                    "healthCheck": {"maxFailedTimes": 1}
                }
            },
            {
                "tag": "fb-no-fallback",
                "group": "fallback",
                "settings": {
                    "members": ["d0"],
                    "healthCheck": {"maxFailedTimes": 1}
                }
            },
            {
                "tag": "lb-sticky-weighted",
                "group": "loadBalance",
                "settings": {
                    "members": ["d0", "d1"],
                    "strategy": "stickySessions",
                    "hashKey": "dst",
                    "weights": {"d0": 1, "d1": 1},
                    "stickyTtlSecs": 60,
                    "healthCheck": {"maxFailedTimes": 1}
                }
            }
        ],
        "route": {"final": "fb-with-http-fallback"}
    });
    let plan = parse_native_config_json(&json.to_string()).unwrap();
    let reg = OutboundGroupRegistry::from_config(&plan);
    let tcp_dst = Destination::new(Network::Tcp, Host::Ip("1.1.1.1".parse().unwrap()), 443);
    let udp_dst = Destination::new(Network::Udp, Host::Ip("1.1.1.1".parse().unwrap()), 53);

    // Mark d0 unhealthy on both groups.
    reg.record_probe_result("fb-with-http-fallback", 0, Err(()));
    reg.record_probe_result("fb-no-fallback", 0, Err(()));

    // Positive: TCP falls back to http-fb (supports TCP).
    assert_eq!(
        reg.resolve_outbound(3, &tcp_dst, &IngressContext::default())
            .unwrap()
            .0,
        2
    );
    // Negative: UDP must fail closed with RouteRejected because fallbackOutbound (`http-fb`)
    // lacks UDP capability — must NOT silently fall back to `members[0]` (`d0`).
    assert_eq!(
        reg.resolve_outbound(3, &udp_dst, &IngressContext::default())
            .unwrap_err(),
        TcpDispatchError::RouteRejected
    );
    // Positive contrast: when `fallbackOutbound` is omitted, UDP falls back to `first_l4` (`d0`).
    assert_eq!(
        reg.resolve_outbound(4, &udp_dst, &IngressContext::default())
            .unwrap()
            .0,
        0
    );

    // Weighted random selection with stickySessions:
    // 1. Within TTL, repeated calls for the same key stay pinned to the initial pick.
    let same_dst = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("sticky.example.com").unwrap()),
        443,
    );
    let (pinned, _) = reg
        .resolve_outbound(5, &same_dst, &IngressContext::default())
        .unwrap();
    for _ in 0..8 {
        assert_eq!(
            reg.resolve_outbound(5, &same_dst, &IngressContext::default())
                .unwrap()
                .0,
            pinned
        );
    }
    // 2. Expiring the sticky cache for the exact same key uses weighted random (not deterministic HRW),
    //    so over 64 expired re-selections with 1:1 weights both members are chosen (failure prob 2^-63).
    let slot = reg.slots[5].as_ref().unwrap();
    let mut seen = [0usize; 2];
    for _ in 0..64 {
        {
            let mut st = slot.state.lock().unwrap();
            st.sticky.map.clear();
            st.sticky.order.clear();
        }
        let (picked, _) = reg
            .resolve_outbound(5, &same_dst, &IngressContext::default())
            .unwrap();
        seen[picked] += 1;
    }
    assert!(
        seen[0] > 0 && seen[1] > 0,
        "stickySessions expired re-selection must use weighted random, saw {seen:?}"
    );
    // 3. Health failover evicts unhealthy pinned member and picks healthy member.
    reg.record_probe_result("lb-sticky-weighted", 0, Err(()));
    for _ in 0..4 {
        assert_eq!(
            reg.resolve_outbound(5, &same_dst, &IngressContext::default())
                .unwrap()
                .0,
            1
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "G-18 test verifies healthCheck skipping interim 1xx headers and default 200..=599 rejection of 1xx"
)]
fn health_check_skips_interim_1xx_and_rejects_default_1xx() {
    let default_hc = NativeHealthCheckPlan::default();
    assert!(!default_hc.status_matches(100));
    assert!(!default_hc.status_matches(101));
    assert!(!default_hc.status_matches(103));
    assert!(!default_hc.status_matches(199));
    assert!(default_hc.status_matches(200));
    assert!(default_hc.status_matches(204));
    assert!(default_hc.status_matches(302));
    assert!(default_hc.status_matches(599));
    assert!(!default_hc.status_matches(600));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Positive: interim 100 + 103 headers before final 204 succeed on both standard and unifiedDelay.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(
                b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let url = parse_probe_url(&format!("http://{addr}/generate_204")).unwrap();
        let hc = NativeHealthCheckPlan {
            unified_delay: true,
            timeout_secs: 3,
            expected_status: vec![weneed_config_adapter::NativeStatusRange { min: 204, max: 204 }],
            ..NativeHealthCheckPlan::default()
        };
        let tcp = TcpStream::connect(addr).await.unwrap();
        let cancel = CancellationToken::new();
        Box::pin(run_http_probe(
            ProbeStream::Direct(tcp),
            &url,
            &hc,
            "weneed-test/1",
            Instant::now(),
            Instant::now() + Duration::from_secs(3),
            &cancel,
        ))
        .await
        .expect("probe must skip interim 1xx headers and accept final 204");
        srv.await.unwrap();

        // Negative: server returning only interim 103 then EOF must fail probe.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n")
                .await
                .unwrap();
            let _ = sock.shutdown().await;
        });
        let url2 = parse_probe_url(&format!("http://{addr2}/only-1xx")).unwrap();
        let tcp2 = TcpStream::connect(addr2).await.unwrap();
        let err = Box::pin(run_http_probe(
            ProbeStream::Direct(tcp2),
            &url2,
            &NativeHealthCheckPlan::default(),
            "weneed-test/1",
            Instant::now(),
            Instant::now() + Duration::from_secs(3),
            &cancel,
        ))
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        srv2.await.unwrap();
    });
}

#[test]
fn account_origin_never_falls_back_to_destination_hashing() {
    use weneed_config_adapter::{
        NativeLoadBalanceHashKey as HashKey, NativeLoadBalanceStrategy as Strategy,
        NativePublicSuffixScope::All,
    };
    use weneed_routing_core::{AccountProtocol, InboundUser};

    let dst = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("demo.example").expect("test host")),
        443,
    );
    for protocol in [
        AccountProtocol::Hysteria2,
        AccountProtocol::Shadowsocks,
        AccountProtocol::Wireguard,
        AccountProtocol::Trojan,
        AccountProtocol::AnyTls,
        AccountProtocol::Nowhere,
    ] {
        let ingress = IngressContext {
            user: Some(InboundUser::Account {
                protocol,
                account_id: "opaque-id",
                name: "",
            }),
            ..IngressContext::default()
        };
        assert_eq!(
            selection_and_psl::compute_hash_key(
                HashKey::InboundUser, Strategy::ConsistentHashing, All, &dst, &ingress
            ),
            "opaque-id"
        );
    }
}

#[test]
fn load_balance_inbound_user_hashes_hysteria2_account_id() {
    use weneed_config_adapter::{
        NativeLoadBalanceHashKey as HashKey, NativeLoadBalanceStrategy as Strategy,
        NativePublicSuffixScope::{All, Icann},
    };
    use weneed_routing_core::InboundUser;

    let dst_a = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("alpha.example.com").unwrap()),
        443,
    );
    let dst_b = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("beta.example.org").unwrap()),
        443,
    );
    let hy2_alice = IngressContext {
        source: Some("10.0.0.1:40000".parse().unwrap()),
        user: Some(InboundUser::Account {
            protocol: weneed_routing_core::AccountProtocol::Hysteria2,
            account_id: "hy2-alice-id",
            name: "alice",
        }),
        ..IngressContext::default()
    };
    let hy2_bob = IngressContext {
        source: Some("10.0.0.1:40000".parse().unwrap()),
        user: Some(InboundUser::Account {
            protocol: weneed_routing_core::AccountProtocol::Hysteria2,
            account_id: "hy2-bob-id",
            name: "bob",
        }),
        ..IngressContext::default()
    };
    let unauth = IngressContext {
        source: Some("10.0.0.1:40000".parse().unwrap()),
        ..IngressContext::default()
    };

    // Positive: Hysteria2 user hashes deterministically by `account_id`, independent of dst/scope.
    assert_eq!(
        selection_and_psl::compute_hash_key(
            HashKey::InboundUser,
            Strategy::ConsistentHashing,
            All,
            &dst_a,
            &hy2_alice,
        ),
        "hy2-alice-id"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(
            HashKey::InboundUser,
            Strategy::StickySessions,
            Icann,
            &dst_b,
            &hy2_alice,
        ),
        "hy2-alice-id"
    );
    assert_eq!(
        selection_and_psl::compute_hash_key(
            HashKey::InboundUser,
            Strategy::ConsistentHashing,
            All,
            &dst_a,
            &hy2_bob,
        ),
        "hy2-bob-id"
    );
    // Negative: unauthenticated ingress still falls back to destination/source key.
    assert_eq!(
        selection_and_psl::compute_hash_key(
            HashKey::InboundUser,
            Strategy::ConsistentHashing,
            All,
            &dst_a,
            &unauth,
        ),
        "example.com"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies all three B-30 fixes: nested LB/fallback probe resolution, idle_paused wake, and fallbackOutbound + UDP-only failover interrupt/epoch"
)]
fn nested_probe_resolution_idle_wake_and_fallback_udp_failover() {
    let json = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10961},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "d0", "protocol": "direct"},
            {"tag": "d1", "protocol": "direct"},
            {"tag": "fb", "protocol": "direct"},
            {
                "tag": "inner-lb",
                "group": "loadBalance",
                "settings": {
                    "members": ["d0", "d1"],
                    "strategy": "roundRobin"
                }
            },
            {
                "tag": "inner-ut",
                "group": "urlTest",
                "settings": {
                    "members": ["d0", "d1"],
                    "fallbackOutbound": "fb",
                    "interruptExisting": true,
                    "healthCheck": {
                        "url": "http://127.0.0.1:80/gen_204",
                        "intervalSecs": 60,
                        "idleTimeoutSecs": 120,
                        "maxFailedTimes": 1
                    }
                }
            },
            {
                "tag": "outer-ut",
                "group": "urlTest",
                "settings": {
                    "members": ["inner-lb", "inner-ut"],
                    "interruptExisting": true
                }
            }
        ],
        "route": {"final": "outer-ut"}
    });
    let plan = parse_native_config_json(&json.to_string()).unwrap();
    let reg = OutboundGroupRegistry::from_config(&plan);
    let idx = |tag: &str| plan.outbounds().iter().position(|o| o.tag() == tag).unwrap();

    // 1. Nested `loadBalance` probe resolution: returns all healthy TCP members, NOT stuck on members[0]!
    assert_eq!(
        health_check::resolve_probe_leaf_indices(&reg, idx("inner-lb")),
        vec![idx("d0"), idx("d1")]
    );
    reg.record_probe_result("inner-lb", 0, Err(()));
    assert_eq!(
        health_check::resolve_probe_leaf_indices(&reg, idx("inner-lb")),
        vec![idx("d1")],
        "nested loadBalance must skip unhealthy members[0] and probe healthy d1"
    );

    // 2. `idle_paused` immediate wake when new traffic arrives.
    {
        let slot = reg.slots[idx("inner-ut")].as_ref().unwrap();
        let mut st = slot.state.lock().unwrap();
        st.idle_paused = true;
        st.idle_wake_due = false;
    }
    let tcp_dst = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 80);
    let udp_dst = Destination::new(Network::Udp, Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 53);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut wake_rx = reg.wake_tx.subscribe();
        let (sel_idx, tok_before_fb) = reg
            .resolve_outbound(idx("inner-ut"), &tcp_dst, &IngressContext::default())
            .unwrap();
        assert_eq!(sel_idx, idx("d0"));
        tokio::time::timeout(Duration::from_millis(200), wake_rx.changed())
            .await
            .expect("traffic arriving on idle_paused group must immediately wake health checks")
            .expect("watch channel open");
        {
            let slot = reg.slots[idx("inner-ut")].as_ref().unwrap();
            let st = slot.state.lock().unwrap();
            assert!(!st.idle_paused);
            assert!(st.idle_wake_due);
        }

        // 3a. Transition to `fallbackOutbound` rotates interruptExisting, bumps epoch, updates snapshots,
        //     and nested probe resolution follows `fallbackOutbound`.
        let epoch_0 = reg.selection_epoch();
        let tok_tcp_0 = tok_before_fb.expect("interruptExisting token");
        assert!(!tok_tcp_0.is_cancelled());

        reg.record_probe_result("inner-ut", 0, Err(()));
        reg.record_probe_result("inner-ut", 1, Err(()));
        assert!(
            tok_tcp_0.is_cancelled(),
            "transition to fallbackOutbound must cancel existing interruptExisting token"
        );
        let epoch_1 = reg.selection_epoch();
        assert!(
            epoch_1 > epoch_0,
            "transition to fallbackOutbound must bump selection_epoch"
        );
        let snap_fb = reg
            .snapshots()
            .into_iter()
            .find(|s| s.tag == "inner-ut")
            .unwrap();
        assert_eq!(
            snap_fb.selected.as_str(),
            "fb",
            "snapshot must report fallbackOutbound tag when active"
        );
        assert_eq!(
            health_check::resolve_probe_leaf_indices(&reg, idx("inner-ut")),
            vec![idx("fb")],
            "nested urlTest in fallback state must resolve probe leaf to fallbackOutbound"
        );

        // Recovering member 0 transitions back from fallbackOutbound -> d0 and cancels fallback sessions!
        let (fb_idx, tok_fb) = reg
            .resolve_outbound(idx("inner-ut"), &tcp_dst, &IngressContext::default())
            .unwrap();
        assert_eq!(fb_idx, idx("fb"));
        let tok_fb = tok_fb.expect("fallback interrupt token");
        assert!(!tok_fb.is_cancelled());

        reg.record_probe_result("inner-ut", 0, Ok(10));
        reg.record_probe_result("inner-ut", 1, Ok(20));
        assert!(
            tok_fb.is_cancelled(),
            "recovery from fallbackOutbound must cancel fallback sessions"
        );
        assert!(reg.selection_epoch() > epoch_1);
        let snap_recovered = reg
            .snapshots()
            .into_iter()
            .find(|s| s.tag == "inner-ut")
            .unwrap();
        assert_eq!(snap_recovered.selected.as_str(), "d0");

        // 3b. UDP-only failover in dual TCP+UDP group cancels active UDP sessions and bumps epoch
        //     WITHOUT killing healthy TCP sessions!
        let (tcp_idx, tcp_tok) = reg
            .resolve_outbound(idx("inner-ut"), &tcp_dst, &IngressContext::default())
            .unwrap();
        let (udp_idx, udp_tok) = reg
            .resolve_outbound(idx("inner-ut"), &udp_dst, &IngressContext::default())
            .unwrap();
        assert_eq!(tcp_idx, idx("d0"));
        assert_eq!(udp_idx, idx("d0"));
        let tcp_tok = tcp_tok.unwrap();
        let udp_tok = udp_tok.unwrap();
        let epoch_before_udp_fail = reg.selection_epoch();

        reg.record_udp_result(idx("d0"), false);
        assert!(
            udp_tok.is_cancelled(),
            "UDP-only failover must cancel active UDP interruptExisting token"
        );
        assert!(
            !tcp_tok.is_cancelled(),
            "UDP-only failover must NOT kill healthy TCP sessions"
        );
        assert!(
            reg.selection_epoch() > epoch_before_udp_fail,
            "UDP-only failover must bump selection_epoch"
        );
        let (udp_idx_after, _) = reg
            .resolve_outbound(idx("inner-ut"), &udp_dst, &IngressContext::default())
            .unwrap();
        assert_eq!(udp_idx_after, idx("d1"));
    });
}

#[test]
fn unified_delay_propagates_cancellation_instead_of_swallowing() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Cancelling the second unifiedDelay request must return Err(Interrupted).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
            let _ = sock.read(&mut buf).await;
            // Hold open so cancellation fires while waiting on the 2nd response.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let url = parse_probe_url(&format!("http://{addr}/gen_204")).unwrap();
        let hc = NativeHealthCheckPlan {
            unified_delay: true,
            timeout_secs: 4,
            ..NativeHealthCheckPlan::default()
        };
        let tcp = TcpStream::connect(addr).await.unwrap();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            cancel_bg.cancel();
        });
        let err = Box::pin(run_http_probe(
            ProbeStream::Direct(tcp),
            &url,
            &hc,
            "weneed-test/1",
            Instant::now(),
            Instant::now() + Duration::from_secs(4),
            &cancel,
        ))
        .await
        .expect_err("cancelled unifiedDelay 2nd request must NOT swallow Interrupted into Ok(rtt1)");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        srv.abort();

        // Negative contrast: valid keep-alive close (EOF) on 2nd request still falls back to Ok(rtt1).
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
            let _ = sock.shutdown().await;
        });
        let url2 = parse_probe_url(&format!("http://{addr2}/gen_204")).unwrap();
        let tcp2 = TcpStream::connect(addr2).await.unwrap();
        let cancel2 = CancellationToken::new();
        let rtt_ok = Box::pin(run_http_probe(
            ProbeStream::Direct(tcp2),
            &url2,
            &hc,
            "weneed-test/1",
            Instant::now(),
            Instant::now() + Duration::from_secs(4),
            &cancel2,
        ))
        .await
        .expect("server closing keep-alive after 1st response should fall back to rtt1");
        assert!(rtt_ok < 4000);
        srv2.await.unwrap();
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "A-32 test covers all 9 TUN autoDetectInterface and FreeBSD escape FIB suppression triggers"
)]
fn build_escape_platform_suppresses_tun_auto_detect_and_escape_fib() {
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
                "platform": {"freebsd": {"escapeRoutingTable": 7}}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let base = crate::PlatformNetwork::default();

    // Positive: unsuppressed dial inherits autoDetectInterface=true and FreeBSD escapeRoutingTable=7.
    let unsuppressed = OutboundDialOptions::default();
    let plat_ok = build_escape_platform(&plan, &base, Some(&unsuppressed)).unwrap();
    let cfg_ok = plat_ok.outbound_dial().expect("outbound_dial present");
    assert!(cfg_ok.auto_detect_interface);
    assert_eq!(cfg_ok.routing_table, Some(7));
    assert!(cfg_ok.routing_table_inherited_escape);

    // Negative: every single one of the 9 suppression triggers suppresses BOTH autoDetectInterface & escape FIB!
    let suppressed_cases: [(&str, OutboundDialOptions); 9] = [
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
                bind_v4: Some(IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 32).unwrap()),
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
                bind_source_mode: Some(NativeBindSourceMode::InboundClient),
                ..OutboundDialOptions::default()
            },
        ),
        (
            "routing_table",
            OutboundDialOptions {
                routing_table: Some(3),
                explicit_routing_table: true,
                ..OutboundDialOptions::default()
            },
        ),
        (
            "network_selection",
            OutboundDialOptions {
                network_selection: Some(NetworkSelectionPlan {
                    strategy: NetworkSelectionStrategy::Hybrid,
                    types: None,
                    fallback_types: None,
                    fallback_delay_ms: 0,
                }),
                ..OutboundDialOptions::default()
            },
        ),
        (
            "detour",
            OutboundDialOptions {
                detour: Some(Box::from("direct")),
                ..OutboundDialOptions::default()
            },
        ),
        (
            "routing_mark",
            OutboundDialOptions {
                routing_mark: 0x2A,
                ..OutboundDialOptions::default()
            },
        ),
        (
            "protect_path",
            OutboundDialOptions {
                protect_path: Some(Box::from("/tmp/protect.sock")),
                ..OutboundDialOptions::default()
            },
        ),
    ];
    for (name, dial) in suppressed_cases {
        assert!(
            dial_suppresses_tun_auto_detect(&dial),
            "{name} must trigger dial_suppresses_tun_auto_detect"
        );
        let built = build_escape_platform(&plan, &base, Some(&dial)).unwrap();
        assert!(
            !built.outbound_dial().is_some_and(|c| c.auto_detect_interface),
            "{name} must suppress TUN-inherited autoDetectInterface"
        );
        assert!(
            !built.outbound_dial().is_some_and(|c| c.routing_table_inherited_escape),
            "{name} must suppress TUN-inherited FreeBSD escapeRoutingTable"
        );
        assert_ne!(
            built.outbound_dial().and_then(|c| c.routing_table),
            Some(7),
            "{name} must not inherit escapeRoutingTable=7"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end deterministic regression verifying native_raw_socks waits for in-flight health probes before auditing shared RawCounters"
)]
fn shutdown_drains_inflight_raw_health_probe_before_native_raw_cleanup_audit() {
    use std::net::TcpListener as StdTcpListener;
    use std::sync::mpsc;

    use crate::{
        AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy,
        PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
        SocksListenerPolicy, SocksSessionPolicy,
    };
    use weneed_config_adapter::load_core_config_json;
    use weneed_routing_core::FirstAddress;

    for (iter, drain_secs) in [0_u64, 0, 0, 2, 0].into_iter().enumerate() {
        let stall_srv = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stall_port = stall_srv.local_addr().unwrap().port();
        let (connected_tx, connected_rx) = mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        let srv_thread = std::thread::spawn(move || {
            let Ok((_stream, _)) = stall_srv.accept() else {
                return;
            };
            let _ = connected_tx.send(());
            // Hold the probe TCP stream open until after core.shutdown() finishes.
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        });

        let socks_port = crate::test_ports::free_v4_tcp_port();
        let cfg_json = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "lifecycle": {"startupTimeoutSecs": 10, "shutdownDrainSecs": drain_secs}
            },
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [
                {
                    "tag": "ss-out",
                    "protocol": "shadowsocks",
                    "server": {"address": "127.0.0.1", "port": stall_port},
                    "settings": {
                        "method": "2022-blake3-aes-128-gcm",
                        "password": "AAAAAAAAAAAAAAAAAAAAAA=="
                    }
                },
                {
                    "tag": "grp-url",
                    "group": "urlTest",
                    "settings": {
                        "members": ["ss-out"],
                        "healthCheck": {
                            "url": "http://127.0.0.1:1/generate_204",
                            "intervalSecs": 10,
                            "timeoutSecs": 5
                        }
                    }
                }
            ],
            "route": {"final": "grp-url"}
        });
        let config = load_core_config_json(&cfg_json.to_string()).unwrap();
        let poll = Duration::from_millis(5);
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(3), poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, Duration::from_secs(5), poll).unwrap();
        let listener =
            SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(5), session).unwrap();
        let policy = CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(10))
            .unwrap()
            .with_config_limits(&config);
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        let core = ConfiguredCoreInstanceBuilder::new(config, FirstAddress, platform, policy)
            .prepare()
            .unwrap()
            .start()
            .unwrap();

        connected_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("health check probe did not connect to stalled shadowsocks server");
        // Confirm the probe currently owns live shared RawCounters on native_raw_socks.
        let observe_deadline = Instant::now() + Duration::from_secs(2);
        let mut observed_live = false;
        while Instant::now() < observe_deadline {
            if let Some(snap) = core.control().native_raw_socks_snapshot()
                && (snap.raw_io > 0 || snap.establishment_attempts > 0)
            {
                observed_live = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            observed_live,
            "iter={iter} expected in-flight health probe to increment shared RawCounters"
        );

        let report = core.shutdown().expect("core shutdown");
        let _ = release_tx.send(());
        srv_thread.join().unwrap();

        assert!(
            report.is_clean(),
            "iter={iter} drain_secs={drain_secs} shutdown not clean with in-flight health probe: {report:?}"
        );
        let raw = report
            .native_raw_socks()
            .expect("native_raw_socks report present");
        assert!(raw.resource_cleanup_clean, "iter={iter} raw={raw:?}");
        assert_eq!(raw.snapshot.raw_io, 0, "iter={iter} raw={raw:?}");
        assert_eq!(
            raw.snapshot.establishment_attempts, 0,
            "iter={iter} raw={raw:?}"
        );
        assert_eq!(raw.snapshot.raw_reads_pending, 0, "iter={iter} raw={raw:?}");
    }
}

#[test]
fn parse_probe_url_enforces_scheme_userinfo_ipv6_and_ports() {
    let plain = parse_probe_url("http://example.com/generate_204").expect("plain http");
    assert!(!plain.https);
    assert_eq!(plain.host, "example.com");
    assert_eq!(plain.port, 80);
    assert_eq!(plain.host_header, "example.com");

    let tls_v6 = parse_probe_url("HTTPS://[::1]:8443/check?a=1").expect("https ipv6");
    assert!(tls_v6.https);
    assert_eq!(tls_v6.host, "::1");
    assert_eq!(tls_v6.port, 8443);
    assert_eq!(tls_v6.host_header, "[::1]:8443");
    assert_eq!(tls_v6.path_and_query, "/check?a=1");

    let default_v6 = parse_probe_url("https://[2001:db8::1]").expect("default port ipv6");
    assert_eq!(default_v6.host, "2001:db8::1");
    assert_eq!(default_v6.port, 443);
    assert_eq!(default_v6.path_and_query, "/");

    for invalid in [
        "ftp://example.com/file",
        "http://user@example.com/generate_204",
        "http://user@example.com:80/generate_204",
        "http://example.com:0/generate_204",
        "http://example.com:65536/generate_204",
        "http://example.com:abc/generate_204",
        "http://example.com:+80/generate_204",
        "http://example.com:/generate_204",
        "http://[::1]:0/generate_204",
        "http://[::1]:99999/generate_204",
        "http://[::1]:+80/generate_204",
        "http://[::1]garbage/generate_204",
        "http://[::1]garbage:80/generate_204",
        "http://[not-ipv6]/generate_204",
        "http://:80/generate_204",
    ] {
        assert!(
            parse_probe_url(invalid).is_none(),
            "expected parse_probe_url to reject {invalid:?}"
        );
    }
}

#[cfg(feature = "udp-relay")]
#[test]
fn unaddressed_udp_preopen_check_is_zero_side_effect_and_rejects_mixed_or_dst_hashed_groups() {
    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "in-socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 19190},
            "settings": {"versions": ["5"], "udpRelay": true}
        }],
        "outbound": [
            {"tag": "pre-a", "protocol": "direct"},
            {"tag": "pre-b", "protocol": "direct"},
            {"tag": "non-pre", "protocol": "direct"},
            {"tag": "lb-pure", "group": "loadBalance", "settings": {"members": ["pre-a", "pre-b"], "strategy": "roundRobin"}},
            {"tag": "lb-mixed", "group": "loadBalance", "settings": {"members": ["pre-a", "non-pre"], "strategy": "roundRobin"}},
            {"tag": "fb-bad-fallback", "group": "fallback", "settings": {"members": ["pre-a", "pre-b"], "fallbackOutbound": "non-pre"}},
            {"tag": "lb-nested-ok", "group": "loadBalance", "settings": {"members": ["lb-pure", "pre-b"], "strategy": "roundRobin"}},
            {"tag": "lb-dst-hash", "group": "loadBalance", "settings": {"members": ["pre-a", "pre-b"], "strategy": "consistentHashing", "hashKey": "dst"}},
            {"tag": "lb-src-hash", "group": "loadBalance", "settings": {"members": ["pre-a", "pre-b"], "strategy": "consistentHashing", "hashKey": "srcIp"}}
        ],
        "route": {"final": "lb-mixed"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&cfg.to_string())
        .expect("parse unaddressed preopen group config");
    let reg = OutboundGroupRegistry::from_config(&plan);
    let ingress = IngressContext {
        route_network: Some(RouteNetwork::Udp),
        ..Default::default()
    };
    let leaf_supports = |idx: usize| idx == 0 || idx == 1;

    assert!(reg.group_supports_unaddressed_udp_preopen(3, &ingress, &leaf_supports));
    assert!(!reg.group_supports_unaddressed_udp_preopen(4, &ingress, &leaf_supports));
    assert!(!reg.group_supports_unaddressed_udp_preopen(5, &ingress, &leaf_supports));
    assert!(reg.group_supports_unaddressed_udp_preopen(6, &ingress, &leaf_supports));
    assert!(!reg.group_supports_unaddressed_udp_preopen(7, &ingress, &leaf_supports));
    assert!(reg.group_supports_unaddressed_udp_preopen(8, &ingress, &leaf_supports));

    // Repeated failed preopen checks on `lb-mixed` (index 4) and succeeded checks on `lb-pure`
    // (index 3) must NEVER advance the round-robin cursor before an actual selection commit!
    for _ in 0..5 {
        assert!(!reg.group_supports_unaddressed_udp_preopen(4, &ingress, &leaf_supports));
        assert!(reg.group_supports_unaddressed_udp_preopen(3, &ingress, &leaf_supports));
    }
    let dst = Destination::new(
        Network::Udp,
        weneed_routing_core::Host::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        5353,
    );
    let mut mixed_picks = Vec::new();
    let mut pure_picks = Vec::new();
    for _ in 0..4 {
        let (m_idx, _) = reg
            .resolve_outbound(4, &dst, &ingress)
            .expect("resolve lb-mixed");
        mixed_picks.push(m_idx);
        let (p_idx, _) = reg
            .resolve_unaddressed_udp_outbound(3, &ingress)
            .expect("resolve lb-pure")
            .expect("lb-pure unaddressed eligible");
        pure_picks.push(p_idx);
    }
    assert_eq!(mixed_picks, vec![0, 2, 0, 2]);
    assert_eq!(pure_picks, vec![0, 1, 0, 1]);
}
