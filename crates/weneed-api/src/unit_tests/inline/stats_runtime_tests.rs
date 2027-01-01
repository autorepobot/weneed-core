// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use weneed_config_adapter::parse_native_config_json;

use super::*;

#[test]
fn disabled_collector_tracks_nothing_and_skips_active_connections() {
    let collector = Arc::new(StatsCollector::disabled());
    assert!(!collector.is_enabled());
    assert!(!collector.connections_tracking_enabled());
    assert!(!collector.connection_notes_enabled());
    collector.record_dispatch(
        Some("socks-in"),
        Some("direct-out"),
        Some(StatsUserRef::Socks { username: "alice" }),
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    let guard = collector.open_connection(NewConnectionMetadata {
        inbound_tag: Some("socks-in".into()),
        outbound_tag: Some("direct-out".into()),
        network: "tcp",
        source: None,
        target: "127.0.0.1:443".into(),
        account_id: None,
        account_name: None,
        matched_asn: Some("AS13335 Cloudflare, Inc.".into()),
    });
    assert!(guard.is_none());
    let snap = collector.snapshot();
    assert!(!snap.enabled);
    assert!(snap.inbound.is_empty());
    assert!(snap.outbound.is_empty());
    assert!(snap.users.is_empty());
    assert_eq!(snap.active_connections, Vec::<ActiveConnectionSnapshot>::new());
}

fn make_include_tags_test_collector() -> Arc<StatsCollector> {
    let cfg = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "stats": {
                "enabled": true,
                "inbound": {"enabled": true, "includeTags": ["socks-a"]},
                "outbound": {"enabled": true, "includeTags": []},
                "users": {"enabled": true, "trackOnlineIps": true}
            }
        },
        "inbound": [
            {
                "tag": "socks-a",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10880},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "socks-b",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10881},
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    Arc::new(StatsCollector::from_plan(plan.stats()))
}

#[test]
fn tag_inclusion_vless_account_redaction_and_online_ips_respect_plan() {
    let collector = make_include_tags_test_collector();

    let vless_uuid = [0x12u8; 16];
    let vless_id = format_vless_account_id(&vless_uuid);
    assert!(vless_id.starts_with("vless:"));
    assert_eq!(vless_id.len(), 18);
    assert!(!vless_id.contains('-'));

    collector.record_dispatch(
        Some("socks-a"),
        Some("direct"),
        Some(StatsUserRef::Vless {
            uuid: vless_uuid,
            name: Some("alice"),
        }),
        None,
    );
    collector.record_dispatch(
        Some("socks-b"),
        Some("direct"),
        Some(StatsUserRef::Vless {
            uuid: vless_uuid,
            name: Some("alice"),
        }),
        None,
    );

    let user_ref = StatsUserRef::Vless {
        uuid: vless_uuid,
        name: Some("alice"),
    };
    // Even with `stats.connections: false`, `trackOnlineIps` opens an RAII IP lease removed on disconnect.
    assert!(!collector.connections_tracking_enabled());
    assert!(collector.needs_session_guard());

    let open_conn = |inb: &str, src: &str| {
        collector
            .open_connection(
                NewConnectionMetadata {
                    inbound_tag: Some(inb.into()),
                    outbound_tag: Some("direct".into()),
                    network: "tcp",
                    source: Some(src.parse().unwrap()),
                    target: "example.com:443".into(),
                    account_id: None,
                    account_name: None,
                    matched_asn: None,
                }
                .with_user(user_ref),
            )
            .unwrap()
    };
    let guard_a_first = open_conn("socks-a", "[::ffff:192.0.2.10]:41000");
    let guard_a_second = open_conn("socks-a", "192.0.2.10:41001");
    let guard_b_only = open_conn("socks-b", "192.0.2.11:42000");

    let snap = collector.snapshot();
    assert_eq!(snap.inbound.get("socks-a").map(|c| c.connections), Some(1));
    assert!(!snap.inbound.contains_key("socks-b"));
    // Outbound had includeTags: [] so zero tags match.
    assert!(snap.outbound.is_empty());
    // Active connection tracking stays off when connections: false.
    assert_eq!(snap.active_connections, Vec::<ActiveConnectionSnapshot>::new());
    assert_eq!(
        collector.close_all_connections(),
        Err(StatsConnectionsDisabledError)
    );

    let key_a = StatsUserKey::new(Some("socks-a"), &vless_id).snapshot_map_key();
    let key_b = StatsUserKey::new(Some("socks-b"), &vless_id).snapshot_map_key();
    let user_a = snap.users.get(key_a.as_ref()).unwrap();
    let user_b = snap.users.get(key_b.as_ref()).unwrap();
    assert_eq!(user_a.inbound_tag.as_ref(), "socks-a");
    assert_eq!(user_a.account_id.as_ref(), vless_id.as_str());
    assert_eq!(user_a.account_name.as_deref(), Some("alice"));
    assert_eq!(user_a.connections, 1);
    assert_eq!(user_a.online_ips, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]);
    assert_eq!(user_b.inbound_tag.as_ref(), "socks-b");
    assert_eq!(user_b.connections, 1);
    assert_eq!(user_b.online_ips, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))]);

    // Dropping one of two refs from 192.0.2.10 keeps the IP online until the second drops.
    drop(guard_a_first);
    let mid = collector.snapshot();
    assert_eq!(
        mid.users.get(key_a.as_ref()).unwrap().online_ips,
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]
    );
    drop(guard_a_second);
    drop(guard_b_only);
    let after = collector.snapshot();
    assert_eq!(
        after.users.get(key_a.as_ref()).unwrap().online_ips,
        Vec::<IpAddr>::new()
    );
    assert_eq!(
        after.users.get(key_b.as_ref()).unwrap().online_ips,
        Vec::<IpAddr>::new()
    );
}

fn tracked_collector() -> Arc<StatsCollector> {
    let cfg = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "stats": {
                "enabled": true,
                "connections": true,
                "connectionNotes": true
            }
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).expect("tracked connection settings");
    Arc::new(StatsCollector::from_plan(plan.stats()))
}

#[test]
fn delegating_drain_preserves_management_and_never_hides_another_connection() {
    let collector = tracked_collector();
    let metadata = || NewConnectionMetadata {
        inbound_tag: Some("shared".into()),
        outbound_tag: None,
        network: "nowhere-quic",
        source: None,
        target: "nowhere-session".into(),
        account_id: None,
        account_name: None,
        matched_asn: None,
    };
    let stop = CancellationToken::new();
    let parent = collector
        .open_connection_with_cancel(metadata(), Some(stop.clone()))
        .expect("tracked parent");
    let id = parent.connection_id();
    assert!(collector.has_connection_drain_work());
    for _ in 0..2 {
        collector.inner.delegate_drain_to_requests(id);
        assert_eq!(collector.active_connection_count(), 1);
        assert!(!collector.has_connection_drain_work());
    }
    let other = collector
        .open_connection(metadata())
        .expect("same metadata, distinct owner");
    assert_eq!(collector.active_connection_count(), 2);
    assert!(collector.has_connection_drain_work());
    assert!(collector.close_connection(id).expect("kick parent"));
    assert!(stop.is_cancelled());
    drop(parent);
    assert!(!collector.close_connection(id).expect("already gone"));
    assert_eq!(collector.active_connection_count(), 1);
    assert!(collector.has_connection_drain_work());
    drop(other);
    assert!(!collector.has_connection_drain_work());
    assert_eq!(collector.active_connection_count(), 0);
}

#[test]
fn active_connection_guard_and_notes_budget_release_on_drop() {
    let collector = tracked_collector();

    let g1 = collector
        .open_connection(NewConnectionMetadata {
            inbound_tag: Some("socks-in".into()),
            outbound_tag: Some("direct".into()),
            network: "tcp",
            source: Some(SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), 51000)),
            target: "127.0.0.1:443".into(),
            account_id: None,
            account_name: None,
            matched_asn: Some("AS13335 Cloudflare, Inc.".into()),
        })
        .unwrap();
    g1.add_uplink_bytes(1234);
    g1.add_downlink_bytes(5678);
    assert!(g1.note_stage("prepare", "inbound=socks-in"));
    let note0 = collector.snapshot().active_connections[0].notes[0].clone();
    assert!(note0.starts_with("prepare:+"));
    assert!(note0.contains("us inbound=socks-in"));

    let remaining = MAX_CONNECTION_NOTES_BYTES - note0.len();
    let huge_note = "a".repeat(remaining);
    assert!(g1.push_note(&huge_note));
    // Over-budget push fails and increments drop counter.
    assert!(!g1.push_note("overflow"));

    let snap = collector.snapshot();
    assert_eq!(snap.active_connections.len(), 1);
    assert_eq!(
        snap.active_connections[0].matched_asn.as_deref(),
        Some("AS13335 Cloudflare, Inc.")
    );
    assert_eq!(snap.active_connections[0].uplink_bytes, 1234);
    assert_eq!(snap.active_connections[0].downlink_bytes, 5678);
    assert_eq!(snap.active_connections[0].source, Some("127.0.0.1:51000".parse().unwrap()));
    assert_eq!(snap.connection_notes_bytes, MAX_CONNECTION_NOTES_BYTES);
    assert_eq!(snap.connection_notes_dropped, 1);

    drop(g1);
    let after_drop = collector.snapshot();
    assert_eq!(
        after_drop.active_connections,
        Vec::<ActiveConnectionSnapshot>::new()
    );
    assert_eq!(after_drop.connection_notes_bytes, 0);
    // Budget is reusable after previous guard dropped.
    let g2 = collector
        .open_connection(NewConnectionMetadata {
            inbound_tag: Some("socks-in".into()),
            outbound_tag: Some("direct".into()),
            network: "tcp",
            source: None,
            target: "127.0.0.1:80".into(),
            account_id: None,
            account_name: None,
            matched_asn: None,
        })
        .unwrap();
    assert!(g2.push_note("reclaimed"));
    assert_eq!(collector.snapshot().connection_notes_bytes, "reclaimed".len());
}

#[test]
fn track_online_ips_without_connections_tracking_releases_ip_on_drop() {
    let cfg = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "stats": {
                "enabled": true,
                "users": {"enabled": true, "trackOnlineIps": true},
                "connections": false
            }
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10881},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let collector = Arc::new(StatsCollector::from_plan(plan.stats()));
    assert!(collector.needs_session_guard());
    assert!(!collector.connections_tracking_enabled());

    let guard = collector
        .open_connection_with_cancel(
            NewConnectionMetadata {
                inbound_tag: Some("socks-in".into()),
                outbound_tag: Some("direct".into()),
                network: "tcp",
                source: Some("10.0.0.42:12345".parse().unwrap()),
                target: "127.0.0.1:443".into(),
                account_id: Some("acct-1".into()),
                account_name: Some("alice".into()),
                matched_asn: None,
            },
            None,
        )
        .expect("trackOnlineIps requires RAII guard even when connections=false");
    assert_eq!(
        collector.snapshot().active_connections,
        Vec::<ActiveConnectionSnapshot>::new()
    );
    let key = StatsUserKey {
        inbound_tag: "socks-in".into(),
        account_id: "acct-1".into(),
    };
    let snap_during = collector.snapshot();
    let online_during = &snap_during
        .users
        .get(key.snapshot_map_key().as_ref())
        .unwrap()
        .online_ips;
    assert_eq!(online_during, &vec!["10.0.0.42".parse::<IpAddr>().unwrap()]);

    drop(guard);
    let snap_after = collector.snapshot();
    let online_after = &snap_after
        .users
        .get(key.snapshot_map_key().as_ref())
        .unwrap()
        .online_ips;
    assert!(online_after.is_empty(), "online IP must clear on disconnect: {online_after:?}");
}

#[test]
fn record_dispatch_gated_by_needs_session_guard_prevents_static_online_ips_leak() {
    let cfg = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "stats": {
                "enabled": true,
                "users": {"enabled": true, "trackOnlineIps": true},
                "connections": false
            }
        },
        "inbound": [{
            "tag": "wg-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10882},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let collector = StatsCollector::from_plan(plan.stats());
    assert!(collector.needs_session_guard());

    let ip: IpAddr = "203.0.113.99".parse().unwrap();
    let user_ref = StatsUserRef::Account {
        protocol: weneed_routing_core::AccountProtocol::Wireguard,
        account_id: "peer-1",
        name: Some("peer-1"),
    };
    let dispatch_ip = (!collector.needs_session_guard()).then_some(ip);
    collector.record_dispatch(Some("wg-in"), Some("direct"), Some(user_ref), dispatch_ip);
    let guard = collector
        .open_connection_with_cancel(
            NewConnectionMetadata {
                inbound_tag: Some("wg-in".into()),
                outbound_tag: Some("direct".into()),
                network: "udp",
                source: Some(SocketAddr::new(ip, 51820)),
                target: "1.1.1.1:53".into(),
                account_id: None,
                account_name: None,
                matched_asn: None,
            }
            .with_user(user_ref),
            None,
        )
        .expect("session guard required for disconnect-aware onlineIps");
    let key = StatsUserKey {
        inbound_tag: "wg-in".into(),
        account_id: "peer-1".into(),
    };
    assert_eq!(
        collector
            .snapshot()
            .users
            .get(key.snapshot_map_key().as_ref())
            .unwrap()
            .online_ips,
        vec![ip]
    );
    drop(guard);
    assert!(
        collector
            .snapshot()
            .users
            .get(key.snapshot_map_key().as_ref())
            .unwrap()
            .online_ips
            .is_empty(),
        "online_ips must return to 0 after guard drops without leaking into static_online_ips"
    );
}

#[test]
fn protocol_inbound_direct_open_records_connection_notes_only_when_enabled() {
    use weneed_protocols::stats_hooks::ProtocolStatsSink;

    let make_collector = |notes_enabled: bool| {
        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "stats": {
                    "enabled": true,
                    "connections": true,
                    "connectionNotes": notes_enabled
                }
            },
            "inbound": [{
                "tag": "hy2-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10889},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        Arc::new(StatsCollector::from_plan(plan.stats()))
    };

    // Positive: connectionNotes=true -> proxy inbound opening via ProtocolStatsSink gets prepare & handshake notes.
    let enabled = make_collector(true);
    let sink: Arc<dyn ProtocolStatsSink> = enabled.clone();
    let guard = sink
        .open_connection_with_cancel(
            NewConnectionMetadata {
                inbound_tag: Some("hy2-in".into()),
                outbound_tag: None,
                network: "hysteria2",
                source: Some("127.0.0.1:45000".parse().unwrap()),
                target: "hysteria2-session".into(),
                account_id: Some("acct-1".into()),
                account_name: Some("alice".into()),
                matched_asn: None,
            },
            None,
        )
        .expect("active connection guard");
    guard.note_stage("dns", "12us");
    guard.note_stage("dial", "45us");
    let snap = enabled.snapshot();
    assert_eq!(snap.active_connections.len(), 1);
    let notes = &snap.active_connections[0].notes;
    assert!(notes.iter().any(|n| n.starts_with("prepare:+") && n.contains("inbound=hy2-in")));
    assert!(notes.iter().any(|n| n.starts_with("handshake:+") && n.contains("admitted")));
    assert!(notes.iter().any(|n| n.starts_with("dns:+") && n.contains("12us")));
    assert!(notes.iter().any(|n| n.starts_with("dial:+") && n.contains("45us")));
    drop(guard);

    // Negative: connectionNotes=false -> 0 notes and 0 bytes used.
    let disabled = make_collector(false);
    let sink_off: Arc<dyn ProtocolStatsSink> = disabled.clone();
    let guard_off = sink_off
        .open_connection_with_cancel(
            NewConnectionMetadata {
                inbound_tag: Some("hy2-in".into()),
                outbound_tag: None,
                network: "hysteria2",
                source: Some("127.0.0.1:45001".parse().unwrap()),
                target: "hysteria2-session".into(),
                account_id: None,
                account_name: None,
                matched_asn: None,
            },
            None,
        )
        .expect("active connection guard");
    assert!(!guard_off.note_stage("dns", "12us"));
    let snap_off = disabled.snapshot();
    assert_eq!(snap_off.active_connections.len(), 1);
    assert_eq!(snap_off.active_connections[0].notes, Vec::<Box<str>>::new());
    assert_eq!(snap_off.connection_notes_bytes, 0);
}
