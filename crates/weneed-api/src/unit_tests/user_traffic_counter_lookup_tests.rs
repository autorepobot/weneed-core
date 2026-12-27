// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn composite_user_metric_names_resolve_in_get_stat() {
    let plan = NativeStatsPlan {
        enabled: true,
        users: weneed_config_adapter::NativeUserStatsPlan {
            enabled: true,
            track_online_ips: false,
        },
        ..NativeStatsPlan::default()
    };
    let collector = StatsCollector::from_plan(&plan);
    let user_ref = StatsUserRef::Socks { username: "alice" };
    collector.record_dispatch(Some("socks-in"), Some("direct-out"), Some(user_ref), None);
    collector.record_bytes(
        Some("socks-in"),
        Some("direct-out"),
        Some("socks:alice"),
        2_048,
        4_096,
    );
    assert!(
        collector.grpc_get_stat("user>>>socks-in::socks:alice>>>traffic>>>uplink", false)
            == Some(2_048),
        "user stat lookup must resolve composite keys emitted by query stats"
    );
    let listed = collector.grpc_query_stats("traffic>>>uplink", false);
    assert!(
        listed.iter().any(|entry| {
            entry.0.as_str() == "user>>>socks-in::socks:alice>>>traffic>>>uplink"
                && entry.1 == 2_048
        }),
        "query stats must list the composite uplink counter name"
    );
    assert!(
        collector.grpc_get_stat("user>>>socks-in::socks:alice>>>traffic>>>uplink", true)
            == Some(2_048),
        "composite uplink lookup with reset must return prior bytes"
    );
    assert!(
        collector.grpc_get_stat("user>>>socks-in::socks:alice>>>traffic>>>uplink", false)
            == Some(0),
        "composite uplink counter must read zero after reset"
    );
    assert!(
        collector.grpc_get_stat("user>>>socks-in::socks:alice>>>traffic>>>downlink", false)
            == Some(4_096),
        "composite downlink lookup must resolve user counter"
    );
    assert!(
        collector.grpc_get_stat("user>>>socks:alice>>>traffic>>>downlink", false) == Some(4_096),
        "bare account id selector must resolve matching user counter"
    );
}

#[test]
fn plain_user_and_inbound_counters_remain_consistently_scoped() {
    let plan = NativeStatsPlan {
        enabled: true,
        users: weneed_config_adapter::NativeUserStatsPlan {
            enabled: true,
            track_online_ips: false,
        },
        ..NativeStatsPlan::default()
    };
    let collector = StatsCollector::from_plan(&plan);
    collector.record_bytes(Some("socks-in"), None, Some("plain-principal"), 100, 200);
    collector.record_bytes(Some("socks-in"), Some("direct-out"), None, 300, 400);
    assert!(
        collector.grpc_get_stat("user>>>plain-principal>>>traffic>>>uplink", false) == Some(100),
        "bare colon-free account id uplink lookup changed"
    );
    assert!(
        collector.grpc_get_stat("inbound>>>socks-in>>>traffic>>>uplink", false) == Some(400),
        "inbound uplink lookup changed"
    );
    assert!(
        collector.grpc_get_stat("inbound>>>socks-in>>>traffic>>>downlink", false) == Some(600),
        "inbound downlink lookup changed"
    );
    let listed = collector.grpc_query_stats("traffic>>>", false);
    assert!(
        listed.iter().any(|entry| {
            entry.0.as_str() == "inbound>>>socks-in>>>traffic>>>uplink" && entry.1 == 400
        }),
        "inbound uplink counter missing from query list"
    );
    assert!(
        listed.iter().any(|entry| {
            entry.0.as_str() == "user>>>socks-in::plain-principal>>>traffic>>>uplink"
                && entry.1 == 100
        }),
        "user composite counter missing from query list"
    );
    assert!(
        collector
            .grpc_get_stat("user>>>absent-principal>>>traffic>>>uplink", false)
            .is_none(),
        "unknown bare account id must remain absent"
    );
    assert!(
        collector
            .grpc_get_stat("user>>>other-in::plain-principal>>>traffic>>>uplink", false)
            .is_none(),
        "composite selector for another inbound tag must stay isolated"
    );
    assert!(
        collector
            .grpc_get_stat(
                "user>>>socks-in::absent-principal>>>traffic>>>uplink",
                false
            )
            .is_none(),
        "unknown composite account id must remain absent"
    );
    assert!(
        collector
            .grpc_get_stat("inbound>>>absent-in>>>traffic>>>uplink", false)
            .is_none(),
        "unknown inbound tag must remain absent"
    );
    assert!(
        collector.grpc_get_stat("inbound>>>socks-in>>>traffic>>>uplink", true) == Some(400),
        "inbound reset lookup must return prior uplink bytes"
    );
    assert!(
        collector.grpc_get_stat("inbound>>>socks-in>>>traffic>>>uplink", false) == Some(0),
        "inbound uplink counter must read zero after reset"
    );
    assert!(
        collector.grpc_get_stat("user>>>plain-principal>>>traffic>>>uplink", false) == Some(100),
        "inbound reset must not clear user counter"
    );
}

fn traffic_collector() -> StatsCollector {
    StatsCollector::from_plan(&NativeStatsPlan {
        enabled: true,
        users: weneed_config_adapter::NativeUserStatsPlan {
            enabled: true,
            track_online_ips: false,
        },
        ..NativeStatsPlan::default()
    })
}

#[test]
fn query_get_reset_preserve_embedded_separators_and_scopes() {
    let stats = traffic_collector();
    stats.record_bytes(Some("west::edge"), None, Some("socks:alice"), 42, 7);
    stats.record_bytes(Some("west"), None, Some("socks:alice"), 80, 9);
    stats.record_bytes(Some("socks:alice"), None, Some("socks:bob"), 30, 10);
    let name = "user>>>west::edge::socks:alice>>>traffic>>>uplink";
    assert_eq!(stats.grpc_query_stats(name, false), [(name.to_owned(), 42)]);
    assert_eq!(stats.grpc_get_stat(name, false), Some(42));
    assert_eq!(
        stats.grpc_get_stat("user>>>socks:alice>>>traffic>>>uplink", false),
        Some(122)
    );
    assert_eq!(stats.grpc_get_stat(name, true), Some(42));
    assert_eq!(stats.grpc_get_stat(name, false), Some(0));
    assert_eq!(
        stats.grpc_get_stat("user>>>socks:alice>>>traffic>>>uplink", false),
        Some(80)
    );
    assert_eq!(
        stats.grpc_get_stat("user>>>west::edge::socks:alice>>>traffic>>>downlink", false),
        Some(7)
    );
    assert_eq!(
        stats.grpc_get_stat("inbound>>>socks:alice>>>traffic>>>uplink", false),
        Some(30)
    );
}

#[test]
fn ambiguous_user_names_cannot_partially_reset_traffic() {
    let stats = traffic_collector();
    stats.record_bytes(Some("west::edge"), None, Some("socks:alice"), 42, 7);
    stats.record_bytes(Some("west"), None, Some("edge::socks:alice"), 80, 9);
    let name = "user>>>west::edge::socks:alice>>>traffic>>>uplink";
    assert_eq!(stats.grpc_get_stat(name, true), None);
    assert_eq!(stats.grpc_query_stats(name, false).len(), 2);
    assert_eq!(stats.grpc_query_stats(name, true), []);
    assert_eq!(
        stats.grpc_get_stat("user>>>socks:alice>>>traffic>>>uplink", false),
        Some(42)
    );
    assert_eq!(
        stats.grpc_get_stat("user>>>edge::socks:alice>>>traffic>>>uplink", false),
        Some(80)
    );
}

#[test]
fn explicit_snapshot_key_wins_over_an_account_alias_and_does_not_reset_it() {
    let stats = traffic_collector();
    stats.record_bytes(Some("west"), None, Some("socks:alice"), 5, 1);
    stats.record_bytes(Some("other"), None, Some("west::socks:alice"), 9, 2);
    let key = "user>>>west::socks:alice>>>traffic>>>uplink";
    let other = "user>>>other::west::socks:alice>>>traffic>>>uplink";
    assert_eq!(stats.grpc_get_stat(key, true), Some(5));
    assert_eq!(stats.grpc_get_stat(other, false), Some(9));
    assert_eq!(stats.grpc_query_stats(other, true), [(other.to_owned(), 9)]);
    assert_eq!(stats.grpc_get_stat(other, false), Some(0));
}

#[test]
fn online_metrics_use_the_same_public_key_and_keep_legacy_scoped_names() {
    let stats = traffic_collector();
    stats.record_dispatch(
        Some("west::edge"),
        None,
        Some(StatsUserRef::Socks { username: "alice" }),
        None,
    );
    let online = stats.grpc_get_all_online_users();
    assert_eq!(online, ["user>>>west::edge::socks:alice>>>online"]);
    assert_eq!(stats.grpc_get_stat_online(&online[0]), Some(1));
    assert_eq!(stats.grpc_get_stat_online("socks:alice"), Some(1));
    stats.record_dispatch(
        Some("east"),
        None,
        Some(StatsUserRef::Socks { username: "alice" }),
        None,
    );
    assert_eq!(stats.grpc_get_stat_online("east:socks:alice"), Some(1));
    assert_eq!(stats.grpc_get_stat_online("socks:alice"), Some(2));
}
