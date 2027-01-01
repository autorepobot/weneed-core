// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Statistics cancellation shares the `WireGuard` flow identity only for a peer.
use super::{CancellationToken, stats_cancellation};
use crate::stats_runtime::{NewConnectionMetadata, StatsCollector};
use weneed_config_adapter::NativeStatsPlan;
use weneed_routing_core::InboundProtocol;

#[test]
fn wireguard_stats_cancellation_does_not_create_a_second_winner() {
    let stats = StatsCollector::from_plan(&NativeStatsPlan {
        enabled: true,
        connections: true,
        ..NativeStatsPlan::default()
    });
    let flow = CancellationToken::new();
    let (tracking, separate) = stats_cancellation(true, Some(InboundProtocol::Wireguard), &flow);
    assert!(separate.is_none());
    let metadata = NewConnectionMetadata {
        inbound_tag: Some("wg-local".into()),
        outbound_tag: Some("direct".into()),
        network: "tcp",
        source: None,
        target: "127.0.0.1".into(),
        account_id: Some("peer".into()),
        account_name: None,
        matched_asn: None,
    };
    let record = stats
        .open_connection_with_cancel(metadata, tracking)
        .expect("tracked peer");
    let id = stats.snapshot().active_connections[0].id;
    assert!(
        stats
            .close_connection(id)
            .expect("close through statistics")
    );
    assert!(flow.is_cancelled());
    assert!(!flow.cancel_with_before_notify(|first| first));
    drop(record);
    assert_eq!(stats.active_connection_count(), 0);
}

#[test]
fn independent_non_wireguard_stats_and_untracked_connections_are_unchanged() {
    let flow = CancellationToken::new();
    let (tracking, relay) = stats_cancellation(true, Some(InboundProtocol::Trojan), &flow);
    tracking.expect("statistics token").cancel();
    assert!(relay.expect("relay token").is_cancelled());
    assert!(!flow.is_cancelled());
    let (tracking, relay) = stats_cancellation(false, Some(InboundProtocol::Wireguard), &flow);
    assert!(tracking.is_none() && relay.is_none());
}
