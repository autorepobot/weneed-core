// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::wireguard::allowed_ips::WgCidr;
use crate::wireguard::protocol::InclusiveRange;
use crate::wireguard::stack::{WgStackConfig, WgVirtualStack};
use std::net::IpAddr;

fn prefix(ip: &str, bits: u8) -> WgCidr {
    WgCidr::from_ip_prefix(ip.parse().expect("fixture IP"), bits).expect("valid prefix")
}

fn peer(name: &str, cidrs: Vec<WgCidr>) -> WgPeerSpec {
    WgPeerSpec {
        remote_public: WgSecretKey::generate()
            .expect("peer")
            .public_key()
            .expect("public key"),
        preshared_key: [0; 32],
        endpoint: None,
        allowed_ips: cidrs,
        persistent_keepalive: InclusiveRange::single(0),
        reserved: [0; 3],
        name: name.into(),
        account_id: name.into(),
        enabled: true,
        not_before_unix_ms: None,
        expires_at_unix_ms: None,
    }
}

async fn check_abandoned_update(engine: &mut DeviceEngine, first: &WgPeerSpec, owner: u32) {
    // Preflight succeeds for these routes, then an independent device check
    // fails. No permission to update the routes or revoke sessions survives.
    let mut abandoned = first.clone();
    abandoned.allowed_ips = vec![prefix("10.7.1.1", 16)];
    abandoned.persistent_keepalive = InclusiveRange::single(u64::MAX);
    engine.peers[0]
        .as_mut()
        .expect("registered peer")
        .staged_packets
        .push_back(b"queued".to_vec());
    assert_eq!(
        engine.update_peer_inner(abandoned, true).await,
        Err("WireGuard keepalive deadline is out of range".to_owned())
    );
    assert_eq!(
        engine.allowed_ips.lookup("10.1.1.2".parse().expect("old")),
        Some(owner)
    );
    assert_eq!(
        engine
            .allowed_ips
            .lookup("10.7.1.2".parse().expect("abandoned")),
        None
    );
    let retained = engine.peers[0].as_ref().expect("original peer");
    assert_eq!(retained.spec.allowed_ips, first.allowed_ips);
    assert!(retained.next_keepalive_deadline.is_none());
    assert_eq!(retained.staged_packets.len(), 1);
    assert_eq!(
        retained.staged_packets.front().map(Vec::as_slice),
        Some(b"queued".as_slice())
    );
}

#[tokio::test]
async fn rejected_updates_keep_both_the_routes_and_the_published_peer() {
    let (egress, _sink) = mpsc::channel(1);
    let config = WgStackConfig {
        addresses: vec![("10.0.0.1".parse::<IpAddr>().expect("address"), 24)],
        ..WgStackConfig::default()
    };
    let (stack, _incoming) = WgVirtualStack::spawn(config, egress).expect("in-memory stack");
    let local = WgSecretKey::generate().expect("local fixture");
    let public = local.public_key().expect("local public key");
    let mut engine = DeviceEngine::new(
        local,
        public,
        AmneziaWireConfig::default(),
        false,
        stack.handle.clone(),
        None,
        None,
        Arc::default(),
        None,
        None,
    );
    let first = peer("first", vec![prefix("10.1.0.0", 16)]);
    let other = peer("other", vec![prefix("2001:db8::", 64)]);
    let owner = engine.add_peer_inner(first.clone()).expect("first peer");
    let other_id = engine.add_peer_inner(other).expect("other peer");
    let mut updated = first.clone();
    updated.name = "changed".into();
    updated.allowed_ips = vec![prefix("10.2.1.1", 16), prefix("2001:db8::55", 64)];
    let (outer, _out) = mpsc::channel(1);
    assert!(
        engine
            .update_peer_inner(updated.clone(), false)
            .await
            .is_err()
    );
    engine
        .handle_cmd(
            DeviceCmd::UpdatePeerSpec {
                spec: updated,
                revoke: false,
            },
            &outer,
        )
        .await;
    assert_eq!(
        engine.allowed_ips.lookup("10.1.1.2".parse().expect("old")),
        Some(owner)
    );
    assert_eq!(
        engine.allowed_ips.lookup("10.2.1.2".parse().expect("new")),
        None
    );
    assert_eq!(
        engine
            .allowed_ips
            .lookup("2001:db8::7".parse().expect("other")),
        Some(other_id)
    );
    let entry = engine.peers[0].as_ref().expect("original peer");
    assert_eq!(entry.spec.name, first.name);
    assert_eq!(entry.spec.allowed_ips, first.allowed_ips);
    check_abandoned_update(&mut engine, &first, owner).await;
    let mut valid = first.clone();
    valid.allowed_ips = vec![prefix("10.3.1.1", 16), prefix("2001:db8::9", 128)];
    engine
        .handle_cmd(
            DeviceCmd::UpdatePeerSpec {
                spec: valid.clone(),
                revoke: false,
            },
            &outer,
        )
        .await;
    assert_eq!(
        engine.allowed_ips.lookup("10.1.1.2".parse().expect("old")),
        None
    );
    assert_eq!(
        engine.allowed_ips.lookup("10.3.1.2".parse().expect("new")),
        Some(owner)
    );
    assert_eq!(
        engine
            .allowed_ips
            .lookup("2001:db8::9".parse().expect("host")),
        Some(owner)
    );
    assert_eq!(
        engine
            .allowed_ips
            .lookup("2001:db8::8".parse().expect("covering")),
        Some(other_id)
    );
    let mut empty = valid.clone();
    empty.allowed_ips.clear();
    assert!(engine.update_peer_inner(empty, true).await.is_err());
    assert_eq!(
        engine.peers[0]
            .as_ref()
            .expect("valid peer")
            .spec
            .allowed_ips,
        valid.allowed_ips
    );
    assert_eq!(
        engine
            .allowed_ips
            .lookup("10.3.1.2".parse().expect("retained")),
        Some(owner)
    );
    drop(engine);
    stack.stop().await;
}
