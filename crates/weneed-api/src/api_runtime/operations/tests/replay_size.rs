// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exact-fit and one-byte eviction checks for typed success payloads.
use super::*;
use crate::inbound_accounts::WireguardPeerView;
use std::mem::size_of;

fn mutation(prefixes: usize) -> Answer {
    let mut allowed_ips = Vec::with_capacity(prefixes + 1);
    for index in 0..prefixes {
        allowed_ips.push(format!("10.42.{}.{}/32", index / 256, index % 256).into_boxed_str());
    }
    let peer = WireguardPeerView {
        account_id: "peer".into(),
        name: "sample".into(),
        public_key_b64: "A".repeat(44).into_boxed_str(),
        has_preshared_key: true,
        endpoint_address: Some("127.0.0.1".into()),
        endpoint_port: Some(1234),
        allowed_ips,
        persistent_keepalive_min: 10,
        persistent_keepalive_max: 20,
        reserved: [3, 2, 1],
        control: weneed_config_adapter::NativeAccountControl {
            policy: Some("example".into()),
            ..Default::default()
        },
    };
    let mut warnings = Vec::with_capacity(2);
    let mut message = String::with_capacity(97);
    message.push_str("sample warning");
    warnings.push(message);
    Answer::Success {
        account: peer.account_id.as_ref().into(),
        version: 3,
        dirty: true,
        kicked: 0,
        result: PeerResult::new(
            "example".into(),
            "wireguard",
            PeerDetails::changed(peer, warnings),
        ),
    }
}

#[test]
fn charge_includes_retained_spare_capacity_and_only_one_business_result() {
    for count in [1, 128, 512, 2048] {
        let reply = mutation(count);
        let Answer::Success { result, .. } = &reply else {
            panic!("expected success")
        };
        let PeerDetails::Changed { peer, warnings } = result.details() else {
            panic!("expected change")
        };
        let view = peer.view();
        assert_eq!(view.allowed_ips.len(), count);
        let prefixes = view.allowed_ips.iter().map(|s| s.len()).sum::<usize>();
        let storage = if count > 1 {
            count - 1
        } else {
            view.allowed_ips.capacity() * size_of::<Box<str>>()
        };
        let expected = size_of::<PeerResult>()
            + "example".len()
            + "peer".len()
            + size_of_val(peer.as_ref())
            + "peer".len()
            + "sample".len()
            + 44
            + "127.0.0.1".len()
            + "example".len()
            + prefixes
            + storage
            + warnings.capacity() * size_of::<String>()
            + warnings[0].capacity();
        assert_eq!(reply.replay_bytes(), expected);
        eprintln!("TYPED_REPLAY prefixes={count} bytes={expected}");
    }
    assert_eq!(Answer::Lost.replay_bytes(), 0);
    assert_eq!(Answer::Refused(Failure::Busy).replay_bytes(), 0);
    eprintln!(
        "TYPED_REPLAY kick={} answer={}",
        complete(0).replay_bytes(),
        size_of::<Answer>()
    );
}

#[tokio::test]
async fn exact_fit_keeps_typed_details_and_a_one_byte_shortage_keeps_identity() {
    let cost = mutation(128).replay_bytes();
    for budget in [cost, cost - 1] {
        let bus = Arc::new(EventBus::new());
        let host = Registry::with_limits(
            &bus,
            Limits {
                replay_bytes: budget,
                ..RETENTION
            },
        );
        let answer = pending(&host, "sizing").await.finish(mutation(128));
        let weak = Arc::downgrade(&answer);
        drop(answer);
        let retained = budget == cost;
        assert_eq!(weak.upgrade().is_some(), retained);
        let snapshot = host.lookup(&id("sizing")).expect("protected identity");
        assert_eq!(snapshot.status(), Status::Succeeded);
        assert_eq!(matches!(snapshot, Snapshot::Full(_, Some(_))), retained);
        assert!(matches!(
            host.begin(id("sizing"), subject(), tag(&host, "same"))
                .await,
            Ok(Admission::Replay(_))
        ));
    }
}
