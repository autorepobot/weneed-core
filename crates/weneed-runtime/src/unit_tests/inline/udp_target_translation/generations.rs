// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The routing mode is changed only after the peer observes the previous
//! upload. Its reply remains outstanding until a newer mapping is active.
use super::*;

fn with_live_set(peer: &Receiver) -> (PreparedTunCore, Arc<weneed_routing_core::LiveRuleSet>) {
    use std::io::Write;
    let (file, mut handle) = (0..64)
        .find_map(|suffix| {
            let path = std::env::temp_dir().join(format!(
                "udp-selection-{}-{suffix}.json",
                std::process::id()
            ));
            match std::fs::File::create_new(&path) {
                Ok(file) => Some((path, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(error) => panic!("create private rule input: {error}"),
            }
        })
        .expect("isolated rule file");
    handle
        .write_all(br#"{"version":1,"rules":[{"domain":["unmatched.test"]}]}"#)
        .expect("local data");
    handle.sync_all().expect("finish local data");
    drop(handle);
    let mut cfg = configuration(peer, Translation::Original, 3);
    cfg["ruleSets"] = serde_json::json!([{
        "tag":"local-routes","type":"local",
        "settings":{"format":"weneedJson","path":file,"autoReload":true}
    }]);
    cfg["route"] = serde_json::json!({
        "rules":[{"when":{"ruleSet":["local-routes"]},"action":{
            "type":"route","outbound":"echo","overridePort":31103
        }}],"final":"echo"
    });
    let platform = if cfg!(windows) {
        TunHostPlatform::Windows
    } else {
        TunHostPlatform::Linux
    };
    let doc = parse_native_config_json_for_platform(&cfg.to_string(), None, platform)
        .expect("live rules");
    let rules = doc.routing().expect("routing").live_rule_sets();
    assert_eq!(rules.len(), 1);
    let network = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    );
    let prepared =
        PreparedTunCore::prepare(&doc, NoDns, FirstAddress, network, test_policy(), None)
            .expect("prepare");
    // Only mutate the private in-memory object. No watcher or device is started.
    std::fs::remove_file(file).expect("release input owned by this fixture");
    (prepared, Arc::clone(&rules[0]))
}

#[tokio::test]
async fn a_committed_rule_set_reclassifies_an_existing_server_destination() {
    use weneed_routing_core::{Condition, Destination, Host, Network};
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut peer = Receiver::new().await;
        let (prepared, rules) = with_live_set(&peer);
        let (pool, mut replies) = super::server::pool_for(&prepared, 3);
        let raw = SocketAddr::from(([192, 0, 2, 201], 3610));
        let logical = Destination::new(Network::Udp, Host::Ip(raw.ip()), raw.port());
        let mut pending = Vec::new();
        let mut endpoints = std::collections::HashSet::new();
        for (n, actual) in [(1u8, 3610u16), (2, 31103), (3, 3610)] {
            if n > 1 {
                let prior = rules.version();
                assert!(rules.commit(Arc::new(Condition::Constant(n == 2))) > prior);
            }
            let (status, (wire, from)) =
                tokio::join!(pool.send_confirmed(logical.clone(), vec![n]), peer.packet());
            assert!(!status.expect("selected route").blocked);
            assert_eq!(ip_header(&wire), SocketAddr::new(raw.ip(), actual));
            assert!(endpoints.insert(from));
            pending.push((wire, from));
        }
        for (wire, from) in pending.into_iter().rev() {
            assert_eq!(
                peer.replies.send_to(&wire, from).await.expect("late"),
                wire.len()
            );
            let packet = replies.recv().await.expect("original source");
            assert_eq!(packet.source, logical);
            assert_eq!(packet.payload, vec![wire[10]]);
        }
        pool.close().await;
        assert_eq!(prepared.bundle.resource_budgets.udp_sessions.occupied(), 0);
    })
    .await
    .expect("rule set update");
}

fn switched(peer: &Receiver) -> serde_json::Value {
    let mut cfg = configuration(peer, Translation::Original, 3);
    cfg["route"] = serde_json::json!({
        "modes":["first","second"],
        "defaultMode":"first",
        "rules":[
            {"when":{"mode":["first"]},"action":{"type":"route","outbound":"echo","overridePort":31100}},
            {"when":{"mode":["second"]},"action":{"type":"route","outbound":"echo","overridePort":31101}}
        ],
        "final":"echo"
    });
    cfg
}

#[tokio::test]
async fn mode_switch_and_return_do_not_reuse_a_draining_generation() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut peer = Receiver::new().await;
        let prepared = prepare(&switched(&peer));
        let (io, mut app) = MemoryPacketIo::pair(1500, 24).expect("memory link");
        let core = prepared
            .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
            .await
            .expect("core");
        let source = SocketAddr::from(([172, 19, 0, 2], 41131));
        let original = SocketAddr::from(([192, 0, 2, 33], 5012));
        let mut sent = Vec::new();
        for (byte, name, port, changed) in [
            (1, "first", 31100, false),
            (2, "second", 31101, true),
            (3, "second", 31101, false),
            (4, "first", 31100, true),
        ] {
            assert_eq!(core.select_route_mode(name).expect("switch").1, changed);
            upload(&mut app, source, original, &[byte]);
            let (wire, from) = peer.packet().await;
            assert_eq!(ip_header(&wire), SocketAddr::new(original.ip(), port));
            assert_eq!(wire[10], byte);
            sent.push((wire, from));
        }
        assert_eq!(peer.holders.len(), 3);
        assert_ne!(sent[0].1, sent[1].1);
        assert_eq!(sent[1].1, sent[2].1);
        assert_ne!(sent[0].1, sent[3].1);
        for (wire, from) in sent.into_iter().rev() {
            assert_eq!(
                peer.replies.send_to(&wire, from).await.expect("echo"),
                wire.len()
            );
            let seen = download(&mut app).await;
            assert_eq!(
                (seen.source, seen.destination, seen.payload),
                (original, source, vec![wire[10]])
            );
        }
        let stats = core.udp_snapshot();
        assert_eq!(
            (
                stats.tasks_started,
                stats.capacity_drops,
                stats.failed_sessions
            ),
            (3, 0, 0)
        );
        let report = core.stop().await.expect("join");
        assert!(report.cleanup_clean, "{report:?}");
    })
    .await
    .expect("mode switch delivery");
}

#[tokio::test]
async fn a_full_tunnel_keeps_the_original_and_accepts_an_unrelated_target() {
    for reversed in [false, true] {
        tokio::time::timeout(Duration::from_secs(45), async {
            let kind = Translation::Alias;
            let (raw, expected) = kind.endpoints();
            let mut peer = Receiver::new().await;
            let cfg = configuration(&peer, kind, 1);
            let prepared = prepare(&cfg);
            let budget = Arc::clone(&prepared.bundle.resource_budgets.udp_sessions);
            let (io, mut app) = MemoryPacketIo::pair(1500, 16).expect("memory");
            let core = prepared
                .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
                .await
                .expect("core");
            let source = SocketAddr::from(([172, 19, 0, 2], 41900));
            let first = usize::from(reversed);
            let another = SocketAddr::from(([192, 0, 2, 219], 6001));
            let mut client = None;
            for seq in 0..2u8 {
                upload(&mut app, source, raw[first], &[seq]);
                let (wire, from) = peer.packet().await;
                assert_eq!(ip_header(&wire), expected[first]);
                assert_eq!(*client.get_or_insert(from), from);
                upload(&mut app, source, raw[1 - first], b"x");
                upload(&mut app, source, another, b"z");
                let (extra, origin) = peer.packet().await;
                assert_eq!((origin, ip_header(&extra)), (from, another));
                assert_eq!(extra[10], b'z');
                for (packet, destination) in [(extra, another), (wire, raw[first])] {
                    assert_eq!(
                        peer.replies.send_to(&packet, from).await.expect("echo"),
                        packet.len()
                    );
                    let reply = download(&mut app).await;
                    assert_eq!(
                        (reply.source, reply.destination, reply.payload),
                        (destination, source, vec![packet[10]])
                    );
                }
            }
            let status = core.udp_snapshot();
            assert_eq!(
                (
                    status.capacity_drops,
                    status.tasks_started,
                    status.failed_sessions
                ),
                (2, 1, 0)
            );
            assert_eq!(peer.holders.len(), 1);
            assert_eq!(budget.occupied(), 1);
            let stopped = core.stop().await.expect("joined");
            assert!(stopped.cleanup_clean, "{stopped:?}");
            assert_eq!(budget.occupied(), 0);
        })
        .await
        .expect("unrelated target after rejected alias");
    }
}
