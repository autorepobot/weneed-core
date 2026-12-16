// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, OnceLock};

use serde_json::json;
use weneed_config_adapter::parse_native_config_json;

use super::{PlatformNetwork, PreparedDetour, UUID, prepare_detours_map, stream_config};
use crate::dial_detour::DetourHub;
use crate::rule_set_fetcher::DetourTransportOwners;
use crate::rule_set_manager::prepare_dns_detours_from_outbounds;

fn live_hub(detour: &PreparedDetour) -> Arc<DetourHub> {
    let PreparedDetour::Proxy {
        _owners: owners, ..
    } = detour
    else {
        panic!("expected a proxy leaf");
    };
    let DetourTransportOwners {
        _detour_hub: Some(hub),
        _detour_backend: Some(backend),
        ..
    } = owners.as_ref()
    else {
        panic!("a returned proxy must keep its backend and local hub alive");
    };
    assert!(Arc::ptr_eq(
        &hub.upgrade().expect("hub bound to the local backend"),
        backend,
    ));
    Arc::clone(hub)
}

#[tokio::test]
async fn detour_backends_retire_after_the_last_consumer_and_failed_prepare() {
    let plan = stream_config(true);
    let network = PlatformNetwork::default();
    let slot = Arc::new(OnceLock::new());
    for name in ["vless", "wireguard"] {
        let index = plan
            .outbounds()
            .iter()
            .position(|node| node.tag() == name)
            .expect("proxy");
        for _ in 0..2 {
            let map = prepare_detours_map(
                &plan,
                [index],
                &network,
                None,
                Some(&slot),
                &Arc::new(OnceLock::new()),
            )
            .expect("prepare fresh detour generation");
            let root = map.get(&index).expect("requested root");
            let hub = live_hub(root);
            let PreparedDetour::Proxy {
                endpoint,
                _owners: owners,
                ..
            } = root.as_ref()
            else {
                panic!("missing proxy for {name}");
            };
            let weak = Arc::downgrade(endpoint);
            let runtime = endpoint.wireguard_runtime().map(Arc::downgrade);
            let in_flight = Arc::clone(owners);
            drop(map);
            assert!(
                hub.upgrade().is_some(),
                "in-flight {name} lost nested dial support"
            );
            drop(in_flight);
            assert!(hub.upgrade().is_none(), "{name} backend retained itself");
            assert!(weak.upgrade().is_none(), "{name} endpoint still cached");
            assert!(
                runtime.is_none_or(|rt| rt.upgrade().is_none()),
                "peer still retained"
            );
            assert_eq!(Arc::strong_count(&slot), 1);
        }
        assert!(
            prepare_detours_map(
                &plan,
                [index, usize::MAX],
                &network,
                None,
                Some(&slot),
                &Arc::new(OnceLock::new()),
            )
            .is_err()
        );
        assert_eq!(Arc::strong_count(&slot), 1, "{name} partial prepare leaked");
    }
}

#[tokio::test]
async fn detour_groups_release_cached_leaves_in_both_resolution_modes() {
    let doc = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{
            "address":"127.0.0.1","port":crate::test_ports::free_v4_tcp_port()}}],
        "outbound":[
            {"tag":"proxy","protocol":"vless","settings":{"uuid":UUID},
                "server":{"address":"127.0.0.1","port":crate::test_ports::free_v4_tcp_port()}},
            {"tag":"pool","group":"selector","settings":{"members":["proxy"]}}
        ],
        "route":{"final":"pool"}
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("detour group plan");
    let network = PlatformNetwork::default();
    let slot = Arc::new(OnceLock::new());
    for full in [true, false] {
        let map = if full {
            prepare_detours_map(
                &plan,
                [1],
                &network,
                None,
                Some(&slot),
                &Arc::new(OnceLock::new()),
            )
        } else {
            prepare_dns_detours_from_outbounds(plan.outbounds(), [1], &network, Some(&slot))
        }
        .expect("prepare group detour");
        let (PreparedDetour::Group { leaves, .. } | PreparedDetour::StaticGroup { leaves, .. }) =
            map.get(&1).expect("group").as_ref()
        else {
            panic!("expected group route");
        };
        let hub = live_hub(leaves.get(&0).expect("group member"));
        drop(map);
        assert!(hub.upgrade().is_none(), "group retained its backend");
        assert_eq!(
            Arc::strong_count(&slot),
            1,
            "group retained its resolver slot"
        );
    }
}
