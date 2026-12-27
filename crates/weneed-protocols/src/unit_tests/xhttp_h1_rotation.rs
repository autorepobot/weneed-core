// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn entries(mode: &str, connections: u32, requests: u32, uses: u32) -> Entries {
    let spec = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"app","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"node","protocol":"vless","server":{"address":"127.0.0.1","port":443},
            "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},"security":{"type":"none"},
            "transport":{"type":"xhttp","settings":{"httpVersion":"h1","mode":mode,
                "xmux":{"maxEntries":1,"maxConnectionsPerEntry":connections,"maxRequests":requests,
                    "maxReuseTimes":uses,"maxReusableSecs":0}}}}],
        "route":{"final":"node"}
    });
    let config = weneed_config_adapter::parse_native_config_json(&spec.to_string()).expect("plan");
    let stream = config.outbounds()[0].stream().expect("stream");
    super::super::prepare_pool(stream.xhttp().expect("XHTTP")).expect("entries")
}

#[test]
fn a_retiring_flow_keeps_its_physical_capacity_without_blocking_the_next_window() {
    for (mode, legs) in [("stream-one", 1), ("stream-up", 2)] {
        for (requests, uses) in [(legs, 0), (0, 1), (legs, 1)] {
            let pool = entries(mode, legs * 2, requests, uses);
            let mut old = pool.reserve(legs).expect("initial reservation");
            for _ in 0..legs {
                assert!(pool.reserve(legs).is_err(), "uncommitted reservations cannot create a window");
                old.submit();
            }
            for _ in 0..8 {
                let mut next = pool.reserve(legs).expect("replacement reservation");
                assert!(Arc::ptr_eq(&old.entry, &next.entry));
                assert_eq!(locked(&pool.items).len(), 1);
                for _ in 0..legs {
                    next.submit();
                }
                assert!(pool.reserve(legs).is_err(), "old flow still owns its sockets");
                drop(next);
                assert_eq!(locked(&old.entry).connections, legs);
            }
            drop(old);
            assert!(pool.reserve(legs).is_ok());
        }
    }
}

#[test]
fn abandoning_a_partial_pair_refunds_only_the_unsubmitted_leg() {
    let pool = entries("stream-up", 6, 3, 2);
    let mut first = pool.reserve(2).expect("first");
    let entry = Arc::clone(&first.entry);
    first.submit();
    drop(first);
    assert!(locked(&entry).window.accepts(Instant::now(), 2));
    assert!(!locked(&entry).window.accepts(Instant::now(), 3));
    let second = pool.reserve(2).expect("refunded leg");
    assert!(Arc::ptr_eq(&entry, &second.entry));
    drop(second);
    assert!(locked(&entry).window.accepts(Instant::now(), 2));
}
