// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use weneed_routing_core::{RouteTime, TimeWindowRule};

fn zone() -> CompiledTimeZone {
    CompiledTimeZone::from_posix("CST-8").expect("local test zone")
}

#[test]
fn setup_is_gated_and_each_config_gets_a_separate_slot() {
    let compile = |timezone: Option<&str>| {
        let mut window = serde_json::json!({"start":"09:00","end":"10:00"});
        if let Some(id) = timezone {
            window["timezone"] = serde_json::json!(id);
        }
        let config = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"socket","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"udpRelay":false}}],
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "route":{"rules":[{"when":{"not":{"timeWindow":[window]}},"action":{"type":"reject"}}],"final":"direct"}
        });
        let plan = weneed_config_adapter::parse_native_config_json(&config.to_string())
            .expect("time window plan");
        PreparedLocalTime::prepare(&plan)
    };
    assert!(compile(Some("America/Vancouver")).is_none());
    assert!(compile(Some("+08:00")).is_none());
    let implicit = compile(None).expect("default local");
    let explicit = compile(Some("local")).expect("explicit local");
    assert!(!Arc::ptr_eq(&implicit.slot, &explicit.slot));
}

#[test]
fn unsuccessful_refresh_retains_the_last_success_without_extending_its_normal_ttl() {
    let slot = Arc::new(LocalTimeZone::default());
    let failed = PreparedLocalTime::sample(slot.clone(), Err("not ready".into()));
    assert!(failed.slot.snapshot().is_none());
    let good = PreparedLocalTime::sample(slot.clone(), Ok(zone()));
    let first = slot.snapshot().expect("published success");
    let after = PreparedLocalTime::sample(slot.clone(), Err("offline".into()));
    assert!(after.failure.is_some());
    assert!(Arc::ptr_eq(
        &first,
        &after.slot.snapshot().expect("still available")
    ));
    assert!(good.failure.is_none());
    let recovered = PreparedLocalTime::sample(slot, CompiledTimeZone::from_posix("UTC0"));
    assert_eq!(
        recovered
            .slot
            .snapshot()
            .expect("recovered")
            .offset_secs_at(0),
        Some(0)
    );
}

#[test]
fn readers_share_a_single_probe_and_cancellation_discards_its_late_result() {
    let slot = Arc::new(LocalTimeZone::default());
    let mut prepared = PreparedLocalTime::sample(slot.clone(), Ok(zone()));
    prepared.refresh_at = Instant::now();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let (started, ready) = mpsc::sync_channel(1);
    let (release, gate) = mpsc::sync_channel(1);
    let parent = CancellationToken::new();
    let worker = prepared
        .spawn(parent.clone(), None, move || {
            counted.fetch_add(1, Ordering::Relaxed);
            started.send(()).expect("announce probe");
            gate.recv_timeout(Duration::from_secs(30))
                .expect("release in-flight probe");
            CompiledTimeZone::from_posix("UTC0")
        })
        .expect("spawn local time worker");
    ready
        .recv_timeout(Duration::from_secs(30))
        .expect("probe ready");
    let window = TimeWindowRule::parse(None, "09:00", "10:00", None).expect("window");
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let clock = RouteTime::new(3_600_000, slot.snapshot().as_deref());
                assert_eq!(window.matches_at(clock), Some(true));
            });
        }
    });
    parent.cancel();
    release.send(()).expect("resume after cancellation");
    worker.finish().expect("join in-flight refresh");
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        slot.snapshot().expect("prior zone").offset_secs_at(0),
        Some(28_800)
    );
}

#[test]
fn rollback_and_idle_shutdown_join_the_refresh_owner() {
    let prepared = PreparedLocalTime::sample(Arc::default(), Ok(zone()));
    let lifetime = Arc::new(AtomicUsize::new(0));
    let weak = Arc::downgrade(&lifetime);
    let worker = prepared
        .spawn(CancellationToken::new(), None, move || {
            lifetime.fetch_add(1, Ordering::Relaxed);
            Ok(zone())
        })
        .expect("worker ready");
    assert!(weak.upgrade().is_some());
    drop(worker);
    assert!(weak.upgrade().is_none());
}
