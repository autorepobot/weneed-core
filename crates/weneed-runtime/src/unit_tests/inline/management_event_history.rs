// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use weneed_config_adapter::{NativeLifecyclePlan, parse_native_config_json};

use super::prepare;
use crate::{
    CorePrepareError, CoreReloadError, CoreReloadHost, CoreReloadOptions, EventBus, EventDelivery,
    PlatformNetwork, PreparedCorePlan,
};

fn plan(count: u16) -> (PreparedCorePlan, NativeLifecyclePlan) {
    let parsed = parse_native_config_json(&format!(
        r#"{{
        "general": {{
            "schema": {{"major": 1, "minor": 0}},
            "lifecycle": {{"shutdownDrainSecs": 0, "reloadDrainSecs": 0}},
            "limits": {{"maxManagementEvents": {count}}},
            "api": {{
                "enabled": true, "readOnly": true,
                "listen": {{"address":"127.0.0.1","port":15304}}
            }}
        }}
    }}"#
    ))
    .expect("management-only plan");
    let lifecycle = parsed.lifecycle();
    let mut prepared = prepare(parsed, PlatformNetwork::default()).expect("prepare control plane");
    assert_eq!(prepared.api_addrs.len(), 1);
    // Exercise host startup, staging and publication without opening any listener.
    prepared.api_addrs = Box::default();
    prepared.api_server = None;
    prepared.bind_inventory = crate::core_host::ReloadBindInventory::default();
    (prepared, lifecycle)
}

fn seed(bus: &EventBus, count: u32) {
    for index in 0..count {
        bus.publish("hint", format!(r#"{{"index":{index}}}"#));
    }
}

fn active(count: u16) -> (CoreReloadHost, Arc<EventBus>) {
    let (prepared, lifecycle) = plan(count);
    let instance = prepared.start().expect("start control plane");
    let bus = instance.control().event_bus();
    (CoreReloadHost::new(instance, lifecycle), bus)
}

fn finish(host: CoreReloadHost) {
    let (_, result) = host.shutdown_and_take_control();
    let report = result.expect("shutdown").expect("active instance");
    assert!(report.cleanup_confirmed(), "{report:?}");
}

#[test]
fn raw_and_management_only_hosts_have_independent_histories() {
    let raw = parse_native_config_json(r#"{
        "general":{"schema":{"major":1,"minor":0},"limits":{"maxManagementEvents":3}},
        "inbound":[{"protocol":"socks","tag":"proxy","listen":{"address":"127.0.0.1","port":15151}}],
        "outbound":[{"protocol":"direct","tag":"exit"}],
        "route":{"final":"exit"}
    }"#).expect("raw host configuration");
    let native = prepare(raw, PlatformNetwork::default()).expect("prepare raw host");
    let api = plan(5).0;
    let a = native.control().event_bus();
    let b = api.control().event_bus();
    assert!(!Arc::ptr_eq(&a, &b));
    seed(&a, 9);
    seed(&b, 9);
    assert_eq!(a.replay_position(), (9, 7));
    assert_eq!(b.replay_position(), (9, 5));
}

#[test]
fn unsuccessful_reload_never_publishes_a_smaller_history() {
    let (mut host, bus) = active(5);
    seed(&bus, 5);
    let generation = host.current_config_gen();
    let failed = host.reload_with(CoreReloadOptions::default(), || {
        let pending = plan(1).0;
        assert!(Arc::ptr_eq(&pending.control().event_bus(), &bus));
        assert_eq!(bus.replay_position(), (5, 1));
        Err(CorePrepareError::NoInbounds)
    });
    assert!(matches!(
        failed,
        Err(CoreReloadError::Prepare(CorePrepareError::NoInbounds))
    ));
    let failed = host.reload_with(CoreReloadOptions::default(), || {
        let candidate = plan(1);
        candidate.0.control().request_shutdown();
        Ok(candidate)
    });
    assert!(
        matches!(failed, Err(CoreReloadError::Start(_))),
        "{failed:?}"
    );
    assert_eq!(host.current_config_gen(), generation);
    assert_eq!(bus.replay_position(), (5, 1));
    seed(&bus, 1);
    assert_eq!(bus.replay_position(), (6, 2));
    finish(host);
}

// Only the inventory marks an exclusive binding. No actual system
// interface or socket is created by the startup or the recovery path.
fn exclusive(count: u16) -> (PreparedCorePlan, NativeLifecyclePlan) {
    let (mut prepared, lifecycle) = plan(count);
    prepared.bind_inventory.has_tun = true;
    (prepared, lifecycle)
}

#[test]
fn rebuilding_after_an_exclusive_cutover_failure_preserves_all_prior_events() {
    let (mut initial, lifecycle) = exclusive(5);
    initial.recovery = Some(Arc::new(|| Some(exclusive(5).0)));
    let instance = initial.start().expect("initial instance");
    let bus = instance.control().event_bus();
    let mut host = CoreReloadHost::new(instance, lifecycle);
    let generation = host.current_config_gen();
    seed(&bus, 5);
    let mut parked = bus.subscribe(Some((Some(bus.boot_id()), 0)));
    let attempt = || {
        let candidate = exclusive(1);
        candidate.0.control().request_shutdown();
        Ok(candidate)
    };
    assert!(matches!(
        host.reload_with(CoreReloadOptions::default(), attempt),
        Err(CoreReloadError::Blocked(
            crate::CoreReloadBlock::InterruptionRequired(crate::CoreReloadResource::Tun)
        ))
    ));
    assert_eq!(host.current_config_gen(), generation);
    assert_eq!(bus.replay_position(), (5, 1));
    let rejected = host.reload_controlled(CoreReloadOptions::default(), true, attempt);
    assert!(
        matches!(rejected, Err(CoreReloadError::Start(_))),
        "{rejected:?}"
    );
    let status = host.snapshot();
    assert_eq!(
        status.last_recovery,
        Some(crate::CoreReloadRecovery::Rebuilt)
    );
    assert_eq!(status.config_gen, generation);
    assert!(Arc::ptr_eq(
        &host.active_control().expect("restored").event_bus(),
        &bus
    ));
    assert_eq!(bus.replay_position(), (5, 1));
    for seq in 1..=5 {
        assert!(matches!(parked.try_next(), Some(EventDelivery::Event(r)) if r.seq == seq));
    }
    assert_eq!(parked.try_next(), None);
    seed(&bus, 1);
    assert_eq!(bus.replay_position(), (6, 2));
    finish(host);
}

#[test]
fn successful_publication_resizes_the_same_stream_before_its_reload_event() {
    let (mut host, bus) = active(5);
    let mut slow = bus.subscribe(None);
    seed(&bus, 5);
    let before = host.current_config_gen();
    let committed = host
        .reload_with(CoreReloadOptions::default(), || {
            let candidate = plan(2);
            assert_eq!(bus.replay_position(), (5, 1));
            Ok(candidate)
        })
        .expect("shrink history");
    assert_eq!(committed.config_gen, before + 1);
    assert!(Arc::ptr_eq(
        &host.active_control().expect("new instance").event_bus(),
        &bus
    ));
    assert_eq!(bus.replay_position(), (6, 5));
    assert_eq!(
        slow.try_next(),
        Some(EventDelivery::Gap {
            reason: "slowConsumer",
            dropped_count: 4,
            from_seq: 1,
            next_seq: 5
        })
    );
    assert!(matches!(slow.try_next(), Some(EventDelivery::Event(r)) if r.seq == 5));
    assert!(
        matches!(slow.try_next(), Some(EventDelivery::Event(r)) if r.seq == 6 && r.kind == "reload")
    );
    host.reload_with(CoreReloadOptions::default(), || Ok(plan(0)))
        .expect("restore default");
    assert_eq!(bus.replay_position(), (7, 5));
    seed(&bus, 512);
    assert_eq!(bus.replay_position(), (519, 8));
    finish(host);
}
