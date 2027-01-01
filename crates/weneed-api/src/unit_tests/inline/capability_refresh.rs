// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Publication, retirement and event replay use the real listener handoff.
use super::{AUTH, BOUND, Reload, query};
use crate::api_runtime::{
    ApiControlBridge, PreparedApiServer, enter_api_handoff,
    tests::{start_prepared_on_free_port, test_state},
};
use crate::event_bus::{EventBus, EventDelivery};
use crate::stats_runtime::StatsCollector;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::timeout;
use weneed_config_adapter::load_core_config_json;
use weneed_reality_server_flight::CancellationToken;

#[path = "capability_retirement.rs"]
mod retirement;

fn prepare(
    address: SocketAddr,
    bridge: &Arc<ApiControlBridge>,
    read_only: bool,
) -> PreparedApiServer {
    let config = json!({"general":{
        "schema":{"major":1,"minor":0},
        "api":{"enabled":true,"readOnly":read_only,"protocols":["weneedHttp","grpc"],
            "secret":AUTH,"listen":{"address":address.ip(),"port":address.port()}}
    }});
    let plan = load_core_config_json(&config.to_string()).expect("local management");
    PreparedApiServer::prepare(&plan, Arc::clone(bridge)).expect("prepare")
}

fn tracked() -> Arc<StatsCollector> {
    let config = json!({"general":{
        "schema":{"major":1,"minor":0},"stats":{"enabled":true,"connections":true},
        "api":{"enabled":true,"readOnly":true,"listen":{"address":"127.0.0.1","port":19123}}
    }});
    let plan = load_core_config_json(&config.to_string()).expect("tracking policy");
    Arc::new(StatsCollector::from_plan(plan.stats()))
}

fn assert_view(doc: &Value, operation: &str, available: &str, permitted: &str) {
    let row = doc["operations"]
        .as_array()
        .expect("operations")
        .iter()
        .find(|row| row["name"] == operation)
        .expect("visible operation");
    assert_eq!(row["supported"], "yes", "{operation}");
    assert_eq!(row["available"], available, "{operation}");
    assert_eq!(row["permitted"], permitted, "{operation}");
}

fn hint(event: EventDelivery, seq: u64) {
    let EventDelivery::Event(record) = event else {
        panic!("missing capability event")
    };
    assert_eq!(record.kind, "capabilitiesChanged");
    assert_eq!(record.seq, seq);
    assert_eq!(&*record.data_json, "{}");
}

#[tokio::test]
async fn handoff_reports_one_final_view_and_silences_the_retired_owner() {
    let template = test_state(false, Some(AUTH), &[]);
    let bus = Arc::clone(&template.bridge.event_bus);
    let old = Arc::clone(&template.bridge);
    let (address, owner) = start_prepared_on_free_port(|addr| prepare(addr, &old, false));
    let mut events = bus.subscribe(None);
    let initial = bus.current_seq();
    let mut handles = old.handles();
    handles.stats = tracked();
    let next = ApiControlBridge::new(Arc::clone(&bus), handles);
    next.set_reload_callback(Arc::new(Reload));
    assert_eq!(bus.current_seq(), initial);
    let old_token = owner
        .authority_snapshot()
        .expect("published")
        .auth_revoke
        .clone();
    let transfer = enter_api_handoff(Some(&owner.handoff_handle()));
    let replacement = prepare(address, &next, true)
        .start(CancellationToken::new())
        .expect("stage");
    let before = timeout(BOUND, query(address))
        .await
        .expect("original listener");
    assert_view(&before, "reload", "no", "yes");
    assert_view(&before, "closeConnection", "no", "yes");
    assert!(!old_token.is_cancelled());
    let (retired, ()) = transfer.commit_with(|| {
        assert!(old_token.is_cancelled());
        old.update_handles(next.handles());
        assert_eq!(
            bus.current_seq(),
            initial,
            "host committed before the listeners"
        );
    });
    drop(retired);
    hint(events.try_next().expect("publication"), initial + 1);
    assert!(events.try_next().is_none());
    let after = timeout(BOUND, query(address)).await.expect("new listener");
    assert_view(&after, "reload", "yes", "no");
    assert_view(&after, "closeConnection", "yes", "no");
    old.set_reload_callback(Arc::new(Reload));
    assert_eq!(bus.current_seq(), initial + 1, "retired bridge");
    assert!(owner.shutdown());
    let mut changed = next.handles();
    changed.stats = Arc::new(StatsCollector::disabled());
    next.update_handles(changed.clone());
    hint(events.try_next().expect("live change"), initial + 2);
    next.update_handles(changed);
    assert!(events.try_next().is_none());
    let current = timeout(BOUND, query(address)).await.expect("live view");
    assert_view(&current, "closeConnection", "no", "no");
    assert!(replacement.shutdown());
    let mut changed = next.handles();
    changed.stats = tracked();
    next.update_handles(changed);
    assert_eq!(bus.current_seq(), initial + 2, "stopped listener");
}

#[tokio::test]
async fn discarding_unpublished_authority_keeps_its_predecessor_active() {
    let state = test_state(true, Some(AUTH), &[]);
    let bus = &state.bridge.event_bus;
    let (address, owner) = start_prepared_on_free_port(|addr| prepare(addr, &state.bridge, true));
    let first = bus.current_seq();
    let next = ApiControlBridge::new(Arc::clone(bus), state.bridge.handles());
    let transfer = enter_api_handoff(Some(&owner.handoff_handle()));
    let candidate = prepare(address, &next, false)
        .start(CancellationToken::new())
        .expect("stage");
    next.set_reload_callback(Arc::new(Reload));
    transfer.discard();
    assert!(candidate.shutdown());
    drop(transfer);
    assert_eq!(bus.current_seq(), first);
    let before = timeout(BOUND, query(address)).await.expect("old authority");
    assert_view(&before, "reload", "no", "no");
    state.bridge.set_reload_callback(Arc::new(Reload));
    assert_eq!(bus.current_seq(), first + 1);
    let after = timeout(BOUND, query(address))
        .await
        .expect("callback attached");
    assert_view(&after, "reload", "yes", "no");
    assert!(owner.shutdown());
}

#[test]
fn reconnect_respects_the_authority_floor_and_a_lost_hint_requires_a_fresh_view() {
    let bus = Arc::new(EventBus::with_capacity(2));
    let template = test_state(true, Some(AUTH), &[]);
    let bridge = ApiControlBridge::new(Arc::clone(&bus), template.bridge.handles());
    let (address, owner) = start_prepared_on_free_port(|addr| prepare(addr, &bridge, true));
    let first = bus.current_seq();
    bridge.set_reload_callback(Arc::new(Reload));
    let mut replay = bus.subscribe(Some((Some(bus.boot_id()), first)));
    hint(replay.try_next().expect("replayed update"), first + 1);
    let next = ApiControlBridge::new(Arc::clone(&bus), bridge.handles());
    let transfer = enter_api_handoff(Some(&owner.handoff_handle()));
    let candidate = prepare(address, &next, false)
        .start(CancellationToken::new())
        .expect("stage");
    drop(transfer.commit());
    let mut obsolete = bus.subscribe(Some((Some(bus.boot_id()), first)));
    assert!(matches!(
        obsolete.try_next(),
        Some(EventDelivery::Gap {
            reason: "authChanged",
            ..
        })
    ));
    assert!(obsolete.try_next().is_none());
    let cursor = bus.current_seq();
    for active in [true, false, true] {
        let mut handles = next.handles();
        handles.stats = if active {
            tracked()
        } else {
            Arc::new(StatsCollector::disabled())
        };
        next.update_handles(handles);
    }
    let mut late = bus.subscribe(Some((Some(bus.boot_id()), cursor)));
    assert!(matches!(
        late.try_next(),
        Some(EventDelivery::Gap {
            reason: "evicted",
            ..
        })
    ));
    assert!(owner.shutdown());
    assert!(candidate.shutdown());
}
