// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the real reload host. The in-memory adapter is stopped by the
//! fixture at the same handoff as a system adapter, without acquiring a device.

use std::time::Duration;

use super::{
    BOUND, CoreControl, FirstAddress, NativeNoDnsResolver, PreparedCorePlan, SocketAddr, exchange,
    platform, policy, prepare, reply, timeout, upload,
};
use crate::core_host_raw_native::RawCoreTestFault;
use crate::{CoreInstanceBuilder, CoreReloadError, CoreReloadHost, CoreReloadOptions};
use weneed_config_adapter::NativeLifecyclePlan;

fn listener() -> (PreparedCorePlan, SocketAddr, NativeLifecyclePlan) {
    let reservation = crate::test_ports::reserve_v4_tcp().expect("listener reservation");
    let address = reservation.local_addr().expect("local address");
    let spec = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0,"reloadDrainSecs":30}},
        "inbound":[{"tag":"local","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":address.port()},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"local-out","protocol":"direct"}],
        "route":{"final":"local-out"}
    });
    let plan =
        weneed_config_adapter::parse_native_config_json(&spec.to_string()).expect("listener plan");
    let lifecycle = plan.lifecycle();
    let prepared = CoreInstanceBuilder::new(
        plan,
        NativeNoDnsResolver,
        FirstAddress,
        platform(),
        policy()
            .with_session_record_capacity(16)
            .expect("bounded history"),
    )
    .prepare()
    .expect("prepare disjoint listener");
    drop(reservation);
    (prepared, address, lifecycle)
}

async fn closed(control: &CoreControl) {
    let mut scheduler = tokio::time::interval(Duration::from_millis(5));
    timeout(BOUND, async {
        while !control.status().terminal_report_available() {
            scheduler.tick().await;
        }
    })
    .await
    .unwrap_or_else(|error| panic!("drain {error}: {:?}", control.native_raw_socks_snapshot()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cohosted_reply_stays_protected_after_listener_retirement() {
    timeout(BOUND, async {
        let mixed = Box::pin(super::start(16)).await;
        let pending = upload(mixed.address, 11).await;
        let control = &mixed.control;
        let active = control.has_active_sessions();
        control.stop_accepting_listeners();
        let remaining = control.native_raw_socks_snapshot().expect("pending reply");
        assert_eq!(
            (remaining.active_sessions(), remaining.reports_completed),
            (1, 0)
        );
        assert!(!control.cancel_native_raw_session(1));
        control.retire_after_drain(None);
        let eligible = control.shared.retirement_due();
        let source = reply(pending).await;
        super::wait_counts(control, (1, 0), (0, 0)).await;
        let mut progress = tokio::time::interval(Duration::from_millis(5));
        while !control.shared.retirement_due() {
            progress.tick().await;
        }
        let stopped = Box::pin(mixed.finish()).await;
        let entry = stopped.take_native_raw_socks_session().expect("one reply");
        assert_eq!(entry.peer_addr, source);
        assert_eq!(entry.report.counters.downlink.committed_bytes, 11);
        assert_eq!(stopped.drain_native_raw_socks_sessions(), []);
        println!(
            "RETIRE active={active} pending_due={eligible} finished_due=true accepting={}",
            remaining.listener_alive
        );
        assert!(active && !eligible);
        assert!(
            !remaining.listener_alive,
            "the old listener still accepts new work"
        );
    })
    .await
    .expect("bounded co-hosted retirement");
}

#[test]
fn a_disjoint_reload_waits_for_the_prior_mixed_reply() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("in-memory adapter runtime");
    let (plan, mixed) = runtime.block_on(prepare(16, true));
    let (next, _, lifecycle) = listener();
    let mut host = CoreReloadHost::new(plan.start().expect("mixed owner"), lifecycle);
    let prior = host.active_control().expect("published mixed owner");
    let pending = runtime.block_on(async {
        timeout(BOUND, upload(mixed.address, 13))
            .await
            .expect("first request delivered")
    });
    let committed = host
        .reload_controlled(CoreReloadOptions::default(), false, || {
            Ok((next, lifecycle))
        })
        .expect("protected cutover");
    assert_eq!(committed.draining_generations, 1);
    assert_eq!(host.current_instance_generation(), 2);
    assert!(!prior.status().shutdown_requested());
    assert!(prior.listeners_released());
    let old = prior.native_raw_socks_snapshot().expect("old proxy");
    assert!(!old.listener_alive);
    assert_eq!((old.active_sessions(), old.reports_completed), (1, 0));
    let origin = runtime.block_on(async {
        let source = timeout(BOUND, reply(pending)).await.expect("late reply");
        super::wait_counts(&prior, (1, 0), (0, 0)).await;
        // This fixture owns the memory device outside the supervisor.
        let device = timeout(BOUND, mixed.packets.stop())
            .await
            .expect("device stop deadline")
            .expect("device exit");
        assert!(device.cleanup_clean);
        closed(&prior).await;
        source
    });
    let record = prior.take_native_raw_socks_session().expect("prior detail");
    assert_eq!(record.peer_addr, origin);
    assert_eq!(record.report.counters.uplink.committed_bytes, 13);
    assert_eq!(record.report.counters.downlink.committed_bytes, 11);
    assert_eq!(prior.drain_native_raw_socks_sessions(), []);
    assert_eq!(host.snapshot().draining_generations, 0);
    let (control, result) = host.shutdown_and_take_control();
    assert!(result.expect("shutdown").expect("active report").is_clean());
    let current = control.expect("current owner");
    assert_eq!(current.drain_native_raw_socks_sessions(), []);
    assert_eq!(
        current
            .native_raw_socks_snapshot()
            .expect("new proxy")
            .reports_completed,
        0
    );
}

#[test]
fn failed_publication_and_retired_owner_cannot_replace_current_history() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("in-memory adapter runtime");
    let (prepared, address, lifecycle) = listener();
    let mut host = CoreReloadHost::new(prepared.start().expect("old generation"), lifecycle);
    let installed = host.current_instance_generation();
    let old = host.active_control().expect("active");
    let original = host.current_config_gen();
    let pending = runtime.block_on(async {
        timeout(BOUND, upload(address, 3))
            .await
            .expect("old flow awaiting response")
    });
    assert_eq!(old.native_raw_socks_snapshot().expect("old flow").active, 1);
    let failed = host.reload_controlled(CoreReloadOptions::default(), false, || {
        let (next, _, lifecycle) = listener();
        Ok((
            next.with_native_raw_test_fault(RawCoreTestFault::AfterListeners),
            lifecycle,
        ))
    });
    assert!(
        matches!(failed, Err(CoreReloadError::Start(_))),
        "{failed:?}"
    );
    assert_eq!(host.current_config_gen(), original);
    assert_eq!(host.current_instance_generation(), installed);
    assert_eq!(
        host.active_control()
            .expect("still serving")
            .native_raw_socks_snapshot()
            .expect("original listener")
            .active,
        1
    );

    let (plan, mixed) = runtime.block_on(prepare(16, true));
    let next = host
        .reload_controlled(CoreReloadOptions::default(), false, || {
            Ok((plan, lifecycle))
        })
        .expect("co-hosted successor");
    assert_eq!(next.config_gen, original + 1);
    assert_eq!(host.current_instance_generation(), installed + 1);
    assert_eq!(next.draining_generations, 1);
    let current = host.active_control().expect("published successor");
    assert!(current.tun_session_snapshot().is_some());
    assert!(old.tun_session_snapshot().is_none());
    let fresh = runtime.block_on(async {
        timeout(BOUND, exchange(&mixed, 7, 0))
            .await
            .expect("successor response")
    });
    assert_eq!(
        old.native_raw_socks_snapshot()
            .expect("old pending")
            .reports_completed,
        0
    );
    let previous = runtime.block_on(async {
        let peer = timeout(BOUND, reply(pending))
            .await
            .expect("late successful reply");
        closed(&old).await;
        peer
    });
    let old_report = old.wait().expect("retired report");
    assert_eq!(
        old_report
            .native_raw_socks()
            .expect("retired listener")
            .snapshot
            .reports_completed,
        1
    );
    let prior = old.take_native_raw_socks_session().expect("retired detail");
    assert_eq!(prior.peer_addr, previous);
    assert_eq!(prior.report.counters.uplink.committed_bytes, 3);
    assert!(old.take_native_raw_socks_session().is_none());
    let status = host.snapshot();
    assert_eq!(
        (status.config_gen, status.draining_generations),
        (original + 1, 0)
    );
    assert_eq!(
        current
            .native_raw_socks_snapshot()
            .expect("successor")
            .reports_completed,
        1
    );
    let packets = runtime
        .block_on(mixed.packets.stop())
        .expect("join packet actor");
    assert!(packets.cleanup_clean, "{packets:?}");
    let (stopped, report) = host.shutdown_and_take_control();
    let report = report.expect("shutdown").expect("active report");
    assert!(report.is_clean(), "{report:?}");
    let details = stopped.expect("control").drain_native_raw_socks_sessions();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0].peer_addr, fresh);
    assert_eq!(details[0].report.counters.uplink.committed_bytes, 7);
    assert!(current.take_native_raw_socks_session().is_none());
    assert_eq!(
        report
            .native_raw_socks()
            .expect("last result")
            .snapshot
            .reports_completed,
        1
    );
}
