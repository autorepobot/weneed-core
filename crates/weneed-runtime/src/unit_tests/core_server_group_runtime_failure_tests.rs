// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of `core_server_cancellation_tests.rs`. This drives
//! the actual Core supervisor and two original service OS workers; it contains
//! no alternate supervision/reaping algorithm and creates no network listener.
use super::*;
use crate::VlessServerCoreReport;

const NATURAL_EXIT_BOUND: Duration = Duration::from_millis(750);

#[allow(
    clippy::too_many_lines,
    reason = "Keep the natural completion observation separate from the mandatory fallback cleanup and final joined reports"
)]
fn unexpected_child_exit(error_return: bool) {
    let shared = starting_shared();
    let (release, released) = mpsc::sync_channel(1);
    let (child_returned, child_return_seen) = mpsc::sync_channel(1);
    let (sibling_ready, sibling_started) = mpsc::sync_channel(1);
    let (sibling_stopped, sibling_stop_seen) = mpsc::sync_channel(1);
    let child = VlessServerCoreService::spawn_for_test(&shared.cancellation, move |stop| {
        released.recv_timeout(BOUND).unwrap();
        assert!(
            !stop.is_cancelled(),
            "no public or internal stop authorized this child return"
        );
        child_returned.send(()).unwrap();
        if error_return {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "controlled unrequested group child failure",
            ))
        } else {
            Ok(())
        }
    })
    .unwrap();
    let sibling = VlessServerCoreService::spawn_for_test(&shared.cancellation, move |stop| {
        sibling_ready.send(()).unwrap();
        while !stop.is_cancelled() {
            thread::sleep(Duration::from_millis(1));
        }
        sibling_stopped.send(()).unwrap();
        Ok(())
    })
    .unwrap();
    let sibling_stop = sibling.cancellation();
    sibling_started.recv_timeout(BOUND).unwrap();
    assert!(!sibling_stop.is_cancelled());
    let group = VlessServerCoreService::group_for_test(vec![(0, child), (1, sibling)]);
    shared.install_server_cancellation(&group.cancellation());
    // Register the same indexed requested flags as normal group startup. An
    // empty observer list is truthful: spawn_for_test owns sync OS workers.
    shared.install_native_vless_server_observer(group.observers(), group.inbound_cancellations());
    let owned = owned_server(&shared, group);
    shared.publish_running();
    let task_shared = Arc::clone(&shared);
    let (finished, completion) = mpsc::sync_channel(1);
    let supervisor = thread::spawn(move || {
        run_supervisor_contained(&task_shared, owned);
        finished.send(()).unwrap();
    });
    release.send(()).unwrap();
    child_return_seen.recv_timeout(BOUND).unwrap();

    let natural_completion = completion.recv_timeout(NATURAL_EXIT_BOUND);
    let natural = natural_completion.is_ok();
    let state_before_cleanup = shared.status().state();
    let public_shutdown_before_cleanup = shared.status().shutdown_requested();
    let core_cancelled_before_cleanup = shared.cancellation.is_cancelled();
    let sibling_still_waiting_before_cleanup = !sibling_stop.is_cancelled();
    eprintln!(
        "VLESS_GROUP_UNREQUESTED_EXIT_BOUNDARY error_return={error_return} observation_bound_ms={} natural_completion={natural_completion:?} state={state_before_cleanup:?} public_shutdown={public_shutdown_before_cleanup} core_cancelled={core_cancelled_before_cleanup} sibling_still_waiting={sibling_still_waiting_before_cleanup}",
        NATURAL_EXIT_BOUND.as_millis()
    );

    // The original implementation remains Running here. An explicit Core
    // shutdown is cleanup only and must never count as natural supervision.
    if !natural {
        shared.request_shutdown();
        completion
            .recv_timeout(BOUND)
            .expect("Core supervisor did not finish after explicit cleanup shutdown");
    }
    supervisor
        .join()
        .expect("contained Core supervisor OS thread panicked");
    sibling_stop_seen
        .recv_timeout(BOUND)
        .expect("the original sibling worker was not stopped/joined");
    let report = lock_recover(&shared.state)
        .report
        .clone()
        .expect("terminal Core report missing after supervisor join");
    let Some(VlessServerCoreReport::Group(children)) = report.native_vless_server() else {
        panic!("actual indexed child reports missing: {report:?}");
    };
    eprintln!(
        "VLESS_GROUP_UNREQUESTED_EXIT_RECLAIM error_return={error_return} natural={natural} terminal={:?} runtime_failure={:?} cleanup_failures={:?} child_reports={children:?} supervisor_joined=true sibling_worker_stopped=true",
        report.terminal_state(),
        report.runtime_failure(),
        report.cleanup_failures()
    );

    // Both controlled versions must retain the original error/Ok child report
    // and the normally cancelled sibling report after all original joins.
    assert_eq!(children.len(), 2);
    assert_eq!(
        (children[0].inbound_index, children[1].inbound_index),
        (0, 1)
    );
    assert_eq!(children[0].failed, error_return);
    assert!(!children[1].failed);
    assert!(children.iter().all(|child| matches!(
        child.report.as_deref(),
        Some(VlessServerCoreReport::Plain(_))
    )));
    assert!(!report.shutdown_bound_exceeded());
    assert_eq!(report.terminal_state(), CoreLifecycleState::Stopped);
    assert!(
        natural,
        "unrequested child exit was silently reaped while another original child remained active: error_return={error_return}, state_before_cleanup={state_before_cleanup:?}, sibling_still_waiting={sibling_still_waiting_before_cleanup}, public_shutdown_before_cleanup={public_shutdown_before_cleanup}, final_runtime_failure={:?}",
        report.runtime_failure()
    );
    assert_eq!(
        report.runtime_failure(),
        Some(CoreRuntimeFailure::NativeVlessServerExited)
    );
    assert!(!public_shutdown_before_cleanup);
    assert!(!core_cancelled_before_cleanup);
    if error_return {
        assert!(
            report
                .cleanup_failures()
                .iter()
                .any(|failure| matches!(failure, CoreCleanupFailure::NativeVlessServerCleanup))
        );
    } else {
        assert!(report.cleanup_failures().is_empty(), "{report:?}");
    }
}

#[test]
fn group_unrequested_child_error_reaches_core_supervisor_while_sibling_runs() {
    unexpected_child_exit(true);
}

#[test]
fn group_unrequested_child_success_reaches_core_supervisor_while_sibling_runs() {
    unexpected_child_exit(false);
}
