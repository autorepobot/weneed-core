// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Service-local cancellation and Core shutdown authority regression controls.
use super::*;
use std::sync::mpsc;

#[cfg(any(feature = "transport-ws", feature = "transport-grpc"))]
#[path = "core_server_group_runtime_failure_tests.rs"]
mod group_runtime_failure_tests;

const BOUND: Duration = Duration::from_secs(2);

fn owned_server(shared: &Arc<CoreShared>, service: VlessServerCoreService) -> CoreOwned {
    let mut owned = CoreOwned::new(
        shared.socks_execution_mode,
        Arc::new(EmptyCoreDispatcherReportSource),
        PlatformNetwork::default(),
        BOUND,
        Duration::from_millis(1),
    );
    owned.native_vless_server = Some(service);
    owned
}

fn starting_shared() -> Arc<CoreShared> {
    let shared = Arc::new(CoreShared::new(
        CoreSocksExecutionMode::NativeVlessRawServerExperimental,
    ));
    shared.transition_starting();
    shared
}

#[test]
fn internal_server_cancel_and_failure_remains_a_runtime_failure() {
    let shared = starting_shared();
    let (release, released) = mpsc::sync_channel(1);
    let (cancelled, observed) = mpsc::sync_channel(1);
    let service = VlessServerCoreService::spawn_for_test(&shared.cancellation, move |stop| {
        released.recv_timeout(BOUND).unwrap();
        stop.cancel();
        cancelled.send(()).unwrap();
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "injected internal serve failure",
        ))
    })
    .unwrap();
    shared.install_server_cancellation(&service.cancellation());
    let owned = owned_server(&shared, service);
    shared.publish_running();
    release.send(()).unwrap();
    observed.recv_timeout(BOUND).unwrap();
    assert!(!shared.cancellation.is_cancelled());
    assert!(!shared.status().shutdown_requested());

    run_supervisor_contained(&shared, owned);
    let report = lock_recover(&shared.state).report.clone().unwrap();
    assert_eq!(
        report.runtime_failure(),
        Some(CoreRuntimeFailure::NativeVlessServerExited)
    );
    assert!(
        report
            .cleanup_failures()
            .iter()
            .any(|failure| matches!(failure, CoreCleanupFailure::NativeVlessServerCleanup))
    );
    assert!(report.native_vless_server().is_some());
    assert!(!shared.status().shutdown_requested());
    assert!(!shared.cancellation.is_cancelled());
}

#[test]
fn explicit_core_shutdown_cancels_service_before_any_supervisor_turn() {
    let shared = starting_shared();
    let (cancelled, observed) = mpsc::sync_channel(1);
    let service = VlessServerCoreService::spawn_for_test(&shared.cancellation, move |stop| {
        while !stop.is_cancelled() {
            thread::sleep(Duration::from_millis(1));
        }
        cancelled.send(()).unwrap();
        Ok(())
    })
    .unwrap();
    let local = service.cancellation();
    shared.install_server_cancellation(&local);
    let owned = owned_server(&shared, service);
    shared.publish_running();

    // The actual supervisor is deliberately not run until these assertions.
    shared.request_shutdown();
    assert!(local.is_cancelled());
    assert!(shared.cancellation.is_cancelled());
    assert!(shared.status().shutdown_requested());
    observed.recv_timeout(BOUND).unwrap();
    run_supervisor_contained(&shared, owned);
    let report = lock_recover(&shared.state).report.clone().unwrap();
    assert_eq!(report.runtime_failure(), None);
    assert_eq!(report.cleanup_failures(), []);
    assert!(report.native_vless_server().is_some());
}

#[test]
fn shutdown_before_registration_stickily_cancels_the_service_then_rolls_back() {
    let shared = starting_shared();
    let (cancelled, observed) = mpsc::sync_channel(1);
    let service = VlessServerCoreService::spawn_for_test(&shared.cancellation, move |stop| {
        while !stop.is_cancelled() {
            thread::sleep(Duration::from_millis(1));
        }
        cancelled.send(()).unwrap();
        Ok(())
    })
    .unwrap();
    let local = service.cancellation();
    let mut owned = owned_server(&shared, service);

    shared.request_shutdown();
    assert!(
        !local.is_cancelled(),
        "unregistered service must not share parent authority"
    );
    shared.install_server_cancellation(&local);
    assert!(local.is_cancelled());
    observed.recv_timeout(BOUND).unwrap();
    let failure = fail_start(&shared, &mut owned, CoreStartFailure::Cancelled);
    assert!(matches!(failure.failure, CoreStartFailure::Cancelled));
    assert_eq!(failure.report.runtime_failure(), None);
    assert_eq!(failure.report.cleanup_failures(), []);
    assert!(failure.report.native_vless_server().is_some());
    assert!(shared.status().shutdown_requested());
}
