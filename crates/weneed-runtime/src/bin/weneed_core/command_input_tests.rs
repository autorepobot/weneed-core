// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Force each ordering between a failed read and the host taking its active instance.

use super::super::{
    CliStartupOptions, CliState, GrpcResponsePolicy, cli_signal_reload_tests,
    prepare_from_json_text, read_commands_from,
};
use super::SharedCliHost;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use weneed_runtime::{CoreInstance, CoreStartFailure};

struct FailedInput;

impl io::Read for FailedInput {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

fn running() -> Arc<SharedCliHost> {
    let options = CliStartupOptions::default();
    let dir = std::env::temp_dir();
    let (instance, lifecycle) = start_listener(&options, &dir, drop);
    let shared = SharedCliHost::new(CliState {
        host: None,
        config_path: dir.join("local-input-fixture.json"),
        response: GrpcResponsePolicy::Strict,
        root: None,
        startup_options: options,
    });
    shared.install_active(instance, lifecycle);
    shared
}

fn start_listener(
    options: &CliStartupOptions,
    dir: &std::path::Path,
    mut handoff: impl FnMut(std::net::TcpListener),
) -> (CoreInstance, super::NativeLifecyclePlan) {
    // The CLI requires a nonzero port and binds it itself. Keep the reservation
    // through preparation and handle a competing bind only after clean rollback.
    let mut retries = 3;
    loop {
        let reservation =
            weneed_protocols::test_ports::reserve_v4_tcp().expect("reserve CLI listener");
        let port = reservation
            .local_addr()
            .expect("reserved socket address")
            .port();
        let source = cli_signal_reload_tests::minimal_native_socks_json(port);
        let (plan, lifecycle, _) =
            prepare_from_json_text(&source, dir, GrpcResponsePolicy::Strict, None, options)
                .map_err(super::super::CliLoadError::into_message)
                .expect("prepare the local CLI host");
        handoff(reservation);
        match plan.start() {
            Ok(instance) => return (instance, lifecycle),
            Err(error) => {
                let report = error.report();
                assert!(
                    matches!(
                        error.failure(),
                        CoreStartFailure::NativeRawSocks { kind: io::ErrorKind::AddrInUse }
                    ) && retries > 0
                        && report.runtime_failure().is_none()
                        && report.cleanup_failures().is_empty()
                        && !report.cleanup_failures_truncated()
                        && !report.shutdown_bound_exceeded(),
                    "CLI listener on {port} failed with {error:?}, {report:?}"
                );
                retries -= 1;
            }
        }
    }
}

#[test]
fn a_competing_bind_before_start_selects_a_new_listener_after_rollback() {
    let mut occupied = None;
    let (instance, _) = start_listener(
        &CliStartupOptions::default(),
        &std::env::temp_dir(),
        |socket| {
            if occupied.is_none() {
                occupied = Some(socket);
            }
        },
    );
    let reserved = occupied
        .expect("hold the original address through the first bind")
        .local_addr()
        .expect("competing address");
    let addresses = instance.listener_addrs().to_vec();
    let report = instance.shutdown().expect("join the replacement listener");
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(addresses.len(), 1);
    assert_ne!(addresses[0], reserved);
}

fn check_stop_order(already_stopping: bool) -> Option<io::ErrorKind> {
    let shared = running();
    let slot = Mutex::new(None);
    let mut state = shared.state.lock().expect("hold the host during stop");
    if already_stopping {
        shared.request_stop();
    }
    let host = std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            read_commands_from(&mut io::BufReader::new(FailedInput), &shared, &slot);
        });
        let queue = shared.queue.lock().expect("observe the stop gate");
        let (queue, _) = shared
            .changed
            .wait_timeout_while(queue, Duration::from_secs(30), |_| {
                !shared.stopping.is_cancelled()
            })
            .expect("wait for the sticky stop signal");
        drop(queue);
        assert!(
            shared.stopping.is_cancelled(),
            "read failure did not request stop"
        );
        let host = state.host.take().expect("owner still has an instance");
        drop(state);
        reader.join().expect("input thread finished");
        host
    });
    let (_, report) = host.shutdown_and_take_control();
    let report = report
        .expect("join the host")
        .expect("one shutdown receipt");
    assert!(report.is_clean(), "{report:?}");
    slot.into_inner()
        .expect("input error slot")
        .map(|e| e.kind())
}

#[test]
fn a_read_failure_that_initiates_stop_survives_host_removal() {
    assert_eq!(check_stop_order(false), Some(io::ErrorKind::BrokenPipe));
}

#[test]
fn a_late_read_failure_does_not_replace_an_independent_stop() {
    assert_eq!(check_stop_order(true), None);
}
