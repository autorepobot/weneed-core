// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Use the actual dry/live host seam and both object-safe start methods.
use super::*;
use crate::core_host::CoreStartFailure;
use crate::core_host::shared::StartupTimeoutWatchdog;
use crate::tun_runtime_bridge::RuntimeSystemTunHost;
use weneed_tun_platform::tun_core::TunDeviceRuntimeOverrides;
use weneed_tun_platform::tun_hooks::{
    SystemTunCoreHost, SystemTunRollback, SystemTunRollbackOutcome, SystemTunStartError,
};

#[derive(Clone, Copy, Debug)]
enum Interrupt {
    BeforeRegistration,
    Watchdog,
}

async fn interrupt(trigger: Interrupt) {
    let reservation = crate::test_ports::reserve_v4_tcp().expect("private co-host listener");
    let address = reservation.local_addr().expect("local address");
    let settings = config(address);
    let policy = crate::loopback::core_policy().with_config_limits(&settings);
    let factory = RuntimeSystemTunHost::new(NativeNoDnsResolver, FirstAddress, policy, None);
    let dry = factory
        .prepare_dry_run(&settings, platform())
        .expect("prepare dry host");
    let meta = dry.planned_meta();
    // The system adapters ask separately for caller metadata and builder metadata.
    let builder = dry.planned_meta().host_meta;
    drop(dry);
    let pause = meta
        .host_meta
        .startup
        .pause_at(StartupFault::BeforePublication);
    let shared = Arc::new(CoreShared::new().with_tun_startup(meta.host_meta.startup));
    shared.transition_starting();
    let control = CoreControl {
        shared: Arc::clone(&shared),
    };
    if matches!(trigger, Interrupt::BeforeRegistration) {
        control.request_shutdown();
    }
    let live = factory
        .prepare_live(
            &settings,
            platform(),
            None,
            &meta.event_bus,
            &meta.resource_budgets,
            &builder,
        )
        .expect("live system preparation");
    let counts = Arc::new(Counts::default());
    let device = TunDeviceRuntimeSpec {
        io: Box::new(Device(Arc::clone(&counts))),
        tun: settings.tuns()[0].clone(),
        tcp_config: TunTcpConfig::default(),
        udp_config: TunUdpConfig::default(),
        dns_config: TunDnsConfig::default(),
    };
    drop(reservation);
    let task =
        match trigger {
            Interrupt::BeforeRegistration => tokio::spawn(live.start_multi_tun(vec![device])),
            Interrupt::Watchdog => tokio::spawn(live.start_multi_tun_with_overrides(vec![(
                device,
                TunDeviceRuntimeOverrides::default(),
            )])),
        };
    if matches!(trigger, Interrupt::Watchdog) {
        pause.reached.notified().await;
        let mut watchdog = StartupTimeoutWatchdog::start(Some(Duration::ZERO), &shared);
        shared.cancellation.cancelled().await;
        watchdog.disarm();
        assert_eq!(watchdog.expired_timeout(&shared), Some(Duration::ZERO));
        pause.resume.notify_one();
    }
    let error = match task.await.expect("start returned") {
        Err(error) => error,
        Ok(core) => {
            let report = core.stop().await.expect("stop unexpected owner");
            panic!("{trigger:?}: published packets after cancellation: {report:?}")
        }
    };
    assert_eq!(counts.packets.load(Ordering::Acquire), 0);
    assert_eq!(counts.closes.load(Ordering::Acquire), 1);
    assert_eq!(Arc::strong_count(&counts), 1);
    let adapter =
        SystemTunStartFailure::roll_back_io(&error, shared.cancellation.is_cancelled(), || Ok(()));
    assert_eq!(adapter.cause, SystemTunStartError::Cancelled);
    assert_eq!(
        adapter.rollback.expect("outer receipt").outcome,
        SystemTunRollbackOutcome::Complete
    );
    let mut owner = CoreOwned::new(
        Arc::new(EmptyCoreDispatcherReportSource),
        platform(),
        LIMIT,
        Duration::from_millis(10),
    );
    let cause = owner.system_tun.record_start_failure(adapter);
    let report = fail_start(&shared, &mut owner, cause);
    assert!(report.report().cleanup_confirmed(), "{report:?}");
    assert!(control.tun_session_snapshot().is_none());
    assert!(control.native_raw_socks_snapshot().is_none());
    assert!(control.native_raw_socks_memory_snapshot().is_none());
    assert!(control.take_native_raw_socks_session().is_none());
    assert!(report.report().native_raw_socks().is_none());
    assert!(report.report().tun_session_snapshot().is_none());
    let expected = match trigger {
        Interrupt::BeforeRegistration => CoreStartFailure::Cancelled,
        Interrupt::Watchdog => CoreStartFailure::StartupTimeout {
            timeout: Duration::ZERO,
        },
    };
    assert_eq!(report.failure(), expected);
    drop(TcpListener::bind(address).expect("co-hosted port returned"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn system_factory_links_outer_cancellation_and_watchdog_to_live_publication() {
    for trigger in [Interrupt::BeforeRegistration, Interrupt::Watchdog] {
        tokio::time::timeout(LIMIT, interrupt(trigger))
            .await
            .expect("bounded adapter startup");
    }
}

#[tokio::test]
async fn failed_initial_registration_retains_the_cleanup_observer() {
    let Host {
        prepared,
        device,
        counts,
        facts,
        ..
    } = fixture(Fault::RegisterFailed);
    let result = tokio::time::timeout(LIMIT, prepared.start_multi_tun(vec![device]))
        .await
        .expect("bounded registration rollback");
    let error = match result {
        Err(error) => error,
        Ok(core) => {
            let report = core.stop().await.expect("stop unexpected publication");
            panic!("registration failed but started: {report:?}")
        }
    };
    assert!(original(&error).is_some());
    assert_eq!(facts.stops.load(Ordering::Acquire), 1);
    assert_eq!(facts.calls.load(Ordering::Acquire), 0);
    assert_eq!(counts.closes.load(Ordering::Acquire), 1);
    assert_eq!(counts.packets.load(Ordering::Acquire), 0);
    assert_eq!(
        SystemTunRollback::from_start_error(&error)
            .expect("receipt")
            .outcome,
        SystemTunRollbackOutcome::Incomplete
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_owns_the_failure_before_the_outer_token_is_broadcast() {
    for stage in [PendingStage::Publication, PendingStage::Registration] {
        tokio::time::timeout(LIMIT, stop_during_host_read(stage))
            .await
            .expect("bounded cancellation and owner joins");
    }
}

#[derive(Clone, Copy, Debug)]
enum PendingStage {
    Publication,
    Registration,
}

async fn stop_during_host_read(stage: PendingStage) {
    let Host {
        prepared,
        control,
        device,
        counts,
        facts,
        address,
    } = fixture(Fault::None);
    let startup = prepared.planned_meta().host_meta.startup;
    let pause = startup.pause_at(StartupFault::BeforePublication);
    let (start, register) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        if matches!(stage, PendingStage::Registration) {
            register
                .await
                .expect("host cancellation won before registration");
        }
        prepared.start_multi_tun(vec![device]).await
    });
    if matches!(stage, PendingStage::Publication) {
        pause.reached.notified().await;
    }

    // A synchronous host reader may own the state lock while shutdown
    // has closed the packet gate. No blocking lock spans an async wait.
    let shared = Arc::clone(&control.shared);
    let token = shared.cancellation.clone();
    let (acquired, held) = tokio::sync::oneshot::channel();
    let (release, resumed) = std::sync::mpsc::channel();
    let reader = tokio::task::spawn_blocking(move || {
        let guard = shared.state.lock().expect("host state");
        acquired.send(()).expect("reader acquired state");
        let result = resumed.recv_timeout(LIMIT);
        drop(guard);
        result.expect("release the host reader");
    });
    held.await.expect("reader ready");
    let request = tokio::task::spawn_blocking(move || control.request_shutdown());
    while !startup.stop_claimed() {
        tokio::task::yield_now().await;
    }
    match stage {
        PendingStage::Registration => start.send(()).expect("resume registration"),
        PendingStage::Publication => pause.resume.notify_one(),
    }
    let error = match task.await.expect("join startup") {
        Err(error) => error,
        Ok(core) => {
            let report = core.stop().await.expect("stop unexpected owner");
            panic!("published packets after shutdown won the gate: {report:?}");
        }
    };
    let broadcast = token.is_cancelled();
    let failure = SystemTunStartFailure::roll_back_io(&error, broadcast, || Ok(()));
    release.send(()).expect("let shutdown continue");
    reader.await.expect("join host reader");
    request.await.expect("join shutdown");
    assert!(!broadcast, "the adapter observes the earlier gate decision");
    assert!(token.is_cancelled());
    assert_eq!(counts.packets.load(Ordering::Acquire), 0);
    assert_eq!(counts.closes.load(Ordering::Acquire), 1);
    let expected_stops = usize::from(matches!(stage, PendingStage::Publication));
    assert_eq!(
        facts.stops.load(Ordering::Acquire),
        expected_stops,
        "{stage:?}"
    );
    drop(TcpListener::bind(address).expect("co-hosted port returned"));
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(failure.cause, SystemTunStartError::Cancelled, "{stage:?}");
    assert_eq!(
        failure.rollback.expect("outer receipt").outcome,
        SystemTunRollbackOutcome::Complete
    );
}

#[test]
fn completed_inner_teardown_still_consumes_the_host_shutdown_budget() {
    let Some(started_at) = Instant::now().checked_sub(Duration::from_secs(1)) else {
        panic!("monotonic clock cannot represent the test interval");
    };
    let inner = SystemTunRollback {
        started_at,
        outcome: SystemTunRollbackOutcome::Complete,
    }
    .attach(io::Error::from(io::ErrorKind::AddrInUse), None);
    let adapter = SystemTunStartFailure::roll_back_io(&inner, false, || Ok(()));
    let shared = Arc::new(CoreShared::new());
    shared.transition_starting();
    let mut owner = CoreOwned::new(
        Arc::new(EmptyCoreDispatcherReportSource),
        platform(),
        Duration::from_millis(100),
        Duration::from_millis(10),
    );
    let cause = owner.system_tun.record_start_failure(adapter);
    let failure = fail_start(&shared, &mut owner, cause);
    let report = failure.report();
    assert!(report.shutdown_bound_exceeded());
    assert!(!report.cleanup_confirmed());
    assert_eq!(report.cleanup_failures(), []);
}
