// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real loopback traffic for managed cutover, listener rollback and drain admission.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{CoreReloadError, CoreReloadHost, CoreReloadOptions, UdpReloadFixture};
use crate::{CoreReloadBlock, CoreReloadRecovery, CoreReloadSnapshot};

#[path = "irreversible_admission.rs"]
mod irreversible_admission;

#[path = "mixed_generation_limits.rs"]
mod mixed_generation_limits;

#[path = "reload_authorization.rs"]
mod reload_authorization;

#[path = "reload_receipt.rs"]
mod reload_receipt;

fn stream_config(fixture: &UdpReloadFixture, limit: usize) -> Value {
    json!({
        "general": {
            "schema":{"major":1,"minor":0},
            "lifecycle":{"reloadDrainSecs":0,"shutdownDrainSecs":0,"startupTimeoutSecs":30},
            "limits":{"maxDrainingGenerations":limit}
        },
        "inbound":[{"tag":"local","protocol":"socks",
                    "listen":{"address":"127.0.0.1","port":fixture.socks_port},
                    "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit"}
    })
}

fn start(fixture: &UdpReloadFixture, config: &Value) -> CoreReloadHost {
    let (prepared, lifecycle) = fixture.prepare(&config.to_string()).expect("prepare host");
    CoreReloadHost::new(prepared.start().expect("start host"), lifecycle)
}

fn apply(
    fixture: &UdpReloadFixture,
    host: &mut CoreReloadHost,
    config: &Value,
    permissions: impl Into<crate::CoreReloadPermissions>,
) -> Result<CoreReloadSnapshot, CoreReloadError> {
    host.reload_controlled(CoreReloadOptions::default(), permissions, || {
        fixture.prepare(&config.to_string())
    })
}

fn check(pair: &mut (TcpStream, TcpStream)) {
    let (client, peer) = pair;
    let mut bytes = [0; 6];
    client
        .write_all(b"active")
        .expect("write on retained stream");
    peer.read_exact(&mut bytes)
        .expect("read on retained stream");
    assert_eq!(&bytes, b"active");
    peer.write_all(b"return")
        .expect("respond on retained stream");
    client
        .read_exact(&mut bytes)
        .expect("receive reply on retained stream");
    assert_eq!(&bytes, b"return");
}

fn await_drains(host: &mut CoreReloadHost, remaining: usize) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let snapshot = host.snapshot();
        assert_eq!(snapshot.retired_failed_generations, 0, "{snapshot:?}");
        if snapshot.draining_generations == remaining {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "drains did not converge: {snapshot:?}"
        );
        std::thread::park_timeout(Duration::from_millis(15));
    }
}

fn stop(host: CoreReloadHost, fixture: UdpReloadFixture) {
    super::directory::stop(host, fixture, None).expect("release owned reload files");
}

#[test]
fn every_host_enforces_its_own_drain_limit_and_reuses_a_retired_slot() {
    for limit in [1, 2, 4, 8] {
        let fixture = UdpReloadFixture::new("draining-limit");
        let config = stream_config(&fixture, limit);
        let mut host = start(&fixture, &config);
        let mut streams = Vec::new();
        for count in 1..=limit {
            streams.push(fixture.live_tunnel(b"retain"));
            let changed = apply(&fixture, &mut host, &config, false).expect("available slot");
            assert_eq!(changed.draining_generations, count, "{changed:?}");
        }
        let mut current = fixture.live_tunnel(b"current");
        let before = host.current_config_gen();
        let error =
            apply(&fixture, &mut host, &config, false).expect_err("protected generation limit");
        assert!(matches!(error, CoreReloadError::Blocked(
            CoreReloadBlock::DrainingLimit { limit: max, draining }
        ) if max == limit && draining == limit));
        assert_eq!(host.current_config_gen(), before);
        check(&mut current);
        for pair in &mut streams {
            check(pair);
        }
        drop(streams.pop());
        await_drains(&mut host, limit - 1);
        let changed = apply(&fixture, &mut host, &config, false).expect("reuse freed slot");
        assert_eq!(changed.draining_generations, limit);
        check(&mut current);
        drop(streams);
        drop(current);
        await_drains(&mut host, 0);
        stop(host, fixture);
    }
}

#[test]
fn shrinking_without_an_extra_generation_preserves_existing_streams() {
    let fixture = UdpReloadFixture::new("shrink-limit");
    let config = stream_config(&fixture, 0);
    let mut host = start(&fixture, &config);
    let mut first = fixture.live_tunnel(b"first");
    apply(&fixture, &mut host, &config, false).expect("retain first generation");
    let mut second = fixture.live_tunnel(b"second");
    apply(&fixture, &mut host, &config, false).expect("retain second generation");
    let small = stream_config(&fixture, 1);
    let idle = apply(&fixture, &mut host, &small, false).expect("no extra slot needed");
    assert_eq!(idle.draining_generations, 2);
    let mut third = fixture.live_tunnel(b"third");
    assert!(matches!(
        apply(&fixture, &mut host, &small, false),
        Err(CoreReloadError::Blocked(
            CoreReloadBlock::DrainingLimit { .. }
        ))
    ));
    assert_eq!(host.current_config_gen(), idle.config_gen);
    check(&mut first);
    check(&mut second);
    check(&mut third);
    drop((first, second, third));
    await_drains(&mut host, 0);
    stop(host, fixture);
}

#[test]
fn candidate_bind_failure_resumes_original_listener_and_preserves_live_session() {
    let fixture = UdpReloadFixture::new("resume-listener");
    let mut config = stream_config(&fixture, 0);
    let mut host = start(&fixture, &config);
    let before = host.snapshot();
    let mut tunnel = fixture.live_tunnel(b"original");
    let blocker = crate::test_ports::reserve_v4_tcp().expect("block candidate API");
    config["general"]["api"] = json!({
        "enabled":true,"readOnly":true,"protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":blocker.local_addr().expect("address").port()}
    });
    let error = apply(&fixture, &mut host, &config, false).expect_err("cannot bind extra API port");
    assert!(matches!(error, CoreReloadError::Start(_)), "{error:?}");
    let state = host.snapshot();
    assert_eq!(state.config_gen, 1);
    assert_eq!(
        state.last_recovery,
        Some(CoreReloadRecovery::ListenersResumed)
    );
    assert_eq!(state.draining_generations, 0);
    assert_eq!(state.listener_addrs, before.listener_addrs);
    assert_eq!(state.api_listener_addrs, before.api_listener_addrs);
    check(&mut tunnel);
    drop(fixture.live_tunnel(b"resumed"));
    drop(blocker);
    let changed = apply(&fixture, &mut host, &config, false).expect("retry as a new request");
    assert_eq!(changed.last_recovery, None);
    assert_eq!(changed.listener_addrs, before.listener_addrs);
    assert!(!changed.api_listener_addrs.is_empty());
    check(&mut tunnel);
    drop(tunnel);
    await_drains(&mut host, 0);
    stop(host, fixture);
}

#[test]
fn managed_shared_socket_cutover_requires_a_fresh_grant() {
    let fixture = UdpReloadFixture::new("protected-udp");
    let raw = fixture.config("127.0.0.1");
    let config = serde_json::from_str(&raw).expect("shared UDP config");
    let mut host = start(&fixture, &config);
    let mut tunnel = fixture.live_tunnel(b"old");
    assert!(matches!(
        apply(&fixture, &mut host, &config, false),
        Err(CoreReloadError::Blocked(
            CoreReloadBlock::InterruptionRequired(crate::CoreReloadResource::SharedDatagram)
        ))
    ));
    check(&mut tunnel);
    assert_eq!(host.current_config_gen(), 1);
    let approved = apply(&fixture, &mut host, &config, super::ALLOW_STOP_WITHOUT_RECOVERY)
        .expect("one cutover allowed");
    assert_eq!(approved.config_gen, 2);
    drop(tunnel);
    let mut new = fixture.live_tunnel(b"new");
    assert!(matches!(
        apply(&fixture, &mut host, &config, false),
        Err(CoreReloadError::Blocked(
            CoreReloadBlock::InterruptionRequired(crate::CoreReloadResource::SharedDatagram)
        ))
    ));
    check(&mut new);
    drop(new);
    stop(host, fixture);
}

fn broken_candidate(fixture: &UdpReloadFixture, blocked: u16) -> Value {
    let mut config: Value = serde_json::from_str(&fixture.config("127.0.0.2")).expect("candidate");
    config["general"]["api"] = json!({
        "enabled":true, "readOnly":true, "protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":blocked}
    });
    config
}

#[test]
fn failed_full_cutover_rebuilds_prior_addresses_and_keeps_the_version() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let fixture = UdpReloadFixture::new("restore-shared-listener");
    let original = fixture.config("127.0.0.1");
    let (prepared, lifecycle) = fixture.prepare(&original).expect("prepare original");
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let directory = fixture.dir.clone();
    let original = prepared.with_recovery_source(move || {
        count.fetch_add(1, Ordering::SeqCst);
        let plan = super::load_core_config_json_at(&original, &directory).expect("recovery config");
        super::ConfiguredCoreInstanceBuilder::new(
            plan,
            super::FirstAddress,
            super::PlatformNetwork::new(
                Arc::new(super::AllowAllSocketPolicy),
                super::PlatformNetworkCoverage::all(),
            ),
            super::test_policy(),
        )
        .prepare()
        .ok()
    });
    let mut host = CoreReloadHost::new(original.start().expect("first generation"), lifecycle);
    let first_instance = host.current_instance_generation();
    let blocker = crate::test_ports::reserve_v4_tcp().expect("occupy API socket");
    let candidate = broken_candidate(
        &fixture,
        blocker.local_addr().expect("blocked address").port(),
    );
    let error = apply(&fixture, &mut host, &candidate, true).expect_err("reject candidate");
    assert!(matches!(error, CoreReloadError::Start(_)), "{error:?}");
    let after = host.snapshot();
    assert_eq!(after.config_gen, 1);
    assert_eq!(
        after.last_recovery,
        Some(CoreReloadRecovery::Rebuilt),
        "{after:?}"
    );
    assert_eq!(host.current_instance_generation(), first_instance + 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        super::query_dns_udp_a_record(fixture.dns_port, 0x1131),
        std::net::Ipv4Addr::LOCALHOST
    );
    drop(fixture.live_tunnel(b"restored"));
    drop(blocker);
    let changed = apply(&fixture, &mut host, &candidate, true).expect("new transaction succeeds");
    assert_eq!(changed.config_gen, 2);
    assert_eq!(host.current_instance_generation(), first_instance + 2);
    assert_eq!(changed.last_recovery, None);
    assert_eq!(
        super::query_dns_udp_a_record(fixture.dns_port, 0x1132),
        std::net::Ipv4Addr::new(127, 0, 0, 2)
    );
    stop(host, fixture);
}

#[test]
fn a_later_grant_cannot_reclaim_an_earlier_protected_socket() {
    let fixture = UdpReloadFixture::new("protected-retired");
    let original = serde_json::from_str(&fixture.config("127.0.0.1")).expect("original");
    let mut host = start(&fixture, &original);
    let mut stream = fixture.live_tunnel(b"retained");
    let mut next = stream_config(&fixture, 2);
    next["inbound"][0]["listen"]["port"] = json!(super::free_loopback_port());
    let changed = apply(&fixture, &mut host, &next, false).expect("disjoint cutover");
    assert_eq!(changed.draining_generations, 1);
    assert!(matches!(
        apply(&fixture, &mut host, &original, true),
        Err(CoreReloadError::Blocked(
            CoreReloadBlock::ProtectedGeneration
        ))
    ));
    check(&mut stream);
    assert_eq!(host.current_config_gen(), 2);
    drop(stream);
    await_drains(&mut host, 0);
    apply(&fixture, &mut host, &original, false)
        .expect("listener available after natural retirement");
    stop(host, fixture);
}

#[test]
fn concurrent_shutdown_cancels_a_reload_before_releasing_listeners() {
    let fixture = UdpReloadFixture::new("cancel-cutover");
    let original = serde_json::from_str(&fixture.config("127.0.0.1")).expect("original");
    let mut host = start(&fixture, &original);
    let shutdown = host.shutdown_signal();
    let err = host
        .reload_controlled(CoreReloadOptions::default(), true, || {
            let candidate = fixture.prepare(&fixture.config("127.0.0.2"));
            shutdown.cancel();
            candidate
        })
        .expect_err("shutdown wins over new admission");
    assert!(matches!(err, CoreReloadError::ActiveStopped));
    assert_eq!(host.current_config_gen(), 1);
    assert_eq!(host.snapshot().retired_generations, 0);
    stop(host, fixture);
}

#[test]
fn failed_multiple_listener_cutover_resumes_the_entire_accept_set() {
    let mut fixture = UdpReloadFixture::new("restore-two-listeners");
    let mut config = stream_config(&fixture, 2);
    let second = super::free_loopback_port();
    assert_ne!(second, fixture.socks_port);
    let another = config["inbound"][0].clone();
    config["inbound"]
        .as_array_mut()
        .expect("inbound list")
        .push(another);
    config["inbound"][1]["tag"] = json!("second");
    config["inbound"][1]["listen"]["port"] = json!(second);
    let mut host = start(&fixture, &config);
    let mut first = fixture.live_tunnel(b"keeps-first");
    let blocker = crate::test_ports::reserve_v4_tcp().expect("block candidate");
    config["general"]["api"] = json!({
        "enabled":true, "readOnly":true, "protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":blocker.local_addr().expect("port").port()}
    });
    let error = apply(&fixture, &mut host, &config, false).expect_err("blocked candidate");
    assert!(matches!(error, CoreReloadError::Start(_)), "{error:?}");
    assert_eq!(
        host.snapshot().last_recovery,
        Some(CoreReloadRecovery::ListenersResumed)
    );
    drop(fixture.live_tunnel(b"reopened-first"));
    fixture.socks_port = second;
    drop(fixture.live_tunnel(b"reopened-second"));
    check(&mut first);
    drop(first);
    stop(host, fixture);
}

#[test]
fn occupied_port_rejects_restoration_without_terminating_an_established_session() {
    let fixture = UdpReloadFixture::new("restore-occupied");
    let host = start(&fixture, &stream_config(&fixture, 2));
    let mut pair = fixture.live_tunnel(b"admitted");
    let control = host.active_control().expect("active");
    let admission = control.tcp_admission().expect("accept gate");
    let pause = admission
        .pause(true, Duration::from_secs(30))
        .expect("wait for release");
    let blocker = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, fixture.socks_port))
        .expect("occupy original port after release");
    let error = pause
        .resume(Duration::from_secs(30))
        .expect_err("must report actual bind failure");
    assert!(
        matches!(
            error.kind(),
            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
        ),
        "{error:?}"
    );
    check(&mut pair);
    drop((blocker, pair));
    stop(host, fixture);
}

#[test]
fn failed_recovery_is_bounded_and_does_not_advertise_stale_addresses() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    for outcome in [
        CoreReloadRecovery::TimedOut,
        CoreReloadRecovery::RestartFailed,
        CoreReloadRecovery::PreparationFailed,
    ] {
        let fixture = UdpReloadFixture::new("failed-restart");
        let original = fixture.config("127.0.0.1");
        let (prepared, lifecycle) = fixture.prepare(&original).expect("initial plan");
        let directory = fixture.dir.clone();
        let blocker = crate::test_ports::reserve_v4_tcp().expect("block API bind");
        let occupied = blocker.local_addr().expect("blocked address").port();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        let original = prepared.with_recovery_source(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            if outcome == CoreReloadRecovery::PreparationFailed {
                return None;
            }
            let mut config: Value = serde_json::from_str(&original).expect("original input");
            if outcome == CoreReloadRecovery::RestartFailed {
                config["general"]["api"] = json!({
                    "enabled":true, "readOnly":true, "protocols":["weneedHttp"],
                    "listen":{"address":"127.0.0.1","port":occupied}
                });
            }
            let plan = super::load_core_config_json_at(&config.to_string(), &directory)
                .expect("recovery config");
            let mut prepared = super::ConfiguredCoreInstanceBuilder::new(
                plan,
                super::FirstAddress,
                super::PlatformNetwork::new(
                    Arc::new(super::AllowAllSocketPolicy),
                    super::PlatformNetworkCoverage::all(),
                ),
                super::test_policy(),
            )
            .prepare()
            .expect("recovery plan");
            if outcome == CoreReloadRecovery::TimedOut {
                prepared.limit_recovery_time(Duration::ZERO);
            }
            Some(prepared)
        });
        let mut host = CoreReloadHost::new(original.start().expect("initial service"), lifecycle);
        let candidate = broken_candidate(&fixture, occupied);
        let error = apply(&fixture, &mut host, &candidate, super::ALLOW_STOP_WITHOUT_RECOVERY)
            .expect_err("blocked bind");
        if outcome == CoreReloadRecovery::PreparationFailed {
            let CoreReloadError::Unrecovered { receipt, failure } = error else {
                panic!("missing no-recovery receipt: {error:?}");
            };
            assert!(matches!(*failure, CoreReloadError::Start(_)), "{failure:?}");
            assert_eq!(
                receipt,
                crate::api_runtime::ApiCutoverFailure::UnrecoveredStartup {
                    reason: outcome,
                    outcome,
                    listeners_only: false,
                }
            );
        } else {
            assert!(matches!(error, CoreReloadError::Start(_)), "{error:?}");
        }
        let after = host.snapshot();
        assert_eq!(after.last_recovery, Some(outcome), "{after:?}");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(after.config_gen, 1);
        assert_eq!(after.retired_failed_generations, 0);
        assert!(after.listener_addrs.is_empty() && after.api_listener_addrs.is_empty());
        assert!(host.active_control().is_none());
        let (_, report) = host.shutdown_and_take_control();
        assert!(report.expect("shutdown").is_none());
        let rebound = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, fixture.dns_port))
            .expect("DNS socket released");
        drop(rebound);
        std::fs::remove_dir_all(fixture.dir).expect("release recovery fixture");
    }
}

#[test]
fn retired_rule_updates_stop_while_the_original_tcp_session_drains() {
    use super::directory::Extra;
    use crate::api_runtime::{RuleSetCheck, RuleSetRefreshError};
    use std::sync::Arc;
    let fixture = UdpReloadFixture::new("retire-update-authority");
    let path = fixture.dir.join(Extra::ManagedRules.name());
    std::fs::File::create_new(&path)
        .and_then(|mut file| file.write_all(b"192.0.2.0/24\n"))
        .expect("initial managed payload");
    let mut config = stream_config(&fixture, 1);
    config["general"]["api"] = json!({
        "enabled":true,"secret":"local-rule-owner","protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":super::free_loopback_port()}
    });
    config["ruleSets"] = json!([{"tag":"managed","type":"local","settings":{
        "format":"textIp","path":path,"autoReload":false
    }}]);
    let mut host = start(&fixture, &config);
    let previous = host.active_control().expect("first control");
    let bridge = previous.api_bridge().expect("first API");
    let weak = Arc::downgrade(&bridge);
    let first = bridge.handles().rule_sets[0]
        .control
        .clone()
        .expect("first worker");
    let mut session = fixture.live_tunnel(b"drain");
    let busy = previous
        .rule_updates()
        .expect("updater")
        .suspend()
        .expect("reserve writer");
    assert!(matches!(
        apply(&fixture, &mut host, &config, false),
        Err(CoreReloadError::Blocked(
            CoreReloadBlock::RuleSetPublication
        ))
    ));
    assert_eq!(host.current_config_gen(), 1);
    check(&mut session);
    drop(busy);
    let mut broken = config.clone();
    let blocker = crate::test_ports::reserve_v4_tcp().expect("occupied management port");
    broken["general"]["api"]["listen"]["port"] = json!(blocker.local_addr().expect("port").port());
    assert!(matches!(
        apply(&fixture, &mut host, &broken, false),
        Err(CoreReloadError::Start(_))
    ));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("test driver");
    let staged = path.with_extension("staged");
    std::fs::File::create_new(&staged)
        .and_then(|mut file| file.write_all(b"203.0.113.0/24\n"))
        .expect("pending changes");
    std::fs::rename(staged, &path).expect("publish changes");
    let updated = runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(30), first.refresh()).await })
        .expect("bounded refresh")
        .expect("active on rollback");
    assert_eq!((updated.check, updated.version), (RuleSetCheck::Updated, 2));
    drop((blocker, previous, bridge));
    let state = apply(&fixture, &mut host, &config, false).expect("new generation");
    assert_eq!(state.draining_generations, 1);
    let result = runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(30), first.refresh()).await })
        .expect("old worker must close");
    assert_eq!(result, Err(RuleSetRefreshError::Unavailable));
    assert_eq!(first.snapshot().mode, "stopped");
    let active = host
        .active_control()
        .expect("live")
        .api_bridge()
        .expect("new API");
    assert_eq!(active.handles().rule_sets[0].snapshot().mode, "manual");
    check(&mut session);
    drop(session);
    await_drains(&mut host, 0);
    assert!(
        weak.upgrade().is_none(),
        "former API authority still held after cleanup"
    );
    drop(active);
    super::directory::stop(host, fixture, Some(Extra::ManagedRules))
        .expect("release the managed payload and reload log");
}
