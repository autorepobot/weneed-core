// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-request authorization before stopping a generation with live traffic.

use super::super::{ALLOW_STOP_WITHOUT_RECOVERY, query_dns_udp_a_record};
use super::*;
use crate::{CoreReloadPermissions, CoreReloadResource};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const RECOVERY_ONLY: CoreReloadPermissions = CoreReloadPermissions {
    allow_interruption: false,
    allow_without_recovery: true,
};
const SHARED: CoreReloadResource = CoreReloadResource::SharedDatagram;

fn assert_kept(
    fixture: &UdpReloadFixture,
    host: &mut CoreReloadHost,
    before: &CoreReloadSnapshot,
    pair: &mut (TcpStream, TcpStream),
) {
    assert_eq!(&host.snapshot(), before);
    check(pair);
    assert_eq!(
        query_dns_udp_a_record(fixture.dns_port, 0x1911),
        Ipv4Addr::LOCALHOST
    );
    drop(fixture.live_tunnel(b"old policy still serves"));
}

fn assert_blocked(result: Result<CoreReloadSnapshot, CoreReloadError>, expected: CoreReloadBlock) {
    let error = result.expect_err("expected a protected reload");
    assert!(
        matches!(error, CoreReloadError::Blocked(actual) if actual == expected),
        "expected {expected:?}, got {error:?}"
    );
}

#[test]
fn ordinary_host_reload_protects_the_current_generation() {
    let fixture = UdpReloadFixture::new("ordinary-host");
    let original = serde_json::from_str(&fixture.config("127.0.0.1")).expect("original");
    let mut host = start(&fixture, &original);
    let mut pair = fixture.live_tunnel(b"protected");
    let before = host.snapshot();
    let prepare = || fixture.prepare(&fixture.config("127.0.0.2"));
    for signal in [false, true] {
        let options = CoreReloadOptions {
            is_signal_reload: signal,
            ..CoreReloadOptions::default()
        };
        assert_blocked(
            host.reload_with(options, prepare),
            CoreReloadBlock::InterruptionRequired(SHARED),
        );
        assert_kept(&fixture, &mut host, &before, &mut pair);
    }
    drop(pair);
    stop(host, fixture);
}

#[test]
fn interruption_alone_does_not_permit_missing_recovery() {
    for reason in [
        CoreReloadRecovery::Unavailable,
        CoreReloadRecovery::PreparationFailed,
        CoreReloadRecovery::ChangesNotReproducible,
    ] {
        let fixture = UdpReloadFixture::new("recovery-required");
        let (original, lifecycle) = fixture
            .prepare(&fixture.config("127.0.0.1"))
            .expect("initial plan");
        let attempts = Arc::new(AtomicUsize::new(0));
        let original = if reason == CoreReloadRecovery::Unavailable {
            original
        } else {
            let attempts = Arc::clone(&attempts);
            original.with_recovery_source(move || {
                attempts.fetch_add(1, Ordering::SeqCst);
                None
            })
        };
        let mut host = CoreReloadHost::new(original.start().expect("active service"), lifecycle);
        let mut pair = fixture.live_tunnel(b"protected");
        let dirty = reason == CoreReloadRecovery::ChangesNotReproducible;
        if dirty {
            assert_eq!(host.mark_runtime_mutation().expect("record change"), 2);
        }
        let before = host.snapshot();
        let options = CoreReloadOptions {
            expected_config_gen: Some(before.config_gen),
            discard_runtime_mutations: dirty,
            is_signal_reload: false,
        };
        let prepare = || fixture.prepare(&fixture.config("127.0.0.2"));
        for grant in [CoreReloadPermissions::default(), RECOVERY_ONLY] {
            assert_blocked(
                host.reload_controlled(options, grant, prepare),
                CoreReloadBlock::InterruptionRequired(SHARED),
            );
            assert_kept(&fixture, &mut host, &before, &mut pair);
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
        assert_blocked(
            host.reload_controlled(options, true, prepare),
            CoreReloadBlock::RecoveryRequired {
                resource: SHARED,
                reason,
            },
        );
        assert_kept(&fixture, &mut host, &before, &mut pair);
        let after = host
            .reload_controlled(options, ALLOW_STOP_WITHOUT_RECOVERY, prepare)
            .expect("explicitly accepted service loss");
        assert_eq!(after.config_gen, before.config_gen + 1);
        assert!(!after.has_runtime_mutations);
        let expected_calls = if reason == CoreReloadRecovery::PreparationFailed {
            2
        } else {
            0
        };
        assert_eq!(attempts.load(Ordering::SeqCst), expected_calls);
        assert_eq!(
            query_dns_udp_a_record(fixture.dns_port, 0x1912),
            Ipv4Addr::new(127, 0, 0, 2)
        );
        drop(pair);
        let mut next = fixture.live_tunnel(b"new generation");
        assert_blocked(
            host.reload_with(CoreReloadOptions::default(), prepare),
            CoreReloadBlock::InterruptionRequired(SHARED),
        );
        assert_blocked(
            host.reload_controlled(CoreReloadOptions::default(), true, prepare),
            CoreReloadBlock::RecoveryRequired {
                resource: SHARED,
                reason: CoreReloadRecovery::Unavailable,
            },
        );
        assert_eq!(host.snapshot(), after);
        check(&mut next);
        drop(next);
        stop(host, fixture);
    }
}

#[test]
fn both_grants_preserve_generation_and_mutation_preconditions() {
    let fixture = UdpReloadFixture::new("unchanged-preconditions");
    let original = serde_json::from_str(&fixture.config("127.0.0.1")).expect("original");
    let mut host = start(&fixture, &original);
    let mut pair = fixture.live_tunnel(b"protected");
    host.mark_runtime_mutation()
        .expect("record runtime mutation");
    let before = host.snapshot();
    for (version, discard) in [(1, true), (2, false)] {
        let options = CoreReloadOptions {
            expected_config_gen: Some(version),
            discard_runtime_mutations: discard,
            is_signal_reload: false,
        };
        let result = host.reload_controlled(options, ALLOW_STOP_WITHOUT_RECOVERY, || {
            panic!("a rejected reservation must not prepare the candidate")
        });
        assert!(
            matches!(
                result,
                Err(CoreReloadError::Conflict {
                    current_config_gen: 2,
                    has_runtime_mutations: true
                })
            ),
            "{result:?}"
        );
        assert_kept(&fixture, &mut host, &before, &mut pair);
    }
    drop(pair);
    stop(host, fixture);
}

#[test]
fn recovery_permission_does_not_shorten_a_zero_deadline_protected_drain() {
    let fixture = UdpReloadFixture::new("zero-grace");
    let original = stream_config(&fixture, 1);
    let mut host = start(&fixture, &original);
    let mut first = fixture.live_tunnel(b"protected");
    let prepare = || fixture.prepare(&original.to_string());
    let after = host
        .reload_controlled(CoreReloadOptions::default(), RECOVERY_ONLY, prepare)
        .expect("resumable TCP handoff without a recovery source");
    assert_eq!(after.draining_generations, 1);
    let mut next = fixture.live_tunnel(b"current");
    assert_blocked(
        host.reload_with(CoreReloadOptions::default(), prepare),
        CoreReloadBlock::DrainingLimit {
            limit: 1,
            draining: 1,
        },
    );
    check(&mut first);
    check(&mut next);
    drop((first, next));
    await_drains(&mut host, 0);
    stop(host, fixture);
}
