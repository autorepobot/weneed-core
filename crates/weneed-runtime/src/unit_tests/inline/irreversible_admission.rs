// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Only an overlapping listener that cannot be resumed or rebuilt needs
//! both grants. An unrelated DNS socket must not block a reversible pause.

use super::super::{ALLOW_STOP_WITHOUT_RECOVERY, query_dns_tcp_a_record, query_dns_udp_a_record};
use super::*;
use crate::{CoreReloadPermissions, CoreReloadResource};
use std::net::Ipv4Addr;

fn document(fixture: &UdpReloadFixture, tcp: u16, include_udp: bool) -> Value {
    let mut doc: Value = serde_json::from_str(&fixture.config("127.0.0.1")).expect("DNS config");
    let inbound = doc["inbound"].as_array_mut().expect("inbounds");
    if !include_udp {
        inbound.retain(|item| item["tag"] != "dns-udp");
    }
    inbound.push(json!({
        "tag":"dns-tcp", "protocol":"dns",
        "listen":{"address":"127.0.0.1","port":tcp,"networks":["tcp"]}
    }));
    doc
}

fn expect_old(fixture: &UdpReloadFixture, dns: u16, include_udp: bool) {
    assert_eq!(query_dns_tcp_a_record(dns, 0x7a01), Ipv4Addr::LOCALHOST);
    if include_udp {
        assert_eq!(
            query_dns_udp_a_record(fixture.dns_port, 0x7a02),
            Ipv4Addr::LOCALHOST
        );
    }
    drop(fixture.live_tunnel(b"old service accepts new connections"));
}

fn verify_protection(include_udp: bool, failed_factory: bool) {
    let fixture = UdpReloadFixture::new("non-resumable-admission");
    let dns = super::super::free_loopback_port();
    let original = document(&fixture, dns, include_udp);
    let (plan, lifecycle) = fixture
        .prepare(&original.to_string())
        .expect("prepare predecessor");
    let (plan, reason) = if failed_factory {
        (
            plan.with_recovery_source(|| None),
            CoreReloadRecovery::PreparationFailed,
        )
    } else {
        (plan, CoreReloadRecovery::Unavailable)
    };
    let mut host = CoreReloadHost::new(plan.start().expect("start predecessor"), lifecycle);
    let before = host.snapshot();
    let mut pair = fixture.live_tunnel(b"old connection");
    let blocker = crate::test_ports::reserve_v4_tcp().expect("hold candidate-only API");
    let mut candidate = document(&fixture, dns, false);
    candidate["general"]["api"] = json!({
        "enabled": true, "readOnly":true,"protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":blocker.local_addr().expect("address").port()}
    });
    let resource = CoreReloadResource::NonResumableListener;
    for (interrupt, extra) in [(false, false), (false, true), (true, false)] {
        let permissions = CoreReloadPermissions {
            allow_interruption: interrupt,
            allow_without_recovery: extra,
        };
        let expected = if interrupt {
            CoreReloadBlock::RecoveryRequired { resource, reason }
        } else {
            CoreReloadBlock::InterruptionRequired(resource)
        };
        let error = apply(&fixture, &mut host, &candidate, permissions)
            .expect_err("cannot risk losing admission");
        assert!(
            matches!(error, CoreReloadError::Blocked(found) if found == expected),
            "{error:?}"
        );
        assert_eq!(before, host.snapshot());
        check(&mut pair);
        expect_old(&fixture, dns, include_udp);
    }
    // Releasing the admission group does not itself require cancelling
    // established sessions. A failed attempt must not publish its version.
    let failure = apply(&fixture, &mut host, &candidate, ALLOW_STOP_WITHOUT_RECOVERY)
        .expect_err("the held API address cannot start");
    let CoreReloadError::Unrecovered { receipt, failure } = failure else {
        panic!("wrong listener loss result: {failure:?}");
    };
    assert!(matches!(*failure, CoreReloadError::Start(_)));
    assert_eq!(
        receipt,
        crate::api_runtime::ApiCutoverFailure::UnrecoveredStartup {
            reason,
            outcome: reason,
            listeners_only: true,
        }
    );
    assert!(receipt.to_string().contains("stream listeners unavailable"));
    let degraded = host.snapshot();
    assert_eq!(degraded.config_gen, before.config_gen);
    assert_eq!(degraded.last_recovery, Some(reason));
    assert!(degraded.listener_addrs.is_empty());
    assert!(host.active_control().is_some());
    check(&mut pair);
    drop(blocker);
    let retry =
        apply(&fixture, &mut host, &candidate, false).expect("restore after confirmed release");
    assert_eq!(retry.config_gen, 2);
    assert_eq!(retry.last_recovery, None);
    check(&mut pair);
    expect_old(&fixture, dns, false);
    drop(pair);
    await_drains(&mut host, 0);
    stop(host, fixture);
}

#[test]
fn non_resumable_admission_requires_both_grants_without_a_fallback() {
    for include_udp in [false, true] {
        for failed_factory in [false, true] {
            verify_protection(include_udp, failed_factory);
        }
    }
}

#[test]
fn an_available_rebuild_preserves_normal_dns_reload_without_grants() {
    let fixture = UdpReloadFixture::new("recoverable-admission");
    let dns = super::super::free_loopback_port();
    let original = document(&fixture, dns, false);
    let (plan, lifecycle) = fixture
        .prepare(&original.to_string())
        .expect("prepare original");
    let directory = fixture.dir.clone();
    let text = original.to_string();
    let plan = plan.with_recovery_source(move || {
        let config = super::super::load_core_config_json_at(&text, &directory).ok()?;
        crate::ConfiguredCoreInstanceBuilder::new(
            config,
            super::super::FirstAddress,
            crate::PlatformNetwork::default(),
            super::super::test_policy(),
        )
        .prepare()
        .ok()
    });
    let mut host = CoreReloadHost::new(plan.start().expect("initial listener"), lifecycle);
    let mut old = fixture.live_tunnel(b"original");
    let blocker = crate::test_ports::reserve_v4_tcp().expect("hold candidate API");
    let mut failed = original.clone();
    failed["general"]["api"] = json!({
        "enabled":true,"readOnly":true,"protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":blocker.local_addr().expect("address").port()}
    });
    let result = apply(&fixture, &mut host, &failed, false);
    assert!(
        matches!(result, Err(CoreReloadError::Start(_))),
        "{result:?}"
    );
    assert_eq!(
        host.snapshot().last_recovery,
        Some(CoreReloadRecovery::Rebuilt)
    );
    assert_eq!(host.current_config_gen(), 1);
    check(&mut old);
    expect_old(&fixture, dns, false);
    let mut next = original;
    next["dns"]["resolvers"][0]["settings"]["entries"]["host.test"] = json!("127.0.0.9");
    let success = apply(&fixture, &mut host, &next, false).expect("no grant required");
    assert_eq!(success.config_gen, 2);
    check(&mut old);
    assert_eq!(
        query_dns_tcp_a_record(dns, 0x7a03),
        Ipv4Addr::new(127, 0, 0, 9)
    );
    drop((old, blocker));
    await_drains(&mut host, 0);
    stop(host, fixture);
}

#[test]
fn a_disjoint_auxiliary_listener_keeps_the_proxy_pause_reversible() {
    let fixture = UdpReloadFixture::new("reversible-with-dns");
    let dns = super::super::free_loopback_port();
    let mut host = start(&fixture, &document(&fixture, dns, false));
    let mut old = fixture.live_tunnel(b"held");
    let blocker = crate::test_ports::reserve_v4_tcp().expect("hold candidate API");
    let mut next = stream_config(&fixture, 2);
    next["general"]["api"] = json!({
        "enabled":true,"readOnly":true,"protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":blocker.local_addr().expect("address").port()}
    });
    let failure = apply(&fixture, &mut host, &next, false).expect_err("blocked API");
    assert!(matches!(failure, CoreReloadError::Start(_)), "{failure:?}");
    assert_eq!(
        host.snapshot().last_recovery,
        Some(CoreReloadRecovery::ListenersResumed)
    );
    assert_eq!(host.current_config_gen(), 1);
    check(&mut old);
    expect_old(&fixture, dns, false);
    drop((old, blocker));
    stop(host, fixture);
}
