// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Saturate the stream drain allowance while cycling independent DNS sockets.
//! No system routes, DNS settings or user profiles are modified.
use super::super::query_dns_udp_a_record;
use super::{
    CoreReloadBlock, CoreReloadError, UdpReloadFixture, apply, await_drains, check, start,
};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, UdpSocket};

use super::super::directory::{Extra, fixture, stop};

#[test]
fn mixed_cleanup_never_recursively_removes_unowned_files() {
    let fixture = fixture();
    let (generation, reservation) = Generation::reserve(&fixture, 1, 1);
    drop(reservation);
    let host = start(&fixture, &generation.document);
    let directory = fixture.dir.clone();
    let other = directory.join("external.note");
    std::fs::write(&other, b"retained").expect("place a foreign sentinel");
    let failure =
        stop(host, fixture, None).expect_err("the foreign file keeps the directory alive");
    assert_eq!(failure.kind(), std::io::ErrorKind::DirectoryNotEmpty);
    assert_eq!(
        std::fs::read(&other).expect("preserve the foreign sentinel"),
        b"retained",
    );
    std::fs::remove_file(other).expect("release the sentinel");
    std::fs::remove_dir(directory).expect("release the empty fixture");
}

struct Generation {
    document: Value,
    address: Ipv4Addr,
    port: u16,
}

impl Generation {
    fn reserve(fixture: &UdpReloadFixture, id: u8, limit: usize) -> (Self, UdpSocket) {
        let guard = crate::test_ports::reserve_v4_udp();
        let port = guard.local_addr().expect("DNS port").port();
        let address = Ipv4Addr::new(192, 0, 2, id);
        let mut document: Value = serde_json::from_str(&fixture.config(&address.to_string()))
            .expect("loopback host configuration");
        document["inbound"][1]["listen"]["port"] = json!(port);
        document["general"]["limits"] = json!({"maxDrainingGenerations":limit});
        document["general"]["lifecycle"] = json!({
            "reloadDrainSecs":0, "shutdownDrainSecs":0, "startupTimeoutSecs":30
        });
        (
            Self {
                document,
                address,
                port,
            },
            guard,
        )
    }

    fn verify_dns(&self) {
        assert_eq!(
            query_dns_udp_a_record(self.port, self.port),
            self.address,
            "DNS answer must belong to the selected generation"
        );
    }
}

#[test]
fn saturated_generations_preserve_udp_and_isolate_a_second_host() {
    const LIMIT: usize = 8;
    let first = fixture();
    let (mut active, reserved) = Generation::reserve(&first, 1, LIMIT);
    drop(reserved);
    let mut host = start(&first, &active.document);
    let mut retiring = Vec::with_capacity(LIMIT);
    for ordinal in 1..=LIMIT {
        active.verify_dns();
        retiring.push(first.live_tunnel(b"retained"));
        let (next, reservation) = Generation::reserve(
            &first,
            u8::try_from(ordinal + 1).expect("test address"),
            LIMIT,
        );
        drop(reservation);
        let current = apply(&first, &mut host, &next.document, false).expect("mixed handoff");
        assert_eq!(current.draining_generations, ordinal, "{current:?}");
        active = next;
    }
    active.verify_dns();
    let mut live = first.live_tunnel(b"current");
    let before = host.snapshot();
    let (mut pending, guard) = Generation::reserve(&first, 10, LIMIT);
    let log = first.dir.join(Extra::CandidateLog.name());
    pending.document["general"]["log"]["runtime"]["outputs"][0]["path"] = json!(log);
    assert!(!log.exists());
    drop(guard);
    let blocked = apply(&first, &mut host, &pending.document, false)
        .expect_err("the next handoff requires a ninth retiring generation");
    assert!(
        matches!(
            blocked,
            CoreReloadError::Blocked(CoreReloadBlock::DrainingLimit {
                limit: LIMIT,
                draining: LIMIT
            })
        ),
        "{blocked:?}"
    );
    let after = host.snapshot();
    assert_eq!(before.config_gen, after.config_gen);
    assert_eq!(before.listener_addrs, after.listener_addrs);
    assert_eq!(after.draining_generations, LIMIT);
    assert!(!log.exists(), "blocked candidate must not activate its log");
    let unclaimed =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, pending.port)).expect("blocked socket not published");

    // The second instance must retain its own generation allowance and API state.
    let second = fixture();
    let (other, reservation) = Generation::reserve(&second, 21, 1);
    drop(reservation);
    let mut independent = start(&second, &other.document);
    other.verify_dns();
    let mut protected = second.live_tunnel(b"independent");
    let (fresh, reservation) = Generation::reserve(&second, 22, 1);
    drop(reservation);
    let switched =
        apply(&second, &mut independent, &fresh.document, false).expect("independent quota");
    assert_eq!(switched.draining_generations, 1);
    fresh.verify_dns();
    active.verify_dns();
    check(&mut live);
    for stream in &mut retiring {
        check(stream);
    }
    drop(retiring.swap_remove(LIMIT / 2));
    await_drains(&mut host, LIMIT - 1);
    drop(unclaimed);
    let published =
        apply(&first, &mut host, &pending.document, false).expect("reuse one returned slot");
    assert_eq!(published.config_gen, before.config_gen + 1);
    assert_eq!(published.draining_generations, LIMIT);
    pending.verify_dns();
    check(&mut live);
    check(&mut protected);
    fresh.verify_dns();
    assert_eq!(independent.current_config_gen(), switched.config_gen);
    drop((protected, live, retiring));
    await_drains(&mut independent, 0);
    await_drains(&mut host, 0);
    stop(independent, second, None).expect("release the independent host");
    stop(host, first, Some(Extra::CandidateLog)).expect("release the mixed host");
}
