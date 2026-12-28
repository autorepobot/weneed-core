// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Attribute one echo at a time, before urlTest or fallback can reuse the same leaf.
use super::{Duration, Instant, SocketAddr, socks5_connect_target, thread};
use crate::{AsyncRawSocksSessionTermination, CoreControl, CoreNativeRawSocksSessionRecord};
use std::io::{Read, Write};
use std::net::TcpStream;

fn connect_member(socks_port: u16, target_port: u16, member: &str) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        // A cold endpoint may reject CONNECT. Never replay a submitted payload.
        match socks5_connect_target(socks_port, "127.0.0.1", target_port) {
            Ok(stream) => return stream,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "SOCKS CONNECT to {member} via {socks_port} for {target_port} failed: {error:?}"
                );
                thread::park_timeout(Duration::from_millis(25));
            }
        }
    }
}

fn wait_for_report(
    control: &CoreControl,
    member: &str,
    peer: SocketAddr,
) -> CoreNativeRawSocksSessionRecord {
    let start = Instant::now();
    loop {
        while let Some(record) = control.take_native_raw_socks_session() {
            if record.peer_addr == peer {
                return record;
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "missing terminal report for {member} peer={peer} after {:?}: raw={:?} stats={:?}",
            start.elapsed(),
            control.native_raw_socks_snapshot(),
            control.stats_snapshot(),
        );
        thread::park_timeout(Duration::from_millis(5));
    }
}

pub(super) fn check_echo(
    control: &CoreControl,
    socks_port: u16,
    target_port: u16,
    member: &str,
    payload: &[u8],
) {
    let mut stream = connect_member(socks_port, target_port, member);
    let peer = stream.local_addr().expect("identify SOCKS client");
    let before = control.stats_snapshot();
    stream
        .write_all(payload)
        .and_then(|()| stream.flush())
        .unwrap_or_else(|error| panic!("selector {member} peer={peer} write failed: {error:?}"));
    let mut echoed = vec![0; payload.len()];
    stream.read_exact(&mut echoed).unwrap_or_else(|error| {
        panic!(
            "selector {member} peer={peer} read failed: {error:?}, stats={:?}",
            control.stats_snapshot()
        )
    });
    assert_eq!(echoed, payload, "wrong echo for {member} peer={peer}");

    // The selector can change independently of an established connection.
    let live = control.stats_snapshot();
    let routed = live
        .active_connections
        .iter()
        .find(|c| c.source == Some(peer));
    assert_eq!(
        routed.map(|c| (c.inbound_tag.as_deref(), c.outbound_tag.as_deref())),
        Some((Some("in-sel"), Some(member))),
        "wrong selector route for {member} peer={peer}: {live:?}"
    );
    drop(stream);

    // SOCKS commits cumulative bytes before publishing this client's report.
    let record = wait_for_report(control, member, peer);
    let after = control.stats_snapshot();
    let report = &record.report;
    let bytes = u64::try_from(payload.len()).expect("selector payload length fits in u64");
    assert_eq!(
        (
            report.result,
            report.close_error,
            report.counters.uplink.committed_bytes,
            report.counters.downlink.committed_bytes
        ),
        (
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            None,
            bytes,
            bytes
        ),
        "unexpected terminal report for {member} peer={peer}: {record:?}"
    );
    for (tag, prior, current) in [
        (
            "in-sel",
            before.inbound.get("in-sel"),
            after.inbound.get("in-sel"),
        ),
        (
            member,
            before.outbound.get(member),
            after.outbound.get(member),
        ),
    ] {
        let prior = prior.copied().unwrap_or_default();
        assert_eq!(
            current.map(|c| (c.uplink_bytes, c.downlink_bytes)),
            Some((prior.uplink_bytes + bytes, prior.downlink_bytes + bytes)),
            "wrong {tag} totals for {member} peer={peer} session={}: before={before:?} after={after:?}",
            record.id,
        );
    }
    eprintln!(
        "ACCOUNTED member={member} peer={peer} session={} echo={bytes} up={} down={} terminal={:?}",
        record.id,
        report.counters.uplink.committed_bytes,
        report.counters.downlink.committed_bytes,
        report.result
    );
}
