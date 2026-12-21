// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::SocketAddr;

#[test]
fn protocol_terminal_frames_alert_once_and_report_input_failure() {
    let dir = TempDirGuard::new("terminal-frames");
    let port = free_v4_port();
    let core = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "wire", "protocol":"anytls",
                "listen":{"address":"127.0.0.1","port":port},
                "security":{"type":"none"},
                "settings":{"users":[{"password":"loopback-only","name":"probe"}]}
            }],
            "outbound":[{"tag":"local","protocol":"direct"}],
            "route":{"final":"local"}
        })
        .to_string(),
        &dir.0,
    );
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let wait = Duration::from_secs(30);
    let mut replies = Vec::new();
    for (frame, message) in [
        (
            encode_frame(Command::Settings, 0, b"v=invalid").expect("settings"),
            "invalid settings frame",
        ),
        (
            encode_frame(Command::Syn, 1, &[]).expect("syn"),
            "client did not send its settings",
        ),
        (vec![0xff, 0, 0, 0, 0, 0, 0], "invalid frame"),
    ] {
        let mut peer = TcpStream::connect_timeout(&addr, wait).expect("listening service");
        peer.set_read_timeout(Some(wait)).expect("read bound");
        peer.set_write_timeout(Some(wait)).expect("write bound");
        let mut data = authentication(b"loopback-only", &[0; 8]).expect("fixture handshake");
        data.extend_from_slice(&frame);
        peer.write_all(&data).expect("test session");
        let mut response = Vec::new();
        Read::by_ref(&mut peer)
            .take(4096)
            .read_to_end(&mut response)
            .expect("bounded EOF");
        let expected = encode_frame(Command::Alert, 0, message.as_bytes()).expect("terminal alert");
        replies.push((response, expected));
    }
    let stopped = core.shutdown().expect("host shutdown");
    let report = stopped.native_raw_socks().expect("raw service report");
    assert!(
        report.resource_cleanup_clean && !report.shutdown_bound_exceeded,
        "{report:?}"
    );
    assert_eq!(report.snapshot.reports_completed, 3);
    assert_eq!(
        report.snapshot.session_errors, 3,
        "invalid traffic counted as clean closure, wire {replies:?}"
    );
    assert_eq!(report.snapshot.directions_closed, 0);
    assert_eq!(report.snapshot.close_errors, 0);
    for (actual, expected) in replies {
        assert_eq!(actual, expected);
    }
}
