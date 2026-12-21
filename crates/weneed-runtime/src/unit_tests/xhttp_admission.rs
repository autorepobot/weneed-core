// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};

const BOUND: Duration = Duration::from_secs(30);

fn start(protocol: &str, settings: &Value) -> (CoreInstance, SocketAddr) {
    let listener = crate::test_ports::reserve_v4_tcp().expect("reserve XHTTP listener");
    let address = listener.local_addr().expect("listener address");
    let cfg = json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"front","protocol":protocol,
            "listen":{"address":"127.0.0.1","port":address.port()},
            "settings":settings,
            "transport":{"type":"xhttp","settings":{
                "httpVersions":["h1"],"mode":"auto","path":"/auth/"
            }}}],
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    let poll = Duration::from_millis(10);
    let hs = crate::SocksHandshakePolicy::new(BOUND, poll).expect("handshake timeout");
    let session = crate::SocksSessionPolicy::new(hs, BOUND, poll).expect("session policy");
    let limits =
        crate::SocksListenerPolicy::new(1, 8, poll, BOUND, session).expect("one pending handshake");
    let prepared = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&cfg.to_string()).expect("XHTTP configuration"),
        FirstAddress,
        PlatformNetwork::default(),
        CoreHostPolicy::new(1, limits, poll, poll, BOUND).expect("host policy"),
    )
    .prepare()
    .expect("prepare XHTTP inbound");
    drop(listener);
    (prepared.start().expect("start XHTTP inbound"), address)
}

fn open(address: SocketAddr, prefix: Option<u8>) -> (BufReader<TcpStream>, String) {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).expect("connect");
    socket.set_read_timeout(Some(BOUND)).expect("read timeout");
    socket
        .set_write_timeout(Some(BOUND))
        .expect("write timeout");
    let pad = "X".repeat(120);
    let mut request = format!(
        "POST /auth/?x_padding={pad} HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n"
    ).into_bytes();
    if let Some(first) = prefix {
        request.extend_from_slice(&[b'1', b'\r', b'\n', first, b'\r', b'\n']);
    }
    socket.write_all(&request).expect("write XHTTP admission request");
    let mut reader = BufReader::new(socket);
    let mut status = String::new();
    reader.read_line(&mut status).expect("XHTTP response");
    (reader, status)
}

fn pending(protocol: &str, settings: &Value) {
    let (core, address) = start(protocol, settings);
    let prefix = if protocol == "vless" { 0 } else { b'a' };
    let (first, status) = open(address, Some(prefix));
    assert!(status.starts_with("HTTP/1.1 200 "), "{protocol} {status:?}");
    let until = Instant::now() + BOUND;
    loop {
        let snapshot = core
            .control()
            .native_raw_socks_snapshot()
            .expect("active owner");
        // Both the carrier and the inner stream are live. Only the latter is authenticating.
        if snapshot.registry_entries == 2 && snapshot.handshakes == 0 {
            break;
        }
        assert!(Instant::now() < until, "{protocol} {snapshot:?}");
        std::thread::yield_now();
    }
    // Admission is decided at the end of the headers. The rejected connection
    // can close immediately after sending 503, before any body write.
    let (second, status) = open(address, None);
    drop((first, second));
    let report = core.shutdown().expect("shutdown");
    assert!(report.is_clean(), "{report:?}");
    let snapshot = &report.native_raw_socks().expect("owner report").snapshot;
    assert_eq!((snapshot.registry_entries, snapshot.handshakes), (0, 0));
    assert!(status.starts_with("HTTP/1.1 503 "), "{protocol} {status:?}");
}

#[test]
fn trojan_holds_pending_slot_while_reading_header() {
    pending(
        "trojan",
        &json!({"users":[{"password":"fixture"}],"udpRelay":false}),
    );
}

#[test]
fn shadowsocks_holds_pending_slot_while_reading_salt() {
    pending(
        "shadowsocks",
        &json!({"method":"aes-128-gcm","password":"fixture","udpRelay":false}),
    );
}

#[test]
fn vless_holds_pending_slot_while_reading_identity() {
    pending(
        "vless",
        &json!({"users":[{"uuid":"11111111-2222-4333-8444-555555555555"}],"udpRelay":false}),
    );
}

#[test]
fn vmess_holds_pending_slot_while_reading_request() {
    pending(
        "vmess",
        &json!({"users":[{"uuid":"11111111-2222-4333-8444-555555555555"}],"udpRelay":false}),
    );
}
