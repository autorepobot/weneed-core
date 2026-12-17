// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The last response may depend on the request EOF and vice versa.
//! Verify both through real SOCKS and framed `VMess` carriers.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

use super::{TEST_UUID, free_v4_port, socks5_tcp_connect};
use crate::loopback::{BOUND, core_policy};
use crate::{ConfiguredCoreInstanceBuilder, CoreInstance, PlatformNetwork};

fn start(settings: &Value) -> CoreInstance {
    let plan = parse_native_config_json(&settings.to_string()).expect("loopback configuration");
    ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        PlatformNetwork::default(),
        core_policy()
            .with_session_record_capacity(4)
            .expect("reports"),
    )
    .prepare()
    .expect("prepare")
    .start()
    .expect("start")
}

#[cfg(feature = "transport-ws")]
fn finish_websocket(core: CoreInstance, inbound: bool) {
    let deadline = Instant::now() + BOUND;
    let control = core.control();
    loop {
        let state = control.native_raw_socks_snapshot().expect("core state");
        if state.active == 0 && state.tasks_joined == 1 && state.reports_completed == 1 {
            assert_eq!(state.session_errors, 0, "{state:?}");
            assert_eq!(state.close_errors, 0, "{state:?}");
            break;
        }
        assert!(Instant::now() < deadline, "stuck connection: {state:?}");
        std::thread::park_timeout(Duration::from_millis(10));
    }
    let totals = control.native_session_totals().expect("generation totals");
    let (observed, other) = if inbound {
        (&totals.inbound_ws, &totals.ws)
    } else {
        (&totals.ws, &totals.inbound_ws)
    };
    assert_eq!(other.observed, 0, "mixed inbound and outbound accounting");
    assert_eq!(observed.observed, 1, "{observed:?}");
    assert_eq!(observed.protocol_closed, 1, "{observed:?}");
    assert_eq!(observed.peer_close, 1, "{observed:?}");
    assert_eq!(observed.completed, 1, "{observed:?}");
    assert!(observed.first_failures.groups().is_empty(), "{observed:?}");
    let report = core.shutdown().expect("stop");
    assert!(report.is_clean(), "{report:?}");
}

#[cfg(feature = "transport-mkcp")]
fn finish_mkcp(core: CoreInstance, inbound: bool) {
    let deadline = Instant::now() + BOUND;
    let control = core.control();
    loop {
        let state = control.native_raw_socks_snapshot().expect("core state");
        // The server accepts UDP sessions in the mKCP listener. The client
        // owns the SOCKS frontend and a separately joined datagram driver.
        let expected = usize::from(!inbound);
        let retired = inbound
            || state.mkcp.is_some_and(|drivers| {
                drivers.clean() && drivers.started == 1 && drivers.peer_terminated == 1
            });
        if retired
            && state.active == 0
            && state.tasks_joined == expected
            && state.reports_completed == expected
        {
            assert_eq!(state.session_errors, 0, "{state:?}");
            assert_eq!(state.close_errors, 0, "{state:?}");
            break;
        }
        assert!(Instant::now() < deadline, "stuck connection: {state:?}");
        std::thread::park_timeout(Duration::from_millis(10));
    }
    let report = core.shutdown().expect("stop");
    assert!(report.is_clean(), "{report:?}");
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).expect("bounded accept");
    let end = Instant::now() + BOUND;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).expect("blocking stream");
                return stream;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                std::thread::park_timeout(Duration::from_millis(10));
            }
            Err(e) => panic!("loopback target did not receive a connection: {e}"),
        }
    }
}

fn exercise(
    client_first: bool,
    port: u16,
    carrier: &Value,
    security: Option<(Value, Value)>,
    finish: fn(CoreInstance, bool),
) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("target");
    let front = free_v4_port();
    let general = json!({"schema":{"major":1,"minor":0},
        "connectionPolicy":{"downlinkOnlySecs":40,"uplinkOnlySecs":40},
        "lifecycle":{"shutdownDrainSecs":0}});
    let mut server = json!({
        "general":general,
        "inbound":[{"tag":"in","protocol":"vmess","listen":{"address":"127.0.0.1","port":port},
            "settings":{"users":[{"uuid":TEST_UUID}]},"transport":carrier}],
        "outbound":[{"tag":"local","protocol":"direct"}],"route":{"final":"local"}
    });
    let mut client = json!({
        "general":general,
        "inbound":[{"tag":"app","protocol":"socks","listen":{"address":"127.0.0.1","port":front},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"relay","protocol":"vmess","server":{"address":"127.0.0.1","port":port},
            "settings":{"uuid":TEST_UUID,"cipher":"aes-128-gcm"},"transport":carrier}],
        "route":{"final":"relay"}
    });
    if let Some((inbound, outbound)) = security {
        server["inbound"][0]["security"] = inbound;
        client["outbound"][0]["security"] = outbound;
    }
    let server = start(&server);
    let client = start(&client);
    let mut app = socks5_tcp_connect(
        front,
        Ipv4Addr::LOCALHOST,
        target.local_addr().expect("addr").port(),
    );
    app.write_all(b"begin").expect("first data");
    let mut peer = accept(&target);
    for stream in [&app, &peer] {
        stream.set_read_timeout(Some(BOUND)).expect("read timeout");
        stream
            .set_write_timeout(Some(BOUND))
            .expect("write timeout");
    }
    let mut prefix = [0; 5];
    peer.read_exact(&mut prefix).expect("read request");
    assert_eq!(&prefix, b"begin");
    peer.write_all(b"ready").expect("first reply");
    app.read_exact(&mut prefix).expect("read reply");
    assert_eq!(&prefix, b"ready");
    let (first, last) = if client_first {
        (&mut app, &mut peer)
    } else {
        (&mut peer, &mut app)
    };
    first.shutdown(Shutdown::Write).expect("signal EOF");
    assert_eq!(last.read(&mut [0; 1]).expect("receive directional EOF"), 0);
    let trailing = (0..131_089_u32)
        .map(|index| index.to_be_bytes()[3])
        .collect::<Vec<_>>();
    last.write_all(&trailing).expect("send after observing EOF");
    last.shutdown(Shutdown::Write).expect("second EOF");
    let mut received = vec![0; trailing.len()];
    first
        .read_exact(&mut received)
        .expect("receive data sent after EOF");
    assert_eq!(received, trailing);
    assert_eq!(
        first.read(&mut [0; 1]).expect("complete second direction"),
        0
    );
    drop((app, peer, target));
    finish(client, false);
    finish(server, true);
}

#[cfg(feature = "transport-ws")]
fn websocket(client_first: bool) {
    let carrier = json!({"type":"ws","settings":{"path":"/two-directions"}});
    exercise(
        client_first,
        free_v4_port(),
        &carrier,
        None,
        finish_websocket,
    );
}

#[cfg(feature = "transport-mkcp")]
fn mkcp(client_first: bool, tls: bool) {
    let security = tls.then(|| {
        let name = "framed.test";
        let pki = super::build_carrier_test_pki(name);
        let server = json!({"type":"tls", "settings": {
            "certificates":[{"cert":pki.server_cert, "key":pki.server_key}]
        }});
        let client = json!({"type":"tls", "settings": {
            "serverName":name,"trust":{"caCerts":[pki.ca]},"trustAutoReload":false
        }});
        (server, client)
    });
    let carrier = json!({"type":"mkcp", "settings":{"mtu":1350, "ttiMs":50}});
    exercise(
        client_first,
        crate::test_ports::free_v4_udp_port(),
        &carrier,
        security,
        finish_mkcp,
    );
}

#[cfg(feature = "transport-ws")]
#[test]
fn websocket_upload_eof_allows_a_final_reply() {
    websocket(true);
}

#[cfg(feature = "transport-ws")]
#[test]
fn websocket_response_eof_allows_a_final_request() {
    websocket(false);
}

#[cfg(feature = "transport-mkcp")]
#[test]
fn mkcp_upload_eof_allows_a_final_reply() {
    mkcp(true, false);
}

#[cfg(feature = "transport-mkcp")]
#[test]
fn mkcp_response_eof_allows_a_final_request() {
    mkcp(false, false);
}

#[cfg(feature = "transport-mkcp")]
#[test]
fn mkcp_tls_exchanges_both_alerts_after_upload_terminal() {
    mkcp(true, true);
}

#[cfg(feature = "transport-mkcp")]
#[test]
fn mkcp_tls_exchanges_both_alerts_after_response_terminal() {
    mkcp(false, true);
}
