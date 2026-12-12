#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "experimental-vless-raw-async")]

//! Standalone SOCKS inbound regression tests:
//! Standalone native `socks` inbounds that use `BIND`, `acceptProxyProtocol`, multi-port,
//! wildcard listen, `hostSelection`, or non-default `socketOptions` must promote to
//! `NativeVlessRawExperimental` instead of silently degrading into legacy `Sync` mode.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::json;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreSocksExecutionMode,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(15),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12)).unwrap()
}

fn test_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn free_tcp_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_echo_server() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0_u8; 256];
            if let Ok(n) = stream.read(&mut buf) {
                let _ = stream.write_all(&buf[..n]);
            }
        }
    });
    (addr, handle)
}

fn socks5_connect_and_echo(mut stream: TcpStream, target: SocketAddr, payload: &[u8]) {
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut method = [0_u8; 2];
    stream.read_exact(&mut method).unwrap();
    assert_eq!(method, [0x05, 0x00]);

    let IpAddr::V4(ip) = target.ip() else {
        panic!("expected IPv4 echo target");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).unwrap();

    let mut rep = [0_u8; 10];
    stream.read_exact(&mut rep).unwrap();
    assert_eq!(rep[0], 0x05);
    assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT must succeed, got rep={rep:?}");

    stream.write_all(payload).unwrap();
    let mut echoed = vec![0_u8; payload.len()];
    stream.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, payload);
}

#[test]
fn standalone_native_socks_bind_promotes_to_async_and_relays_passive_peer() {
    let socks_port = free_tcp_port();
    let cfg_json = json!({
        "inbound": [{
            "tag": "socks-bind",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {
                "versions": ["5"],
                "udpRelay": false,
                "bind": {
                    "enabled": true,
                    "listenAddress": "127.0.0.1",
                    "allowAnyPeer": true
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg_json.to_string()).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        test_platform(),
        test_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(
        prepared.status().socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental,
        "standalone native socks with bind.enabled must promote to native async mode"
    );

    let core = prepared.start().unwrap();
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();

    // Greeting: SOCKS5 no-auth
    client.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut greeting_reply = [0_u8; 2];
    client.read_exact(&mut greeting_reply).unwrap();
    assert_eq!(greeting_reply, [0x05, 0x00]);

    // Command 0x02 (BIND) with 0.0.0.0:0
    client
        .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();

    // 1st reply: passive listening address bound by server
    let mut first_reply = [0_u8; 10];
    client.read_exact(&mut first_reply).unwrap();
    assert_eq!(first_reply[0], 0x05);
    assert_eq!(first_reply[1], 0x00, "BIND first reply must succeed");
    assert_eq!(first_reply[3], 0x01);
    let bind_ip = Ipv4Addr::new(
        first_reply[4],
        first_reply[5],
        first_reply[6],
        first_reply[7],
    );
    let bind_port = u16::from_be_bytes([first_reply[8], first_reply[9]]);
    assert_ne!(bind_port, 0);

    // Passive peer connects to the advertised BIND port and sends data
    let peer_handle = thread::spawn(move || {
        let mut peer = TcpStream::connect((bind_ip, bind_port)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        peer.write_all(b"peer-to-client").unwrap();
        let mut back = [0_u8; 14];
        peer.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"client-to-peer");
    });

    // 2nd reply: peer accepted
    let mut second_reply = [0_u8; 10];
    client.read_exact(&mut second_reply).unwrap();
    assert_eq!(second_reply[0], 0x05);
    assert_eq!(second_reply[1], 0x00, "BIND second reply must succeed");

    let mut from_peer = [0_u8; 14];
    client.read_exact(&mut from_peer).unwrap();
    assert_eq!(&from_peer, b"peer-to-client");
    client.write_all(b"client-to-peer").unwrap();

    peer_handle.join().unwrap();
    drop(client);
    core.control().shutdown_and_wait().unwrap();
}

#[test]
fn standalone_native_socks_accept_proxy_protocol_enforced_positive_and_negative() {
    let socks_port = free_tcp_port();
    let cfg_json = json!({
        "inbound": [{
            "tag": "socks-pp",
            "protocol": "socks",
            "listen": {
                "address": "127.0.0.1",
                "port": socks_port,
                "acceptProxyProtocol": true,
                "allowUntrustedProxyProtocol": true
            },
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg_json.to_string()).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        test_platform(),
        test_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(
        prepared.status().socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental,
        "standalone native socks with acceptProxyProtocol must promote to native async mode"
    );

    let core = prepared.start().unwrap();

    // Positive: valid PROXY v1 header precedes SOCKS5 handshake
    let (echo_addr, echo_handle) = start_echo_server();
    let mut good_client = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    let pp_hdr = format!("PROXY TCP4 198.51.100.10 127.0.0.1 54321 {socks_port}\r\n");
    good_client.write_all(pp_hdr.as_bytes()).unwrap();
    socks5_connect_and_echo(good_client, echo_addr, b"hello-proxy-protocol");
    echo_handle.join().unwrap();

    // Negative: raw SOCKS5 bytes without PROXY protocol header must be rejected
    let mut bad_client = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    bad_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    bad_client.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut buf = [0_u8; 2];
    let bad_res = bad_client.read_exact(&mut buf);
    assert!(
        bad_res.is_err(),
        "raw SOCKS5 without PROXY protocol header must fail closed, got {buf:?}"
    );

    core.control().shutdown_and_wait().unwrap();
}

#[test]
fn standalone_native_socks_multi_port_promotes_and_serves_all_ports() {
    let p1 = free_tcp_port();
    let mut p2 = free_tcp_port();
    while p2 == p1 {
        p2 = free_tcp_port();
    }
    let cfg_json = json!({
        "inbound": [{
            "tag": "socks-multi",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": format!("{p1},{p2}")},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg_json.to_string()).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        test_platform(),
        test_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(
        prepared.status().socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental,
        "standalone native socks with multi-port must promote to native async mode"
    );

    let core = prepared.start().unwrap();
    for (idx, port) in [p1, p2].into_iter().enumerate() {
        let (echo_addr, echo_handle) = start_echo_server();
        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let msg = format!("multi-port-{idx}");
        socks5_connect_and_echo(client, echo_addr, msg.as_bytes());
        echo_handle.join().unwrap();
    }
    core.control().shutdown_and_wait().unwrap();
}

#[test]
fn standalone_native_socks_wildcard_socket_options_and_host_selection_promote_while_plain_sync_preserved() {
    // 1. Wildcard listen address ("0.0.0.0")
    let p_any = free_tcp_port();
    let cfg_any = json!({
        "inbound": [{
            "tag": "socks-any",
            "protocol": "socks",
            "listen": {"address": "0.0.0.0", "port": p_any},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let prep_any = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&cfg_any.to_string()).unwrap(),
        FirstAddress,
        test_platform(),
        test_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(
        prep_any.status().socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );

    // 2. Non-default socketOptions (tcpNoDelay)
    let p_opt = free_tcp_port();
    let cfg_opt = json!({
        "inbound": [{
            "tag": "socks-opt",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": p_opt, "tcpNoDelay": false},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let prep_opt = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&cfg_opt.to_string()).unwrap(),
        FirstAddress,
        test_platform(),
        test_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(
        prep_opt.status().socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );

    // 3. hostSelection address expression
    let p_hs = free_tcp_port();
    let cfg_hs = json!({
        "inbound": [{
            "tag": "socks-hs",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1/32", "port": p_hs},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let prep_hs = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&cfg_hs.to_string()).unwrap(),
        FirstAddress,
        test_platform(),
        test_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(
        prep_hs.status().socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );

    // 4. Negative/baseline: plain single-port loopback SOCKS without async-only features stays Sync
    let p_plain = free_tcp_port();
    let cfg_plain = json!({
        "inbound": [{
            "tag": "socks-plain",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": p_plain},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let prep_plain = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&cfg_plain.to_string()).unwrap(),
        FirstAddress,
        test_platform(),
        test_policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(
        prep_plain.status().socks_execution_mode(),
        CoreSocksExecutionMode::Sync
    );
}
