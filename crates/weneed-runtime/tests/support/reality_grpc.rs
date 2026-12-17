// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_protocols::inbound::transport::{
    PreparedTransport, TransportRequirements, validate_reality_transport_alpn,
    validate_tls_transport_alpn,
};

const SNI: &str = "grpc.test";

fn check_grpc_transport(server: &Value, dir: &Path) {
    let parsed = load_core_config_json_at(&server.to_string(), dir).expect("parse gRPC server");
    let prepared = PreparedTransport::prepare(
        &parsed.inbounds()[0],
        test_policy(),
        parsed.quic(),
        parsed.quic_limits(),
        TransportRequirements::default(),
    )
    .expect("prepare gRPC server");
    for alpn in [None, Some(b"http/1.1".as_slice()), Some(b"h2".as_slice())] {
        assert!(validate_reality_transport_alpn(&prepared.transport, alpn).is_ok());
        assert_eq!(
            validate_tls_transport_alpn(&prepared.transport, alpn).is_ok(),
            alpn == Some(b"h2".as_slice())
        );
    }
}

fn run_pair(protocol: &str, multi: bool) {
    let dir = TempDirGuard::new("reality-grpc");
    let echo = EchoTcpServer::start();
    let pki = build_test_pki(&[SNI]);
    let target = CamouflageTlsServer::start(&pki, Vec::new(), 0, Vec::new());
    let (private, public) = generate_reality_keypair(SNI, TEST_SHORT_ID);
    let bind = weneed_protocols::test_ports::reserve_v4_tcp().expect("reserve server");
    let front = weneed_protocols::test_ports::reserve_v4_tcp().expect("reserve frontend");
    let port = bind.local_addr().expect("server address").port();
    let local = front.local_addr().expect("frontend address").port();
    let account = match protocol {
        "trojan" => json!({"password":"fixture"}),
        "shadowsocks" => json!({"method":"aes-128-gcm","password":"fixture"}),
        _ => json!({"uuid":TEST_UUID}),
    };
    let users = if protocol == "shadowsocks" {
        account.clone()
    } else {
        json!({"users":[account]})
    };
    let general = json!({"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}});
    let server = json!({
        "general":general,
        "inbound":[{"tag":"in","protocol":protocol,
            "listen":{"address":"127.0.0.1","port":port},
            "settings":users,
            "transport":{"type":"grpc","settings":{"serviceName":"RpcLoopback"}},
            "security":server_reality(target.port, SNI, &private, json!({}))}],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    });
    let client = json!({
        "general":general,
        "inbound":[{"tag":"socks","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":local},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"out","protocol":protocol,
            "server":{"address":"127.0.0.1","port":port},
            "settings":account,
            "transport":{"type":"grpc","settings":{"serviceName":"RpcLoopback","multiMode":multi}},
            "security":client_reality(SNI, &public, Some("chrome"), None)}],
        "route":{"final":"out"}
    });
    check_grpc_transport(&server, &dir.0);
    drop(bind);
    let server = start_native_core(&server.to_string(), &dir.0);
    drop(front);
    let client = start_native_core(&client.to_string(), &dir.0);
    let payload = format!("grpc-{protocol}-{multi}").into_bytes();
    let echoed = socks5_tcp_echo(local, Ipv4Addr::LOCALHOST, echo.port, &payload);
    let client_report = client.shutdown().expect("client shutdown");
    let server_report = server.shutdown().expect("server shutdown");
    assert!(client_report.is_clean(), "{protocol} {client_report:?}");
    assert!(server_report.is_clean(), "{protocol} {server_report:?}");
    assert_eq!(echoed.expect("gRPC over REALITY without ALPN"), payload);
    assert!(!target.take_offers().is_empty());
}

#[test]
fn trojan() {
    for multi in [false, true] {
        run_pair("trojan", multi);
    }
}

#[test]
fn shadowsocks() {
    for multi in [false, true] {
        run_pair("shadowsocks", multi);
    }
}

#[test]
fn vmess() {
    for multi in [false, true] {
        run_pair("vmess", multi);
    }
}

#[test]
fn vless() {
    for multi in [false, true] {
        run_pair("vless", multi);
    }
}
