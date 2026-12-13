// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_config_adapter::{RealityPlan, StreamSecurityPlan, parse_native_config_json};
use weneed_runtime::{CancellationToken, EstablishedRealityClient, RealityClientConnector};

const SNI: &str = "xhttp.test";

fn reject_h2_preface(config: &Value, port: u16, pki: &TestCaAndLeaf) {
    let parsed = parse_native_config_json(&config.to_string()).unwrap();
    let StreamSecurityPlan::Reality(RealityPlan::Client(plan)) =
        parsed.outbounds()[0].stream().unwrap().security()
    else {
        panic!("expected REALITY");
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca_der.clone()).unwrap();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let connector = RealityClientConnector::from_plan_with_platform_and_alpn(
        plan,
        [26, 6, 27],
        provider,
        verifier,
        weneed_xhttp::reality_client::native_tests::deadlines(),
        PlatformNetwork::default(),
        &[b"http/1.1"],
    )
    .unwrap();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let EstablishedRealityClient::RealityAuthenticated(stream) = connector
        .connect(address, CancellationToken::new())
        .unwrap()
    else {
        panic!("unexpected fallback");
    };
    assert_eq!(stream.negotiated_alpn(), None);
    let (mut socket, mut connection, ..) = stream.into_async_parts().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut tls = rustls::Stream::new(connection.connection_mut(), &mut socket);
    // Include an empty SETTINGS frame. An accidentally enabled H2 service
    // would send its own SETTINGS before receiving any HTTP request.
    tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .unwrap();
    tls.flush().unwrap();
    match tls.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
            ) => {}
        other => panic!("H1-only listener must reject H2 before SETTINGS: {other:?}"),
    }
}

fn endpoints(protocol: &str, port: u16, dest: u16) -> (Value, Value) {
    let (private, public) = generate_reality_keypair(SNI, TEST_SHORT_ID);
    let user = match protocol {
        "trojan" => json!({"password": "test-password"}),
        "shadowsocks" => json!({"method": "aes-128-gcm", "password": "test-password"}),
        _ => json!({"uuid": TEST_UUID}),
    };
    let settings = if protocol == "shadowsocks" {
        user.clone()
    } else {
        json!({"users": [user]})
    };
    let server = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "in", "protocol": protocol,
            "listen": {"address":"127.0.0.1","port":port},
            "transport": {"type":"xhttp","settings":{"path":"/x/","httpVersions":["h1"]}},
            "security": server_reality(dest, SNI, &private, json!({})),
            "settings": settings
        }],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    let client = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag":"local","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":free_v4_port()},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound": [{
            "tag":"out","protocol":protocol,"settings":user,
            "server":{"address":"127.0.0.1","port":port},
            "transport":{"type":"xhttp","settings":{"path":"/x/","httpVersion":"h1"}},
            "security":client_reality(SNI, &public, Some("chrome"), None)
        }],
        "route":{"final":"out"}
    });
    (server, client)
}

fn exchange(client: &Value, dir: &Path, echo: &EchoTcpServer) {
    let port = u16::try_from(client["inbound"][0]["listen"]["port"].as_u64().unwrap()).unwrap();
    let core = start_core_default_client(&client.to_string(), dir);
    wait_for_listener_alive(&core);
    let payload = b"xhttp-reality-echo";
    assert_eq!(
        socks5_tcp_echo(port, Ipv4Addr::LOCALHOST, echo.port, payload).unwrap(),
        payload
    );
}

#[test]
fn h1_only_reality_accepts_h1_and_closes_h2_on_every_listener() {
    let dir = TempDirGuard::new("xhttp-reality-h1");
    let echo = EchoTcpServer::start();
    let pki = build_test_pki(&[SNI]);
    let dest =
        CamouflageTlsServer::start(&pki, vec![b"h2".to_vec(), b"http/1.1".to_vec()], 0, vec![]);
    for (protocol, mode) in [
        ("vless", CoreSocksExecutionMode::NativeVlessRawExperimental),
        ("vmess", CoreSocksExecutionMode::NativeVlessRawExperimental),
        (
            "vless",
            CoreSocksExecutionMode::NativeVlessRawServerExperimental,
        ),
        ("trojan", CoreSocksExecutionMode::NativeVlessRawExperimental),
        ("shadowsocks", CoreSocksExecutionMode::NativeVlessRawExperimental),
    ] {
        let port = free_v4_port();
        let (server, client) = endpoints(protocol, port, dest.port);
        let parsed = parse_native_config_json(&server.to_string()).unwrap();
        if matches!(protocol, "vless" | "vmess") {
            use weneed_protocols::vmess_inbound_transports::{
                prepare_transport_and_security, validate_reality_transport_alpn,
            };
            let (_, transport) = prepare_transport_and_security(
                &parsed.inbounds()[0],
                false,
                test_policy(),
                parsed.quic(),
                parsed.quic_limits(),
            )
            .unwrap();
            assert!(validate_reality_transport_alpn(&transport, None).is_ok());
            assert!(validate_reality_transport_alpn(&transport, Some(b"http/1.1")).is_ok());
            assert!(validate_reality_transport_alpn(&transport, Some(b"h2")).is_err());
        }
        eprintln!("testing {protocol} {mode:?}");
        let _server = start_core_with_mode(&server.to_string(), &dir.0, mode);
        reject_h2_preface(&client, port, &pki);
        exchange(&client, &dir.0, &echo);
        dest.assert_offers(&[b"http/1.1"]);
    }
}

#[test]
fn split_reality_offers_follow_each_leg_independently() {
    const DOWNLOAD: &str = "download.xhttp.test";
    let dir = TempDirGuard::new("xhttp-reality-split");
    let echo = EchoTcpServer::start();
    let pki = build_test_pki(&[SNI, DOWNLOAD]);
    let dest =
        CamouflageTlsServer::start(&pki, vec![b"h2".to_vec(), b"http/1.1".to_vec()], 0, vec![]);
    let port = free_v4_port();
    let (mut server, mut client) = endpoints("vless", port, dest.port);
    server["inbound"][0]["security"]["settings"]["serverNames"] = json!([SNI, DOWNLOAD]);
    server["inbound"][0]["transport"]["settings"]["httpVersions"] = json!(["h1", "h2"]);
    let _server = start_core_default_client(&server.to_string(), &dir.0);
    for (up, down) in [("auto", "h1"), ("h1", "h2")] {
        let mut security = client["outbound"][0]["security"].clone();
        security["settings"]["serverName"] = json!(DOWNLOAD);
        let settings = &mut client["outbound"][0]["transport"]["settings"];
        settings["httpVersion"] = json!(up);
        settings["download"] = json!({
            "server": {"address":"127.0.0.1","port":port},
            "httpVersion":down, "security":security
        });
        exchange(&client, &dir.0, &echo);
        let offers = dest.take_offers();
        for (name, version) in [(SNI, up), (DOWNLOAD, down)] {
            let expected: &[&[u8]] = if version == "h1" {
                &[b"http/1.1"]
            } else {
                &[b"h2", b"http/1.1"]
            };
            assert!(
                offers.iter().any(|offer| offer.server_name == name),
                "{offers:?}"
            );
            for offer in offers.iter().filter(|offer| offer.server_name == name) {
                assert_eq!(offer.protocols, expected, "{name} {version}");
            }
        }
    }
}
