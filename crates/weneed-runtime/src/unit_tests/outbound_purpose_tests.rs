// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A real loopback request must traverse the selected server for each caller.
//! Only the proxy server knows the port of the HTTP fixture. Connecting directly to
//! the advertised address cannot return a rule set, a probe success or a payload.

use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use weneed_config_adapter::parse_native_config_json;
use weneed_platform_net::test_support::SocketWorker;
use weneed_routing_core::FirstAddress;

use super::{ScriptedHttpResponse, handle_http_io, socks_inbound};
use crate::loopback::{BOUND, core_policy};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreInstance, PlatformNetwork,
    PlatformNetworkCoverage,
};

const UUID: &str = "b2fd7b8e-fd29-4cff-8273-dcdba8731ee8";

#[cfg(any(feature = "transport-tuic", feature = "transport-hysteria2"))]
#[path = "outbound_retirement_tests.rs"]
mod idle_retirement;

#[cfg(all(feature = "quic", feature = "transport-nowhere"))]
#[path = "nowhere_quic_sessions.rs"]
mod nowhere_quic_sessions;

struct HttpPeer {
    port: u16,
    worker: SocketWorker<io::Result<Vec<String>>>,
}

fn respond(request: &super::RecordedHttpRequest) -> ScriptedHttpResponse {
    match request.path.as_str() {
        "/rules" => ScriptedHttpResponse::ok(b"127.0.0.1/32\n", None, None),
        "/application" => ScriptedHttpResponse::ok(b"forwarded", None, None),
        "/probe" => ScriptedHttpResponse {
            status: 204,
            reason: "No Content",
            headers: Vec::new(),
            body: Vec::new(),
        },
        other => panic!("unexpected HTTP path {other}"),
    }
}

impl HttpPeer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("HTTP peer");
        let port = listener.local_addr().expect("peer address").port();
        listener.set_nonblocking(true).expect("nonblocking accept");
        let worker = SocketWorker::spawn("outbound-purpose-peer", move |stop| {
            let requests = Mutex::new(Vec::new());
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false)?;
                        stream.set_read_timeout(Some(BOUND))?;
                        stream.set_write_timeout(Some(BOUND))?;
                        handle_http_io(&mut stream, false, &requests, &respond)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::park_timeout(Duration::from_millis(5));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            let observed = requests.into_inner().expect("recorded paths");
            Ok(observed.into_iter().map(|req| req.path).collect())
        });
        Self { port, worker }
    }

    fn finish(self) {
        let mut observed = self
            .worker
            .finish()
            .expect("join HTTP fixture")
            .expect("HTTP exchange");
        observed.sort();
        assert_eq!(observed, ["/application", "/probe", "/rules"]);
    }
}

fn prepare(config: &Value) -> crate::PreparedCorePlan {
    let plan = parse_native_config_json(&config.to_string()).expect("valid loopback configuration");
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, core_policy())
        .prepare()
        .expect("prepare loopback core")
}

fn reserve_tcp() -> (u16, TcpListener) {
    let listener = crate::test_ports::reserve_v4_tcp().expect("reserve TCP listener");
    (listener.local_addr().expect("TCP reservation").port(), listener)
}

#[cfg(any(
    feature = "transport-hysteria2",
    feature = "transport-tuic",
    feature = "transport-mkcp",
    feature = "udp-relay"
))]
fn reserve_udp() -> (u16, std::net::UdpSocket) {
    let socket = crate::test_ports::reserve_v4_udp();
    (socket.local_addr().expect("UDP reservation").port(), socket)
}

fn start(config: &Value, reservation: impl Sized) -> CoreInstance {
    let prepared = prepare(config);
    drop(reservation);
    prepared.start().expect("start loopback core")
}

fn application(socks: SocketAddr, advertised: u16) -> io::Result<()> {
    let mut stream = TcpStream::connect_timeout(&socks, BOUND)?;
    stream.set_read_timeout(Some(BOUND))?;
    stream.set_write_timeout(Some(BOUND))?;
    stream.write_all(&[5, 1, 0])?;
    let mut auth = [0; 2];
    stream.read_exact(&mut auth)?;
    assert_eq!(auth, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&advertised.to_be_bytes());
    request.extend_from_slice(
        b"GET /application HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    stream.write_all(&request)?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply)?;
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let mut response = Vec::new();
    stream.take(8192).read_to_end(&mut response)?;
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"), "response: {response:?}");
    assert!(response.ends_with(b"\r\n\r\nforwarded"), "response: {response:?}");
    Ok(())
}

fn wait_for_measurement(core: &CoreInstance, upstream: &CoreInstance) {
    let started = Instant::now();
    let deadline = started + BOUND;
    let control = core.control();
    let diagnostics = || format!(
        "elapsed={:?}, client={:?}, server={:?}",
        started.elapsed(),
        control.native_raw_socks_snapshot(),
        upstream.control().native_raw_socks_snapshot(),
    );
    loop {
        let groups = control.outbound_group_snapshots();
        let group = groups
            .iter()
            .find(|g| g.tag == "checked")
            .expect("probe group");
        assert_eq!(group.members.len(), 1);
        let member = &group.members[0];
        assert_eq!(member.tag, "pilot");
        assert_eq!(
            member.consecutive_failures, 0,
            "failed health check: {member:?}, {}", diagnostics()
        );
        if member.last_rtt_ms.is_some() {
            assert!(member.healthy);
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "missing probe result: {member:?}, {}", diagnostics());
        std::thread::park_timeout(remaining.min(Duration::from_millis(10)));
    }
}

fn clean_shutdown(core: CoreInstance) {
    let report = core.shutdown().expect("join core");
    assert!(report.is_clean(), "unclean stop: {report:?}");
    if let Some(raw) = report.native_raw_socks() {
        assert!(raw.resource_cleanup_clean);
        assert_eq!(raw.snapshot.establishment_attempts, 0);
        assert_eq!(raw.snapshot.raw_io, 0);
    }
}

fn prepare_download(
    mut server: Value,
    client: &mut Value,
    peer_port: u16,
    reservation: impl Sized,
) -> (CoreInstance, TcpListener, TcpListener) {
    let trap = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve direct path");
    let advertised = trap.local_addr().expect("advertised HTTP peer");
    let general = json!({
        "schema":{"major":1, "minor":0},
        "lifecycle":{"shutdownDrainSecs":0, "startupTimeoutSecs":30}
    });
    server["general"] = general.clone();
    server["outbound"] = json!([{"tag":"local","protocol":"direct"}]);
    server["route"] = json!({
        "rules":[{"when":{"dstPort":[advertised.port()]},
            "action":{"type":"route","outbound":"local","overridePort":peer_port}}],
        "final":"local"
    });
    let upstream = start(&server, reservation);

    let (port, socks) = reserve_tcp();
    client["general"] = general;
    client["inbound"] = json!([socks_inbound("application", port, None)]);
    client["ruleSets"] = json!([{
        "tag":"downloaded","type":"remote",
        "settings":{"format":"textIp", "url":format!("http://{advertised}/rules"),
            "detour":"pilot","updateIntervalSecs":0}
    }]);
    (upstream, trap, socks)
}

fn exercise(server: Value, mut client: Value, reservation: impl Sized) {
    let peer = HttpPeer::start();
    let (upstream, trap, listener) = prepare_download(server, &mut client, peer.port, reservation);
    let socks = listener.local_addr().expect("application address");
    let advertised = trap.local_addr().expect("advertised port");
    client["outbound"]
        .as_array_mut()
        .expect("outbounds")
        .push(json!({
            "tag":"checked", "group":"urlTest",
            "settings":{"members":["pilot"],"healthCheck":{
                "url":format!("http://{advertised}/probe"), "intervalSecs":300, "timeoutSecs":20
            }}
        }));
    // The application is admitted only when the downloaded rule has actually gone live.
    client["route"] = json!({
        "rules":[
            {"when":{"ruleSet":["downloaded"]}, "action":{"type":"route","outbound":"checked"}},
            {"action":{"type":"reject"}}
        ],
        "final":"checked"
    });
    let downstream = start(&client, listener);
    assert!(downstream.listener_addrs().contains(&socks), "wrong application listener");
    // Force the first shared carrier to be created by a health probe.
    wait_for_measurement(&downstream, &upstream);
    application(socks, advertised.port()).expect("SOCKS application exchange");
    peer.finish();
    #[cfg(feature = "quic")]
    if matches!(client["outbound"][0]["protocol"].as_str(), Some("tuic" | "hysteria2")) {
        let live = downstream
            .control()
            .native_raw_socks_snapshot()
            .and_then(|snapshot| snapshot.quic)
            .expect("native pool telemetry is available while running");
        assert!(live.connections_established >= 1, "{live:?}");
        assert!(live.streams_opened >= 2, "probe and application: {live:?}");
        assert!(live.sockets_opened >= 1, "{live:?}");
        assert_eq!(live.task_failures, 0, "{live:?}");
    }
    clean_shutdown(downstream);
    clean_shutdown(upstream);
    trap.set_nonblocking(true).expect("inspect direct path");
    assert!(matches!(trap.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

fn proxy_pair(protocol: &str, port: u16, account: &Value) -> (Value, Value) {
    let server = json!({"inbound":[{
        "tag":"peer","protocol":protocol,"listen":{"address":"127.0.0.1","port":port},
        "settings":{"users":[account],"udpRelay":false}
    }]});
    let mut client = json!({"outbound":[{
        "tag":"pilot","protocol":protocol,"server":{"address":"127.0.0.1","port":port},
        "settings":account
    }]});
    client["outbound"][0]["settings"]["udpRelay"] = json!(false);
    (server, client)
}

fn secure(server: &mut Value, client: &mut Value, quic: bool) {
    let tls = rcgen::generate_simple_self_signed(vec!["loopback.test".to_owned()])
        .expect("ephemeral loopback certificate");
    let cert = super::pem_encode("CERTIFICATE", tls.cert.der());
    let key = super::pem_encode("PRIVATE KEY", &tls.signing_key.serialize_der());
    server["inbound"][0]["security"] = json!({
        "type":"tls","settings":{"certificates":[{"cert":cert, "key":key}]}
    });
    client["outbound"][0]["security"] = json!({
        "type":"tls","settings":{"serverName":"loopback.test","trust":{"caCerts":[cert]}}
    });
    if quic {
        server["inbound"][0]["security"]["settings"]["alpn"] = json!(["h3"]);
        client["outbound"][0]["security"]["settings"]["alpn"] = json!(["h3"]);
    }
}

#[cfg(feature = "transport-anytls")]
#[test]
fn anytls_application_health_and_rule_download() {
    let (port, reservation) = reserve_tcp();
    let (mut server, mut client) = proxy_pair(
        "anytls",
        port,
        &json!({"password":"test-only"}),
    );
    secure(&mut server, &mut client, false);
    exercise(server, client, reservation);
}

#[cfg(feature = "transport-tuic")]
#[test]
fn tuic_application_health_and_rule_download() {
    let (port, reservation) = reserve_udp();
    let (mut server, mut client) = proxy_pair(
        "tuic",
        port,
        &json!({"uuid":UUID, "password":"test-only"}),
    );
    secure(&mut server, &mut client, true);
    exercise(server, client, reservation);
}

#[cfg(feature = "transport-hysteria2")]
#[test]
fn hysteria2_application_health_and_rule_download() {
    let (port, reservation) = reserve_udp();
    let (mut server, mut client) = proxy_pair(
        "hysteria2",
        port,
        &json!({"password":"test-only"}),
    );
    server["inbound"][0]["settings"]["users"][0]["name"] = json!("sample");
    secure(&mut server, &mut client, true);
    exercise(server, client, reservation);
}

#[cfg(feature = "transport-mkcp")]
#[test]
fn mkcp_probe_before_application_retires_all_drivers() {
    let (port, reservation) = reserve_udp();
    let (mut server, mut client) = proxy_pair(
        "vless",
        port,
        &json!({"uuid":UUID}),
    );
    let transport = json!({"type":"mkcp", "settings":{"seed":"loopback-mkcp"}});
    server["inbound"][0]["transport"] = transport.clone();
    client["outbound"][0]["transport"] = transport;
    exercise(server, client, reservation);
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn xhttp_probe_before_application_retires_the_shared_h2_parent() {
    let (port, reservation) = reserve_tcp();
    let (mut server, mut client) = proxy_pair("vless", port, &json!({"uuid":UUID}));
    server["inbound"][0]["transport"] = json!({
        "type":"xhttp", "settings":{"path":"/pilot","httpVersions":["h2"],"mode":"auto"}
    });
    client["outbound"][0]["transport"] = json!({
        "type":"xhttp", "settings":{"path":"/pilot","httpVersion":"h2","mode":"stream-up",
            "xmux":{"maxConnections":1, "maxStreamsPerConnection":8}}
    });
    exercise(server, client, reservation);
}

#[test]
fn vmess_application_health_and_rule_download() {
    let (port, reservation) = reserve_tcp();
    let (server, mut client) = proxy_pair("vmess", port, &json!({"uuid":UUID}));
    client["outbound"][0]["settings"]["cipher"] = json!("aes-128-gcm");
    exercise(server, client, reservation);
}

#[cfg(feature = "transport-ws")]
#[test]
fn vmess_websocket_application_health_and_rule_download() {
    let (port, reservation) = reserve_tcp();
    let (mut server, mut client) = proxy_pair("vmess", port, &json!({"uuid":UUID}));
    let transport = json!({"type":"ws", "settings":{"path":"/pilot"}});
    server["inbound"][0]["transport"] = transport.clone();
    client["outbound"][0]["transport"] = transport;
    client["outbound"][0]["settings"]["cipher"] = json!("chacha20-poly1305");
    exercise(server, client, reservation);
}

#[cfg(feature = "udp-relay")]
fn wireguard_pair(port: u16) -> (Value, Value) {
    use crate::wireguard::crypto::WgSecretKey;
    use base64ct::{Base64, Encoding};
    let pair = |seed: u8| {
        let raw = [seed; 32];
        let public = WgSecretKey::from_raw_bytes(raw)
            .expect("test key")
            .public_key()
            .expect("test public key");
        (Base64::encode_string(&raw), Base64::encode_string(&public))
    };
    let (server_secret, server_public) = pair(17);
    let (client_secret, client_public) = pair(37);
    let server = json!({"endpoints":[{"tag":"peer","type":"wireguard","settings":{
        "privateKey":server_secret, "address":["10.44.0.2/24"], "acceptInbound":true,
        "listen":{"address":"127.0.0.1","port":port},
        "peers":[{"publicKey":client_public,"allowedIps":["10.44.0.1/32"]}]
    }}]});
    let client = json!({"outbound":[],"endpoints":[{"tag":"pilot","type":"wireguard","settings":{
        "privateKey":client_secret, "address":["10.44.0.1/24"],
        "peers":[{"publicKey":server_public,"endpoint":{"address":"127.0.0.1","port":port},
            "allowedIps":["0.0.0.0/0"]}]
    }}]});
    (server, client)
}

#[cfg(feature = "udp-relay")]
#[test]
fn wireguard_application_health_and_rule_download() {
    let (port, reservation) = reserve_udp();
    let (server, client) = wireguard_pair(port);
    exercise(server, client, reservation);
}

#[cfg(feature = "udp-relay")]
#[test]
fn failed_cold_download_retires_the_prepared_wireguard_executor() {
    let (port, reservation) = reserve_udp();
    let (server, mut client) = wireguard_pair(port);
    let peer = super::LoopbackHttpServer::spawn(None, |_| {
        ScriptedHttpResponse::ok(b"invalid-cidr\n", None, None)
    });
    let (upstream, _trap, listener) = prepare_download(server, &mut client, peer.addr.port(), reservation);
    client["route"] = json!({
        "rules":[{"when":{"ruleSet":["downloaded"]}, "action":{"type":"reject"}}],
        "final":"pilot"
    });
    let prepared = prepare(&client);
    // Exercise rollback inside an embedded host without nesting runtime shutdown.
    let runtime = tokio::runtime::Builder::new_current_thread().build().expect("host runtime");
    let result = {
        let _entered = runtime.enter();
        drop(listener);
        prepared.start().expect_err("reject the downloaded payload")
    };
    assert!(matches!(result.failure(), crate::CoreStartFailure::RuleSets { .. }));
    assert_eq!(peer.requests().len(), 1, "the peer must see the cold request");
    assert_eq!(result.report().cleanup_failures(), &[]);
    assert!(!result.report().shutdown_bound_exceeded());
    clean_shutdown(upstream);
}

fn assert_health_probe_closes_upstream_cleanly(mut server: Value, mut client: Value, reservation: TcpListener) {
    let http_srv = super::LoopbackHttpServer::spawn(None, |_| ScriptedHttpResponse {
        status: 204,
        reason: "No Content",
        headers: Vec::new(),
        body: Vec::new(),
    });
    server["general"] = json!({"schema": {"major": 1, "minor": 0}});
    server["outbound"] = json!([{"tag": "direct", "protocol": "direct"}]);
    server["route"] = json!({"final": "direct"});
    let upstream = start(&server, reservation);

    client["general"] = json!({"schema": {"major": 1, "minor": 0}});
    let (port, listener) = reserve_tcp();
    client["inbound"] = json!([socks_inbound("socks-in", port, None)]);
    client["outbound"]
        .as_array_mut()
        .expect("outbound array")
        .push(json!({
            "tag": "checked",
            "group": "urlTest",
            "settings": {
                "members": ["pilot"],
                "healthCheck": {
                    "url": format!("http://{}/generate_204", http_srv.addr),
                    "intervalSecs": 300,
                    "timeoutSecs": 20
                }
            }
        }));
    client["route"] = json!({"final": "checked"});
    let downstream = start(&client, listener);
    wait_for_measurement(&downstream, &upstream);

    let deadline = Instant::now() + BOUND;
    let snapshot = loop {
        if let Some(snap) = upstream.control().native_raw_socks_snapshot()
            && snap.reports_completed >= 1
        {
            break snap;
        }
        assert!(
            Instant::now() < deadline,
            "upstream proxy server did not record completed health probe session"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        snapshot.directions_closed >= 1,
        "expected upstream health probe to end with DirectionsClosed, got {snapshot:?}"
    );
    assert_eq!(
        snapshot.session_errors, 0,
        "upstream health probe must not record ConnectionReset/UnexpectedEof, got {snapshot:?}"
    );
    assert_eq!(
        snapshot.close_errors, 0,
        "upstream health probe must close without close_errors, got {snapshot:?}"
    );
    clean_shutdown(downstream);
    clean_shutdown(upstream);
}

#[test]
fn vless_tls_health_probe_closes_upstream_session_cleanly() {
    let (port, reservation) = reserve_tcp();
    let (mut server, mut client) = proxy_pair("vless", port, &json!({"uuid": UUID}));
    secure(&mut server, &mut client, false);
    assert_health_probe_closes_upstream_cleanly(server, client, reservation);
}

#[cfg(feature = "transport-nowhere")]
#[test]
fn nowhere_tls_health_probe_closes_upstream_session_cleanly() {
    let (port, reservation) = reserve_tcp();
    let tls = rcgen::generate_simple_self_signed(vec!["loopback.test".to_owned()])
        .expect("ephemeral loopback certificate");
    let cert = super::pem_encode("CERTIFICATE", tls.cert.der());
    let key = super::pem_encode("PRIVATE KEY", &tls.signing_key.serialize_der());
    let shared_key = "00112233445566778899aabbccddeeff";
    let server = json!({
        "inbound": [{
            "tag": "peer",
            "protocol": "nowhere",
            "listen": [{"address": "127.0.0.1", "port": port, "networks": ["tcp"]}],
            "settings": {
                "carriers": ["tls"],
                "key": shared_key,
                "udpRelay": false,
                "morph": {"enabled": false}
            },
            "security": {"type": "tls", "settings": {"certificates": [{"cert": cert, "key": key}]}}
        }]
    });
    let client = json!({
        "outbound": [{
            "tag": "pilot",
            "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": port},
            "settings": {
                "carrier": "tls",
                "key": shared_key,
                "udpRelay": false,
                "morph": {"enabled": false}
            },
            "security": {
                "type": "tls",
                "settings": {"serverName": "loopback.test", "trust": {"caCerts": [cert]}}
            }
        }]
    });
    assert_health_probe_closes_upstream_cleanly(server, client, reservation);
}
