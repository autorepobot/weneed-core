#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-ws",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp"
))]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use serde_json::{Value, json};
use weneed_config_adapter::{load_core_config_json_at, trojan_password_sha224_hex};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const SS2022_PSK: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d42b_e2e_{name}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_v4_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct EchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d42b-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = vec![0u8; 8192];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = stream.flush();
                                }
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => break,
                    }
                }
                for h in workers {
                    let _ = h.join();
                }
            })
            .unwrap();
        Self {
            port,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for EchoTcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(20),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 2,
            max_streams_per_connection: 64,
        })
}

fn start_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::Sync)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

fn socks5_tcp_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(4)))?;
    s.set_write_timeout(Some(Duration::from_secs(4)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth)?;
    if auth != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "socks5 auth mismatch",
        ));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks reply {}", rep[1])));
    }
    s.write_all(payload)?;
    s.flush()?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out)?;
    Ok(out)
}

fn socks5_tcp_echo_retry(socks_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match socks5_tcp_echo(socks_port, target_port, payload) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(35)),
            Err(err) => panic!("socks5_tcp_echo_retry(port={socks_port}) failed: {err}"),
        }
    }
}

fn socks5_assert_blocked(socks_port: u16, target_port: u16, ctx: &str) {
    // Once sibling SOCKS port on the same client Core has succeeded, listeners are up;
    // a rejected flow must fail to echo within timeout.
    if let Ok(got) = socks5_tcp_echo(socks_port, target_port, b"should-reject") {
        panic!("{ctx}: expected route reject, but echoed {got:?}");
    }
}

fn route_allow_src_else_reject(allowed_cidr: &str) -> Value {
    json!({
        "rules": [
            {
                "when": {"srcIp": [allowed_cidr]},
                "action": {"type": "route", "outbound": "direct"}
            },
            {
                "when": {"network": ["tcp", "udp"]},
                "action": {"type": "reject"}
            }
        ],
        "final": "direct"
    })
}

fn inbound_settings_for(protocol: &str) -> Value {
    match protocol {
        "vless" | "vmess" => json!({"users": [{"uuid": TEST_UUID}]}),
        "trojan" => json!({"users": [{"password": "pw"}]}),
        "shadowsocks" => json!({"method": "2022-blake3-aes-128-gcm", "password": SS2022_PSK}),
        other => unreachable!("unsupported protocol {other}"),
    }
}

fn outbound_settings_for(protocol: &str) -> Value {
    match protocol {
        "vless" | "vmess" => json!({"uuid": TEST_UUID}),
        "trojan" => json!({"password": "pw"}),
        "shadowsocks" => json!({"method": "2022-blake3-aes-128-gcm", "password": SS2022_PSK}),
        other => unreachable!("unsupported protocol {other}"),
    }
}

fn server_transport(kind: &str, trusted_proxies: &[&str]) -> Value {
    match kind {
        "ws" => json!({
            "type": "ws",
            "settings": {"path": "/ws", "trustedXForwardedFor": trusted_proxies}
        }),
        "httpupgrade" => json!({
            "type": "httpupgrade",
            "settings": {"path": "/hu", "trustedXForwardedFor": trusted_proxies}
        }),
        "http-h1" => json!({
            "type": "http",
            "settings": {
                "path": "/h",
                "httpVersions": ["h1"],
                "trustedXForwardedFor": trusted_proxies
            }
        }),
        "http-h2" => json!({
            "type": "http",
            "settings": {
                "path": "/h",
                "httpVersions": ["h2"],
                "trustedXForwardedFor": trusted_proxies
            }
        }),
        "xhttp-stream-one" | "xhttp-packet-up" => json!({
            "type": "xhttp",
            "settings": {
                "path": "/x",
                "mode": "auto",
                "httpVersions": ["h1", "h2"],
                "trustedXForwardedFor": trusted_proxies
            }
        }),
        other => unreachable!("unsupported transport {other}"),
    }
}

fn client_transport(kind: &str, xff: Option<&str>) -> Value {
    let headers = match xff {
        Some(v) => json!({"X-Forwarded-For": v}),
        None => json!({}),
    };
    match kind {
        "ws" => json!({
            "type": "ws",
            "settings": {"path": "/ws", "headers": headers}
        }),
        "httpupgrade" => json!({
            "type": "httpupgrade",
            "settings": {"path": "/hu", "headers": headers}
        }),
        "http-h1" => json!({
            "type": "http",
            "settings": {"path": "/h", "httpVersion": "h1", "headers": headers}
        }),
        "http-h2" => json!({
            "type": "http",
            "settings": {"path": "/h", "httpVersion": "h2", "headers": headers}
        }),
        "xhttp-stream-one" => json!({
            "type": "xhttp",
            "settings": {"path": "/x", "mode": "stream-one", "httpVersion": "h1", "headers": headers}
        }),
        "xhttp-packet-up" => json!({
            "type": "xhttp",
            "settings": {"path": "/x", "mode": "packet-up", "httpVersion": "h2", "headers": headers}
        }),
        other => unreachable!("unsupported transport {other}"),
    }
}

fn build_client_outbound(tag: &str, protocol: &str, srv_port: u16, transport: &Value) -> Value {
    let mut obj = json!({
        "tag": tag,
        "protocol": protocol,
        "server": {"address": "127.0.0.1", "port": srv_port},
        "settings": outbound_settings_for(protocol),
        "transport": transport
    });
    if protocol == "trojan" {
        obj["security"] = json!({"type": "none"});
    }
    obj
}

fn run_core_matrix_case(protocol: &str, transport_kind: &str, echo_port: u16, dir: &Path) {
    let srv_port = free_v4_port();
    let p_ok = free_v4_port();
    let p_bad = free_v4_port();
    let p_missing = free_v4_port();
    let p_malformed = free_v4_port();

    // 1. Topology A: trusted proxy 127.0.0.1/32, allow 198.51.100.77/32, reject all else.
    let srv_a = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "in-a",
            "protocol": protocol,
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "settings": inbound_settings_for(protocol),
            "transport": server_transport(transport_kind, &["127.0.0.1/32"])
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": route_allow_src_else_reject("198.51.100.77/32")
    });
    let cli_a = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "s-ok", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": p_ok}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "s-bad", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": p_bad}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "s-miss", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": p_missing}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "s-mal", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": p_malformed}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [
            build_client_outbound("o-ok", protocol, srv_port, &client_transport(transport_kind, Some("203.0.113.1, 198.51.100.77, 127.0.0.1"))),
            build_client_outbound("o-bad", protocol, srv_port, &client_transport(transport_kind, Some("198.51.100.77, 198.51.100.88, 127.0.0.1"))),
            build_client_outbound("o-miss", protocol, srv_port, &client_transport(transport_kind, None)),
            build_client_outbound("o-mal", protocol, srv_port, &client_transport(transport_kind, Some("198.51.100.77, not-an-ip, 127.0.0.1")))
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["s-ok"]}, "action": {"type": "route", "outbound": "o-ok"}},
                {"when": {"inbound": ["s-bad"]}, "action": {"type": "route", "outbound": "o-bad"}},
                {"when": {"inbound": ["s-miss"]}, "action": {"type": "route", "outbound": "o-miss"}},
                {"when": {"inbound": ["s-mal"]}, "action": {"type": "route", "outbound": "o-mal"}}
            ],
            "final": "o-ok"
        }
    });

    let s = start_core(&srv_a.to_string(), dir);
    let c = start_core(&cli_a.to_string(), dir);
    let msg = format!("ok-{protocol}-{transport_kind}");
    assert_eq!(
        socks5_tcp_echo_retry(p_ok, echo_port, msg.as_bytes()),
        msg.as_bytes(),
        "{protocol}/{transport_kind} right-to-left XFF allow failed"
    );
    socks5_assert_blocked(p_bad, echo_port, &format!("{protocol}/{transport_kind} wrong XFF"));
    socks5_assert_blocked(p_missing, echo_port, &format!("{protocol}/{transport_kind} missing XFF"));
    socks5_assert_blocked(p_malformed, echo_port, &format!("{protocol}/{transport_kind} malformed XFF"));
    let _ = c.shutdown();
    let _ = s.shutdown();
}

#[test]
fn trusted_xff_core_to_core_matrix() {
    let dir = TempDirGuard::new("matrix");
    let echo = EchoTcpServer::start();

    for (proto, transports) in [
        ("vless", ["ws", "httpupgrade", "http-h1", "http-h2", "xhttp-stream-one", "xhttp-packet-up"].as_slice()),
        ("vmess", ["ws", "httpupgrade", "http-h2", "xhttp-stream-one", "xhttp-packet-up"].as_slice()),
        ("trojan", ["ws", "httpupgrade", "http-h1", "http-h2", "xhttp-stream-one", "xhttp-packet-up"].as_slice()),
        ("shadowsocks", ["ws", "httpupgrade", "http-h2", "xhttp-stream-one"].as_slice()),
    ] {
        for transport in transports {
            run_core_matrix_case(proto, transport, echo.port, &dir.0);
        }
    }

    // Topology B (R15-P1-01 fail-closed UnverifiedProxy must NOT match srcIp=127.0.0.1/32)
    // + Topology C (untrusted peer ignores spoofed XFF).
    for (label, trusted_list, rule_cidr, xff_val, should_pass) in [
        ("r15-p1-01-missing-must-not-match-physical", &["127.0.0.1/32"][..], "127.0.0.1/32", None, false),
        ("r15-p1-01-malformed-must-not-match-physical", &["127.0.0.1/32"][..], "127.0.0.1/32", Some("garbage"), false),
        ("untrusted-peer-ignores-spoofed-xff", &["10.0.0.0/8"][..], "198.51.100.77/32", Some("198.51.100.77"), false),
        ("untrusted-peer-matches-physical", &["10.0.0.0/8"][..], "127.0.0.1/32", Some("198.51.100.77"), true),
    ] {
        for proto in ["vless", "trojan", "vmess", "shadowsocks"] {
            let srv_port = free_v4_port();
            let cli_port = free_v4_port();
            let srv = start_core(
                &json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "in-s",
                        "protocol": proto,
                        "listen": {"address": "127.0.0.1", "port": srv_port},
                        "settings": inbound_settings_for(proto),
                        "transport": server_transport("ws", trusted_list)
                    }],
                    "outbound": [{"tag": "direct", "protocol": "direct"}],
                    "route": route_allow_src_else_reject(rule_cidr)
                })
                .to_string(),
                &dir.0,
            );
            let cli = start_core(
                &json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "local",
                        "protocol": "socks",
                        "listen": {"address": "127.0.0.1", "port": cli_port},
                        "settings": {"versions": ["5"], "udpRelay": false}
                    }],
                    "outbound": [
                        build_client_outbound("out-ws", proto, srv_port, &client_transport("ws", xff_val))
                    ],
                    "route": {"final": "out-ws"}
                })
                .to_string(),
                &dir.0,
            );
            if should_pass {
                assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, b"ok"), b"ok");
            } else {
                // Probe server port readiness, then verify SOCKS fails closed.
                let deadline = Instant::now() + Duration::from_secs(5);
                while TcpStream::connect((Ipv4Addr::LOCALHOST, cli_port)).is_err() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(20));
                }
                socks5_assert_blocked(cli_port, echo.port, &format!("{label}/{proto}"));
            }
            let _ = cli.shutdown();
            let _ = srv.shutdown();
        }
    }
}

fn encode_vless_tcp_req(target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    let uuid = TEST_UUID
        .replace('-', "")
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    out.push(0x00);
    out.extend_from_slice(&uuid);
    out.push(0x00); // addon len = 0
    out.push(0x01); // cmd = TCP
    out.extend_from_slice(&target_port.to_be_bytes());
    out.push(0x01); // IPv4
    out.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    out.extend_from_slice(payload);
    out
}

fn encode_trojan_tcp_req(target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(70 + payload.len());
    out.extend_from_slice(&trojan_password_sha224_hex("pw"));
    out.extend_from_slice(b"\r\n");
    out.push(0x01); // CONNECT
    out.push(0x01); // IPv4
    out.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    out.extend_from_slice(&target_port.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    out
}

fn encode_grpc_gun_frame(data: &[u8]) -> Bytes {
    let mut proto = BytesMut::with_capacity(1 + 5 + data.len());
    proto.put_u8(0x0a);
    let mut len = data.len();
    while len >= 0x80 {
        proto.put_u8(u8::try_from(len & 0x7f).unwrap() | 0x80);
        len >>= 7;
    }
    proto.put_u8(u8::try_from(len).unwrap());
    proto.extend_from_slice(data);

    let mut frame = BytesMut::with_capacity(5 + proto.len());
    frame.put_u8(0x00);
    frame.put_u32(u32::try_from(proto.len()).unwrap());
    frame.extend_from_slice(&proto);
    frame.freeze()
}

fn decode_all_grpc_gun_payloads(buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= buf.len() {
        if buf[pos] != 0x00 {
            break;
        }
        let msg_len = u32::from_be_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]) as usize;
        if pos + 5 + msg_len > buf.len() {
            break;
        }
        let msg = &buf[pos + 5..pos + 5 + msg_len];
        pos += 5 + msg_len;
        if msg.is_empty() || msg[0] != 0x0a {
            continue;
        }
        let mut idx = 1;
        let mut field_len = 0usize;
        let mut shift = 0usize;
        while idx < msg.len() {
            let b = msg[idx];
            idx += 1;
            field_len |= ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                if idx + field_len <= msg.len() {
                    out.extend_from_slice(&msg[idx..idx + field_len]);
                }
                break;
            }
            shift += 7;
        }
    }
    out
}

async fn connect_h2_retry(port: u16) -> h2::client::SendRequest<Bytes> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(sock) = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await
            && let Ok((sender, conn)) = h2::client::handshake(sock).await
        {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            return sender;
        }
        assert!(tokio::time::Instant::now() < deadline, "h2 connect timeout on {port}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying per-stream HTTP/2 and per-RPC gRPC X-Forwarded-For isolation on shared connections"
)]
fn http_h2_and_grpc_per_stream_xff_on_single_connection() {
    let dir = TempDirGuard::new("h2_grpc_shared");
    let echo = EchoTcpServer::start();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // 1. Trojan HTTP/2 (`http`) + VLESS/Trojan gRPC (`grpc`): multiple streams on ONE shared H2 TCP conn!
    let http_port = free_v4_port();
    let http_srv = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "trojan-h2-in",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": http_port},
                "settings": {"users": [{"password": "pw"}]},
                "transport": {
                    "type": "http",
                    "settings": {"path": "/h2", "httpVersions": ["h2"], "trustedXForwardedFor": ["127.0.0.1/32"]}
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": route_allow_src_else_reject("198.51.100.77/32")
        })
        .to_string(),
        &dir.0,
    );

    rt.block_on(async {
        let mut h2 = connect_h2_retry(http_port).await;

        // Stream 1 on shared conn: allowed XFF
        let req1 = http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://127.0.0.1/h2")
            .header("x-forwarded-for", "198.51.100.77, 127.0.0.1")
            .body(())
            .unwrap();
        let (resp1_f, mut send1) = h2.send_request(req1, false).unwrap();
        send1
            .send_data(Bytes::from(encode_trojan_tcp_req(echo.port, b"h2-stream1")), true)
            .unwrap();
        let mut resp1 = resp1_f.await.unwrap();
        assert_eq!(resp1.status(), 200);
        let chunk = resp1.body_mut().data().await.unwrap().unwrap();
        assert_eq!(chunk.as_ref(), b"h2-stream1");

        // Stream 2 on SAME shared conn: different denied XFF must reject!
        let req2 = http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://127.0.0.1/h2")
            .header("x-forwarded-for", "198.51.100.88")
            .body(())
            .unwrap();
        let (resp2_f, mut send2) = h2.send_request(req2, false).unwrap();
        send2
            .send_data(Bytes::from(encode_trojan_tcp_req(echo.port, b"h2-stream2")), true)
            .unwrap();
        if let Ok(mut resp2) = resp2_f.await
            && resp2.status() == 200
            && let Some(Ok(data)) = resp2.body_mut().data().await
        {
            panic!("denied H2 stream unexpectedly echoed {data:?}");
        }
    });
    let _ = http_srv.shutdown();

    // 2. gRPC per-RPC XFF on VLESS and Trojan (shared H2 conn)
    for proto in ["vless", "trojan"] {
        let grpc_port = free_v4_port();
        let grpc_srv = start_core(
            &json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "grpc-in",
                    "protocol": proto,
                    "listen": {"address": "127.0.0.1", "port": grpc_port},
                    "settings": inbound_settings_for(proto),
                    "transport": {
                        "type": "grpc",
                        "settings": {"trustedXForwardedFor": ["127.0.0.1/32"]}
                    }
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": route_allow_src_else_reject("198.51.100.77/32")
            })
            .to_string(),
            &dir.0,
        );

        rt.block_on(async {
            let mut h2 = connect_h2_retry(grpc_port).await;
            let req_ok = http::Request::builder()
                .method(http::Method::POST)
                .uri("http://127.0.0.1/GunService/Tun")
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .header("x-forwarded-for", "198.51.100.77")
                .body(())
                .unwrap();
            let (resp_ok_f, mut send_ok) = h2.send_request(req_ok, false).unwrap();
            let wire_ok = if proto == "vless" {
                encode_vless_tcp_req(echo.port, b"grpc-ok")
            } else {
                encode_trojan_tcp_req(echo.port, b"grpc-ok")
            };
            send_ok.send_data(encode_grpc_gun_frame(&wire_ok), false).unwrap();
            let mut resp_ok = resp_ok_f.await.unwrap();
            assert_eq!(resp_ok.status(), 200);
            let mut collected = Vec::new();
            let expected = if proto == "vless" {
                b"\x00\x00grpc-ok".as_slice()
            } else {
                b"grpc-ok".as_slice()
            };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while tokio::time::Instant::now() < deadline {
                if let Some(Ok(frame)) = resp_ok.body_mut().data().await {
                    collected.extend_from_slice(&frame);
                    let app = decode_all_grpc_gun_payloads(&collected);
                    if app == expected {
                        break;
                    }
                } else {
                    break;
                }
            }
            let parsed = decode_all_grpc_gun_payloads(&collected);
            assert_eq!(parsed, expected, "{proto} gRPC RPC 1 failed");
            drop(send_ok);

            // Second RPC on SAME H2 connection with denied XFF (or missing -> UnverifiedProxy):
            for bad_xff in [Some("198.51.100.88"), None] {
                let mut builder = http::Request::builder()
                    .method(http::Method::POST)
                    .uri("http://127.0.0.1/GunService/Tun")
                    .header("content-type", "application/grpc")
                    .header("te", "trailers");
                if let Some(v) = bad_xff {
                    builder = builder.header("x-forwarded-for", v);
                }
                let (resp_bad_f, mut send_bad) = h2.send_request(builder.body(()).unwrap(), false).unwrap();
                let wire_bad = if proto == "vless" {
                    encode_vless_tcp_req(echo.port, b"grpc-bad")
                } else {
                    encode_trojan_tcp_req(echo.port, b"grpc-bad")
                };
                send_bad.send_data(encode_grpc_gun_frame(&wire_bad), true).unwrap();
                if let Ok(mut resp_bad) = resp_bad_f.await {
                    let mut raw = Vec::new();
                    while let Some(Ok(chunk)) = resp_bad.body_mut().data().await {
                        raw.extend_from_slice(&chunk);
                    }
                    assert!(
                        !decode_all_grpc_gun_payloads(&raw).ends_with(b"grpc-bad"),
                        "{proto} gRPC bad RPC ({bad_xff:?}) unexpectedly echoed"
                    );
                }
            }
        });
        let _ = grpc_srv.shutdown();
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying split XHTTP stream-up forged GET rejection and delayed POST acceptance"
)]
fn xhttp_split_stream_up_forged_get_and_r16_delayed_first_byte() {
    let dir = TempDirGuard::new("xhttp_split");
    let echo = EchoTcpServer::start();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    for proto in ["vless", "trojan"] {
        let srv_port = free_v4_port();
        let srv = start_core(
            &json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "xhttp-in",
                    "protocol": proto,
                    "listen": {"address": "127.0.0.1", "port": srv_port},
                    "settings": inbound_settings_for(proto),
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "path": "/x",
                            "mode": "auto",
                            "httpVersions": ["h2"],
                            "trustedXForwardedFor": ["127.0.0.1/32"]
                        }
                    }
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": route_allow_src_else_reject("198.51.100.77/32")
            })
            .to_string(),
            &dir.0,
        );

        rt.block_on(async {
            let mut h2 = connect_h2_retry(srv_port).await;
            let pad_ref = format!("https://pad.test/?x_padding={}", "X".repeat(120));

            // Case 1: Forged allowed XFF on GET + denied XFF on POST (+ delayed first byte R16-P1-02) -> MUST REJECT!
            let sid_bad = "11111111-1111-4111-8111-111111111111";
            let get_bad = http::Request::builder()
                .method(http::Method::GET)
                .uri(format!("http://127.0.0.1/x/{sid_bad}"))
                .header("referer", &pad_ref)
                .header("x-forwarded-for", "198.51.100.77")
                .body(())
                .unwrap();
            let (get_bad_resp_f, _) = h2.send_request(get_bad, true).unwrap();
            let mut get_bad_resp = get_bad_resp_f.await.unwrap();
            assert_eq!(get_bad_resp.status(), 200);
            tokio::time::sleep(Duration::from_millis(80)).await;

            let post_bad = http::Request::builder()
                .method(http::Method::POST)
                .uri(format!("http://127.0.0.1/x/{sid_bad}"))
                .header("referer", &pad_ref)
                .header("x-forwarded-for", "198.51.100.88")
                .body(())
                .unwrap();
            let (_post_bad_resp_f, mut post_bad_send) = h2.send_request(post_bad, false).unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            let wire_bad = if proto == "vless" {
                encode_vless_tcp_req(echo.port, b"forged-get")
            } else {
                encode_trojan_tcp_req(echo.port, b"forged-get")
            };
            let _ = post_bad_send.send_data(Bytes::from(wire_bad), true);
            let mut rejected_body = Vec::new();
            while let Some(Ok(c)) = get_bad_resp.body_mut().data().await {
                rejected_body.extend_from_slice(&c);
            }
            assert!(
                !rejected_body
                    .windows(b"forged-get".len())
                    .any(|w| w == b"forged-get"),
                "{proto} xhttp leaked forged GET XFF into POST routing!"
            );

            // Case 2: Denied XFF on GET + allowed multi-hop XFF on POST + 80ms delayed first uplink byte (R16-P1-02) -> MUST SUCCEED!
            let sid_ok = "22222222-2222-4222-8222-222222222222";
            let get_ok = http::Request::builder()
                .method(http::Method::GET)
                .uri(format!("http://127.0.0.1/x/{sid_ok}"))
                .header("referer", &pad_ref)
                .header("x-forwarded-for", "198.51.100.88")
                .body(())
                .unwrap();
            let (get_ok_resp_f, _) = h2.send_request(get_ok, true).unwrap();
            let mut get_ok_resp = get_ok_resp_f.await.unwrap();
            assert_eq!(get_ok_resp.status(), 200);
            tokio::time::sleep(Duration::from_millis(80)).await;

            let post_ok = http::Request::builder()
                .method(http::Method::POST)
                .uri(format!("http://127.0.0.1/x/{sid_ok}"))
                .header("referer", &pad_ref)
                .header("x-forwarded-for", "198.51.100.77, 127.0.0.1")
                .body(())
                .unwrap();
            let (_post_ok_resp_f, mut post_ok_send) = h2.send_request(post_ok, false).unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            let wire_ok = if proto == "vless" {
                encode_vless_tcp_req(echo.port, b"split-ok-r16")
            } else {
                encode_trojan_tcp_req(echo.port, b"split-ok-r16")
            };
            post_ok_send.send_data(Bytes::from(wire_ok), false).unwrap();

            let mut echoed_body = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while tokio::time::Instant::now() < deadline {
                if let Some(Ok(c)) = get_ok_resp.body_mut().data().await {
                    echoed_body.extend_from_slice(&c);
                    if echoed_body
                        .windows(b"split-ok-r16".len())
                        .any(|w| w == b"split-ok-r16")
                    {
                        break;
                    }
                } else {
                    break;
                }
            }
            assert!(
                echoed_body
                    .windows(b"split-ok-r16".len())
                    .any(|w| w == b"split-ok-r16"),
                "{proto} xhttp split GET+delayed POST did not echo expected payload; got {echoed_body:?}"
            );
            drop(post_ok_send);
        });
        let _ = srv.shutdown();
    }
}
