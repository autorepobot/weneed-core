// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Loopback integration tests for HTTP and gRPC transports:
//! - `transport.type: "http"`: plaintext H2C (`:scheme = "http"`), prefix `path`,
//!   multi-`host`, omitted inbound `method` accepting custom exact-case token and
//!   rejecting `TRACE`/`HEAD` with 405, `requestHeaders` OR-match & `responseHeaders`
//! - `transport.type: "grpc"`: plaintext H2C loopback, structured `{ "tunMulti" }`,
//!   literal `userAgent` (vs explicit `""` omitted), and
//!   `grpc.settings.pool` scaling to `maxConnections` concurrent physical H2 connections

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d42a_e2e_{name}_{}_{}",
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
            .name("d42a-echo".to_owned())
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

struct DelayedHoldServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl DelayedHoldServer {
    fn start(delay: Duration) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d42a-hold".to_owned())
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
                                let mut buf = [0u8; 64];
                                if let Ok(n) = stream.read(&mut buf)
                                    && n > 0
                                {
                                    thread::sleep(delay);
                                    let _ = stream.write_all(&buf[..n]);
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

impl Drop for DelayedHoldServer {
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
            max_connections: 1,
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

fn socks5_exchange(socks_addr: SocketAddr, target_port: u16, payload: &[u8]) {
    let mut s = TcpStream::connect(socks_addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth).unwrap();
    assert_eq!(auth, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut resp = [0u8; 10];
    s.read_exact(&mut resp).unwrap();
    assert_eq!(resp[1], 0x00, "SOCKS5 connect failed: {resp:?}");
    s.write_all(payload).unwrap();
    s.flush().unwrap();
    let mut back = vec![0u8; payload.len()];
    s.read_exact(&mut back).unwrap();
    assert_eq!(back, payload);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying h2c prefix path, custom method, multi-value response headers, and 405/404 rejections"
)]
fn http_h2c_prefix_path_custom_method_and_headers_e2e() {
    let dir = TempDirGuard::new("http_h2c");
    let echo = EchoTcpServer::start();
    let server_port = free_v4_port();
    let client_port = free_v4_port();

    // Server omits `method` (allows custom case-sensitive methods, blocks TRACE/HEAD with 405),
    // accepts prefix `/api` (client connects to `/api/v1/stream`), checks multi-`host` and OR `requestHeaders`.
    let server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": server_port},
            "transport": {
                "type": "http",
                "settings": {
                    "path": "/api",
                    "host": ["h1.example.test", "h2.example.test"],
                    "requestHeaders": {
                        "X-Auth": ["token-a", "token-b"]
                    },
                    "responseHeaders": {
                        "Set-Cookie": ["c1=v1", "c2=v2"],
                        "X-Srv": "ok"
                    },
                    "httpVersions": ["h2"]
                }
            },
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });

    let client_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": client_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": server_port},
            "transport": {
                "type": "http",
                "settings": {
                    "httpVersion": "h2",
                    "path": "/api/v1/stream",
                    "host": ["h1.example.test", "h2.example.test"],
                    "method": "xPipe",
                    "headers": {"X-Auth": "token-b"}
                }
            },
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "vless-out"}
    });

    let server = start_core(&server_cfg.to_string(), &dir.0);
    let client = start_core(&client_cfg.to_string(), &dir.0);
    let srv_addr = server.listener_addrs()[0];

    socks5_exchange(client.listener_addrs()[0], echo.port, b"d42a-http-h2c-ping");

    // Verify wire H2 :scheme = "http", responseHeaders multi Set-Cookie, and 405 on TRACE.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let tcp = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let (mut sender, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let ok_req = http::Request::builder()
            .method("xPipe")
            .uri("http://h1.example.test/api/v1/extra")
            .header("x-auth", "token-a")
            .body(())
            .unwrap();
        let (resp_fut, _send) = sender.send_request(ok_req, false).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        let cookies: Vec<&str> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["c1=v1", "c2=v2"]);
        assert_eq!(resp.headers().get("x-srv").unwrap().to_str().unwrap(), "ok");

        let trace_req = http::Request::builder()
            .method(http::Method::TRACE)
            .uri("http://h1.example.test/api/v1/extra")
            .header("x-auth", "token-a")
            .body(())
            .unwrap();
        let (trace_fut, _) = sender.send_request(trace_req, true).unwrap();
        let trace_resp = trace_fut.await.unwrap();
        assert_eq!(trace_resp.status(), http::StatusCode::METHOD_NOT_ALLOWED);

        let bad_path_req = http::Request::builder()
            .method("POST")
            .uri("http://h1.example.test/other")
            .header("x-auth", "token-a")
            .body(())
            .unwrap();
        let (bad_fut, _) = sender.send_request(bad_path_req, true).unwrap();
        let bad_resp = bad_fut.await.unwrap();
        assert_eq!(bad_resp.status(), http::StatusCode::NOT_FOUND);
    });

    let _ = client.shutdown();
    let _ = server.shutdown();
}

#[test]
fn grpc_plaintext_and_multi_connection_pool_e2e() {
    let dir = TempDirGuard::new("grpc_pool");
    let hold = DelayedHoldServer::start(Duration::from_millis(250));
    let server_port = free_v4_port();
    let client_port = free_v4_port();

    // L03-10 pure TunMulti structured serviceName over plaintext h2c gRPC.
    let server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "grpc-in",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": server_port},
            "transport": {
                "type": "grpc",
                "settings": {"serviceName": {"tunMulti": "/custom/multi"}}
            },
            "security": {"type": "none"},
            "settings": {"users": [{"password": "pw"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });

    // Client dials plaintext gRPC with TunMulti=/custom/multi, literal userAgent "chrome",
    // and pool: maxConnections=2, scaleUpStreams=1, maxStreamsPerConnection=2.
    let client_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": client_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "grpc-out",
            "protocol": "trojan",
            "server": {"address": "127.0.0.1", "port": server_port},
            "security": {"type": "none"},
            "transport": {
                "type": "grpc",
                "settings": {
                    "serviceName": "/custom/multi",
                    "multiMode": true,
                    "userAgent": "chrome",
                    "pool": {
                        "maxConnections": 2,
                        "scaleUpStreams": 1,
                        "maxStreamsPerConnection": 2
                    }
                }
            },
            "settings": {"password": "pw"}
        }],
        "route": {"final": "grpc-out"}
    });

    let server = start_core(&server_cfg.to_string(), &dir.0);
    let client = start_core(&client_cfg.to_string(), &dir.0);
    let client_addr = client.listener_addrs()[0];
    let srv_addr = server.listener_addrs()[0];

    // Check L03-10 pure TunMulti server rejects legacy /custom/Tun with grpc-status=12.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let tcp = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let (mut sender, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("http://127.0.0.1/custom/tun")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (resp_fut, _) = sender.send_request(req, true).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.headers().get("grpc-status").unwrap().to_str().unwrap(), "12");
    });

    // Launch 4 overlapping slow RPCs through SOCKS5 -> gRPC pool (scaleUpStreams=1, maxConnections=2).
    let mut handles = Vec::new();
    for i in 0..4u8 {
        handles.push(thread::spawn(move || {
            let payload = format!("d42a-grpc-pool-{i}");
            socks5_exchange(client_addr, hold.port, payload.as_bytes());
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let snap = client
        .control()
        .native_raw_socks_snapshot()
        .unwrap()
        .grpc
        .unwrap();
    assert_eq!(snap.streams_opened, 4);
    assert_eq!(snap.h2_connections_created, 2, "pool should scale to 2 H2 conns: {snap:?}");
    assert!(
        snap.physical_connections_peak <= 2,
        "pool exceeded maxConnections=2: {snap:?}"
    );

    let _ = client.shutdown();
    let _ = server.shutdown();
}

#[test]
fn grpc_user_agent_header_on_wire_literal_and_omitted() {
    for (ua_json, expected) in [
        (None, Some("grpc-go/1.68.0")),
        (Some(""), None),
        (Some("golang"), Some("golang")),
        (Some("chrome"), Some("chrome")),
    ] {
        let dir = TempDirGuard::new("grpc_ua");
        let client_port = free_v4_port();
        let mut captured_ua: Option<Option<String>> = None;

        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mock_srv_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let srv_join = thread::spawn(move || {
            let rt_srv = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt_srv.block_on(async move {
                let tokio_listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (sock, _) = tokio_listener.accept().await.unwrap();
                let mut conn = h2::server::handshake(sock).await.unwrap();
                if let Some(Ok((req, mut resp))) = conn.accept().await {
                    let ua = req
                        .headers()
                        .get(http::header::USER_AGENT)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let _ = tx.send(ua);
                    let r = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .header("grpc-status", "12")
                        .body(())
                        .unwrap();
                    let _ = resp.send_response(r, true);
                }
                while !stop_srv.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
        });

        let mut grpc_settings = json!({});
        if let Some(ua) = ua_json {
            grpc_settings["userAgent"] = json!(ua);
        }
        let client_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": client_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "grpc-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": mock_srv_port},
                "transport": {"type": "grpc", "settings": grpc_settings},
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "grpc-out"}
        });

        let client = start_core(&client_cfg.to_string(), &dir.0);
        let addr = client.listener_addrs()[0];
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = s.write_all(&[0x05, 0x01, 0x00]);
        let mut auth = [0u8; 2];
        let _ = s.read_exact(&mut auth);
        let _ = s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80]);
        let _ = s.write_all(b"hi");
        let _ = s.flush();

        if let Ok(ua) = rx.recv_timeout(Duration::from_secs(3)) {
            captured_ua = Some(ua);
        }
        stop.store(true, Ordering::Release);
        drop(s);
        let _ = client.shutdown();
        let _ = srv_join.join();

        assert_eq!(
            captured_ua.expect("mock server should capture gRPC headers"),
            expected.map(str::to_owned),
            "userAgent mismatch for input {ua_json:?}"
        );
    }
}
