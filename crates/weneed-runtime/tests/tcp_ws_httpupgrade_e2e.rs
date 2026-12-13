// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TCP, WebSocket, and `HTTPUpgrade` loopback integration tests:
//! - tcp `header.type: "http"` request/response match & 400 Bad Request rejection
//! - ws path-suffix 0-RTT, custom header 0-RTT, literal Sec-WebSocket-Protocol negotiation,
//!   responseHeaders / requestHeaders, and emptyFrame heartbeat
//! - httpupgrade pipelined outbound 0-RTT (omitted earlyDataHeaderName) and padded+unpadded inbound

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-ws",
    feature = "transport-httpupgrade"
))]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64Url, Base64UrlUnpadded, Encoding};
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
            "weneed_d41_e2e_{name}_{}_{}",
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
            .name("d41-echo".to_owned())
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

fn socks5_tcp_echo(
    socks_port: u16,
    target_port: u16,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(6)))?;
    s.set_write_timeout(Some(Duration::from_secs(6)))?;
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
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(40)),
            Err(err) => panic!("socks5_tcp_echo_retry failed: {err}"),
        }
    }
}

fn connect_retry(port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(4)));
                return s;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(30)),
            Err(err) => panic!("connect_retry({port}) failed: {err}"),
        }
    }
}

fn read_http_head_sync(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 256];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut byte).unwrap();
        assert!(n > 0, "unexpected EOF before CRLFCRLF, read: {}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&byte[..n]);
    }
    String::from_utf8(buf).unwrap()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test covering VLESS and VMess HTTP header framing and 400 rejection"
)]
fn tcp_http_header_vless_and_vmess_e2e_with_400_rejection() {
    let dir = TempDirGuard::new("tcp-http");
    let echo = EchoTcpServer::start();

    let hdr_transport = json!({
        "type": "tcp",
        "settings": {
            "header": {
                "type": "http",
                "request": {
                    "version": "1.1",
                    "method": "GET",
                    "path": ["/video", "/feed"],
                    "host": ["media.d41.test", "cdn.d41.test"],
                    "headers": {
                        "User-Agent": ["UA-One", "UA-Two"],
                        "Proxy-Authorization": "Basic dGVzdDp0ZXN0"
                    }
                },
                "response": {
                    "version": "1.1",
                    "status": "200",
                    "reason": "OK",
                    "headers": {
                        "Cache-Control": "no-cache"
                    }
                }
            }
        }
    });

    // VLESS tcp + header.http
    {
        let srv_port = free_v4_port();
        let cli_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "vless-tcp-http-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "transport": hdr_transport,
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let cli_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": cli_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-tcp-http-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "transport": hdr_transport,
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "vless-tcp-http-out"}
        });
        let srv = start_core(&srv_cfg.to_string(), &dir.0);
        let cli = start_core(&cli_cfg.to_string(), &dir.0);
        assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, b"d41-vless-tcp-http"), b"d41-vless-tcp-http");

        // Verify wrong HTTP path receives 400 Bad Request
        let mut raw = connect_retry(srv_port);
        raw.write_all(b"GET /wrong HTTP/1.1\r\nHost: media.d41.test\r\nConnection: keep-alive\r\nUser-Agent: UA-One\r\nProxy-Authorization: Basic dGVzdDp0ZXN0\r\n\r\n").unwrap();
        let head = read_http_head_sync(&mut raw);
        assert!(head.starts_with("HTTP/1.1 400 Bad Request"), "unexpected response: {head}");

        drop(cli);
        drop(srv);
    }

    // VMess tcp + header.http
    {
        let srv_port = free_v4_port();
        let cli_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "vmess-tcp-http-in",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "transport": hdr_transport,
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let cli_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": cli_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vmess-tcp-http-out",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "transport": hdr_transport,
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "vmess-tcp-http-out"}
        });
        let srv = start_core(&srv_cfg.to_string(), &dir.0);
        let cli = start_core(&cli_cfg.to_string(), &dir.0);
        assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, b"d41-vmess-tcp-http"), b"d41-vmess-tcp-http");
        drop(cli);
        drop(srv);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test covering WebSocket path-suffix 0-RTT, custom early-data header, and literal subprotocol negotiation"
)]
fn ws_native_path_suffix_custom_header_and_literal_subprotocol_e2e() {
    let dir = TempDirGuard::new("ws");
    let echo = EchoTcpServer::start();

    // 1. URL path-suffix 0-RTT (earlyDataHeaderName: "") + maxEarlyDataBytes: 12 (smaller than VLESS header, tests split!)
    // + heartbeatType: "emptyFrame"
    {
        let srv_port = free_v4_port();
        let cli_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "ws-path-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "transport": {
                    "type": "ws",
                    "settings": {
                        "path": "/ws-ed/",
                        "maxEarlyDataBytes": 128,
                        "earlyDataHeaderName": "",
                        "heartbeatIntervalSecs": 1,
                        "heartbeatType": "emptyFrame"
                    }
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let cli_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": cli_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "ws-path-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "transport": {
                    "type": "ws",
                    "settings": {
                        "path": "/ws-ed/",
                        "host": "edge.d41.test",
                        "maxEarlyDataBytes": 12,
                        "earlyDataHeaderName": ""
                    }
                },
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "ws-path-out"}
        });
        let srv = start_core(&srv_cfg.to_string(), &dir.0);
        let cli = start_core(&cli_cfg.to_string(), &dir.0);
        assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, b"d41-ws-path-suffix-split"), b"d41-ws-path-suffix-split");
        drop(cli);
        drop(srv);
    }

    // 2. Custom header 0-RTT + multi-host + requestHeaders OR + responseHeaders + Proxy-Authorization
    {
        let srv_port = free_v4_port();
        let cli_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "ws-hdr-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "transport": {
                    "type": "ws",
                    "settings": {
                        "path": "/ws-hdr?v=1",
                        "host": ["ws-a.d41.test", "ws-b.d41.test"],
                        "requestHeaders": {
                            "X-Token": ["alpha", "beta"],
                            "Proxy-Authorization": "Basic dXNlcjpwYXNz"
                        },
                        "responseHeaders": {
                            "X-Server-Tag": "d41-ws"
                        },
                        "maxEarlyDataBytes": 2048,
                        "earlyDataHeaderName": "X-Early-Ws"
                    }
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let cli_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": cli_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "ws-hdr-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "transport": {
                    "type": "ws",
                    "settings": {
                        "path": "/ws-hdr?v=1",
                        "host": "ws-b.d41.test",
                        "headers": {
                            "X-Token": "beta",
                            "Proxy-Authorization": "Basic dXNlcjpwYXNz"
                        },
                        "maxEarlyDataBytes": 256,
                        "earlyDataHeaderName": "X-Early-Ws"
                    }
                },
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "ws-hdr-out"}
        });
        let srv = start_core(&srv_cfg.to_string(), &dir.0);
        let cli = start_core(&cli_cfg.to_string(), &dir.0);
        assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, b"d41-ws-custom-hdr"), b"d41-ws-custom-hdr");
        drop(cli);
        drop(srv);
    }

    // 3. Literal Sec-WebSocket-Protocol single-token negotiation (wire probe)
    {
        let srv_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "ws-sub-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "transport": {
                    "type": "ws",
                    "settings": {
                        "path": "/sub",
                        "requestHeaders": {
                            "Sec-WebSocket-Protocol": ["proto-a", "proto-b"]
                        },
                        "responseHeaders": {
                            "X-Resp": "single-token"
                        }
                    }
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let srv = start_core(&srv_cfg.to_string(), &dir.0);
        let mut s = connect_retry(srv_port);
        let ws_key = Base64::encode_string(b"0123456789abcdef");
        let req = format!(
            "GET /sub HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Protocol: unknown, proto-b, proto-a\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let resp = read_http_head_sync(&mut s);
        assert!(resp.starts_with("HTTP/1.1 101 Switching Protocols"), "{resp}");
        assert!(resp.contains("Sec-WebSocket-Protocol: proto-b\r\n"), "{resp}");
        assert!(!resp.contains("unknown") && !resp.contains("proto-a"), "{resp}");
        assert!(resp.contains("X-Resp: single-token\r\n"), "{resp}");
        drop(s);
        drop(srv);
    }
}

#[test]
fn httpupgrade_pipelined_and_flexible_base64_e2e() {
    let dir = TempDirGuard::new("hu");
    let echo = EchoTcpServer::start();
    let srv_port = free_v4_port();
    let cli_port = free_v4_port();

    // Outbound uses omitted earlyDataHeaderName + maxEarlyDataBytes: 16 (pipelined 0-RTT + tail after 101!)
    // Inbound accepts header 0-RTT (padded & unpadded) + overread pipelined bytes + multi-host + requestHeaders + responseHeaders.
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "hu-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "transport": {
                "type": "httpupgrade",
                "settings": {
                    "path": "/hu",
                    "host": ["hu1.d41.test", "hu2.d41.test"],
                    "requestHeaders": {
                        "X-Key": ["k1", "k2"]
                    },
                    "responseHeaders": {
                        "X-Ack": "yes"
                    },
                    "maxEarlyDataBytes": 128
                }
            },
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local-socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": cli_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "hu-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "transport": {
                "type": "httpupgrade",
                "settings": {
                    "path": "/hu",
                    "host": "hu2.d41.test",
                    "headers": {
                        "X-Key": "k2"
                    },
                    "maxEarlyDataBytes": 16
                }
            },
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "hu-out"}
    });
    let srv = start_core(&srv_cfg.to_string(), &dir.0);
    let cli = start_core(&cli_cfg.to_string(), &dir.0);
    assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, b"d41-httpupgrade-pipelined"), b"d41-httpupgrade-pipelined");

    // Wire check: inbound accepts BOTH unpadded and padded base64url header 0-RTT and echoes X-Ack: yes!
    for encoded_ed in [
        Base64UrlUnpadded::encode_string(b"\x00"),
        Base64Url::encode_string(b"\x00"),
    ] {
        let mut s = connect_retry(srv_port);
        let req = format!(
            "GET /hu HTTP/1.1\r\nHost: hu1.d41.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Key: k1\r\nSec-WebSocket-Protocol: {encoded_ed}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let resp = read_http_head_sync(&mut s);
        assert!(resp.starts_with("HTTP/1.1 101 Switching Protocols"), "{resp}");
        assert!(resp.contains("X-Ack: yes\r\n"), "{resp}");
    }

    drop(cli);
    drop(srv);
}
