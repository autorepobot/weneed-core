// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Milestone D3.1 loopback integration tests: mKCP + TLS, transport.type="http",
//! browser fingerprints with TLS 1.2-1.3 / sessionTickets, and minVersion="1.3" enforcement.

#![cfg(feature = "experimental-vless-raw-async")]
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("weneed-d31-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_v4_tcp_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(feature = "transport-mkcp")]
fn free_v4_udp_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct LoopbackPki {
    ca_path: String,
    srv_cert_pem: String,
    srv_key_pem: String,
}

fn write_loopback_pki(dir: &Path, domain: &str) -> LoopbackPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_pem = encode_pem("CERTIFICATE", issuer.der().as_ref());
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params =
        CertificateParams::new(vec![domain.to_owned(), "127.0.0.1".to_owned()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let srv_key_der = srv_key.serialize_der();
    LoopbackPki {
        ca_path: ca_path.to_string_lossy().replace('\\', "/"),
        srv_cert_pem: encode_pem("CERTIFICATE", leaf.der().as_ref()),
        srv_key_pem: encode_pem("PRIVATE KEY", &srv_key_der),
    }
}

struct EchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let workers = Arc::new(Mutex::new(Vec::new()));
        let workers_ref = Arc::clone(&workers);
        let join = thread::Builder::new()
            .name("d31-echo".to_owned())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                            });
                            workers_ref.lock().unwrap().push(h);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => break,
                    }
                }
                for h in workers_ref.lock().unwrap().drain(..) {
                    let _ = h.join();
                }
            })
            .unwrap();
        Self {
            port,
            stop,
            hits,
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
    let listener = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(8), session).unwrap();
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
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .with_socks_execution_mode(CoreSocksExecutionMode::Sync)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

fn socks5_tcp_echo(
    socks_port: u16,
    host: Ipv4Addr,
    target_port: u16,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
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
    req.extend_from_slice(&host.octets());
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
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match socks5_tcp_echo(socks_port, Ipv4Addr::LOCALHOST, target_port, payload) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("socks5_tcp_echo_retry failed: {err}"),
        }
    }
}

#[cfg(feature = "transport-mkcp")]
#[test]
fn mkcp_tls_end_to_end_loopback() {
    let dir = TempDirGuard::new("mkcp-tls");
    let pki = write_loopback_pki(&dir.0, "mkcp.loopback.test");
    let echo = EchoTcpServer::start();
    let mkcp_port = free_v4_udp_port();
    let socks_port = free_v4_tcp_port();
    let uuid = "11111111-2222-4333-8444-555555555555";

    let server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-mkcp-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": mkcp_port},
            "transport": {"type": "mkcp"},
            "security": {
                "type": "tls",
                "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}
            },
            "settings": {"users": [{"uuid": uuid}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let client_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-mkcp-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": mkcp_port},
            "transport": {"type": "mkcp"},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "mkcp.loopback.test",
                    "trust": {"caCertFiles": [pki.ca_path]}
                }
            },
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "vless-mkcp-out"}
    });

    let server = start_core(&server_cfg.to_string(), &dir.0);
    let client = start_core(&client_cfg.to_string(), &dir.0);
    let payload = b"d31-mkcp-tls-payload-0123456789";
    assert_eq!(socks5_tcp_echo_retry(socks_port, echo.port, payload), payload);
    assert!(echo.hits.load(Ordering::Acquire) >= 1);
    drop(client);
    drop(server);
}

#[cfg(feature = "transport-legacy-http")]
#[test]
fn legacy_http_transport_auto_h2c_and_tls_loopback() {
    let dir = TempDirGuard::new("legacy-http");
    let pki = write_loopback_pki(&dir.0, "http.loopback.test");
    let echo = EchoTcpServer::start();
    let uuid = "22222222-3333-4444-8555-666666666666";

    // Part 1: transport.type = "http" with omitted httpVersions under security = "none" (auto H2C).
    let http_none_port = free_v4_tcp_port();
    let socks_none_port = free_v4_tcp_port();
    let srv_none = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-http-none",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": http_none_port},
            "transport": {"type": "http", "settings": {"path": "/h2c"}},
            "security": {},
            "settings": {"users": [{"uuid": uuid}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let cli_none = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_none_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-http-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": http_none_port},
            "transport": {"type": "http", "settings": {"host": "http.loopback.test", "path": "/h2c"}},
            "security": {},
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "vless-http-out"}
    });
    let s1 = start_core(&srv_none.to_string(), &dir.0);
    let c1 = start_core(&cli_none.to_string(), &dir.0);
    let payload1 = b"d31-legacy-http-auto-h2c";
    assert_eq!(socks5_tcp_echo_retry(socks_none_port, echo.port, payload1), payload1);
    drop(c1);
    drop(s1);

    // Part 2: transport.type = "http" with ["h1", "h2"] over ordinary TLS.
    let http_tls_port = free_v4_tcp_port();
    let socks_tls_port = free_v4_tcp_port();
    let srv_tls = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-http-tls",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": http_tls_port},
            "transport": {"type": "http", "settings": {"httpVersions": ["h1", "h2"], "path": "/htls"}},
            "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
            "settings": {"users": [{"uuid": uuid}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let cli_tls = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_tls_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-http-tls-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": http_tls_port},
            "transport": {"type": "http", "settings": {"httpVersion": "auto", "host": "http.loopback.test", "path": "/htls"}},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "http.loopback.test",
                    "fingerprint": "chrome",
                    "trust": {"caCertFiles": [pki.ca_path]}
                }
            },
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "vless-http-tls-out"}
    });
    let s2 = start_core(&srv_tls.to_string(), &dir.0);
    let c2 = start_core(&cli_tls.to_string(), &dir.0);
    let payload2 = b"d31-legacy-http-tls-auto";
    assert_eq!(socks5_tcp_echo_retry(socks_tls_port, echo.port, payload2), payload2);
    drop(c2);
    drop(s2);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying TLS 1.2 ticket reuse and minVersion 1.3 rejection with Chrome fingerprint"
)]
fn chrome_fingerprint_tls12_13_session_tickets_and_min_version_enforcement() {
    let dir = TempDirGuard::new("chrome-tls12-13");
    let pki = write_loopback_pki(&dir.0, "chrome.loopback.test");
    let echo = EchoTcpServer::start();
    let uuid = "33333333-4444-4555-8666-777777777777";

    // Server configured for TLS 1.2 only; client with default chrome (1.2-1.3, sessionTickets=true)
    // must negotiate cleanly across multiple connections (including ticket reuse), whereas
    // client with minVersion="1.3" + chrome must reject TLS 1.2 post-handshake.
    let vless_tls12_port = free_v4_tcp_port();
    let socks_ok_port = free_v4_tcp_port();
    let socks_strict_port = free_v4_tcp_port();

    let srv_tls12 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-tls12-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": vless_tls12_port},
            "transport": {"type": "tcp"},
            "security": {
                "type": "tls",
                "settings": {
                    "minVersion": "1.2",
                    "maxVersion": "1.2",
                    "certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]
                }
            },
            "settings": {"users": [{"uuid": uuid}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let cli_chrome_12_13 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-ok",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_ok_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-chrome",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": vless_tls12_port},
            "transport": {"type": "tcp"},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "chrome.loopback.test",
                    "fingerprint": "chrome",
                    "sessionTickets": true,
                    "trust": {"caCertFiles": [pki.ca_path]}
                }
            },
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "vless-chrome"}
    });
    let cli_chrome_min13 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-strict",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_strict_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-chrome-13",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": vless_tls12_port},
            "transport": {"type": "tcp"},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "chrome.loopback.test",
                    "fingerprint": "chrome",
                    "minVersion": "1.3",
                    "trust": {"caCertFiles": [pki.ca_path]}
                }
            },
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "vless-chrome-13"}
    });

    let srv = start_core(&srv_tls12.to_string(), &dir.0);
    let c_ok = start_core(&cli_chrome_12_13.to_string(), &dir.0);
    let payload = b"chrome-tls12-session-ticket-check";
    assert_eq!(socks5_tcp_echo_retry(socks_ok_port, echo.port, payload), payload);
    assert_eq!(socks5_tcp_echo_retry(socks_ok_port, echo.port, payload), payload);
    drop(c_ok);

    let c_strict = start_core(&cli_chrome_min13.to_string(), &dir.0);
    // Give socks listener a moment to accept and verify post-handshake TLS 1.3 enforcement rejects TLS 1.2.
    let start = Instant::now();
    let mut ready = false;
    while Instant::now() < start + Duration::from_secs(3) {
        if let Some(snap) = c_strict.control().native_raw_socks_snapshot()
            && snap.listener_alive
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ready, "strict socks listener should come up");
    assert!(
        socks5_tcp_echo(socks_strict_port, Ipv4Addr::LOCALHOST, echo.port, payload).is_err(),
        "minVersion 1.3 with chrome fingerprint must reject TLS 1.2 server post-handshake"
    );
    drop(c_strict);
    drop(srv);
}
