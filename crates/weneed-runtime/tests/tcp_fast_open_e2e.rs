// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Live loopback E2E tests for TCP Fast Open (`dial.tcpFastOpen: true`):
//! - `direct` outbound client-speaks-first HTTP/echo roundtrip with deferred TFO
//! - `direct` outbound server-speaks-first banner protocol (zero deadlock via read-grace)
//! - `vless` + TLS proxy outbound with `dial.tcpFastOpen: true` (`TfoTls` / `ConnectEx` SYN+ClientHello)
//! - multi-IP Happy Eyeballs with dead primary + live secondary and `dial.tcpFastOpen: true`

#![forbid(unsafe_code)]
#![cfg(all(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d5e_tfo_{name}_{}_{}",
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
    weneed_protocols::test_ports::free_v4_tcp_port()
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
    bind_ip: Ipv4Addr,
    port: u16,
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        Self::from_listener(Ipv4Addr::LOCALHOST, listener)
    }

    fn from_listener(bind_ip: Ipv4Addr, listener: TcpListener) -> Self {
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("d5e-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 4096];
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
            bind_ip,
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
        let _ = TcpStream::connect((self.bind_ip, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

struct BannerTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl BannerTcpServer {
    fn start(banner: &'static [u8], expected_cmd: &'static [u8], reply: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d5e-banner".to_owned())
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
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                                if stream.write_all(banner).is_err() || stream.flush().is_err() {
                                    return;
                                }
                                let mut cmd = vec![0u8; expected_cmd.len()];
                                if stream.read_exact(&mut cmd).is_err() {
                                    return;
                                }
                                if cmd == expected_cmd {
                                    let _ = stream.write_all(reply);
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

impl Drop for BannerTcpServer {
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
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

fn socks5_connect_ipv4(socks_port: u16, target_port: u16) -> std::io::Result<TcpStream> {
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
    Ok(s)
}

fn socks5_connect_domain(
    socks_port: u16,
    domain: &str,
    target_port: u16,
) -> std::io::Result<TcpStream> {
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
    let domain_bytes = domain.as_bytes();
    let domain_len = u8::try_from(domain_bytes.len()).unwrap();
    let mut req = Vec::with_capacity(7 + domain_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain_len]);
    req.extend_from_slice(domain_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks reply {}", rep[1])));
    }
    Ok(s)
}

fn socks5_echo_retry(socks_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let attempt = (|| -> std::io::Result<Vec<u8>> {
            let mut s = socks5_connect_ipv4(socks_port, target_port)?;
            s.write_all(payload)?;
            s.flush()?;
            let mut out = vec![0u8; payload.len()];
            s.read_exact(&mut out)?;
            Ok(out)
        })();
        match attempt {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("socks5_echo_retry failed: {err}"),
        }
    }
}

fn socks5_banner_retry(
    socks_port: u16,
    target_port: u16,
    expected_banner: &[u8],
    cmd: &[u8],
    expected_reply: &[u8],
) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let attempt = (|| -> std::io::Result<()> {
            let mut s = socks5_connect_ipv4(socks_port, target_port)?;
            let mut banner = vec![0u8; expected_banner.len()];
            s.read_exact(&mut banner)?;
            if banner != expected_banner {
                return Err(std::io::Error::other("unexpected banner payload"));
            }
            s.write_all(cmd)?;
            s.flush()?;
            let mut reply = vec![0u8; expected_reply.len()];
            s.read_exact(&mut reply)?;
            if reply != expected_reply {
                return Err(std::io::Error::other("unexpected banner reply"));
            }
            Ok(())
        })();
        match attempt {
            Ok(()) => return,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("socks5_banner_retry failed: {err}"),
        }
    }
}

#[test]
fn direct_outbound_tfo_client_speaks_first_and_server_speaks_first_e2e() {
    let dir = TempDirGuard::new("direct");
    let echo = EchoTcpServer::start();
    let banner = BannerTcpServer::start(b"220 D5E-DIRECT-BANNER\r\n", b"QUIT\r\n", b"221 BYE\r\n");
    let socks_port = free_v4_port();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "direct-tfo",
            "protocol": "direct",
            "dial": {"tcpFastOpen": true}
        }],
        "route": {"final": "direct-tfo"}
    });
    let core = start_core(&cfg.to_string(), &dir.0);

    // 1. Client-speaks-first HTTP-style payload roundtrip through direct TFO outbound.
    let http_req = b"GET /d5e-tfo HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert_eq!(socks5_echo_retry(socks_port, echo.port, http_req), http_req);
    assert!(echo.hits.load(Ordering::Acquire) >= 1);

    // 2. Server-speaks-first banner protocol (client reads without writing first) must not deadlock.
    socks5_banner_retry(
        socks_port,
        banner.port,
        b"220 D5E-DIRECT-BANNER\r\n",
        b"QUIT\r\n",
        b"221 BYE\r\n",
    );

    drop(core);
}

#[test]
fn vless_tls_proxy_outbound_tfo_e2e() {
    let dir = TempDirGuard::new("vless-tls");
    let pki = write_loopback_pki(&dir.0, "tfo-tls.loopback.test");
    let echo = EchoTcpServer::start();
    let banner = BannerTcpServer::start(b"220 D5E-TLS-BANNER\r\n", b"PING\r\n", b"250 PONG\r\n");
    let vless_port = free_v4_port();
    let socks_port = free_v4_port();

    let server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-tls-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": vless_port},
            "security": {
                "type": "tls",
                "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}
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
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-tls-tfo",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": vless_port},
            "dial": {"tcpFastOpen": true},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "tfo-tls.loopback.test",
                    "trust": {"caCertFiles": [pki.ca_path]}
                }
            },
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "vless-tls-tfo"}
    });

    let server = start_core(&server_cfg.to_string(), &dir.0);
    let client = start_core(&client_cfg.to_string(), &dir.0);

    let payload = b"d5e-vless-tls-tfo-syn-clienthello-roundtrip";
    assert_eq!(socks5_echo_retry(socks_port, echo.port, payload), payload);
    assert!(echo.hits.load(Ordering::Acquire) >= 1);

    socks5_banner_retry(
        socks_port,
        banner.port,
        b"220 D5E-TLS-BANNER\r\n",
        b"PING\r\n",
        b"250 PONG\r\n",
    );

    drop(client);
    drop(server);
}

#[test]
fn direct_outbound_tfo_multi_ip_happy_eyeballs_races_past_dead_primary() {
    let dir = TempDirGuard::new("he-tfo");
    // Reserve an unused port on 127.0.0.1 (dead primary) and bind the live echo server on
    // 127.0.0.2 with that exact port so Happy Eyeballs races [127.0.0.1:port, 127.0.0.2:port].
    let secondary_ip = Ipv4Addr::new(127, 0, 0, 2);
    let (_primary, echo) = (0..128)
        .find_map(|_| {
            let primary = tokio::net::TcpSocket::new_v4().unwrap();
            primary.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let port = primary.local_addr().unwrap().port();
            let listener = TcpListener::bind((secondary_ip, port)).ok()?;
            Some((primary, EchoTcpServer::from_listener(secondary_ip, listener)))
        })
        .expect("no port available on both loopback addresses");
    let target_port = echo.port;
    let socks_port = free_v4_port();
    let domain = "tfo-he.loopback.test";

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-r",
                "type": "hosts",
                "settings": {"entries": {domain: ["127.0.0.1", "127.0.0.2"]}}
            }],
            "final": "hosts-r"
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "direct-tfo-he",
            "protocol": "direct",
            "dial": {"tcpFastOpen": true}
        }],
        "route": {"final": "direct-tfo-he"}
    });
    let core = start_core(&cfg.to_string(), &dir.0);

    let payload = b"d5e-happy-eyeballs-past-dead-primary-with-tfo";
    let deadline = Instant::now() + Duration::from_secs(8);
    let echoed = loop {
        let attempt = (|| -> std::io::Result<Vec<u8>> {
            let mut s = socks5_connect_domain(socks_port, domain, target_port)?;
            s.write_all(payload)?;
            s.flush()?;
            let mut out = vec![0u8; payload.len()];
            s.read_exact(&mut out)?;
            Ok(out)
        })();
        match attempt {
            Ok(out) => break out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("multi-IP Happy Eyeballs with TFO failed: {err}"),
        }
    };
    assert_eq!(echoed, payload);
    assert!(echo.hits.load(Ordering::Acquire) >= 1);

    drop(core);
}
