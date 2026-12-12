#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "experimental-vless-raw-async")]

//! End-to-End Integration Suite for Native JSON `protocol: "shadowsocks"`.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use weneed_config_adapter::{
    blake3_derive_key, blake3_eih_id, load_core_config_json_at, load_core_config_json,
    shadowsocks_account_id,
};
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreInstanceBuilder, CoreReloadHost, CoreSocksExecutionMode, CoreVlessClientConfig,
    GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork, PlatformNetworkCoverage,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "weneed-ss-c220-{tag}-{}-{nanos}",
            std::process::id()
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

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn free_v4_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(feature = "tun-tcp")]
fn free_v4_udp_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_v4_tcp_udp_port() -> u16 {
    for _ in 0..1024 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
    panic!("failed to allocate dual TCP+UDP port");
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

struct TestPki {
    ca_der: Vec<u8>,
    ca_pem: String,
    srv_cert_pem: String,
    srv_key_pem: String,
}

fn build_test_pki(sans: &[&str]) -> TestPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der = issuer.der().as_ref().to_vec();
    let ca_pem = encode_pem("CERTIFICATE", &ca_der);

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
    TestPki {
        ca_der,
        ca_pem,
        srv_cert_pem: encode_pem("CERTIFICATE", leaf.der().as_ref()),
        srv_key_pem: encode_pem("PRIVATE KEY", &srv_key.serialize_der()),
    }
}

#[cfg(any(feature = "transport-quic", feature = "transport-mkcp"))]
fn reserve_v4_udp_port() -> (u16, UdpSocket) {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = sock.local_addr().unwrap().port();
    (port, sock)
}

struct PrefixEchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl PrefixEchoTcpServer {
    fn start(prefix: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("ss-prefix-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    let mut out = Vec::with_capacity(prefix.len() + n);
                                    out.extend_from_slice(prefix);
                                    out.extend_from_slice(&buf[..n]);
                                    if stream.write_all(&out).is_err() {
                                        break;
                                    }
                                }
                            });
                            workers.push(h);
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

impl Drop for PrefixEchoTcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn generate_reality_keypair(sni: &str, short_id_hex: &str) -> (String, String, [u8; 8]) {
    let priv_bytes = [0x42u8; 32];
    let mut short_id = [0u8; 8];
    for (i, byte) in short_id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&short_id_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let auth = RealityServerAuthenticator::new(
        &priv_bytes,
        RealityServerPolicy::new(vec![sni.to_owned()], vec![short_id]),
    )
    .unwrap();
    let priv_b64 = Base64UrlUnpadded::encode_string(&priv_bytes);
    let pub_b64 = Base64UrlUnpadded::encode_string(&auth.public_key());
    (priv_b64, pub_b64, short_id)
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

fn prepare_core(
    cfg_json: &str,
    dir: &Path,
) -> (
    weneed_runtime::PreparedCorePlan,
    weneed_config_adapter::NativeLifecyclePlan,
) {
    struct NoDns;
    impl weneed_routing_core::Resolver for NoDns {
        fn lookup(
            &self,
            _: &weneed_routing_core::DomainName,
            _: weneed_routing_core::ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            Err(weneed_routing_core::ResolveError::failed("no dns"))
        }
    }

    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let lifecycle = plan.lifecycle();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    let prepared = if plan.dns().is_some() {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .with_vless_client(client_cfg)
            .prepare()
            .unwrap()
    } else {
        CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, policy)
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .with_vless_client(client_cfg)
            .prepare()
            .unwrap()
    };
    (prepared, lifecycle)
}

fn start_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    let (prepared, _) = prepare_core(cfg_json, dir);
    prepared.start().unwrap()
}

struct EchoTcpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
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
        let join = thread::Builder::new()
            .name("ss-test-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
                                let mut buf = vec![0u8; 32768];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    if stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                            });
                            workers.push(h);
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
            hits,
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

#[cfg(feature = "tun-tcp")]
struct EchoUdpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "tun-tcp")]
impl EchoUdpServer {
    fn start() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("ss-test-udp-echo".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; 65535];
                while !stop_flag.load(Ordering::Acquire) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let _ = sock.send_to(&buf[..n], peer);
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
            })
            .unwrap();
        Self {
            port,
            hits,
            stop,
            join: Some(join),
        }
    }
}

#[cfg(feature = "tun-tcp")]
impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn socks5_connect_target(
    socks_port: u16,
    host: &str,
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
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
        req.push(0x03);
        req.push(u8::try_from(hb.len()).unwrap());
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep_hdr = [0u8; 4];
    s.read_exact(&mut rep_hdr)?;
    let addr_len = match rep_hdr[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            usize::from(l[0])
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown socks atyp {other}"),
            ));
        }
    };
    let mut rest = vec![0u8; addr_len + 2];
    s.read_exact(&mut rest)?;
    if rep_hdr[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks reply {}", rep_hdr[1])));
    }
    Ok(s)
}

fn socks5_tcp_echo_len(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
    expected_len: usize,
) -> std::io::Result<Vec<u8>> {
    let mut s = socks5_connect_target(socks_port, host, target_port)?;
    s.write_all(payload)?;
    s.flush()?;
    let mut out = vec![0u8; expected_len];
    s.read_exact(&mut out)?;
    Ok(out)
}

fn socks5_tcp_echo(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    socks5_tcp_echo_len(socks_port, host, target_port, payload, payload.len())
}

fn socks5_tcp_prefixed_echo_retry(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
    expected_len: usize,
) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match socks5_tcp_echo_len(socks_port, host, target_port, payload, expected_len) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("socks5_tcp_prefixed_echo_retry failed: {err}"),
        }
    }
}

fn socks5_tcp_echo_retry(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    socks5_tcp_prefixed_echo_retry(socks_port, host, target_port, payload, payload.len())
}

#[cfg(feature = "tun-tcp")]
fn udp_direct_roundtrip_once(udp_in_port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    sock.set_read_timeout(Some(Duration::from_millis(1200)))?;
    sock.send_to(payload, (Ipv4Addr::LOCALHOST, udp_in_port))?;
    let mut buf = vec![0u8; 65535];
    let (n, _) = sock.recv_from(&mut buf)?;
    Ok(buf[..n].to_vec())
}

#[cfg(feature = "tun-tcp")]
fn udp_direct_echo_retry(udp_in_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match udp_direct_roundtrip_once(udp_in_port, payload) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("udp_direct_echo_retry failed: {err}"),
        }
    }
}

fn http_api_request(
    port: u16,
    method: &str,
    path: &str,
    secret: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n"
    );
    if method != "GET" {
        req.push_str("X-Weneed-Api: 1\r\n");
    }
    if !body_bytes.is_empty() || matches!(method, "POST" | "PATCH" | "DELETE") {
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        );
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap();
    let body_text = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    (status, body_text)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E matrix covering all 8 Shadowsocks methods over TCP and UDP"
)]
fn weneed_to_weneed_all_8_methods_tcp_and_udp() {
    let psk16 = Base64::encode_string(&[0x11u8; 16]);
    let psk32 = Base64::encode_string(&[0x22u8; 32]);
    let legacy_pw = "weneed-c220-legacy-password";

    let methods: [(&str, &str); 8] = [
        ("2022-blake3-aes-128-gcm", psk16.as_str()),
        ("2022-blake3-aes-256-gcm", psk32.as_str()),
        ("2022-blake3-chacha20-poly1305", psk32.as_str()),
        ("aes-128-gcm", legacy_pw),
        ("aes-256-gcm", legacy_pw),
        ("chacha20-ietf-poly1305", legacy_pw),
        ("xchacha20-ietf-poly1305", legacy_pw),
        ("none", ""),
    ];

    let dir = TempDirGuard::new("8methods");
    let echo_tcp = EchoTcpServer::start();
    #[cfg(feature = "tun-tcp")]
    let echo_udp = EchoUdpServer::start();

    let large_tcp: Vec<u8> = (0..72_000usize)
        .map(|i| u8::try_from((i.wrapping_mul(131) ^ 0x5A) & 0xFF).unwrap())
        .collect();
    #[cfg(feature = "tun-tcp")]
    let large_udp: Vec<u8> = (0..2_400usize)
        .map(|i| u8::try_from((i.wrapping_mul(73) ^ 0xA5) & 0xFF).unwrap())
        .collect();

    for (method, pw) in methods {
        let ss_port = free_v4_tcp_udp_port();
        let socks_port = free_v4_port();
        #[cfg(feature = "tun-tcp")]
        let udp_dir_port = free_v4_udp_port();

        let pw_field = if method == "none" {
            String::new()
        } else {
            format!(r#", "password": {}"#, json_str(pw))
        };

        let srv_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "ss-srv",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {ss_port}}},
                    "settings": {{"method": "{method}"{pw_field}}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#
        );
        let srv = start_core(&srv_cfg, &dir.0);

        #[cfg(feature = "tun-tcp")]
        let direct_udp_in = format!(
            r#", {{
                "tag": "dir-udp-in",
                "protocol": "direct",
                "listen": {{"address": "127.0.0.1", "port": {udp_dir_port}, "networks": ["udp"]}},
                "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}, "udpTimeoutSecs": 5}}
            }}"#,
            up = echo_udp.port
        );
        #[cfg(not(feature = "tun-tcp"))]
        let direct_udp_in = String::new();

        let cli_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{
                        "tag": "socks-in",
                        "protocol": "socks",
                        "listen": {{"address": "127.0.0.1", "port": {socks_port}}},
                        "settings": {{"versions": ["5"], "udpRelay": false}}
                    }}
                    {direct_udp_in}
                ],
                "outbound": [{{
                    "tag": "ss-out",
                    "protocol": "shadowsocks",
                    "server": {{"address": "127.0.0.1", "port": {ss_port}}},
                    "settings": {{"method": "{method}"{pw_field}}}
                }}],
                "route": {{"final": "ss-out"}}
            }}"#
        );
        let cli = start_core(&cli_cfg, &dir.0);

        // TCP small + >64KB chunked stream
        let small = format!("ss-tcp-ok-{method}");
        assert_eq!(
            socks5_tcp_echo_retry(socks_port, "127.0.0.1", echo_tcp.port, small.as_bytes()),
            small.as_bytes(),
            "TCP small failed for {method}"
        );
        assert_eq!(
            socks5_tcp_echo_retry(socks_port, "127.0.0.1", echo_tcp.port, &large_tcp),
            large_tcp,
            "TCP 72KB chunked failed for {method}"
        );

        // UDP via direct [udp] -> shadowsocks (small + large datagram)
        #[cfg(feature = "tun-tcp")]
        {
            let upayload = format!("ss-udp-ok-{method}");
            assert_eq!(
                udp_direct_echo_retry(udp_dir_port, upayload.as_bytes()),
                upayload.as_bytes(),
                "Direct UDP failed for {method}"
            );
            assert_eq!(
                udp_direct_echo_retry(udp_dir_port, &large_udp),
                large_udp,
                "Direct large UDP failed for {method}"
            );
        }

        let _ = cli.shutdown();
        let _ = srv.shutdown();
    }

    assert!(echo_tcp.hits.load(Ordering::Acquire) >= 16);
    #[cfg(feature = "tun-tcp")]
    assert!(echo_udp.hits.load(Ordering::Acquire) >= 16);
    let _ = (load_core_config_json, shadowsocks_account_id, CoreReloadHost::new);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test covering SS-2022 multi-user, legacy AEAD multi-user, and SIP023 EIH relay over TCP and UDP"
)]
fn four_modes_multiuser_and_sip023_relay_tcp_udp() {
    let dir = TempDirGuard::new("modes");
    let echo_tcp_a = PrefixEchoTcpServer::start(b"ALICE:");
    let echo_tcp_anon = PrefixEchoTcpServer::start(b"ANON:");
    #[cfg(feature = "tun-tcp")]
    let echo_udp = EchoUdpServer::start();

    let spw16 = Base64::encode_string(&[0x31u8; 16]);
    let upw_alice = Base64::encode_string(&[0x41u8; 16]);
    let upw_anon = Base64::encode_string(&[0x42u8; 16]);

    // 1. SS-2022 AES multi-user (serverPassword + users[]) with inboundUser routing & O(1) EIH
    let p_m2 = free_v4_tcp_udp_port();
    let s_m2_alice = free_v4_port();
    let s_m2_anon = free_v4_port();
    #[cfg(feature = "tun-tcp")]
    let u_m2_alice = free_v4_udp_port();

    let srv_m2 = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "ss-m2",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {p_m2}}},
                    "settings": {{
                        "method": "2022-blake3-aes-128-gcm",
                        "serverPassword": "{spw16}",
                        "users": [
                            {{"password": "{upw_alice}", "name": "alice"}},
                            {{"password": "{upw_anon}"}}
                        ]
                    }}
                }}],
                "outbound": [
                    {{"tag": "dir-def", "protocol": "direct"}},
                    {{"tag": "dir-alice", "protocol": "direct"}}
                ],
                "route": {{
                    "rules": [
                        {{"when": {{"all": [{{"inboundProtocol": ["shadowsocks"]}}, {{"inboundUser": ["alice"]}}]}}, "action": {{"type": "route", "outbound": "dir-alice"}}}}
                    ],
                    "final": "dir-def"
                }}
            }}"#
        ),
        &dir.0,
    );
    #[cfg(feature = "tun-tcp")]
    let m2_udp_in = format!(
        r#", {{"tag": "u-alice", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_m2_alice}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}}}}}"#,
        up = echo_udp.port
    );
    #[cfg(not(feature = "tun-tcp"))]
    let m2_udp_in = String::new();
    let cli_m2 = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{"tag": "s-alice", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_m2_alice}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                    {{"tag": "s-anon", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_m2_anon}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                    {m2_udp_in}
                ],
                "outbound": [
                    {{"tag": "out-alice", "protocol": "shadowsocks", "server": {{"address": "127.0.0.1", "port": {p_m2}}}, "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{spw16}:{upw_alice}"}}}},
                    {{"tag": "out-anon", "protocol": "shadowsocks", "server": {{"address": "127.0.0.1", "port": {p_m2}}}, "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{spw16}:{upw_anon}"}}}}
                ],
                "route": {{
                    "rules": [
                        {{"when": {{"inbound": ["s-anon"]}}, "action": {{"type": "route", "outbound": "out-anon"}}}}
                    ],
                    "final": "out-alice"
                }}
            }}"#
        ),
        &dir.0,
    );
    let got_a = socks5_tcp_prefixed_echo_retry(s_m2_alice, "127.0.0.1", echo_tcp_a.port, b"hi", 8);
    assert_eq!(&got_a, b"ALICE:hi");
    let got_anon = socks5_tcp_prefixed_echo_retry(s_m2_anon, "127.0.0.1", echo_tcp_anon.port, b"yo", 7);
    assert_eq!(&got_anon, b"ANON:yo");
    #[cfg(feature = "tun-tcp")]
    assert_eq!(udp_direct_echo_retry(u_m2_alice, b"m2-udp"), b"m2-udp");
    let _ = cli_m2.shutdown();
    let _ = srv_m2.shutdown();

    // 2. Legacy AEAD multi-user: omitted allowLegacyMultiUser fails, explicit true works, >64 emits warning
    assert!(load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "ss-leg-no", "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 18001},
                "settings": {"method": "aes-256-gcm", "users": [{"password": "p1"}, {"password": "p2"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }"#
    )
    .is_err());

    let p_m3 = free_v4_tcp_udp_port();
    let s_m3 = free_v4_port();
    #[cfg(feature = "tun-tcp")]
    let u_m3 = free_v4_udp_port();
    let srv_m3 = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "ss-m3",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {p_m3}}},
                    "settings": {{
                        "method": "aes-256-gcm",
                        "allowLegacyMultiUser": true,
                        "users": [
                            {{"password": "leg-user-1", "name": "u1"}},
                            {{"password": "leg-user-2", "name": "u2"}}
                        ]
                    }}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        ),
        &dir.0,
    );
    #[cfg(feature = "tun-tcp")]
    let m3_udp_in = format!(
        r#", {{"tag": "u3", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_m3}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}}}}}"#,
        up = echo_udp.port
    );
    #[cfg(not(feature = "tun-tcp"))]
    let m3_udp_in = String::new();
    let cli_m3 = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{"tag": "s3", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_m3}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                    {m3_udp_in}
                ],
                "outbound": [{{
                    "tag": "o3", "protocol": "shadowsocks",
                    "server": {{"address": "127.0.0.1", "port": {p_m3}}},
                    "settings": {{"method": "aes-256-gcm", "password": "leg-user-2"}}
                }}],
                "route": {{"final": "o3"}}
            }}"#
        ),
        &dir.0,
    );
    let leg_tcp = socks5_tcp_prefixed_echo_retry(s_m3, "127.0.0.1", echo_tcp_a.port, b"leg2", 10);
    assert_eq!(&leg_tcp, b"ALICE:leg2");
    #[cfg(feature = "tun-tcp")]
    assert_eq!(udp_direct_echo_retry(u_m3, b"leg-udp-cache"), b"leg-udp-cache");
    let _ = cli_m3.shutdown();
    let _ = srv_m3.shutdown();

    let mut users_65 = String::from("[");
    for idx in 0..65 {
        if idx > 0 {
            users_65.push(',');
        }
        let _ = write!(users_65, r#"{{"password": "u-{idx}"}}"#);
    }
    users_65.push(']');
    let plan_65 = load_core_config_json(&format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "ss-65", "protocol": "shadowsocks",
                "listen": {{"address": "127.0.0.1", "port": 18002}},
                "settings": {{"method": "aes-128-gcm", "allowLegacyMultiUser": true, "users": {users_65}}}
            }}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#
    ))
    .unwrap();
    assert!(
        plan_65
            .warnings()
            .iter()
            .any(|w| w.to_string().contains("O(N)"))
            && plan_65.warnings().iter().any(|w| {
                let msg = w.to_string();
                msg.contains("65") && msg.contains("high severity")
            }),
        "expected >64 legacy multi-user warning: {:?}",
        plan_65.warnings()
    );

    // 3. Multi-hop SIP023 EIH Relay: Client (relay:exit:user) -> Weneed Relay -> Weneed Exit
    let relay_psk = Base64::encode_string(&[0x51u8; 32]);
    let exit_server_psk = Base64::encode_string(&[0x52u8; 32]);
    let exit_user_psk = Base64::encode_string(&[0x53u8; 32]);

    assert!(load_core_config_json(&format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "ss-r-bad-mux", "protocol": "shadowsocks",
                "listen": {{"address": "127.0.0.1", "port": 18003}},
                "multiplex": {{"enabled": true}},
                "settings": {{
                    "method": "2022-blake3-aes-256-gcm",
                    "serverPassword": "{relay_psk}",
                    "destinations": [{{"password": "{exit_server_psk}", "address": "127.0.0.1", "port": 18004}}]
                }}
            }}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#
    ))
    .is_err());

    let p_exit = free_v4_tcp_udp_port();
    let p_relay = free_v4_tcp_udp_port();
    let s_relay = free_v4_port();
    #[cfg(feature = "tun-tcp")]
    let u_relay = free_v4_udp_port();

    let srv_exit = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "ss-exit",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {p_exit}}},
                    "settings": {{
                        "method": "2022-blake3-aes-256-gcm",
                        "serverPassword": "{exit_server_psk}",
                        "users": [{{"password": "{exit_user_psk}", "name": "end-user"}}]
                    }}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        ),
        &dir.0,
    );
    let srv_relay = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "ss-relay",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {p_relay}}},
                    "settings": {{
                        "method": "2022-blake3-aes-256-gcm",
                        "serverPassword": "{relay_psk}",
                        "destinations": [{{
                            "name": "to-exit",
                            "password": "{exit_server_psk}",
                            "address": "127.0.0.1",
                            "port": {p_exit}
                        }}]
                    }}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        ),
        &dir.0,
    );
    #[cfg(feature = "tun-tcp")]
    let relay_udp_in = format!(
        r#", {{"tag": "u-rel", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_relay}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}}}}}"#,
        up = echo_udp.port
    );
    #[cfg(not(feature = "tun-tcp"))]
    let relay_udp_in = String::new();
    let cli_relay = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{"tag": "s-rel", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_relay}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                    {relay_udp_in}
                ],
                "outbound": [{{
                    "tag": "out-rel", "protocol": "shadowsocks",
                    "server": {{"address": "127.0.0.1", "port": {p_relay}}},
                    "settings": {{
                        "method": "2022-blake3-aes-256-gcm",
                        "password": "{relay_psk}:{exit_server_psk}:{exit_user_psk}"
                    }}
                }}],
                "route": {{"final": "out-rel"}}
            }}"#
        ),
        &dir.0,
    );

    let r_tcp = socks5_tcp_prefixed_echo_retry(s_relay, "127.0.0.1", echo_tcp_anon.port, b"eih-relay-tcp", 18);
    assert_eq!(&r_tcp, b"ANON:eih-relay-tcp");
    #[cfg(feature = "tun-tcp")]
    assert_eq!(
        udp_direct_echo_retry(u_relay, b"eih-relay-udp"),
        b"eih-relay-udp"
    );

    let _ = cli_relay.shutdown();
    let _ = srv_relay.shutdown();
    let _ = srv_exit.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying live Shadowsocks user management API, routing predicates, and log secret redaction"
)]
fn live_api_routing_predicates_and_redaction() {
    let dir = TempDirGuard::new("api-redact");
    let echo_domain = PrefixEchoTcpServer::start(b"DOM:");
    let echo_ip = PrefixEchoTcpServer::start(b"IP:");
    let echo_alice = PrefixEchoTcpServer::start(b"AL:");
    let spw16 = Base64::encode_string(&[0x61u8; 16]);
    let upw_alice = Base64::encode_string(&[0x62u8; 16]);
    let upw_anon = Base64::encode_string(&[0x63u8; 16]);
    let eih_alice = Base64::encode_string(&blake3_eih_id(&[0x62u8; 16]));

    let api_secret = "c220-ss-api-secret";
    let api_port_cfg = free_v4_port();
    let ss_port = free_v4_port();
    let s_alice = free_v4_port();
    let s_anon = free_v4_port();
    let log_rel = "c220-api.log";

    let srv = start_core(
        &format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "api": {{"enabled": true, "secret": "{api_secret}", "protocols": ["weneedHttp"], "listen": {{"address": "127.0.0.1", "port": {api_port_cfg}}}}},
                    "stats": {{"enabled": true, "inbound": true, "outbound": true, "users": true, "connections": true}},
                    "log": {{"runtime": {{"level": "debug", "outputs": [{{"type": "file", "path": "{log_rel}"}}]}}}}
                }},
                "inbound": [{{
                    "tag": "ss-api",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {ss_port}}},
                    "settings": {{
                        "method": "2022-blake3-aes-128-gcm",
                        "serverPassword": "{spw16}",
                        "users": []
                    }}
                }}],
                "dns": {{
                    "resolvers": [{{"tag": "hosts", "type": "hosts", "settings": {{"entries": {{"dom.c220.test": ["127.0.0.1"]}}}}}}],
                    "final": "hosts"
                }},
                "outbound": [
                    {{"tag": "out-dom", "protocol": "direct"}},
                    {{"tag": "out-ip", "protocol": "direct"}},
                    {{"tag": "out-alice", "protocol": "direct"}}
                ],
                "route": {{
                    "rules": [
                        {{"when": {{"all": [{{"inboundProtocol": ["shadowsocks"]}}, {{"inboundTargetType": ["domain"]}}]}}, "action": {{"type": "route", "outbound": "out-dom"}}}},
                        {{"when": {{"all": [{{"inboundProtocol": ["shadowsocks"]}}, {{"inboundUser": ["alice"]}}]}}, "action": {{"type": "route", "outbound": "out-alice"}}}}
                    ],
                    "final": "out-ip"
                }}
            }}"#
        ),
        &dir.0,
    );
    let cli = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{"tag": "sa", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_alice}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                    {{"tag": "sn", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_anon}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                ],
                "outbound": [
                    {{"tag": "oa", "protocol": "shadowsocks", "server": {{"address": "127.0.0.1", "port": {ss_port}}}, "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{spw16}:{upw_alice}"}}}},
                    {{"tag": "on", "protocol": "shadowsocks", "server": {{"address": "127.0.0.1", "port": {ss_port}}}, "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{spw16}:{upw_anon}"}}}}
                ],
                "route": {{
                    "rules": [{{"when": {{"inbound": ["sn"]}}, "action": {{"type": "route", "outbound": "on"}}}}],
                    "final": "oa"
                }}
            }}"#
        ),
        &dir.0,
    );

    let api_port = srv.api_listener_addrs()[0].port();
    assert!(socks5_tcp_echo(s_alice, "127.0.0.1", echo_alice.port, b"no-user").is_err());

    let (st_add1, _) = http_api_request(
        api_port,
        "POST",
        "/api/v1/inbounds/ss-api/users",
        api_secret,
        Some(&format!(r#"{{"password":"{upw_alice}","name":"alice"}}"#)),
    );
    assert!(st_add1 == 200 || st_add1 == 201);
    let (st_add2, _) = http_api_request(
        api_port,
        "POST",
        "/api/v1/inbounds/ss-api/users",
        api_secret,
        Some(&format!(r#"{{"password":"{upw_anon}"}}"#)),
    );
    assert!(st_add2 == 200 || st_add2 == 201);

    // Hold one live connection for redaction + kick check.
    let mut live_a = socks5_connect_target(s_alice, "127.0.0.1", echo_alice.port).unwrap();
    live_a.write_all(b"hi").unwrap();
    let mut b_live = [0u8; 5];
    live_a.read_exact(&mut b_live).unwrap();
    assert_eq!(&b_live, b"AL:hi");

    // Verify inboundTargetType domain vs ip (and anon falls through inboundUser(["alice"])).
    assert_eq!(
        socks5_tcp_prefixed_echo_retry(s_anon, "dom.c220.test", echo_domain.port, b"d1", 6),
        b"DOM:d1"
    );
    assert_eq!(
        socks5_tcp_prefixed_echo_retry(s_anon, "127.0.0.1", echo_ip.port, b"i1", 5),
        b"IP:i1"
    );

    let id_alice = shadowsocks_account_id(&[0x62u8; 16]);
    let (_, inb_body) = http_api_request(api_port, "GET", "/api/v1/inbounds", api_secret, None);
    let (_, us_body) = http_api_request(api_port, "GET", "/api/v1/inbounds/ss-api/users", api_secret, None);
    let (_, conn_body) = http_api_request(api_port, "GET", "/api/v1/connections", api_secret, None);
    let (_, stat_body) = http_api_request(api_port, "GET", "/api/v1/stats", api_secret, None);
    for text in [&inb_body, &us_body, &conn_body, &stat_body] {
        assert!(!text.contains(&spw16), "serverPassword leaked: {text}");
        assert!(!text.contains(&upw_alice), "user password leaked: {text}");
        assert!(!text.contains(&upw_anon), "anon password leaked: {text}");
        assert!(!text.contains(&eih_alice), "EIH hash leaked: {text}");
    }
    assert!(inb_body.contains("\"protocol\":\"shadowsocks\""));
    assert!(us_body.contains(&*id_alice));
    assert!(conn_body.contains(&*id_alice));
    assert!(stat_body.contains(&*id_alice));
    assert!(stat_body.contains("\"out-dom\""));
    assert!(stat_body.contains("\"out-ip\""));
    assert!(stat_body.contains("\"out-alice\""));

    let (st_cred, cred_body) = http_api_request(
        api_port,
        "GET",
        &format!("/api/v1/inbounds/ss-api/users/{id_alice}/credential"),
        api_secret,
        None,
    );
    assert_eq!(st_cred, 200);
    assert!(cred_body.contains(&format!("\"password\":\"{upw_alice}\"")));

    // Kick tears down live stream.
    let (st_kick, kick_body) = http_api_request(
        api_port,
        "POST",
        &format!("/api/v1/inbounds/ss-api/users/{id_alice}/kick"),
        api_secret,
        Some("{}"),
    );
    assert_eq!(st_kick, 200);
    assert!(!kick_body.contains("\"kickedSessions\":0"));
    assert!(matches!(live_a.read(&mut b_live), Ok(0) | Err(_)));

    // Disable -> rejected; delete -> rejected.
    let (st_dis, _) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/inbounds/ss-api/users/{id_alice}"),
        api_secret,
        Some(r#"{"enabled":false}"#),
    );
    assert_eq!(st_dis, 200);
    assert!(socks5_tcp_echo(s_alice, "127.0.0.1", echo_alice.port, b"off").is_err());
    let (st_del, _) = http_api_request(
        api_port,
        "DELETE",
        &format!("/api/v1/inbounds/ss-api/users/{id_alice}"),
        api_secret,
        Some("{}"),
    );
    assert_eq!(st_del, 200);
    assert!(socks5_tcp_echo(s_alice, "127.0.0.1", echo_alice.port, b"del").is_err());

    // Public bind warnings check ("none" high severity, bare SS-2022 medium severity).
    let w_none = load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in-pub", "protocol": "shadowsocks", "listen": {"address": "0.0.0.0", "port": 18005}, "settings": {"method": "none"}}],
            "outbound": [{"tag": "out-pub", "protocol": "shadowsocks", "server": {"address": "example.com", "port": 18005}, "settings": {"method": "none"}}],
            "route": {"final": "out-pub"}
        }"#,
    )
    .unwrap();
    assert!(w_none.warnings().len() >= 2);
    let w_ss = load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in-pub", "protocol": "shadowsocks", "listen": {"address": "0.0.0.0", "port": 18006}, "settings": {"method": "aes-256-gcm", "password": "secret"}}],
            "outbound": [{"tag": "out-pub", "protocol": "shadowsocks", "server": {"address": "example.com", "port": 18006}, "settings": {"method": "aes-256-gcm", "password": "secret"}}],
            "route": {"final": "out-pub"}
        }"#,
    )
    .unwrap();
    assert!(w_ss.warnings().len() >= 2);

    let _ = cli.shutdown();
    let _ = srv.shutdown();
    let log_text = std::fs::read_to_string(dir.0.join(log_rel)).unwrap_or_default();
    assert!(!log_text.contains(&spw16));
    assert!(!log_text.contains(&upw_alice));
    assert!(!log_text.contains(&upw_anon));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test covering bare vs non-bare Shadowsocks UoT, sing-mux, and anti-nesting guards"
)]
fn bare_vs_nonbare_uot_sing_mux_and_anti_nesting() {
    let dir = TempDirGuard::new("uot-mux");
    let pki = build_test_pki(&["ss.c220.test"]);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);

    let echo_tcp = EchoTcpServer::start();
    #[cfg(feature = "tun-tcp")]
    let echo_udp = EchoUdpServer::start();

    // Config validation gates:
    // - UDP-only shadowsocks rejects acceptProxyProtocol and multiplex
    // - method="none" non-bare explicit udpEncoding="native" rejected
    // - muxCool rejected
    // - non-bare AEAD explicit udpEncoding="native" allowed with warning
    assert!(load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "u-bad-pp", "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 18010, "networks": ["udp"], "acceptProxyProtocol": true},
                "settings": {"method": "aes-256-gcm", "password": "pw"}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }"#
    )
    .is_err());
    assert!(load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "u-bad-mux", "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 18011, "networks": ["udp"]},
                "multiplex": {"enabled": true},
                "settings": {"method": "aes-256-gcm", "password": "pw"}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }"#
    )
    .is_err());
    assert!(load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18012}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": 18013},
                "transport": {"type": "ws", "settings": {"path": "/w"}},
                "settings": {"method": "none", "udpEncoding": "native"}
            }],
            "route": {"final": "o"}
        }"#
    )
    .is_err());
    assert!(load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18014}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": 18015},
                "multiplex": {"enabled": true, "protocol": "muxCool"},
                "settings": {"method": "aes-256-gcm", "password": "pw"}
            }],
            "route": {"final": "o"}
        }"#
    )
    .is_err());
    let plan_warn_native = load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18016}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": 18017},
                "security": {"type": "tls", "settings": {"serverName": "ss.c220.test"}},
                "settings": {"method": "aes-256-gcm", "password": "pw", "udpEncoding": "native"}
            }],
            "route": {"final": "o"}
        }"#
    )
    .unwrap();
    assert!(!plan_warn_native.warnings().is_empty());

    // Non-bare WS+TLS inbound: NEVER opens raw UDP (trap socket bound to same UDP port proves zero conflict/leak!),
    // while omitted udpEncoding on non-bare outbound automatically uses sing-UoTv2.
    #[cfg(all(feature = "transport-ws", feature = "tun-tcp"))]
    {
        let p_ws_same = free_v4_tcp_udp_port();
        let trap_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, p_ws_same)).unwrap();
        let u_ws_in = free_v4_udp_port();
        let u_v1_in = free_v4_udp_port();
        let s_ws = free_v4_port();
        let p_mux_onlytcp = free_v4_tcp_udp_port();
        let s_mux_onlytcp = free_v4_port();
        let u_mux_onlytcp = free_v4_udp_port();
        let p_mux_both = free_v4_port();
        let s_mux_both = free_v4_port();
        let u_mux_both = free_v4_udp_port();

        let psk32 = Base64::encode_string(&[0x71u8; 32]);
        let srv = start_core(
            &format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [
                        {{
                            "tag": "in-ws", "protocol": "shadowsocks",
                            "listen": {{"address": "127.0.0.1", "port": {p_ws_same}}},
                            "transport": {{"type": "ws", "settings": {{"path": "/ss"}}}},
                            "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                            "multiplex": {{"enabled": true}},
                            "settings": {{"method": "2022-blake3-chacha20-poly1305", "password": "{psk32}"}}
                        }},
                        {{
                            "tag": "in-mux-ot", "protocol": "shadowsocks",
                            "listen": {{"address": "127.0.0.1", "port": {p_mux_onlytcp}}},
                            "multiplex": {{"enabled": true}},
                            "settings": {{"method": "aes-256-gcm", "password": "mux-onlytcp-pw"}}
                        }},
                        {{
                            "tag": "in-mux-both", "protocol": "shadowsocks",
                            "listen": {{"address": "127.0.0.1", "port": {p_mux_both}}},
                            "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                            "multiplex": {{"enabled": true}},
                            "settings": {{"method": "2022-blake3-aes-256-gcm", "password": "{psk32}"}}
                        }}
                    ],
                    "outbound": [{{"tag": "d", "protocol": "direct"}}],
                    "route": {{"final": "d"}}
                }}"#
            ),
            &dir.0,
        );
        // Non-bare inbound has only 1 address (TCP), not an implicit UDP socket!
        assert_eq!(srv.listener_addrs().len(), 4); // ws-tcp(1) + bare(tcp+udp=2) + tls-tcp(1)
        trap_udp.set_nonblocking(true).unwrap();

        let cli = start_core(
            &format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [
                        {{"tag": "s-ws", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_ws}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                        {{"tag": "u-auto-v2", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_ws_in}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}}}}},
                        {{"tag": "u-v1", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_v1_in}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}}}}},
                        {{"tag": "s-ot", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_mux_onlytcp}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                        {{"tag": "u-ot", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_mux_onlytcp}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}}}}},
                        {{"tag": "s-mb", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_mux_both}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                        {{"tag": "u-mb", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_mux_both}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}}}}}
                    ],
                    "outbound": [
                        {{
                            "tag": "out-ws-v2", "protocol": "shadowsocks",
                            "server": {{"address": "127.0.0.1", "port": {p_ws_same}}},
                            "transport": {{"type": "ws", "settings": {{"path": "/ss"}}}},
                            "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "serverName": "ss.c220.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                            "settings": {{"method": "2022-blake3-chacha20-poly1305", "password": "{psk32}"}}
                        }},
                        {{
                            "tag": "out-ws-v1", "protocol": "shadowsocks",
                            "server": {{"address": "127.0.0.1", "port": {p_ws_same}}},
                            "transport": {{"type": "ws", "settings": {{"path": "/ss"}}}},
                            "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "serverName": "ss.c220.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                            "settings": {{"method": "2022-blake3-chacha20-poly1305", "password": "{psk32}", "udpEncoding": "sing-UoTv1"}}
                        }},
                        {{
                            "tag": "out-ot", "protocol": "shadowsocks",
                            "server": {{"address": "127.0.0.1", "port": {p_mux_onlytcp}}},
                            "multiplex": {{"enabled": true, "protocol": "yamux", "onlyTcp": true, "padding": true}},
                            "settings": {{"method": "aes-256-gcm", "password": "mux-onlytcp-pw"}}
                        }},
                        {{
                            "tag": "out-mb", "protocol": "shadowsocks",
                            "server": {{"address": "127.0.0.1", "port": {p_mux_both}}},
                            "security": {{"type": "tls", "settings": {{"serverName": "ss.c220.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                            "multiplex": {{"enabled": true, "protocol": "h2mux", "onlyTcp": false}},
                            "settings": {{"method": "2022-blake3-aes-256-gcm", "password": "{psk32}"}}
                        }}
                    ],
                    "route": {{
                        "rules": [
                            {{"when": {{"inbound": ["s-ws", "u-auto-v2"]}}, "action": {{"type": "route", "outbound": "out-ws-v2"}}}},
                            {{"when": {{"inbound": ["u-v1"]}}, "action": {{"type": "route", "outbound": "out-ws-v1"}}}},
                            {{"when": {{"inbound": ["s-ot", "u-ot"]}}, "action": {{"type": "route", "outbound": "out-ot"}}}},
                            {{"when": {{"inbound": ["s-mb", "u-mb"]}}, "action": {{"type": "route", "outbound": "out-mb"}}}}
                        ],
                        "final": "out-ws-v2"
                    }}
                }}"#,
                up = echo_udp.port
            ),
            &dir.0,
        );

        assert_eq!(socks5_tcp_echo_retry(s_ws, "127.0.0.1", echo_tcp.port, b"ws-tcp"), b"ws-tcp");
        assert_eq!(udp_direct_echo_retry(u_ws_in, b"ws-auto-uotv2"), b"ws-auto-uotv2");
        assert_eq!(udp_direct_echo_retry(u_v1_in, b"ws-explicit-uotv1"), b"ws-explicit-uotv1");
        let mut trap_buf = [0u8; 64];
        assert!(trap_udp.recv_from(&mut trap_buf).is_err(), "UDP packet leaked outside non-bare carrier!");

        // sing-mux onlyTcp=true (TCP yamux + separate native UDP) + onlyTcp=false (h2mux TCP & UDP)
        assert_eq!(socks5_tcp_echo_retry(s_mux_onlytcp, "127.0.0.1", echo_tcp.port, b"yamux-tcp"), b"yamux-tcp");
        assert_eq!(udp_direct_echo_retry(u_mux_onlytcp, b"yamux-native-udp"), b"yamux-native-udp");
        assert_eq!(socks5_tcp_echo_retry(s_mux_both, "127.0.0.1", echo_tcp.port, b"h2mux-tcp"), b"h2mux-tcp");
        assert_eq!(udp_direct_echo_retry(u_mux_both, b"h2mux-udp"), b"h2mux-udp");

        // Anti-nesting: connecting through SOCKS to v1.mux.cool or sp.mux.sing-box.arpa or UoT magic domain MUST fail.
        for forbidden in ["v1.mux.cool", "sp.mux.sing-box.arpa", "sp.v2.udp-over-tcp.arpa", "sp.udp-over-tcp.arpa"] {
            assert!(
                socks5_tcp_echo(s_ws, forbidden, 444, b"nest").is_err(),
                "nested magic target {forbidden} unexpectedly succeeded"
            );
        }

        let _ = cli.shutdown();
        let _ = srv.shutdown();
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E matrix covering Shadowsocks over TLS, REALITY, httpupgrade, h2, gRPC, XHTTP, QUIC, mKCP, and sniRouter"
)]
fn all_carriers_security_and_sni_router() {
    let dir = TempDirGuard::new("carriers");
    let pki = build_test_pki(&["car.ss.test", "sni.ss.test"]);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let echo_tcp = EchoTcpServer::start();
    #[cfg(feature = "tun-tcp")]
    let echo_udp = EchoUdpServer::start();
    let psk16 = Base64::encode_string(&[0x81u8; 16]);

    let run_case = |label: &str,
                    in_t: &str,
                    out_t: &str,
                    in_s: &str,
                    out_s: &str,
                    listen_j: &str,
                    server_j: &str,
                    reserved_udp: Vec<UdpSocket>| {
        let s_port = free_v4_port();
        #[cfg(feature = "tun-tcp")]
        let u_port = free_v4_udp_port();
        let srv_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "in-c", "protocol": "shadowsocks",
                    {listen_j}
                    {in_t}
                    {in_s}
                    "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        );
        #[cfg(feature = "tun-tcp")]
        let udp_in = format!(
            r#", {{"tag": "u-c", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_port}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}}}}}"#,
            up = echo_udp.port
        );
        #[cfg(not(feature = "tun-tcp"))]
        let udp_in = String::new();
        let cli_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{"tag": "s-c", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_port}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                    {udp_in}
                ],
                "outbound": [{{
                    "tag": "o-c", "protocol": "shadowsocks",
                    {server_j}
                    {out_t}
                    {out_s}
                    "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                }}],
                "route": {{"final": "o-c"}}
            }}"#
        );
        drop(reserved_udp);
        let srv = start_core(&srv_cfg, &dir.0);
        let cli = start_core(&cli_cfg, &dir.0);
        let msg = format!("carrier-tcp-{label}");
        assert_eq!(
            socks5_tcp_echo_retry(s_port, "127.0.0.1", echo_tcp.port, msg.as_bytes()),
            msg.as_bytes(),
            "TCP failed for {label}"
        );
        #[cfg(feature = "tun-tcp")]
        {
            let umsg = format!("carrier-udp-{label}");
            assert_eq!(
                udp_direct_echo_retry(u_port, umsg.as_bytes()),
                umsg.as_bytes(),
                "UDP failed for {label}"
            );
        }
        let _ = cli.shutdown();
        let _ = srv.shutdown();
    };

    let tls_in = format!(
        r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
    );
    let tls_out = r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "serverName": "car.ss.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#;

    // 1. tcp + tls + REALITY
    let p_tls = free_v4_port();
    run_case(
        "tcp-tls",
        "",
        "",
        &tls_in,
        tls_out,
        &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_tls}}},"#),
        &format!(r#""server": {{"address": "127.0.0.1", "port": {p_tls}}},"#),
        Vec::new(),
    );

    let (real_priv, real_pub, _) = generate_reality_keypair("car.ss.test", "0102030405060708");
    let real_fallback = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "fb",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {p_fb}}},
                    "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                    "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#,
            p_fb = free_v4_port()
        ),
        &dir.0,
    );
    let fb_port = real_fallback.listener_addrs()[0].port();
    let p_real = free_v4_port();
    run_case(
        "tcp-reality",
        "",
        "",
        &format!(
            r#""security": {{"type": "reality", "settings": {{"dest": "127.0.0.1:{fb_port}", "serverNames": ["car.ss.test"], "privateKey": "{real_priv}", "shortIds": ["0102030405060708"]}}}},"#
        ),
        &format!(
            r#""security": {{"type": "reality", "settings": {{"serverName": "car.ss.test", "publicKey": "{real_pub}", "shortId": "0102030405060708", "fingerprint": "chrome"}}}},"#
        ),
        &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_real}}},"#),
        &format!(r#""server": {{"address": "127.0.0.1", "port": {p_real}}},"#),
        Vec::new(),
    );

    // 2. httpupgrade + tls, legacy http(h2) + tls
    #[cfg(feature = "transport-httpupgrade")]
    {
        let p_hu = free_v4_port();
        run_case(
            "httpupgrade-tls",
            r#""transport": {"type": "httpupgrade", "settings": {"path": "/hu"}},"#,
            r#""transport": {"type": "httpupgrade", "settings": {"path": "/hu"}},"#,
            &tls_in,
            tls_out,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_hu}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_hu}}},"#),
            Vec::new(),
        );
    }
    #[cfg(feature = "transport-legacy-http")]
    {
        let p_h2 = free_v4_port();
        run_case(
            "http-h2-tls",
            r#""transport": {"type": "http", "settings": {"host": "car.ss.test", "path": "/hh2", "httpVersions": ["h2"]}},"#,
            r#""transport": {"type": "http", "settings": {"host": "car.ss.test", "path": "/hh2", "httpVersion": "h2"}},"#,
            &format!(r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#),
            r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "serverName": "car.ss.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_h2}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_h2}}},"#),
            Vec::new(),
        );
    }

    // 3. grpc (multi + reality)
    #[cfg(feature = "transport-grpc")]
    {
        let p_gr = free_v4_port();
        run_case(
            "grpc-multi-tls",
            r#""transport": {"type": "grpc", "settings": {"serviceName": "SsGrpc"}},"#,
            r#""transport": {"type": "grpc", "settings": {"serviceName": "SsGrpc", "multiMode": true}},"#,
            &format!(r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#),
            r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "serverName": "car.ss.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_gr}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_gr}}},"#),
            Vec::new(),
        );
        let p_gr_r = free_v4_port();
        run_case(
            "grpc-reality",
            r#""transport": {"type": "grpc", "settings": {"serviceName": "SsReal"}},"#,
            r#""transport": {"type": "grpc", "settings": {"serviceName": "SsReal", "multiMode": false}},"#,
            &format!(
                r#""security": {{"type": "reality", "settings": {{"dest": "127.0.0.1:{fb_port}", "serverNames": ["car.ss.test"], "privateKey": "{real_priv}", "shortIds": ["0102030405060708"]}}}},"#
            ),
            &format!(
                r#""security": {{"type": "reality", "settings": {{"serverName": "car.ss.test", "publicKey": "{real_pub}", "shortId": "0102030405060708", "fingerprint": "chrome"}}}},"#
            ),
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_gr_r}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_gr_r}}},"#),
            Vec::new(),
        );
    }

    // 4. xhttp (h2 + h3)
    #[cfg(feature = "transport-xhttp")]
    {
        let p_xh = free_v4_port();
        run_case(
            "xhttp-h2-tls",
            r#""transport": {"type": "xhttp", "settings": {"path": "/ssxh", "mode": "auto", "httpVersions": ["h2"]}},"#,
            r#""transport": {"type": "xhttp", "settings": {"path": "/ssxh", "mode": "stream-one", "httpVersion": "h2"}},"#,
            &tls_in,
            tls_out,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_xh}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_xh}}},"#),
            Vec::new(),
        );
    }
    #[cfg(all(feature = "transport-xhttp", feature = "transport-xhttp-h3"))]
    {
        let p_h3 = free_v4_tcp_udp_port();
        run_case(
            "xhttp-h3",
            r#""transport": {"type": "xhttp", "settings": {"path": "/ssh3", "httpVersions": ["h2", "h3"]}},"#,
            r#""transport": {"type": "xhttp", "settings": {"path": "/ssh3", "httpVersion": "h3"}},"#,
            &tls_in,
            tls_out,
            &format!(r#""listen": [{{"address": "127.0.0.1", "port": {p_h3}, "networks": ["tcp", "udp"]}}],"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_h3}}},"#),
            Vec::new(),
        );
    }

    // 5. quic + tls & mkcp + none
    #[cfg(feature = "transport-quic")]
    {
        let (q_port, q_sock) = reserve_v4_udp_port();
        run_case(
            "quic-tls",
            r#""transport": {"type": "quic", "settings": {"packetEncryption": "aes-128-gcm", "key": "ss-quic-key"}},"#,
            r#""transport": {"type": "quic", "settings": {"packetEncryption": "aes-128-gcm", "key": "ss-quic-key"}},"#,
            &tls_in,
            tls_out,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {q_port}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {q_port}}},"#),
            vec![q_sock],
        );
    }
    #[cfg(feature = "transport-mkcp")]
    {
        let (m_port, m_sock) = reserve_v4_udp_port();
        run_case(
            "mkcp-none",
            r#""transport": {"type": "mkcp", "settings": {"seed": "ss-mkcp-seed"}},"#,
            r#""transport": {"type": "mkcp", "settings": {"seed": "ss-mkcp-seed"}},"#,
            r#""security": {"type": "none"},"#,
            r#""security": {"type": "none"},"#,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {m_port}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {m_port}}},"#),
            vec![m_sock],
        );
    }

    // 6. sniRouter fronting Shadowsocks over TLS
    let p_sni = free_v4_port();
    let s_sni = free_v4_port();
    let srv_sni = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{
                        "tag": "sni-in", "protocol": "sniRouter",
                        "listen": {{"address": "127.0.0.1", "port": {p_sni}}},
                        "settings": {{"rules": [{{"sni": ["sni.ss.test"], "inbound": "in-sni-ss"}}]}}
                    }},
                    {{
                        "tag": "in-sni-ss", "protocol": "shadowsocks",
                        "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                    }}
                ],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        ),
        &dir.0,
    );
    let cli_sni = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_sni}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
                "outbound": [{{
                    "tag": "o", "protocol": "shadowsocks",
                    "server": {{"address": "127.0.0.1", "port": {p_sni}}},
                    "security": {{"type": "tls", "settings": {{"serverName": "sni.ss.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                    "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                }}],
                "route": {{"final": "o"}}
            }}"#
        ),
        &dir.0,
    );
    assert_eq!(
        socks5_tcp_echo_retry(s_sni, "127.0.0.1", echo_tcp.port, b"sni-ss-ok"),
        b"sni-ss-ok"
    );
    let _ = cli_sni.shutdown();
    let _ = srv_sni.shutdown();
    let _ = real_fallback.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying Shadowsocks anti-replay, padding, and active probe defenses"
)]
fn anti_replay_padding_and_active_probe_defenses() {
    let dir = TempDirGuard::new("defenses");
    // Unpadded Base64 must parse cleanly; raw ASCII length-16 SS-2022 must be rejected.
    let psk16 = [0x91u8; 16];
    let psk16_b64_unpadded = Base64::encode_string(&psk16).trim_end_matches('=').to_owned();
    assert!(!psk16_b64_unpadded.contains('='));
    assert!(load_core_config_json(&format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{"tag": "s1", "protocol": "shadowsocks", "listen": {{"address": "127.0.0.1", "port": 18020}}, "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16_b64_unpadded}", "limits": {{"maxReplays": 4096}}}}}}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#
    ))
    .is_ok());
    // 16 ASCII bytes that do not decode to valid 16B base64 must be rejected (no Xray raw ASCII fallback).
    assert!(load_core_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s2", "protocol": "shadowsocks", "listen": {"address": "127.0.0.1", "port": 18021}, "settings": {"method": "2022-blake3-aes-128-gcm", "password": "raw_ascii_16_byt"}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }"#
    )
    .is_err());

    let echo_tcp = EchoTcpServer::start();
    let p_bare = free_v4_tcp_udp_port();
    let p_leg = free_v4_tcp_udp_port();
    let p_tls = free_v4_port();
    let pki = build_test_pki(&["probe.ss.test"]);
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);

    let srv = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{"tag": "ss-bare", "protocol": "shadowsocks", "listen": {{"address": "127.0.0.1", "port": {p_bare}}}, "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16_b64_unpadded}"}}}},
                    {{"tag": "ss-leg", "protocol": "shadowsocks", "listen": {{"address": "127.0.0.1", "port": {p_leg}}}, "settings": {{"method": "aes-128-gcm", "password": "legacy-drain-pw"}}}},
                    {{
                        "tag": "ss-tls", "protocol": "shadowsocks",
                        "listen": {{"address": "127.0.0.1", "port": {p_tls}}},
                        "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16_b64_unpadded}"}}
                    }}
                ],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        ),
        &dir.0,
    );

    // 1. Valid SS-2022 wire header succeeds, exact replay gets TCP RST (SO_LINGER(0)) on bare TCP,
    //    and empty payload with paddingLen == 0 is rejected + RST!
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let derive_subkey = |salt: &[u8; 16]| -> [u8; 16] {
        let mut mat = Vec::with_capacity(32);
        mat.extend_from_slice(&psk16);
        mat.extend_from_slice(salt);
        let derived = blake3_derive_key("shadowsocks 2022 session subkey", &mat);
        let mut out = [0u8; 16];
        out.copy_from_slice(&derived[..16]);
        out
    };
    let subkey = derive_subkey(&[0x55u8; 16]);
    let build_ss2022_hdr = |salt: &[u8; 16], key: &[u8; 16], pad_len: usize, payload: &[u8]| -> Vec<u8> {
        use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).unwrap());
        let mut addr = vec![0x01, 127, 0, 0, 1];
        addr.extend_from_slice(&echo_tcp.port.to_be_bytes());
        let var_len = u16::try_from(addr.len() + 2 + pad_len + payload.len()).unwrap();
        let mut fixed = Vec::with_capacity(11 + 16);
        fixed.push(0x00);
        fixed.extend_from_slice(&now_secs.to_be_bytes());
        fixed.extend_from_slice(&var_len.to_be_bytes());
        cipher
            .seal_in_place_append_tag(Nonce::assume_unique_for_key([0u8; 12]), Aad::empty(), &mut fixed)
            .unwrap();

        let mut var = Vec::with_capacity(usize::from(var_len) + 16);
        var.extend_from_slice(&addr);
        var.extend_from_slice(&u16::try_from(pad_len).unwrap().to_be_bytes());
        var.resize(var.len() + pad_len, 0);
        var.extend_from_slice(payload);
        let mut n1 = [0u8; 12];
        n1[0] = 1;
        cipher
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(n1), Aad::empty(), &mut var)
            .unwrap();

        let mut wire = Vec::new();
        wire.extend_from_slice(salt);
        wire.extend_from_slice(&fixed);
        wire.extend_from_slice(&var);
        wire
    };

    let replay_wire = build_ss2022_hdr(&[0x55u8; 16], &subkey, 8, b"ok");
    let mut c_ok = TcpStream::connect((Ipv4Addr::LOCALHOST, p_bare)).unwrap();
    c_ok.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c_ok.write_all(&replay_wire).unwrap();
    c_ok.flush().unwrap();
    let mut buf = [0u8; 64];
    let n = c_ok.read(&mut buf).unwrap();
    assert!(n >= 16, "expected SS-2022 response header+chunk, got {n}");
    drop(c_ok);

    // Exact replay on bare TCP must fail with TCP RST (`SO_LINGER(0)` -> ConnectionReset).
    let mut c_rep = TcpStream::connect((Ipv4Addr::LOCALHOST, p_bare)).unwrap();
    c_rep.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    c_rep.write_all(&replay_wire).unwrap();
    c_rep.flush().unwrap();
    let mut rbuf = [0u8; 32];
    let rep_res = c_rep.read(&mut rbuf);
    assert!(
        matches!(rep_res, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset),
        "expected bare SS-2022 replay to trigger ConnectionReset RST, got {rep_res:?}"
    );

    // Empty payload with paddingLen == 0 MUST be rejected with RST!
    let salt2 = [0x66u8; 16];
    let subkey2 = derive_subkey(&salt2);
    let bad_zero_pad = build_ss2022_hdr(&salt2, &subkey2, 0, &[]);
    let mut c_z = TcpStream::connect((Ipv4Addr::LOCALHOST, p_bare)).unwrap();
    c_z.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    c_z.write_all(&bad_zero_pad).unwrap();
    c_z.flush().unwrap();
    let z_res = c_z.read(&mut rbuf);
    assert!(
        matches!(z_res, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset),
        "expected bare SS-2022 empty zero-padding to trigger ConnectionReset RST, got {z_res:?}"
    );

    // Same invalid handshake inside TLS carrier MUST close cleanly (EOF Ok(0)), NOT raw socket RST.
    {
        use rustls::pki_types::{CertificateDer, ServerName};
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(CertificateDer::from(pki.ca_der)).unwrap();
        let cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        );
        let tcp_tls = TcpStream::connect((Ipv4Addr::LOCALHOST, p_tls)).unwrap();
        tcp_tls.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let server_name = ServerName::try_from("probe.ss.test").unwrap();
        let conn = rustls::ClientConnection::new(cfg, server_name).unwrap();
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp_tls);
        tls_stream.write_all(&bad_zero_pad).unwrap();
        tls_stream.flush().unwrap();
        let tls_res = tls_stream.read(&mut rbuf);
        assert!(
            matches!(tls_res, Ok(0)),
            "expected TLS carrier clean EOF (no RST), got {tls_res:?}"
        );
    }

    // Legacy AEAD deterministic drain on garbage probe: closes cleanly after deterministic drain.
    let mut c_leg = TcpStream::connect((Ipv4Addr::LOCALHOST, p_leg)).unwrap();
    c_leg.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c_leg.write_all(&[0xAAu8; 40]).unwrap();
    c_leg.flush().unwrap();
    let leg_res = c_leg.read(&mut rbuf);
    assert!(matches!(leg_res, Ok(0) | Err(_)), "legacy garbage probe unexpectedly returned data: {leg_res:?}");

    let _ = srv.shutdown();
}
