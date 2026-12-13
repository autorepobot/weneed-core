// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end integration and security tests for native JSON Trojan.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
#[cfg(feature = "tun-tcp")]
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant as TokioInstant, timeout_at};
use weneed_config_adapter::{
    CertKeyType, load_core_config_json_at, trojan_account_id, trojan_password_sha224_hex,
};
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;

use crate::cert_crypto::{SanEntry, sign_local_ca_leaf, validate_and_load_local_ca};
use crate::fallback_capture::{CaptureTcpServer, ProxyHeader};
use crate::reality_async::{RustlsAsyncStream, TlsFailureSource};
#[cfg(feature = "tun-tcp")]
use crate::trojan_protocol::{
    Address, Command, Destination, UdpDecoder, encode_native_udp_packet, encode_request_header,
};
#[cfg(not(feature = "tun-tcp"))]
use crate::trojan_protocol::{Address, Command, Destination, encode_request_header};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreInstanceBuilder, CoreReloadHost, CoreReloadOptions, CoreSocksExecutionMode,
    CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "weneed-trojan-c216-{tag}-{}-{nanos}",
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
    crate::test_ports::free_v4_tcp_port()
}

#[cfg(any(
    feature = "tun-tcp",
    feature = "transport-quic",
    feature = "transport-mkcp",
    feature = "transport-xhttp-h3"
))]
#[allow(
    dead_code,
    reason = "helper only called under specific transport feature combinations"
)]
fn reserve_v4_udp_port() -> (u16, std::net::UdpSocket) {
    let sock = crate::test_ports::reserve_v4_udp();
    let port = sock.local_addr().unwrap().port();
    (port, sock)
}

#[cfg(feature = "tun-tcp")]
fn free_v4_udp_port() -> u16 {
    reserve_v4_udp_port().0
}

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[allow(
    dead_code,
    reason = "helper only called under specific QUIC/H3 feature combinations"
)]
fn free_v4_udp_pair() -> (u16, u16, Vec<std::net::UdpSocket>) {
    for _ in 0..128 {
        let a = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let p = a.local_addr().unwrap().port();
        if p < u16::MAX
            && let Ok(b) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, p + 1))
        {
            return (p, p + 1, vec![a, b]);
        }
    }
    panic!("failed to allocate consecutive UDP port pair");
}

#[cfg(all(feature = "transport-xhttp", feature = "transport-xhttp-h3"))]
fn free_v4_tcp_udp_port() -> u16 {
    crate::test_ports::free_v4_tcp_udp_port()
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;

    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

#[allow(
    dead_code,
    reason = "shared test PKI bundle whose fields are used across feature-gated test groups"
)]
struct TestPki {
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    srv_cert_pem: String,
    srv_key_pem: String,
    cli_cert_pem: String,
    cli_key_pem: String,
}

fn build_test_pki(sans: &[&str], server_validity_secs: Option<u64>) -> TestPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key_pem = encode_pem("PRIVATE KEY", &ca_key.serialize_der());
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der = issuer.der().clone();
    let ca_pem = encode_pem("CERTIFICATE", ca_der.as_ref());

    let (srv_cert_pem, srv_key_pem) = if let Some(validity) = server_validity_secs {
        let validated = validate_and_load_local_ca(&ca_pem, &ca_key_pem).unwrap();
        let san_entries = sans
            .iter()
            .map(|s| SanEntry::Dns((*s).to_owned()))
            .collect::<Vec<_>>();
        let (leaf_der, leaf_key) = sign_local_ca_leaf(
            &validated,
            sans.first().copied().unwrap_or("trojan.test"),
            validity,
            CertKeyType::P256,
            &san_entries,
        )
        .unwrap();
        (
            encode_pem("CERTIFICATE", leaf_der.as_ref()),
            leaf_key.pem_str().to_owned(),
        )
    } else {
        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
        (
            encode_pem("CERTIFICATE", leaf.der().as_ref()),
            encode_pem("PRIVATE KEY", &srv_key.serialize_der()),
        )
    };

    let cli_key = KeyPair::generate().unwrap();
    let mut cli_params = CertificateParams::new(vec!["client.trojan.test".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_leaf = cli_params.signed_by(&cli_key, &issuer).unwrap();
    TestPki {
        ca_pem,
        ca_der,
        srv_cert_pem,
        srv_key_pem,
        cli_cert_pem: encode_pem("CERTIFICATE", cli_leaf.der().as_ref()),
        cli_key_pem: encode_pem("PRIVATE KEY", &cli_key.serialize_der()),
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
    crate::PreparedCorePlan,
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

const CONTROL_DOMAIN: &str = "ok.trojan.test";

struct ProbeLoopbackDns {
    lookups: Arc<AtomicUsize>,
}

impl weneed_routing_core::Resolver for ProbeLoopbackDns {
    fn lookup(
        &self,
        domain: &weneed_routing_core::DomainName,
        _: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
        self.lookups.fetch_add(1, Ordering::AcqRel);
        if domain.as_str().eq_ignore_ascii_case(CONTROL_DOMAIN)
            || domain.as_str().eq_ignore_ascii_case("sp.udp-over-tcp.arpa")
            || domain
                .as_str()
                .eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa")
            || domain
                .as_str()
                .eq_ignore_ascii_case("sp.mux.sing-box.arpa")
        {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        } else {
            Err(weneed_routing_core::ResolveError::failed(
                "unexpected test domain",
            ))
        }
    }
}

fn start_core_with_resolver<R>(cfg_json: &str, dir: &Path, resolver: R) -> CoreInstance
where
    R: weneed_routing_core::Resolver + Send + Sync + 'static,
{
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    CoreInstanceBuilder::new(plan, resolver, FirstAddress, platform, policy)
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

struct EchoTcpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        Self::start_with_prefix(b"")
    }

    fn start_with_prefix(prefix: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("trojan-test-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 16384];
                                let mut first = true;
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    if first && !prefix.is_empty() {
                                        first = false;
                                        if stream.write_all(prefix).is_err() {
                                            break;
                                        }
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
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("trojan-test-udp-echo".to_owned())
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

struct RealityObservationTarget {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl RealityObservationTarget {
    fn start(san: &str) -> Self {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_owned(), san.to_owned()])
            .unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.self_signed(&key_pair).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
            )
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_cfg = Arc::new(server_cfg);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("trojan-reality-target".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut socket, _)) => {
                            let cfg = Arc::clone(&tls_cfg);
                            let h = thread::spawn(move || {
                                let _ = socket.set_nonblocking(false);
                                let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                                let _ = socket.set_write_timeout(Some(Duration::from_secs(2)));
                                let Ok(mut server) = ServerConnection::new(cfg) else {
                                    return;
                                };
                                while !server.wants_write() {
                                    match server.read_tls(&mut socket) {
                                        Ok(0) | Err(_) => return,
                                        Ok(_) => {
                                            if server.process_new_packets().is_err() {
                                                return;
                                            }
                                        }
                                    }
                                }
                                while server.wants_write() {
                                    if server.write_tls(&mut socket).is_err() {
                                        return;
                                    }
                                }
                                let _ = socket.flush();
                                let mut drain = [0u8; 64];
                                while let Ok(n) = socket.read(&mut drain) {
                                    if n == 0 {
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

impl Drop for RealityObservationTarget {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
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

fn socks5_tcp_echo(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut s = socks5_connect_target(socks_port, host, target_port)
        .map_err(|e| std::io::Error::new(e.kind(), format!("socks5_connect: {e}")))?;
    s.write_all(payload)
        .map_err(|e| std::io::Error::new(e.kind(), format!("socks5_write: {e}")))?;
    s.flush()
        .map_err(|e| std::io::Error::new(e.kind(), format!("socks5_flush: {e}")))?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out)
        .map_err(|e| std::io::Error::new(e.kind(), format!("socks5_read: {e}")))?;
    Ok(out)
}

fn socks5_tcp_echo_retry(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match socks5_tcp_echo(socks_port, host, target_port, payload) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("socks5_tcp_echo_retry failed: {err}"),
        }
    }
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

fn tls_client_config_for_ca(ca_der: CertificateDer<'static>, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| (*p).to_vec()).collect();
    Arc::new(cfg)
}

// A ready future can still succeed after timeout_at's deadline. Check both ends
// and abandon the stream on timeout, since an exact read/write may be partial.
async fn io_before<T>(
    deadline: TokioInstant,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if TokioInstant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let result = timeout_at(deadline, operation)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
    if TokioInstant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    result
}

async fn tls_connect_loopback(
    port: u16,
    cfg: Arc<ClientConfig>,
    sni: &str,
    caller_deadline: Option<TokioInstant>,
) -> RustlsAsyncStream<rustls::ClientConnection> {
    let limit = TokioInstant::now() + Duration::from_secs(5);
    let deadline = caller_deadline.map_or(limit, |outer| outer.min(limit));
    let mut last_error = None;
    let tcp = io_before(deadline, async {
        loop {
            match tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
                Ok(socket) => return Ok(socket),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                    ) =>
                {
                    last_error = Some(err);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(err) => return Err(err),
            }
        }
    })
    .await
    .unwrap_or_else(|err| {
        panic!("loopback connect to {port} failed: {err}, last retry: {last_error:?}")
    });
    let conn =
        rustls::ClientConnection::new(cfg, ServerName::try_from(sni.to_owned()).unwrap()).unwrap();
    let mut tls = RustlsAsyncStream::from_client(tcp, conn);
    io_before(deadline, tls.complete_client_handshake())
        .await
        .unwrap_or_else(|err| panic!("TLS handshake on {port} failed: {err:?}"));
    tls
}

async fn write_probe<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    payload: &[u8],
    deadline: TokioInstant,
) -> io::Result<()> {
    io_before(deadline, async {
        stream.write_all(payload).await?;
        stream.flush().await
    })
    .await
}

async fn read_smux_frame<R: AsyncRead + Unpin>(
    stream: &mut R,
    deadline: TokioInstant,
) -> io::Result<(u8, u32, Vec<u8>)> {
    let mut header = [0u8; 8];
    io_before(deadline, stream.read_exact(&mut header)).await?;
    let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let sid = u32::from_le_bytes(header[4..8].try_into().unwrap());
    let mut body = vec![0u8; len];
    if len > 0 {
        io_before(deadline, stream.read_exact(&mut body)).await?;
    }
    Ok((header[1], sid, body))
}

#[tokio::test]
async fn trojan_probe_times_out_on_partial_smux_frames_and_backpressure() {
    // Keep the other half open so stalled I/O cannot complete with EOF.
    let frame = [1, 2, 3, 0, 1, 0, 0, 0, b'a', b'b', b'c'];
    let limit = Duration::from_millis(50);
    tokio::time::timeout(Duration::from_secs(3), async {
        let ready = std::future::ready(Ok(()));
        let expired = io_before(TokioInstant::now(), ready).await.unwrap_err();
        assert_eq!(expired.kind(), io::ErrorKind::TimedOut);

        for cut in [4, 9] {
            let (mut tx, mut rx) = tokio::io::duplex(frame.len());
            tx.write_all(&frame[..cut]).await.unwrap();
            let err = read_smux_frame(&mut rx, TokioInstant::now() + limit)
                .await
                .unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::TimedOut,
                "partial frame at {cut}"
            );
        }
        let (mut tx, _rx) = tokio::io::duplex(1);
        let err = write_probe(&mut tx, &frame, TokioInstant::now() + limit)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    })
    .await
    .expect("probe failed to enforce its own deadline");
}

async fn assert_allowed_tcp_echo(port: u16, cfg: Arc<ClientConfig>, target: &Destination) {
    const PROBE: &[u8] = b"allowed-tcp";
    let mut stream = tls_connect_loopback(port, cfg, "mux.trojan.test", None).await;
    let mut req = encode_request_header(b"pw-mux", Command::TcpConnect, target).unwrap();
    req.extend_from_slice(PROBE);
    let deadline = TokioInstant::now() + Duration::from_secs(4);
    write_probe(&mut stream, &req, deadline).await.unwrap();
    let mut reply = [0u8; PROBE.len()];
    io_before(deadline, stream.read_exact(&mut reply))
        .await
        .unwrap();
    assert_eq!(reply, PROBE, "TCP control on listener {port}");
}

async fn assert_rejected_tls_session_closed(
    server: &crate::CoreControl,
    port: u16,
    cfg: Arc<ClientConfig>,
    payload: &[u8],
    expected: io::ErrorKind,
    context: &str,
) {
    let started = Instant::now();
    let mut stream = tls_connect_loopback(port, cfg, "mux.trojan.test", None).await;
    let peer = stream.inner_ref().local_addr().unwrap();
    let deadline = TokioInstant::now() + Duration::from_secs(2);
    let mut tmp = [0u8; 16];
    let sent = write_probe(&mut stream, payload, deadline).await;
    let (reading, result) = match sent {
        Ok(()) => (true, io_before(deadline, stream.read(&mut tmp)).await),
        Err(err) => (false, Err(err)),
    };
    let closure = stream.closure_snapshot();
    let source = closure.first_failure.map(|event| event.source);
    let closed = match &result {
        Ok(0) => reading,
        Err(err) => match err.kind() {
            io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted => {
                matches!(source, None | Some(TlsFailureSource::Io))
            }
            io::ErrorKind::UnexpectedEof => {
                reading && source == Some(TlsFailureSource::MissingCloseNotify)
            }
            _ => false,
        },
        Ok(_) => false,
    };
    assert!(
        closed,
        "{context}: unexpected rejection result (reading={reading}, result={result:?}, closure={closure:?})"
    );
    drop(stream);

    // A socket close alone cannot distinguish policy rejection from an early disconnect.
    // Each probe uses a fresh connection and only this fixture consumes the server reports.
    let report = io_before(deadline, async {
        loop {
            if let Some(record) = server
                .drain_native_raw_socks_sessions()
                .into_iter()
                .find(|r| r.peer_addr == peer && r.admitted_at >= started)
            {
                break Ok(record.report);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|err| panic!("{context}: missing server report for {peer}: {err}"));
    assert!(
        report.timings.handshake_finished.is_some(),
        "{context}: header was not parsed"
    );
    assert!(
        report.timings.upload_ready.is_none(),
        "{context}: request was forwarded"
    );
    let rejection =
        crate::SocksSessionError::Handshake(crate::SocksHandshakeIoError::Read { kind: expected });
    assert_eq!(
        report.result,
        Err(crate::RawSessionFailure::Frontend(rejection.into())),
        "{context}: incorrect server rejection for {peer}"
    );
}

fn http_api_request(
    port: u16,
    method: &str,
    path: &str,
    secret: &str,
    body: Option<&str>,
) -> (u16, String) {
    use std::fmt::Write as _;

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
    reason = "end-to-end Trojan security transport matrix and sniRouter integration test"
)]
fn trojan_native_group1_security_transports_and_sni_router() {
    let dir = TempDirGuard::new("g1");
    let pki = build_test_pki(&["trojan.test", "sni.trojan.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);

    let (real_priv, real_pub, _short) = generate_reality_keypair("real.trojan.test", "0102030405060708");
    let reality_dest = RealityObservationTarget::start("real.trojan.test");
    let reality_dest_port = reality_dest.port;
    let echo = EchoTcpServer::start();

    let p_none = free_v4_port();
    let p_tls = free_v4_port();
    let p_real = free_v4_port();
    let p_sni = free_v4_port();
    let s_none = free_v4_port();
    let s_tls = free_v4_port();
    let s_real = free_v4_port();
    let s_sni = free_v4_port();

    let srv_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{
                    "tag": "in-none", "protocol": "trojan",
                    "listen": {{"address": "127.0.0.1", "port": {p_none}}},
                    "settings": {{"users": [{{"password": "pw-none", "name": "n1"}}]}}
                }},
                {{
                    "tag": "in-tls", "protocol": "trojan",
                    "listen": {{"address": "127.0.0.1", "port": {p_tls}}},
                    "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                    "settings": {{"users": [{{"password": "pw-tls", "name": "t1"}}]}}
                }},
                {{
                    "tag": "in-real", "protocol": "trojan",
                    "listen": {{"address": "127.0.0.1", "port": {p_real}}},
                    "security": {{"type": "reality", "settings": {{
                        "dest": "127.0.0.1:{reality_dest_port}",
                        "serverNames": ["real.trojan.test"],
                        "privateKey": "{real_priv}",
                        "shortIds": ["0102030405060708"]
                    }}}},
                    "settings": {{"users": [{{"password": "pw-real", "name": "r1"}}]}}
                }},
                {{
                    "tag": "sni-in", "protocol": "sniRouter",
                    "listen": {{"address": "127.0.0.1", "port": {p_sni}}},
                    "settings": {{
                        "rules": [{{"sni": ["sni.trojan.test"], "inbound": "in-sni-trojan"}}]
                    }}
                }},
                {{
                    "tag": "in-sni-trojan", "protocol": "trojan",
                    "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                    "settings": {{"users": [{{"password": "pw-sni", "name": "s1"}}]}}
                }}
            ],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#
    );
    let srv = start_core(&srv_cfg, &dir.0);

    let cli_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{"tag": "s-none", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_none}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                {{"tag": "s-tls", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_tls}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                {{"tag": "s-real", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_real}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                {{"tag": "s-sni", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_sni}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
            ],
            "outbound": [
                {{"tag": "o-none", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {p_none}}}, "security": {{"type": "none"}}, "settings": {{"password": "pw-none"}}}},
                {{
                    "tag": "o-tls", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {p_tls}}},
                    "security": {{"type": "tls", "settings": {{"serverName": "trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                    "settings": {{"password": "pw-tls"}}
                }},
                {{
                    "tag": "o-real", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {p_real}}},
                    "security": {{"type": "reality", "settings": {{"serverName": "real.trojan.test", "publicKey": "{real_pub}", "shortId": "0102030405060708", "fingerprint": "chrome"}}}},
                    "settings": {{"password": "pw-real"}}
                }},
                {{
                    "tag": "o-sni", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {p_sni}}},
                    "security": {{"type": "tls", "settings": {{"serverName": "sni.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                    "settings": {{"password": "pw-sni"}}
                }}
            ],
            "route": {{
                "rules": [
                    {{"when": {{"inbound": ["s-none"]}}, "action": {{"type": "route", "outbound": "o-none"}}}},
                    {{"when": {{"inbound": ["s-tls"]}}, "action": {{"type": "route", "outbound": "o-tls"}}}},
                    {{"when": {{"inbound": ["s-real"]}}, "action": {{"type": "route", "outbound": "o-real"}}}},
                    {{"when": {{"inbound": ["s-sni"]}}, "action": {{"type": "route", "outbound": "o-sni"}}}}
                ],
                "final": "o-none"
            }}
        }}"#
    );
    let cli = start_core(&cli_cfg, &dir.0);

    for (tag, port) in [
        ("none", s_none),
        ("tls", s_tls),
        ("reality", s_real),
        ("sni-router", s_sni),
    ] {
        let mut big = vec![0x5Au8; 64 * 1024];
        big[..tag.len()].copy_from_slice(tag.as_bytes());
        assert_eq!(
            socks5_tcp_echo_retry(port, "127.0.0.1", echo.port, &big),
            big,
            "TCP echo failed for {tag}"
        );
    }

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan native UDP full-cone and datagram bounds test"
)]
fn trojan_native_group2_native_udp_full_cone_and_bounds() {
    let dir = TempDirGuard::new("g2");
    let pki = build_test_pki(&["udp.trojan.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);

    let udp1 = EchoUdpServer::start();
    let udp2 = EchoUdpServer::start();
    let srv_port = free_v4_port();
    let udp_in_port = free_v4_udp_port();

    let srv_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "trj-udp-in", "protocol": "trojan",
                "listen": {{"address": "127.0.0.1", "port": {srv_port}}},
                "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                "settings": {{"users": [{{"password": "pw-udp", "name": "u"}}]}}
            }}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#
    );
    let srv = start_core(&srv_cfg, &dir.0);

    let cli_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "d-udp-in", "protocol": "direct",
                "listen": {{"address": "127.0.0.1", "port": {udp_in_port}, "networks": ["udp"]}},
                "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {p_u1}, "udpTimeoutSecs": 5}}
            }}],
            "outbound": [{{
                "tag": "trj-udp-out", "protocol": "trojan",
                "server": {{"address": "127.0.0.1", "port": {srv_port}}},
                "security": {{"type": "tls", "settings": {{"serverName": "udp.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                "settings": {{"password": "pw-udp"}}
            }}],
            "route": {{"final": "trj-udp-out"}}
        }}"#,
        p_u1 = udp1.port
    );
    let cli = start_core(&cli_cfg, &dir.0);

    // 2a. End-to-end direct UDP -> Trojan TLS -> UDP echo (including 8193B > 8192B and 64000B jumbo).
    assert_eq!(
        udp_direct_echo_retry(udp_in_port, b"trojan-udp-hello"),
        b"trojan-udp-hello"
    );
    let big_8193 = vec![0x3Cu8; 8193];
    assert_eq!(udp_direct_echo_retry(udp_in_port, &big_8193), big_8193);
    // macOS/FreeBSD default `net.inet.udp.maxdgram` is 9216 bytes.
    let jumbo_len = if cfg!(any(target_os = "macos", target_os = "freebsd")) {
        9000
    } else {
        64000
    };
    let big_jumbo = vec![0x7Au8; jumbo_len];
    assert_eq!(udp_direct_echo_retry(udp_in_port, &big_jumbo), big_jumbo);

    // 2b. Raw wire check on Trojan inbound: 0-byte no-op + Full-Cone multi-destination + 8193B on 1 stream.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ca_der = pki.ca_der.clone();
    let u1_port = udp1.port;
    let u2_port = udp2.port;
    let u1_hits = Arc::clone(&udp1.hits);
    rt.block_on(async move {
        let deadline = TokioInstant::now() + Duration::from_secs(10);
        timeout_at(deadline, Box::pin(async {
            let mut tls = tls_connect_loopback(
                srv_port,
                tls_client_config_for_ca(ca_der, &[]),
                "udp.trojan.test",
                Some(deadline),
            )
            .await;
            let dst1 = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), u1_port);
            let dst2 = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), u2_port);
            let req = encode_request_header(b"pw-udp", Command::UdpAssociate, &dst1).unwrap();
            tls.write_all(&req).await.unwrap();

            // 0-byte datagram -> silent no-op (hits must NOT increase, stream stays healthy).
            let hits_before = u1_hits.load(Ordering::Acquire);
            let pkt_zero = encode_native_udp_packet(&dst1, &[]).unwrap();
            tls.write_all(&pkt_zero).await.unwrap();
            tls.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(u1_hits.load(Ordering::Acquire), hits_before);

            // Send to u1 (8193B) and u2 over the same UDP association stream.
            let p8193 = vec![0x51u8; 8193];
            tls.write_all(&encode_native_udp_packet(&dst1, &p8193).unwrap())
                .await
                .unwrap();
            tls.write_all(&encode_native_udp_packet(&dst2, b"second-dst").unwrap())
                .await
                .unwrap();
            tls.flush().await.unwrap();

            let mut decoder = UdpDecoder::new_native();
            let mut got1 = false;
            let mut got2 = false;
            let mut tmp = vec![0u8; 16384];
            while !got1 || !got2 {
                let n = tls.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF waiting for Full-Cone UDP replies");
                for pkt in decoder.push(&tmp[..n]).unwrap() {
                    if pkt.destination.port == u1_port && pkt.payload == p8193 {
                        got1 = true;
                    } else if pkt.destination.port == u2_port && pkt.payload == b"second-dst" {
                        got2 = true;
                    }
                }
            }
            assert!(got1 && got2);
        }))
        .await
        .expect("group2 raw Full-Cone UDP timed out");
    });

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan fallback routing, fast-fail, and PROXY protocol test"
)]
fn trojan_native_group3_fallbacks_fast_fail_and_proxy_protocol() {
    const RAW: &[u8] = b"XYZ-RAW-FALLBACK";
    const PATH_REQUEST: &[u8] = b"GET /api HTTP/1.1\r\n\r\n";
    let dir = TempDirGuard::new("g3");
    let pki = build_test_pki(&["fb.trojan.test", "other.trojan.test"], None);
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);

    let payload2 = format!("{}\r\nGET /miss HTTP/1.1\r\n\r\n", "ab".repeat(28));
    let fb_default = CaptureTcpServer::start(
        ProxyHeader::None,
        RAW,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nDF",
    );
    let fb_alpn = CaptureTcpServer::start(
        ProxyHeader::V1,
        payload2.as_bytes(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nAL",
    );
    let fb_path = CaptureTcpServer::start(
        ProxyHeader::V2,
        PATH_REQUEST,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nPT",
    );

    let srv_port = free_v4_port();
    let srv_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "trj-fb", "protocol": "trojan",
                "listen": {{"address": "127.0.0.1", "port": {srv_port}}},
                "security": {{"type": "tls", "settings": {{
                    "alpn": ["http/1.1"],
                    "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]
                }}}},
                "settings": {{
                    "users": [{{"password": "valid-password"}}],
                    "fallbacks": [
                        {{"dest": "127.0.0.1:{d_port}"}},
                        {{"alpn": "http/1.1", "dest": "127.0.0.1:{a_port}", "proxyProtocol": 1}},
                        {{"alpn": "http/1.1", "path": "/api", "dest": "127.0.0.1:{p_port}", "proxyProtocol": 2}}
                    ]
                }}
            }}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#,
        d_port = fb_default.port,
        a_port = fb_alpn.port,
        p_port = fb_path.port
    );
    let srv = start_core(&srv_cfg, &dir.0);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ca1 = pki.ca_der.clone();
    let ca2 = pki.ca_der.clone();
    let ca3 = pki.ca_der.clone();
    rt.block_on(async move {
        // 3a. < 58B non-hex HTTP probe ("GET /api HTTP/1.1\r\n\r\n", 21B) with socket kept OPEN:
        // must immediately fast-fail onto /api fallback + PROXY v2 WITHOUT waiting for 58B or timeout.
        let t0 = Instant::now();
        let fast_fail_deadline = TokioInstant::from_std(t0 + Duration::from_secs(2));
        let mut s1 = tls_connect_loopback(
            srv_port,
            tls_client_config_for_ca(ca1, &[b"http/1.1"]),
            "fb.trojan.test",
            Some(fast_fail_deadline),
        )
        .await;
        write_probe(&mut s1, PATH_REQUEST, fast_fail_deadline).await.unwrap();
        let mut resp1 = Vec::with_capacity(64);
        let mut tmp1 = [0u8; 64];
        loop {
            let n = io_before(fast_fail_deadline, s1.read(&mut tmp1))
                .await
                .expect("short non-hex HTTP fallback failed to respond within its deadline");
            if n == 0 {
                break;
            }
            resp1.extend_from_slice(&tmp1[..n]);
            if resp1.ends_with(b"\r\n\r\nPT") {
                break;
            }
        }
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "fallback took too long: {:?}",
            t0.elapsed()
        );
        assert!(String::from_utf8_lossy(&resp1).ends_with("PT"));

        // 3b. 58B wrong-password hex ("ab"*28 + "\r\n") + HTTP request -> lossless replay to alpn + PROXY v1.
        let mut s2 = tls_connect_loopback(
            srv_port,
            tls_client_config_for_ca(ca2, &[b"http/1.1"]),
            "other.trojan.test",
            None,
        )
        .await;
        let alpn_deadline = TokioInstant::now() + Duration::from_secs(2);
        write_probe(&mut s2, payload2.as_bytes(), alpn_deadline).await.unwrap();
        let mut resp2 = Vec::with_capacity(64);
        let mut tmp2 = [0u8; 64];
        loop {
            let n = io_before(alpn_deadline, s2.read(&mut tmp2)).await.unwrap();
            if n == 0 {
                break;
            }
            resp2.extend_from_slice(&tmp2[..n]);
            if resp2.ends_with(b"\r\n\r\nAL") {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&resp2).ends_with("AL"));

        // 3c. No ALPN client + non-HTTP prefix -> hits default fallback immediately without PROXY header.
        let mut s3 = tls_connect_loopback(
            srv_port,
            tls_client_config_for_ca(ca3, &[]),
            "fb.trojan.test",
            None,
        )
        .await;
        let raw_deadline = TokioInstant::now() + Duration::from_secs(2);
        write_probe(&mut s3, RAW, raw_deadline).await.unwrap();
        let mut resp3 = Vec::with_capacity(64);
        let mut tmp3 = [0u8; 64];
        loop {
            let n = io_before(raw_deadline, s3.read(&mut tmp3)).await.unwrap();
            if n == 0 {
                break;
            }
            resp3.extend_from_slice(&tmp3[..n]);
            if resp3.ends_with(b"\r\n\r\nDF") {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&resp3).ends_with("DF"));
    });

    srv.shutdown().unwrap();
    fb_path.finish();
    fb_alpn.finish();
    fb_default.finish();
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared Trojan carrier roundtrip test fixture covering inbound/outbound transport, security, and listener overrides"
)]
fn run_carrier_roundtrip(
    tag: &str,
    transport_in_json: &str,
    transport_out_json: &str,
    security_in_json: &str,
    security_out_json: &str,
    listen_json: &str,
    server_json: &str,
    pki_ca_pem: &str,
    reserved_sockets: Vec<std::net::UdpSocket>,
    #[cfg(feature = "tun-tcp")] test_udp: bool,
) {
    let dir = TempDirGuard::new(tag);
    std::fs::write(dir.0.join("ca.crt"), pki_ca_pem).unwrap();
    let echo_tcp = EchoTcpServer::start();
    #[cfg(feature = "tun-tcp")]
    let echo_udp = if test_udp {
        Some(EchoUdpServer::start())
    } else {
        None
    };
    drop(reserved_sockets);

    let srv_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "in-{tag}", "protocol": "trojan",
                {listen_json}
                {transport_in_json}
                {security_in_json}
                "settings": {{"users": [{{"password": "pw-{tag}"}}]}}
            }}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#
    );
    let srv = start_core(&srv_cfg, &dir.0);

    let socks_port = free_v4_port();
    #[cfg(feature = "tun-tcp")]
    let udp_in_port = free_v4_udp_port();
    #[cfg(feature = "tun-tcp")]
    let udp_inbound_json = if let Some(ref u) = echo_udp {
        format!(
            r#", {{"tag": "u-{tag}", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {udp_in_port}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}, "udpTimeoutSecs": 5}}}}"#,
            up = u.port
        )
    } else {
        String::new()
    };
    #[cfg(not(feature = "tun-tcp"))]
    let udp_inbound_json = "";

    let cli_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{"tag": "s-{tag}", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {socks_port}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                {udp_inbound_json}
            ],
            "outbound": [{{
                "tag": "out-{tag}", "protocol": "trojan",
                {server_json}
                {transport_out_json}
                {security_out_json}
                "settings": {{"password": "pw-{tag}"}}
            }}],
            "route": {{"final": "out-{tag}"}}
        }}"#
    );
    let cli = start_core(&cli_cfg, &dir.0);

    let payload = format!("carrier-tcp-{tag}");
    assert_eq!(
        socks5_tcp_echo_retry(socks_port, "127.0.0.1", echo_tcp.port, payload.as_bytes()),
        payload.as_bytes(),
        "TCP failed for carrier {tag}"
    );
    #[cfg(feature = "tun-tcp")]
    if echo_udp.is_some() {
        let upayload = format!("carrier-udp-{tag}");
        assert_eq!(
            udp_direct_echo_retry(udp_in_port, upayload.as_bytes()),
            upayload.as_bytes(),
            "UDP failed for carrier {tag}"
        );
    }

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan roundtrip matrix across non-TCP transport carriers"
)]
fn trojan_native_group4_non_tcp_carriers() {
    let pki = build_test_pki(&["carrier.trojan.test"], None);
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let tls_in = format!(
        r#""security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
    );
    let tls_out = r#""security": {"type": "tls", "settings": {"serverName": "carrier.trojan.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#;
    #[cfg(any(
        feature = "transport-ws",
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-grpc"
    ))]
    let tls13_in = format!(
        r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
    );
    #[cfg(any(feature = "transport-ws", feature = "transport-httpupgrade"))]
    let tls13_out = r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "serverName": "carrier.trojan.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#;

    #[cfg(feature = "transport-ws")]
    {
        let port = free_v4_port();
        run_carrier_roundtrip(
            "ws",
            r#""transport": {"type": "ws", "settings": {"path": "/ws", "maxEarlyDataBytes": 2048, "earlyDataHeaderName": "Sec-WebSocket-Protocol"}},"#,
            r#""transport": {"type": "ws", "settings": {"path": "/ws", "maxEarlyDataBytes": 2048, "earlyDataHeaderName": "Sec-WebSocket-Protocol"}},"#,
            &tls13_in,
            tls13_out,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {port}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {port}}},"#),
            &pki.ca_pem,
            Vec::new(),
            #[cfg(feature = "tun-tcp")]
            true,
        );
    }

    #[cfg(feature = "transport-httpupgrade")]
    {
        let port = free_v4_port();
        run_carrier_roundtrip(
            "hu",
            r#""transport": {"type": "httpupgrade", "settings": {"path": "/hu"}},"#,
            r#""transport": {"type": "httpupgrade", "settings": {"path": "/hu"}},"#,
            &tls13_in,
            tls13_out,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {port}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {port}}},"#),
            &pki.ca_pem,
            Vec::new(),
            #[cfg(feature = "tun-tcp")]
            true,
        );
    }

    #[cfg(feature = "transport-legacy-http")]
    {
        let port = free_v4_port();
        let _ = &tls13_in;
        run_carrier_roundtrip(
            "h2",
            r#""transport": {"type": "http", "settings": {"httpVersions": ["h2"], "host": "carrier.trojan.test", "path": "/h2"}},"#,
            r#""transport": {"type": "http", "settings": {"httpVersion": "h2", "host": "carrier.trojan.test", "path": "/h2"}},"#,
            &format!(
                r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
            ),
            r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "serverName": "carrier.trojan.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {port}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {port}}},"#),
            &pki.ca_pem,
            Vec::new(),
            #[cfg(feature = "tun-tcp")]
            true,
        );
    }

    #[cfg(feature = "transport-grpc")]
    {
        let p_tun = free_v4_port();
        run_carrier_roundtrip(
            "grpc-tun",
            r#""transport": {"type": "grpc", "settings": {"serviceName": "TrjGrpc"}},"#,
            r#""transport": {"type": "grpc", "settings": {"serviceName": "TrjGrpc", "multiMode": false}},"#,
            &format!(
                r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
            ),
            r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "serverName": "carrier.trojan.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_tun}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_tun}}},"#),
            &pki.ca_pem,
            Vec::new(),
            #[cfg(feature = "tun-tcp")]
            true,
        );
        let p_multi = free_v4_port();
        run_carrier_roundtrip(
            "grpc-multi",
            r#""transport": {"type": "grpc", "settings": {"serviceName": "TrjMulti"}},"#,
            r#""transport": {"type": "grpc", "settings": {"serviceName": "TrjMulti", "multiMode": true}},"#,
            &format!(
                r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
            ),
            r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "serverName": "carrier.trojan.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {p_multi}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_multi}}},"#),
            &pki.ca_pem,
            Vec::new(),
            #[cfg(feature = "tun-tcp")]
            true,
        );
    }

    #[cfg(feature = "transport-xhttp")]
    {
        let p_xh2 = free_v4_port();
        let p_dl = free_v4_port();
        run_carrier_roundtrip(
            "xhttp-h2-dl",
            r#""transport": {"type": "xhttp", "settings": {"path": "/xh", "mode": "auto", "httpVersions": ["h2", "h1"]}},"#,
            &format!(
                r#""transport": {{"type": "xhttp", "settings": {{"path": "/xh", "mode": "stream-up", "httpVersion": "h2", "xmux": {{"maxConnections": 2, "maxStreamsPerConnection": 4}}, "download": {{"server": {{"address": "127.0.0.1", "port": {p_dl}}}, "httpVersion": "h1", "security": {{"type": "tls", "settings": {{"serverName": "carrier.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}}}}}}}},"#
            ),
            &tls_in,
            tls_out,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": "{p_xh2},{p_dl}"}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_xh2}}},"#),
            &pki.ca_pem,
            Vec::new(),
            #[cfg(feature = "tun-tcp")]
            true,
        );
    }

    #[cfg(all(feature = "transport-xhttp", feature = "transport-xhttp-h3"))]
    {
        let p_mixed = free_v4_tcp_udp_port();
        run_carrier_roundtrip(
            "xhttp-h3",
            r#""transport": {"type": "xhttp", "settings": {"path": "/h3", "httpVersions": ["h2", "h3"]}},"#,
            r#""transport": {"type": "xhttp", "settings": {"path": "/h3", "httpVersion": "h3"}},"#,
            &tls_in,
            tls_out,
            &format!(r#""listen": [{{"address": "127.0.0.1", "port": {p_mixed}, "networks": ["tcp", "udp"]}}],"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {p_mixed}}},"#),
            &pki.ca_pem,
            Vec::new(),
            #[cfg(feature = "tun-tcp")]
            true,
        );
        let (h1, h2, h_reserved) = free_v4_udp_pair();
        run_carrier_roundtrip(
            "xhttp-h3-hop",
            r#""transport": {"type": "xhttp", "settings": {"path": "/h3h", "httpVersions": ["h3"]}},"#,
            &format!(
                r#""transport": {{"type": "xhttp", "settings": {{"path": "/h3h", "httpVersion": "h3", "quic": {{"hopping": {{"ports": ["{h1}-{h2}"], "ips": ["127.0.0.1/32"], "intervalSecs": 5}}}}}}}},"#
            ),
            &tls_in,
            tls_out,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": "{h1}-{h2}"}},"#),
            "",
            &pki.ca_pem,
            h_reserved,
            #[cfg(feature = "tun-tcp")]
            true,
        );
    }

    #[cfg(feature = "transport-quic")]
    {
        let (qport, q_sock) = reserve_v4_udp_port();
        run_carrier_roundtrip(
            "quic",
            r#""transport": {"type": "quic", "settings": {"packetEncryption": "aes-128-gcm", "key": "trojan-quic-key"}},"#,
            r#""transport": {"type": "quic", "settings": {"packetEncryption": "aes-128-gcm", "key": "trojan-quic-key"}},"#,
            &tls_in,
            tls_out,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {qport}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {qport}}},"#),
            &pki.ca_pem,
            vec![q_sock],
            #[cfg(feature = "tun-tcp")]
            true,
        );
    }

    #[cfg(feature = "transport-mkcp")]
    {
        let (mport, m_sock) = reserve_v4_udp_port();
        run_carrier_roundtrip(
            "mkcp",
            r#""transport": {"type": "mkcp", "settings": {"seed": "trojan-mkcp-seed"}},"#,
            r#""transport": {"type": "mkcp", "settings": {"seed": "trojan-mkcp-seed"}},"#,
            r#""security": {"type": "none"},"#,
            r#""security": {"type": "none"},"#,
            &format!(r#""listen": {{"address": "127.0.0.1", "port": {mport}}},"#),
            &format!(r#""server": {{"address": "127.0.0.1", "port": {mport}}},"#),
            &pki.ca_pem,
            vec![m_sock],
            #[cfg(feature = "tun-tcp")]
            true,
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan mux, XUDP limits, and anti-nesting security test"
)]
fn trojan_native_group5_three_way_mux_xudp_limits_anti_nesting() {
    let dir = TempDirGuard::new("g5");
    let pki = build_test_pki(&["mux.trojan.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);

    let echo_tcp = EchoTcpServer::start();
    #[cfg(feature = "tun-tcp")]
    let echo_udp = EchoUdpServer::start();

    let p_smux_on = free_v4_port();
    let p_muxcool_def = free_v4_port();
    let p_tgo_off = free_v4_port();
    let p_lim = free_v4_port();
    let s_sing = free_v4_port();
    let s_mcool = free_v4_port();
    let s_lim = free_v4_port();
    #[cfg(feature = "tun-tcp")]
    let u_sing = free_v4_udp_port();
    #[cfg(feature = "tun-tcp")]
    let u_mcool = free_v4_udp_port();

    let srv1_dns_lookups = Arc::new(AtomicUsize::new(0));

    // srv1: sing-mux enabled + maxStreamsPerConnection=2 + trojanGoMux=true (default).
    // Positive and rejected probes share a counting loopback resolver.
    let srv1 = start_core_with_resolver(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}, "limits": {{"maxStreamsPerConnection": 2}}}},
                "inbound": [
                    {{
                        "tag": "trj-mux-all", "protocol": "trojan",
                        "listen": {{"address": "127.0.0.1", "port": {p_smux_on}}},
                        "multiplex": {{"enabled": true}},
                        "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"users": [{{"password": "pw-mux"}}]}}
                    }},
                    {{
                        "tag": "trj-muxcool-default", "protocol": "trojan",
                        "listen": {{"address": "127.0.0.1", "port": {p_muxcool_def}}},
                        "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"users": [{{"password": "pw-mux"}}]}}
                    }},
                    {{
                        "tag": "trj-tgo-off", "protocol": "trojan",
                        "listen": {{"address": "127.0.0.1", "port": {p_tgo_off}}},
                        "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"users": [{{"password": "pw-mux"}}], "trojanGoMux": false}}
                    }},
                    {{
                        "tag": "trj-lim", "protocol": "trojan",
                        "listen": {{"address": "127.0.0.1", "port": {p_lim}}},
                        "multiplex": {{"enabled": true}},
                        "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"users": [{{"password": "pw-mux"}}]}}
                    }}
                ],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        ),
        &dir.0,
        ProbeLoopbackDns {
            lookups: Arc::clone(&srv1_dns_lookups),
        },
    );

    #[cfg(feature = "tun-tcp")]
    let udp_cli_inbounds = format!(
        r#",
        {{"tag": "u-sing", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_sing}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}, "udpTimeoutSecs": 5}}}},
        {{"tag": "u-mcool", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_mcool}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}, "udpTimeoutSecs": 5}}}}"#,
        up = echo_udp.port
    );
    #[cfg(not(feature = "tun-tcp"))]
    let udp_cli_inbounds = "";
    #[cfg(feature = "tun-tcp")]
    let udp_cli_routes = r#",
        {"when": {"inbound": ["u-sing"]}, "action": {"type": "route", "outbound": "o-sing"}},
        {"when": {"inbound": ["u-mcool"]}, "action": {"type": "route", "outbound": "o-mcool"}}"#;
    #[cfg(not(feature = "tun-tcp"))]
    let udp_cli_routes = "";

    let cli = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{"tag": "s-sing", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_sing}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                    {{"tag": "s-mcool", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_mcool}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                    {{"tag": "s-lim", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_lim}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                    {udp_cli_inbounds}
                ],
                "outbound": [
                    {{
                        "tag": "o-sing", "protocol": "trojan",
                        "server": {{"address": "127.0.0.1", "port": {p_smux_on}}},
                        "security": {{"type": "tls", "settings": {{"serverName": "mux.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                        "multiplex": {{"enabled": true, "protocol": "h2mux", "maxConnections": 1}},
                        "settings": {{"password": "pw-mux"}}
                    }},
                    {{
                        "tag": "o-mcool", "protocol": "trojan",
                        "server": {{"address": "127.0.0.1", "port": {p_muxcool_def}}},
                        "security": {{"type": "tls", "settings": {{"serverName": "mux.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                        "multiplex": {{"enabled": true, "protocol": "muxCool"}},
                        "settings": {{"password": "pw-mux"}}
                    }},
                    {{
                        "tag": "o-lim", "protocol": "trojan",
                        "server": {{"address": "127.0.0.1", "port": {p_lim}}},
                        "security": {{"type": "tls", "settings": {{"serverName": "mux.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                        "multiplex": {{"enabled": true, "protocol": "h2mux", "maxConnections": 1}},
                        "settings": {{"password": "pw-mux"}}
                    }}
                ],
                "route": {{
                    "rules": [
                        {{"when": {{"inbound": ["s-sing"]}}, "action": {{"type": "route", "outbound": "o-sing"}}}},
                        {{"when": {{"inbound": ["s-mcool"]}}, "action": {{"type": "route", "outbound": "o-mcool"}}}},
                        {{"when": {{"inbound": ["s-lim"]}}, "action": {{"type": "route", "outbound": "o-lim"}}}}
                        {udp_cli_routes}
                    ],
                    "final": "o-sing"
                }}
            }}"#
        ),
        &dir.0,
    );

    // 5a. sing-mux TCP + Mux.Cool default-on TCP (+ UDP XUDP / Mux.Cool UDP).
    assert_eq!(
        socks5_tcp_echo_retry(s_sing, "127.0.0.1", echo_tcp.port, b"sing-mux-tcp"),
        b"sing-mux-tcp"
    );
    assert_eq!(
        socks5_tcp_echo_retry(s_mcool, "127.0.0.1", echo_tcp.port, b"mux-cool-tcp"),
        b"mux-cool-tcp"
    );
    #[cfg(feature = "tun-tcp")]
    {
        assert_eq!(udp_direct_echo_retry(u_sing, b"sing-mux-udp"), b"sing-mux-udp");
        assert_eq!(udp_direct_echo_retry(u_mcool, b"mux-cool-udp"), b"mux-cool-udp");
    }

    // 5b. Dedicated TCP-only conn: hold 2 concurrent sing-mux streams -> 3rd hits maxStreamsPerConnection=2;
    // freeing one stream lets the 4th succeed.
    let mut hold1 = socks5_connect_target(s_lim, "127.0.0.1", echo_tcp.port).unwrap();
    hold1.write_all(b"h1").unwrap();
    let mut hb1 = [0u8; 2];
    hold1.read_exact(&mut hb1).unwrap();
    let mut hold2 = socks5_connect_target(s_lim, "127.0.0.1", echo_tcp.port).unwrap();
    hold2.write_all(b"h2").unwrap();
    let mut hb2 = [0u8; 2];
    hold2.read_exact(&mut hb2).unwrap();
    assert!(socks5_tcp_echo(s_lim, "127.0.0.1", echo_tcp.port, b"h3").is_err());
    drop(hold1);
    assert_eq!(
        socks5_tcp_echo_retry(s_lim, "127.0.0.1", echo_tcp.port, b"h4"),
        b"h4"
    );
    drop(hold2);

    // 5c. Raw wire checks on Trojan inbound:
    //  - 0x7F smux v1 TCP + maxStreamsPerConnection + anti-nesting + trojanGoMux=false rejection
    //  - sing-UoT magic domain rejected on Trojan
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let tls_cfg = tls_client_config_for_ca(pki.ca_der.clone(), &[]);
    let echo_p = echo_tcp.port;
    let echo_hits = Arc::clone(&echo_tcp.hits);
    let server = srv1.control();
    rt.block_on(async move {
        // A valid substream must keep working when a nested mux request is rejected.
        let echo_target = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), echo_p);
        let hdr = encode_request_header(b"pw-mux", Command::Mux, &echo_target).unwrap();
        let smux_frame = |cmd: u8, sid: u32, payload: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            out.push(1); // SMUX_VERSION_1
            out.push(cmd);
            out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&sid.to_le_bytes());
            out.extend_from_slice(payload);
            out
        };
        let mut sub1 =
            crate::trojan_protocol::encode_mux_sub_header(Command::TcpConnect, &echo_target).unwrap();
        sub1.extend_from_slice(b"tgo-echo");
        let nested_dst = Destination::new(
            Address::Domain(b"sp.mux.sing-box.arpa".to_vec().into_boxed_slice()),
            444,
        );
        let sub2 = crate::trojan_protocol::encode_mux_sub_header(Command::TcpConnect, &nested_dst).unwrap();
        let mut full_request = hdr.clone();
        full_request.extend_from_slice(&smux_frame(0, 1, &[]));
        full_request.extend_from_slice(&smux_frame(2, 1, &sub1));

        let hits_before = echo_hits.load(Ordering::Acquire);
        let mut mux =
            tls_connect_loopback(p_smux_on, Arc::clone(&tls_cfg), "mux.trojan.test", None).await;
        let deadline = TokioInstant::now() + Duration::from_secs(4);
        io_before(deadline, async {
            mux.write_all(&full_request).await?;
            mux.write_all(&smux_frame(0, 2, &[])).await?;
            mux.write_all(&smux_frame(2, 2, &sub2)).await?;
            mux.flush().await
        })
        .await
        .expect("sending smux probes");
        let mut echoed = Vec::new();
        let mut nested_closed = false;
        while echoed.len() < b"tgo-echo".len() || !nested_closed {
            let (cmd, sid, body) = read_smux_frame(&mut mux, deadline)
                .await
                .unwrap_or_else(|err| {
                    panic!("smux reply failed: {err:?}, echoed={echoed:?}, nested_closed={nested_closed}")
                });
            match (cmd, sid) {
                (2, 1) => echoed.extend_from_slice(&body),
                (1, 2) => nested_closed = true,
                (2, 2) => panic!("nested smux unexpectedly returned data"),
                _ => {}
            }
        }
        assert!(TokioInstant::now() <= deadline, "late smux reply");
        assert_eq!(echoed, b"tgo-echo");
        let hits_after_mux = echo_hits.load(Ordering::Acquire);
        assert_eq!(hits_after_mux, hits_before + 1);
        assert_eq!(srv1_dns_lookups.load(Ordering::Acquire), 0, "nested mux reached DNS");
        drop(mux);

        // Confirm the same listener accepts ordinary TCP, then test each rejection
        // on a fresh connection, with and without pipelined substream frames.
        assert_allowed_tcp_echo(p_tgo_off, Arc::clone(&tls_cfg), &echo_target).await;
        let hits_after_tcp = echo_hits.load(Ordering::Acquire);
        assert_eq!(hits_after_tcp, hits_after_mux + 1);
        for (request, context) in [
            (&hdr, "disabled Trojan-Go Mux with header only"),
            (&full_request, "disabled Trojan-Go Mux with substream data"),
        ] {
            assert_rejected_tls_session_closed(
                &server,
                p_tgo_off,
                Arc::clone(&tls_cfg),
                request,
                io::ErrorKind::PermissionDenied,
                context,
            )
            .await;
            assert_eq!(echo_hits.load(Ordering::Acquire), hits_after_tcp, "{context}");
            assert_eq!(srv1_dns_lookups.load(Ordering::Acquire), 0, "{context}");
        }

        // Exercise ordinary domain resolution on the UoT listener before asserting
        // that the reserved domains never reach this resolver or the echo server.
        let control_target = Destination::new(
            Address::Domain(CONTROL_DOMAIN.as_bytes().to_vec().into_boxed_slice()),
            echo_p,
        );
        assert_allowed_tcp_echo(p_smux_on, Arc::clone(&tls_cfg), &control_target).await;
        let dns_after_control = srv1_dns_lookups.load(Ordering::Acquire);
        let hits_after_control = echo_hits.load(Ordering::Acquire);
        assert_eq!(dns_after_control, 1, "expected one lookup for {CONTROL_DOMAIN}");
        assert_eq!(hits_after_control, hits_after_tcp + 1);

        for domain in ["sp.udp-over-tcp.arpa", "sp.v2.udp-over-tcp.arpa"] {
            for target_port in [echo_p, 443] {
                let target = Destination::new(
                    Address::Domain(domain.as_bytes().to_vec().into_boxed_slice()),
                    target_port,
                );
                let mut req =
                    encode_request_header(b"pw-mux", Command::TcpConnect, &target).unwrap();
                req.extend_from_slice(b"uot-probe");
                let context = format!("reserved UoT target {domain}:{target_port}");
                assert_rejected_tls_session_closed(
                    &server,
                    p_smux_on,
                    Arc::clone(&tls_cfg),
                    &req,
                    io::ErrorKind::InvalidData,
                    &context,
                )
                .await;
                assert_eq!(
                    srv1_dns_lookups.load(Ordering::Acquire),
                    dns_after_control,
                    "{context}"
                );
                assert_eq!(echo_hits.load(Ordering::Acquire), hits_after_control, "{context}");
            }
        }
    });

    let _ = cli.shutdown();
    let _ = srv1.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan Shadowsocks outer layer and relay flag matrix test"
)]
fn trojan_native_group6_shadowsocks_layer_and_relay_flags() {
    let dir = TempDirGuard::new("g6");
    let pki = build_test_pki(&["ss.trojan.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let echo = EchoTcpServer::start();

    // 6a. All 3 Shadowsocks AEAD ciphers over TLS + wrong SS key fail-closed.
    for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        let srv_port = free_v4_port();
        let s_ok = free_v4_port();
        let s_bad_ss = free_v4_port();
        let s_bad_trj = free_v4_port();
        let srv = start_core(
            &format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [{{
                        "tag": "in-ss", "protocol": "trojan",
                        "listen": {{"address": "127.0.0.1", "port": {srv_port}}},
                        "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"users": [{{"password": "pw-ss"}}], "shadowsocks": {{"method": "{method}", "password": "ss-layer-secret"}}}}
                    }}],
                    "outbound": [{{"tag": "d", "protocol": "direct"}}],
                    "route": {{"final": "d"}}
                }}"#
            ),
            &dir.0,
        );
        let cli = start_core(
            &format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [
                        {{"tag": "sok", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_ok}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                        {{"tag": "sbs", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_bad_ss}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                        {{"tag": "sbt", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_bad_trj}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                    ],
                    "outbound": [
                        {{
                            "tag": "ook", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {srv_port}}},
                            "security": {{"type": "tls", "settings": {{"serverName": "ss.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                            "settings": {{"password": "pw-ss", "shadowsocks": {{"method": "{method}", "password": "ss-layer-secret"}}}}
                        }},
                        {{
                            "tag": "obs", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {srv_port}}},
                            "security": {{"type": "tls", "settings": {{"serverName": "ss.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                            "settings": {{"password": "pw-ss", "shadowsocks": {{"method": "{method}", "password": "wrong-ss-secret"}}}}
                        }},
                        {{
                            "tag": "obt", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {srv_port}}},
                            "security": {{"type": "tls", "settings": {{"serverName": "ss.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                            "settings": {{"password": "wrong-trj-pw", "shadowsocks": {{"method": "{method}", "password": "ss-layer-secret"}}}}
                        }}
                    ],
                    "route": {{
                        "rules": [
                            {{"when": {{"inbound": ["sok"]}}, "action": {{"type": "route", "outbound": "ook"}}}},
                            {{"when": {{"inbound": ["sbs"]}}, "action": {{"type": "route", "outbound": "obs"}}}},
                            {{"when": {{"inbound": ["sbt"]}}, "action": {{"type": "route", "outbound": "obt"}}}}
                        ],
                        "final": "ook"
                    }}
                }}"#
            ),
            &dir.0,
        );
        let msg = format!("ss-ok-{method}");
        assert_eq!(
            socks5_tcp_echo_retry(s_ok, "127.0.0.1", echo.port, msg.as_bytes()),
            msg.as_bytes()
        );
        assert!(socks5_tcp_echo(s_bad_ss, "127.0.0.1", echo.port, b"fail-ss").is_err());
        assert!(socks5_tcp_echo(s_bad_trj, "127.0.0.1", echo.port, b"fail-trj").is_err());
        let _ = cli.shutdown();
        let _ = srv.shutdown();
    }

    // 6b. httpupgrade + shadowsocks combo + tcpRelay/udpRelay policy gates.
    #[cfg(feature = "transport-httpupgrade")]
    {
        let p_hu = free_v4_port();
        let s_hu = free_v4_port();
        let srv_hu = start_core(
            &format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [{{
                        "tag": "in-hu-ss", "protocol": "trojan",
                        "listen": {{"address": "127.0.0.1", "port": {p_hu}}},
                        "transport": {{"type": "httpupgrade", "settings": {{"path": "/sshu"}}}},
                        "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"users": [{{"password": "pw-hu"}}], "shadowsocks": {{"method": "aes-128-gcm", "password": "ss-hu-pw"}}}}
                    }}],
                    "outbound": [{{"tag": "d", "protocol": "direct"}}],
                    "route": {{"final": "d"}}
                }}"#
            ),
            &dir.0,
        );
        let cli_hu = start_core(
            &format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_hu}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
                    "outbound": [{{
                        "tag": "o", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {p_hu}}},
                        "transport": {{"type": "httpupgrade", "settings": {{"path": "/sshu"}}}},
                        "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "serverName": "ss.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                        "settings": {{"password": "pw-hu", "shadowsocks": {{"method": "aes-128-gcm", "password": "ss-hu-pw"}}}}
                    }}],
                    "route": {{"final": "o"}}
                }}"#
            ),
            &dir.0,
        );
        assert_eq!(
            socks5_tcp_echo_retry(s_hu, "127.0.0.1", echo.port, b"hu-ss-echo"),
            b"hu-ss-echo"
        );
        let _ = cli_hu.shutdown();
        let _ = srv_hu.shutdown();
    }

    // 6c. udpRelay=false blocks UDP on inbound, tcpRelay=false blocks TCP on outbound.
    #[cfg(feature = "tun-tcp")]
    {
        let echo_udp = EchoUdpServer::start();
        let p_rel = free_v4_port();
        let s_no_tcp_out = free_v4_port();
        let u_no_udp_in = free_v4_udp_port();
        let srv_rel = start_core(
            &format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [{{
                        "tag": "in-rel", "protocol": "trojan",
                        "listen": {{"address": "127.0.0.1", "port": {p_rel}}},
                        "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                        "settings": {{"users": [{{"password": "pw-rel"}}], "udpRelay": false}}
                    }}],
                    "outbound": [{{"tag": "d", "protocol": "direct"}}],
                    "route": {{"final": "d"}}
                }}"#
            ),
            &dir.0,
        );
        let cli_rel = start_core(
            &format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [
                        {{"tag": "snt", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_no_tcp_out}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                        {{"tag": "unu", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {u_no_udp_in}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {up}, "udpTimeoutSecs": 5}}}}
                    ],
                    "outbound": [
                        {{
                            "tag": "o-notcp", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {p_rel}}},
                            "security": {{"type": "tls", "settings": {{"serverName": "ss.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                            "settings": {{"password": "pw-rel", "tcpRelay": false, "udpRelay": true}}
                        }},
                        {{
                            "tag": "o-udp", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {p_rel}}},
                            "security": {{"type": "tls", "settings": {{"serverName": "ss.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                            "settings": {{"password": "pw-rel", "udpRelay": true}}
                        }}
                    ],
                    "route": {{
                        "rules": [
                            {{"when": {{"inbound": ["snt"]}}, "action": {{"type": "route", "outbound": "o-notcp"}}}},
                            {{"when": {{"inbound": ["unu"]}}, "action": {{"type": "route", "outbound": "o-udp"}}}}
                        ],
                        "final": "o-notcp"
                    }}
                }}"#,
                up = echo_udp.port
            ),
            &dir.0,
        );
        assert!(socks5_tcp_echo(s_no_tcp_out, "127.0.0.1", echo.port, b"blocked-tcp").is_err());
        assert!(udp_direct_roundtrip_once(u_no_udp_in, b"blocked-udp").is_err());
        assert_eq!(echo_udp.hits.load(Ordering::Acquire), 0);
        let _ = cli_rel.shutdown();
        let _ = srv_rel.shutdown();
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan routing, stats, live API user CRUD, hot reload, and redaction test"
)]
fn trojan_native_group7_routing_stats_api_reload_and_redaction() {
    let dir = TempDirGuard::new("g7");
    let pki = build_test_pki(&["api.trojan.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);

    let echo_alice = EchoTcpServer::start_with_prefix(b"ALICE:");
    let echo_anon = EchoTcpServer::start_with_prefix(b"ANON:");
    let echo_sticky_a = EchoTcpServer::start_with_prefix(b"STK:");
    let echo_sticky_b = EchoTcpServer::start_with_prefix(b"STK:");

    let srv_port = free_v4_port();
    let api_port_cfg = free_v4_port();
    let s_alice = free_v4_port();
    let s_anon = free_v4_port();
    let s_bob = free_v4_port();

    let api_secret = "trojan-g7-api-secret";
    let pw_alice = "alice-secret-password-001";
    let pw_anon = "anon-secret-password-002";
    let hash_alice = String::from_utf8(trojan_password_sha224_hex(pw_alice).to_vec()).unwrap();
    let hash_anon = String::from_utf8(trojan_password_sha224_hex(pw_anon).to_vec()).unwrap();

    let log_rel = "g7-runtime.log";
    let srv_cfg_v1 = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "api": {{"enabled": true, "secret": "{api_secret}", "protocols": ["weneedHttp"], "listen": {{"address": "127.0.0.1", "port": {api_port_cfg}}}}},
                "stats": {{"enabled": true, "inbound": true, "outbound": true, "users": true, "connections": true}},
                "log": {{"runtime": {{"level": "debug", "outputs": [{{"type": "file", "path": "{log_rel}"}}]}}}}
            }},
            "inbound": [{{
                "tag": "trj-in", "protocol": "trojan",
                "listen": {{"address": "127.0.0.1", "port": {srv_port}}},
                "security": {{"type": "tls", "settings": {{"certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                "settings": {{"users": [{{"password": "{pw_alice}", "name": "alice"}}, {{"password": "{pw_anon}"}}]}}
            }}],
            "outbound": [
                {{"tag": "d-alice", "protocol": "direct"}},
                {{"tag": "d-s1", "protocol": "direct"}},
                {{"tag": "d-s2", "protocol": "direct"}},
                {{
                    "tag": "d-sticky", "group": "loadBalance",
                    "settings": {{"members": ["d-s1", "d-s2"], "strategy": "stickySessions", "hashKey": "inboundUser"}}
                }}
            ],
            "route": {{
                "rules": [
                    {{
                        "when": {{"all": [{{"inboundProtocol": ["trojan"]}}, {{"inboundUser": ["alice"]}}, {{"inboundTargetType": ["ip"]}}]}},
                        "action": {{"type": "route", "outbound": "d-alice", "overridePort": {p_al}}}
                    }},
                    {{
                        "when": {{"inboundProtocol": ["trojan"]}},
                        "action": {{"type": "route", "outbound": "d-sticky", "overridePort": {p_an}}}
                    }}
                ],
                "final": "d-sticky"
            }}
        }}"#,
        p_al = echo_alice.port,
        p_an = echo_anon.port,
    );
    let _ = (&echo_sticky_a, &echo_sticky_b);
    let (prep_srv, lc_srv) = prepare_core(&srv_cfg_v1, &dir.0);
    let srv_inst = prep_srv.start().unwrap();
    let api_port = srv_inst.api_listener_addrs()[0].port();
    let mut host = CoreReloadHost::new(srv_inst, lc_srv);

    let cli = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [
                    {{"tag": "s-al", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_alice}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                    {{"tag": "s-an", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_anon}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                    {{"tag": "s-bo", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_bob}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
                ],
                "outbound": [
                    {{"tag": "o-al", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {srv_port}}}, "security": {{"type": "tls", "settings": {{"serverName": "api.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}}, "settings": {{"password": "{pw_alice}"}}}},
                    {{"tag": "o-an", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {srv_port}}}, "security": {{"type": "tls", "settings": {{"serverName": "api.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}}, "settings": {{"password": "{pw_anon}"}}}},
                    {{"tag": "o-bo", "protocol": "trojan", "server": {{"address": "127.0.0.1", "port": {srv_port}}}, "security": {{"type": "tls", "settings": {{"serverName": "api.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}}, "settings": {{"password": "live-bob-pw-003"}}}}
                ],
                "route": {{
                    "rules": [
                        {{"when": {{"inbound": ["s-al"]}}, "action": {{"type": "route", "outbound": "o-al"}}}},
                        {{"when": {{"inbound": ["s-an"]}}, "action": {{"type": "route", "outbound": "o-an"}}}},
                        {{"when": {{"inbound": ["s-bo"]}}, "action": {{"type": "route", "outbound": "o-bo"}}}}
                    ],
                    "final": "o-al"
                }}
            }}"#
        ),
        &dir.0,
    );

    // 7a. Routing + inboundUser + credential redaction across API & stats.
    let mut c_al = socks5_connect_target(s_alice, "127.0.0.1", echo_anon.port).unwrap();
    c_al.write_all(b"hi").unwrap();
    let mut b_al = [0u8; 8];
    c_al.read_exact(&mut b_al).unwrap();
    assert_eq!(&b_al, b"ALICE:hi");

    let mut anon_conn = socks5_connect_target(s_anon, "127.0.0.1", echo_alice.port).unwrap();
    anon_conn.write_all(b"yo").unwrap();
    let mut anon_buf = [0u8; 7];
    anon_conn.read_exact(&mut anon_buf).unwrap();
    assert_eq!(&anon_buf, b"ANON:yo");

    let id_alice = trojan_account_id(pw_alice);
    let id_anon = trojan_account_id(pw_anon);

    let (st_inb, inb_body) = http_api_request(api_port, "GET", "/api/v1/inbounds", api_secret, None);
    assert_eq!(st_inb, 200);
    assert!(inb_body.contains("\"protocol\":\"trojan\""));
    let (st_us, us_body) =
        http_api_request(api_port, "GET", "/api/v1/inbounds/trj-in/users", api_secret, None);
    assert_eq!(st_us, 200);
    let (_, conn_body) = http_api_request(api_port, "GET", "/api/v1/connections", api_secret, None);
    let (_, stat_body) = http_api_request(api_port, "GET", "/api/v1/stats", api_secret, None);
    for text in [&inb_body, &us_body, &conn_body, &stat_body] {
        assert!(!text.contains(pw_alice), "plaintext pw leaked: {text}");
        assert!(!text.contains(pw_anon), "plaintext pw leaked: {text}");
        assert!(!text.contains(&hash_alice), "56B wire hash leaked: {text}");
        assert!(!text.contains(&hash_anon), "56B wire hash leaked: {text}");
    }
    assert!(us_body.contains(&*id_alice) && us_body.contains(&*id_anon));
    assert!(conn_body.contains(&*id_alice));
    assert!(stat_body.contains(&*id_alice));

    // /credential returns password only (never uuid).
    let (st_cred, cred_body) = http_api_request(
        api_port,
        "GET",
        &format!("/api/v1/inbounds/trj-in/users/{id_alice}/credential"),
        api_secret,
        None,
    );
    assert_eq!(st_cred, 200);
    assert!(cred_body.contains(&format!("\"password\":\"{pw_alice}\"")));
    assert!(!cred_body.contains("\"uuid\""));

    // 7b. Live user CRUD: duplicate rejected, add bob & carol, kick tears down live stream, disable/delete/expiry.
    let (st_dup, _) = http_api_request(
        api_port,
        "POST",
        "/api/v1/inbounds/trj-in/users",
        api_secret,
        Some(&format!(r#"{{"password":"{pw_alice}","name":"dup"}}"#)),
    );
    assert!(st_dup == 400 || st_dup == 409);

    let (st_add_bob, _) = http_api_request(
        api_port,
        "POST",
        "/api/v1/inbounds/trj-in/users",
        api_secret,
        Some(r#"{"password":"live-bob-pw-003","name":"bob"}"#),
    );
    assert!(st_add_bob == 200 || st_add_bob == 201);
    let id_bob = trojan_account_id("live-bob-pw-003");

    let mut c_bob = socks5_connect_target(s_bob, "127.0.0.1", echo_anon.port).unwrap();
    c_bob.write_all(b"bob").unwrap();
    let mut b_bob = [0u8; 8];
    c_bob.read_exact(&mut b_bob).unwrap();
    assert_eq!(&b_bob, b"ANON:bob");

    let (st_kick, body_kick) = http_api_request(
        api_port,
        "POST",
        &format!("/api/v1/inbounds/trj-in/users/{id_bob}/kick"),
        api_secret,
        Some("{}"),
    );
    assert_eq!(st_kick, 200);
    assert!(!body_kick.contains("\"kickedSessions\":0"));
    assert!(matches!(c_bob.read(&mut b_bob), Ok(0) | Err(_)));
    let echoed_bob2 = socks5_tcp_echo_retry(s_bob, "127.0.0.1", echo_anon.port, b"b2");
    assert_eq!(&echoed_bob2, b"AN");

    let (st_dis, _) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/inbounds/trj-in/users/{id_bob}"),
        api_secret,
        Some(r#"{"enabled":false}"#),
    );
    assert_eq!(st_dis, 200);
    assert!(socks5_tcp_echo(s_bob, "127.0.0.1", echo_anon.port, b"fail-dis").is_err());

    let (st_exp, _) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/inbounds/trj-in/users/{id_anon}"),
        api_secret,
        Some(r#"{"expiresAt":"2020-01-01T00:00:00Z"}"#),
    );
    assert_eq!(st_exp, 200);
    assert!(socks5_tcp_echo(s_anon, "127.0.0.1", echo_anon.port, b"fail-exp").is_err());

    let (st_del, _) = http_api_request(
        api_port,
        "DELETE",
        &format!("/api/v1/inbounds/trj-in/users/{id_bob}"),
        api_secret,
        Some("{}"),
    );
    assert_eq!(st_del, 200);

    // 7c. Hot reload swaps the server generation without interruption and keeps credentials redacted in logs.
    drop(c_al);
    drop(anon_conn);
    let expected_gen = host.current_config_gen();
    let snap = host
        .reload_with(
            CoreReloadOptions {
                expected_config_gen: Some(expected_gen),
                discard_runtime_mutations: true,
                is_signal_reload: false,
            },
            || Ok(prepare_core(&srv_cfg_v1, &dir.0)),
        )
        .unwrap();
    assert_eq!(snap.config_gen, expected_gen + 1);
    let mut after_reload = socks5_connect_target(s_alice, "127.0.0.1", echo_anon.port).unwrap();
    after_reload.write_all(b"ok").unwrap();
    let mut b_rel = [0u8; 8];
    after_reload.read_exact(&mut b_rel).unwrap();
    assert_eq!(&b_rel, b"ALICE:ok");
    drop(after_reload);

    let _ = cli.shutdown();
    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.unwrap().unwrap();
    assert!(
        report.is_clean(),
        "reload host shutdown failed: {:?}",
        report.cleanup_failures()
    );

    let log_text = std::fs::read_to_string(dir.0.join(log_rel)).unwrap_or_default();
    assert!(!log_text.contains(pw_alice), "plaintext pw in log");
    assert!(!log_text.contains(pw_anon), "plaintext pw in log");
    assert!(!log_text.contains(&hash_alice), "56B wire hash in log");
    assert!(!log_text.contains(&hash_anon), "56B wire hash in log");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan interactive flush verification across buffered gRPC and xHTTP carriers"
)]
fn trojan_native_interactive_buffered_carriers_flush_without_half_close() {
    #[cfg(any(feature = "transport-grpc", feature = "transport-xhttp"))]
    fn assert_two_turn_interactive_echo(socks_port: u16, target_port: u16, tag: &str) {
        let mut s = socks5_connect_target(socks_port, "127.0.0.1", target_port).unwrap();
        let r1 = format!("round1-{tag}");
        s.write_all(r1.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut buf1 = vec![0u8; r1.len()];
        s.read_exact(&mut buf1).unwrap();
        assert_eq!(buf1, r1.as_bytes(), "round1 mismatch for {tag}");

        let r2 = format!("round2-{tag}");
        s.write_all(r2.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut buf2 = vec![0u8; r2.len()];
        s.read_exact(&mut buf2).unwrap();
        assert_eq!(buf2, r2.as_bytes(), "round2 mismatch for {tag}");
    }

    #[cfg(any(feature = "transport-grpc", feature = "transport-xhttp"))]
    let pki = build_test_pki(&["interactive.trojan.test"], None);
    #[cfg(any(feature = "transport-grpc", feature = "transport-xhttp"))]
    let cert_j = json_str(&pki.srv_cert_pem);
    #[cfg(any(feature = "transport-grpc", feature = "transport-xhttp"))]
    let key_j = json_str(&pki.srv_key_pem);

    #[cfg(feature = "transport-grpc")]
    {
        let dir = TempDirGuard::new("interactive-grpc");
        std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
        let echo = EchoTcpServer::start();
        let port = free_v4_port();
        let socks_port = free_v4_port();
        let srv_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "in-grpc", "protocol": "trojan",
                    "listen": {{"address": "127.0.0.1", "port": {port}}},
                    "transport": {{"type": "grpc", "settings": {{"serviceName": "TrjGrpc"}}}},
                    "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                    "settings": {{"users": [{{"password": "pw-int-grpc"}}]}}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        );
        let cli_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {socks_port}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
                "outbound": [{{
                    "tag": "o", "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {port}}},
                    "transport": {{"type": "grpc", "settings": {{"serviceName": "TrjGrpc", "multiMode": false}}}},
                    "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "serverName": "interactive.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                    "settings": {{"password": "pw-int-grpc"}}
                }}],
                "route": {{"final": "o"}}
            }}"#
        );
        let srv = start_core(&srv_cfg, &dir.0);
        let cli = start_core(&cli_cfg, &dir.0);
        assert_two_turn_interactive_echo(socks_port, echo.port, "grpc");
        let _ = cli.shutdown();
        let _ = srv.shutdown();
    }

    #[cfg(feature = "transport-xhttp")]
    {
        let dir = TempDirGuard::new("interactive-xhttp-h2");
        std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
        let echo = EchoTcpServer::start();
        let port = free_v4_port();
        let socks_port = free_v4_port();
        let srv_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "in-xh2", "protocol": "trojan",
                    "listen": {{"address": "127.0.0.1", "port": {port}}},
                    "transport": {{"type": "xhttp", "settings": {{"path": "/xh", "mode": "auto", "httpVersions": ["h2"]}}}},
                    "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                    "settings": {{"users": [{{"password": "pw-int-xh2"}}]}}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        );
        let cli_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {socks_port}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
                "outbound": [{{
                    "tag": "o", "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {port}}},
                    "transport": {{"type": "xhttp", "settings": {{"path": "/xh", "mode": "stream-one", "httpVersion": "h2"}}}},
                    "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "serverName": "interactive.trojan.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                    "settings": {{"password": "pw-int-xh2"}}
                }}],
                "route": {{"final": "o"}}
            }}"#
        );
        let srv = start_core(&srv_cfg, &dir.0);
        let cli = start_core(&cli_cfg, &dir.0);
        assert_two_turn_interactive_echo(socks_port, echo.port, "xhttp-h2");
        let _ = cli.shutdown();
        let _ = srv.shutdown();
    }
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end TUN MemoryPacketIo FakeIP TCP and UDP relay integration test"
)]
fn trojan_native_tun_memory_packet_io_fakeip_tcp_and_udp() {
    use std::net::SocketAddrV4;
    use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};
    use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
    use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};

    use crate::tun_core::PreparedTunCore;
    use crate::tun_udp::TunUdpConfig;
    use crate::{
        NetworkChangeNotifier, NetworkChangeSource, NetworkInterfaceIdentity, NetworkPath,
        NetworkSource, NetworkSourceError, NetworkSourceSnapshot, PathId, PlatformPolicyError,
        PlatformSocketDescriptor, PlatformSocketPolicy, PlatformSocketRef,
    };

    struct NoDns;
    impl Resolver for NoDns {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            Err(ResolveError::failed("no dns"))
        }
    }

    struct ObservedPolicy;
    impl PlatformSocketPolicy for ObservedPolicy {
        fn requires_network_path(&self) -> bool {
            true
        }
        fn validate_network_path(&self, path: &NetworkPath) -> Result<(), PlatformPolicyError> {
            if path.available && path.local_address.is_some() {
                Ok(())
            } else {
                Err(PlatformPolicyError::Denied)
            }
        }
        fn protect(
            &self,
            _: PlatformSocketDescriptor,
            _: PlatformSocketRef<'_>,
        ) -> Result<(), PlatformPolicyError> {
            Ok(())
        }
    }

    struct MockNetSource;
    impl NetworkSource for MockNetSource {
        fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
            let identity = NetworkInterfaceIdentity {
                interface_index: 42,
                luid: 42,
                guid: "{00000000-0000-0000-0000-000000000042}".into(),
                incarnation: 1,
                source_epoch: 1,
            };
            let path = NetworkPath::new(PathId(42), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
                .with_interface_identity(identity);
            Ok(NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: 1,
                default_ipv4: Some(PathId(42)),
                paths: vec![path],
                resolver_view: 1,
            })
        }
        fn stop(&self) {}
    }
    impl NetworkChangeSource for MockNetSource {
        fn register(&self, _: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
            Ok(())
        }
    }

    fn build_a_query(domain: &str, id: u16) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(32 + domain.len());
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in domain.trim_end_matches('.').split('.') {
            pkt.push(u8::try_from(label.len()).unwrap());
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        pkt
    }

    fn parse_a_response_ipv4(pkt: &[u8], expected_id: u16) -> Ipv4Addr {
        assert!(pkt.len() >= 16);
        assert_eq!(&pkt[..2], &expected_id.to_be_bytes());
        assert_eq!(pkt[3] & 0x0f, 0, "expected NOERROR DNS reply");
        let n = pkt.len();
        Ipv4Addr::new(pkt[n - 4], pkt[n - 3], pkt[n - 2], pkt[n - 1])
    }

    const MTU: usize = 1500;
    const BOUND: Duration = Duration::from_secs(10);

    let pki = build_test_pki(&["trojan.wsb.test"], None);
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    for (mode, use_mux, use_observed) in [
        ("bare-tls-direct", false, false),
        ("bare-tls-observed", false, true),
        ("h2mux-tls-observed", true, true),
    ] {
        let dir = TempDirGuard::new(mode);
        std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
        let tcp_echo = EchoTcpServer::start();
        let udp_echo = EchoUdpServer::start();
        let trj_port = free_v4_port();
        let pw = "wsb-trojan-secret-216";
        let srv_mux = if use_mux {
            r#","multiplex": {"enabled": true}"#
        } else {
            ""
        };
        let cli_mux = if use_mux {
            r#","multiplex": {"enabled": true, "protocol": "h2mux", "padding": true}"#
        } else {
            ""
        };
        let srv_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "trj-in", "protocol": "trojan",
                    "listen": {{"address": "127.0.0.1", "port": {trj_port}}},
                    "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                    "settings": {{"users": [{{"password": "{pw}", "name": "wsb-u"}}]}}
                    {srv_mux}
                }}],
                "dns": {{"resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"target.wsb.test": ["127.0.0.1"]}}}}}}], "final": "h"}},
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#
        );
        let cli_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "tun-in", "protocol": "tun",
                    "settings": {{
                        "address": ["172.19.0.1/29"],
                        "mtu": 1500,
                        "stack": "weneed",
                        "route": {{"autoRoute": false}},
                        "dns": {{"mode": "hijackOnly", "addresses": ["172.19.0.2"]}}
                    }}
                }}],
                "dns": {{
                    "resolvers": [
                        {{"tag": "fake-rs", "type": "fakeIp", "settings": {{"ipv4Range": "198.18.0.0/16"}}}},
                        {{"tag": "fallback-hosts", "type": "hosts", "settings": {{"entries": {{"localhost": ["127.0.0.1"]}}}}}}
                    ],
                    "rules": [
                        {{"when": {{"domainSuffix": ["wsb.test"]}}, "action": {{"type": "route", "resolver": "fake-rs"}}}}
                    ],
                    "final": "fallback-hosts"
                }},
                "outbound": [{{
                    "tag": "trj-out", "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {trj_port}}},
                    "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "serverName": "trojan.wsb.test", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}},
                    "settings": {{"password": "{pw}"}}
                    {cli_mux}
                }}],
                "route": {{"final": "trj-out"}}
            }}"#
        );
        let srv = start_core(&srv_cfg, &dir.0);
        let cli_plan = load_core_config_json_at(&cli_cfg, &dir.0).unwrap();
        let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
        let policy = test_policy();

        rt.block_on(async {
            let (dev, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
            let prepared = if use_observed {
                let plat = PlatformNetwork::new(
                    Arc::new(ObservedPolicy),
                    PlatformNetworkCoverage::all(),
                );
                PreparedTunCore::prepare_observed(
                    &cli_plan,
                    NoDns,
                    FirstAddress,
                    plat,
                    policy,
                    Some(&client_cfg),
                    Arc::new(MockNetSource),
                )
                .unwrap()
            } else {
                let plat = PlatformNetwork::new(
                    Arc::new(AllowAllSocketPolicy),
                    PlatformNetworkCoverage::all(),
                );
                PreparedTunCore::prepare(
                    &cli_plan,
                    NoDns,
                    FirstAddress,
                    plat,
                    policy,
                    Some(&client_cfg),
                )
                .unwrap()
            };
            let core = prepared
                .start_with_udp(dev, TunTcpConfig::default(), TunUdpConfig::default())
                .await
                .unwrap();

            let dns_pkt = encode_udp_packet(
                &UdpDatagram {
                    source: SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 42001).into(),
                    destination: SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 53).into(),
                    payload: build_a_query("target.wsb.test", 0x51a1),
                },
                MTU,
            )
            .unwrap();
            tokio::time::timeout(BOUND, async {
                loop {
                    match app.try_send(&dns_pkt) {
                        Ok(()) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        Err(e) => panic!("dns inject {mode}: {e}"),
                    }
                }
            })
            .await
            .unwrap();
            let dns_rep = tokio::time::timeout(BOUND, async {
                loop {
                    if let Some(pkt) = app.try_recv().unwrap() {
                        break decode_udp_packet(&pkt, MTU).unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            let fake_ip = parse_a_response_ipv4(&dns_rep.payload, 0x51a1);
            assert_eq!(fake_ip.octets()[..2], [198, 18], "unexpected fake_ip {fake_ip} for {mode}");

            let udp_msg = format!("tun-udp-{mode}");
            let udp_pkt = encode_udp_packet(
                &UdpDatagram {
                    source: SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 42003).into(),
                    destination: SocketAddrV4::new(fake_ip, udp_echo.port).into(),
                    payload: udp_msg.as_bytes().to_vec(),
                },
                MTU,
            )
            .unwrap();
            tokio::time::timeout(BOUND, async {
                loop {
                    match app.try_send(&udp_pkt) {
                        Ok(()) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        Err(e) => panic!("udp inject {mode}: {e}"),
                    }
                }
            })
            .await
            .unwrap();
            let udp_rep = tokio::time::timeout(BOUND, async {
                loop {
                    if let Some(pkt) = app.try_recv().unwrap() {
                        break decode_udp_packet(&pkt, MTU).unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(udp_rep.payload, udp_msg.as_bytes(), "udp mismatch for {mode}");

            let (tcp_owner, mut stream, _) = spawn_client(
                app,
                TunTcpConfig::default(),
                SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 42002),
                SocketAddrV4::new(fake_ip, tcp_echo.port),
            )
            .unwrap();
            let msg = format!("tun-tcp-{mode}");
            stream.write_all(msg.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            let mut rbuf = vec![0u8; msg.len()];
            tokio::time::timeout(BOUND, stream.read_exact(&mut rbuf))
                .await
                .expect("tcp echo timeout")
                .unwrap();
            assert_eq!(rbuf, msg.as_bytes(), "tcp mismatch for {mode}");
            drop(stream);
            let report = core.stop().await.unwrap();
            let _ = tcp_owner.stop().await.unwrap();
            assert!(report.cleanup_clean, "dirty stop for {mode}: {report:#?}");
        });
        let _ = srv.shutdown();
    }
}
