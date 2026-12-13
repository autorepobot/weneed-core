// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end integration and security tests for native JSON `AnyTLS`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_anytls_session::{
    Command, FRAME_HEADER_LEN, FrameHeader, MAX_RAW_SCHEME_LEN, PaddingScheme, ServerSettings,
    Settings, TargetAddress, UOT_V1_MAGIC_DOMAIN, UOT_V2_MAGIC_DOMAIN, authentication, encode_frame,
};
use weneed_config_adapter::{
    CertKeyType, anytls_account_id, anytls_password_sha256, load_core_config_json_at,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;

use crate::anytls_client::{AnyTlsClient, AnyTlsClientOptions, AnyTlsConnection};
use crate::cert_crypto::{SanEntry, sign_local_ca_leaf, validate_and_load_local_ca};
use crate::native_socks_transport::NativeSocksRead;
use crate::reality_async::RustlsAsyncStream;
use crate::vless_raw_state::{RawCounters, RawSessionFacts, VlessRawFailure};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreInstanceBuilder, CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy,
    GrpcResponsePolicy, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("weneed-anytls-{tag}-{}-{nanos}", std::process::id()));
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
    crate::test_ports::free_v4_tcp_port()
}

fn free_v4_tcp_udp_port() -> u16 {
    crate::test_ports::free_v4_tcp_udp_port()
}

#[cfg(feature = "tun-tcp")]
fn free_v4_udp_port() -> u16 {
    crate::test_ports::free_v4_udp_port()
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
            sans.first().copied().unwrap_or("anytls.test"),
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
    let mut cli_params = CertificateParams::new(vec!["client.anytls.test".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_leaf = cli_params.signed_by(&cli_key, &issuer).unwrap();
    let cli_cert_pem = encode_pem("CERTIFICATE", cli_leaf.der().as_ref());
    let cli_key_pem = encode_pem("PRIVATE KEY", &cli_key.serialize_der());

    TestPki {
        ca_pem,
        ca_der,
        srv_cert_pem,
        srv_key_pem,
        cli_cert_pem,
        cli_key_pem,
    }
}

fn generate_reality_keypair(sni: &str, short_id_hex: &str) -> (String, String, [u8; 8]) {
    let priv_bytes = [0x37u8; 32];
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
    let session =
        SocksSessionPolicy::new(SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(), Duration::from_secs(20), poll).unwrap();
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
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::all());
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
            .name("anytls-test-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 8192];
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
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("anytls-test-udp-echo".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 4096];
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

struct CaptureTcpServer {
    port: u16,
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
    total_bytes: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl CaptureTcpServer {
    fn start(reply: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let total_bytes = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let cap_ref = Arc::clone(&captured);
        let bytes_ref = Arc::clone(&total_bytes);
        let join = thread::Builder::new()
            .name("anytls-fallback-capture".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let cap = Arc::clone(&cap_ref);
                            let tot = Arc::clone(&bytes_ref);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
                                let mut buf = Vec::new();
                                let mut tmp = [0u8; 2048];
                                loop {
                                    match stream.read(&mut tmp) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            buf.extend_from_slice(&tmp[..n]);
                                            tot.fetch_add(n, Ordering::AcqRel);
                                            if buf.len() >= 12 {
                                                let _ = stream.write_all(reply);
                                                let _ = stream.flush();
                                                break;
                                            }
                                        }
                                        Err(e)
                                            if matches!(
                                                e.kind(),
                                                std::io::ErrorKind::WouldBlock
                                                    | std::io::ErrorKind::TimedOut
                                            ) =>
                                        {
                                            break;
                                        }
                                        Err(_) => break,
                                    }
                                }
                                if !buf.is_empty() {
                                    cap.lock().unwrap().push(buf);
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
            captured,
            total_bytes,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for CaptureTcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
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
    fn start() -> Self {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![
            "localhost".to_owned(),
            "reality.anytls.test".to_owned(),
            "reality.sni.test".to_owned(),
        ])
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
            .name("anytls-reality-target".to_owned())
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

struct SwitchableTcpCounterProxy {
    listen_port: u16,
    target_port: Arc<AtomicU16>,
    accept_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl SwitchableTcpCounterProxy {
    fn start(initial_target_port: u16) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let target_port = Arc::new(AtomicU16::new(initial_target_port));
        let accept_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let tp = Arc::clone(&target_port);
        let ac = Arc::clone(&accept_count);
        let st = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("anytls-tcp-counter-proxy".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !st.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut inbound, _)) => {
                            ac.fetch_add(1, Ordering::AcqRel);
                            let dst = tp.load(Ordering::Acquire);
                            let h = thread::spawn(move || {
                                let _ = inbound.set_nonblocking(false);
                                let Ok(mut outbound) =
                                    TcpStream::connect((Ipv4Addr::LOCALHOST, dst))
                                else {
                                    return;
                                };
                                let Ok(mut inbound_r) = inbound.try_clone() else { return };
                                let Ok(mut outbound_r) = outbound.try_clone() else { return };
                                let t1 = thread::spawn(move || {
                                    let _ = std::io::copy(&mut inbound_r, &mut outbound);
                                    let _ = outbound.shutdown(std::net::Shutdown::Write);
                                });
                                let _ = std::io::copy(&mut outbound_r, &mut inbound);
                                let _ = inbound.shutdown(std::net::Shutdown::Write);
                                let _ = t1.join();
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
            listen_port,
            target_port,
            accept_count,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for SwitchableTcpCounterProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.listen_port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn socks5_connect_target(socks_port: u16, host: &str, target_port: u16) -> std::io::Result<TcpStream> {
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

fn socks5_tcp_echo(socks_port: u16, host: &str, target_port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = socks5_connect_target(socks_port, host, target_port)?;
    s.write_all(payload)?;
    s.flush()?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out)?;
    Ok(out)
}

fn socks5_tcp_echo_retry(socks_port: u16, host: &str, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(6);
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
    sock.set_read_timeout(Some(Duration::from_millis(800)))?;
    sock.send_to(payload, (Ipv4Addr::LOCALHOST, udp_in_port))?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf)?;
    Ok(buf[..n].to_vec())
}

#[cfg(feature = "tun-tcp")]
fn udp_direct_echo_retry(udp_in_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match udp_direct_roundtrip_once(udp_in_port, payload) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("udp_direct_echo_retry failed: {err}"),
        }
    }
}

async fn tls_connect_loopback(
    port: u16,
    cfg: Arc<ClientConfig>,
    sni: &str,
) -> RustlsAsyncStream<rustls::ClientConnection> {
    let mut tcp = None;
    for _ in 0..40 {
        if let Ok(s) = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
            tcp = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let conn = rustls::ClientConnection::new(cfg, ServerName::try_from(sni.to_owned()).unwrap()).unwrap();
    let mut tls = RustlsAsyncStream::from_client(tcp.unwrap(), conn);
    tls.complete_client_handshake().await.unwrap();
    tls
}

fn tls_client_config_for_ca(
    ca_der: CertificateDer<'static>,
    alpn: &[&[u8]],
) -> Arc<ClientConfig> {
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
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap();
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

fn build_dns_a_query(id: u16, name: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.trim_end_matches('.').split('.') {
        pkt.push(u8::try_from(label.len()).unwrap());
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pkt
}

fn build_dns_a_reply(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    resp[8..12].fill(0);
    resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04]);
    resp.extend_from_slice(&ip.octets());
    resp
}

fn parse_dns_first_a(resp: &[u8]) -> Option<Ipv4Addr> {
    if resp.len() < 16 {
        return None;
    }
    let len = resp.len();
    Some(Ipv4Addr::new(resp[len - 4], resp[len - 3], resp[len - 2], resp[len - 1]))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end AnyTLS security transport matrix (none, TLS, mTLS, REALITY)"
)]
fn anytls_native_group1_security_transports() {
    let dir = TempDirGuard::new("g1");
    let echo = EchoTcpServer::start();
    let pki = build_test_pki(&["anytls.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let none_srv_port = free_v4_port();
    let none_socks_port = free_v4_port();
    let srv_none = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a-none", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": none_srv_port},
                "security": {"type": "none"},
                "settings": {"users": [{"password": "pw-none", "name": "n"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let cli_none = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": none_socks_port}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": none_srv_port},
                "security": {"type": "none"},
                "settings": {"password": "pw-none"}
            }],
            "route": {"final": "o"}
        })
        .to_string(),
        &dir.0,
    );
    assert_eq!(socks5_tcp_echo_retry(none_socks_port, "127.0.0.1", echo.port, b"anytls-none"), b"anytls-none");
    let _ = cli_none.shutdown();
    let _ = srv_none.shutdown();

    // 1b. TLS + rejectUnknownSni + mTLS required
    let tls_srv_port = free_v4_port();
    let socks_mtls_ok = free_v4_port();
    let socks_mtls_missing = free_v4_port();
    let socks_wrong_sni = free_v4_port();
    let srv_mtls = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a-mtls", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": tls_srv_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}],
                        "rejectUnknownSni": true,
                        "clientAuth": {"enabled": true, "required": true, "verify": true, "trust": {"caCerts": [pki.ca_pem]}}
                    }
                },
                "settings": {"users": [{"password": "pw-mtls", "name": "alice"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let cli_mtls = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "s-ok", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_mtls_ok}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-nocert", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_mtls_missing}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-badsni", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_wrong_sni}, "settings": {"versions": ["5"], "udpRelay": false}}
            ],
            "outbound": [
                {
                    "tag": "o-ok", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": tls_srv_port},
                    "security": {
                        "type": "tls",
                        "settings": {
                            "serverName": "anytls.test",
                            "trust": {"caCertFiles": ["ca.crt"]},
                            "trustAutoReload": false,
                            "clientCert": {"cert": pki.cli_cert_pem, "key": pki.cli_key_pem}
                        }
                    },
                    "settings": {"password": "pw-mtls"}
                },
                {
                    "tag": "o-nocert", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": tls_srv_port},
                    "security": {"type": "tls", "settings": {"serverName": "anytls.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": "pw-mtls"}
                },
                {
                    "tag": "o-badsni", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": tls_srv_port},
                    "security": {
                        "type": "tls",
                        "settings": {
                            "serverName": "wrong.test",
                            "trust": {"caCertFiles": ["ca.crt"]},
                            "trustAutoReload": false,
                            "clientCert": {"cert": pki.cli_cert_pem, "key": pki.cli_key_pem}
                        }
                    },
                    "settings": {"password": "pw-mtls"}
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["s-ok"]}, "action": {"type": "route", "outbound": "o-ok"}},
                    {"when": {"inbound": ["s-nocert"]}, "action": {"type": "route", "outbound": "o-nocert"}},
                    {"when": {"inbound": ["s-badsni"]}, "action": {"type": "route", "outbound": "o-badsni"}}
                ],
                "final": "o-ok"
            }
        })
        .to_string(),
        &dir.0,
    );
    assert_eq!(socks5_tcp_echo_retry(socks_mtls_ok, "127.0.0.1", echo.port, b"anytls-mtls-ok"), b"anytls-mtls-ok");
    assert!(socks5_tcp_echo(socks_mtls_missing, "127.0.0.1", echo.port, b"fail").is_err());
    assert!(socks5_tcp_echo(socks_wrong_sni, "127.0.0.1", echo.port, b"fail").is_err());
    let _ = cli_mtls.shutdown();
    let _ = srv_mtls.shutdown();

    // 1c. REALITY
    let (priv_b64, pub_b64, _) = generate_reality_keypair("reality.anytls.test", "1020304050607080");
    let reality_dest = RealityObservationTarget::start();
    let reality_srv_port = free_v4_port();
    let reality_socks_port = free_v4_port();
    let srv_reality = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a-real", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": reality_srv_port},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": format!("127.0.0.1:{}", reality_dest.port),
                        "serverNames": ["reality.anytls.test"],
                        "privateKey": priv_b64,
                        "shortIds": ["1020304050607080"]
                    }
                },
                "settings": {"users": [{"password": "pw-reality", "name": "rel"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let cli_reality = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": reality_socks_port}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "o", "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": reality_srv_port},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "reality.anytls.test",
                        "publicKey": pub_b64,
                        "shortId": "1020304050607080",
                        "fingerprint": "chrome"
                    }
                },
                "settings": {"password": "pw-reality"}
            }],
            "route": {"final": "o"}
        })
        .to_string(),
        &dir.0,
    );
    assert_eq!(socks5_tcp_echo_retry(reality_socks_port, "127.0.0.1", echo.port, b"anytls-reality"), b"anytls-reality");
    let _ = cli_reality.shutdown();
    let _ = srv_reality.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end AnyTLS TCP and UoT v2 dataplane integration test"
)]
fn anytls_native_group2_tcp_and_uot_dataplane() {
    let dir = TempDirGuard::new("g2");
    let echo = EchoTcpServer::start();
    let pki = build_test_pki(&["anytls.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let srv_port = free_v4_port();
    let socks_v2 = free_v4_port();
    let socks_v1 = free_v4_port();
    #[cfg(feature = "tun-tcp")]
    let udp1 = EchoUdpServer::start();
    #[cfg(feature = "tun-tcp")]
    let udp2 = EchoUdpServer::start();
    #[cfg(feature = "tun-tcp")]
    let (udp_v2_port, udp_v1_port) = (free_v4_udp_port(), free_v4_udp_port());
    #[cfg(not(feature = "tun-tcp"))]
    let (udp_v2_port, udp_v1_port) = (0u16, 0u16);
    #[cfg(feature = "tun-tcp")]
    let udp1_port = udp1.port;
    #[cfg(not(feature = "tun-tcp"))]
    let udp1_port = 9u16;

    let srv = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a-in", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-data", "name": "data"}], "udpRelay": true}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let mut inbounds = vec![
        json!({"tag": "s-v2", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_v2}, "settings": {"versions": ["5"], "udpRelay": false}}),
        json!({"tag": "s-v1", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_v1}, "settings": {"versions": ["5"], "udpRelay": false}}),
    ];
    let mut rules = vec![
        json!({"when": {"inbound": ["s-v2"]}, "action": {"type": "route", "outbound": "o-v2"}}),
        json!({"when": {"inbound": ["s-v1"]}, "action": {"type": "route", "outbound": "o-v1"}}),
    ];
    if cfg!(feature = "tun-tcp") {
        inbounds.push(json!({
            "tag": "u-v2", "protocol": "direct",
            "listen": {"address": "127.0.0.1", "port": udp_v2_port, "networks": ["udp"]},
            "settings": {"overrideAddress": "127.0.0.1", "overridePort": udp1_port, "udpTimeoutSecs": 5}
        }));
        inbounds.push(json!({
            "tag": "u-v1", "protocol": "direct",
            "listen": {"address": "127.0.0.1", "port": udp_v1_port, "networks": ["udp"]},
            "settings": {"overrideAddress": "127.0.0.1", "overridePort": udp1_port, "udpTimeoutSecs": 5}
        }));
        rules.push(json!({"when": {"inbound": ["u-v2"]}, "action": {"type": "route", "outbound": "o-v2"}}));
        rules.push(json!({"when": {"inbound": ["u-v1"]}, "action": {"type": "route", "outbound": "o-v1"}}));
    }
    let cli = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbounds,
            "outbound": [
                {
                    "tag": "o-v2", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "security": {"type": "tls", "settings": {"serverName": "anytls.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": "pw-data", "udpRelay": true, "udpEncoding": "sing-UoTv2"}
                },
                {
                    "tag": "o-v1", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "security": {"type": "tls", "settings": {"serverName": "anytls.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": "pw-data", "udpRelay": true, "udpEncoding": "sing-UoTv1"}
                }
            ],
            "route": {"rules": rules, "final": "o-v2"}
        })
        .to_string(),
        &dir.0,
    );

    // Concurrent multiplexed TCP streams + large 96 KiB chunked echo
    let handles: Vec<_> = (0..6)
        .map(|i| {
            let port = echo.port;
            thread::spawn(move || {
                let mut payload = vec![u8::try_from((i + 1) * 17).unwrap(); 96 * 1024];
                payload[..4].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
                let echoed = socks5_tcp_echo_retry(socks_v2, "127.0.0.1", port, &payload);
                assert_eq!(echoed, payload);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    #[cfg(feature = "tun-tcp")]
    {
        assert_eq!(udp_direct_echo_retry(udp_v2_port, b"uot-v2-connect-echo"), b"uot-v2-connect-echo");
        assert_eq!(udp_direct_echo_retry(udp_v1_port, b"uot-v1-echo"), b"uot-v1-echo");

        // Direct raw AnyTLS sing-UoTv2 isConnect=0 multi-destination wire check on the inbound
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ca_der = pki.ca_der.clone();
        rt.block_on(async move {
            let mut tls =
                tls_connect_loopback(srv_port, tls_client_config_for_ca(ca_der, &[]), "anytls.test")
                    .await;
            let auth = authentication(b"pw-data", &[0u8; 16]).unwrap();
            tls.write_all(&auth).await.unwrap();
            let scheme = PaddingScheme::default_scheme().unwrap();
            let settings = Settings::new("raw-uot-v2", &scheme).unwrap().encode().unwrap();
            tls.write_all(&encode_frame(Command::Settings, 0, &settings).unwrap()).await.unwrap();

            // UoT v2 non-connect (isConnect = 0) targeting uot-v2 magic domain
            let mut syn_body = TargetAddress::uot_v2().encode().unwrap();
            tls.write_all(&encode_frame(Command::Syn, 1, &syn_body).unwrap()).await.unwrap();
            let mut init = vec![0x00u8, 0x01, 127, 0, 0, 1];
            init.extend_from_slice(&0u16.to_be_bytes());
            // Frame 1 -> udp1.port
            init.extend_from_slice(&[0x00, 127, 0, 0, 1]);
            init.extend_from_slice(&udp1.port.to_be_bytes());
            init.extend_from_slice(&(7u16).to_be_bytes());
            init.extend_from_slice(b"multi-1");
            // Frame 2 -> udp2.port
            init.extend_from_slice(&[0x00, 127, 0, 0, 1]);
            init.extend_from_slice(&udp2.port.to_be_bytes());
            init.extend_from_slice(&(7u16).to_be_bytes());
            init.extend_from_slice(b"multi-2");
            syn_body.clear();
            tls.write_all(&encode_frame(Command::Psh, 1, &init).unwrap()).await.unwrap();
            tls.flush().await.unwrap();

            let mut hdr = [0u8; FRAME_HEADER_LEN];
            let mut psh_data = Vec::new();
            let dl = tokio::time::Instant::now() + Duration::from_secs(4);
            while psh_data.len() < 2 * (1 + 4 + 2 + 2 + 7) && tokio::time::Instant::now() < dl {
                tls.read_exact(&mut hdr).await.unwrap();
                let fh = FrameHeader::decode(&hdr).unwrap();
                let mut body = vec![0u8; usize::from(fh.data_len)];
                if !body.is_empty() {
                    tls.read_exact(&mut body).await.unwrap();
                }
                assert!(
                    fh.command != Command::SynAck || body.is_empty(),
                    "unexpected UoT v2 SynAck error: {}",
                    String::from_utf8_lossy(&body)
                );
                if fh.command == Command::Psh && fh.stream_id == 1 {
                    psh_data.extend_from_slice(&body);
                }
            }
            assert!(psh_data.windows(7).any(|w| w == b"multi-1"));
            assert!(psh_data.windows(7).any(|w| w == b"multi-2"));
        });
    }

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end AnyTLS padding scheme negotiation and malformed update rejection test"
)]
fn anytls_native_group3_padding_scheme_and_malformed_update() {
    let dir = TempDirGuard::new("g3");
    let echo = EchoTcpServer::start();
    let pki = build_test_pki(&["anytls.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let srv_port = free_v4_port();
    let socks_accept = free_v4_port();
    let socks_ignore = free_v4_port();

    let srv = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a-pad", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {
                    "users": [{"password": "pw-pad", "name": "pad"}],
                    "pushPaddingScheme": true,
                    "paddingScheme": ["stop=3", "0=32-32", "1=16-16", "2=16-16"]
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let cli = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "s-yes", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_accept}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-no", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_ignore}, "settings": {"versions": ["5"], "udpRelay": false}}
            ],
            "outbound": [
                {
                    "tag": "o-yes", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "security": {"type": "tls", "settings": {"serverName": "anytls.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": "pw-pad", "acceptServerPaddingUpdate": true}
                },
                {
                    "tag": "o-no", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "security": {"type": "tls", "settings": {"serverName": "anytls.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": "pw-pad", "acceptServerPaddingUpdate": false}
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["s-yes"]}, "action": {"type": "route", "outbound": "o-yes"}},
                    {"when": {"inbound": ["s-no"]}, "action": {"type": "route", "outbound": "o-no"}}
                ],
                "final": "o-yes"
            }
        })
        .to_string(),
        &dir.0,
    );
    assert_eq!(socks5_tcp_echo_retry(socks_accept, "127.0.0.1", echo.port, b"pad-accept"), b"pad-accept");
    assert_eq!(socks5_tcp_echo_retry(socks_ignore, "127.0.0.1", echo.port, b"pad-ignore"), b"pad-ignore");
    let _ = cli.shutdown();
    let _ = srv.shutdown();

    // Malformed & oversized UpdatePaddingScheme pushed by a rogue server fails client cleanly without panic.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        for bad_payload in [
            b"bad_scheme_line".to_vec(),
            b"stop=999\n0=30-30".to_vec(),
            b"stop=2\n0=30-30\n1=2000000-2000000".to_vec(),
            vec![b'0'; MAX_RAW_SCHEME_LEN],
        ] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mock_port = listener.local_addr().unwrap().port();
            let srv_task = tokio::spawn(async move {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut auth_buf = [0u8; 34];
                if stream.read_exact(&mut auth_buf).await.is_err() {
                    return;
                }
                let pad0 = usize::from(u16::from_be_bytes([auth_buf[32], auth_buf[33]]));
                if pad0 > 0 {
                    let mut p = vec![0u8; pad0];
                    if stream.read_exact(&mut p).await.is_err() {
                        return;
                    }
                }
                let mut hdr = [0u8; FRAME_HEADER_LEN];
                if stream.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let Ok(fh) = FrameHeader::decode(&hdr) else {
                    return;
                };
                let mut sb = vec![0u8; usize::from(fh.data_len)];
                if !sb.is_empty() && stream.read_exact(&mut sb).await.is_err() {
                    return;
                }
                let srv_settings = encode_frame(Command::ServerSettings, 0, &ServerSettings { version: 2 }.encode()).unwrap();
                if stream.write_all(&srv_settings).await.is_err() {
                    return;
                }
                let bad_frame = encode_frame(Command::UpdatePaddingScheme, 0, &bad_payload).unwrap();
                let _ = stream.write_all(&bad_frame).await;
                let _ = stream.flush().await;
                let mut drain = [0u8; 256];
                let _ = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut drain)).await;
            });

            let counters = Arc::new(RawCounters::default());
            let scheme = Arc::new(PaddingScheme::default_scheme().unwrap());
            let connector = Arc::new(move |_, _, _, _| {
                Box::pin(async move {
                    let tcp = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, mock_port))
                        .await
                        .unwrap();
                    Ok::<_, VlessRawFailure>(AnyTlsConnection::new(Box::new(tcp), None, None))
                }) as std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnyTlsConnection, VlessRawFailure>> + Send>>
            });
            let opts = AnyTlsClientOptions {
                scheme,
                accept_server_padding_update: true,
                client_metadata: Vec::new(),
                pool_enabled: false,
                idle_check_interval: Duration::from_secs(30),
                idle_timeout: Duration::from_secs(30),
                min_idle: 0,
                max_idle: None,
                ntp_clock: None,
            };
            let client = AnyTlsClient::new_with_options(connector, counters, b"pw", opts);
            let cancel = CancellationToken::new();
            let facts = Arc::new(RawSessionFacts::new());
            let opened = client
                .open(
                    TargetAddress::Ipv4 {
                        address: [127, 0, 0, 1],
                        port: 80,
                    },
                    Instant::now() + Duration::from_secs(2),
                    &cancel,
                    facts,
                    None,
                )
                .await;
            if let Ok(mut ready) = opened {
                let mut tmp = [0u8; 64];
                let res = tokio::time::timeout(Duration::from_secs(2), ready.reader.read(&mut tmp)).await;
                assert!(matches!(res, Ok(Ok(0) | Err(_))));
            }
            let _ = srv_task.await;
            client.shutdown().await;
        }
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end AnyTLS fallback routing, PROXY protocol, and auth discrimination test"
)]
fn anytls_native_group4_fallbacks_and_auth_discrimination() {
    let dir = TempDirGuard::new("g4");
    let pki = build_test_pki(&["fb.test"], None);
    let cap_app = CaptureTcpServer::start(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\napp");
    let cap_v1 = CaptureTcpServer::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv1");
    let cap_def = CaptureTcpServer::start(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ndef");
    let srv_port = free_v4_port();

    let srv = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a-fb", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["http/1.1"],
                        "certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]
                    }
                },
                "settings": {
                    "users": [
                        {"password": "real-fb-pw", "name": "alice"},
                        {"password": "disabled-fb-pw", "name": "dis", "enabled": false},
                        {"password": "expired-fb-pw", "name": "exp", "expiresAt": "2020-01-01T00:00:00Z"}
                    ],
                    "fallbacks": [
                        {"sni": "fb.test", "alpn": "http/1.1", "path": "/App", "dest": format!("127.0.0.1:{}", cap_app.port), "proxyProtocol": 2},
                        {"sni": "fb.test", "alpn": "http/1.1", "dest": format!("127.0.0.1:{}", cap_v1.port), "proxyProtocol": 1},
                        {"dest": format!("127.0.0.1:{}", cap_def.port)}
                    ]
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        async fn read_tls_best_effort(
            tls: &mut RustlsAsyncStream<rustls::ClientConnection>,
        ) -> Vec<u8> {
            let mut reply = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                match tls.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => reply.extend_from_slice(&tmp[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        break;
                    }
                    Err(e) => panic!("unexpected tls read err: {e}"),
                }
            }
            reply
        }

        let tls_cfg = tls_client_config_for_ca(pki.ca_der.clone(), &[b"http/1.1"]);

        // 4a. Fast-path 8B mismatch + HTTP path `/App` match + PROXY v2 lossless replay
        {
            let mut tls = tls_connect_loopback(srv_port, Arc::clone(&tls_cfg), "fb.test").await;
            let http_req = b"GET /App?foo=bar HTTP/1.1\r\nHost: fb.test\r\n\r\n";
            tls.write_all(http_req).await.unwrap();
            tls.flush().await.unwrap();
            let reply = read_tls_best_effort(&mut tls).await;
            assert!(String::from_utf8_lossy(&reply).ends_with("app"));
            let captured = cap_app.captured.lock().unwrap();
            assert_eq!(captured.len(), 1);
            assert!(captured[0].starts_with(b"\x0D\x0A\x0D\x0A\x00\x0D\x0AQUIT\x0A"));
            assert!(captured[0].windows(http_req.len()).any(|w| w == http_req));
        }

        // 4b. Path miss -> ALPN/SNI PROXY v1 fallback lossless replay
        {
            let mut tls = tls_connect_loopback(srv_port, Arc::clone(&tls_cfg), "fb.test").await;
            let http_req = b"GET /other HTTP/1.1\r\nHost: fb.test\r\n\r\n";
            tls.write_all(http_req).await.unwrap();
            tls.flush().await.unwrap();
            let reply = read_tls_best_effort(&mut tls).await;
            assert!(String::from_utf8_lossy(&reply).ends_with("v1"));
            let captured = cap_v1.captured.lock().unwrap();
            let txt = String::from_utf8_lossy(&captured[0]);
            assert!(txt.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "));
            assert!(txt.ends_with("GET /other HTTP/1.1\r\nHost: fb.test\r\n\r\n"));
        }

        // 4c. 8B bucket collision + 32B digest mismatch falls back to default (lossless 56B)
        {
            let def_cfg = tls_client_config_for_ca(pki.ca_der.clone(), &[]);
            let mut tls = tls_connect_loopback(srv_port, def_cfg, "fb.test").await;
            let real_digest = anytls_password_sha256("real-fb-pw");
            let mut forged = vec![0x5Au8; 56];
            forged[..8].copy_from_slice(&real_digest[..8]);
            tls.write_all(&forged).await.unwrap();
            tls.flush().await.unwrap();
            let reply = read_tls_best_effort(&mut tls).await;
            assert!(String::from_utf8_lossy(&reply).ends_with("def"));
            let captured = cap_def.captured.lock().unwrap();
            assert_eq!(captured.last().unwrap().as_slice(), forged.as_slice());
        }

        // 4d. Disabled & expired known credentials fail closed without forwarding to fallback
        let pre_def_bytes = cap_def.total_bytes.load(Ordering::Acquire);
        for bad_pw in [b"disabled-fb-pw".as_slice(), b"expired-fb-pw".as_slice()] {
            let mut tls = tls_connect_loopback(srv_port, Arc::clone(&tls_cfg), "fb.test").await;
            let auth = authentication(bad_pw, &[0u8; 8]).unwrap();
            tls.write_all(&auth).await.unwrap();
            tls.flush().await.unwrap();
            let mut buf = [0u8; 64];
            let res = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf)).await;
            assert!(matches!(res, Ok(Ok(0) | Err(_))));
        }
        assert_eq!(cap_def.total_bytes.load(Ordering::Acquire), pre_def_bytes);
        assert_eq!(cap_v1.captured.lock().unwrap().len(), 1);
    });

    let _ = srv.shutdown();
}

#[test]
fn anytls_native_group5_udp_relay_disabled() {
    let dir = TempDirGuard::new("g5");
    let echo = EchoTcpServer::start();
    let pki = build_test_pki(&["anytls.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let srv_port = free_v4_port();
    let socks_port = free_v4_port();

    let srv = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a-no-udp", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-noudp", "name": "u"}], "udpRelay": false}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    #[cfg(feature = "tun-tcp")]
    let udp_echo = EchoUdpServer::start();
    #[cfg(feature = "tun-tcp")]
    let udp_in_port = free_v4_udp_port();
    let mut g5_inbounds = vec![
        json!({"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_port}, "settings": {"versions": ["5"], "udpRelay": false}}),
    ];
    #[cfg(feature = "tun-tcp")]
    g5_inbounds.push(json!({
        "tag": "u-in", "protocol": "direct",
        "listen": {"address": "127.0.0.1", "port": udp_in_port, "networks": ["udp"]},
        "settings": {"overrideAddress": "127.0.0.1", "overridePort": udp_echo.port, "udpTimeoutSecs": 5}
    }));

    let cli = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": g5_inbounds,
            "outbound": [{
                "tag": "o", "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"serverName": "anytls.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                "settings": {"password": "pw-noudp", "udpRelay": false}
            }],
            "route": {"final": "o"}
        })
        .to_string(),
        &dir.0,
    );

    assert_eq!(socks5_tcp_echo_retry(socks_port, "127.0.0.1", echo.port, b"tcp-still-works"), b"tcp-still-works");

    #[cfg(feature = "tun-tcp")]
    {
        assert!(udp_direct_roundtrip_once(udp_in_port, b"blocked").is_err());
        assert_eq!(udp_echo.hits.load(Ordering::Acquire), 0);
    }

    // Inbound pre-route rejection of UoT magic domains (never dialed via TCP route)
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut tls = tls_connect_loopback(
            srv_port,
            tls_client_config_for_ca(pki.ca_der.clone(), &[]),
            "anytls.test",
        )
        .await;
        let auth = authentication(b"pw-noudp", &[0u8; 8]).unwrap();
        tls.write_all(&auth).await.unwrap();
        let scheme = PaddingScheme::default_scheme().unwrap();
        let settings = Settings::new("u", &scheme).unwrap().encode().unwrap();
        tls.write_all(&encode_frame(Command::Settings, 0, &settings).unwrap()).await.unwrap();

        for (sid, domain) in [(1u32, UOT_V2_MAGIC_DOMAIN), (2u32, UOT_V1_MAGIC_DOMAIN)] {
            let syn = TargetAddress::domain(domain, 0).unwrap().encode().unwrap();
            tls.write_all(&encode_frame(Command::Syn, sid, &syn).unwrap()).await.unwrap();
        }
        tls.flush().await.unwrap();

        let mut hdr = [0u8; FRAME_HEADER_LEN];
        let mut fins = BTreeMap::new();
        let mut acks = BTreeMap::new();
        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while fins.len() < 2 && tokio::time::Instant::now() < dl {
            tls.read_exact(&mut hdr).await.unwrap();
            let fh = FrameHeader::decode(&hdr).unwrap();
            let mut body = vec![0u8; usize::from(fh.data_len)];
            if !body.is_empty() {
                tls.read_exact(&mut body).await.unwrap();
            }
            if fh.command == Command::SynAck {
                acks.insert(fh.stream_id, String::from_utf8_lossy(&body).into_owned());
            } else if fh.command == Command::Fin {
                fins.insert(fh.stream_id, true);
            }
        }
        assert!(acks.get(&1).is_some_and(|m| m.contains("UDP relay disabled")));
        assert!(acks.get(&2).is_some_and(|m| m.contains("UDP relay disabled")));
    });

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
fn anytls_native_group6_max_streams_per_connection() {
    let dir = TempDirGuard::new("g6");
    let pki = build_test_pki(&["anytls.test"], None);
    let echo = EchoTcpServer::start();
    let srv_port = free_v4_port();

    let srv = start_core(
        &json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "limits": {"maxStreamsPerConnection": 1}
            },
            "inbound": [{
                "tag": "a-lim", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-lim", "name": "lim"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut tls = tls_connect_loopback(
                srv_port,
                tls_client_config_for_ca(pki.ca_der.clone(), &[]),
                "anytls.test",
            )
            .await;
            let auth = authentication(b"pw-lim", &[0u8; 8]).unwrap();
            tls.write_all(&auth).await.unwrap();
            let scheme = PaddingScheme::default_scheme().unwrap();
            let settings = Settings::new("lim-test", &scheme).unwrap().encode().unwrap();
            tls.write_all(&encode_frame(Command::Settings, 0, &settings).unwrap()).await.unwrap();

            let syn1 = TargetAddress::Ipv4 { address: [127, 0, 0, 1], port: echo.port }.encode().unwrap();
            tls.write_all(&encode_frame(Command::Syn, 1, &syn1).unwrap()).await.unwrap();
            tls.flush().await.unwrap();

            // Wait for stream 1 SynAck before opening stream 2 so active_streams == 1 deterministically
            let mut hdr = [0u8; FRAME_HEADER_LEN];
            loop {
                tls.read_exact(&mut hdr).await.unwrap();
                let fh = FrameHeader::decode(&hdr).unwrap();
                let mut body = vec![0u8; usize::from(fh.data_len)];
                if !body.is_empty() {
                    tls.read_exact(&mut body).await.unwrap();
                }
                if fh.command == Command::SynAck && fh.stream_id == 1 {
                    assert!(body.is_empty(), "stream 1 SynAck unexpected err");
                    break;
                }
            }

            // Open excess stream 2 while stream 1 stays open
            let syn2 = TargetAddress::Ipv4 { address: [127, 0, 0, 1], port: echo.port }.encode().unwrap();
            tls.write_all(&encode_frame(Command::Syn, 2, &syn2).unwrap()).await.unwrap();
            tls.flush().await.unwrap();

            let mut saw_syn2_err = false;
            let mut saw_syn2_fin = false;
            let dl = tokio::time::Instant::now() + Duration::from_secs(3);
            while (!saw_syn2_err || !saw_syn2_fin) && tokio::time::Instant::now() < dl {
                tls.read_exact(&mut hdr).await.unwrap();
                let fh = FrameHeader::decode(&hdr).unwrap();
                let mut body = vec![0u8; usize::from(fh.data_len)];
                if !body.is_empty() {
                    tls.read_exact(&mut body).await.unwrap();
                }
                if fh.stream_id == 2 && fh.command == Command::SynAck {
                    assert!(String::from_utf8_lossy(&body).contains("stream limit exceeded"));
                    saw_syn2_err = true;
                } else if fh.stream_id == 2 && fh.command == Command::Fin {
                    saw_syn2_fin = true;
                }
            }
            assert!(saw_syn2_err && saw_syn2_fin);

            // Stream 1 still echoes normally after stream 2 single-stream Fin
            tls.write_all(&encode_frame(Command::Psh, 1, b"stream1-alive").unwrap()).await.unwrap();
            tls.flush().await.unwrap();
            let mut recv1 = Vec::new();
            while recv1.len() < 13 {
                tls.read_exact(&mut hdr).await.unwrap();
                let fh = FrameHeader::decode(&hdr).unwrap();
                let mut body = vec![0u8; usize::from(fh.data_len)];
                if !body.is_empty() {
                    tls.read_exact(&mut body).await.unwrap();
                }
                if fh.stream_id == 1 && fh.command == Command::Psh {
                    recv1.extend_from_slice(&body);
                }
            }
            assert_eq!(recv1, b"stream1-alive");
        })
        .await
        .expect("group6 timed out");
    });

    let _ = srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end AnyTLS session pool reuse, cert notAfter eviction, and generation eviction test"
)]
fn anytls_native_group7_session_pool_and_eviction() {
    let dir = TempDirGuard::new("g7");
    let echo = EchoTcpServer::start();
    let long_pki = build_test_pki(&["pool.test"], None);
    std::fs::write(dir.0.join("ca_long.crt"), &long_pki.ca_pem).unwrap();

    let srv_a_port = free_v4_port();
    let secondary_srv_port = free_v4_port();
    let proxy = SwitchableTcpCounterProxy::start(secondary_srv_port);
    let socks_nopool = free_v4_port();
    let socks_pool = free_v4_port();

    let srv_b = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a2", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": secondary_srv_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": long_pki.srv_cert_pem, "key": long_pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-pool", "name": "p"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );

    // 7a. sessionPool.enabled: false -> each request dials a new connection
    let cli_nopool = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s-no", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_nopool}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "o-no", "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": proxy.listen_port},
                "security": {"type": "tls", "settings": {"serverName": "pool.test", "trust": {"caCertFiles": ["ca_long.crt"]}, "trustAutoReload": false}},
                "settings": {"password": "pw-pool", "sessionPool": {"enabled": false}}
            }],
            "route": {"final": "o-no"}
        })
        .to_string(),
        &dir.0,
    );
    for _ in 0..3 {
        assert_eq!(socks5_tcp_echo_retry(socks_nopool, "127.0.0.1", echo.port, b"no-pool"), b"no-pool");
    }
    assert!(proxy.accept_count.load(Ordering::Acquire) >= 3);
    let _ = cli_nopool.shutdown();

    // 7b. sessionPool reuse + short-lived cert notAfter eviction across Server A -> Server B
    let short_pki = build_test_pki(&["pool.test"], Some(6));
    std::fs::write(dir.0.join("ca_short.crt"), &short_pki.ca_pem).unwrap();
    let srv_a = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a1", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": srv_a_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": short_pki.srv_cert_pem, "key": short_pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-pool", "name": "p"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    proxy.target_port.store(srv_a_port, Ordering::Release);
    proxy.accept_count.store(0, Ordering::Release);
    let cli_pool = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s-pool", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_pool}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "o-pool", "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": proxy.listen_port},
                "security": {"type": "tls", "settings": {
                    "serverName": "pool.test",
                    "trust": {"caCertFiles": ["ca_short.crt", "ca_long.crt"]},
                    "trustAutoReload": false
                }},
                "settings": {
                    "password": "pw-pool",
                    "sessionPool": {"enabled": true, "checkIntervalSecs": 1, "idleTimeoutSecs": 60, "minIdleSessions": 0, "maxIdleSessions": 1}
                }
            }],
            "route": {"final": "o-pool"}
        })
        .to_string(),
        &dir.0,
    );
    let echo_and_retire = |payload: &[u8]| -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let attempt = (|| -> std::io::Result<Vec<u8>> {
                let mut s = socks5_connect_target(socks_pool, "127.0.0.1", echo.port)?;
                s.write_all(payload)?;
                s.flush()?;
                let mut out = vec![0u8; payload.len()];
                s.read_exact(&mut out)?;
                let _ = s.shutdown(std::net::Shutdown::Write);
                let mut eof = [0u8; 1];
                while let Ok(n) = s.read(&mut eof) {
                    if n == 0 {
                        break;
                    }
                }
                Ok(out)
            })();
            match attempt {
                Ok(out) => {
                    // Let Core's async SOCKS worker finish stream_closed() and return the session to idle.
                    thread::sleep(Duration::from_millis(120));
                    return out;
                }
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                Err(e) => panic!("socks5 echo_and_retire failed: {e}"),
            }
        }
    };
    assert_eq!(echo_and_retire(b"pool-1"), b"pool-1");
    let base_accepts = proxy.accept_count.load(Ordering::Acquire);
    assert_eq!(base_accepts, 1);

    // Switch proxy destination to Server B and verify immediate request reuses pooled Server A session
    proxy.target_port.store(secondary_srv_port, Ordering::Release);
    assert_eq!(echo_and_retire(b"pool-2"), b"pool-2");
    assert_eq!(proxy.accept_count.load(Ordering::Acquire), 1);

    // Wait past Server A's 6-second leaf notAfter -> pooled session MUST evict and dial Server B
    thread::sleep(Duration::from_millis(6600));
    assert_eq!(echo_and_retire(b"pool-3"), b"pool-3");
    assert!(proxy.accept_count.load(Ordering::Acquire) >= 2);
    let _ = cli_pool.shutdown();
    let _ = srv_a.shutdown();
    let _ = srv_b.shutdown();

    // 7c. Direct unit verification of maxIdleSessions=1 and tlsAuthGen/clientCertGen eviction
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let tls_gen = Arc::new(AtomicU64::new(1));
        let cli_gen = Arc::new(AtomicU64::new(1));
        let dial_seq = Arc::new(AtomicUsize::new(0));
        let tls_gen_c = Arc::clone(&tls_gen);
        let cli_gen_c = Arc::clone(&cli_gen);
        let dial_seq_c = Arc::clone(&dial_seq);

        let connector = Arc::new(move |_, _, _, _| {
            let tg = tls_gen_c.load(Ordering::Acquire);
            let cg = cli_gen_c.load(Ordering::Acquire);
            let tgc = Arc::clone(&tls_gen_c);
            let cgc = Arc::clone(&cli_gen_c);
            dial_seq_c.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                let (c_io, mut s_io) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut auth = [0u8; 34];
                    if s_io.read_exact(&mut auth).await.is_err() {
                        return;
                    }
                    let pad0 = usize::from(u16::from_be_bytes([auth[32], auth[33]]));
                    if pad0 > 0 {
                        let mut pad = vec![0u8; pad0];
                        if s_io.read_exact(&mut pad).await.is_err() {
                            return;
                        }
                    }
                    let mut hdr = [0u8; FRAME_HEADER_LEN];
                    while s_io.read_exact(&mut hdr).await.is_ok() {
                        let Ok(fh) = FrameHeader::decode(&hdr) else { break };
                        let mut body = vec![0u8; usize::from(fh.data_len)];
                        if !body.is_empty() && s_io.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        if fh.command == Command::Settings {
                            let ss = encode_frame(Command::ServerSettings, 0, &ServerSettings { version: 2 }.encode()).unwrap();
                            let _ = s_io.write_all(&ss).await;
                        } else if fh.command == Command::Syn {
                            let ack = encode_frame(Command::SynAck, fh.stream_id, &[]).unwrap();
                            let _ = s_io.write_all(&ack).await;
                        } else if fh.command == Command::Fin {
                            let fin = encode_frame(Command::Fin, fh.stream_id, &[]).unwrap();
                            let _ = s_io.write_all(&fin).await;
                        }
                    }
                });
                Ok::<_, VlessRawFailure>(
                    AnyTlsConnection::new(Box::new(c_io), None, None).with_tls_meta(
                        Some((tgc, tg)),
                        Some((cgc, cg)),
                        None,
                    ),
                )
            }) as std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnyTlsConnection, VlessRawFailure>> + Send>>
        });

        let counters = Arc::new(RawCounters::default());
        let opts = AnyTlsClientOptions {
            scheme: Arc::new(PaddingScheme::default_scheme().unwrap()),
            accept_server_padding_update: true,
            client_metadata: Vec::new(),
            pool_enabled: true,
            idle_check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
            min_idle: 0,
            max_idle: Some(1),
            ntp_clock: None,
        };
        let client = AnyTlsClient::new_with_options(connector, counters, b"pw", opts);
        let cancel = CancellationToken::new();

        let s1 = client
            .open(
                TargetAddress::Ipv4 { address: [127, 0, 0, 1], port: 80 },
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
            .unwrap();
        drop(s1);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(dial_seq.load(Ordering::Acquire), 1);
        #[cfg(feature = "tun-tcp")]
        assert!(client.observer().snapshot(0).unwrap().sessions.len() <= 1);

        // Reuse while gens match
        let s2 = client
            .open(
                TargetAddress::Ipv4 { address: [127, 0, 0, 1], port: 80 },
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
            .unwrap();
        drop(s2);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(dial_seq.load(Ordering::Acquire), 1);

        // Pump tls_auth_gen -> stale pooled session evicted & redials cleanly
        tls_gen.store(2, Ordering::Release);
        let s3 = client
            .open(
                TargetAddress::Ipv4 { address: [127, 0, 0, 1], port: 80 },
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
            .unwrap();
        drop(s3);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(dial_seq.load(Ordering::Acquire), 2);

        // Pump client_cert_gen -> stale pooled session evicted & redials cleanly
        cli_gen.store(2, Ordering::Release);
        let s4 = client
            .open(
                TargetAddress::Ipv4 { address: [127, 0, 0, 1], port: 80 },
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
            .unwrap();
        drop(s4);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(dial_seq.load(Ordering::Acquire), 3);
        client.shutdown().await;
    });
}

#[test]
fn anytls_native_group8_redaction_and_inbound_user() {
    let dir = TempDirGuard::new("g8");
    let pki = build_test_pki(&["user.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let echo_alice = EchoTcpServer::start_with_prefix(b"ALICE:");
    let echo_anon = EchoTcpServer::start_with_prefix(b"ANON:");
    let srv_port = free_v4_port();
    let api_port = free_v4_port();
    let socks_alice = free_v4_port();
    let socks_anon = free_v4_port();
    let secret = "group8-api-secret";
    let pw_alice = "super-secret-alice-99";
    let pw_anon = "super-secret-anon-88";

    let srv = start_core(
        &json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {"enabled": true, "secret": secret, "protocols": ["weneedHttp"], "listen": {"address": "127.0.0.1", "port": api_port}},
                "stats": {"enabled": true, "inbound": true, "outbound": true, "users": true, "connections": true}
            },
            "inbound": [{
                "tag": "a-usr", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": pw_alice, "name": "alice"}, {"password": pw_anon}]}
            }],
            "outbound": [
                {"tag": "d-alice", "protocol": "direct"},
                {"tag": "d-anon", "protocol": "direct"}
            ],
            "route": {
                "rules": [{
                    "when": {"all": [{"inboundProtocol": ["anytls"]}, {"inboundUser": ["alice"]}]},
                    "action": {"type": "route", "outbound": "d-alice", "overridePort": echo_alice.port}
                }],
                "final": "d-anon"
            }
        })
        .to_string(),
        &dir.0,
    );
    let cli = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "s-alice", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_alice}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-anon", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_anon}, "settings": {"versions": ["5"], "udpRelay": false}}
            ],
            "outbound": [
                {
                    "tag": "o-alice", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "security": {"type": "tls", "settings": {"serverName": "user.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": pw_alice}
                },
                {
                    "tag": "o-anon", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "security": {"type": "tls", "settings": {"serverName": "user.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": pw_anon}
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["s-alice"]}, "action": {"type": "route", "outbound": "o-alice"}},
                    {"when": {"inbound": ["s-anon"]}, "action": {"type": "route", "outbound": "o-anon"}}
                ],
                "final": "o-alice"
            }
        })
        .to_string(),
        &dir.0,
    );

    // Open echo through alice -> overridePort routes to echo_alice
    let mut s_a = socks5_connect_target(socks_alice, "127.0.0.1", echo_anon.port).unwrap();
    s_a.write_all(b"hi").unwrap();
    let mut out_a = [0u8; 8];
    s_a.read_exact(&mut out_a).unwrap();
    assert_eq!(&out_a, b"ALICE:hi");

    // Open echo through unnamed user -> MUST NOT match `inboundUser: ["alice"]`
    let mut s_u = socks5_connect_target(socks_anon, "127.0.0.1", echo_anon.port).unwrap();
    s_u.write_all(b"lo").unwrap();
    let mut out_u = [0u8; 7];
    s_u.read_exact(&mut out_u).unwrap();
    assert_eq!(&out_u, b"ANON:lo");

    // Verify credential redaction across /inbounds, /inbounds/{tag}/users, /connections, and /stats
    let (_, inb_body) = http_api_request(api_port, "GET", "/api/v1/inbounds", secret, None);
    let (st_users, users_body) =
        http_api_request(api_port, "GET", "/api/v1/inbounds/a-usr/users", secret, None);
    assert_eq!(st_users, 200);
    let (_, conn_body) = http_api_request(api_port, "GET", "/api/v1/connections", secret, None);
    let (_, stat_body) = http_api_request(api_port, "GET", "/api/v1/stats", secret, None);
    for text in [&inb_body, &users_body, &conn_body, &stat_body] {
        assert!(!text.contains(pw_alice), "plaintext password leaked in {text}");
        assert!(!text.contains(pw_anon), "plaintext password leaked in {text}");
    }
    let id_alice = anytls_account_id(pw_alice);
    let id_anon = anytls_account_id(pw_anon);
    assert!(inb_body.contains("\"protocol\":\"anytls\""));
    assert!(users_body.contains(&*id_alice) && users_body.contains(&*id_anon));
    assert!(conn_body.contains(&*id_alice));
    assert!(stat_body.contains(&*id_alice));

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end AnyTLS live API user CRUD, kick, and expiry test"
)]
fn anytls_native_group9_live_api_crud_kick_expiry() {
    let dir = TempDirGuard::new("g9");
    let pki = build_test_pki(&["api.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let echo = EchoTcpServer::start();
    let srv_port = free_v4_port();
    let api_listen_port = free_v4_port();
    let socks_port = free_v4_port();
    let secret = "group9-api-secret";

    let srv = start_core(
        &json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {"enabled": true, "secret": secret, "protocols": ["weneedHttp"], "listen": {"address": "127.0.0.1", "port": api_listen_port}}
            },
            "inbound": [{
                "tag": "anytls-in", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "seed-pw", "name": "seed"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let api_port = srv.api_listener_addrs()[0].port();

    let (st_inb, body_inb) = http_api_request(api_port, "GET", "/api/v1/inbounds", secret, None);
    assert_eq!(st_inb, 200);
    assert!(body_inb.contains("\"protocol\":\"anytls\""));
    assert!(!body_inb.contains("seed-pw"));

    let seed_id = anytls_account_id("seed-pw");
    let (st_cred, body_cred) = http_api_request(
        api_port,
        "GET",
        &format!("/api/v1/inbounds/anytls-in/users/{seed_id}/credential"),
        secret,
        None,
    );
    assert_eq!(st_cred, 200);
    assert!(body_cred.contains("\"password\":\"seed-pw\""));
    assert!(!body_cred.contains("\"uuid\""));

    // Duplicate password rejected
    let (st_dup, _) = http_api_request(
        api_port,
        "POST",
        "/api/v1/inbounds/anytls-in/users",
        secret,
        Some(r#"{"password":"seed-pw","name":"dup"}"#),
    );
    assert!(st_dup == 400 || st_dup == 409);

    // Live add bob & carol
    let (st_add_bob, _) = http_api_request(
        api_port,
        "POST",
        "/api/v1/inbounds/anytls-in/users",
        secret,
        Some(r#"{"password":"live-bob-pw","name":"bob"}"#),
    );
    assert!(st_add_bob == 200 || st_add_bob == 201);
    let (st_add_carol, _) = http_api_request(
        api_port,
        "POST",
        "/api/v1/inbounds/anytls-in/users",
        secret,
        Some(r#"{"password":"live-carol-pw","name":"carol"}"#),
    );
    assert!(st_add_carol == 200 || st_add_carol == 201);
    let bob_id = anytls_account_id("live-bob-pw");
    let carol_id = anytls_account_id("live-carol-pw");

    let cli = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "s-bob", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_port}, "settings": {"versions": ["5"], "udpRelay": false}},
            ],
            "outbound": [{
                "tag": "o-bob", "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"serverName": "api.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                "settings": {"password": "live-bob-pw", "sessionPool": {"enabled": false}}
            }],
            "route": {"final": "o-bob"}
        })
        .to_string(),
        &dir.0,
    );

    // Hold open active stream for bob, kick -> stream immediately tears down, then bob reconnects
    let mut bob_stream = socks5_connect_target(socks_port, "127.0.0.1", echo.port).unwrap();
    bob_stream.write_all(b"live").unwrap();
    let mut bbuf = [0u8; 4];
    bob_stream.read_exact(&mut bbuf).unwrap();
    assert_eq!(&bbuf, b"live");

    let (st_kick, body_kick) = http_api_request(
        api_port,
        "POST",
        &format!("/api/v1/inbounds/anytls-in/users/{bob_id}/kick"),
        secret,
        Some("{}"),
    );
    assert_eq!(st_kick, 200);
    assert!(!body_kick.contains("\"kickedSessions\":0"));
    assert!(matches!(bob_stream.read(&mut bbuf), Ok(0) | Err(_)));
    assert_eq!(socks5_tcp_echo_retry(socks_port, "127.0.0.1", echo.port, b"after-kick"), b"after-kick");

    // Disable bob via PATCH -> tears down active stream & fail-closes new auth
    let mut bob_stream2 = socks5_connect_target(socks_port, "127.0.0.1", echo.port).unwrap();
    bob_stream2.write_all(b"pre-dis").unwrap();
    let mut dbuf = [0u8; 7];
    bob_stream2.read_exact(&mut dbuf).unwrap();
    let (st_dis, _) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/inbounds/anytls-in/users/{bob_id}"),
        secret,
        Some(r#"{"enabled":false}"#),
    );
    assert_eq!(st_dis, 200);
    assert!(matches!(bob_stream2.read(&mut dbuf), Ok(0) | Err(_)));
    assert!(socks5_tcp_echo(socks_port, "127.0.0.1", echo.port, b"fail").is_err());

    // Delete seed, then patch carol expiresAt to past timestamp -> tears down and deletes
    let (st_del, _) = http_api_request(
        api_port,
        "DELETE",
        &format!("/api/v1/inbounds/anytls-in/users/{seed_id}"),
        secret,
        Some("{}"),
    );
    assert_eq!(st_del, 200);
    let (st_exp, _) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/inbounds/anytls-in/users/{carol_id}"),
        secret,
        Some(r#"{"expiresAt":"2020-01-01T00:00:00Z"}"#),
    );
    assert_eq!(st_exp, 200);

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end AnyTLS linkage across sniRouter, vlessReverse, loadBalance, and DNS/FakeIP"
)]
fn anytls_native_group10_full_core_linkage() {
    let dir = TempDirGuard::new("g10");
    let echo = EchoTcpServer::start();
    let pki = build_test_pki(&["tls.sni.test"], None);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let (priv_b64, pub_b64, _) = generate_reality_keypair("reality.sni.test", "1020304050607080");
    let reality_dest = RealityObservationTarget::start();

    // 10a. sniRouter -> listenerless AnyTLS (TLS + REALITY)
    let sni_port = free_v4_port();
    let socks_tls = free_v4_port();
    let socks_real = free_v4_port();
    let srv_sni = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "sni-front", "protocol": "sniRouter",
                    "listen": {"address": "127.0.0.1", "port": sni_port},
                    "settings": {
                        "rules": [
                            {"sni": ["tls.sni.test"], "inbound": "any-tls"},
                            {"sni": ["reality.sni.test"], "inbound": "any-real"}
                        ]
                    }
                },
                {
                    "tag": "any-tls", "protocol": "anytls",
                    "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                    "settings": {"users": [{"password": "pw-sni-tls"}]}
                },
                {
                    "tag": "any-real", "protocol": "anytls",
                    "security": {
                        "type": "reality",
                        "settings": {
                            "dest": format!("127.0.0.1:{}", reality_dest.port),
                            "serverNames": ["reality.sni.test"],
                            "privateKey": priv_b64,
                            "shortIds": ["1020304050607080"]
                        }
                    },
                    "settings": {"users": [{"password": "pw-sni-real"}]}
                }
            ],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let cli_sni = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "st", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_tls}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "sr", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_real}, "settings": {"versions": ["5"], "udpRelay": false}}
            ],
            "outbound": [
                {
                    "tag": "ot", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": sni_port},
                    "security": {"type": "tls", "settings": {"serverName": "tls.sni.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": "pw-sni-tls"}
                },
                {
                    "tag": "or", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": sni_port},
                    "security": {
                        "type": "reality",
                        "settings": {
                            "serverName": "reality.sni.test",
                            "publicKey": pub_b64,
                            "shortId": "1020304050607080",
                            "fingerprint": "chrome"
                        }
                    },
                    "settings": {"password": "pw-sni-real"}
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["st"]}, "action": {"type": "route", "outbound": "ot"}},
                    {"when": {"inbound": ["sr"]}, "action": {"type": "route", "outbound": "or"}}
                ],
                "final": "ot"
            }
        })
        .to_string(),
        &dir.0,
    );
    assert_eq!(socks5_tcp_echo_retry(socks_tls, "127.0.0.1", echo.port, b"sni-tls"), b"sni-tls");
    assert_eq!(socks5_tcp_echo_retry(socks_real, "127.0.0.1", echo.port, b"sni-real"), b"sni-real");
    let _ = cli_sni.shutdown();
    let _ = srv_sni.shutdown();

    // 10b. vlessReverse.detour -> anytls-in + inboundProtocol:["anytls"] + inboundUser:["d"] routing
    let rev_vless_port = free_v4_port();
    let rev_entry_port = free_v4_tcp_udp_port();
    let rev_socks_port = free_v4_port();
    let rev_uuid = "6dec0654-6382-4dfd-a88c-99a21af56925";
    let portal = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "portal-vless", "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": rev_vless_port},
                    "settings": {"udpRelay": true, "users": [{"uuid": rev_uuid, "name": "rev"}]}
                },
                {
                    "tag": "portal-entry", "protocol": "direct",
                    "listen": {"address": "127.0.0.1", "port": rev_entry_port},
                    "settings": {"overrideAddress": "127.0.0.1", "overridePort": 443}
                }
            ],
            "outbound": [{
                "tag": "rev-out", "protocol": "vlessReverse",
                "settings": {"inbound": "portal-vless", "users": [rev_uuid], "maxWorkers": 4, "maxDrainingWorkers": 2, "drainTimeoutSecs": 2}
            }],
            "route": {"final": "rev-out"}
        })
        .to_string(),
        &dir.0,
    );
    let bridge = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "rev-in", "protocol": "vlessReverse", "detour": "anytls-detour",
                    "settings": {"outbound": "to-portal", "minWorkers": 1, "maxWorkers": 2, "maxDrainingWorkers": 1, "drainTimeoutSecs": 1, "reconnectIntervalSecs": 1}
                },
                {
                    "tag": "anytls-detour", "protocol": "anytls",
                    "settings": {"users": [{"password": "rev-anytls-secret", "name": "d"}]}
                }
            ],
            "outbound": [
                {"tag": "to-portal", "protocol": "vless", "server": {"address": "127.0.0.1", "port": rev_vless_port}, "settings": {"uuid": rev_uuid}},
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [
                    {"when": {"all": [{"inboundProtocol": ["anytls"]}, {"inboundUser": ["d"]}]}, "action": {"type": "route", "outbound": "direct"}},
                    {"when": {"network": ["tcp", "udp"]}, "action": {"type": "reject"}}
                ],
                "final": "direct"
            }
        })
        .to_string(),
        &dir.0,
    );
    let cli_rev = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "cli-socks", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": rev_socks_port}, "settings": {"versions": ["5"], "udpRelay": false}}
            ],
            "outbound": [
                {"tag": "anytls-out", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": rev_entry_port}, "security": {"type": "none"}, "settings": {"password": "rev-anytls-secret"}}
            ],
            "route": {"final": "anytls-out"}
        })
        .to_string(),
        &dir.0,
    );
    assert_eq!(socks5_tcp_echo_retry(rev_socks_port, "127.0.0.1", echo.port, b"rev-detour"), b"rev-detour");
    let _ = cli_rev.shutdown();
    let _ = bridge.shutdown();
    let _ = portal.shutdown();

    // 10c. loadBalance stickySessions (hashKey: inboundUser) over two anytls outbounds
    let lb_echo1 = EchoTcpServer::start();
    let lb_echo2 = EchoTcpServer::start();
    let lb_srv1_port = free_v4_port();
    let lb_srv2_port = free_v4_port();
    let lb_mid_port = free_v4_port();
    let lb_socks_port = free_v4_port();
    let srv_lb1 = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "lb-in1", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": lb_srv1_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-lb1"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"rules": [{"when": {"network": ["tcp"]}, "action": {"type": "route", "outbound": "d", "overridePort": lb_echo1.port}}], "final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let srv_lb2 = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "lb-in2", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": lb_srv2_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-lb2"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"rules": [{"when": {"network": ["tcp"]}, "action": {"type": "route", "outbound": "d", "overridePort": lb_echo2.port}}], "final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let mid_lb = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "mid-anytls", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": lb_mid_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-mid", "name": "alice"}]}
            }],
            "outbound": [
                {
                    "tag": "a1", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": lb_srv1_port},
                    "security": {"type": "tls", "settings": {"serverName": "tls.sni.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": "pw-lb1"}
                },
                {
                    "tag": "a2", "protocol": "anytls",
                    "server": {"address": "127.0.0.1", "port": lb_srv2_port},
                    "security": {"type": "tls", "settings": {"serverName": "tls.sni.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                    "settings": {"password": "pw-lb2"}
                },
                {
                    "tag": "lb", "group": "loadBalance",
                    "settings": {"members": ["a1", "a2"], "strategy": "stickySessions", "hashKey": "inboundUser"}
                }
            ],
            "route": {"final": "lb"}
        })
        .to_string(),
        &dir.0,
    );
    let cli_lb = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s-lb", "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": lb_socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "to-mid", "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": lb_mid_port},
                "security": {"type": "tls", "settings": {"serverName": "tls.sni.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                "settings": {"password": "pw-mid"}
            }],
            "route": {"final": "to-mid"}
        })
        .to_string(),
        &dir.0,
    );
    for _ in 0..4 {
        assert_eq!(socks5_tcp_echo_retry(lb_socks_port, "127.0.0.1", echo.port, b"lb-ok"), b"lb-ok");
    }
    let h1 = lb_echo1.hits.load(Ordering::Acquire);
    let h2 = lb_echo2.hits.load(Ordering::Acquire);
    assert_eq!(h1 + h2, 4);
    assert!(h1 == 4 || h2 == 4, "stickySessions split unexpectedly: h1={h1}, h2={h2}");
    let _ = cli_lb.shutdown();
    let _ = mid_lb.shutdown();
    let _ = srv_lb1.shutdown();
    let _ = srv_lb2.shutdown();

    // 10d. DNS + AnyTLS linkage (Option A: FakeIP + server-side DNS resolution + DNS UDP/TCP wire relay)
    let mock_dns_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mock_dns_udp_port = mock_dns_udp.local_addr().unwrap().port();
    mock_dns_udp.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let mock_dns_tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mock_dns_tcp_port = mock_dns_tcp.local_addr().unwrap().port();
    mock_dns_tcp.set_nonblocking(true).unwrap();
    let dns_stop = Arc::new(AtomicBool::new(false));
    let dns_stop_u = Arc::clone(&dns_stop);
    let dns_u_thread = thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !dns_stop_u.load(Ordering::Acquire) {
            if let Ok((n, peer)) = mock_dns_udp.recv_from(&mut buf)
                && n >= 12
            {
                let resp = build_dns_a_reply(&buf[..n], Ipv4Addr::LOCALHOST);
                let _ = mock_dns_udp.send_to(&resp, peer);
            }
        }
    });
    let dns_stop_t = Arc::clone(&dns_stop);
    let dns_tcp_thread = thread::spawn(move || {
        while !dns_stop_t.load(Ordering::Acquire) {
            if let Ok((mut s, _)) = mock_dns_tcp.accept() {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut lb = [0u8; 2];
                if s.read_exact(&mut lb).is_ok() {
                    let ql = usize::from(u16::from_be_bytes(lb));
                    let mut q = vec![0u8; ql];
                    if s.read_exact(&mut q).is_ok() {
                        let resp = build_dns_a_reply(&q, Ipv4Addr::new(127, 0, 0, 77));
                        let _ = s.write_all(&u16::try_from(resp.len()).unwrap().to_be_bytes());
                        let _ = s.write_all(&resp);
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(8));
            }
        }
    });

    let dns_srv_port = free_v4_port();
    let dns_socks_port = free_v4_port();
    let dns_in_port = free_v4_tcp_udp_port();
    #[cfg(feature = "tun-tcp")]
    let dns_udp_relay_port = free_v4_udp_port();
    let srv_dns = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "a-dns", "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": dns_srv_port},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "pw-dns"}], "udpRelay": true}
            }],
            "dns": {
                "resolvers": [{"tag": "srv-udp", "type": "udp", "server": {"address": "127.0.0.1", "port": mock_dns_udp_port}}],
                "final": "srv-udp"
            },
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
        &dir.0,
    );
    let mut cli_dns_inbounds = vec![
        json!({"tag": "dns-in", "protocol": "dns", "listen": {"address": "127.0.0.1", "port": dns_in_port}}),
        json!({"tag": "s-dns", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": dns_socks_port}, "settings": {"versions": ["5"], "udpRelay": false}}),
    ];
    #[cfg(feature = "tun-tcp")]
    cli_dns_inbounds.push(json!({
        "tag": "dns-udp-in", "protocol": "direct",
        "listen": {"address": "127.0.0.1", "port": dns_udp_relay_port, "networks": ["udp"]},
        "settings": {"overrideAddress": "127.0.0.1", "overridePort": mock_dns_udp_port, "udpTimeoutSecs": 5}
    }));
    let cli_dns = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": cli_dns_inbounds,
            "dns": {
                "resolvers": [
                    {"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/16"}},
                    {"tag": "hosts", "type": "hosts", "settings": {"entries": {"fallback.local": ["127.0.0.1"]}}}
                ],
                "rules": [{"when": {"domainSuffix": ["fake"]}, "action": {"type": "route", "resolver": "fake"}}],
                "final": "hosts"
            },
            "outbound": [{
                "tag": "o-dns", "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": dns_srv_port},
                "security": {"type": "tls", "settings": {"serverName": "tls.sni.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                "settings": {"password": "pw-dns", "udpRelay": true}
            }],
            "route": {"final": "o-dns"}
        })
        .to_string(),
        &dir.0,
    );

    // Query Client's protocol:dns inbound -> FakeIP -> Client SOCKS5 dials FakeIP -> AnyTLS -> Server DNS resolves `app.fake`
    let udp_q_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp_q_sock.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let dns_q = build_dns_a_query(0x1234, "app.fake");
    let mut fake_ip = None;
    for _ in 0..10 {
        udp_q_sock.send_to(&dns_q, (Ipv4Addr::LOCALHOST, dns_in_port)).unwrap();
        let mut rbuf = [0u8; 512];
        if let Ok((n, _)) = udp_q_sock.recv_from(&mut rbuf)
            && let Some(ip) = parse_dns_first_a(&rbuf[..n])
        {
            fake_ip = Some(ip);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let fake_ip = fake_ip.unwrap();
    assert_eq!(fake_ip.octets()[0..2], [198, 18]);
    assert_eq!(socks5_tcp_echo_retry(dns_socks_port, &fake_ip.to_string(), echo.port, b"dns-fakeip"), b"dns-fakeip");

    // Relay raw DNS TCP query through AnyTLS
    let tcp_q = build_dns_a_query(0x5678, "wire.example");
    let mut framed_q = u16::try_from(tcp_q.len()).unwrap().to_be_bytes().to_vec();
    framed_q.extend_from_slice(&tcp_q);
    let mut dns_tcp_conn = socks5_connect_target(dns_socks_port, "127.0.0.1", mock_dns_tcp_port).unwrap();
    dns_tcp_conn.write_all(&framed_q).unwrap();
    let mut rl = [0u8; 2];
    dns_tcp_conn.read_exact(&mut rl).unwrap();
    let mut rbody = vec![0u8; usize::from(u16::from_be_bytes(rl))];
    dns_tcp_conn.read_exact(&mut rbody).unwrap();
    assert_eq!(parse_dns_first_a(&rbody), Some(Ipv4Addr::new(127, 0, 0, 77)));

    // Relay raw DNS UDP query over sing-UoTv2 through AnyTLS
    #[cfg(feature = "tun-tcp")]
    {
        let uresp = udp_direct_echo_retry(dns_udp_relay_port, &build_dns_a_query(0x9999, "udp.example"));
        assert_eq!(parse_dns_first_a(&uresp), Some(Ipv4Addr::LOCALHOST));
    }

    dns_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, mock_dns_tcp_port));
    let _ = dns_u_thread.join();
    let _ = dns_tcp_thread.join();
    let _ = cli_dns.shutdown();
    let _ = srv_dns.shutdown();
}
