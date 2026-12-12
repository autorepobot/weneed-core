#![cfg(all(
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-grpc"
))]

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use weneed_config_adapter::{
    load_core_config_json_at, trojan_account_id, trojan_password_sha224_hex,
    trojan_vision_sync_marker,
};
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};
use weneed_vision_core::{FrameEncoder, VisionCommand};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_c218_vision_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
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

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap()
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
    ca_der: CertificateDer<'static>,
    srv_cert_pem: String,
    srv_key_pem: String,
    srv_cert_der: CertificateDer<'static>,
    srv_key_der: Vec<u8>,
}

fn build_test_pki(sans: &[&str]) -> TestPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der = issuer.der().clone();

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params = CertificateParams::new(
        sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
    .unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let srv_cert_der = leaf.der().clone();
    let srv_key_der = srv_key.serialize_der();
    TestPki {
        ca_der,
        srv_cert_pem: encode_pem("CERTIFICATE", srv_cert_der.as_ref()),
        srv_key_pem: encode_pem("PRIVATE KEY", &srv_key_der),
        srv_cert_der,
        srv_key_der,
    }
}

fn generate_reality_keypair(sni: &str, short_id_hex: &str) -> (String, String) {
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
    (priv_b64, pub_b64)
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
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap();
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
        Self::start_inner(b"")
    }

    fn start_server_first(banner: &'static [u8]) -> Self {
        Self::start_inner(banner)
    }

    fn start_inner(banner: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("c218-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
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
                                if !banner.is_empty() && stream.write_all(banner).is_err() {
                                    return;
                                }
                                let _ = stream.flush();
                                let mut buf = [0u8; 16384];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = stream.flush();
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

struct InnerTlsEchoServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl InnerTlsEchoServer {
    fn start(pki: &TestPki) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.srv_cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.srv_key_der.clone())),
            )
            .unwrap();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls_cfg = Arc::new(server_cfg);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("c218-inner-tls-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let cfg = Arc::clone(&tls_cfg);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                                let Ok(conn) = ServerConnection::new(cfg) else {
                                    return;
                                };
                                let mut tls = StreamOwned::new(conn, stream);
                                let mut buf = [0u8; 16384];
                                while let Ok(n) = tls.read(&mut buf) {
                                    if n == 0 || tls.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = tls.flush();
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

impl Drop for InnerTlsEchoServer {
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
    fn start(pki: &TestPki) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.srv_cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.srv_key_der.clone())),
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
            .name("c218-reality-obs".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let cfg = Arc::clone(&tls_cfg);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                                if let Ok(conn) = ServerConnection::new(cfg) {
                                    let mut tls = StreamOwned::new(conn, stream);
                                    let mut tmp = [0u8; 512];
                                    let _ = tls.read(&mut tmp);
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

struct EchoUdpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoUdpServer {
    fn start(prefix: &'static [u8]) -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("c218-udp-echo".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; 65_535];
                while !stop_flag.load(Ordering::Acquire) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let mut rsp = Vec::with_capacity(prefix.len() + n);
                            rsp.extend_from_slice(prefix);
                            rsp.extend_from_slice(&buf[..n]);
                            let _ = sock.send_to(&rsp, peer);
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

impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(s) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            let _ = s.send_to(b"stop", (Ipv4Addr::LOCALHOST, self.port));
        }
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

struct CaptureTcpServer {
    port: u16,
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl CaptureTcpServer {
    fn start(min_capture: usize, reply: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stop_flag = Arc::clone(&stop);
        let cap_flag = Arc::clone(&captured);
        let join = thread::Builder::new()
            .name("c218-fb-capture".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let cap = Arc::clone(&cap_flag);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                                let mut buf = Vec::new();
                                let mut tmp = [0u8; 2048];
                                loop {
                                    match stream.read(&mut tmp) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            buf.extend_from_slice(&tmp[..n]);
                                            if buf.len() >= min_capture {
                                                let _ = stream.write_all(reply);
                                                let _ = stream.flush();
                                                break;
                                            }
                                        }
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

struct TlsRecordWireTap {
    listen_port: u16,
    c2s_app_records: Arc<Mutex<Vec<Vec<usize>>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl TlsRecordWireTap {
    fn start(backend_port: u16) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let listen_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let c2s_app_records = Arc::new(Mutex::new(Vec::new()));
        let stop_flag = Arc::clone(&stop);
        let rec_flag = Arc::clone(&c2s_app_records);
        let join = thread::Builder::new()
            .name("c218-tls-tap".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut cli, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let rec = Arc::clone(&rec_flag);
                            let h = thread::spawn(move || {
                                let Ok(mut srv) =
                                    TcpStream::connect((Ipv4Addr::LOCALHOST, backend_port))
                                else {
                                    return;
                                };
                                let _ = cli.set_nonblocking(false);
                                let _ = srv.set_nonblocking(false);
                                let _ = cli.set_read_timeout(Some(Duration::from_secs(5)));
                                let _ = srv.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut cli_r = cli.try_clone().unwrap();
                                let mut srv_w = srv.try_clone().unwrap();
                                let s2c = thread::spawn(move || {
                                    let mut buf = [0u8; 16384];
                                    while let Ok(n) = srv.read(&mut buf) {
                                        if n == 0 || cli.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                        let _ = cli.flush();
                                    }
                                    let _ = cli.shutdown(Shutdown::Both);
                                });
                                let mut pending = Vec::new();
                                let mut app_lens = Vec::new();
                                let mut buf = [0u8; 16384];
                                while let Ok(n) = cli_r.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    pending.extend_from_slice(&buf[..n]);
                                    while pending.len() >= 5 {
                                        let rtype = pending[0];
                                        let rlen = usize::from(u16::from_be_bytes([
                                            pending[3], pending[4],
                                        ]));
                                        if pending.len() < 5 + rlen {
                                            break;
                                        }
                                        if rtype == 23 {
                                            app_lens.push(rlen);
                                        }
                                        pending.drain(..5 + rlen);
                                    }
                                    if srv_w.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = srv_w.flush();
                                }
                                let _ = srv_w.shutdown(Shutdown::Both);
                                rec.lock().unwrap().push(app_lens);
                                let _ = s2c.join();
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
            c2s_app_records,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for TlsRecordWireTap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.listen_port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn socks5_connect_target(socks_port: u16, host: &str, target_port: u16) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    stream.set_read_timeout(Some(Duration::from_secs(6)))?;
    stream.set_write_timeout(Some(Duration::from_secs(6)))?;
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut method_rsp = [0u8; 2];
    stream.read_exact(&mut method_rsp)?;
    if method_rsp != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unexpected socks5 method reply",
        ));
    }
    let mut req = Vec::with_capacity(10 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(Ipv4Addr { .. }) = host.parse::<Ipv4Addr>() {
        let ip: Ipv4Addr = host.parse().unwrap();
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else {
        req.push(0x03);
        req.push(u8::try_from(host.len()).unwrap());
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req)?;
    stream.flush()?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("socks5 connect failed code={}", hdr[1]),
        ));
    }
    let rem = match hdr[3] {
        0x01 => 6,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l)?;
            usize::from(l[0]) + 2
        }
        0x04 => 18,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid atyp",
            ));
        }
    };
    let mut discard = vec![0u8; rem];
    stream.read_exact(&mut discard)?;
    Ok(stream)
}

fn socks5_connect_retry(socks_port: u16, host: &str, target_port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match socks5_connect_target(socks_port, host, target_port) {
            Ok(s) => return s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(40)),
            Err(e) => panic!("socks5_connect_retry failed: {e}"),
        }
    }
}

fn socks5_tcp_echo(socks_port: u16, host: &str, target_port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = socks5_connect_target(socks_port, host, target_port)?;
    stream.write_all(payload)?;
    stream.flush()?;
    let mut out = vec![0u8; payload.len()];
    stream.read_exact(&mut out)?;
    Ok(out)
}

fn socks5_tcp_echo_retry(socks_port: u16, host: &str, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match socks5_tcp_echo(socks_port, host, target_port, payload) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(40)),
            Err(e) => panic!("socks5_tcp_echo_retry failed: {e}"),
        }
    }
}

fn tls_client_cfg(
    ca_der: CertificateDer<'static>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| (*a).to_vec()).collect();
    Arc::new(cfg)
}

fn raw_tls_connect(
    port: u16,
    cfg: Arc<ClientConfig>,
    sni: &str,
) -> StreamOwned<ClientConnection, TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(6);
    let tcp = loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("raw_tls_connect tcp failed: {e}"),
        }
    };
    tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
    let conn = ClientConnection::new(cfg, ServerName::try_from(sni.to_owned()).unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).unwrap();
    }
    tls
}

fn encode_trojan_addr_header(password: &str, cmd: u8, host: &str, port: u16) -> Vec<u8> {
    let hash = trojan_password_sha224_hex(password);
    let mut out = Vec::with_capacity(72 + host.len());
    out.extend_from_slice(&hash);
    out.extend_from_slice(b"\r\n");
    out.push(cmd);
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(0x03);
        out.push(u8::try_from(host.len()).unwrap());
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out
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
    (status, String::from_utf8_lossy(&raw[split + 4..]).into_owned())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying Trojan Vision client-first, server-first coalescing, REALITY, and inner TLS 1.3 direct bypass"
)]
fn trojan_vision_tcp_client_first_server_first_coalescing_and_inner_tls_bypass() {
    let dir = TempDirGuard::new("t1");
    let pki = build_test_pki(&["trojan.test", "inner.trojan.test", "real.trojan.test"]);
    let ca_path = dir.0.join("ca.crt");
    std::fs::write(
        &ca_path,
        encode_pem("CERTIFICATE", pki.ca_der.as_ref()),
    )
    .unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let ca_j = json_str(ca_path.to_str().unwrap());

    let trj_tls_port = free_v4_port();
    let tap = TlsRecordWireTap::start(trj_tls_port);
    let socks_tls_port = free_v4_port();

    let (real_priv, real_pub) = generate_reality_keypair("real.trojan.test", "0102030405060708");
    let reality_obs = RealityObservationTarget::start(&pki);
    let trj_real_port = free_v4_port();
    let socks_real_port = free_v4_port();

    let pw = "trojan-vision-pw-001";
    let pw_j = json_str(pw);

    let srv_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{
                    "tag": "trj-tls",
                    "protocol": "trojan",
                    "listen": {{"address": "127.0.0.1", "port": {trj_tls_port}}},
                    "transport": {{"type": "tcp"}},
                    "security": {{
                        "type": "tls",
                        "settings": {{
                            "maxVersion": "1.3",
                            "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]
                        }}
                    }},
                    "settings": {{
                        "users": [{{"password": {pw_j}, "name": "alice", "flow": "vision"}}]
                    }}
                }},
                {{
                    "tag": "trj-real",
                    "protocol": "trojan",
                    "listen": {{"address": "127.0.0.1", "port": {trj_real_port}}},
                    "transport": {{"type": "tcp"}},
                    "security": {{
                        "type": "reality",
                        "settings": {{
                            "dest": "127.0.0.1:{obs}",
                            "serverNames": ["real.trojan.test"],
                            "privateKey": "{real_priv}",
                            "shortIds": ["0102030405060708"]
                        }}
                    }},
                    "settings": {{
                        "users": [{{"password": {pw_j}, "name": "alice", "flow": "vision"}}]
                    }}
                }}
            ],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#,
        obs = reality_obs.port,
    );
    let srv = start_core(&srv_cfg, &dir.0);

    let cli_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{
                    "tag": "s-tls",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {socks_tls_port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }},
                {{
                    "tag": "s-real",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {socks_real_port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}
            ],
            "outbound": [
                {{
                    "tag": "out-tls",
                    "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {tap_port}}},
                    "transport": {{"type": "tcp"}},
                    "security": {{
                        "type": "tls",
                        "settings": {{
                            "serverName": "trojan.test",
                            "trust": {{"caCertFiles": [{ca_j}]}}
                        }}
                    }},
                    "settings": {{
                        "password": {pw_j},
                        "flow": "vision",
                        "visionPadding": {{"longThresholdBytes": 100, "longMinBytes": 1050, "longMaxBytes": 1150, "shortMaxBytes": 128}}
                    }}
                }},
                {{
                    "tag": "out-real",
                    "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {trj_real_port}}},
                    "transport": {{"type": "tcp"}},
                    "security": {{
                        "type": "reality",
                        "settings": {{
                            "serverName": "real.trojan.test",
                            "publicKey": "{real_pub}",
                            "shortId": "0102030405060708",
                            "fingerprint": "chrome"
                        }}
                    }},
                    "settings": {{"password": {pw_j}, "flow": "vision"}}
                }}
            ],
            "route": {{
                "rules": [
                    {{"when": {{"inbound": ["s-tls"]}}, "action": {{"type": "route", "outbound": "out-tls"}}}},
                    {{"when": {{"inbound": ["s-real"]}}, "action": {{"type": "route", "outbound": "out-real"}}}}
                ],
                "final": "out-tls"
            }}
        }}"#,
        tap_port = tap.listen_port,
    );
    let cli = start_core(&cli_cfg, &dir.0);

    let echo = EchoTcpServer::start();
    let sfirst = EchoTcpServer::start_server_first(b"BANNER-FIRST\n");
    let inner_tls = InnerTlsEchoServer::start(&pki);

    // 1a. Client-first over TLS 1.3 + wire coalescing verification
    let echoed = socks5_tcp_echo_retry(socks_tls_port, "127.0.0.1", echo.port, b"vision-client-first");
    assert_eq!(echoed, b"vision-client-first");

    // 1b. Server-first (empty initial write coalescing [header || initial padded block])
    let mut sf_stream = socks5_connect_retry(socks_tls_port, "127.0.0.1", sfirst.port);
    let mut banner = [0u8; 13];
    sf_stream.read_exact(&mut banner).unwrap();
    assert_eq!(&banner, b"BANNER-FIRST\n");
    sf_stream.write_all(b"after-banner").unwrap();
    sf_stream.flush().unwrap();
    let mut after = [0u8; 12];
    sf_stream.read_exact(&mut after).unwrap();
    assert_eq!(&after, b"after-banner");
    drop(sf_stream);

    // Verify coalescing on client-first, server-first, and inner TLS 1.3 ClientHello connections.
    let deadline = Instant::now() + Duration::from_secs(3);
    while tap.c2s_app_records.lock().unwrap().len() < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let recorded = tap.c2s_app_records.lock().unwrap().clone();
    assert!(
        recorded.len() >= 2,
        "expected at least 2 tapped connections, got {recorded:?}"
    );
    // An un-coalesced Trojan 127.0.0.1 header is 68B + 17B TLS1.3 AEAD overhead = 85B.
    // Coalescing [Trojan header || first Vision block] makes record[1] strictly > 100B even for short/empty initial payload.
    for (idx, lens) in recorded.iter().enumerate() {
        assert!(
            lens.len() >= 2 && lens[0] < 200 && lens[1] > 100,
            "connection {idx} did not coalesce Trojan Vision header+frame into single TLS record: {lens:?}"
        );
    }

    // 1c. Client-first over REALITY
    let echoed_real =
        socks5_tcp_echo_retry(socks_real_port, "127.0.0.1", echo.port, b"vision-reality-tcp");
    assert_eq!(echoed_real, b"vision-reality-tcp");

    // 1d. Inner TLS 1.3 -> triggers Vision Direct (0x02) over BOTH outer TLS 1.3 and outer REALITY.
    // The inner TLS 1.3 ClientHello over `tap` also triggers long padding [1050, 1150], proving long-padded coalescing!
    let inner_cfg = tls_client_cfg(pki.ca_der.clone(), &[&rustls::version::TLS13], &[b"http/1.1"]);
    for (label, socks_p) in [
        ("outer-tls13", socks_tls_port),
        ("outer-reality", socks_real_port),
    ] {
        let tcp = socks5_connect_retry(socks_p, "127.0.0.1", inner_tls.port);
        let conn = ClientConnection::new(
            Arc::clone(&inner_cfg),
            ServerName::try_from("inner.trojan.test".to_owned()).unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let payload1: Vec<u8> = (0..18_000usize)
            .map(|i| u8::try_from((i.wrapping_mul(37) ^ 0x1B) & 0xFF).unwrap())
            .collect();
        tls.write_all(&payload1).unwrap();
        tls.flush().unwrap();
        let mut got1 = vec![0u8; payload1.len()];
        tls.read_exact(&mut got1).unwrap();
        assert_eq!(got1, payload1, "inner TLS roundtrip 1 failed over {label}");

        let payload2 = b"post-direct-bypass-tls13-second-flight";
        tls.write_all(payload2).unwrap();
        tls.flush().unwrap();
        let mut got2 = [0u8; 38];
        tls.read_exact(&mut got2).unwrap();
        assert_eq!(&got2, payload2, "inner TLS roundtrip 2 failed over {label}");
    }
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while tap.c2s_app_records.lock().unwrap().len() < 3 && Instant::now() < deadline2 {
        thread::sleep(Duration::from_millis(20));
    }
    let recorded_all = tap.c2s_app_records.lock().unwrap().clone();
    assert!(
        recorded_all[2].len() >= 2 && recorded_all[2][0] < 200 && recorded_all[2][1] >= 1050,
        "inner TLS ClientHello connection did not coalesce long-padded Vision block >= 1050B: {:?}",
        recorded_all[2]
    );
    assert!(inner_tls.hits.load(Ordering::Acquire) >= 2);

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

fn trojan_udp_open(port: u16, password: &str, init_port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(mut s) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
            s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
            let hdr = encode_trojan_addr_header(password, 0x03, "127.0.0.1", init_port);
            if s.write_all(&hdr).is_ok() && s.flush().is_ok() {
                return s;
            }
        }
        assert!(Instant::now() < deadline, "trojan_udp_open timed out");
        thread::sleep(Duration::from_millis(30));
    }
}

fn trojan_udp_roundtrip(
    stream: &mut TcpStream,
    target_port: u16,
    payload: &[u8],
) -> (u16, Vec<u8>) {
    let mut pkt = Vec::with_capacity(11 + payload.len());
    pkt.extend_from_slice(&[0x01, 127, 0, 0, 1]);
    pkt.extend_from_slice(&target_port.to_be_bytes());
    pkt.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    pkt.extend_from_slice(b"\r\n");
    pkt.extend_from_slice(payload);
    stream.write_all(&pkt).unwrap();
    stream.flush().unwrap();

    let mut hdr = [0u8; 1];
    stream.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr[0], 0x01, "expected IPv4 ATYP in Trojan UDP reply");
    let mut ip_port_len_crlf = [0u8; 10];
    stream.read_exact(&mut ip_port_len_crlf).unwrap();
    let src_port = u16::from_be_bytes([ip_port_len_crlf[4], ip_port_len_crlf[5]]);
    let plen = usize::from(u16::from_be_bytes([ip_port_len_crlf[6], ip_port_len_crlf[7]]));
    assert_eq!(&ip_port_len_crlf[8..10], b"\r\n");
    let mut body = vec![0u8; plen];
    stream.read_exact(&mut body).unwrap();
    (src_port, body)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test covering Trojan Vision standalone XUDP and shared xudpMux Full-Cone UDP sessions"
)]
fn trojan_vision_xudp_standalone_and_xudp_mux_full_cone() {
    let dir = TempDirGuard::new("t2");
    let pki = build_test_pki(&["trojan.test"]);
    let ca_path = dir.0.join("ca.crt");
    std::fs::write(&ca_path, encode_pem("CERTIFICATE", pki.ca_der.as_ref())).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let ca_j = json_str(ca_path.to_str().unwrap());

    let trj_port = free_v4_port();
    let l_standalone = free_v4_port();
    let l_mux = free_v4_port();
    let pw = "trojan-vision-xudp-pw";
    let pw_j = json_str(pw);
    let local_pw = "local-plain-udp-feeder";

    let srv_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "trj-in",
                "protocol": "trojan",
                "listen": {{"address": "127.0.0.1", "port": {trj_port}}},
                "security": {{
                    "type": "tls",
                    "settings": {{
                        "maxVersion": "1.3",
                        "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]
                    }}
                }},
                "settings": {{"users": [{{"password": {pw_j}, "name": "u", "flow": "vision"}}]}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );
    let srv = start_core(&srv_cfg, &dir.0);

    let cli_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{"tag": "in-solo", "protocol": "trojan", "listen": {{"address": "127.0.0.1", "port": {l_standalone}}}, "security": {{"type": "none"}}, "settings": {{"users": [{{"password": "{local_pw}"}}]}}}},
                {{"tag": "in-mux", "protocol": "trojan", "listen": {{"address": "127.0.0.1", "port": {l_mux}}}, "security": {{"type": "none"}}, "settings": {{"users": [{{"password": "{local_pw}"}}]}}}}
            ],
            "outbound": [
                {{
                    "tag": "out-solo",
                    "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {trj_port}}},
                    "security": {{"type": "tls", "settings": {{"serverName": "trojan.test", "trust": {{"caCertFiles": [{ca_j}]}}}}}},
                    "settings": {{"password": {pw_j}, "flow": "vision"}}
                }},
                {{
                    "tag": "out-mux",
                    "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {trj_port}}},
                    "security": {{"type": "tls", "settings": {{"serverName": "trojan.test", "trust": {{"caCertFiles": [{ca_j}]}}}}}},
                    "settings": {{
                        "password": {pw_j},
                        "flow": "vision",
                        "xudpMux": {{"enabled": true, "maxConnections": 1, "maxSessionsPerConnection": 8}}
                    }}
                }}
            ],
            "route": {{
                "rules": [
                    {{"when": {{"inbound": ["in-solo"]}}, "action": {{"type": "route", "outbound": "out-solo"}}}},
                    {{"when": {{"inbound": ["in-mux"]}}, "action": {{"type": "route", "outbound": "out-mux"}}}}
                ],
                "final": "out-solo"
            }}
        }}"#
    );
    let cli = start_core(&cli_cfg, &dir.0);

    let echo_u1 = EchoUdpServer::start(b"U1:");
    let echo_u2 = EchoUdpServer::start(b"U2:");
    let big_udp: Vec<u8> = (0..2_400usize)
        .map(|i| u8::try_from((i.wrapping_mul(53) ^ 0xA3) & 0xFF).unwrap())
        .collect();

    // 2a. Standalone XUDP (xudpMux disabled): ONE client UDP session talks to two distinct targets (Full-Cone)
    let mut solo_s = trojan_udp_open(l_standalone, local_pw, echo_u1.port);
    let (sp1, r1) = trojan_udp_roundtrip(&mut solo_s, echo_u1.port, b"alpha");
    assert_eq!(sp1, echo_u1.port);
    assert_eq!(r1, b"U1:alpha");
    let (sp2, r2) = trojan_udp_roundtrip(&mut solo_s, echo_u2.port, b"beta");
    assert_eq!(sp2, echo_u2.port);
    assert_eq!(r2, b"U2:beta");
    let (sp3, r3) = trojan_udp_roundtrip(&mut solo_s, echo_u1.port, &big_udp);
    assert_eq!(sp3, echo_u1.port);
    assert_eq!(r3, [b"U1:", big_udp.as_slice()].concat());
    drop(solo_s);

    // 2b. Shared xudpMux pool (maxConnections: 1): two independent Full-Cone UDP sessions multiplex on one carrier
    let mut mux_a = trojan_udp_open(l_mux, local_pw, echo_u1.port);
    let mut mux_b = trojan_udp_open(l_mux, local_pw, echo_u2.port);
    let (sa1, ra1) = trojan_udp_roundtrip(&mut mux_a, echo_u1.port, b"mux-a-1");
    assert_eq!(sa1, echo_u1.port);
    assert_eq!(ra1, b"U1:mux-a-1");
    let (sb1, rb1) = trojan_udp_roundtrip(&mut mux_b, echo_u2.port, b"mux-b-1");
    assert_eq!(sb1, echo_u2.port);
    assert_eq!(rb1, b"U2:mux-b-1");
    let (sa2, ra2) = trojan_udp_roundtrip(&mut mux_a, echo_u2.port, &big_udp);
    assert_eq!(sa2, echo_u2.port);
    assert_eq!(ra2, [b"U2:", big_udp.as_slice()].concat());
    drop(mux_a);
    drop(mux_b);

    assert!(echo_u1.hits.load(Ordering::Acquire) >= 3);
    assert!(echo_u2.hits.load(Ordering::Acquire) >= 3);

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying Trojan Vision mixed accounts, pre-dial gates, fallbacks, and live user patching"
)]
fn trojan_vision_mixed_accounts_predial_gates_fallbacks_and_live_patch() {
    let dir = TempDirGuard::new("t3");
    let pki = build_test_pki(&["trojan.test"]);
    let ca_path = dir.0.join("ca.crt");
    std::fs::write(&ca_path, encode_pem("CERTIFICATE", pki.ca_der.as_ref())).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let ca_j = json_str(ca_path.to_str().unwrap());

    let trj_port = free_v4_port();
    let api_port = free_v4_port();
    let s_vis_socks = free_v4_port();
    let s_pln_socks = free_v4_port();

    let pw_vis = "mixed-vision-user-pw";
    let pw_vis2 = "mixed-vision-user-pw-rotated";
    let pw_pln = "mixed-plain-user-pw";
    let api_secret = "c218-test-api-secret";

    let fb_srv = CaptureTcpServer::start(20, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nFB");
    let guarded_tcp = EchoTcpServer::start();
    let plain_tcp = EchoTcpServer::start();
    let guarded_udp = EchoUdpServer::start(b"G:");

    let srv_cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "api": {{
                    "enabled": true,
                    "secret": "{api_secret}",
                    "protocols": ["weneedHttp"],
                    "listen": {{"address": "127.0.0.1", "port": {api_port}}}
                }}
            }},
            "inbound": [{{
                "tag": "trj-in",
                "protocol": "trojan",
                "listen": {{"address": "127.0.0.1", "port": {trj_port}}},
                "security": {{
                    "type": "tls",
                    "settings": {{
                        "minVersion": "1.2",
                        "maxVersion": "1.3",
                        "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]
                    }}
                }},
                "settings": {{
                    "users": [
                        {{"password": "{pw_vis}", "name": "vis", "flow": "vision"}},
                        {{"password": "{pw_pln}", "name": "pln", "flow": ""}}
                    ],
                    "fallbacks": [{{"dest": "127.0.0.1:{fb_port}"}}]
                }}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#,
        fb_port = fb_srv.port,
    );
    let srv = start_core(&srv_cfg, &dir.0);

    let cli_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{"tag": "s-vis", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_vis_socks}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}},
                {{"tag": "s-pln", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {s_pln_socks}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}
            ],
            "outbound": [
                {{
                    "tag": "out-vis",
                    "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {trj_port}}},
                    "security": {{"type": "tls", "settings": {{"serverName": "trojan.test", "trust": {{"caCertFiles": [{ca_j}]}}}}}},
                    "settings": {{"password": "{pw_vis}", "flow": "vision"}}
                }},
                {{
                    "tag": "out-pln",
                    "protocol": "trojan",
                    "server": {{"address": "127.0.0.1", "port": {trj_port}}},
                    "security": {{"type": "tls", "settings": {{"serverName": "trojan.test", "minVersion": "1.2", "maxVersion": "1.2", "trust": {{"caCertFiles": [{ca_j}]}}}}}},
                    "settings": {{"password": "{pw_pln}"}}
                }}
            ],
            "route": {{
                "rules": [
                    {{"when": {{"inbound": ["s-vis"]}}, "action": {{"type": "route", "outbound": "out-vis"}}}},
                    {{"when": {{"inbound": ["s-pln"]}}, "action": {{"type": "route", "outbound": "out-pln"}}}}
                ],
                "final": "out-vis"
            }}
        }}"#
    );
    let cli = start_core(&cli_cfg, &dir.0);

    let tls13_cfg = tls_client_cfg(pki.ca_der.clone(), &[&rustls::version::TLS13], &[b"http/1.1"]);
    let tls12_cfg = tls_client_cfg(pki.ca_der.clone(), &[&rustls::version::TLS12], &[b"http/1.1"]);

    // 3a. Vision account rejects 0x01, 0x03, 0x7F, v1.mux.cool pre-dial (hits stay 0)
    for (cmd, host, port) in [
        (0x01u8, "127.0.0.1", guarded_tcp.port),
        (0x01u8, "v1.mux.cool", 9527),
        (0x03u8, "127.0.0.1", guarded_udp.port),
        (0x7Fu8, "127.0.0.1", guarded_tcp.port),
    ] {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls13_cfg), "trojan.test");
        let hdr = encode_trojan_addr_header(pw_vis, cmd, host, port);
        s.write_all(&hdr).unwrap();
        if cmd == 0x03 {
            let mut pkt = Vec::new();
            pkt.extend_from_slice(&[0x01, 127, 0, 0, 1]);
            pkt.extend_from_slice(&guarded_udp.port.to_be_bytes());
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(b"\r\nping");
            let _ = s.write_all(&pkt);
        }
        let _ = s.flush();
        let mut tmp = [0u8; 64];
        let r = s.read(&mut tmp);
        assert!(matches!(r, Ok(0) | Err(_)), "Vision account unexpectedly succeeded for cmd=0x{cmd:02x}");
    }

    // 3b. Vision account rejects outer TLS 1.2 pre-dial
    {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls12_cfg), "trojan.test");
        let mut pkt = encode_trojan_addr_header(pw_vis, 0x11, "127.0.0.1", guarded_tcp.port);
        let marker = trojan_vision_sync_marker(pw_vis);
        let mut enc = FrameEncoder::new(marker);
        let frame = enc.prepare(b"hello", 16, VisionCommand::Continue).unwrap();
        pkt.extend_from_slice(frame.bytes());
        s.write_all(&pkt).unwrap();
        let _ = s.flush();
        let mut tmp = [0u8; 64];
        assert!(matches!(s.read(&mut tmp), Ok(0) | Err(_)));
    }
    assert_eq!(guarded_tcp.hits.load(Ordering::Acquire), 0);
    assert_eq!(guarded_udp.hits.load(Ordering::Acquire), 0);

    // 3c. Plain account rejects 0x11 and 0x12 pre-dial
    for cmd in [0x11u8, 0x12u8] {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls13_cfg), "trojan.test");
        let hdr = if cmd == 0x11 {
            encode_trojan_addr_header(pw_pln, 0x11, "127.0.0.1", guarded_tcp.port)
        } else {
            let mut v = trojan_password_sha224_hex(pw_pln).to_vec();
            v.extend_from_slice(b"\r\n\x12\r\n");
            v
        };
        s.write_all(&hdr).unwrap();
        let _ = s.flush();
        let mut tmp = [0u8; 64];
        assert!(matches!(s.read(&mut tmp), Ok(0) | Err(_)), "Plain account unexpectedly accepted cmd=0x{cmd:02x}");
    }
    assert_eq!(guarded_tcp.hits.load(Ordering::Acquire), 0);

    // 3d. Plain account succeeds on 0x01 over TLS 1.2 (mixed inbound)
    assert_eq!(
        socks5_tcp_echo_retry(s_pln_socks, "127.0.0.1", plain_tcp.port, b"plain-tls12-ok"),
        b"plain-tls12-ok"
    );

    // 3e. HTTP probe hits fallbacks
    {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls13_cfg), "trojan.test");
        s.write_all(b"GET /probe HTTP/1.1\r\nHost: trojan.test\r\n\r\n")
            .unwrap();
        s.flush().unwrap();
        let mut rsp = [0u8; 64];
        let n = s.read(&mut rsp).unwrap();
        assert!(std::str::from_utf8(&rsp[..n]).unwrap().contains("FB"));
        let caps = fb_srv.captured.lock().unwrap();
        assert!(!caps.is_empty());
    }

    // 3f. Live API PATCH: active Vision session is torn down on flow/password change, and new password updates sync_marker
    let mut live_vis = socks5_connect_retry(s_vis_socks, "127.0.0.1", plain_tcp.port);
    live_vis.write_all(b"before-patch").unwrap();
    live_vis.flush().unwrap();
    let mut ack = [0u8; 12];
    live_vis.read_exact(&mut ack).unwrap();
    assert_eq!(&ack, b"before-patch");

    let id_vis = trojan_account_id(pw_vis);
    let (st_patch1, patch_body1) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/inbounds/trj-in/users/{id_vis}"),
        api_secret,
        Some(r#"{"flow":""}"#),
    );
    assert_eq!(st_patch1, 200, "PATCH flow='' failed: {patch_body1}");
    assert!(!patch_body1.contains("\"kickedSessions\":0"));
    assert!(matches!(live_vis.read(&mut ack), Ok(0) | Err(_)));

    // After flow="", pw_vis now accepts 0x01 and rejects 0x11
    {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls13_cfg), "trojan.test");
        let mut pkt = encode_trojan_addr_header(pw_vis, 0x01, "127.0.0.1", plain_tcp.port);
        pkt.extend_from_slice(b"now-plain-ok");
        s.write_all(&pkt).unwrap();
        s.flush().unwrap();
        let mut b = [0u8; 12];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"now-plain-ok");
    }

    // PATCH back to flow="vision" with rotated password, verify updated vision_sync_marker works
    let (st_patch2, _) = http_api_request(
        api_port,
        "PATCH",
        &format!("/api/v1/inbounds/trj-in/users/{id_vis}"),
        api_secret,
        Some(&format!(r#"{{"flow":"vision","password":"{pw_vis2}"}}"#)),
    );
    assert_eq!(st_patch2, 200);
    {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls13_cfg), "trojan.test");
        let mut pkt = encode_trojan_addr_header(pw_vis2, 0x11, "127.0.0.1", plain_tcp.port);
        let new_marker = trojan_vision_sync_marker(pw_vis2);
        let mut enc = FrameEncoder::new(new_marker);
        let f = enc.prepare(b"rotated-vision", 16, VisionCommand::Continue).unwrap();
        pkt.extend_from_slice(f.bytes());
        s.write_all(&pkt).unwrap();
        s.flush().unwrap();
        let mut rsp = [0u8; 256];
        let n = s.read(&mut rsp).unwrap();
        assert!(n > 20, "expected Vision response frame after password+flow rotation");
    }

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
fn trojan_vision_strict_sync_marker_and_xudp_tcp_substream_abort() {
    let dir = TempDirGuard::new("t4");
    let pki = build_test_pki(&["trojan.test"]);
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let trj_port = free_v4_port();
    let pw = "strict-vision-pw";

    let guarded_tcp = EchoTcpServer::start();

    let srv_cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "trj-in",
                "protocol": "trojan",
                "listen": {{"address": "127.0.0.1", "port": {trj_port}}},
                "security": {{
                    "type": "tls",
                    "settings": {{
                        "maxVersion": "1.3",
                        "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]
                    }}
                }},
                "settings": {{"users": [{{"password": "{pw}", "name": "s", "flow": "vision"}}]}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );
    let srv = start_core(&srv_cfg, &dir.0);

    let tls13_cfg = tls_client_cfg(pki.ca_der.clone(), &[&rustls::version::TLS13], &[b"http/1.1"]);

    // 4a. Wrong 16B sync marker fails closed with 0 target accepts (strict_marker_check = true)
    {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls13_cfg), "trojan.test");
        let mut pkt = encode_trojan_addr_header(pw, 0x11, "127.0.0.1", guarded_tcp.port);
        let mut enc = FrameEncoder::new([0xAAu8; 16]);
        let f = enc.prepare(b"bad-marker", 32, VisionCommand::Continue).unwrap();
        pkt.extend_from_slice(f.bytes());
        s.write_all(&pkt).unwrap();
        let _ = s.flush();
        let mut rsp = [0u8; 64];
        assert!(matches!(s.read(&mut rsp), Ok(0) | Err(_)));
    }

    // 4b. Truncated <16B probe followed by EOF fails closed with 0 target accepts
    {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls13_cfg), "trojan.test");
        let mut pkt = encode_trojan_addr_header(pw, 0x11, "127.0.0.1", guarded_tcp.port);
        pkt.extend_from_slice(&[0x55u8; 8]);
        s.write_all(&pkt).unwrap();
        let _ = s.flush();
        s.conn.send_close_notify();
        let _ = s.conn.complete_io(&mut s.sock);
        let mut rsp = [0u8; 64];
        assert!(matches!(s.read(&mut rsp), Ok(0) | Err(_)));
    }

    // 4c. CMD = 0x12 Vision XUDP carrier receiving MuxNet::Tcp New frame aborts immediately with 0 target accepts
    {
        let mut s = raw_tls_connect(trj_port, Arc::clone(&tls13_cfg), "trojan.test");
        let mut hdr = trojan_password_sha224_hex(pw).to_vec();
        hdr.extend_from_slice(b"\r\n\x12\r\n");

        // Encode MuxFrame { session_id: 1, status: New (0x01), opt: 0x00, target: Tcp(127.0.0.1:guarded_tcp.port) }
        // meta = [sid_hi, sid_lo, status=1, opt=0, net=1(Tcp), port_hi, port_lo, atyp=1, 127, 0, 0, 1] -> len 12
        let mut mux_frame = Vec::with_capacity(14);
        mux_frame.extend_from_slice(&12u16.to_be_bytes());
        mux_frame.extend_from_slice(&1u16.to_be_bytes());
        mux_frame.push(0x01); // New
        mux_frame.push(0x00); // opt = 0 (no payload)
        mux_frame.push(0x01); // MuxNet::Tcp (forbidden in Vision XUDP!)
        mux_frame.extend_from_slice(&guarded_tcp.port.to_be_bytes());
        mux_frame.push(0x01); // IPv4
        mux_frame.extend_from_slice(&[127, 0, 0, 1]);

        let sync = trojan_vision_sync_marker(pw);
        let mut enc = FrameEncoder::new(sync);
        let f = enc.prepare(&mux_frame, 16, VisionCommand::Continue).unwrap();
        hdr.extend_from_slice(f.bytes());
        s.write_all(&hdr).unwrap();
        let _ = s.flush();
        let mut rsp = [0u8; 64];
        assert!(
            matches!(s.read(&mut rsp), Ok(0) | Err(_)),
            "0x12 Vision XUDP must abort connection on MuxNet::Tcp"
        );
    }

    assert_eq!(guarded_tcp.hits.load(Ordering::Acquire), 0);
    let _ = srv.shutdown();
}
