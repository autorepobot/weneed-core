// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! REALITY proxy loopback integration tests:
//! - http / socks / mixed inbound & outbound over REALITY
//! - vless over ws, httpupgrade, and http (H1 & H2) over REALITY with default ALPN None
//! - server fallback features: proxyProtocol 1 & 2, fallbackLimits pacing, reality.detour
//! - client spiderX crawl gated by general.trust anti-MITM certificate verification

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "udp-relay",
    feature = "transport-ws",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http"
))]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{Value, json};
use weneed_config_adapter::load_core_config_json_at;
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_SHORT_ID: &str = "0102030405060708";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d32b_e2e_{name}_{}_{}",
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

fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct TestCaAndLeaf {
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    leaf_cert_der: CertificateDer<'static>,
    leaf_pkcs8_der: Vec<u8>,
}

fn build_test_pki(sans: &[&str]) -> TestCaAndLeaf {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der = issuer.der().clone();
    let ca_pem = pem_encode("CERTIFICATE", ca_der.as_ref());

    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf_params.signed_by(&leaf_kp, &issuer).unwrap();
    let leaf_cert_der = leaf.der().clone();
    let leaf_pkcs8_der = leaf_kp.serialize_der();

    TestCaAndLeaf {
        ca_der,
        ca_pem,
        leaf_cert_der,
        leaf_pkcs8_der,
    }
}

fn generate_reality_keypair(sni: &str, short_id_hex: &str) -> (String, String) {
    let priv_bytes = [0x47u8; 32];
    let mut short_id = [0u8; 8];
    for (i, byte) in short_id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&short_id_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let auth = RealityServerAuthenticator::new(
        &priv_bytes,
        RealityServerPolicy::new(vec![sni.to_owned()], vec![short_id]),
    )
    .unwrap();
    (
        Base64UrlUnpadded::encode_string(&priv_bytes),
        Base64UrlUnpadded::encode_string(&auth.public_key()),
    )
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

fn start_native_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .prepare()
        .unwrap()
        .start()
        .unwrap()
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
            .name("d32b-echo".to_owned())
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
                                let mut buf = [0u8; 16384];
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

#[derive(Debug)]
struct Offer {
    server_name: String,
    protocols: Vec<Vec<u8>>,
}

type AlpnOffers = Arc<Mutex<Vec<Offer>>>;

struct CamouflageTlsServer {
    offers: AlpnOffers,
    port: u16,
    hits: Arc<AtomicUsize>,
    proxy_headers: Arc<Mutex<Vec<Vec<u8>>>>,
    http_requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl CamouflageTlsServer {
    fn take_offers(&self) -> Vec<Offer> {
        std::mem::take(&mut *self.offers.lock().unwrap())
    }

    fn assert_offers(&self, expected: &[&[u8]]) {
        let offers = self.take_offers();
        assert!(!offers.is_empty());
        for offer in offers {
            assert_eq!(offer.protocols, expected, "{}", offer.server_name);
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "test camouflage TLS server fixture supporting PROXY protocol v1/v2 and HTTP/1.1 responses"
    )]
    fn start(
        pki: &TestCaAndLeaf,
        alpn: Vec<Vec<u8>>,
        expected_proxy_protocol: u8,
        response_body: Vec<u8>,
    ) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.leaf_cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_pkcs8_der.clone())),
            )
            .unwrap();
        cfg.alpn_protocols = alpn;
        let tls_cfg = Arc::new(cfg);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let proxy_headers = Arc::new(Mutex::new(Vec::new()));
        let http_requests = Arc::new(Mutex::new(Vec::new()));
        let body = Arc::new(response_body);

        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let offers = AlpnOffers::default();
        let observed = Arc::clone(&offers);
        let pp_ref = Arc::clone(&proxy_headers);
        let http_ref = Arc::clone(&http_requests);

        let join = thread::Builder::new()
            .name("d32b-camouflage-tls".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let tls_cfg = Arc::clone(&tls_cfg);
                            let hits_flag = Arc::clone(&hits_flag);
                            let observed = Arc::clone(&observed);
                            let pp_ref = Arc::clone(&pp_ref);
                            let http_ref = Arc::clone(&http_ref);
                            let body = Arc::clone(&body);
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));

                                match expected_proxy_protocol {
                                    1 => {
                                        let mut peek_buf = [0u8; 256];
                                        let line_len = loop {
                                            let Ok(n) = stream.peek(&mut peek_buf) else {
                                                return;
                                            };
                                            if n == 0 {
                                                return;
                                            }
                                            if let Some(pos) =
                                                peek_buf[..n].iter().position(|&b| b == b'\n')
                                            {
                                                break pos + 1;
                                            }
                                            if n == peek_buf.len() {
                                                return;
                                            }
                                            thread::sleep(Duration::from_millis(2));
                                        };
                                        let mut hdr = vec![0u8; line_len];
                                        if stream.read_exact(&mut hdr).is_err() {
                                            return;
                                        }
                                        pp_ref.lock().unwrap().push(hdr);
                                    }
                                    2 => {
                                        let mut fixed = [0u8; 16];
                                        if stream.read_exact(&mut fixed).is_err() {
                                            return;
                                        }
                                        if &fixed[..12] != b"\r\n\r\n\x00\r\nQUIT\n" {
                                            return;
                                        }
                                        let addr_len =
                                            u16::from_be_bytes([fixed[14], fixed[15]]) as usize;
                                        let mut addr_payload = vec![0u8; addr_len];
                                        if stream.read_exact(&mut addr_payload).is_err() {
                                            return;
                                        }
                                        let mut full = Vec::with_capacity(16 + addr_len);
                                        full.extend_from_slice(&fixed);
                                        full.extend_from_slice(&addr_payload);
                                        pp_ref.lock().unwrap().push(full);
                                    }
                                    _ => {}
                                }

                                let mut acceptor = rustls::server::Acceptor::default();
                                let accepted = loop {
                                    if !matches!(acceptor.read_tls(&mut stream), Ok(1..)) {
                                        return;
                                    }
                                    match acceptor.accept() {
                                        Ok(Some(accepted)) => break accepted,
                                        Ok(None) => {}
                                        Err(_) => return,
                                    }
                                };
                                let hello = accepted.client_hello();
                                let protocols = hello
                                    .alpn()
                                    .into_iter()
                                    .flatten()
                                    .map(<[u8]>::to_vec)
                                    .collect();
                                observed.lock().unwrap().push(Offer {
                                    server_name: hello.server_name().unwrap_or_default().to_owned(),
                                    protocols,
                                });
                                let Ok(conn) = accepted.into_connection(tls_cfg) else {
                                    return;
                                };
                                let mut tls = StreamOwned::new(conn, stream);
                                let mut req = Vec::new();
                                let mut tmp = [0u8; 2048];
                                loop {
                                    let Ok(n) = tls.read(&mut tmp) else { return };
                                    if n == 0 || req.len() + n > 16 * 1024 {
                                        return;
                                    }
                                    req.extend_from_slice(&tmp[..n]);
                                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                if req.starts_with(b"GET ") {
                                    http_ref
                                        .lock()
                                        .unwrap()
                                        .push(String::from_utf8_lossy(&req).into_owned());
                                    hits_flag.fetch_add(1, Ordering::AcqRel);
                                    let head = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = tls.write_all(head.as_bytes());
                                    let _ = tls.write_all(&body);
                                    let _ = tls.flush();
                                    tls.conn.send_close_notify();
                                    let _ = tls.flush();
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
            hits,
            offers,
            proxy_headers,
            http_requests,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for CamouflageTlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

mod h2_camo {
    use super::*;
    use bytes::{Buf as _, Bytes};
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream};

    struct TcpShim<'a>(&'a TokioTcpStream);

    impl io::Read for TcpShim<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.try_read(buf)
        }
    }

    impl io::Write for TcpShim<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.try_write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct TestTlsIo {
        stream: TokioTcpStream,
        conn: ServerConnection,
        eof: bool,
        closed_notify: bool,
    }

    impl TestTlsIo {
        fn drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            while self.conn.wants_write() {
                match self.conn.write_tls(&mut TcpShim(&self.stream)) {
                    Ok(0) => return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero))),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        ready!(self.stream.poll_write_ready(cx))?;
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for TestTlsIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            loop {
                match self.conn.reader().read(buf.initialize_unfilled()) {
                    Ok(0) => return Poll::Ready(Ok(())),
                    Ok(n) => {
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
                if self.eof {
                    return Poll::Ready(Ok(()));
                }
                if self.conn.wants_write() {
                    let _ = self.drain_write(cx)?;
                }
                let TestTlsIo { stream, conn, .. } = &mut *self;
                match conn.read_tls(&mut TcpShim(stream)) {
                    Ok(0) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Ok(_) => {
                        self.conn.process_new_packets().map_err(io::Error::other)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        ready!(self.stream.poll_read_ready(cx))?;
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }

    impl AsyncWrite for TestTlsIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let written = match self.conn.writer().write(buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ready!(self.drain_write(cx))?;
                    self.conn.writer().write(buf)?
                }
                Err(e) => return Poll::Ready(Err(e)),
            };
            let _ = self.drain_write(cx)?;
            Poll::Ready(Ok(written))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.drain_write(cx))?;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.closed_notify {
                self.conn.send_close_notify();
                self.closed_notify = true;
            }
            ready!(self.drain_write(cx))?;
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    async fn complete_handshake(io: &mut TestTlsIo) -> io::Result<()> {
        while io.conn.is_handshaking() {
            while io.conn.wants_write() {
                io.stream.writable().await?;
                match io.conn.write_tls(&mut TcpShim(&io.stream)) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if io.conn.wants_read() {
                io.stream.readable().await?;
                match io.conn.read_tls(&mut TcpShim(&io.stream)) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                    Ok(_) => {
                        io.conn.process_new_packets().map_err(io::Error::other)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
        while io.conn.wants_write() {
            io.stream.writable().await?;
            match io.conn.write_tls(&mut TcpShim(&io.stream)) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub(super) struct H2CamouflageTlsServer {
        pub(super) port: u16,
        pub(super) hits: Arc<AtomicUsize>,
        pub(super) alpn_protocols: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
        pub(super) requests: Arc<Mutex<Vec<(String, String)>>>,
        stop: Arc<AtomicBool>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl H2CamouflageTlsServer {
        #[allow(
            clippy::too_many_lines,
            reason = "test HTTP/2 camouflage TLS server fixture capturing ALPN and H2 requests"
        )]
        pub(super) fn start(pki: &TestCaAndLeaf, response_body: Vec<u8>) -> Self {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![pki.leaf_cert_der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_pkcs8_der.clone())),
                )
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec()];
            let tls_cfg = Arc::new(cfg);

            let std_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = std_listener.local_addr().unwrap().port();
            std_listener.set_nonblocking(true).unwrap();

            let stop = Arc::new(AtomicBool::new(false));
            let hits = Arc::new(AtomicUsize::new(0));
            let alpn_protocols = Arc::new(Mutex::new(Vec::new()));
            let requests = Arc::new(Mutex::new(Vec::new()));

            let stop_flag = Arc::clone(&stop);
            let hits_flag = Arc::clone(&hits);
            let alpn_ref = Arc::clone(&alpn_protocols);
            let reqs_ref = Arc::clone(&requests);
            let body = Arc::new(response_body);

            let join = thread::Builder::new()
                .name("d32b-h2-camo".to_owned())
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    rt.block_on(async move {
                        let listener = TokioTcpListener::from_std(std_listener).unwrap();
                        while !stop_flag.load(Ordering::Acquire) {
                            let Ok((stream, _)) = listener.accept().await else {
                                break;
                            };
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let tls_cfg = Arc::clone(&tls_cfg);
                            let hits_flag = Arc::clone(&hits_flag);
                            let alpn_ref = Arc::clone(&alpn_ref);
                            let reqs_ref = Arc::clone(&reqs_ref);
                            let body = Arc::clone(&body);
                            tokio::spawn(async move {
                                let Ok(conn) = ServerConnection::new(tls_cfg) else {
                                    return;
                                };
                                let mut tls = TestTlsIo {
                                    stream,
                                    conn,
                                    eof: false,
                                    closed_notify: false,
                                };
                                if complete_handshake(&mut tls).await.is_err() {
                                    return;
                                }
                                alpn_ref
                                    .lock()
                                    .unwrap()
                                    .push(tls.conn.alpn_protocol().map(<[u8]>::to_vec));
                                let Ok(mut h2) = h2::server::handshake(tls).await else {
                                    return;
                                };
                                while let Some(next) = h2.accept().await {
                                    let Ok((req, mut respond)) = next else {
                                        break;
                                    };
                                    let method = req.method().as_str().to_owned();
                                    let path = req.uri().path().to_owned();
                                    let mut body_stream = req.into_body();
                                    while let Some(Ok(chunk)) = body_stream.data().await {
                                        let len = chunk.len();
                                        let _ = body_stream.flow_control().release_capacity(len);
                                        let _ = chunk.remaining();
                                    }
                                    hits_flag.fetch_add(1, Ordering::AcqRel);
                                    reqs_ref.lock().unwrap().push((method, path));
                                    let resp = http::Response::builder()
                                        .status(http::StatusCode::OK)
                                        .header(http::header::CONTENT_LENGTH, body.len())
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(resp, false) {
                                        let _ = send.send_data(Bytes::copy_from_slice(&body), true);
                                    }
                                }
                            });
                        }
                    });
                })
                .unwrap();

            Self {
                port,
                hits,
                alpn_protocols,
                requests,
                stop,
                join: Some(join),
            }
        }
    }

    impl Drop for H2CamouflageTlsServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
            if let Some(h) = self.join.take() {
                let _ = h.join();
            }
        }
    }
}

fn socks5_tcp_echo(
    socks_port: u16,
    host: Ipv4Addr,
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
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match socks5_tcp_echo(socks_port, Ipv4Addr::LOCALHOST, target_port, payload) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(40)),
            Err(err) => panic!("socks5_tcp_echo_retry failed: {err}"),
        }
    }
}

fn wait_for_listener_alive(core: &CoreInstance) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(snap) = core.control().native_raw_socks_snapshot()
            && snap.listener_alive
        {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("native listener did not become alive within 5s");
}

fn tls_fallback_http_get(
    addr: SocketAddr,
    ca_der: CertificateDer<'static>,
    sni: &str,
    path: &str,
) -> std::io::Result<Vec<u8>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);

    let deadline = Instant::now() + Duration::from_secs(8);
    let tcp = loop {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(err) => return Err(err),
        }
    };
    tcp.set_read_timeout(Some(Duration::from_secs(8)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(8)))?;
    let conn = ClientConnection::new(cfg, ServerName::try_from(sni.to_owned()).unwrap())
        .map_err(std::io::Error::other)?;
    let mut tls = StreamOwned::new(conn, tcp);
    let req = format!("GET {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes())?;
    tls.flush()?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {
                break;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(raw)
}

fn server_reality(camo_port: u16, sni: &str, priv_key: &str, extra: Value) -> Value {
    let mut settings = json!({
        "dest": format!("127.0.0.1:{camo_port}"),
        "serverNames": [sni],
        "privateKey": priv_key,
        "shortIds": [TEST_SHORT_ID]
    });
    if let Value::Object(map) = extra {
        settings.as_object_mut().unwrap().extend(map);
    }
    json!({"type": "reality", "settings": settings})
}

fn client_reality(sni: &str, pub_key: &str, fingerprint: Option<&str>, spider_x: Option<&str>) -> Value {
    let mut settings = json!({
        "serverName": sni,
        "publicKey": pub_key,
        "shortId": TEST_SHORT_ID
    });
    if let Some(fp) = fingerprint {
        settings["fingerprint"] = json!(fp);
    }
    if let Some(sx) = spider_x {
        settings["spiderX"] = json!(sx);
    }
    json!({"type": "reality", "settings": settings})
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E matrix covering socks, http, mixed, ws, httpupgrade, and h1/h2 transports over REALITY"
)]
fn http_socks_mixed_and_ws_hu_http_reality_e2e() {
    let dir = TempDirGuard::new("matrix-e2e");
    let sni = "real.d32b.test";
    let pki = build_test_pki(&[sni]);
    let camo = CamouflageTlsServer::start(&pki, vec![b"h2".to_vec(), b"http/1.1".to_vec()], 0, b"OK".to_vec());
    let (priv_k, pub_k) = generate_reality_keypair(sni, TEST_SHORT_ID);
    let echo = EchoTcpServer::start();

    // 1. socks inbound <-> socks outbound (default CoreVlessClientConfig synthesis)
    {
        let srv_port = free_v4_port();
        let cli_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-real-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": server_reality(camo.port, sni, &priv_k, json!({})),
                "settings": {"versions": ["5"], "udpRelay": false}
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
                "tag": "socks-real-out",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": client_reality(sni, &pub_k, Some("chrome"), None),
                "settings": {"udpRelay": false}
            }],
            "route": {"final": "socks-real-out"}
        });
        let srv = start_native_core(&srv_cfg.to_string(), &dir.0);
        let cli = start_native_core(&cli_cfg.to_string(), &dir.0);
        let payload = b"d32b-socks-over-reality";
        assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, payload), payload);
        camo.assert_offers(&[b"h2", b"http/1.1"]);
        drop(cli);
        drop(srv);
    }

    // 2. http inbound <-> http outbound over REALITY
    {
        let srv_port = free_v4_port();
        let cli_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "http-real-in",
                "protocol": "http",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": server_reality(camo.port, sni, &priv_k, json!({}))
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
                "tag": "http-real-out",
                "protocol": "http",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": client_reality(sni, &pub_k, None, None)
            }],
            "route": {"final": "http-real-out"}
        });
        let srv = start_native_core(&srv_cfg.to_string(), &dir.0);
        let cli = start_native_core(&cli_cfg.to_string(), &dir.0);
        let payload = b"d32b-http-over-reality";
        assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, payload), payload);
        camo.assert_offers(&[b"http/1.1"]);
        drop(cli);
        drop(srv);
    }

    // 3. mixed inbound over REALITY served simultaneously to socks-real-out & http-real-out
    {
        let srv_port = free_v4_port();
        let cli_socks_port = free_v4_port();
        let cli_http_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "mixed-real-in",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": server_reality(camo.port, sni, &priv_k, json!({})),
                "settings": {"udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let cli_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "local-s",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": cli_socks_port},
                    "settings": {"versions": ["5"], "udpRelay": false}
                },
                {
                    "tag": "local-h",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": cli_http_port},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }
            ],
            "outbound": [
                {
                    "tag": "to-mixed-socks",
                    "protocol": "socks",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "security": client_reality(sni, &pub_k, Some("chrome"), None),
                    "settings": {"udpRelay": false}
                },
                {
                    "tag": "to-mixed-http",
                    "protocol": "http",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "security": client_reality(sni, &pub_k, Some("firefox"), None)
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["local-s"]}, "action": {"type": "route", "outbound": "to-mixed-socks"}},
                    {"when": {"inbound": ["local-h"]}, "action": {"type": "route", "outbound": "to-mixed-http"}}
                ],
                "final": "to-mixed-socks"
            }
        });
        let srv = start_native_core(&srv_cfg.to_string(), &dir.0);
        let cli = start_native_core(&cli_cfg.to_string(), &dir.0);
        let p_s = b"d32b-mixed-socks";
        let p_h = b"d32b-mixed-http";
        assert_eq!(socks5_tcp_echo_retry(cli_socks_port, echo.port, p_s), p_s);
        assert_eq!(socks5_tcp_echo_retry(cli_http_port, echo.port, p_h), p_h);
        drop(cli);
        drop(srv);
    }

    camo.take_offers();
    // 4. vless over ws, httpupgrade, and http (H1 & H2) with server REALITY ALPN == None
    for (name, srv_tr, cli_trs) in [
        (
            "ws",
            json!({"type": "ws", "settings": {"path": "/ws-real"}}),
            vec![json!({"type": "ws", "settings": {"host": sni, "path": "/ws-real"}})],
        ),
        (
            "httpupgrade",
            json!({"type": "httpupgrade", "settings": {"path": "/hu-real"}}),
            vec![json!({"type": "httpupgrade", "settings": {"host": sni, "path": "/hu-real"}})],
        ),
        (
            "http-h1-h2",
            json!({"type": "http", "settings": {"httpVersions": ["h1", "h2"], "path": "/http-real"}}),
            vec![
                json!({"type": "http", "settings": {"httpVersion": "h1", "host": sni, "path": "/http-real"}}),
                json!({"type": "http", "settings": {"httpVersion": "h2", "host": sni, "path": "/http-real"}}),
                json!({"type": "http", "settings": {"httpVersion": "auto", "host": sni, "path": "/http-real"}}),
            ],
        ),
    ] {
        let srv_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "vless-real-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "transport": srv_tr,
                "security": server_reality(camo.port, sni, &priv_k, json!({})),
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let srv = start_native_core(&srv_cfg.to_string(), &dir.0);

        for (sub_idx, cli_tr) in cli_trs.into_iter().enumerate() {
            let cli_port = free_v4_port();
            let cli_cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": cli_port},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{
                    "tag": "vless-out",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": srv_port},
                    "transport": cli_tr,
                    "security": client_reality(sni, &pub_k, Some("chrome"), None),
                    "settings": {"uuid": TEST_UUID}
                }],
                "route": {"final": "vless-out"}
            });
            let cli = start_native_core(&cli_cfg.to_string(), &dir.0);
            let payload = format!("d32b-{name}-{sub_idx}").into_bytes();
            assert_eq!(socks5_tcp_echo_retry(cli_port, echo.port, &payload), payload);
            if matches!(cli_tr["settings"]["httpVersion"].as_str(), Some("h2" | "auto")) {
                camo.assert_offers(&[b"h2", b"http/1.1"]);
            } else {
                camo.assert_offers(&[b"http/1.1"]);
            }
            drop(cli);
        }
        drop(srv);
    }
}

#[cfg(feature = "transport-xhttp")]
#[path = "support/reality_xhttp_h1.rs"]
mod reality_xhttp_h1;

#[cfg(feature = "transport-grpc")]
#[path = "support/reality_grpc.rs"]
mod reality_grpc;

#[test]
fn httpupgrade_reality_carrier_accepts_only_absent_or_http1_alpn() {
    use weneed_protocols::inbound::transport::{
        PreparedTransport, TransportRequirements, validate_reality_transport_alpn,
    };

    let dir = TempDirGuard::new("httpupgrade-reality-alpn");
    let sni = "hu-alpn.test";
    let (private, _) = generate_reality_keypair(sni, TEST_SHORT_ID);
    for protocol in ["vless", "vmess", "trojan"] {
        let account = if protocol == "trojan" {
            json!({"password": "fixture"})
        } else {
            json!({"uuid": TEST_UUID})
        };
        let server = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in",
                "protocol": protocol,
                "listen": {"address": "127.0.0.1", "port": free_v4_port()},
                "settings": {"users": [account]},
                "transport": {"type": "httpupgrade", "settings": {"path": "/hu-alpn"}},
                "security": server_reality(443, sni, &private, json!({})),
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed =
            load_core_config_json_at(&server.to_string(), &dir.0).expect("parse HTTPUpgrade server");
        let prepared = PreparedTransport::prepare(
            &parsed.inbounds()[0],
            test_policy(),
            parsed.quic(),
            parsed.quic_limits(),
            TransportRequirements::default(),
        )
        .expect("prepare REALITY HTTPUpgrade carrier");
        assert!(validate_reality_transport_alpn(&prepared.transport, None).is_ok(), "{protocol}");
        assert!(
            validate_reality_transport_alpn(&prepared.transport, Some(b"http/1.1")).is_ok(),
            "{protocol}"
        );
        assert!(
            validate_reality_transport_alpn(&prepared.transport, Some(b"h2")).is_err(),
            "{protocol} must not accept h2 on an HTTP/1.1-only carrier"
        );
    }
}

#[test]
fn reality_proxy_protocol_v1_and_v2_e2e() {
    let dir = TempDirGuard::new("proxy-proto");
    let sni = "pp.d32b.test";
    let pki = build_test_pki(&[sni]);
    let (priv_k, _) = generate_reality_keypair(sni, TEST_SHORT_ID);

    // proxyProtocol = 1
    {
        let camo = CamouflageTlsServer::start(&pki, vec![b"http/1.1".to_vec()], 1, b"OK".to_vec());
        let srv_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "pp1-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": server_reality(camo.port, sni, &priv_k, json!({"proxyProtocol": 1})),
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let srv = start_native_core(&srv_cfg.to_string(), &dir.0);
        let resp = tls_fallback_http_get(
            SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port)),
            pki.ca_der.clone(),
            sni,
            "/pp1",
        )
        .unwrap();
        assert!(resp.ends_with(b"OK"), "unexpected v1 response: {:?}", String::from_utf8_lossy(&resp));
        let headers = camo.proxy_headers.lock().unwrap();
        assert_eq!(headers.len(), 1);
        let hdr_str = std::str::from_utf8(&headers[0]).unwrap();
        assert!(
            hdr_str.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 ") && hdr_str.ends_with("\r\n"),
            "unexpected v1 header: {hdr_str:?}"
        );
        drop(headers);
        drop(srv);
    }

    // proxyProtocol = 2
    {
        let camo = CamouflageTlsServer::start(&pki, vec![b"http/1.1".to_vec()], 2, b"OK".to_vec());
        let srv_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "pp2-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": server_reality(camo.port, sni, &priv_k, json!({"proxyProtocol": 2})),
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let srv = start_native_core(&srv_cfg.to_string(), &dir.0);
        let resp = tls_fallback_http_get(
            SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port)),
            pki.ca_der.clone(),
            sni,
            "/pp2",
        )
        .unwrap();
        assert!(resp.ends_with(b"OK"), "unexpected v2 response: {:?}", String::from_utf8_lossy(&resp));
        let headers = camo.proxy_headers.lock().unwrap();
        assert_eq!(headers.len(), 1);
        assert!(headers[0].starts_with(b"\r\n\r\n\x00\r\nQUIT\n"));
        assert_eq!(headers[0][12], 0x21); // v2 PROXY
        assert_eq!(headers[0][13], 0x11); // AF_INET STREAM
        assert_eq!(&headers[0][16..20], &[127, 0, 0, 1]);
        assert_eq!(&headers[0][20..24], &[127, 0, 0, 1]);
        drop(headers);
        drop(srv);
    }
}

#[test]
fn reality_fallback_limits_and_detour_e2e() {
    let dir = TempDirGuard::new("limits-detour");
    let sni = "limits.d32b.test";
    let pki = build_test_pki(&[sni]);
    let (priv_k, _) = generate_reality_keypair(sni, TEST_SHORT_ID);

    // Part A: fallbackLimits rate pacing on unauthenticated fallback download
    {
        let payload = vec![b'X'; 24_576];
        let camo = CamouflageTlsServer::start(&pki, vec![b"http/1.1".to_vec()], 0, payload);
        let srv_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "limits-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": server_reality(camo.port, sni, &priv_k, json!({
                    "fallbackLimits": {
                        "download": {"afterBytes": 0, "bytesPerSec": 8192, "burstBytes": 8192}
                    }
                })),
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let srv = start_native_core(&srv_cfg.to_string(), &dir.0);
        // Warm up until listener accepts TLS, then measure the rate-limited transfer.
        let deadline = Instant::now() + Duration::from_secs(6);
        let started = loop {
            let t0 = Instant::now();
            match tls_fallback_http_get(
                SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port)),
                pki.ca_der.clone(),
                sni,
                "/slow",
            ) {
                Ok(resp) => {
                    assert!(resp.windows(1024).any(|w| w == [b'X'; 1024].as_slice()));
                    assert!(resp.len() >= 24_576, "expected >= 24576 bytes, got {}", resp.len());
                    break t0.elapsed();
                }
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                Err(err) => panic!("fallbackLimits probe failed: {err}"),
            }
        };
        assert!(
            started >= Duration::from_millis(1200),
            "expected fallbackLimits download pacing >= 1200ms for 24KiB at 8KiB/s, got {started:?}"
        );
        drop(srv);
    }

    // Part B: reality.detour forwards unauthenticated fallback traffic through a SOCKS hop outbound
    {
        let camo = CamouflageTlsServer::start(&pki, vec![b"http/1.1".to_vec()], 0, b"OK".to_vec());
        let hop_port = free_v4_port();
        let hop_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hop-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": hop_port},
                "settings": {"versions": ["5"], "udpRelay": false, "connectReply": "onRoute"}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let hop_srv = start_native_core(&hop_cfg.to_string(), &dir.0);
        wait_for_listener_alive(&hop_srv);

        let srv_port = free_v4_port();
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "detour-real-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": server_reality(camo.port, sni, &priv_k, json!({"detour": "socks-hop"})),
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [
                {"tag": "direct", "protocol": "direct"},
                {"tag": "socks-hop", "protocol": "socks", "server": {"address": "127.0.0.1", "port": hop_port}}
            ],
            "route": {"final": "direct"}
        });
        let srv = start_native_core(&srv_cfg.to_string(), &dir.0);
        let resp = tls_fallback_http_get(
            SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port)),
            pki.ca_der.clone(),
            sni,
            "/detour",
        )
        .unwrap();
        assert!(resp.ends_with(b"OK"), "unexpected detour response: {:?}", String::from_utf8_lossy(&resp));
        assert_eq!(camo.hits.load(Ordering::Acquire), 1);

        drop(srv);
        let hop_snap = hop_srv.control().native_raw_socks_snapshot().unwrap();
        assert!(
            hop_snap.tasks_started >= 1,
            "expected reality.detour to route fallback through socks-hop: {hop_snap:?}"
        );
        drop(hop_srv);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test covering spiderX anti-MITM verification across untrusted, trusted, default-path, and H2 camouflage servers"
)]
fn reality_client_spider_x_and_general_trust_anti_mitm_e2e() {
    let dir = TempDirGuard::new("spiderx-trust");
    let sni = "spider.d32b.test";
    let pki = build_test_pki(&[sni]);
    let camo = CamouflageTlsServer::start(&pki, vec![b"http/1.1".to_vec()], 0, b"ok".to_vec());
    let (_, pub_k) = generate_reality_keypair(sni, TEST_SHORT_ID);
    let echo = EchoTcpServer::start();

    // Phase A: without general.trust (system trust rejects temp self-signed CA) -> 0 HTTP requests sent
    {
        let cli_port = free_v4_port();
        let cli_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": cli_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": camo.port},
                "security": client_reality(sni, &pub_k, Some("chrome"), Some("/probe-spider")),
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "vless-out"}
        });
        let cli = start_native_core(&cli_cfg.to_string(), &dir.0);
        wait_for_listener_alive(&cli);
        let res = socks5_tcp_echo(cli_port, Ipv4Addr::LOCALHOST, echo.port, b"probe");
        assert!(res.is_err(), "unauthenticated camouflage server must not succeed");
        thread::sleep(Duration::from_millis(120));
        assert_eq!(
            camo.hits.load(Ordering::Acquire),
            0,
            "untrusted MITM fallback cert must never receive spiderX HTTP GET"
        );
        drop(cli);
    }

    // Phase B: a fixed-H1 carrier must use HTTP/1.1 for the verified spiderX fallback.
    camo.take_offers();
    {
        let cli_port = free_v4_port();
        let cli_cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": {
                    "store": "none",
                    "caCerts": [pki.ca_pem]
                }
            },
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": cli_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": camo.port},
                "transport": {"type": "ws", "settings": {"path": "/ws"}},
                "security": client_reality(sni, &pub_k, Some("chrome"), Some("/probe-spider")),
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "vless-out"}
        });
        let cli = start_native_core(&cli_cfg.to_string(), &dir.0);
        wait_for_listener_alive(&cli);
        let res = socks5_tcp_echo(cli_port, Ipv4Addr::LOCALHOST, echo.port, b"probe");
        assert!(res.is_err(), "fallback crawl still terminates proxy dial cleanly");
        let deadline = Instant::now() + Duration::from_secs(2);
        while camo.hits.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            camo.hits.load(Ordering::Acquire) >= 1,
            "expected spiderX active crawl against general.trust-verified fallback target"
        );
        camo.assert_offers(&[b"http/1.1"]);
        let captured_requests = camo.http_requests.lock().unwrap();
        assert!(
            captured_requests
                .iter()
                .any(|r| r.starts_with("GET /probe-spider HTTP/1.1\r\n")),
            "expected GET /probe-spider HTTP/1.1 in captured requests: {captured_requests:?}"
        );
        drop(captured_requests);
        drop(cli);
    }

    // Phase C: Native JSON with spiderX omitted defaults to "/" and crawls with general.trust
    {
        camo.hits.store(0, Ordering::Release);
        camo.http_requests.lock().unwrap().clear();
        let cli_port = free_v4_port();
        let cli_cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": {
                    "store": "none",
                    "caCerts": [pki.ca_pem]
                }
            },
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": cli_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": camo.port},
                "security": client_reality(sni, &pub_k, Some("chrome"), None),
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "vless-out"}
        });
        let cli = start_native_core(&cli_cfg.to_string(), &dir.0);
        wait_for_listener_alive(&cli);
        let started = Instant::now();
        let res = socks5_tcp_echo(cli_port, Ipv4Addr::LOCALHOST, echo.port, b"probe");
        assert!(res.is_err(), "fallback crawl still terminates proxy dial cleanly");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "default spiderX '/' crawl should complete cleanly without hitting timeout"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while camo.hits.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            camo.hits.load(Ordering::Acquire) >= 1,
            "expected omitted spiderX to default to '/' and crawl verified fallback target"
        );
        let captured_requests = camo.http_requests.lock().unwrap();
        assert!(
            captured_requests
                .iter()
                .any(|r| r.starts_with("GET / HTTP/1.1\r\n")),
            "expected GET / HTTP/1.1 in captured requests: {captured_requests:?}"
        );
        drop(captured_requests);
        drop(cli);
    }

    // Phase D: H2 camouflage TLS server negotiates ALPN "h2", receives HTTP/2 GET /h2-spider, and closes cleanly
    {
        let h2_camo = h2_camo::H2CamouflageTlsServer::start(&pki, b"h2-ok".to_vec());
        let cli_port = free_v4_port();
        let cli_cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": {
                    "store": "none",
                    "caCerts": [pki.ca_pem]
                }
            },
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": cli_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": h2_camo.port},
                "security": client_reality(sni, &pub_k, Some("chrome"), Some("/h2-spider")),
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "vless-out"}
        });
        let cli = start_native_core(&cli_cfg.to_string(), &dir.0);
        wait_for_listener_alive(&cli);
        let started = Instant::now();
        let res = socks5_tcp_echo(cli_port, Ipv4Addr::LOCALHOST, echo.port, b"probe");
        assert!(res.is_err(), "H2 fallback crawl still terminates proxy dial cleanly");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "H2 spiderX crawl should close cleanly before 3s timeout, took {:?}",
            started.elapsed()
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while h2_camo.hits.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            h2_camo.hits.load(Ordering::Acquire) >= 1,
            "expected spiderX HTTP/2 request against general.trust-verified H2 fallback server"
        );
        assert!(
            h2_camo
                .alpn_protocols
                .lock()
                .unwrap()
                .iter()
                .any(|alpn| alpn.as_deref() == Some(b"h2".as_slice())),
            "expected ALPN h2 negotiated with H2 camouflage server: {:?}",
            *h2_camo.alpn_protocols.lock().unwrap()
        );
        let captured_requests = h2_camo.requests.lock().unwrap();
        assert!(
            captured_requests
                .iter()
                .any(|(method, path)| method == "GET" && path == "/h2-spider"),
            "expected HTTP/2 GET /h2-spider in captured requests: {captured_requests:?}"
        );
        drop(captured_requests);
        drop(cli);
    }
}
