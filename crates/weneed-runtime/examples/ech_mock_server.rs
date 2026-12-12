// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local IPv4 loopback (`127.0.0.1`) mock peer with real `rustls::server::ServerEchConfig`
//! supporting RFC 9849 retry configs, HTTPS `ruleSets`, HTTP/1.1+H2 `DoH` (`/dns-query`),
//! HTTP CONNECT proxy tunnel, and optional UDP `TYPE=65` (`HTTPS` `ech=5`) DNS responder.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::thread;

use base64ct::{Base64, Encoding};
use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ResolvesServerCertUsingSni, ServerEchConfig, ServerEchObservation};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy, Eq, PartialEq)]
enum DnsMode {
    Records,
    Empty,
    Nxdomain,
    Servfail,
}

impl DnsMode {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "records" => Ok(Self::Records),
            "empty" => Ok(Self::Empty),
            "nxdomain" => Ok(Self::Nxdomain),
            "servfail" => Ok(Self::Servfail),
            _ => Err(format!("unsupported --dns-mode '{value}'")),
        }
    }
}

struct Options {
    out_dir: PathBuf,
    outer_name: String,
    inner_name: String,
    wrong_initial_key: bool,
    untrusted_outer_ca: bool,
    enable_dns_udp: bool,
    dns_mode: DnsMode,
}

impl Options {
    fn from_args() -> Result<Self, String> {
        let mut opts = Self {
            out_dir: env::temp_dir().join("weneed-ech-mock-server"),
            outer_name: "public.example".to_owned(),
            inner_name: "secret.example".to_owned(),
            wrong_initial_key: false,
            untrusted_outer_ca: false,
            enable_dns_udp: false,
            dns_mode: DnsMode::Records,
        };
        let mut args = env::args().skip(1);
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--out-dir" => {
                    opts.out_dir = PathBuf::from(args.next().ok_or("--out-dir requires a value")?);
                }
                "--outer-name" => {
                    opts.outer_name = args.next().ok_or("--outer-name requires a value")?;
                }
                "--inner-name" => {
                    opts.inner_name = args.next().ok_or("--inner-name requires a value")?;
                }
                "--wrong-initial-key" => opts.wrong_initial_key = true,
                "--untrusted-outer-ca" => opts.untrusted_outer_ca = true,
                "--enable-dns-udp" => opts.enable_dns_udp = true,
                "--dns-mode" => {
                    let val = args.next().ok_or("--dns-mode requires a value")?;
                    opts.dns_mode = DnsMode::parse(&val)?;
                }
                other => return Err(format!("unknown option '{other}'")),
            }
        }
        Ok(opts)
    }
}

struct TcpShim<'a>(&'a TcpStream);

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

struct MockTlsIo {
    stream: TcpStream,
    conn: ServerConnection,
    eof: bool,
    closed_notify: bool,
}

impl MockTlsIo {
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

impl AsyncRead for MockTlsIo {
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
            let MockTlsIo { stream, conn, .. } = &mut *self;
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

impl AsyncWrite for MockTlsIo {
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

async fn complete_handshake(io: &mut MockTlsIo) -> io::Result<()> {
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

fn pem_block(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;
    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("ASCII base64"));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

fn pem_ech_list(raw: &[u8]) -> String {
    pem_block("ECH CONFIGS", raw)
}

fn issue_ca_and_leaf(
    ca_name: &str,
    san_name: &str,
) -> (String, CertifiedKey) {
    let mut ca_params = CertificateParams::new(vec![]).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(rcgen::DnType::CommonName, ca_name);
    let ca_key = KeyPair::generate().expect("CA key");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA sign");

    let mut leaf_params = CertificateParams::new(vec![san_name.to_owned()]).expect("leaf params");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf = leaf_params.signed_by(&leaf_key, &ca).expect("leaf sign");
    let signing_key = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        leaf_key.serialize_der(),
    )))
    .expect("rustls signing key");
    let ck = CertifiedKey::new(
        vec![CertificateDer::from(leaf.der().to_vec())],
        signing_key,
    );
    (pem_block("CERTIFICATE", ca.der().as_ref()), ck)
}

fn issue_leaf_under(
    ca: &CertifiedIssuer<'_, KeyPair>,
    san_name: &str,
) -> CertifiedKey {
    let mut leaf_params = CertificateParams::new(vec![san_name.to_owned()]).expect("leaf params");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf = leaf_params.signed_by(&leaf_key, ca).expect("leaf sign");
    let signing_key = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        leaf_key.serialize_der(),
    )))
    .expect("rustls signing key");
    CertifiedKey::new(
        vec![CertificateDer::from(leaf.der().to_vec())],
        signing_key,
    )
}

fn build_dns_response(query: &[u8], mode: DnsMode, ech_list: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    while pos < query.len() {
        let len = usize::from(query[pos]);
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || pos + len > query.len() {
            return None;
        }
        pos += len;
    }
    if pos + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let q_end = pos + 4;

    let mut resp = Vec::with_capacity(256);
    resp.extend_from_slice(&query[..2]);
    let rcode: u16 = match mode {
        DnsMode::Records | DnsMode::Empty => 0,
        DnsMode::Nxdomain => 3,
        DnsMode::Servfail => 2,
    };
    resp.extend_from_slice(&(0x8180u16 | rcode).to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    let mut ancount = 0u16;
    let mut answer = Vec::new();
    if mode == DnsMode::Records {
        if qtype == 65 {
            ancount = 1;
            let mut rdata = Vec::with_capacity(8 + ech_list.len());
            rdata.extend_from_slice(&1u16.to_be_bytes());
            rdata.push(0);
            rdata.extend_from_slice(&5u16.to_be_bytes());
            rdata.extend_from_slice(&u16::try_from(ech_list.len()).unwrap_or(0).to_be_bytes());
            rdata.extend_from_slice(ech_list);
            answer.extend_from_slice(&[0xc0, 0x0c]);
            answer.extend_from_slice(&65u16.to_be_bytes());
            answer.extend_from_slice(&1u16.to_be_bytes());
            answer.extend_from_slice(&60u32.to_be_bytes());
            answer.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(0).to_be_bytes());
            answer.extend_from_slice(&rdata);
        } else if qtype == 1 {
            ancount = 1;
            answer.extend_from_slice(&[0xc0, 0x0c]);
            answer.extend_from_slice(&1u16.to_be_bytes());
            answer.extend_from_slice(&1u16.to_be_bytes());
            answer.extend_from_slice(&60u32.to_be_bytes());
            answer.extend_from_slice(&4u16.to_be_bytes());
            answer.extend_from_slice(&[127, 0, 0, 1]);
        }
    }
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..q_end]);
    resp.extend_from_slice(&answer);
    Some(resp)
}

async fn handle_h2(io: MockTlsIo, ech_list: Arc<[u8]>) -> io::Result<()> {
    let mut h2 = h2::server::handshake(io)
        .await
        .map_err(io::Error::other)?;
    while let Some(next) = h2.accept().await {
        let (req, mut respond) = next.map_err(io::Error::other)?;
        let ech_list = Arc::clone(&ech_list);
        tokio::spawn(async move {
            let _ = serve_h2_request(req, &mut respond, &ech_list).await;
        });
    }
    Ok(())
}

async fn serve_h2_request(
    req: Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<Bytes>,
    ech_list: &[u8],
) -> io::Result<()> {
    let path = req.uri().path().to_owned();
    let mut body_stream = req.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = body_stream.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        let len = chunk.len();
        body.extend_from_slice(chunk.chunk());
        let _ = body_stream.flow_control().release_capacity(len);
    }

    let (status, content_type, resp_bytes): (StatusCode, &str, Vec<u8>) = match path.as_str() {
        "/dns-query" => {
            if let Some(dns_resp) = build_dns_response(&body, DnsMode::Records, ech_list) {
                (StatusCode::OK, "application/dns-message", dns_resp)
            } else {
                (StatusCode::BAD_REQUEST, "text/plain", b"bad dns query".to_vec())
            }
        }
        "/ruleset.txt" => (StatusCode::OK, "text/plain", b"127.0.0.1/32\n".to_vec()),
        _ => (StatusCode::OK, "application/json", br#"{"ok":true}"#.to_vec()),
    };

    let response = Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("content-length", resp_bytes.len())
        .body(())
        .map_err(io::Error::other)?;
    let mut send = respond.send_response(response, false).map_err(io::Error::other)?;
    send.send_data(Bytes::from(resp_bytes), true)
        .map_err(io::Error::other)?;
    Ok(())
}

async fn handle_http1(io: MockTlsIo, ech_list: Arc<[u8]>) -> io::Result<()> {
    let mut reader = BufReader::new(io);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(());
    };
    let target = parts.next().unwrap_or("/");
    let mut content_length = 0usize;
    loop {
        let mut header_line = String::new();
        let hn = reader.read_line(&mut header_line).await?;
        if hn == 0 || header_line == "\r\n" || header_line == "\n" {
            break;
        }
        if let Some((name, val)) = header_line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = val.trim().parse::<usize>().unwrap_or(0);
        }
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let addr: SocketAddr = target.parse().map_err(io::Error::other)?;
        if addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            let mut inner = reader.into_inner();
            inner
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await?;
            inner.flush().await?;
            return Ok(());
        }
        let mut upstream = TcpStream::connect(addr).await?;
        let mut inner = reader.into_inner();
        inner
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        inner.flush().await?;
        let _ = tokio::io::copy_bidirectional(&mut inner, &mut upstream).await;
        return Ok(());
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await?;
    }
    let (status, content_type, resp_bytes) = if target == "/dns-query" {
        if let Some(dns_resp) = build_dns_response(&body, DnsMode::Records, &ech_list) {
            ("200 OK", "application/dns-message", dns_resp)
        } else {
            ("400 Bad Request", "text/plain", b"bad dns query".to_vec())
        }
    } else if target == "/ruleset.txt" {
        ("200 OK", "text/plain", b"127.0.0.1/32\n".to_vec())
    } else {
        ("200 OK", "application/json", br#"{"ok":true}"#.to_vec())
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_bytes.len()
    );
    let io = reader.get_mut();
    io.write_all(header.as_bytes()).await?;
    io.write_all(&resp_bytes).await?;
    io.flush().await?;
    io.shutdown().await?;
    Ok(())
}

type ServerMaterials = (String, Vec<u8>, Vec<u8>, Arc<ServerConfig>);

fn build_server_materials(
    opts: &Options,
    obs_path: &std::path::Path,
) -> Result<ServerMaterials, Box<dyn std::error::Error>> {
    let mut trusted_ca_params = CertificateParams::new(vec![]).expect("CA params");
    trusted_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    trusted_ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Weneed Mock ECH Root CA");
    let trusted_ca =
        CertifiedIssuer::self_signed(trusted_ca_params, KeyPair::generate()?).expect("trusted CA");
    let ca_pem = pem_block("CERTIFICATE", trusted_ca.der().as_ref());

    let inner_ck = issue_leaf_under(&trusted_ca, &opts.inner_name);
    let outer_ck = if opts.untrusted_outer_ca {
        issue_ca_and_leaf("Untrusted Outer CA", &opts.outer_name).1
    } else {
        issue_leaf_under(&trusted_ca, &opts.outer_name)
    };

    let mut resolver = ResolvesServerCertUsingSni::new();
    resolver.add(&opts.outer_name, outer_ck)?;
    resolver.add(&opts.inner_name, inner_ck)?;

    let suite = ALL_SUPPORTED_SUITES[0];
    let (server_public_key, server_secret_key) = suite.generate_key_pair()?;
    let active_ech_list = ServerEchConfig::encode_v18_config_list(
        17,
        suite,
        server_public_key.0.as_ref(),
        32,
        &opts.outer_name,
    )?;
    let client_ech_list = if opts.wrong_initial_key {
        let (wrong_public_key, _) = suite.generate_key_pair()?;
        ServerEchConfig::encode_v18_config_list(
            99,
            suite,
            wrong_public_key.0.as_ref(),
            32,
            &opts.outer_name,
        )?
    } else {
        active_ech_list.clone()
    };

    let obs_log = Arc::new(Mutex::new(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(obs_path)?,
    ));
    let obs_cb: Arc<dyn Fn(&ServerEchObservation) + Send + Sync> = {
        let obs_log = Arc::clone(&obs_log);
        Arc::new(move |obs: &ServerEchObservation| {
            let entry = serde_json::json!({
                "outer_sni": obs.outer_sni,
                "outer_alpn": obs.outer_alpn.iter().map(|v| String::from_utf8_lossy(v).into_owned()).collect::<Vec<_>>(),
                "inner_sni": obs.inner_sni,
                "inner_alpn": obs.inner_alpn.iter().map(|v| String::from_utf8_lossy(v).into_owned()).collect::<Vec<_>>(),
                "accepted": obs.accepted,
            });
            if let Ok(mut guard) = obs_log.lock() {
                let _ = writeln!(guard, "{entry}");
                let _ = guard.flush();
            }
        })
    };
    let server_ech = Arc::new(ServerEchConfig::from_config_list_bytes(
        &active_ech_list,
        suite,
        server_secret_key,
        Some(&active_ech_list),
        Some(obs_cb),
    )?);

    let mut server_config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(resolver));
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    server_config.ech_config = Some(server_ech);
    Ok((ca_pem, active_ech_list, client_ech_list, Arc::new(server_config)))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = Options::from_args()?;
    fs::create_dir_all(&opts.out_dir)?;
    let obs_path = opts.out_dir.join("observations.jsonl");
    let _ = fs::remove_file(&obs_path);
    let (ca_pem, active_ech_list, client_ech_list, server_config) =
        build_server_materials(&opts, &obs_path)?;

    let dns_listen: Option<SocketAddr> = if opts.enable_dns_udp {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let dns_addr = udp.local_addr()?;
        let mode = opts.dns_mode;
        let dns_ech = Arc::<[u8]>::from(client_ech_list.clone());
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((len, peer)) = udp.recv_from(&mut buf) {
                if let Some(resp) = build_dns_response(&buf[..len], mode, &dns_ech) {
                    let _ = udp.send_to(&resp, peer);
                }
            }
        });
        Some(dns_addr)
    } else {
        None
    };

    let ca_pem_path = opts.out_dir.join("ca.pem");
    let ech_pem_path = opts.out_dir.join("ech.pem");
    let wrong_ech_pem_path = opts.out_dir.join("wrong-ech.pem");
    fs::write(&ca_pem_path, ca_pem)?;
    fs::write(&ech_pem_path, pem_ech_list(&client_ech_list))?;
    fs::write(&wrong_ech_pem_path, pem_ech_list(&active_ech_list))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_io()
        .enable_time()
        .build()?;

    let listener = rt.block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
    let listen_addr = listener.local_addr()?;
    let ech_b64 = Base64::encode_string(&client_ech_list);
    let active_ech_b64 = Base64::encode_string(&active_ech_list);

    let ready = serde_json::json!({
        "listen": listen_addr.to_string(),
        "dns_listen": dns_listen.map(|a| a.to_string()),
        "ca_pem_path": ca_pem_path.to_string_lossy(),
        "ech_pem_path": ech_pem_path.to_string_lossy(),
        "ech_b64": ech_b64,
        "active_ech_b64": active_ech_b64,
        "obs_log_path": obs_path.to_string_lossy(),
        "outer_name": opts.outer_name,
        "inner_name": opts.inner_name,
    });
    fs::write(opts.out_dir.join("ready.json"), serde_json::to_string_pretty(&ready)?)?;
    println!("READY {ready}");
    io::stdout().flush()?;

    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    thread::spawn(move || {
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        let _ = stop_tx.send(());
    });

    let active_ech_arc = Arc::<[u8]>::from(active_ech_list);
    rt.block_on(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let cfg = Arc::clone(&server_config);
                    let ech_arc = Arc::clone(&active_ech_arc);
                    tokio::spawn(async move {
                        let Ok(conn) = ServerConnection::new(cfg) else { return };
                        let mut tls = MockTlsIo {
                            stream,
                            conn,
                            eof: false,
                            closed_notify: false,
                        };
                        if complete_handshake(&mut tls).await.is_err() {
                            return;
                        }
                        if tls.conn.alpn_protocol() == Some(b"h2") {
                            let _ = handle_h2(tls, ech_arc).await;
                        } else {
                            let _ = handle_http1(tls, ech_arc).await;
                        }
                    });
                }
            }
        }
    });

    Ok(())
}
