// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Issue once through a local SOCKS detour, then restart with the issuer offline.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use serde_json::{Value, json};
use weneed_config_adapter::{CertKeyType, ISSUED_CERTIFICATE_DIRECTORY};

use super::{
    build_ca_cert_with_key, build_leaf_cert_with_aia_ocsp, rustls_connect_sni,
    sign_spki_cert_with_ca, start_native_core,
};
use crate::cert_crypto::{DerReader, ManagedSigningKey, SanEntry};

const DOMAIN: &str = "origin.cf.test";
const TOKEN: &str = "origin-fixture-only";
const BOUND: Duration = Duration::from_secs(45);

fn endpoint(ca: &CertificateDer<'_>, signer: &ManagedSigningKey) -> Arc<rustls::ServerConfig> {
    let (_, _, chain, key) = build_leaf_cert_with_aia_ocsp(
        ca.as_ref(),
        signer,
        &[SanEntry::Dns("api.cloudflare.com".to_owned())],
        None,
        201,
        86_400,
    );
    let certs =
        crate::raw_tls_config::certificates(chain.as_bytes(), 8).expect("mock server chain");
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("mock API key");
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("mock endpoint"),
    )
}

fn acknowledge_detour(stream: &mut TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(BOUND))?;
    stream.set_write_timeout(Some(BOUND))?;
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting)?;
    assert_eq!(greeting, [5, 1, 0], "SOCKS method list");
    stream.write_all(&[5, 0])?;
    let mut request = [0; 5];
    stream.read_exact(&mut request)?;
    assert_eq!(&request[..4], &[5, 1, 0, 3], "domain CONNECT");
    let mut host = vec![0; usize::from(request[4])];
    stream.read_exact(&mut host)?;
    let mut port = [0; 2];
    stream.read_exact(&mut port)?;
    assert_eq!(host, b"api.cloudflare.com");
    assert_eq!(u16::from_be_bytes(port), 443);
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
}

fn receive_request(input: impl Read) -> io::Result<Value> {
    let mut reader = BufReader::new(input.take(128 * 1024));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    assert!(
        line.starts_with("POST /client/v4/certificates HTTP/1."),
        "origin request"
    );
    let mut size = None;
    let mut authorized = false;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').expect("header");
        if name.eq_ignore_ascii_case("authorization") {
            assert!(!authorized, "duplicate authorization");
            authorized = value.trim().strip_prefix("Bearer ") == Some(TOKEN);
            assert!(authorized, "synthetic authorization");
        } else if name.eq_ignore_ascii_case("content-length") {
            assert!(size.is_none(), "single length header");
            size = Some(value.trim().parse::<usize>().expect("body length"));
        }
    }
    assert!(authorized, "missing fixture authorization");
    let n = size.expect("body");
    assert!((1..=64 * 1024).contains(&n), "bounded request");
    let mut bytes = vec![0; n];
    reader.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes).expect("certificate request"))
}

fn sign_request(request: &Value, ca: &CertificateDer<'_>, signer: &ManagedSigningKey) -> String {
    assert_eq!(request["hostnames"], json!([DOMAIN]));
    assert_eq!(request["requested_validity"], 365);
    let csr = request["csr"].as_str().expect("CSR");
    let base64: String = csr
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = Base64::decode_vec(&base64).expect("CSR encoding");
    let mut outer = DerReader::new(&der);
    let mut csr = DerReader::new(outer.expect_tag(0x30).expect("CSR sequence"));
    let mut info = DerReader::new(csr.expect_tag(0x30).expect("CSR info"));
    info.read_tlv().expect("version");
    info.read_tlv().expect("subject");
    let (_, public, _) = info.read_tlv_with_raw().expect("subject public key");
    assert_eq!(public.first(), Some(&0x30), "subject public key info");
    sign_spki_cert_with_ca(ca.as_ref(), signer, public, DOMAIN, 999, 365 * 86_400)
}

fn issue(
    mut stream: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    ca: &CertificateDer<'_>,
    signer: &ManagedSigningKey,
) -> io::Result<Vec<u8>> {
    acknowledge_detour(&mut stream)?;
    let mut server = rustls::ServerConnection::new(tls).expect("mock API connection");
    let mut wire = rustls::Stream::new(&mut server, &mut stream);
    let request = receive_request(&mut wire)?;
    let cert = sign_request(&request, ca, signer);
    let issued = crate::raw_tls_config::certificates(cert.as_bytes(), 8).expect("issued leaf");
    let response =
        json!({"success":true,"errors":[],"result":{"id":"test-origin","certificate":cert}})
            .to_string();
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.len()
    );
    wire.write_all(headers.as_bytes())?;
    wire.write_all(response.as_bytes())?;
    wire.flush()?;
    Ok(issued.first().expect("nonempty chain").as_ref().to_vec())
}

fn provider(
    listener: &TcpListener,
    stop: &mpsc::Receiver<()>,
    tls: &Arc<rustls::ServerConfig>,
    root: &CertificateDer<'_>,
    signer: &ManagedSigningKey,
) -> io::Result<Vec<u8>> {
    listener.set_nonblocking(true)?;
    let mut issued = None;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                assert!(issued.is_none(), "one cold issuance only");
                issued = Some(issue(stream, Arc::clone(tls), root, signer)?);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                match stop.recv_timeout(Duration::from_millis(10)) {
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            Err(e) => return Err(e),
        }
    }
    issued.ok_or_else(|| io::Error::other("no request reached the local issuer"))
}

fn host_config(dir: &Path, ca: &str, proxy: u16, port: u16) -> String {
    json!({
        "general":{"schema":{"major":1,"minor":0},"trust":{"caCerts":[ca]}},
        "certificates":[{"tag":"origin","type":"cloudflareOriginCa","settings":{
            "domains":[DOMAIN],"apiToken":TOKEN,"keyType":"p256","validityDays":365,
            "dataDir":dir,"detour":"socks-out"
        }}],
        "inbound":[{"tag":"cf-in","protocol":"socks","listen":{"address":"127.0.0.1","port":port},
            "settings":{"udpRelay":false},"security":{"type":"tls","settings":{
                "rejectUnknownSni":true,"certificates":[{"provider":"origin"}]
            }}
        }],
        "outbound":[{"tag":"direct","protocol":"direct"},
            {"tag":"socks-out","protocol":"socks","server":{"address":"127.0.0.1","port":proxy}}],
        "route":{"final":"direct"}
    })
    .to_string()
}

fn serve_leaf(
    dir: &Path,
    ca: &CertificateDer<'static>,
    trust: &str,
    proxy: u16,
    cold: bool,
) -> Vec<u8> {
    let reservation = crate::test_ports::reserve_v4_tcp().expect("frontend reservation");
    let address = reservation.local_addr().expect("address");
    let cfg = host_config(dir, trust, proxy, address.port());
    drop(reservation);
    let core = start_native_core(&cfg, dir.parent().expect("test root"));
    let deadline = Instant::now() + BOUND;
    let offered = loop {
        match rustls_connect_sni(address, ca.clone(), DOMAIN, &[]) {
            Ok((chain, _, _)) => {
                break chain
                    .first()
                    .expect("offered certificate")
                    .as_ref()
                    .to_vec();
            }
            Err(error) => {
                assert!(
                    cold && Instant::now() < deadline,
                    "provider readiness: {error}"
                );
                thread::park_timeout(Duration::from_millis(25));
            }
        }
    };
    let report = core.shutdown().expect("host shutdown");
    assert!(report.is_clean(), "origin host cleanup");
    assert_eq!(
        report.platform().connects_started(),
        usize::from(cold),
        "the detour must be dialed once on first issuance and never on a warm restart"
    );
    let selected = dir.join(ISSUED_CERTIFICATE_DIRECTORY).join("current");
    assert!(selected.is_file() && selected.metadata().expect("current selection").len() > 0);
    for flat in ["cert.pem", "cert.key", "cert.meta.json"] {
        assert!(
            !dir.join(flat).try_exists().expect("check old layout"),
            "unexpected legacy publication"
        );
    }
    offered
}

pub(super) fn exercise() {
    let folder = crate::rule_set_runtime_tests::TempDirGuard::new("origin-issuance");
    let dir = folder.path().join("cf-data");
    std::fs::create_dir(&dir).expect("provider storage");
    let signer = ManagedSigningKey::generate(CertKeyType::P256).expect("test issuer");
    let (ca, trust) = build_ca_cert_with_key("Mock Cloudflare Root", &signer);
    let tls = endpoint(&ca, &signer);
    let service = crate::test_ports::reserve_v4_tcp().expect("local issuer");
    let proxy = service.local_addr().expect("SOCKS port").port();
    let issued = thread::scope(|scope| {
        let (stop, shutdown) = mpsc::channel();
        let anchor = &ca;
        let signing = &signer;
        let listener = &service;
        let authority = scope.spawn(move || provider(listener, &shutdown, &tls, anchor, signing));
        let first = serve_leaf(&dir, &ca, &trust, proxy, true);
        drop(stop);
        let leaf = authority
            .join()
            .expect("issuer thread")
            .expect("one issuance");
        assert!(
            first == leaf,
            "live endpoint did not present the issued leaf"
        );
        first
    });
    // The issuer is offline. Retain only the bound socket so that no other
    // fixture can reuse the port, and check for an unexpected connection.
    let next = serve_leaf(&dir, &ca, &trust, proxy, false);
    assert_eq!(
        service
            .accept()
            .expect_err("no queued warm issuance")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(
        next == issued,
        "offline restart must present exactly the first certificate"
    );
}
