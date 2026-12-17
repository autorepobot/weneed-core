#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "udp-relay",
    feature = "transport-quic",
    feature = "transport-xhttp-h3",
    feature = "transport-hysteria2",
    feature = "transport-tuic"
))]

#[path = "support/dns_listener_port.rs"]
mod dns_listener_port;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ED25519, PKCS_RSA_SHA256, SignatureAlgorithm,
};
use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d6b_e2e_{name}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_v4_tcp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_tcp_port()
}

fn free_v4_udp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_udp_port()
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(usize::from);
        let b2 = chunk.get(2).copied().map(usize::from);
        b64.push(TABLE[b0 >> 2] as char);
        b64.push(TABLE[((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4)] as char);
        if let Some(v1) = b1 {
            b64.push(TABLE[((v1 & 0x0f) << 2) | (b2.unwrap_or(0) >> 6)] as char);
        } else {
            b64.push('=');
        }
        if let Some(v2) = b2 {
            b64.push(TABLE[v2 & 0x3f] as char);
        } else {
            b64.push('=');
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("utf8"));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct LoopbackPki {
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

fn write_pki(dir: &Path, prefix: &str, domain: &str, alg: &'static SignatureAlgorithm) -> LoopbackPki {
    let ca_key = KeyPair::generate_for(alg).expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA cert");

    let srv_key = KeyPair::generate_for(alg).expect("server key");
    let mut srv_params = CertificateParams::new(vec![
        domain.to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .expect("server params");
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).expect("sign leaf");

    let ca_path = dir.join(format!("{prefix}_ca.pem"));
    let cert_path = dir.join(format!("{prefix}_cert.pem"));
    let key_path = dir.join(format!("{prefix}_key.pem"));
    std::fs::write(&ca_path, der_to_pem("CERTIFICATE", issuer.der().as_ref())).expect("write ca");
    std::fs::write(&cert_path, der_to_pem("CERTIFICATE", leaf.der().as_ref())).expect("write cert");
    std::fs::write(&key_path, der_to_pem("PRIVATE KEY", &srv_key.serialize_der())).expect("write key");

    LoopbackPki {
        ca: ca_path,
        cert: cert_path,
        key: key_path,
    }
}

struct EchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo");
        let port = listener.local_addr().expect("echo addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d6b-echo".to_owned())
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
            .expect("spawn echo");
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

type CapturedFlowLog = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

struct UdpCaptureProxy {
    port: u16,
    captured_c2s: CapturedFlowLog,
    captured_s2c: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl UdpCaptureProxy {
    fn start(target_port: u16) -> Self {
        let front = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind proxy front");
        let back = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind proxy back");
        let port = front.local_addr().expect("proxy addr").port();
        front.set_nonblocking(true).expect("front nonblocking");
        back.set_nonblocking(true).expect("back nonblocking");
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, target_port));

        let captured_c2s: CapturedFlowLog = Arc::new(Mutex::new(Vec::new()));
        let captured_s2c: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_log = Arc::clone(&captured_c2s);
        let s2c_log = Arc::clone(&captured_s2c);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let join = thread::Builder::new()
            .name("d6b-udp-capture".to_owned())
            .spawn(move || {
                let mut client_addr: Option<SocketAddr> = None;
                let mut buf = vec![0u8; 65_535];
                while !stop_flag.load(Ordering::Acquire) {
                    let mut activity = false;
                    while let Ok((n, from)) = front.recv_from(&mut buf) {
                        activity = true;
                        client_addr = Some(from);
                        captured_log
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push((from, buf[..n].to_vec()));
                        let _ = back.send_to(&buf[..n], target);
                    }
                    while let Ok((n, _)) = back.recv_from(&mut buf) {
                        activity = true;
                        s2c_log
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(buf[..n].to_vec());
                        if let Some(cli) = client_addr {
                            let _ = front.send_to(&buf[..n], cli);
                        }
                    }
                    if !activity {
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            })
            .expect("spawn udp capture");

        Self {
            port,
            captured_c2s,
            captured_s2c,
            stop,
            join: Some(join),
        }
    }

    fn snapshot_c2s(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.captured_c2s
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn snapshot_s2c_len(&self) -> usize {
        self.captured_s2c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

impl Drop for UdpCaptureProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn test_policy(establishment_secs: u64) -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let establishment = Duration::from_secs(establishment_secs);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(establishment.min(Duration::from_secs(10)), poll).expect("hs policy"),
        establishment,
        poll,
    )
    .expect("session policy");
    let listener =
        SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(10), session).expect("listener");
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(15))
        .expect("host policy")
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 2,
            max_streams_per_connection: 64,
        })
}

fn start_core(cfg_json: &str, dir: &Path, establishment_secs: u64) -> CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).expect("load config");
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        platform,
        test_policy(establishment_secs),
    )
    .prepare()
    .expect("prepare core")
    .start()
    .expect("start core")
}

fn socks5_tcp_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet)?;
    if greet != [0x05, 0x00] {
        return Err(std::io::Error::other("socks5 greeting failed"));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks5 reply error 0x{:02x}", rep[1])));
    }
    s.write_all(payload)?;
    s.flush()?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out)?;
    Ok(out)
}

fn wait_for_socks5_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last_err = None;
    while Instant::now() < deadline {
        match socks5_tcp_echo(socks_port, target_port, payload) {
            Ok(out) => return out,
            Err(err) => {
                last_err = Some(err);
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    panic!("SOCKS5 echo never succeeded: {last_err:?}");
}

// =========================================================================
// RFC 9001 QUIC Initial Wire Decryption & Chrome Parrot Assertions
// =========================================================================

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<(u64, usize)> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    if buf.len() < *pos + len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[*pos + 1..*pos + len] {
        val = (val << 8) | u64::from(b);
    }
    *pos += len;
    Some((val, len))
}

fn read_u16(buf: &[u8], pos: &mut usize) -> u16 {
    let val = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    val
}

fn assert_chrome_quic_wire(datagrams: &[(SocketAddr, Vec<u8>)], expected_alpn: &[&[u8]]) {
    assert_chrome_quic_wire_with_aes(
        datagrams,
        expected_alpn,
        rustls::crypto::has_aes_gcm_hardware(),
    );
}

fn assert_chrome_quic_wire_with_aes(
    datagrams: &[(SocketAddr, Vec<u8>)],
    expected_alpn: &[&[u8]],
    aes_hardware: bool,
) {
    let mut by_client: BTreeMap<SocketAddr, Vec<&[u8]>> = BTreeMap::new();
    for (from, dgram) in datagrams {
        by_client.entry(*from).or_default().push(dgram.as_slice());
    }
    assert!(
        !by_client.is_empty(),
        "expected at least one captured client QUIC flow"
    );
    for flow in by_client.values() {
        assert_chrome_quic_wire_single_flow(flow, expected_alpn, aes_hardware);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "single-flow RFC 9001 Initial decryptor and Chrome QUIC Parrot wire verifier"
)]
fn assert_chrome_quic_wire_single_flow(
    datagrams: &[&[u8]],
    expected_alpn: &[&[u8]],
    aes_hardware: bool,
) {
    let suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        rustls::SupportedCipherSuite::Tls13(s) => s.quic_suite().expect("QUIC initial suite"),
        rustls::SupportedCipherSuite::Tls12(_) => unreachable!(),
    };

    let mut initial_count = 0usize;
    let mut crypto_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut initial_keys: Option<rustls::quic::Keys> = None;
    let mut retry_applied = false;

    for dgram in datagrams {
        let mut off = 0usize;
        while off < dgram.len() {
            let first_enc = dgram[off];
            if (first_enc & 0x80) == 0 {
                break;
            }
            let pkt_type = (first_enc & 0x30) >> 4;
            if dgram.len() < off + 7 {
                break;
            }
            let version = u32::from_be_bytes([
                dgram[off + 1],
                dgram[off + 2],
                dgram[off + 3],
                dgram[off + 4],
            ]);
            let dcid_len = usize::from(dgram[off + 5]);
            let dcid_start = off + 6;
            let scid_len_pos = dcid_start + dcid_len;
            if dgram.len() <= scid_len_pos {
                break;
            }
            let dcid = &dgram[dcid_start..scid_len_pos];
            let scid_len = usize::from(dgram[scid_len_pos]);
            let mut pos = scid_len_pos + 1 + scid_len;
            if dgram.len() < pos {
                break;
            }

            if pkt_type == 0 {
                assert_eq!(dgram.len(), 1250, "Chrome QUIC Initial UDP payload must be 1250B");
                assert_eq!(version, 1, "must be QUIC v1");
                if initial_keys.is_none() {
                    assert_eq!(dcid.len(), 8, "Chrome QUIC initial DCID must be 8B");
                }
                assert_eq!(scid_len, 0, "Chrome QUIC client SCID must be 0B");

                let (token_len, _) = read_quic_varint(dgram, &mut pos).expect("token_len");
                pos += usize::try_from(token_len).expect("usize");
                let (pkt_len, _) = read_quic_varint(dgram, &mut pos).expect("pkt_len");
                let pkt_len = usize::try_from(pkt_len).expect("usize");
                let pn_offset = pos;
                let pkt_end = pn_offset + pkt_len;

                // RFC 9001 Section 5.2: Initial secrets are derived from the first client Initial
                // DCID, and recomputed ONCE from the Retry SCID on the first Initial carrying a
                // Retry token (subsequent Initial ACKs keep the Retry token and the Retry keys
                // even after DCID updates to the server's chosen SCID).
                if initial_keys.is_none() {
                    initial_keys = Some(suite.keys(
                        dcid,
                        rustls::Side::Server,
                        rustls::quic::Version::V1,
                    ));
                    retry_applied = token_len > 0;
                } else if token_len > 0 && !retry_applied {
                    retry_applied = true;
                    crypto_chunks.clear();
                    initial_keys = Some(suite.keys(
                        dcid,
                        rustls::Side::Server,
                        rustls::quic::Version::V1,
                    ));
                }
                let keys = initial_keys.as_ref().expect("initial keys");
                let sample = &dgram[pn_offset + 4..pn_offset + 4 + keys.remote.header.sample_len()];
                let mut first = first_enc;
                let mut pn_scratch = [
                    dgram[pn_offset],
                    dgram[pn_offset + 1],
                    dgram[pn_offset + 2],
                    dgram[pn_offset + 3],
                ];
                keys.remote
                    .header
                    .decrypt_in_place(sample, &mut first, &mut pn_scratch)
                    .expect("unmask header");
                let pn_len = usize::from(first & 0x03) + 1;
                assert_eq!(pn_len, 1, "Initial PN must be 1 byte");
                let pn = u64::from(pn_scratch[0]);

                let mut header = dgram[off..pn_offset + pn_len].to_vec();
                header[0] = first;
                header[pn_offset - off] = pn_scratch[0];
                let mut payload = dgram[pn_offset + pn_len..pkt_end].to_vec();
                let plaintext = keys
                    .remote
                    .packet
                    .decrypt_in_place(pn, &header, &mut payload)
                    .expect("decrypt Initial");

                let mut fpos = 0usize;
                while fpos < plaintext.len() {
                    let (ft, _) = read_quic_varint(plaintext, &mut fpos).expect("frame type");
                    match ft {
                        0x00 | 0x01 => {}
                        0x06 => {
                            let (c_off, _) = read_quic_varint(plaintext, &mut fpos).expect("off");
                            let (c_len, _) = read_quic_varint(plaintext, &mut fpos).expect("len");
                            let c_len = usize::try_from(c_len).expect("usize");
                            crypto_chunks
                                .entry(c_off)
                                .or_insert_with(|| plaintext[fpos..fpos + c_len].to_vec());
                            fpos += c_len;
                        }
                        0x02 | 0x03 => {
                            let _ = read_quic_varint(plaintext, &mut fpos);
                            let _ = read_quic_varint(plaintext, &mut fpos);
                            let (rc, _) = read_quic_varint(plaintext, &mut fpos).expect("rc");
                            let _ = read_quic_varint(plaintext, &mut fpos);
                            for _ in 0..rc {
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                let _ = read_quic_varint(plaintext, &mut fpos);
                            }
                            if ft == 0x03 {
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                let _ = read_quic_varint(plaintext, &mut fpos);
                            }
                        }
                        other => panic!("unexpected Initial frame 0x{other:x}"),
                    }
                }
                initial_count += 1;
                off = pkt_end;
            } else {
                let Some((pkt_len, _)) = read_quic_varint(dgram, &mut pos) else {
                    break;
                };
                off = pos.saturating_add(usize::try_from(pkt_len).unwrap_or(dgram.len()));
            }
        }
    }

    assert!(initial_count >= 2, "expected >=2 Initial packets for Chrome ML-KEM CH, got {initial_count}");
    let mut crypto = Vec::new();
    for (offset, data) in crypto_chunks {
        let offset_u = usize::try_from(offset).expect("usize");
        if offset_u == crypto.len() {
            crypto.extend_from_slice(&data);
        } else if offset_u < crypto.len() {
            let overlap = crypto.len() - offset_u;
            if overlap < data.len() {
                crypto.extend_from_slice(&data[overlap..]);
            }
        }
    }

    assert_eq!(crypto[0], 0x01, "expected TLS ClientHello");
    let hello_body_len =
        (usize::from(crypto[1]) << 16) | (usize::from(crypto[2]) << 8) | usize::from(crypto[3]);
    let body = &crypto[4..4 + hello_body_len];
    let mut pos = 2 + 32; // legacy_version + random
    let sid_len = usize::from(body[pos]);
    assert_eq!(sid_len, 0, "empty session_id");
    pos += 1;
    let suites_byte_len = usize::from(read_u16(body, &mut pos));
    let suites: Vec<u16> = body[pos..pos + suites_byte_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect();
    let expected_suites = if aes_hardware {
        vec![0x1301, 0x1302, 0x1303]
    } else {
        vec![0x1303, 0x1301, 0x1302]
    };
    assert_eq!(
        suites, expected_suites,
        "Chrome QUIC suites must follow aes_hardware={aes_hardware}"
    );
    pos += suites_byte_len;
    let compression_len = usize::from(body[pos]);
    pos += 1 + compression_len;
    let exts_len = usize::from(read_u16(body, &mut pos));
    let exts_end = pos + exts_len;
    let mut exts: BTreeMap<u16, &[u8]> = BTreeMap::new();
    while pos < exts_end {
        let id = read_u16(body, &mut pos);
        let len = usize::from(read_u16(body, &mut pos));
        assert!(exts.insert(id, &body[pos..pos + len]).is_none());
        pos += len;
    }

    // Check sigalgs omit Ed25519 (0x0807), supported_versions == [0x0304], GREASE ECH present, ALPN/ALPS match.
    let sig_body = exts[&0x000d];
    let sigalgs: Vec<u16> = sig_body[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect();
    assert!(!sigalgs.contains(&0x0807), "Chrome QUIC CH must not offer Ed25519");
    assert_eq!(exts[&0x002b], &[2, 0x03, 0x04], "TLS 1.3 only");
    let ech_ext = exts[&0xfe0d];
    let ech_aead = u16::from_be_bytes([ech_ext[3], ech_ext[4]]);
    let expected_aead = if aes_hardware { 0x0001 } else { 0x0003 };
    assert_eq!(
        ech_aead, expected_aead,
        "Chrome QUIC GREASE ECH AEAD 0x{ech_aead:04x} must match aes_hardware={aes_hardware}"
    );
    assert!(!exts.contains_key(&0x0029), "no PSK");
    assert!(!exts.contains_key(&0x002a), "no early_data");

    let parse_proto_list = |raw: &[u8]| -> Vec<Vec<u8>> {
        let mut p = 2usize;
        let mut out = Vec::new();
        while p < raw.len() {
            let l = usize::from(raw[p]);
            p += 1;
            out.push(raw[p..p + l].to_vec());
            p += l;
        }
        out
    };
    let expected_protos: Vec<Vec<u8>> = expected_alpn.iter().map(|p| (*p).to_vec()).collect();
    assert_eq!(parse_proto_list(exts[&0x0010]), expected_protos);
    assert_eq!(parse_proto_list(exts[&0x44cd]), expected_protos);

    // Parse Transport Parameters (0x0039)
    let tp_raw = exts[&0x0039];
    let mut tp_pos = 0usize;
    let mut known: BTreeMap<u64, &[u8]> = BTreeMap::new();
    let mut grease_seen = 0usize;
    while tp_pos < tp_raw.len() {
        let (id, id_len) = read_quic_varint(tp_raw, &mut tp_pos).expect("tp id");
        let (vlen, _) = read_quic_varint(tp_raw, &mut tp_pos).expect("tp len");
        let vlen = usize::try_from(vlen).expect("usize");
        let val = &tp_raw[tp_pos..tp_pos + vlen];
        tp_pos += vlen;
        if id >= (1u64 << 30) && id % 31 == 27 {
            assert_eq!(id_len, 8);
            assert!(val.len() <= 15);
            grease_seen += 1;
        } else {
            known.insert(id, val);
        }
    }
    assert_eq!(grease_seen, 1, "expected 1 Chrome GREASE TP");
    assert_eq!(known.len(), 12, "expected 12 known + 1 GREASE = 13 Chrome TPs");
    let tp_vi = |k: u64| -> u64 {
        let mut p = 0usize;
        read_quic_varint(known[&k], &mut p).expect("varint").0
    };
    assert_eq!(tp_vi(0x01), 30_000);
    assert_eq!(tp_vi(0x03), 1472);
    assert_eq!(tp_vi(0x04), 15_728_640);
    assert_eq!(tp_vi(0x05), 6_291_456);
    assert_eq!(tp_vi(0x06), 6_291_456);
    assert_eq!(tp_vi(0x07), 6_291_456);
    assert_eq!(tp_vi(0x08), 100);
    assert_eq!(tp_vi(0x09), 103);
    assert_eq!(known[&0x0f], b"");
    assert_eq!(known[&0x11].len(), 12);
    assert_eq!(tp_vi(0x20), 65_536);
    assert_eq!(known[&0x3128], b"ORIG");
    for omitted in [0x0a_u64, 0x0b, 0x0c, 0x0e, 0x2ab2, 0xff04_de1b] {
        assert!(!known.contains_key(&omitted), "omitted TP 0x{omitted:x} leaked");
    }
}

fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        pkt.push(u8::try_from(label.len()).expect("label len"));
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

fn query_udp_dns_a(dns_port: u16, domain: &str) -> std::io::Result<Option<Ipv4Addr>> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    let query = build_dns_a_query(0x4242, domain);
    sock.send_to(&query, (Ipv4Addr::LOCALHOST, dns_port))?;
    let mut buf = [0u8; 512];
    let (n, _) = sock.recv_from(&mut buf)?;
    if n < 12 {
        return Ok(None);
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if ancount == 0 {
        let rcode = buf[3] & 0x0f;
        return Err(std::io::Error::other(format!("dns rcode={rcode} ancount=0 len={n}")));
    }
    // Extract trailing 4 bytes of first A record (RDLENGTH=4 at n-6..n-4, RDATA at n-4..n)
    if n >= 16 && buf[n - 6..n - 4] == [0x00, 0x04] {
        return Ok(Some(Ipv4Addr::new(buf[n - 4], buf[n - 3], buf[n - 2], buf[n - 1])));
    }
    Ok(None)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies Hysteria 2 Chrome QUIC Parrot across ECDSA, RSA, Ed25519 fail-closed, and rustls fallback"
)]
fn e2e_hysteria2_chrome_parrot_ecdsa_rsa_ed25519_and_disabled() {
    let dir = TempDirGuard::new("hy2");
    let echo = EchoTcpServer::start();

    // 1. ECDSA P-256 server + Chrome QUIC Parrot + wire capture
    let ecdsa_pki = write_pki(&dir.0, "hy2_ec", "hy2.d6b.test", &PKCS_ECDSA_P256_SHA256);
    let srv_port = free_v4_udp_port();
    let capture = UdpCaptureProxy::start(srv_port);
    let socks_port = free_v4_tcp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "hy2-in",
            "protocol": "hysteria2",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{
                        "certFile": ecdsa_pki.cert.to_string_lossy(),
                        "keyFile": ecdsa_pki.key.to_string_lossy()
                    }]
                }
            },
            "settings": {"users": [{"name": "u1", "password": "d6b-hy2-password"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0, 10);

    let cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [ecdsa_pki.ca.to_string_lossy()]}
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "hy2-out",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": capture.port},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "hy2.d6b.test",
                    "fingerprint": "chrome"
                }
            },
            "settings": {
                "password": "d6b-hy2-password",
                "quic": {"maxIdleTimeoutSecs": 45, "initialPacketSizeBytes": 1350}
            }
        }],
        "route": {"final": "hy2-out"}
    });
    let _cli = start_core(&cli_cfg.to_string(), &dir.0, 10);
    let echoed = wait_for_socks5_echo(socks_port, echo.port, b"hello-hy2-chrome-ecdsa");
    assert_eq!(echoed, b"hello-hy2-chrome-ecdsa");
    assert_chrome_quic_wire(&capture.snapshot_c2s(), &[b"h3"]);

    // 2. RSA-2048 server + Chrome QUIC Parrot succeeds
    let pki_rsa = write_pki(&dir.0, "hy2_rsa", "hy2-rsa.d6b.test", &PKCS_RSA_SHA256);
    let rsa_port = free_v4_udp_port();
    let rsa_socks = free_v4_tcp_port();
    let rsa_srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "hy2-rsa-in",
            "protocol": "hysteria2",
            "listen": {"address": "127.0.0.1", "port": rsa_port},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{
                        "certFile": pki_rsa.cert.to_string_lossy(),
                        "keyFile": pki_rsa.key.to_string_lossy()
                    }]
                }
            },
            "settings": {"users": [{"name": "u1", "password": "d6b-rsa-password"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _rsa_srv = start_core(&rsa_srv_cfg.to_string(), &dir.0, 10);
    let rsa_cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki_rsa.ca.to_string_lossy()]}
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": rsa_socks},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "hy2-rsa-out",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": rsa_port},
            "security": {
                "type": "tls",
                "settings": {"serverName": "hy2-rsa.d6b.test", "fingerprint": "chrome"}
            },
            "settings": {"password": "d6b-rsa-password"}
        }],
        "route": {"final": "hy2-rsa-out"}
    });
    let _rsa_cli = start_core(&rsa_cli_cfg.to_string(), &dir.0, 10);
    assert_eq!(
        wait_for_socks5_echo(rsa_socks, echo.port, b"hello-hy2-chrome-rsa"),
        b"hello-hy2-chrome-rsa"
    );

    // 3. Ed25519 server: Chrome QUIC Parrot fails closed, "rustls" succeeds
    let pki_ed = write_pki(&dir.0, "hy2_ed", "hy2-ed.d6b.test", &PKCS_ED25519);
    let ed_port = free_v4_udp_port();
    let ed_chrome_socks = free_v4_tcp_port();
    let ed_rustls_socks = free_v4_tcp_port();
    let ed_srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "hy2-ed-in",
            "protocol": "hysteria2",
            "listen": {"address": "127.0.0.1", "port": ed_port},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{
                        "certFile": pki_ed.cert.to_string_lossy(),
                        "keyFile": pki_ed.key.to_string_lossy()
                    }]
                }
            },
            "settings": {"users": [{"name": "u1", "password": "d6b-ed-password"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _ed_srv = start_core(&ed_srv_cfg.to_string(), &dir.0, 6);

    let ed_cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki_ed.ca.to_string_lossy()]}
        },
        "inbound": [
            {
                "tag": "socks-chrome",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": ed_chrome_socks},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "socks-rustls",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": ed_rustls_socks},
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [
            {
                "tag": "hy2-chrome",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": ed_port},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "hy2-ed.d6b.test", "fingerprint": "chrome"}
                },
                "settings": {"password": "d6b-ed-password"}
            },
            {
                "tag": "hy2-rustls",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": ed_port},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "hy2-ed.d6b.test", "fingerprint": "rustls"}
                },
                "settings": {"password": "d6b-ed-password"}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-chrome"]}, "action": {"type": "route", "outbound": "hy2-chrome"}},
                {"when": {"inbound": ["socks-rustls"]}, "action": {"type": "route", "outbound": "hy2-rustls"}}
            ],
            "final": "hy2-rustls"
        }
    });
    let _ed_cli = start_core(&ed_cli_cfg.to_string(), &dir.0, 5);
    // First confirm rustls path succeeds against the Ed25519 server.
    assert_eq!(
        wait_for_socks5_echo(ed_rustls_socks, echo.port, b"hello-hy2-rustls-ed25519"),
        b"hello-hy2-rustls-ed25519"
    );
    // Now confirm Chrome Parrot fails closed against the same Ed25519 server.
    assert!(
        socks5_tcp_echo(ed_chrome_socks, echo.port, b"must-fail").is_err(),
        "Hysteria 2 with Chrome QUIC Parrot must fail closed against Ed25519 server"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies TUIC Chrome QUIC Parrot wire format, 0-RTT suppression, Ed25519 fail-closed, and rustls fallback"
)]
fn e2e_tuic_chrome_parrot_wire_verified_and_ed25519_fail_closed() {
    let dir = TempDirGuard::new("tuic");
    let echo = EchoTcpServer::start();

    let pki = write_pki(&dir.0, "tuic_ec", "tuic.d6b.test", &PKCS_ECDSA_P256_SHA256);
    let srv_port = free_v4_udp_port();
    let capture = UdpCaptureProxy::start(srv_port);
    let socks_port = free_v4_tcp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tuic-in",
            "protocol": "tuic",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{
                        "certFile": pki.cert.to_string_lossy(),
                        "keyFile": pki.key.to_string_lossy()
                    }]
                }
            },
            "settings": {"users": [{"uuid": TEST_UUID, "password": "tuic-d6b-password"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0, 10);

    let cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki.ca.to_string_lossy()]}
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "tuic-out",
            "protocol": "tuic",
            "server": {"address": "127.0.0.1", "port": capture.port},
            "security": {
                "type": "tls",
                "settings": {"serverName": "tuic.d6b.test", "fingerprint": "chrome"}
            },
            "settings": {
                "uuid": TEST_UUID,
                "password": "tuic-d6b-password",
                "zeroRttHandshake": true
            }
        }],
        "route": {"final": "tuic-out"}
    });
    let _cli = start_core(&cli_cfg.to_string(), &dir.0, 10);

    let echoed = wait_for_socks5_echo(socks_port, echo.port, b"hello-tuic-chrome-parrot");
    assert_eq!(echoed, b"hello-tuic-chrome-parrot");
    assert_chrome_quic_wire(&capture.snapshot_c2s(), &[b"h3"]);

    // Ed25519 TUIC server fails closed under Chrome Parrot, succeeds under rustls.
    let pki_ed = write_pki(&dir.0, "tuic_ed", "tuic-ed.d6b.test", &PKCS_ED25519);
    let ed_port = free_v4_udp_port();
    let s_chrome = free_v4_tcp_port();
    let s_rustls = free_v4_tcp_port();
    let ed_srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tuic-ed-in",
            "protocol": "tuic",
            "listen": {"address": "127.0.0.1", "port": ed_port},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{
                        "certFile": pki_ed.cert.to_string_lossy(),
                        "keyFile": pki_ed.key.to_string_lossy()
                    }]
                }
            },
            "settings": {"users": [{"uuid": TEST_UUID, "password": "pw"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _ed_srv = start_core(&ed_srv_cfg.to_string(), &dir.0, 6);
    let ed_cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki_ed.ca.to_string_lossy()]}
        },
        "inbound": [
            {"tag": "sc", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_chrome}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "sr", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_rustls}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [
            {"tag": "tc", "protocol": "tuic", "server": {"address": "127.0.0.1", "port": ed_port}, "security": {"type": "tls", "settings": {"serverName": "tuic-ed.d6b.test", "fingerprint": "chrome"}}, "settings": {"uuid": TEST_UUID, "password": "pw"}},
            {"tag": "tr", "protocol": "tuic", "server": {"address": "127.0.0.1", "port": ed_port}, "security": {"type": "tls", "settings": {"serverName": "tuic-ed.d6b.test", "fingerprint": "rustls"}}, "settings": {"uuid": TEST_UUID, "password": "pw"}}
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["sc"]}, "action": {"type": "route", "outbound": "tc"}},
                {"when": {"inbound": ["sr"]}, "action": {"type": "route", "outbound": "tr"}}
            ],
            "final": "tr"
        }
    });
    let _ed_cli = start_core(&ed_cli_cfg.to_string(), &dir.0, 5);
    assert_eq!(
        wait_for_socks5_echo(s_rustls, echo.port, b"tuic-rustls-ed25519"),
        b"tuic-rustls-ed25519"
    );
    assert!(
        socks5_tcp_echo(s_chrome, echo.port, b"must-fail").is_err(),
        "TUIC with Chrome QUIC Parrot must fail closed against Ed25519 server"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies both VLESS XHTTP/H3 and VLESS QUIC Chrome QUIC Parrot wire format in one loopback harness"
)]
fn e2e_xhttp_h3_and_vless_quic_chrome_parrot_wire_verified() {
    let dir = TempDirGuard::new("xhttp_h3_quic");
    let echo = EchoTcpServer::start();
    let pki = write_pki(&dir.0, "vless_ec", "vless.d6b.test", &PKCS_ECDSA_P256_SHA256);

    let h3_port = free_v4_udp_port();
    let quic_port = free_v4_udp_port();
    let h3_cap = UdpCaptureProxy::start(h3_port);
    let quic_cap = UdpCaptureProxy::start(quic_port);
    let h3_socks = free_v4_tcp_port();
    let quic_socks = free_v4_tcp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "h3-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": h3_port},
                "transport": {"type": "xhttp", "settings": {"path": "/h3/", "httpVersions": ["h3"]}},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certFile": pki.cert.to_string_lossy(),
                            "keyFile": pki.key.to_string_lossy()
                        }]
                    }
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "quic-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": quic_port},
                "transport": {"type": "quic"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certFile": pki.cert.to_string_lossy(),
                            "keyFile": pki.key.to_string_lossy()
                        }]
                    }
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0, 10);

    let cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki.ca.to_string_lossy()]}
        },
        "inbound": [
            {"tag": "s-h3", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": h3_socks}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "s-quic", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": quic_socks}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [
            {
                "tag": "out-h3",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": h3_cap.port},
                "transport": {"type": "xhttp", "settings": {"path": "/h3/", "host": "vless.d6b.test", "httpVersion": "h3"}},
                "security": {"type": "tls", "settings": {"serverName": "vless.d6b.test", "fingerprint": "chrome"}},
                "settings": {"uuid": TEST_UUID}
            },
            {
                "tag": "out-quic",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": quic_cap.port},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "vless.d6b.test", "fingerprint": "chrome"}},
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["s-h3"]}, "action": {"type": "route", "outbound": "out-h3"}},
                {"when": {"inbound": ["s-quic"]}, "action": {"type": "route", "outbound": "out-quic"}}
            ],
            "final": "out-h3"
        }
    });
    let _cli = start_core(&cli_cfg.to_string(), &dir.0, 10);

    assert_eq!(
        wait_for_socks5_echo(h3_socks, echo.port, b"hello-xhttp-h3-chrome"),
        b"hello-xhttp-h3-chrome"
    );
    assert_chrome_quic_wire(&h3_cap.snapshot_c2s(), &[b"h3"]);

    assert_eq!(
        wait_for_socks5_echo(quic_socks, echo.port, b"hello-vless-quic-chrome"),
        b"hello-vless-quic-chrome"
    );
    assert_chrome_quic_wire(&quic_cap.snapshot_c2s(), &[b"h3"]);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies DoQ and DoH3 Chrome QUIC Parrot wire capture, Ed25519 fail-closed, and rustls fallback"
)]
fn e2e_doq_and_doh3_chrome_parrot_wire_verified_and_ed25519_fail_closed() {
    let dir = TempDirGuard::new("dns_quic");
    let pki = write_pki(&dir.0, "dns_ec", "dns.d6b.test", &PKCS_ECDSA_P256_SHA256);

    let doq_srv_port = free_v4_udp_port();
    let doh3_srv_port = free_v4_udp_port();
    let doq_cap = UdpCaptureProxy::start(doq_srv_port);
    let doh3_cap = UdpCaptureProxy::start(doh3_srv_port);

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-r",
                "type": "hosts",
                "settings": {"entries": {"parrot.e2e.test": ["198.51.100.77"]}}
            }],
            "final": "hosts-r"
        },
        "inbound": [
            {
                "tag": "doq-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": doq_srv_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["doq"],
                        "certificates": [{
                            "certFile": pki.cert.to_string_lossy(),
                            "keyFile": pki.key.to_string_lossy()
                        }]
                    }
                },
                "settings": {"mode": "doq"}
            },
            {
                "tag": "doh3-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": doh3_srv_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["h3"],
                        "certificates": [{
                            "certFile": pki.cert.to_string_lossy(),
                            "keyFile": pki.key.to_string_lossy()
                        }]
                    }
                },
                "settings": {"mode": "doh3", "path": "/dns-query"}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0, 10);

    // Separate client CoreInstance for DoQ and DoH3 so each resolver exercises its own QUIC handshake.
    let (local_doq_udp, reservation) = dns_listener_port::reserve();
    let doq_cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki.ca.to_string_lossy()]}
        },
        "dns": {
            "resolvers": [{
                "tag": "up-doq",
                "type": "quic",
                "server": {"address": "127.0.0.1", "port": doq_cap.port},
                "tls": {"serverName": "dns.d6b.test", "fingerprint": "chrome"}
            }],
            "final": "up-doq"
        },
        "inbound": [{
            "tag": "local-doq",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": local_doq_udp},
            "settings": {"mode": "plain"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    drop(reservation);
    let _doq_cli = start_core(&doq_cli_cfg.to_string(), &dir.0, 10);

    let (local_doh3_udp, reservation) = dns_listener_port::reserve();
    let doh3_cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki.ca.to_string_lossy()]}
        },
        "dns": {
            "resolvers": [{
                "tag": "up-doh3",
                "type": "h3",
                "server": {"address": "127.0.0.1", "port": doh3_cap.port},
                "settings": {"path": "/dns-query"},
                "tls": {"serverName": "dns.d6b.test", "fingerprint": "chrome"}
            }],
            "final": "up-doh3"
        },
        "inbound": [{
            "tag": "local-doh3",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": local_doh3_udp},
            "settings": {"mode": "plain"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    drop(reservation);
    let _doh3_cli = start_core(&doh3_cli_cfg.to_string(), &dir.0, 10);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut doq_ip = None;
    while Instant::now() < deadline && doq_ip.is_none() {
        if let Ok(Some(ip)) = query_udp_dns_a(local_doq_udp, "parrot.e2e.test") {
            doq_ip = Some(ip);
        } else {
            thread::sleep(Duration::from_millis(50));
        }
    }
    assert_eq!(doq_ip, Some(Ipv4Addr::new(198, 51, 100, 77)));
    assert_chrome_quic_wire(&doq_cap.snapshot_c2s(), &[b"doq"]);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut doh3_ip = None;
    while Instant::now() < deadline && doh3_ip.is_none() {
        if let Ok(Some(ip)) = query_udp_dns_a(local_doh3_udp, "parrot.e2e.test") {
            doh3_ip = Some(ip);
        } else {
            thread::sleep(Duration::from_millis(50));
        }
    }
    assert_eq!(doh3_ip, Some(Ipv4Addr::new(198, 51, 100, 77)));
    assert_chrome_quic_wire(&doh3_cap.snapshot_c2s(), &[b"h3"]);

    // Ed25519 DoQ server: Chrome Parrot fails closed, rustls succeeds.
    let pki_ed = write_pki(&dir.0, "dns_ed", "dns-ed.d6b.test", &PKCS_ED25519);
    let ed_doq_port = free_v4_udp_port();
    let ed_cap = UdpCaptureProxy::start(ed_doq_port);

    let ed_srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-r",
                "type": "hosts",
                "settings": {"entries": {"ed.e2e.test": ["198.51.100.88"]}}
            }],
            "final": "hosts-r"
        },
        "inbound": [{
            "tag": "doq-ed-in",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": ed_doq_port},
            "security": {
                "type": "tls",
                "settings": {
                    "alpn": ["doq"],
                    "certificates": [{
                        "certFile": pki_ed.cert.to_string_lossy(),
                        "keyFile": pki_ed.key.to_string_lossy()
                    }]
                }
            },
            "settings": {"mode": "doq"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _ed_srv = start_core(&ed_srv_cfg.to_string(), &dir.0, 6);

    let (local_ed_rustls, reservation) = dns_listener_port::reserve();
    let ed_rustls_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki_ed.ca.to_string_lossy()]}
        },
        "dns": {
            "resolvers": [{
                "tag": "up-doq",
                "type": "quic",
                "server": {"address": "127.0.0.1", "port": ed_cap.port},
                "tls": {"serverName": "dns-ed.d6b.test", "fingerprint": "rustls"}
            }],
            "final": "up-doq"
        },
        "inbound": [{
            "tag": "local-r",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": local_ed_rustls},
            "settings": {"mode": "plain"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    drop(reservation);
    let _ed_rustls = start_core(&ed_rustls_cfg.to_string(), &dir.0, 6);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ed_ok = None;
    let mut last_ed_res = None;
    while Instant::now() < deadline && ed_ok.is_none() {
        let res = query_udp_dns_a(local_ed_rustls, "ed.e2e.test");
        if let Ok(Some(ip)) = res {
            ed_ok = Some(ip);
        } else {
            last_ed_res = Some(format!("{res:?}"));
            thread::sleep(Duration::from_millis(50));
        }
    }
    assert_eq!(
        ed_ok,
        Some(Ipv4Addr::new(198, 51, 100, 88)),
        "last_ed_res={last_ed_res:?} c2s={} s2c={}",
        ed_cap.snapshot_c2s().len(),
        ed_cap.snapshot_s2c_len()
    );

    // Route Chrome Parrot through a second capture proxy so both rustls and Chrome bypass the
    // in-process 4-tuple DNS self-loop guard and hit the real Ed25519 DoQ server handshake.
    let ed_chrome_cap = UdpCaptureProxy::start(ed_doq_port);
    let (local_ed_chrome, reservation) = dns_listener_port::reserve();
    let ed_chrome_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki_ed.ca.to_string_lossy()]}
        },
        "dns": {
            "resolvers": [{
                "tag": "up-doq",
                "type": "quic",
                "server": {"address": "127.0.0.1", "port": ed_chrome_cap.port},
                "tls": {"serverName": "dns-ed.d6b.test", "fingerprint": "chrome"}
            }],
            "final": "up-doq"
        },
        "inbound": [{
            "tag": "local-c",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": local_ed_chrome},
            "settings": {"mode": "plain"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    drop(reservation);
    let _ed_chrome = start_core(&ed_chrome_cfg.to_string(), &dir.0, 4);
    let chrome_res = query_udp_dns_a(local_ed_chrome, "ed.e2e.test");
    assert!(
        !matches!(chrome_res, Ok(Some(_))),
        "DoQ with Chrome QUIC Parrot must fail closed against Ed25519 server, got {chrome_res:?}"
    );
    assert_chrome_quic_wire(&ed_chrome_cap.snapshot_c2s(), &[b"doq"]);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies Chrome QUIC Parrot AES-hardware override dual-state and SECP384R1 HRR CRYPTO stream continuity"
)]
fn chrome_quic_parrot_aes_override_dual_state_and_hrr_e2e() {
    let dir = TempDirGuard::new("aes_hrr");
    let pki = write_pki(&dir.0, "hrr", "hrr.quic.test", &PKCS_ECDSA_P256_SHA256);

    // 1. Dual-state AES hardware override over real DoQ CoreInstance <-> CoreInstance loopback.
    for aes_hw in [true, false] {
        let doq_port = free_v4_udp_port();
        let cap = UdpCaptureProxy::start(doq_port);
        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{
                    "tag": "hosts-r",
                    "type": "hosts",
                    "settings": {"entries": {"aes.e2e.test": ["198.51.100.91"]}}
                }],
                "final": "hosts-r"
            },
            "inbound": [{
                "tag": "doq-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": doq_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["doq"],
                        "certificates": [{
                            "certFile": pki.cert.to_string_lossy(),
                            "keyFile": pki.key.to_string_lossy()
                        }]
                    }
                },
                "settings": {"mode": "doq"}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let _srv = start_core(&srv_cfg.to_string(), &dir.0, 6);

        let (local_udp, reservation) = dns_listener_port::reserve();
        let cli_cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": {"caCertFiles": [pki.ca.to_string_lossy()]}
            },
            "dns": {
                "resolvers": [{
                    "tag": "up-doq",
                    "type": "quic",
                    "server": {"address": "127.0.0.1", "port": cap.port},
                    "tls": {"serverName": "hrr.quic.test", "fingerprint": "chrome"}
                }],
                "final": "up-doq"
            },
            "inbound": [{
                "tag": "local-doq",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": local_udp},
                "settings": {"mode": "plain"}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        drop(reservation);
        let _cli = rustls::crypto::with_aes_hardware_override(Some(aes_hw), || {
            start_core(&cli_cfg.to_string(), &dir.0, 6)
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut resolved = None;
        while Instant::now() < deadline && resolved.is_none() {
            if let Ok(Some(ip)) = query_udp_dns_a(local_udp, "aes.e2e.test") {
                resolved = Some(ip);
            } else {
                thread::sleep(Duration::from_millis(50));
            }
        }
        assert_eq!(resolved, Some(Ipv4Addr::new(198, 51, 100, 91)));
        assert_chrome_quic_wire_with_aes(&cap.snapshot_c2s(), &[b"doq"], aes_hw);
    }

    // 2. Chrome QUIC Parrot HRR E2E regression: server configures keyExchangeGroups: ["P384"]
    //    (forces HRR against Chrome's [X25519MLKEM768, X25519] initial shares); assert
    //    CH2.offset == CH1.len(), zero CRYPTO frame overlap, 1250B Initial padding, and full handshake.
    let hrr_doq_port = free_v4_udp_port();
    let hrr_cap = UdpCaptureProxy::start(hrr_doq_port);
    let hrr_srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-r",
                "type": "hosts",
                "settings": {"entries": {"hrr.e2e.test": ["198.51.100.92"]}}
            }],
            "final": "hosts-r"
        },
        "inbound": [{
            "tag": "doq-hrr-in",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": hrr_doq_port},
            "security": {
                "type": "tls",
                "settings": {
                    "alpn": ["doq"],
                    "keyExchangeGroups": ["P384"],
                    "certificates": [{
                        "certFile": pki.cert.to_string_lossy(),
                        "keyFile": pki.key.to_string_lossy()
                    }]
                }
            },
            "settings": {"mode": "doq"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _hrr_srv = start_core(&hrr_srv_cfg.to_string(), &dir.0, 6);

    let (local_hrr_udp, reservation) = dns_listener_port::reserve();
    let hrr_cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [pki.ca.to_string_lossy()]}
        },
        "dns": {
            "resolvers": [{
                "tag": "up-doq-hrr",
                "type": "quic",
                "server": {"address": "127.0.0.1", "port": hrr_cap.port},
                "tls": {"serverName": "hrr.quic.test", "fingerprint": "chrome"}
            }],
            "final": "up-doq-hrr"
        },
        "inbound": [{
            "tag": "local-doq-hrr",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": local_hrr_udp},
            "settings": {"mode": "plain"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    drop(reservation);
    let _hrr_cli = start_core(&hrr_cli_cfg.to_string(), &dir.0, 6);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut hrr_ip = None;
    while Instant::now() < deadline && hrr_ip.is_none() {
        if let Ok(Some(ip)) = query_udp_dns_a(local_hrr_udp, "hrr.e2e.test") {
            hrr_ip = Some(ip);
        } else {
            thread::sleep(Duration::from_millis(50));
        }
    }
    assert_eq!(hrr_ip, Some(Ipv4Addr::new(198, 51, 100, 92)));

    let captured = hrr_cap.snapshot_c2s();
    let mut by_client: BTreeMap<SocketAddr, Vec<&[u8]>> = BTreeMap::new();
    for (from, dgram) in &captured {
        by_client.entry(*from).or_default().push(dgram.as_slice());
    }
    assert!(!by_client.is_empty(), "expected captured HRR client QUIC flow");

    let suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        rustls::SupportedCipherSuite::Tls13(s) => s.quic_suite().expect("quic suite"),
        rustls::SupportedCipherSuite::Tls12(_) => unreachable!("TLS 1.3 suite"),
    };
    let mut verified_hrr_flow = false;
    for datagrams in by_client.values() {
        let mut initial_keys: Option<rustls::quic::Keys> = None;
        let mut retry_applied = false;
        let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
        for dgram in datagrams {
            let mut off = 0usize;
            while off < dgram.len() {
                let first_enc = dgram[off];
                if (first_enc & 0x80) == 0 || dgram.len() < off + 7 {
                    break;
                }
                let pkt_type = (first_enc & 0x30) >> 4;
                let dcid_len = usize::from(dgram[off + 5]);
                let dcid_start = off + 6;
                let scid_len_pos = dcid_start + dcid_len;
                if dgram.len() <= scid_len_pos {
                    break;
                }
                let dcid = &dgram[dcid_start..scid_len_pos];
                let scid_len = usize::from(dgram[scid_len_pos]);
                let mut pos = scid_len_pos + 1 + scid_len;
                if dgram.len() < pos {
                    break;
                }
                if pkt_type == 0 {
                    assert_eq!(dgram.len(), 1250, "HRR Initial datagram must be padded to 1250B");
                    let (token_len, _) = read_quic_varint(dgram, &mut pos).expect("token_len");
                    pos += usize::try_from(token_len).expect("usize");
                    let (pkt_len, _) = read_quic_varint(dgram, &mut pos).expect("pkt_len");
                    let pkt_len = usize::try_from(pkt_len).expect("usize");
                    let pn_offset = pos;
                    let pkt_end = pn_offset + pkt_len;
                    if initial_keys.is_none() {
                        initial_keys = Some(suite.keys(
                            dcid,
                            rustls::Side::Server,
                            rustls::quic::Version::V1,
                        ));
                        retry_applied = token_len > 0;
                    } else if token_len > 0 && !retry_applied {
                        retry_applied = true;
                        frames.clear();
                        initial_keys = Some(suite.keys(
                            dcid,
                            rustls::Side::Server,
                            rustls::quic::Version::V1,
                        ));
                    }
                    let keys = initial_keys.as_ref().expect("keys");
                    let sample =
                        &dgram[pn_offset + 4..pn_offset + 4 + keys.remote.header.sample_len()];
                    let mut first = first_enc;
                    let mut pn_scratch = [
                        dgram[pn_offset],
                        dgram[pn_offset + 1],
                        dgram[pn_offset + 2],
                        dgram[pn_offset + 3],
                    ];
                    keys.remote
                        .header
                        .decrypt_in_place(sample, &mut first, &mut pn_scratch)
                        .expect("unmask");
                    let pn_len = usize::from(first & 0x03) + 1;
                    let mut pn = 0u64;
                    for &b in &pn_scratch[..pn_len] {
                        pn = (pn << 8) | u64::from(b);
                    }
                    let mut header = dgram[off..pn_offset + pn_len].to_vec();
                    header[0] = first;
                    header[pn_offset - off..pn_offset - off + pn_len]
                        .copy_from_slice(&pn_scratch[..pn_len]);
                    let mut payload = dgram[pn_offset + pn_len..pkt_end].to_vec();
                    let plaintext = keys
                        .remote
                        .packet
                        .decrypt_in_place(pn, &header, &mut payload)
                        .expect("decrypt");
                    let mut fpos = 0usize;
                    while fpos < plaintext.len() {
                        let (ft, _) = read_quic_varint(plaintext, &mut fpos).expect("ft");
                        match ft {
                            0x00 | 0x01 => {}
                            0x06 => {
                                let (c_off, _) =
                                    read_quic_varint(plaintext, &mut fpos).expect("off");
                                let (c_len, _) =
                                    read_quic_varint(plaintext, &mut fpos).expect("len");
                                let c_len = usize::try_from(c_len).expect("usize");
                                let chunk = plaintext[fpos..fpos + c_len].to_vec();
                                fpos += c_len;
                                if !frames.iter().any(|(o, d)| *o == c_off && *d == chunk) {
                                    frames.push((c_off, chunk));
                                }
                            }
                            0x02 | 0x03 => {
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                let (rc, _) = read_quic_varint(plaintext, &mut fpos).expect("rc");
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                for _ in 0..rc {
                                    let _ = read_quic_varint(plaintext, &mut fpos);
                                    let _ = read_quic_varint(plaintext, &mut fpos);
                                }
                                if ft == 0x03 {
                                    let _ = read_quic_varint(plaintext, &mut fpos);
                                    let _ = read_quic_varint(plaintext, &mut fpos);
                                    let _ = read_quic_varint(plaintext, &mut fpos);
                                }
                            }
                            other => panic!("unexpected Initial frame 0x{other:x}"),
                        }
                    }
                    off = pkt_end;
                } else {
                    let Some((pkt_len, _)) = read_quic_varint(dgram, &mut pos) else {
                        break;
                    };
                    off = pos.saturating_add(usize::try_from(pkt_len).unwrap_or(dgram.len()));
                }
            }
        }
        frames.sort_by_key(|(o, _)| *o);
        let mut crypto_stream = Vec::new();
        for (offset, data) in &frames {
            let offset_u = usize::try_from(*offset).expect("usize");
            assert_eq!(
                offset_u,
                crypto_stream.len(),
                "HRR CRYPTO frames must be contiguous with zero overlap"
            );
            crypto_stream.extend_from_slice(data);
        }
        assert_eq!(crypto_stream[0], 0x01, "expected CH1");
        let ch1_len = 4
            + ((usize::from(crypto_stream[1]) << 16)
                | (usize::from(crypto_stream[2]) << 8)
                | usize::from(crypto_stream[3]));
        assert!(
            frames.iter().any(|(o, _)| usize::try_from(*o).expect("usize") == ch1_len),
            "CH2 must begin at exact offset == CH1.len() ({ch1_len})"
        );
        assert_eq!(crypto_stream[ch1_len], 0x01, "expected CH2 at CH1.len()");
        verified_hrr_flow = true;
    }
    assert!(verified_hrr_flow, "expected at least one verified HRR flow");
}
