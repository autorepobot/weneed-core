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

//! End-to-end loopback QUIC flow-control window tests verifying:
//! 1. Unified QUIC client defaults (`8 MiB / 20 MiB`) on wire Initial Transport Parameters
//!    across Hysteria 2, TUIC, and XHTTP/H3.
//! 2. Sustained multi-MB full-duplex transfer across default (`1M->8M / 2.5M->20M`) and custom
//!    (`init < max`) auto-tuned Hysteria 2, TUIC, and XHTTP/H3 servers without stalling.
//! 3. `fingerprint: "chrome"` clients strictly lock `6 MiB / 15 MiB` fixed on the wire across
//!    Hysteria 2, TUIC, and XHTTP/H3 even when explicit `quic` window overrides are configured.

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
    PKCS_ECDSA_P256_SHA256,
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
const M1: u64 = 1_048_576;
const M2_5: u64 = 2_621_440;
const M6: u64 = 6_291_456;
const M8: u64 = 8_388_608;
const M15: u64 = 15_728_640;
const M20: u64 = 20_971_520;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_g24_e2e_{name}_{}_{}",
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

fn write_ecdsa_pki(dir: &Path, prefix: &str, domain: &str) -> LoopbackPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA cert");

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("server key");
    let mut srv_params =
        CertificateParams::new(vec![domain.to_owned(), "127.0.0.1".to_owned()]).expect("srv");
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).expect("sign leaf");

    let ca_path = dir.join(format!("{prefix}_ca.pem"));
    let cert_path = dir.join(format!("{prefix}_cert.pem"));
    let key_path = dir.join(format!("{prefix}_key.pem"));
    std::fs::write(&ca_path, der_to_pem("CERTIFICATE", issuer.der().as_ref())).expect("write ca");
    std::fs::write(&cert_path, der_to_pem("CERTIFICATE", leaf.der().as_ref())).expect("write cert");
    std::fs::write(&key_path, der_to_pem("PRIVATE KEY", &srv_key.serialize_der()))
        .expect("write key");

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
            .name("g24-echo".to_owned())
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
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
                                let mut buf = vec![0u8; 64 * 1024];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                                let _ = stream.flush();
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
        let captured_log = Arc::clone(&captured_c2s);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let join = thread::Builder::new()
            .name("g24-udp-capture".to_owned())
            .spawn(move || {
                let mut client_addr: Option<SocketAddr> = None;
                let mut buf = vec![0u8; 65_535];
                while !stop_flag.load(Ordering::Acquire) {
                    let mut activity = false;
                    while let Ok((n, from)) = front.recv_from(&mut buf) {
                        activity = true;
                        client_addr = Some(from);
                        // Only capture long-header packets (Initial/Handshake) to keep memory tiny during multi-MB tests.
                        if n > 0 && (buf[0] & 0x80) != 0 {
                            captured_log
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push((from, buf[..n].to_vec()));
                        }
                        let _ = back.send_to(&buf[..n], target);
                    }
                    while let Ok((n, _)) = back.recv_from(&mut buf) {
                        activity = true;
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

/// Full-duplex concurrent SOCKS5 TCP echo supporting multi-MB payloads without TCP buffer deadlock.
fn socks5_tcp_echo_duplex(
    socks_port: u16,
    target_port: u16,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    s.set_write_timeout(Some(Duration::from_secs(20)))?;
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
        return Err(std::io::Error::other(format!(
            "socks5 reply error 0x{:02x}",
            rep[1]
        )));
    }
    let mut writer = s.try_clone()?;
    let to_send = payload.to_vec();
    let write_handle = thread::spawn(move || -> std::io::Result<()> {
        writer.write_all(&to_send)?;
        writer.flush()?;
        Ok(())
    });
    let mut out = vec![0u8; payload.len()];
    let read_res = s.read_exact(&mut out);
    let write_res = write_handle
        .join()
        .map_err(|_| std::io::Error::other("writer panicked"))?;
    write_res?;
    read_res?;
    Ok(out)
}

fn wait_for_socks5_echo_duplex(socks_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last_err = None;
    while Instant::now() < deadline {
        match socks5_tcp_echo_duplex(socks_port, target_port, payload) {
            Ok(out) => return out,
            Err(err) => {
                last_err = Some(err);
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    panic!("SOCKS5 duplex echo never succeeded: {last_err:?}");
}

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

/// Decrypts client QUIC v1 Initial CRYPTO frames and asserts advertised receive-window TPs.
#[allow(
    clippy::too_many_lines,
    reason = "RFC 9001 Initial decryptor extracts client QUIC transport parameters from captured UDP flows"
)]
fn assert_client_initial_windows(
    datagrams: &[(SocketAddr, Vec<u8>)],
    expected_conn_window: u64,
    expected_stream_window: u64,
    expected_datagram: Option<u64>,
    label: &str,
) {
    let mut by_client: BTreeMap<SocketAddr, Vec<&[u8]>> = BTreeMap::new();
    for (from, dgram) in datagrams {
        by_client.entry(*from).or_default().push(dgram.as_slice());
    }
    assert!(!by_client.is_empty(), "{label}: no client QUIC Initial packets captured");

    let suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        rustls::SupportedCipherSuite::Tls13(s) => s.quic_suite().expect("QUIC initial suite"),
        rustls::SupportedCipherSuite::Tls12(_) => unreachable!(),
    };

    for flow in by_client.values() {
        let mut crypto_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut initial_keys: Option<rustls::quic::Keys> = None;
        let mut retry_applied = false;

        for dgram in flow {
            let mut off = 0usize;
            while off < dgram.len() {
                let first_enc = dgram[off];
                if (first_enc & 0x80) == 0 || dgram.len() < off + 7 {
                    break;
                }
                let version = u32::from_be_bytes([
                    dgram[off + 1],
                    dgram[off + 2],
                    dgram[off + 3],
                    dgram[off + 4],
                ]);
                let pkt_type = (first_enc & 0x30) >> 4;
                if version != 1 || pkt_type == 3 {
                    break;
                }
                let dcid_len = usize::from(dgram[off + 5]);
                let scid_len_pos = off + 6 + dcid_len;
                if dgram.len() <= scid_len_pos {
                    break;
                }
                let dcid = &dgram[off + 6..scid_len_pos];
                let scid_len = usize::from(dgram[scid_len_pos]);
                let mut pos = scid_len_pos + 1 + scid_len;
                if dgram.len() < pos {
                    break;
                }
                if pkt_type != 0 {
                    let Some((pkt_len, _)) = read_quic_varint(dgram, &mut pos) else {
                        break;
                    };
                    off = pos.saturating_add(usize::try_from(pkt_len).unwrap_or(dgram.len()));
                    continue;
                }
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
                        other => panic!("{label}: unexpected Initial frame 0x{other:x}"),
                    }
                }
                off = pkt_end;
            }
        }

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
        assert_eq!(crypto.first().copied(), Some(0x01), "{label}: expected ClientHello");
        let hello_body_len =
            (usize::from(crypto[1]) << 16) | (usize::from(crypto[2]) << 8) | usize::from(crypto[3]);
        let body = &crypto[4..4 + hello_body_len];
        let mut pos = 2 + 32;
        let sid_len = usize::from(body[pos]);
        pos += 1 + sid_len;
        let suites_len = usize::from(read_u16(body, &mut pos));
        pos += suites_len;
        let comp_len = usize::from(body[pos]);
        pos += 1 + comp_len;
        let exts_len = usize::from(read_u16(body, &mut pos));
        let exts_end = pos + exts_len;
        let mut tp_raw: Option<&[u8]> = None;
        while pos < exts_end {
            let id = read_u16(body, &mut pos);
            let len = usize::from(read_u16(body, &mut pos));
            if id == 0x0039 {
                tp_raw = Some(&body[pos..pos + len]);
            }
            pos += len;
        }
        let tp_raw = tp_raw.unwrap_or_else(|| panic!("{label}: missing QUIC transport parameters"));
        let mut tp_pos = 0usize;
        let mut tps: BTreeMap<u64, u64> = BTreeMap::new();
        while tp_pos < tp_raw.len() {
            let (id, _) = read_quic_varint(tp_raw, &mut tp_pos).expect("tp id");
            let (vlen, _) = read_quic_varint(tp_raw, &mut tp_pos).expect("tp len");
            let vlen = usize::try_from(vlen).expect("usize");
            let val = &tp_raw[tp_pos..tp_pos + vlen];
            tp_pos += vlen;
            if matches!(id, 0x04..=0x07 | 0x20) {
                let mut vp = 0usize;
                let (v, _) = read_quic_varint(val, &mut vp).expect("tp varint");
                tps.insert(id, v);
            }
        }
        assert_eq!(tps.get(&0x20).copied(), expected_datagram, "{label}: unexpected DATAGRAM capacity");
        assert_eq!(
            tps.get(&0x04).copied(),
            Some(expected_conn_window),
            "{label}: initial_max_data mismatch ({tps:?})"
        );
        for (id, name) in [
            (0x05_u64, "initial_max_stream_data_bidi_local"),
            (0x06_u64, "initial_max_stream_data_bidi_remote"),
            (0x07_u64, "initial_max_stream_data_uni"),
        ] {
            assert_eq!(
                tps.get(&id).copied(),
                Some(expected_stream_window),
                "{label}: {name} mismatch ({tps:?})"
            );
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies G-24 client/server window defaults, multi-MB transfer, custom init<max auto-tuning, and Chrome Parrot 6M/15M lock across Hysteria 2, TUIC, and XHTTP/H3"
)]
fn e2e_hy2_tuic_xhttp_h3_windows_autotune_and_chrome_lock() {
    let dir = TempDirGuard::new("all3");
    let echo = EchoTcpServer::start();
    let pki = write_ecdsa_pki(&dir.0, "g24_ec", "g24.local.test");

    let hy2_port = free_v4_udp_port();
    let tuic_port = free_v4_udp_port();
    let h3_port = free_v4_udp_port();
    let hy2_custom_port = free_v4_udp_port();

    let hy2_rustls_cap = UdpCaptureProxy::start(hy2_port);
    let tuic_rustls_cap = UdpCaptureProxy::start(tuic_port);
    let h3_rustls_cap = UdpCaptureProxy::start(h3_port);
    let hy2_chrome_cap = UdpCaptureProxy::start(hy2_port);
    let tuic_chrome_cap = UdpCaptureProxy::start(tuic_port);
    let h3_chrome_cap = UdpCaptureProxy::start(h3_port);

    let cert_str = pki.cert.to_string_lossy().into_owned();
    let key_str = pki.key.to_string_lossy().into_owned();
    let ca_str = pki.ca.to_string_lossy().into_owned();

    // Server core: default Hy2, default TUIC, default XHTTP/H3 (all omitted `quic` -> 1M->8M / 2.5M->20M),
    // plus a custom `init < max` auto-tuning Hy2 inbound.
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "hy2-default-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": hy2_port},
                "security": {"type": "tls", "settings": {"certificates": [{"certFile": cert_str, "keyFile": key_str}]}},
                "settings": {"users": [{"name": "u1", "password": "g24-hy2-password"}]}
            },
            {
                "tag": "tuic-default-in",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": tuic_port},
                "security": {"type": "tls", "settings": {"certificates": [{"certFile": cert_str, "keyFile": key_str}]}},
                "settings": {"users": [{"uuid": TEST_UUID, "password": "g24-tuic-password"}]}
            },
            {
                "tag": "h3-default-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": h3_port},
                "transport": {"type": "xhttp", "settings": {"path": "/g24/", "httpVersions": ["h3"]}},
                "security": {"type": "tls", "settings": {"alpn": ["h3"], "certificates": [{"certFile": cert_str, "keyFile": key_str}]}},
                "settings": {"users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "hy2-custom-autotune-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": hy2_custom_port},
                "security": {"type": "tls", "settings": {"certificates": [{"certFile": cert_str, "keyFile": key_str}]}},
                "settings": {
                    "users": [{"name": "u2", "password": "g24-hy2-password"}],
                    "quic": {
                        "initStreamReceiveWindowBytes": 131_072,
                        "maxStreamReceiveWindowBytes": 2_097_152,
                        "initConnReceiveWindowBytes": 262_144,
                        "maxConnReceiveWindowBytes": 4_194_304
                    }
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0, 10);

    let s_hy2_rustls = free_v4_tcp_port();
    let s_tuic_rustls = free_v4_tcp_port();
    let s_h3_rustls = free_v4_tcp_port();
    let s_hy2_custom = free_v4_tcp_port();
    let s_hy2_chrome = free_v4_tcp_port();
    let s_tuic_chrome = free_v4_tcp_port();
    let s_h3_chrome = free_v4_tcp_port();

    let chrome_window_overrides = json!({
        "initStreamReceiveWindowBytes": M1,
        "maxStreamReceiveWindowBytes": M8,
        "initConnReceiveWindowBytes": M2_5,
        "maxConnReceiveWindowBytes": M20
    });

    let cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [ca_str]}
        },
        "inbound": [
            {"tag": "in-hy2-r", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_hy2_rustls}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-tuic-r", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_tuic_rustls}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-h3-r", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_h3_rustls}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-hy2-custom", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_hy2_custom}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-hy2-c", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_hy2_chrome}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-tuic-c", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_tuic_chrome}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-h3-c", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_h3_chrome}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [
            {
                "tag": "out-hy2-r",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": hy2_rustls_cap.port},
                "security": {"type": "tls", "settings": {"serverName": "g24.local.test", "fingerprint": "rustls"}},
                "settings": {"password": "g24-hy2-password"}
            },
            {
                "tag": "out-tuic-r",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": tuic_rustls_cap.port},
                "security": {"type": "tls", "settings": {"serverName": "g24.local.test", "fingerprint": "rustls"}},
                "settings": {"uuid": TEST_UUID, "password": "g24-tuic-password"}
            },
            {
                "tag": "out-h3-r",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": h3_rustls_cap.port},
                "transport": {"type": "xhttp", "settings": {"path": "/g24/", "host": "g24.local.test", "mode": "stream-one", "httpVersion": "h3"}},
                "security": {"type": "tls", "settings": {"serverName": "g24.local.test", "fingerprint": "rustls"}},
                "settings": {"uuid": TEST_UUID}
            },
            {
                "tag": "out-hy2-custom",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": hy2_custom_port},
                "security": {"type": "tls", "settings": {"serverName": "g24.local.test", "fingerprint": "rustls"}},
                "settings": {"password": "g24-hy2-password"}
            },
            {
                "tag": "out-hy2-c",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": hy2_chrome_cap.port},
                "security": {"type": "tls", "settings": {"serverName": "g24.local.test", "fingerprint": "chrome"}},
                "settings": {"password": "g24-hy2-password", "quic": chrome_window_overrides}
            },
            {
                "tag": "out-tuic-c",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": tuic_chrome_cap.port},
                "security": {"type": "tls", "settings": {"serverName": "g24.local.test", "fingerprint": "chrome"}},
                "settings": {"uuid": TEST_UUID, "password": "g24-tuic-password", "quic": chrome_window_overrides}
            },
            {
                "tag": "out-h3-c",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": h3_chrome_cap.port},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/g24/",
                        "host": "g24.local.test",
                        "mode": "stream-one",
                        "httpVersion": "h3",
                        "quic": chrome_window_overrides
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "g24.local.test", "fingerprint": "chrome"}},
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-hy2-r"]}, "action": {"type": "route", "outbound": "out-hy2-r"}},
                {"when": {"inbound": ["in-tuic-r"]}, "action": {"type": "route", "outbound": "out-tuic-r"}},
                {"when": {"inbound": ["in-h3-r"]}, "action": {"type": "route", "outbound": "out-h3-r"}},
                {"when": {"inbound": ["in-hy2-custom"]}, "action": {"type": "route", "outbound": "out-hy2-custom"}},
                {"when": {"inbound": ["in-hy2-c"]}, "action": {"type": "route", "outbound": "out-hy2-c"}},
                {"when": {"inbound": ["in-tuic-c"]}, "action": {"type": "route", "outbound": "out-tuic-c"}},
                {"when": {"inbound": ["in-h3-c"]}, "action": {"type": "route", "outbound": "out-h3-c"}}
            ],
            "final": "out-hy2-r"
        }
    });
    let _cli = start_core(&cli_cfg.to_string(), &dir.0, 10);

    let bulk: Vec<u8> = (0usize..(3 * 1024 * 1024))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();

    // 1. Sustained 3 MiB transfers across default Hy2, TUIC, XHTTP/H3 + custom init<max Hy2
    assert_eq!(wait_for_socks5_echo_duplex(s_hy2_rustls, echo.port, &bulk), bulk);
    assert_eq!(wait_for_socks5_echo_duplex(s_tuic_rustls, echo.port, &bulk), bulk);
    assert_eq!(wait_for_socks5_echo_duplex(s_h3_rustls, echo.port, &bulk), bulk);
    assert_eq!(wait_for_socks5_echo_duplex(s_hy2_custom, echo.port, &bulk), bulk);

    // 2. Wire verification: non-Chrome clients advertise unified 8 MiB stream / 20 MiB conn defaults
    assert_client_initial_windows(&hy2_rustls_cap.snapshot_c2s(), M20, M8, Some(65_535), "hy2-rustls");
    assert_client_initial_windows(&tuic_rustls_cap.snapshot_c2s(), M20, M8, Some(65_535), "tuic-rustls");
    assert_client_initial_windows(&h3_rustls_cap.snapshot_c2s(), M20, M8, None, "xhttp-h3-rustls");

    // 3. Chrome Parrot clients with explicit quic window overrides still lock 6 MiB / 15 MiB on the wire
    let probe = b"g24-chrome-parrot-window-lock-probe";
    assert_eq!(wait_for_socks5_echo_duplex(s_hy2_chrome, echo.port, probe), probe);
    assert_eq!(wait_for_socks5_echo_duplex(s_tuic_chrome, echo.port, probe), probe);
    assert_eq!(wait_for_socks5_echo_duplex(s_h3_chrome, echo.port, probe), probe);
    assert_client_initial_windows(&hy2_chrome_cap.snapshot_c2s(), M15, M6, Some(65_536), "hy2-chrome");
    assert_client_initial_windows(&tuic_chrome_cap.snapshot_c2s(), M15, M6, Some(65_536), "tuic-chrome");
    assert_client_initial_windows(&h3_chrome_cap.snapshot_c2s(), M15, M6, Some(65_536), "xhttp-h3-chrome");
}
