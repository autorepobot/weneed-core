#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "udp-relay",
    feature = "transport-quic",
    feature = "transport-xhttp-h3"
))]

//! End-to-end loopback + wire-decrypted `TransportParameters` tests:
//! 1. Universal `transport.type: "quic"` (VLESS + Trojan + VMess):
//!    - Normal client advertises `8 MiB / 20 MiB` on wire Initial TPs;
//!    - Chrome Parrot client locks `6 MiB / 15 MiB` fixed on wire Initial TPs even with overrides;
//!    - Custom `init < max` client advertises `init` on wire Initial TPs;
//!    - Server advertises `1 MiB / 2.5 MiB` on wire Handshake `EncryptedExtensions` TPs (zero `VarInt::MAX`)
//!      and sustains a 3 MiB full-duplex transfer without stalling.
//! 2. `DoQ` & `DoH3` live DNS queries + wire-decrypted Initial / Handshake `TransportParameters`:
//!    - Non-Chrome `DoQ` client (`256 KiB / 1 MiB`);
//!    - Non-Chrome `DoH3` client (`256 KiB / 2 MiB`);
//!    - Chrome Parrot `DoH3` client (`6 MiB / 15 MiB`);
//!    - `DoQ` server (`65,537 B / 1 MiB`) and `DoH3` server (`128 KiB / 2 MiB`) — asserting ZERO `VarInt::MAX` on wire!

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

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::CertificateDer;
use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_protocols::shadowsocks_crypto::AesEcbBlockCipher;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const QUIC_VARINT_MAX: u64 = (1_u64 << 62) - 1;
const K64_PLUS_1: u64 = 65_537;
const K128: u64 = 131_072;
const K256: u64 = 262_144;
const K512: u64 = 524_288;
const M1: u64 = 1_048_576;
const M2: u64 = 2_097_152;
const M2_5: u64 = 2_621_440;
const M4: u64 = 4_194_304;
const M6: u64 = 6_291_456;
const M8: u64 = 8_388_608;
const M15: u64 = 15_728_640;
const M20: u64 = 20_971_520;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_g24b_e2e_{name}_{}_{}",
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
    ca_der: CertificateDer<'static>,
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
        ca_der: issuer.der().clone(),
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
            .name("g24b-echo".to_owned())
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
        let c2s_log = Arc::clone(&captured_c2s);
        let s2c_log = Arc::clone(&captured_s2c);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let join = thread::Builder::new()
            .name("g24b-udp-capture".to_owned())
            .spawn(move || {
                let mut client_addr: Option<SocketAddr> = None;
                let mut buf = vec![0u8; 65_535];
                while !stop_flag.load(Ordering::Acquire) {
                    let mut activity = false;
                    while let Ok((n, from)) = front.recv_from(&mut buf) {
                        activity = true;
                        client_addr = Some(from);
                        if n > 0 && (buf[0] & 0x80) != 0 {
                            c2s_log
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push((from, buf[..n].to_vec()));
                        }
                        let _ = back.send_to(&buf[..n], target);
                    }
                    while let Ok((n, _)) = back.recv_from(&mut buf) {
                        activity = true;
                        if n > 0 && (buf[0] & 0x80) != 0 {
                            s2c_log
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(buf[..n].to_vec());
                        }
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

    fn snapshot_s2c(&self) -> Vec<Vec<u8>> {
        self.captured_s2c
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

fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        pkt.push(u8::try_from(label.len()).expect("label len"));
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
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
        return Err(std::io::Error::other(format!(
            "dns rcode={rcode} ancount=0 len={n}"
        )));
    }
    if n >= 16 && buf[n - 6..n - 4] == [0x00, 0x04] {
        return Ok(Some(Ipv4Addr::new(
            buf[n - 4],
            buf[n - 3],
            buf[n - 2],
            buf[n - 1],
        )));
    }
    Ok(None)
}

fn wait_for_dns_a(dns_port: u16, domain: &str, expected: Ipv4Addr) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last_res = None;
    while Instant::now() < deadline {
        let res = query_udp_dns_a(dns_port, domain);
        if let Ok(Some(ip)) = res {
            assert_eq!(ip, expected, "unexpected DNS A answer for {domain}");
            return;
        }
        last_res = Some(res);
        thread::sleep(Duration::from_millis(50));
    }
    panic!("DNS query for {domain} on port {dns_port} never succeeded: {last_res:?}");
}

// =========================================================================
// RFC 9001 Wire Decryptors (Client Initial + Server Handshake TPs)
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

fn parse_window_tps(tp_raw: &[u8]) -> BTreeMap<u64, u64> {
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
    tps
}

fn assert_window_tps(
    tps: &BTreeMap<u64, u64>,
    expected_conn_window: u64,
    expected_stream_window: u64,
    label: &str,
) {
    for (&id, &val) in tps {
        assert_ne!(
            val, QUIC_VARINT_MAX,
            "{label}: TP 0x{id:02x} leaked unbounded VarInt::MAX on wire ({tps:?})"
        );
    }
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

fn collect_crypto_frames(plaintext: &[u8], chunks: &mut BTreeMap<u64, Vec<u8>>, label: &str) {
    let mut fpos = 0usize;
    while fpos < plaintext.len() {
        let (ft, _) = read_quic_varint(plaintext, &mut fpos).expect("frame type");
        match ft {
            0x00 | 0x01 => {}
            0x06 => {
                let (c_off, _) = read_quic_varint(plaintext, &mut fpos).expect("off");
                let (c_len, _) = read_quic_varint(plaintext, &mut fpos).expect("len");
                let c_len = usize::try_from(c_len).expect("usize");
                chunks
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
            0x1c | 0x1d => {
                // CONNECTION_CLOSE (transport 0x1c has frame_type; app 0x1d omits it).
                let _ = read_quic_varint(plaintext, &mut fpos);
                if ft == 0x1c {
                    let _ = read_quic_varint(plaintext, &mut fpos);
                }
                let (reason_len, _) = read_quic_varint(plaintext, &mut fpos).expect("reason_len");
                let reason_len = usize::try_from(reason_len).expect("usize");
                fpos = fpos.saturating_add(reason_len).min(plaintext.len());
            }
            other => panic!("{label}: unexpected QUIC frame 0x{other:x}"),
        }
    }
}

fn reassemble_crypto(chunks: BTreeMap<u64, Vec<u8>>) -> Vec<u8> {
    let mut crypto = Vec::new();
    for (offset, data) in chunks {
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
    crypto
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
    assert!(
        !by_client.is_empty(),
        "{label}: no client QUIC Initial packets captured"
    );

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
                // Version Negotiation (version == 0) and Retry (pkt_type == 3) carry no Length
                // field and cannot be coalesced with subsequent packets (RFC 9000 Sections 17.2.1 and 17.2.5).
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

                collect_crypto_frames(plaintext, &mut crypto_chunks, label);
                off = pkt_end;
            }
        }

        let crypto = reassemble_crypto(crypto_chunks);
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
        let tps = parse_window_tps(tp_raw);
        assert_eq!(tps.get(&0x20).copied(), expected_datagram, "{label}: unexpected DATAGRAM capacity");
        assert_window_tps(&tps, expected_conn_window, expected_stream_window, label);
    }
}

struct FixedKeyLen(usize);

impl KeyType for FixedKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn quic_hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) {
    let out_len = u16::try_from(out.len()).expect("out len");
    let label_len = u8::try_from(label.len()).expect("label len");
    let mut info = Vec::with_capacity(4 + label.len());
    info.extend_from_slice(&out_len.to_be_bytes());
    info.push(label_len);
    info.extend_from_slice(label);
    info.push(0);
    let slices = [info.as_slice()];
    prk.expand(&slices, FixedKeyLen(out.len()))
        .expect("hkdf expand")
        .fill(out)
        .expect("hkdf fill");
}

#[derive(Debug, Default)]
struct CaptureServerHsSecretKeyLog {
    server_hs_secret: Mutex<Option<Vec<u8>>>,
}

impl rustls::KeyLog for CaptureServerHsSecretKeyLog {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if label == "SERVER_HANDSHAKE_TRAFFIC_SECRET" {
            *self
                .server_hs_secret
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(secret.to_vec());
        }
    }

    fn will_log(&self, label: &str) -> bool {
        label == "SERVER_HANDSHAKE_TRAFFIC_SECRET"
    }
}

/// Locates `(packet_start, pn_offset, packet_end)` spans for QUIC v1 Server Handshake packets
/// (`pkt_type == 2`) within a single server-to-client UDP datagram.
fn scan_server_handshake_packets(dgram: &[u8], label: &str) -> Vec<(usize, usize, usize)> {
    let mut spans = Vec::new();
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
        // RFC 9000 Sections 17.2.1 and 17.2.5: Version Negotiation (version == 0) and Retry (pkt_type == 3)
        // have no Length varint; the rest of the datagram is opaque Retry token + integrity tag
        // and cannot contain coalesced packets.
        if version != 1 || pkt_type == 3 {
            break;
        }
        let dcid_len = usize::from(dgram[off + 5]);
        let scid_len_pos = off + 6 + dcid_len;
        if dgram.len() <= scid_len_pos {
            break;
        }
        let scid_len = usize::from(dgram[scid_len_pos]);
        let mut pos = scid_len_pos + 1 + scid_len;
        if dgram.len() < pos {
            break;
        }
        if pkt_type == 0 {
            // Server Initial: skip token_len + payload_len.
            let Some((token_len, _)) = read_quic_varint(dgram, &mut pos) else {
                break;
            };
            let Ok(token_len) = usize::try_from(token_len) else {
                break;
            };
            let Some(after_token) = pos.checked_add(token_len) else {
                break;
            };
            if after_token > dgram.len() {
                break;
            }
            pos = after_token;
            let Some((pkt_len, _)) = read_quic_varint(dgram, &mut pos) else {
                break;
            };
            off = pos.saturating_add(usize::try_from(pkt_len).unwrap_or(dgram.len()));
            continue;
        }
        if pkt_type != 2 {
            let Some((pkt_len, _)) = read_quic_varint(dgram, &mut pos) else {
                break;
            };
            off = pos.saturating_add(usize::try_from(pkt_len).unwrap_or(dgram.len()));
            continue;
        }
        // Server Handshake packet (pkt_type == 2).
        let (pkt_len, _) = read_quic_varint(dgram, &mut pos)
            .unwrap_or_else(|| panic!("{label}: truncated Handshake length varint at offset {pos}"));
        let pkt_len = usize::try_from(pkt_len).expect("usize");
        let pn_offset = pos;
        let pkt_end = pn_offset
            .checked_add(pkt_len)
            .unwrap_or_else(|| panic!("{label}: Handshake length overflow ({pkt_len})"));
        assert!(
            pkt_end <= dgram.len() && pn_offset + 20 <= pkt_end,
            "{label}: malformed server Handshake packet bounds (off={off}, pn_offset={pn_offset}, pkt_len={pkt_len}, dgram_len={})",
            dgram.len()
        );
        spans.push((off, pn_offset, pkt_end));
        off = pkt_end;
    }
    spans
}

#[test]
fn retry_datagram_stops_coalescing_without_misparsing_token_as_handshake() {
    // Reproduce the 108-byte QUIC v1 Retry datagram layout whose opaque Retry token bytes would
    // previously be misread as a 1-byte Length varint jumping into a fake Handshake header at
    // pn_offset = 97 (pn_offset + 20 = 117 > 108).
    let mut retry = vec![0u8; 108];
    retry[0] = 0xf0; // Long header, fixed bit, Retry (pkt_type == 3).
    retry[1..5].copy_from_slice(&1u32.to_be_bytes());
    retry[5] = 8; // dcid_len
    retry[14] = 8; // scid_len -> pos = 23
    retry[23] = 48; // 1-byte varint 48 -> would jump to offset 24 + 48 = 72
    retry[72] = 0xe0; // Looks like Handshake (pkt_type == 2)
    retry[73..77].copy_from_slice(&1u32.to_be_bytes());
    retry[77] = 8; // fake dcid_len
    retry[86] = 8; // fake scid_len -> pos = 95
    retry[95] = 0x40; // fake 2-byte varint -> pn_offset = 97, leaving only 11 bytes (< 20)
    retry[96] = 0x0b;
    assert!(
        scan_server_handshake_packets(&retry, "synthetic-retry").is_empty(),
        "Retry packet must terminate coalescing scan immediately"
    );
}

/// Connects a QUIC v1 TLS 1.3 (`TLS13_AES_128_GCM_SHA256`) probe through `UdpCaptureProxy` to a
/// live running server, captures `SERVER_HANDSHAKE_TRAFFIC_SECRET`, wire-decrypts the server's
/// QUIC v1 Handshake packets, parses TLS `EncryptedExtensions` (`0x08`) -> extension `0x0039`,
/// and asserts the server's wire-encoded initial receive-window `TransportParameters` (and ZERO `VarInt::MAX`).
#[allow(
    clippy::too_many_lines,
    reason = "RFC 9001 server Handshake packet wire decryptor verifies server QUIC TransportParameters from EncryptedExtensions"
)]
fn assert_server_wire_transport_params(
    server_port: u16,
    sni: &str,
    alpn: &[u8],
    ca_der: &CertificateDer<'static>,
    expected_conn_window: u64,
    expected_stream_window: u64,
    label: &str,
) {
    let capture = UdpCaptureProxy::start(server_port);
    let key_log = Arc::new(CaptureServerHsSecretKeyLog::default());

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der.clone()).expect("add CA");
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls.key_log = Arc::clone(&key_log) as Arc<dyn rustls::KeyLog>;
    let quic_cli = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic cli");
    let cli_cfg = quinn::ClientConfig::new(Arc::new(quic_cli));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    rt.block_on(async {
        let ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("bind probe ep");
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            ep.connect_with(
                cli_cfg,
                SocketAddr::from((Ipv4Addr::LOCALHOST, capture.port)),
                sni,
            )
            .expect("connect_with"),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: probe connect timed out"))
        .unwrap_or_else(|e| panic!("{label}: probe connect failed: {e}"));
        conn.close(0u32.into(), b"probe");
        ep.wait_idle().await;
    });

    let secret = key_log
        .server_hs_secret
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| panic!("{label}: missing SERVER_HANDSHAKE_TRAFFIC_SECRET"));
    let prk = Prk::new_less_safe(HKDF_SHA256, &secret);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp_key = [0u8; 16];
    quic_hkdf_expand_label(&prk, b"tls13 quic key", &mut key);
    quic_hkdf_expand_label(&prk, b"tls13 quic iv", &mut iv);
    quic_hkdf_expand_label(&prk, b"tls13 quic hp", &mut hp_key);
    let hp_cipher = AesEcbBlockCipher::new(&hp_key).expect("aes-ecb");
    let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).expect("aes-gcm"));

    let s2c = capture.snapshot_s2c();
    assert!(!s2c.is_empty(), "{label}: no server long-header packets captured");
    let mut hs_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for dgram in &s2c {
        for (off, pn_offset, pkt_end) in scan_server_handshake_packets(dgram, label) {
            let first_enc = dgram[off];
            let sample: [u8; 16] = dgram[pn_offset + 4..pn_offset + 20]
                .try_into()
                .expect("sample");
            let mask = hp_cipher.encrypt_block(sample);
            let first = first_enc ^ (mask[0] & 0x0f);
            let pn_len = usize::from(first & 0x03) + 1;

            let mut header = dgram[off..pn_offset + pn_len].to_vec();
            header[0] = first;
            let mut pn_be = [0u8; 8];
            for idx in 0..pn_len {
                let b = dgram[pn_offset + idx] ^ mask[1 + idx];
                header[pn_offset - off + idx] = b;
                pn_be[8 - pn_len + idx] = b;
            }
            let mut nonce = iv;
            for (n, p) in nonce[4..].iter_mut().zip(&pn_be) {
                *n ^= *p;
            }
            let mut payload = dgram[pn_offset + pn_len..pkt_end].to_vec();
            let plain_len = aead
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(header.as_slice()),
                    &mut payload,
                )
                .unwrap_or_else(|_| panic!("{label}: failed to decrypt server Handshake packet"))
                .len();
            payload.truncate(plain_len);
            collect_crypto_frames(&payload, &mut hs_chunks, label);
        }
    }

    let crypto = reassemble_crypto(hs_chunks);
    assert!(
        !crypto.is_empty(),
        "{label}: no server Handshake CRYPTO data reassembled"
    );
    // Walk TLS 1.3 Handshake messages to find EncryptedExtensions (0x08).
    let mut cur = 0usize;
    let mut tp_raw: Option<&[u8]> = None;
    while cur + 4 <= crypto.len() {
        let hs_type = crypto[cur];
        let hs_len = (usize::from(crypto[cur + 1]) << 16)
            | (usize::from(crypto[cur + 2]) << 8)
            | usize::from(crypto[cur + 3]);
        let msg_start = cur + 4;
        let msg_end = msg_start + hs_len;
        if hs_type == 0x08 {
            let mut epos = msg_start;
            let exts_len = usize::from(read_u16(&crypto, &mut epos));
            let exts_end = epos + exts_len;
            while epos < exts_end {
                let id = read_u16(&crypto, &mut epos);
                let len = usize::from(read_u16(&crypto, &mut epos));
                if id == 0x0039 {
                    tp_raw = Some(&crypto[epos..epos + len]);
                }
                epos += len;
            }
            break;
        }
        cur = msg_end;
    }
    let tp_raw =
        tp_raw.unwrap_or_else(|| panic!("{label}: missing server QUIC transport parameters"));
    let tps = parse_window_tps(tp_raw);
    assert_eq!(tps.get(&0x20).copied(), None, "{label}: unexpected DATAGRAM capacity");
    assert_window_tps(&tps, expected_conn_window, expected_stream_window, label);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies universal transport.type=quic client/server windows, Chrome Parrot 6M/15M lock, custom init<max, and 3 MiB duplex transfer across VLESS, Trojan, and VMess"
)]
fn e2e_universal_quic_transport_windows_and_3mb_duplex() {
    let dir = TempDirGuard::new("transport_quic");
    let echo = EchoTcpServer::start();
    let pki = write_ecdsa_pki(&dir.0, "g24b_quic", "g24b-quic.local.test");

    let vless_port = free_v4_udp_port();
    let trojan_port = free_v4_udp_port();
    let vm_port = free_v4_udp_port();

    let vless_rustls_cap = UdpCaptureProxy::start(vless_port);
    let vless_chrome_cap = UdpCaptureProxy::start(vless_port);
    let vless_custom_cap = UdpCaptureProxy::start(vless_port);
    let trojan_rustls_cap = UdpCaptureProxy::start(trojan_port);
    let vm_chrome_cap = UdpCaptureProxy::start(vm_port);

    let cert_str = pki.cert.to_string_lossy().into_owned();
    let key_str = pki.key.to_string_lossy().into_owned();
    let ca_str = pki.ca.to_string_lossy().into_owned();

    // Server core: default VLESS QUIC, default Trojan QUIC, default VMess QUIC
    // (all omitted windows -> 1M->8M stream / 2.5M->20M conn).
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-quic-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": vless_port},
                "transport": {"type": "quic"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["h3"],
                        "certificates": [{"certFile": cert_str, "keyFile": key_str}]
                    }
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "trojan-quic-in",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": trojan_port},
                "transport": {"type": "quic"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["h3"],
                        "certificates": [{"certFile": cert_str, "keyFile": key_str}]
                    }
                },
                "settings": {"users": [{"password": "g24b-trojan-password"}]}
            },
            {
                "tag": "vmess-quic-in",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": vm_port},
                "transport": {"type": "quic"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": ["h3"],
                        "certificates": [{"certFile": cert_str, "keyFile": key_str}]
                    }
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0, 10);

    // Wire-verify server initial TransportParameters (1 MiB stream / 2.5 MiB conn, zero VarInt::MAX)
    // across VLESS, Trojan, and VMess QUIC inbounds!
    assert_server_wire_transport_params(
        vless_port,
        "g24b-quic.local.test",
        b"h3",
        &pki.ca_der,
        M2_5,
        M1,
        "vless-quic-server",
    );
    assert_server_wire_transport_params(
        trojan_port,
        "g24b-quic.local.test",
        b"h3",
        &pki.ca_der,
        M2_5,
        M1,
        "trojan-quic-server",
    );
    assert_server_wire_transport_params(
        vm_port,
        "g24b-quic.local.test",
        b"h3",
        &pki.ca_der,
        M2_5,
        M1,
        "vmess-quic-server",
    );

    let s_vless_r = free_v4_tcp_port();
    let s_vless_c = free_v4_tcp_port();
    let s_vless_custom = free_v4_tcp_port();
    let s_trojan_r = free_v4_tcp_port();
    let socks_vm_chrome = free_v4_tcp_port();

    let cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [ca_str]}
        },
        "inbound": [
            {"tag": "in-vr", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_vless_r}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-vc", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_vless_c}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-vcustom", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_vless_custom}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-tr", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_trojan_r}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "in-mc", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_vm_chrome}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [
            {
                "tag": "out-vr",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": vless_rustls_cap.port},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "g24b-quic.local.test", "fingerprint": "rustls"}},
                "settings": {"uuid": TEST_UUID}
            },
            {
                "tag": "out-vc",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": vless_chrome_cap.port},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": M1,
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5,
                        "maxConnReceiveWindowBytes": M20
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "g24b-quic.local.test", "fingerprint": "chrome"}},
                "settings": {"uuid": TEST_UUID}
            },
            {
                "tag": "out-vcustom",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": vless_custom_cap.port},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": K256,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": K512,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "g24b-quic.local.test", "fingerprint": "rustls"}},
                "settings": {"uuid": TEST_UUID}
            },
            {
                "tag": "out-tr",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": trojan_rustls_cap.port},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "g24b-quic.local.test", "fingerprint": "rustls"}},
                "settings": {"password": "g24b-trojan-password"}
            },
            {
                "tag": "out-mc",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": vm_chrome_cap.port},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": K256,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": K512,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "g24b-quic.local.test", "fingerprint": "chrome"}},
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-vr"]}, "action": {"type": "route", "outbound": "out-vr"}},
                {"when": {"inbound": ["in-vc"]}, "action": {"type": "route", "outbound": "out-vc"}},
                {"when": {"inbound": ["in-vcustom"]}, "action": {"type": "route", "outbound": "out-vcustom"}},
                {"when": {"inbound": ["in-tr"]}, "action": {"type": "route", "outbound": "out-tr"}},
                {"when": {"inbound": ["in-mc"]}, "action": {"type": "route", "outbound": "out-mc"}}
            ],
            "final": "out-vr"
        }
    });
    let _cli = start_core(&cli_cfg.to_string(), &dir.0, 10);

    // 3 MiB duplex transfer across VLESS default QUIC server (1M->8M / 2.5M->20M) + Trojan default QUIC.
    let payload_3m: Vec<u8> = (0usize..(3 * 1024 * 1024))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    assert_eq!(
        wait_for_socks5_echo_duplex(s_vless_r, echo.port, &payload_3m),
        payload_3m
    );
    assert_eq!(
        wait_for_socks5_echo_duplex(s_trojan_r, echo.port, &payload_3m),
        payload_3m
    );
    assert_eq!(
        wait_for_socks5_echo_duplex(s_vless_c, echo.port, b"vless-quic-chrome-parrot"),
        b"vless-quic-chrome-parrot"
    );
    assert_eq!(
        wait_for_socks5_echo_duplex(s_vless_custom, echo.port, b"vless-quic-custom-autotune"),
        b"vless-quic-custom-autotune"
    );
    assert_eq!(
        wait_for_socks5_echo_duplex(socks_vm_chrome, echo.port, b"vmess-quic-chrome-parrot"),
        b"vmess-quic-chrome-parrot"
    );

    // Wire-decrypted client Initial TransportParameters assertions:
    assert_client_initial_windows(&vless_rustls_cap.snapshot_c2s(), M20, M8, None, "vless-quic-rustls");
    assert_client_initial_windows(&vless_chrome_cap.snapshot_c2s(), M15, M6, Some(65_536), "vless-quic-chrome");
    assert_client_initial_windows(
        &vless_custom_cap.snapshot_c2s(),
        K512,
        K256,
        None,
        "vless-quic-custom-init-lt-max",
    );
    assert_client_initial_windows(&trojan_rustls_cap.snapshot_c2s(), M20, M8, None, "trojan-quic-rustls");
    assert_client_initial_windows(&vm_chrome_cap.snapshot_c2s(), M15, M6, Some(65_536), "vmess-quic-chrome");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies live DoQ and DoH3 queries plus wire-decrypted client and server TransportParameters with zero VarInt::MAX"
)]
fn e2e_doq_and_doh3_wire_bounded_windows_client_and_server() {
    let dir = TempDirGuard::new("dns_quic_windows");
    let pki = write_ecdsa_pki(&dir.0, "g24b_dns", "dns.g24b.local.test");

    let doq_srv_port = free_v4_udp_port();
    let doh3_srv_port = free_v4_udp_port();
    let doq_rustls_cap = UdpCaptureProxy::start(doq_srv_port);
    let doh3_rustls_cap = UdpCaptureProxy::start(doh3_srv_port);
    let doh3_chrome_cap = UdpCaptureProxy::start(doh3_srv_port);

    let cert_str = pki.cert.to_string_lossy().into_owned();
    let key_str = pki.key.to_string_lossy().into_owned();
    let ca_str = pki.ca.to_string_lossy().into_owned();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-r",
                "type": "hosts",
                "settings": {"entries": {"bounded.g24b.test": ["198.51.100.99"]}}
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
                        "certificates": [{"certFile": cert_str, "keyFile": key_str}]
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
                        "certificates": [{"certFile": cert_str, "keyFile": key_str}]
                    }
                },
                "settings": {"mode": "doh3", "path": "/dns-query"}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0, 10);

    // 1. Wire-decrypted server TransportParameters (ZERO VarInt::MAX on wire!):
    //    DoQ server: 65,537 B stream / 1 MiB conn; DoH3 server: 128 KiB stream / 2 MiB conn.
    assert_server_wire_transport_params(
        doq_srv_port,
        "dns.g24b.local.test",
        b"doq",
        &pki.ca_der,
        M1,
        K64_PLUS_1,
        "doq-server",
    );
    assert_server_wire_transport_params(
        doh3_srv_port,
        "dns.g24b.local.test",
        b"h3",
        &pki.ca_der,
        M2,
        K128,
        "doh3-server",
    );

    // 2. Live non-Chrome DoQ client -> 256 KiB stream / 1 MiB conn on wire Initial TPs.
    let (local_doq_rustls, reservation) = dns_listener_port::reserve();
    let doq_rustls_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [ca_str]}
        },
        "dns": {
            "resolvers": [{
                "tag": "up-doq",
                "type": "quic",
                "server": {"address": "127.0.0.1", "port": doq_rustls_cap.port},
                "tls": {"serverName": "dns.g24b.local.test", "fingerprint": "rustls"}
            }],
            "final": "up-doq"
        },
        "inbound": [{
            "tag": "local-doq-r",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": local_doq_rustls},
            "settings": {"mode": "plain"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    drop(reservation);
    let _doq_r_cli = start_core(&doq_rustls_cfg.to_string(), &dir.0, 10);

    // 3. Live non-Chrome DoH3 client -> 256 KiB stream / 2 MiB conn on wire Initial TPs.
    let (local_doh3_rustls, reservation) = dns_listener_port::reserve();
    let doh3_rustls_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [ca_str]}
        },
        "dns": {
            "resolvers": [{
                "tag": "up-doh3-r",
                "type": "h3",
                "server": {"address": "127.0.0.1", "port": doh3_rustls_cap.port},
                "settings": {"path": "/dns-query"},
                "tls": {"serverName": "dns.g24b.local.test", "fingerprint": "rustls"}
            }],
            "final": "up-doh3-r"
        },
        "inbound": [{
            "tag": "local-doh3-r",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": local_doh3_rustls},
            "settings": {"mode": "plain"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    drop(reservation);
    let _doh3_r_cli = start_core(&doh3_rustls_cfg.to_string(), &dir.0, 10);

    // 4. Live Chrome Parrot DoH3 client -> 6 MiB stream / 15 MiB conn fixed on wire Initial TPs.
    let (local_doh3_chrome, reservation) = dns_listener_port::reserve();
    let doh3_chrome_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [ca_str]}
        },
        "dns": {
            "resolvers": [{
                "tag": "up-doh3-c",
                "type": "h3",
                "server": {"address": "127.0.0.1", "port": doh3_chrome_cap.port},
                "settings": {"path": "/dns-query"},
                "tls": {"serverName": "dns.g24b.local.test", "fingerprint": "chrome"}
            }],
            "final": "up-doh3-c"
        },
        "inbound": [{
            "tag": "local-doh3-c",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": local_doh3_chrome},
            "settings": {"mode": "plain"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    drop(reservation);
    let _doh3_c_cli = start_core(&doh3_chrome_cfg.to_string(), &dir.0, 10);

    let expected_ip = Ipv4Addr::new(198, 51, 100, 99);
    wait_for_dns_a(local_doq_rustls, "bounded.g24b.test", expected_ip);
    wait_for_dns_a(local_doh3_rustls, "bounded.g24b.test", expected_ip);
    wait_for_dns_a(local_doh3_chrome, "bounded.g24b.test", expected_ip);

    assert_client_initial_windows(&doq_rustls_cap.snapshot_c2s(), M1, K256, None, "doq-client-rustls");
    assert_client_initial_windows(
        &doh3_rustls_cap.snapshot_c2s(),
        M2,
        K256,
        None,
        "doh3-client-rustls",
    );
    assert_client_initial_windows(
        &doh3_chrome_cap.snapshot_c2s(),
        M15,
        M6,
        Some(65_536),
        "doh3-client-chrome",
    );
}
