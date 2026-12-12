#![cfg(all(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Deterministic offline loopback golden test matrix for adaptive UDP NAT and `FakeIP`:
//! - `DirectFullCone` Adaptive conflict isolation & `FakeIP` reverse restoration (`T01`–`T15`)
//! - `FakeIP` unallocated & expired/evicted leak prevention (Direct & Proxy, Packet 1 & Packet 2)
//! - Trojan / Shadowsocks legacy overseas `Domain -> IP` zero-cost compat + strict `Host::Ip` negatives
//! - Client UDP NAT runtime wiring:
//!   1. Default Full-Cone TUN anti-swallowing when subsequent packets match `route` `udpNat` APDM/APDF
//!   2. `udpAssociationMode: "perDomain"` on a legacy non-domain-echoing server (0 local DNS, dual colliding
//!      `FakeIP` domains + pure-IP STUN preserving EIM) + sibling `weneed-node` (`"auto"`) in the same
//!      `selector` group unaffected after live selector switch
//!   3. `udpAssociationMode: "perTarget"` splitting pure-IP multi-targets into independent remote associations

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, Salt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use weneed_config_adapter::{
    evp_bytes_to_key, parse_native_config_json, trojan_password_sha224_hex,
};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PreparedTunCore, TunCore};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig};

const BOUND: Duration = Duration::from_secs(6);
const TUN_DNS_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 1), 53);

struct LiteralOnlyDns;

impl Resolver for LiteralOnlyDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("offline test forbids external OS DNS"))
    }
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(20),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12)).unwrap()
}

fn test_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for &chunk in chunks {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}

fn build_ipv4_udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp_len = u16::try_from(8 + payload.len()).expect("udp len fits u16");
    let total_len = u16::try_from(20 + usize::from(udp_len)).expect("ip len fits u16");
    let mut pkt = vec![0u8; usize::from(total_len)];

    // IPv4 header
    pkt[0] = 0x45;
    pkt[1] = 0;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[10..12].copy_from_slice(&[0, 0]);
    pkt[12..16].copy_from_slice(&src.ip().octets());
    pkt[16..20].copy_from_slice(&dst.ip().octets());
    let ip_cksum = internet_checksum(0, &pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // UDP header
    pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
    pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[26..28].copy_from_slice(&[0, 0]);
    pkt[28..].copy_from_slice(payload);

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.ip().octets());
    pseudo[4..8].copy_from_slice(&dst.ip().octets());
    pseudo[8] = 0;
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let mut pseudo_sum = 0u32;
    for &chunk in pseudo.as_chunks::<2>().0 {
        pseudo_sum += u32::from(u16::from_be_bytes(chunk));
    }
    let udp_cksum = match internet_checksum(pseudo_sum, &pkt[20..]) {
        0 => 0xffff,
        v => v,
    };
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
    pkt
}

fn parse_ipv4_udp(frame: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, Vec<u8>)> {
    if frame.len() < 28 || (frame[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(frame[0] & 0x0f) * 4;
    if ihl < 20 || frame.len() < ihl + 8 || frame[9] != 17 {
        return None;
    }
    let src_ip = Ipv4Addr::new(frame[12], frame[13], frame[14], frame[15]);
    let dst_ip = Ipv4Addr::new(frame[16], frame[17], frame[18], frame[19]);
    let src_port = u16::from_be_bytes([frame[ihl], frame[ihl + 1]]);
    let dst_port = u16::from_be_bytes([frame[ihl + 2], frame[ihl + 3]]);
    let udp_len = usize::from(u16::from_be_bytes([frame[ihl + 4], frame[ihl + 5]]));
    if udp_len < 8 || frame.len() < ihl + udp_len {
        return None;
    }
    let payload = frame[ihl + 8..ihl + udp_len].to_vec();
    Some((
        SocketAddrV4::new(src_ip, src_port),
        SocketAddrV4::new(dst_ip, dst_port),
        payload,
    ))
}

fn build_dns_a_query(txid: u16, domain: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        out.push(u8::try_from(label.len()).expect("label len"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    out
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if off >= pkt.len() || steps > 64 {
            return None;
        }
        steps += 1;
        let len = pkt[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if off + 2 > pkt.len() {
                return None;
            }
            return Some(off + 2);
        }
        off += 1 + usize::from(len);
    }
}

fn parse_dns_a_reply(pkt: &[u8], expected_txid: u16) -> Option<Ipv4Addr> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[0], pkt[1]]) != expected_txid {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_dns_name(pkt, off)?;
        if off + 4 > pkt.len() {
            return None;
        }
        off += 4;
    }
    for _ in 0..an {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]));
        off += 10;
        if off + rdlen > pkt.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            ));
        }
        off += rdlen;
    }
    None
}

struct TunHarness {
    core: TunCore,
    client_io: MemoryPacketIo,
    pending: VecDeque<(SocketAddrV4, SocketAddrV4, Vec<u8>)>,
    next_txid: u16,
}

impl TunHarness {
    async fn start(cfg_json: &Value) -> Self {
        let plan = Arc::new(
            parse_native_config_json(&cfg_json.to_string())
                .unwrap_or_else(|e| panic!("failed to parse test config: {e}\n{cfg_json}")),
        );
        let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
        let prepared = PreparedTunCore::prepare_shared(
            &plan,
            LiteralOnlyDns,
            FirstAddress,
            test_platform(),
            test_policy(),
            Some(&client_cfg),
        )
        .unwrap();
        let (server_io, client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
        let core = prepared
            .start(server_io, TunTcpConfig::default())
            .await
            .unwrap();
        Self {
            core,
            client_io,
            pending: VecDeque::new(),
            next_txid: 0x1000,
        }
    }

    async fn send_udp(&mut self, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) {
        let pkt = build_ipv4_udp(src, dst, payload);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match self.client_io.try_send(&pkt) {
                Ok(()) => return,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(err) => panic!("TUN send_udp failed: {err}"),
            }
        }
    }

    async fn recv_udp_matching<F>(
        &mut self,
        timeout: Duration,
        mut pred: F,
    ) -> Option<(SocketAddrV4, SocketAddrV4, Vec<u8>)>
    where
        F: FnMut(&(SocketAddrV4, SocketAddrV4, Vec<u8>)) -> bool,
    {
        if let Some(pos) = self.pending.iter().position(&mut pred) {
            return self.pending.remove(pos);
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            match self.client_io.try_recv() {
                Ok(Some(raw)) => {
                    if let Some(parsed) = parse_ipv4_udp(&raw) {
                        if pred(&parsed) {
                            return Some(parsed);
                        }
                        self.pending.push_back(parsed);
                    }
                }
                Ok(None) => tokio::time::sleep(Duration::from_millis(2)).await,
                Err(_) => return None,
            }
        }
        None
    }

    async fn expect_no_udp<F>(&mut self, wait: Duration, mut pred: F)
    where
        F: FnMut(&(SocketAddrV4, SocketAddrV4, Vec<u8>)) -> bool,
    {
        if let Some(pkt) = self.recv_udp_matching(wait, &mut pred).await {
            panic!(
                "expected NO matching UDP datagram, but received src={} dst={} payload={:?}",
                pkt.0,
                pkt.1,
                String::from_utf8_lossy(&pkt.2)
            );
        }
    }

    async fn query_fake_ip(&mut self, client_src: SocketAddrV4, domain: &str) -> Ipv4Addr {
        let txid = self.next_txid;
        self.next_txid = self.next_txid.wrapping_add(1).max(1);
        let q = build_dns_a_query(txid, domain);
        self.send_udp(client_src, TUN_DNS_ADDR, &q).await;
        let (_src, _dst, resp) = self
            .recv_udp_matching(BOUND, |(s, d, _)| *s == TUN_DNS_ADDR && *d == client_src)
            .await
            .unwrap_or_else(|| panic!("timed out waiting for TUN DNS FakeIP reply for {domain}"));
        parse_dns_a_reply(&resp, txid)
            .unwrap_or_else(|| panic!("invalid DNS A reply for {domain}: {resp:?}"))
    }

    async fn stop(self) {
        let report = self.core.stop().await.unwrap();
        assert!(
            report.cleanup_clean,
            "TUN core stop must be clean: {report:#?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Mock Trojan TLS UDP server (Legacy IP-echo, Modern Domain-echo, Negative)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum MockTrojanMode {
    /// Resolves any domain remotely to `overseas_ip` and echoes ONLY `ATYP=IPv4(overseas_ip)` + port!
    /// Never echoes domains. Embeds `assoc:<id>|<payload>` in every reply.
    LegacyResolveToFixedIp(Ipv4Addr),
    /// Echoes `ATYP=Domain` for domains and `ATYP=IPv4` for IPs. Embeds `assoc:<id>|<payload>`.
    ModernEchoDomain,
    /// For literal IP targets, first injects a wrong-IP reply and wrong-port reply, then the real reply.
    NegativeSpoofThenValid,
}

#[derive(Debug, Clone)]
struct TrojanReceivedPacket {
    #[allow(
        dead_code,
        reason = "included in Debug output on Trojan test assertion failures"
    )]
    assoc_id: usize,
    is_domain: bool,
    host: String,
    port: u16,
    #[allow(
        dead_code,
        reason = "included in Debug output on Trojan test assertion failures"
    )]
    payload: Vec<u8>,
}

struct MockTrojanServer {
    port: u16,
    associations: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<TrojanReceivedPacket>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockTrojanServer {
    fn start(password: &str, mode: MockTrojanMode) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec![
            "trojan.test".to_owned(),
            "127.0.0.1".to_owned(),
        ])
        .expect("rcgen self-signed cert");
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let tls_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .expect("rustls server config"),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let expected_hash = trojan_password_sha224_hex(password).to_vec();
        let associations = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let assoc_bg = Arc::clone(&associations);
        let recv_bg = Arc::clone(&received);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let tls_cfg = Arc::clone(&tls_cfg);
                        let expected_hash = expected_hash.clone();
                        let assoc_id = assoc_bg.fetch_add(1, Ordering::SeqCst) + 1;
                        let recv_clone = Arc::clone(&recv_bg);
                        let stop_clone = Arc::clone(&stop_bg);
                        workers.push(thread::spawn(move || {
                            handle_trojan_conn(
                                stream,
                                tls_cfg,
                                &expected_hash,
                                mode,
                                assoc_id,
                                &recv_clone,
                                &stop_clone,
                            );
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Self {
            port,
            associations,
            received,
            stop,
            handle: Some(handle),
        }
    }

    fn total_associations(&self) -> usize {
        self.associations.load(Ordering::SeqCst)
    }

    fn received_packets(&self) -> Vec<TrojanReceivedPacket> {
        self.received.lock().unwrap().clone()
    }
}

impl Drop for MockTrojanServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_exact_or_stop<R: Read>(r: &mut R, buf: &mut [u8], stop: &AtomicBool) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        if stop.load(Ordering::Relaxed) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        match r.read(&mut buf[off..]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(n) => off += n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_socks5_addr<R: Read>(r: &mut R, stop: &AtomicBool) -> io::Result<(bool, String, u16)> {
    let mut atyp = [0u8; 1];
    read_exact_or_stop(r, &mut atyp, stop)?;
    let (is_domain, host) = match atyp[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            read_exact_or_stop(r, &mut ip, stop)?;
            (false, Ipv4Addr::from(ip).to_string())
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            read_exact_or_stop(r, &mut dlen, stop)?;
            let mut raw = vec![0u8; usize::from(dlen[0])];
            read_exact_or_stop(r, &mut raw, stop)?;
            (true, String::from_utf8_lossy(&raw).into_owned())
        }
        0x04 => {
            let mut ip = [0u8; 16];
            read_exact_or_stop(r, &mut ip, stop)?;
            (false, std::net::Ipv6Addr::from(ip).to_string())
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad atyp")),
    };
    let mut p = [0u8; 2];
    read_exact_or_stop(r, &mut p, stop)?;
    Ok((is_domain, host, u16::from_be_bytes(p)))
}

fn write_trojan_udp_packet<W: Write>(
    w: &mut W,
    is_domain: bool,
    host: &str,
    port: u16,
    payload: &[u8],
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(64 + payload.len());
    if is_domain {
        let bytes = host.as_bytes();
        frame.push(0x03);
        frame.push(u8::try_from(bytes.len()).unwrap());
        frame.extend_from_slice(bytes);
    } else if let Ok(v4) = host.parse::<Ipv4Addr>() {
        frame.push(0x01);
        frame.extend_from_slice(&v4.octets());
    } else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported host"));
    }
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(payload);
    w.write_all(&frame)?;
    w.flush()
}

fn handle_trojan_conn(
    stream: std::net::TcpStream,
    tls_cfg: Arc<rustls::ServerConfig>,
    expected_hash: &[u8],
    mode: MockTrojanMode,
    assoc_id: usize,
    received: &Mutex<Vec<TrojanReceivedPacket>>,
    stop: &AtomicBool,
) {
    let Ok(conn) = rustls::ServerConnection::new(tls_cfg) else {
        return;
    };
    let mut tls = rustls::StreamOwned::new(conn, stream);

    // 1. Read Trojan header: 56B hash + CRLF + CMD(1B) + Addr + Port + CRLF
    let mut hash_buf = [0u8; 56];
    if read_exact_or_stop(&mut tls, &mut hash_buf, stop).is_err() {
        return;
    }
    if hash_buf != expected_hash {
        return;
    }
    let mut crlf = [0u8; 2];
    if read_exact_or_stop(&mut tls, &mut crlf, stop).is_err() || crlf != *b"\r\n" {
        return;
    }
    let mut cmd = [0u8; 1];
    if read_exact_or_stop(&mut tls, &mut cmd, stop).is_err() || cmd[0] != 0x03 {
        return;
    }
    if read_socks5_addr(&mut tls, stop).is_err() {
        return;
    }
    if read_exact_or_stop(&mut tls, &mut crlf, stop).is_err() || crlf != *b"\r\n" {
        return;
    }

    // 2. Read Trojan UDP packets continuously on this association.
    while let Ok((is_domain, host, port)) = read_socks5_addr(&mut tls, stop) {
        let mut len_buf = [0u8; 2];
        if read_exact_or_stop(&mut tls, &mut len_buf, stop).is_err() {
            break;
        }
        if read_exact_or_stop(&mut tls, &mut crlf, stop).is_err() || crlf != *b"\r\n" {
            break;
        }
        let len = usize::from(u16::from_be_bytes(len_buf));
        let mut payload = vec![0u8; len];
        if read_exact_or_stop(&mut tls, &mut payload, stop).is_err() {
            break;
        }
        received.lock().unwrap().push(TrojanReceivedPacket {
            assoc_id,
            is_domain,
            host: host.clone(),
            port,
            payload: payload.clone(),
        });

        let tagged = format!("assoc:{assoc_id}|{}", String::from_utf8_lossy(&payload)).into_bytes();
        match mode {
            MockTrojanMode::LegacyResolveToFixedIp(overseas_ip) => {
                // Legacy third-party server: NEVER echoes domains — resolves domain to `overseas_ip`
                // and echoes `ATYP=IPv4(overseas_ip)` + port! Pure IP echoes back that IP + port.
                let reply_ip = if is_domain {
                    overseas_ip.to_string()
                } else {
                    host
                };
                if write_trojan_udp_packet(&mut tls, false, &reply_ip, port, &tagged).is_err() {
                    break;
                }
            }
            MockTrojanMode::ModernEchoDomain => {
                if write_trojan_udp_packet(&mut tls, is_domain, &host, port, &tagged).is_err() {
                    break;
                }
            }
            MockTrojanMode::NegativeSpoofThenValid => {
                // First inject wrong IP (same port) & wrong port (same IP).
                // On a fixed-target literal IP association, FixedTargetReplyOwner must reject them!
                let _ = write_trojan_udp_packet(&mut tls, false, "203.0.113.99", port, b"spoof-wrong-ip");
                let _ = write_trojan_udp_packet(&mut tls, false, &host, port.wrapping_add(1), b"spoof-wrong-port");
                if write_trojan_udp_packet(&mut tls, is_domain, &host, port, &tagged).is_err() {
                    break;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Mock Legacy Shadowsocks AEAD (aes-128-gcm) UDP server
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum MockSsMode {
    /// Legacy server: resolves any Domain remotely to `overseas_ip` and replies with `ATYP=IPv4(overseas_ip)`!
    LegacyResolveToFixedIp(Ipv4Addr),
    /// First sends wrong-IP and wrong-port spoofed packets, then valid reply.
    NegativeSpoofThenValid,
}

type SsReceivedPacket = (bool, String, u16, Vec<u8>);

struct MockShadowsocksUdpServer {
    port: u16,
    received: Arc<Mutex<Vec<SsReceivedPacket>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockShadowsocksUdpServer {
    #[allow(
        clippy::too_many_lines,
        reason = "mock Shadowsocks AEAD UDP server fixture supporting legacy resolve and spoof-then-valid test modes"
    )]
    fn start(password: &str, mode: MockSsMode) -> Self {
        let master_key = evp_bytes_to_key(password.as_bytes(), 16);
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let recv_bg = Arc::clone(&received);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut salt_counter = 1u64;
            let mut buf = [0u8; 4096];
            while !stop_bg.load(Ordering::Relaxed) {
                let (n, peer) = match sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if n <= 16 + 16 {
                    continue;
                }
                let salt = &buf[..16];
                let mut ct = buf[16..n].to_vec();
                let subkey = ss_derive_subkey(&master_key, salt);
                let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &subkey).unwrap());
                let Ok(plain) = key.open_in_place(
                    Nonce::assume_unique_for_key([0u8; 12]),
                    Aad::empty(),
                    &mut ct,
                ) else {
                    continue;
                };
                let mut cursor = io::Cursor::new(&*plain);
                let dummy_stop = AtomicBool::new(false);
                let Ok((is_domain, host, dst_port)) = read_socks5_addr(&mut cursor, &dummy_stop)
                else {
                    continue;
                };
                let pos = usize::try_from(cursor.position()).unwrap();
                let payload = plain[pos..].to_vec();
                recv_bg
                    .lock()
                    .unwrap()
                    .push((is_domain, host.clone(), dst_port, payload.clone()));

                let mut send_reply = |rep_ip: Ipv4Addr, rep_port: u16, rep_payload: &[u8]| {
                    let mut p = Vec::with_capacity(7 + rep_payload.len());
                    p.push(0x01);
                    p.extend_from_slice(&rep_ip.octets());
                    p.extend_from_slice(&rep_port.to_be_bytes());
                    p.extend_from_slice(rep_payload);

                    salt_counter = salt_counter.wrapping_add(1);
                    let mut out_salt = [0u8; 16];
                    out_salt[..8].copy_from_slice(&salt_counter.to_be_bytes());
                    out_salt[8..].copy_from_slice(b"mock-ss!");
                    let out_subkey = ss_derive_subkey(&master_key, &out_salt);
                    let out_key =
                        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &out_subkey).unwrap());
                    out_key
                        .seal_in_place_append_tag(
                            Nonce::assume_unique_for_key([0u8; 12]),
                            Aad::empty(),
                            &mut p,
                        )
                        .unwrap();
                    let mut wire = Vec::with_capacity(16 + p.len());
                    wire.extend_from_slice(&out_salt);
                    wire.extend_from_slice(&p);
                    let _ = sock.send_to(&wire, peer);
                };

                match mode {
                    MockSsMode::LegacyResolveToFixedIp(overseas_ip) => {
                        let ip = if is_domain {
                            overseas_ip
                        } else {
                            host.parse::<Ipv4Addr>().unwrap_or(overseas_ip)
                        };
                        send_reply(ip, dst_port, &payload);
                    }
                    MockSsMode::NegativeSpoofThenValid => {
                        let valid_ip = host
                            .parse::<Ipv4Addr>()
                            .unwrap_or(Ipv4Addr::new(198, 51, 100, 10));
                        send_reply(Ipv4Addr::new(198, 51, 100, 99), dst_port, b"ss-spoof-ip");
                        send_reply(valid_ip, dst_port.wrapping_add(1), b"ss-spoof-port");
                        send_reply(valid_ip, dst_port, &payload);
                    }
                }
            }
        });

        Self {
            port,
            received,
            stop,
            handle: Some(handle),
        }
    }

    fn received_packets(&self) -> Vec<SsReceivedPacket> {
        self.received.lock().unwrap().clone()
    }
}

impl Drop for MockShadowsocksUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn ss_derive_subkey(master_key: &[u8], salt: &[u8]) -> [u8; 16] {
    struct KeyLen(usize);
    impl aws_lc_rs::hkdf::KeyType for KeyLen {
        fn len(&self) -> usize {
            self.0
        }
    }
    let salt = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = salt.extract(master_key);
    let mut out = [0u8; 16];
    let info: [&[u8]; 1] = [b"ss-subkey"];
    prk.expand(&info, KeyLen(16))
        .unwrap()
        .fill(&mut out)
        .unwrap();
    out
}

// ===========================================================================
// TEST 1: DirectFullCone Adaptive Matrix (T01, T02, T03, T04, T05/T06, T08, T12, T14, T15)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "sequential golden DirectFullCone adaptive UDP matrix covering T01 through T15"
)]
async fn test_01_direct_full_cone_adaptive_matrix_t01_t02_t03_t04_t05_t06_t08_t12_t14_t15() {
    // Bind real loopback UDP servers on 127.0.0.1 and 127.0.0.2!
    let srv1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(srv1_addr) = srv1.local_addr().unwrap() else {
        unreachable!();
    };
    let srv2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(srv2_addr) = srv2.local_addr().unwrap() else {
        unreachable!();
    };
    let srv_ip2 = tokio::net::UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let SocketAddr::V4(srv_ip2_addr) = srv_ip2.local_addr().unwrap() else {
        unreachable!();
    };
    let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(stranger_addr) = stranger.local_addr().unwrap() else {
        unreachable!();
    };

    let mut host_entries = serde_json::Map::new();
    host_entries.insert("single.cdn.test".into(), json!(["127.0.0.1"]));
    host_entries.insert("stun1.test".into(), json!(["127.0.0.1"]));
    host_entries.insert("stun2.test".into(), json!(["127.0.0.2"]));
    host_entries.insert("svc-a.cdn.test".into(), json!(["127.0.0.1"]));
    host_entries.insert("svc-b.cdn.test".into(), json!(["127.0.0.1"]));
    host_entries.insert("alpha.cdn.test".into(), json!(["127.0.0.1"]));
    host_entries.insert("beta.cdn.test".into(), json!(["127.0.0.1"]));
    for i in 0..8 {
        host_entries.insert(format!("b{i}.cdn.test"), json!(["127.0.0.1"]));
    }

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {"tag": "hosts-res", "type": "hosts", "settings": {"entries": host_entries}},
                {"tag": "fake-res", "type": "fakeIp", "settings": {"ipv4Range": "198.18.10.0/24", "maxEntries": 128, "ttlSecs": 60}}
            ],
            "rules": [
                {"when": {"inbound": ["tun-in"]}, "action": {"type": "route", "resolver": "fake-res"}}
            ],
            "final": "hosts-res"
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.1/24"],
                "dns": {"mode": "hijackOnly", "addresses": ["10.250.0.1"]}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });

    let mut tun = TunHarness::start(&cfg).await;
    let dns_client = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 53000);
    let mut buf = [0u8; 256];

    // --- T01: Pure IP STUN/P2P shares ONE mapped NAT port across srv1 & srv2 ---
    let c_t01 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40001);
    tun.send_udp(c_t01, srv1_addr, b"t01-a").await;
    let (n, ep1) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"t01-a");
    srv1.send_to(b"t01-a-rep", ep1).await.unwrap();
    let (r_src, _, r_data) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_t01)
        .await
        .unwrap();
    assert_eq!(r_src, srv1_addr);
    assert_eq!(r_data, b"t01-a-rep");

    tun.send_udp(c_t01, srv2_addr, b"t01-b").await;
    let (n, ep2) = tokio::time::timeout(BOUND, srv2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"t01-b");
    assert_eq!(
        ep1.port(),
        ep2.port(),
        "T01: pure-IP EIM Full-Cone must reuse the exact same mapped NAT port"
    );
    srv2.send_to(b"t01-b-rep", ep2).await.unwrap();
    let (r_src, _, r_data) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_t01)
        .await
        .unwrap();
    assert_eq!(r_src, srv2_addr);
    assert_eq!(r_data, b"t01-b-rep");

    // --- T12: Unsolicited third-party DATA_UNMAPPED reply under EIF preserves real IP ---
    stranger.send_to(b"t12-unsolicited", ep1).await.unwrap();
    let (r_src, _, r_data) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_t01)
        .await
        .unwrap();
    assert_eq!(
        r_src, stranger_addr,
        "T12: EIF unsolicited reply must preserve real stranger IP:port"
    );
    assert_eq!(r_data, b"t12-unsolicited");

    // --- T02: Single FakeIP domain restores FakeIP on reply ---
    let fake_single = tun.query_fake_ip(dns_client, "single.cdn.test").await;
    let c_t02 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40002);
    let fake_single_dst = SocketAddrV4::new(fake_single, srv1_addr.port());
    tun.send_udp(c_t02, fake_single_dst, b"t02-direct").await;
    let (n, ep_t02) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"t02-direct");
    srv1.send_to(b"t02-direct-rep", ep_t02).await.unwrap();
    let (r_src, _, r_data) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_t02)
        .await
        .unwrap();
    assert_eq!(
        r_src, fake_single_dst,
        "T02: DirectFullCone must restore FakeIP source address"
    );
    assert_eq!(r_data, b"t02-direct-rep");

    // --- T03: Two FakeIP domains resolving to DIFFERENT real IPs (127.0.0.1 vs 127.0.0.2) share primary EIM port ---
    let fake_stun1 = tun.query_fake_ip(dns_client, "stun1.test").await;
    let fake_stun2 = tun.query_fake_ip(dns_client, "stun2.test").await;
    assert_ne!(fake_stun1, fake_stun2);
    let c_t03 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40003);
    let d_stun1 = SocketAddrV4::new(fake_stun1, srv1_addr.port());
    let d_stun2 = SocketAddrV4::new(fake_stun2, srv_ip2_addr.port());
    tun.send_udp(c_t03, d_stun1, b"t03-1").await;
    let (_, ep_s1) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    tun.send_udp(c_t03, d_stun2, b"t03-2").await;
    let (_, ep_s2) = tokio::time::timeout(BOUND, srv_ip2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ep_s1.port(),
        ep_s2.port(),
        "T03: non-colliding FakeIP domains (different real IPs) must keep single-port EIM Full-Cone"
    );
    srv_ip2.send_to(b"t03-2-rep", ep_s2).await.unwrap();
    srv1.send_to(b"t03-1-rep", ep_s1).await.unwrap();
    let (rs2, _, rd2) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_t03 && p == b"t03-2-rep")
        .await
        .unwrap();
    let (rs1, _, rd1) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_t03 && p == b"t03-1-rep")
        .await
        .unwrap();
    assert_eq!((rs1, rd1.as_slice()), (d_stun1, &b"t03-1-rep"[..]));
    assert_eq!((rs2, rd2.as_slice()), (d_stun2, &b"t03-2-rep"[..]));

    // --- T04: Same CDN IP (127.0.0.1) but DIFFERENT ports (srv1 vs srv2) share primary EIM port ---
    let fake_first_svc = tun.query_fake_ip(dns_client, "svc-a.cdn.test").await;
    let fake_second_svc = tun.query_fake_ip(dns_client, "svc-b.cdn.test").await;
    let c_t04 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40004);
    let dst_first_svc = SocketAddrV4::new(fake_first_svc, srv1_addr.port());
    let dst_second_svc = SocketAddrV4::new(fake_second_svc, srv2_addr.port());
    tun.send_udp(c_t04, dst_first_svc, b"t04-a").await;
    let (_, ep_a) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    tun.send_udp(c_t04, dst_second_svc, b"t04-b").await;
    let (_, ep_b) = tokio::time::timeout(BOUND, srv2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ep_a.port(),
        ep_b.port(),
        "T04: same real CDN IP with different ports must share single-port EIM primary socket"
    );
    srv1.send_to(b"t04-a-rep", ep_a).await.unwrap();
    srv2.send_to(b"t04-b-rep", ep_b).await.unwrap();
    let (ra, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_t04 && p == b"t04-a-rep")
        .await
        .unwrap();
    let (rb, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_t04 && p == b"t04-b-rep")
        .await
        .unwrap();
    assert_eq!(ra, dst_first_svc);
    assert_eq!(rb, dst_second_svc);

    // --- T05 / T06: Same source, dual FakeIP domains colliding on IDENTICAL real IP:port,
    //     reversed out-of-order replies + sticky flow lock check ---
    let fake_alpha = tun.query_fake_ip(dns_client, "alpha.cdn.test").await;
    let fake_beta = tun.query_fake_ip(dns_client, "beta.cdn.test").await;
    assert_ne!(fake_alpha, fake_beta);
    let c_t05 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40005);
    let d_alpha = SocketAddrV4::new(fake_alpha, srv1_addr.port());
    let d_beta = SocketAddrV4::new(fake_beta, srv1_addr.port());

    tun.send_udp(c_t05, d_alpha, b"t05-alpha").await;
    let (n1, ep_alpha) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n1], b"t05-alpha");

    tun.send_udp(c_t05, d_beta, b"t05-beta").await;
    let (n2, ep_beta) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n2], b"t05-beta");
    assert_ne!(
        ep_alpha.port(),
        ep_beta.port(),
        "T05/T06: colliding FakeIPs on identical real IP:port must isolate onto distinct outbound ports"
    );

    // Send replies in REVERSED order (beta first, alpha second)!
    srv1.send_to(b"t05-beta-rep", ep_beta).await.unwrap();
    srv1.send_to(b"t05-alpha-rep", ep_alpha).await.unwrap();
    let (r_beta, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_t05 && p == b"t05-beta-rep")
        .await
        .unwrap();
    let (r_alpha, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_t05 && p == b"t05-alpha-rep")
        .await
        .unwrap();
    assert_eq!(r_beta, d_beta, "T05/T06: beta must restore fakeBeta");
    assert_eq!(r_alpha, d_alpha, "T05/T06: alpha must restore fakeAlpha");

    // Second packets on same flows must remain locked to their assigned sockets!
    tun.send_udp(c_t05, d_beta, b"t05-beta-2").await;
    let (_, ep_beta2) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ep_beta2, ep_beta, "T05: active flow must stay locked to its isolated socket");

    // --- T08: Same source, FakeIP + bare real IP colliding on identical endpoint (BOTH orders!) ---
    // Order 1: FakeIP first, bare IP second
    let client_fake_then_ip = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40008);
    tun.send_udp(client_fake_then_ip, d_alpha, b"t08a-fake").await;
    let (_, fake_first_domain_ep) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    tun.send_udp(client_fake_then_ip, srv1_addr, b"t08a-bare").await;
    let (_, fake_first_literal_ep) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        fake_first_domain_ep.port(),
        fake_first_literal_ep.port(),
        "T08 order 1 must isolate"
    );
    srv1.send_to(b"t08a-bare-rep", fake_first_literal_ep)
        .await
        .unwrap();
    srv1.send_to(b"t08a-fake-rep", fake_first_domain_ep)
        .await
        .unwrap();
    let (rr1, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| {
            *d == client_fake_then_ip && p == b"t08a-bare-rep"
        })
        .await
        .unwrap();
    let (rf1, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| {
            *d == client_fake_then_ip && p == b"t08a-fake-rep"
        })
        .await
        .unwrap();
    assert_eq!(rr1, srv1_addr);
    assert_eq!(rf1, d_alpha);

    // Order 2: Bare IP first, FakeIP second
    let client_ip_then_fake = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40009);
    tun.send_udp(client_ip_then_fake, srv1_addr, b"t08b-bare").await;
    let (_, literal_first_ip_ep) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    tun.send_udp(client_ip_then_fake, d_alpha, b"t08b-fake").await;
    let (_, literal_first_domain_ep) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        literal_first_ip_ep.port(),
        literal_first_domain_ep.port(),
        "T08 order 2 must isolate"
    );
    srv1.send_to(b"t08b-fake-rep", literal_first_domain_ep)
        .await
        .unwrap();
    srv1.send_to(b"t08b-bare-rep", literal_first_ip_ep)
        .await
        .unwrap();
    let (rf2, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| {
            *d == client_ip_then_fake && p == b"t08b-fake-rep"
        })
        .await
        .unwrap();
    let (rr2, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| {
            *d == client_ip_then_fake && p == b"t08b-bare-rep"
        })
        .await
        .unwrap();
    assert_eq!(rf2, d_alpha);
    assert_eq!(rr2, srv1_addr);

    // --- T14: Cross-client SAME source port isolation ---
    let c1_t14 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40014);
    let c2_t14 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 3), 40014);
    tun.send_udp(c1_t14, d_alpha, b"t14-c1").await;
    let (n, t14_first_client_ep) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"t14-c1");
    tun.send_udp(c2_t14, d_alpha, b"t14-c2").await;
    let (n, t14_second_client_ep) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"t14-c2");
    assert_ne!(
        t14_first_client_ep.port(),
        t14_second_client_ep.port(),
        "T14: distinct client IPs must have independent NAT sessions"
    );
    srv1.send_to(b"t14-c2-rep", t14_second_client_ep)
        .await
        .unwrap();
    srv1.send_to(b"t14-c1-rep", t14_first_client_ep)
        .await
        .unwrap();
    let (s2, d2, _) = tun
        .recv_udp_matching(BOUND, |(_, _, p)| p == b"t14-c2-rep")
        .await
        .unwrap();
    let (s1, d1, _) = tun
        .recv_udp_matching(BOUND, |(_, _, p)| p == b"t14-c1-rep")
        .await
        .unwrap();
    assert_eq!((s1, d1), (d_alpha, c1_t14));
    assert_eq!((s2, d2), (d_alpha, c2_t14));

    // --- T15: Burst 8 colliding FakeIP flows through full TUN stack ---
    let c_t15 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40015);
    let mut burst_dsts = Vec::with_capacity(8);
    for i in 0..8 {
        let fip = tun.query_fake_ip(dns_client, &format!("b{i}.cdn.test")).await;
        burst_dsts.push(SocketAddrV4::new(fip, srv1_addr.port()));
    }
    for (i, &dst) in burst_dsts.iter().enumerate() {
        tun.send_udp(c_t15, dst, format!("t15-b-{i}").as_bytes())
            .await;
    }
    let mut burst_ports = HashSet::new();
    let mut burst_peers = Vec::with_capacity(8);
    for _ in 0..8 {
        let (n, peer) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        burst_ports.insert(peer.port());
        burst_peers.push((peer, buf[..n].to_vec()));
    }
    assert_eq!(burst_ports.len(), 8, "T15: 8 colliding burst flows must use 8 distinct mapped ports");
    for (peer, msg) in burst_peers.into_iter().rev() {
        srv1.send_to(&msg, peer).await.unwrap();
    }
    let mut got_map = HashMap::new();
    for _ in 0..8 {
        let (src, _, payload) = tun
            .recv_udp_matching(BOUND, |(_, d, _)| *d == c_t15)
            .await
            .unwrap();
        got_map.insert(String::from_utf8(payload).unwrap(), src);
    }
    for (i, &expected_dst) in burst_dsts.iter().enumerate() {
        assert_eq!(
            got_map.get(&format!("t15-b-{i}")).copied(),
            Some(expected_dst),
            "T15: burst flow {i} must restore its exact FakeIP"
        );
    }

    tun.stop().await;
}

// ===========================================================================
// TEST 2: FakeIP Unallocated & Expired/Evicted Leak Prevention (Direct + Proxy)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying unallocated and expired FakeIP leak prevention across direct and proxy flows"
)]
async fn test_02_fake_ip_unallocated_and_expired_leak_prevention_direct_and_proxy() {
    let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(srv_addr) = srv.local_addr().unwrap() else {
        unreachable!();
    };
    let trojan = MockTrojanServer::start("leak-pw", MockTrojanMode::ModernEchoDomain);

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {"tag": "hosts-res", "type": "hosts", "settings": {"entries": {
                    "eph-a.direct.test": ["127.0.0.1"],
                    "eph-b.direct.test": ["127.0.0.1"]
                }}},
                {"tag": "fake-small", "type": "fakeIp", "settings": {
                    "ipv4Range": "198.18.20.0/24",
                    "maxEntries": 1,
                    "ttlSecs": 1
                }}
            ],
            "rules": [
                {"when": {"inbound": ["tun-in"]}, "action": {"type": "route", "resolver": "fake-small"}}
            ],
            "final": "hosts-res"
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.1/24"],
                "dns": {"mode": "hijackOnly", "addresses": ["10.250.0.1"]}
            }
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "proxy-trojan",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": trojan.port},
                "settings": {"password": "leak-pw"},
                "security": {"type": "tls", "settings": {"serverName": "trojan.test", "insecure": true}}
            }
        ],
        "route": {
            "rules": [
                {"when": {"domainSuffix": ["proxy.test"]}, "action": {"type": "route", "outbound": "proxy-trojan"}}
            ],
            "final": "direct"
        }
    });

    let mut tun = TunHarness::start(&cfg).await;
    let dns_client = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 53010);
    let mut buf = [0u8; 256];

    // 1. Unallocated FakeIP Packet 1 (fresh source) -> dropped, blocked_datagrams incremented.
    let c_unalloc = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40100);
    let unalloc_fake = SocketAddrV4::new(Ipv4Addr::new(198, 18, 20, 200), srv_addr.port());
    tun.send_udp(c_unalloc, unalloc_fake, b"never-leak-1").await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        tun.core.udp_snapshot().blocked_datagrams >= 1,
        "unallocated FakeIP Packet 1 must be blocked"
    );

    // 2. Direct active EIM session + expired/evicted FakeIP Packet 2!
    let fake_a = tun.query_fake_ip(dns_client, "eph-a.direct.test").await;
    let d_a = SocketAddrV4::new(fake_a, srv_addr.port());
    let c_dir = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40101);
    tun.send_udp(c_dir, d_a, b"alive-a").await;
    let (n, ep_a) = tokio::time::timeout(BOUND, srv.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"alive-a");
    srv.send_to(b"alive-a-rep", ep_a).await.unwrap();
    let (ra, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_dir && p == b"alive-a-rep")
        .await
        .unwrap();
    assert_eq!(ra, d_a);

    // Unallocated FakeIP sent on the ALREADY-ACTIVE Direct EIM session (Packet 2) must be rejected
    // without breaking healthy flow `d_a`!
    let before_blocked = tun.core.udp_snapshot().blocked_datagrams;
    tun.send_udp(c_dir, unalloc_fake, b"never-leak-2").await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        tun.core.udp_snapshot().blocked_datagrams > before_blocked,
        "unallocated FakeIP Packet 2 on active Direct session must be blocked"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), srv.recv_from(&mut buf))
            .await
            .is_err(),
        "no packet may leak to physical UDP server for unallocated FakeIP"
    );

    // Expire `fake_a` (ttlSecs=1, maxEntries=1) and evict it by allocating `eph-b.direct.test`!
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let fake_b = tun.query_fake_ip(dns_client, "eph-b.direct.test").await;
    assert_ne!(fake_a, fake_b, "eviction should allocate a fresh FakeIP for eph-b");
    let before_blocked2 = tun.core.udp_snapshot().blocked_datagrams;
    let c_fresh_expired = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40102);
    tun.send_udp(c_fresh_expired, d_a, b"expired-direct-leak").await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        tun.core.udp_snapshot().blocked_datagrams > before_blocked2,
        "expired/evicted FakeIP on Direct must be blocked"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), srv.recv_from(&mut buf))
            .await
            .is_err(),
        "expired/evicted FakeIP must NEVER leak to physical socket"
    );

    // 3. Proxy active EIM session + expired/evicted FakeIP must NEVER reach Trojan server!
    // Wait for `eph-b.direct.test` (ttlSecs=1, maxEntries=1) to expire so `a.proxy.test` can lease the slot.
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let fake_p1 = tun.query_fake_ip(dns_client, "a.proxy.test").await;
    let c_proxy = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40103);
    let d_p1 = SocketAddrV4::new(fake_p1, 443);
    tun.send_udp(c_proxy, d_p1, b"proxy-p1").await;
    let (rp1, _, _) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_proxy)
        .await
        .unwrap();
    assert_eq!(rp1, d_p1);

    // Now expire `fake_p1` and evict with `b.proxy.test`!
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let fake_p2 = tun.query_fake_ip(dns_client, "b.proxy.test").await;
    assert_ne!(fake_p1, fake_p2);
    let pkts_before = trojan.received_packets().len();
    // Send stale `d_p1` on BOTH existing proxy session AND fresh client port:
    tun.send_udp(c_proxy, d_p1, b"expired-proxy-pkt2").await;
    tun.send_udp(
        SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40104),
        d_p1,
        b"expired-proxy-pkt1",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        trojan.received_packets().len(),
        pkts_before,
        "expired/evicted FakeIP must NEVER be forwarded to proxy server (neither raw FakeIP nor stale domain)"
    );

    // And fresh `fake_p2` on the same `c_proxy` session works!
    let d_p2 = SocketAddrV4::new(fake_p2, 443);
    tun.send_udp(c_proxy, d_p2, b"proxy-p2-ok").await;
    let (rp2, _, payload_p2) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_proxy)
        .await
        .unwrap();
    assert_eq!(rp2, d_p2);
    assert!(String::from_utf8_lossy(&payload_p2).ends_with("proxy-p2-ok"));

    tun.stop().await;
}

// ===========================================================================
// TEST 3: Trojan & Shadowsocks Legacy Overseas Domain->IP Compat + Strict IP Negatives
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying legacy Trojan and Shadowsocks Domain->IP compat and strict Host::Ip spoof rejection"
)]
async fn test_03_trojan_and_shadowsocks_legacy_overseas_domain_to_ip_and_strict_ip_negatives() {
    let trojan_legacy = MockTrojanServer::start(
        "trojan-pw",
        MockTrojanMode::LegacyResolveToFixedIp(Ipv4Addr::new(203, 0, 113, 77)),
    );
    let trojan_neg =
        MockTrojanServer::start("trojan-neg-pw", MockTrojanMode::NegativeSpoofThenValid);
    let ss_legacy = MockShadowsocksUdpServer::start(
        "ss-pw",
        MockSsMode::LegacyResolveToFixedIp(Ipv4Addr::new(198, 51, 100, 88)),
    );
    let ss_neg = MockShadowsocksUdpServer::start("ss-neg-pw", MockSsMode::NegativeSpoofThenValid);

    // Notice: NO hosts entry for overseas domains — local DNS CANNOT resolve them!
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {"tag": "hosts-empty", "type": "hosts", "settings": {"entries": {"localhost.invalid": ["127.0.0.1"]}}},
                {"tag": "fake-res", "type": "fakeIp", "settings": {"ipv4Range": "198.18.30.0/24", "maxEntries": 64, "ttlSecs": 60}}
            ],
            "rules": [
                {"when": {"inbound": ["tun-in"]}, "action": {"type": "route", "resolver": "fake-res"}}
            ],
            "final": "hosts-empty"
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.1/24"],
                "dns": {"mode": "hijackOnly", "addresses": ["10.250.0.1"]}
            }
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "trojan-legacy",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": trojan_legacy.port},
                "settings": {"password": "trojan-pw"},
                "security": {"type": "tls", "settings": {"serverName": "trojan.test", "insecure": true}}
            },
            {
                "tag": "trojan-neg",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": trojan_neg.port},
                "settings": {"password": "trojan-neg-pw", "udpAssociationMode": "perTarget"},
                "security": {"type": "tls", "settings": {"serverName": "trojan.test", "insecure": true}}
            },
            {
                "tag": "ss-legacy",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": ss_legacy.port},
                "settings": {"method": "aes-128-gcm", "password": "ss-pw"}
            },
            {
                "tag": "ss-neg",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": ss_neg.port},
                "settings": {"method": "aes-128-gcm", "password": "ss-neg-pw", "udpAssociationMode": "perTarget"}
            }
        ],
        "route": {
            "rules": [
                {"when": {"domainSuffix": ["trojan.overseas"]}, "action": {"type": "route", "outbound": "trojan-legacy"}},
                {"when": {"domainSuffix": ["ss.overseas"]}, "action": {"type": "route", "outbound": "ss-legacy"}},
                {"when": {"dstPort": [3478]}, "action": {"type": "route", "outbound": "trojan-neg"}},
                {"when": {"dstPort": [3479]}, "action": {"type": "route", "outbound": "ss-neg"}}
            ],
            "final": "direct"
        }
    });

    let mut tun = TunHarness::start(&cfg).await;
    let dns_client = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 53020);

    // 1. Trojan legacy overseas Domain -> IP (T02 ProxyFullCone multi-dst closure too!)
    let f_t1 = tun.query_fake_ip(dns_client, "one.trojan.overseas").await;
    let f_t2 = tun.query_fake_ip(dns_client, "two.trojan.overseas").await;
    let c_tr = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40201);
    let d_t1 = SocketAddrV4::new(f_t1, 443);
    let d_t2 = SocketAddrV4::new(f_t2, 8443); // distinct port on same auto EIM association
    tun.send_udp(c_tr, d_t1, b"tr-one").await;
    let (rt1, _, pt1) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_tr)
        .await
        .unwrap();
    assert_eq!(rt1, d_t1, "Trojan legacy overseas Domain->IP reply must restore FakeIP 1");
    assert!(String::from_utf8_lossy(&pt1).ends_with("tr-one"));

    // Second distinct FakeIP on the SAME ProxyFullCone EIM session (proves initial_logical.take() bug is gone!)
    tun.send_udp(c_tr, d_t2, b"tr-two").await;
    let (rt2, _, pt2) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_tr)
        .await
        .unwrap();
    assert_eq!(rt2, d_t2, "T02 ProxyFullCone Packet 2 must reverse-resolve domain & restore FakeIP 2");
    assert!(String::from_utf8_lossy(&pt2).ends_with("tr-two"));

    let tr_seen = trojan_legacy.received_packets();
    assert!(
        tr_seen.iter().any(|p| p.is_domain && p.host == "one.trojan.overseas" && p.port == 443),
        "Trojan server must receive domain one.trojan.overseas: {tr_seen:?}"
    );
    assert!(
        tr_seen.iter().any(|p| p.is_domain && p.host == "two.trojan.overseas" && p.port == 8443),
        "Trojan server must receive domain two.trojan.overseas (NOT raw FakeIP!): {tr_seen:?}"
    );

    // 2. Shadowsocks legacy overseas Domain -> IP (zero local DNS!)
    let f_ss = tun.query_fake_ip(dns_client, "api.ss.overseas").await;
    let c_ss = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40202);
    let d_ss = SocketAddrV4::new(f_ss, 443);
    tun.send_udp(c_ss, d_ss, b"ss-overseas-hi").await;
    let (rss, _, pss) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_ss)
        .await
        .unwrap();
    assert_eq!(rss, d_ss, "Shadowsocks legacy overseas Domain->IP reply must restore FakeIP");
    assert_eq!(pss, b"ss-overseas-hi");
    let ss_seen = ss_legacy.received_packets();
    assert!(
        ss_seen.iter().any(|(is_d, h, p, _)| *is_d && h == "api.ss.overseas" && *p == 443),
        "Shadowsocks server must receive ATYP=Domain api.ss.overseas: {ss_seen:?}"
    );

    // 3. Trojan strict Host::Ip negative: spoofed wrong IP & wrong port MUST NOT reach client!
    //    (FixedTargetReplyOwner errors out on spoofed reply and drops the tainted flow.)
    let c_tr_neg = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40203);
    let d_tr_neg = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 3478);
    tun.send_udp(c_tr_neg, d_tr_neg, b"tr-ip-probe").await;
    tun.expect_no_udp(Duration::from_millis(300), |(_, d, _)| *d == c_tr_neg)
        .await;

    // 4. Shadowsocks strict Host::Ip negative: spoofed wrong IP & wrong port dropped,
    //    ONLY valid exact IP+port reply reaches client!
    let c_ss_neg = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 40204);
    let d_ss_neg = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 3479);
    tun.send_udp(c_ss_neg, d_ss_neg, b"ss-ip-valid").await;
    let (r_sn, _, p_sn) = tun
        .recv_udp_matching(BOUND, |(_, d, _)| *d == c_ss_neg)
        .await
        .unwrap();
    assert_eq!(r_sn, d_ss_neg);
    assert_eq!(
        p_sn, b"ss-ip-valid",
        "Shadowsocks strict Host::Ip guard must drop wrong-IP and wrong-port spoofs and admit only exact IP+port"
    );

    tun.stop().await;
}

// ===========================================================================
// TEST 4: Full-Cone TUN anti-swallowing when packet 2 hits route udpNat APDM/APDF
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_04_c227_route_udp_nat_override_anti_swallowing_on_full_cone_tun() {
    let srv_eim1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(eim1_addr) = srv_eim1.local_addr().unwrap() else {
        unreachable!();
    };
    let srv_eim2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(eim2_addr) = srv_eim2.local_addr().unwrap() else {
        unreachable!();
    };
    let srv_strict = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(strict_addr) = srv_strict.local_addr().unwrap() else {
        unreachable!();
    };
    let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(stranger_addr) = stranger.local_addr().unwrap() else {
        unreachable!();
    };

    // Default TUN udpNat is EIM/EIF; route rule tightens dstPort == strict_addr.port() to APDM/APDF!
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.1/24"],
                "dns": {"mode": "disabled"}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [
                {
                    "when": {"dstPort": [strict_addr.port()]},
                    "action": {
                        "type": "route",
                        "outbound": "direct",
                        "udpNat": {
                            "mapping": "addressAndPortDependent",
                            "filtering": "addressAndPortDependent"
                        }
                    }
                }
            ],
            "final": "direct"
        }
    });

    let mut tun = TunHarness::start(&cfg).await;
    let client_src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 42001);
    let mut buf = [0u8; 256];

    // 1. Establish default EIM/EIF session from `client_src` across eim1 & eim2.
    tun.send_udp(client_src, eim1_addr, b"eim-1").await;
    let (_, ep_eim1) = tokio::time::timeout(BOUND, srv_eim1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    tun.send_udp(client_src, eim2_addr, b"eim-2").await;
    let (_, ep_eim2) = tokio::time::timeout(BOUND, srv_eim2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ep_eim1.port(),
        ep_eim2.port(),
        "default Full-Cone destinations must share EIM port"
    );

    // 2. From the EXACT SAME `client_src`, send to `strict_addr` matching route APDM/APDF!
    //    MUST NOT be swallowed by the existing EIM session!
    tun.send_udp(client_src, strict_addr, b"strict-apdm").await;
    let (n, ep_strict) = tokio::time::timeout(BOUND, srv_strict.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"strict-apdm");
    assert_ne!(
        ep_strict.port(),
        ep_eim1.port(),
        "anti-swallowing: route APDM packet from same client_source must NOT reuse EIM mapped port"
    );

    // 3. Verify APDF filtering on `ep_strict`: uncontacted `stranger` MUST be dropped!
    stranger.send_to(b"blocked-by-apdf", ep_strict).await.unwrap();
    tun.expect_no_udp(Duration::from_millis(250), |(s, d, _)| {
        *d == client_src && *s == stranger_addr
    })
    .await;
    // Valid reply from `srv_strict` still succeeds!
    srv_strict.send_to(b"strict-ok", ep_strict).await.unwrap();
    let (rs, _, ps) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == client_src && p == b"strict-ok")
        .await
        .unwrap();
    assert_eq!(rs, strict_addr);
    assert_eq!(ps, b"strict-ok");

    // 4. Meanwhile, `stranger` sending to `ep_eim1` (EIF) STILL succeeds!
    stranger.send_to(b"allowed-by-eif", ep_eim1).await.unwrap();
    let (re, _, pe) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == client_src && p == b"allowed-by-eif")
        .await
        .unwrap();
    assert_eq!(re, stranger_addr);
    assert_eq!(pe, b"allowed-by-eif");

    tun.stop().await;
}

// ===========================================================================
// TEST 5: Proxy `udpAssociationMode` ("perDomain", "auto" sibling in selector, "perTarget")
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying perDomain, live selector switch to auto sibling, and perTarget UDP isolation"
)]
async fn test_05_c227_proxy_udp_association_mode_per_domain_auto_selector_and_per_target() {
    // 1. Legacy non-domain-echoing Trojan server: resolves BOTH alpha & beta to the SAME overseas IP!
    let legacy_srv = MockTrojanServer::start(
        "legacy-pw",
        MockTrojanMode::LegacyResolveToFixedIp(Ipv4Addr::new(203, 0, 113, 200)),
    );
    // 2. Healthy modern Weneed Trojan server: echoes domains cleanly!
    let weneed_srv = MockTrojanServer::start("weneed-pw", MockTrojanMode::ModernEchoDomain);
    // 3. Dedicated server for `perTarget` pure-IP splitting verification!
    let per_target_srv = MockTrojanServer::start("pt-pw", MockTrojanMode::ModernEchoDomain);

    // NO local DNS entries for alpha/beta — proves 0 local DNS resolution is needed!
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {"tag": "hosts-empty", "type": "hosts", "settings": {"entries": {"unused.invalid": ["127.0.0.1"]}}},
                {"tag": "fake-res", "type": "fakeIp", "settings": {"ipv4Range": "198.18.40.0/24", "maxEntries": 64, "ttlSecs": 60}}
            ],
            "rules": [
                {"when": {"inbound": ["tun-in"]}, "action": {"type": "route", "resolver": "fake-res"}}
            ],
            "final": "hosts-empty"
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.1/24"],
                "dns": {"mode": "hijackOnly", "addresses": ["10.250.0.1"]}
            }
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "legacy-node",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": legacy_srv.port},
                "settings": {"password": "legacy-pw", "udpAssociationMode": "perDomain"},
                "security": {"type": "tls", "settings": {"serverName": "trojan.test", "insecure": true}}
            },
            {
                "tag": "weneed-node",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": weneed_srv.port},
                "settings": {"password": "weneed-pw", "udpAssociationMode": "auto"},
                "security": {"type": "tls", "settings": {"serverName": "trojan.test", "insecure": true}}
            },
            {
                "tag": "proxy-group",
                "group": "selector",
                "settings": {"members": ["legacy-node", "weneed-node"], "default": "legacy-node"}
            },
            {
                "tag": "pt-node",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": per_target_srv.port},
                "settings": {"password": "pt-pw", "udpAssociationMode": "perTarget"},
                "security": {"type": "tls", "settings": {"serverName": "trojan.test", "insecure": true}}
            }
        ],
        "route": {
            "rules": [
                {"when": {"dstPort": [5555]}, "action": {"type": "route", "outbound": "pt-node"}}
            ],
            "final": "proxy-group"
        }
    });

    let mut tun = TunHarness::start(&cfg).await;
    let dns_client = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 53030);
    let fake_alpha = tun.query_fake_ip(dns_client, "alpha.overseas.test").await;
    let fake_beta = tun.query_fake_ip(dns_client, "beta.overseas.test").await;
    assert_ne!(fake_alpha, fake_beta);

    let parse_assoc_id = |bytes: &[u8]| -> usize {
        let s = std::str::from_utf8(bytes).expect("utf8 reply");
        let rest = s.strip_prefix("assoc:").expect("assoc prefix");
        let (id_str, _) = rest.split_once('|').expect("pipe separator");
        id_str.parse::<usize>().expect("assoc id")
    };

    // === Part A: `legacy-node` (`udpAssociationMode: "perDomain"`) ===
    let c_grp = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 42002);
    let d_alpha = SocketAddrV4::new(fake_alpha, 443);
    let d_beta = SocketAddrV4::new(fake_beta, 443);
    let stun1 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 3478);
    let stun2 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 11), 3478);

    // Send BOTH colliding FakeIP domains + BOTH pure-IP STUN targets from the SAME client_source!
    tun.send_udp(c_grp, d_alpha, b"leg-alpha").await;
    let (r_alpha, _, p_alpha) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_grp && p.ends_with(b"leg-alpha"))
        .await
        .unwrap();
    assert_eq!(
        r_alpha, d_alpha,
        "perDomain: legacy non-domain-echoing server reply must 100% restore fakeAlpha with 0 local DNS"
    );

    tun.send_udp(c_grp, d_beta, b"leg-beta").await;
    let (r_beta, _, p_beta) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_grp && p.ends_with(b"leg-beta"))
        .await
        .unwrap();
    assert_eq!(
        r_beta, d_beta,
        "perDomain: colliding second FakeIP domain on identical overseas CDN IP must 100% restore fakeBeta"
    );

    tun.send_udp(c_grp, stun1, b"leg-stun1").await;
    let (r_s1, _, p_s1) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_grp && p.ends_with(b"leg-stun1"))
        .await
        .unwrap();
    assert_eq!(r_s1, stun1);

    tun.send_udp(c_grp, stun2, b"leg-stun2").await;
    let (r_s2, _, p_s2) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_grp && p.ends_with(b"leg-stun2"))
        .await
        .unwrap();
    assert_eq!(r_s2, stun2);

    let assoc_alpha = parse_assoc_id(&p_alpha);
    let assoc_beta = parse_assoc_id(&p_beta);
    let assoc_stun1 = parse_assoc_id(&p_s1);
    let assoc_stun2 = parse_assoc_id(&p_s2);
    assert_ne!(
        assoc_alpha, assoc_beta,
        "perDomain must open independent remote proxy associations per (domain, port)"
    );
    assert_eq!(
        assoc_stun1, assoc_stun2,
        "perDomain must keep pure-IP STUN/P2P targets on 1 shared EIM remote association"
    );
    assert_ne!(assoc_stun1, assoc_alpha);
    assert_ne!(assoc_stun1, assoc_beta);
    assert_eq!(
        legacy_srv.total_associations(),
        3,
        "legacy-node should open exactly 3 associations: alpha, beta, and 1 shared pure-IP EIM"
    );

    // === Part B: Switch selector group live to healthy sibling `weneed-node` (`"auto"`) ===
    let legacy_pkts_before_switch = legacy_srv.received_packets().len();
    tun.core
        .api_bridge()
        .outbound_groups()
        .expect("outbound groups registry")
        .select_member("proxy-group", "weneed-node")
        .expect("switch selector to weneed-node");

    // From the EXACT SAME `c_grp`, send all 4 targets again!
    tun.send_udp(c_grp, d_alpha, b"wn-alpha").await;
    let (switched_alpha_src, _, switched_alpha_body) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_grp && p.ends_with(b"wn-alpha"))
        .await
        .unwrap();
    tun.send_udp(c_grp, d_beta, b"wn-beta").await;
    let (switched_beta_src, _, switched_beta_body) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_grp && p.ends_with(b"wn-beta"))
        .await
        .unwrap();
    tun.send_udp(c_grp, stun1, b"wn-stun1").await;
    let (switched_first_stun_src, _, switched_first_stun_body) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_grp && p.ends_with(b"wn-stun1"))
        .await
        .unwrap();
    tun.send_udp(c_grp, stun2, b"wn-stun2").await;
    let (switched_second_stun_src, _, switched_second_stun_body) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_grp && p.ends_with(b"wn-stun2"))
        .await
        .unwrap();
    assert_eq!(
        (
            switched_alpha_src,
            switched_beta_src,
            switched_first_stun_src,
            switched_second_stun_src
        ),
        (d_alpha, d_beta, stun1, stun2)
    );

    let wa1 = parse_assoc_id(&switched_alpha_body);
    let wa2 = parse_assoc_id(&switched_beta_body);
    let wa3 = parse_assoc_id(&switched_first_stun_body);
    let wa4 = parse_assoc_id(&switched_second_stun_body);
    assert!(
        wa1 == wa2 && wa2 == wa3 && wa3 == wa4,
        "healthy sibling weneed-node (auto) must multiplex all domains & IPs over 1 single remote EIM association (got {wa1}, {wa2}, {wa3}, {wa4})"
    );
    assert_eq!(
        weneed_srv.total_associations(),
        1,
        "sibling weneed-node (auto) must be completely unaffected by legacy-node perDomain"
    );
    assert_eq!(
        weneed_srv.received_packets().len(),
        4,
        "all 4 post-switch packets must land on weneed-node"
    );
    assert_eq!(
        legacy_srv.received_packets().len(),
        legacy_pkts_before_switch,
        "zero post-switch packets may leak to legacy-node"
    );

    // === Part C: `udpAssociationMode: "perTarget"` splits pure-IP multi-targets ===
    let c_pt = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 42003);
    let pt1 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 31), 5555);
    let pt2 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 32), 5555);
    tun.send_udp(c_pt, pt1, b"pt-one").await;
    let (r_pt1, _, p_pt1) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_pt && p.ends_with(b"pt-one"))
        .await
        .unwrap();
    tun.send_udp(c_pt, pt2, b"pt-two").await;
    let (r_pt2, _, p_pt2) = tun
        .recv_udp_matching(BOUND, |(_, d, p)| *d == c_pt && p.ends_with(b"pt-two"))
        .await
        .unwrap();
    assert_eq!((r_pt1, r_pt2), (pt1, pt2));
    assert_ne!(
        parse_assoc_id(&p_pt1),
        parse_assoc_id(&p_pt2),
        "perTarget must split pure-IP multi-targets from the same client source into independent remote associations"
    );
    assert_eq!(per_target_srv.total_associations(), 2);

    tun.stop().await;
}
