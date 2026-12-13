#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-anytls",
    feature = "transport-hysteria2",
    feature = "transport-tuic"
))]

//! Deterministic offline loopback adaptive UDP NAT test matrix:
//! - Server true Full-Cone EIM port sharing + EIF `DATA_UNMAPPED` unsolicited stranger delivery
//! - Server `EIF` vs `ADF` vs `APDF` filtering matrix through full `CoreInstance`
//! - Server `EIM` vs `ADM` vs `APDM` mapping matrix through full `CoreInstance`
//! - Dual-domain collision onto identical `127.0.0.1:P` -> distinct server egress ports & reverse-order exact domain restoration (zero crosstalk), while non-colliding same-IP diff-port stays EIM
//! - Domain <-> literal IP collision in BOTH orders (`Domain -> Ip` and `Ip -> Domain`)
//! - All 9 proxy UDP inbounds end-to-end (`Trojan`, `Shadowsocks bare UDP & UoT`, `AnyTLS UoT`, `Hysteria 2`, `TUIC v5 native & UoT`, `VLESS PacketAddr & XUDP`, `VMess PacketAddr`, `SOCKS5 UDP ASSOCIATE & UoT`, `Mixed UDP ASSOCIATE & HTTP UoT`) + `general.defaults.inbound.udpNat` inheritance, `{}` reset, explicit `settings.udpNat`, and `maxSessions` cap & release
//! - Server route `setOptions` `udpNat` partial override anti-swallowing while primary `EIM/EIF` bucket stays intact
//! - Concurrent `Barrier(8)` collision burst (8 domains -> 8 distinct egress ports -> reverse replies `7..=0`) + zero-leak teardown & re-admission under `maxSessions: 1`

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, Salt};
use base64ct::{Base64, Encoding};
use bytes::{BufMut, Bytes, BytesMut};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};
use weneed_anytls_session::{
    Command as AnyTlsCommand, DEFAULT_CLIENT_VERSION, FrameHeader as AnyTlsFrameHeader,
    PaddingScheme as AnyTlsPaddingScheme, Settings as AnyTlsSettings,
    TargetAddress as AnyTlsTargetAddress, default_authentication as anytls_default_auth,
    encode_frame as anytls_encode_frame, encode_initial_packet as anytls_encode_initial_packet,
};
use weneed_config_adapter::{
    evp_bytes_to_key, load_core_config_json_at, trojan_password_sha224_hex,
};
use weneed_protocols::hysteria2::protocol::UdpDatagramFrame as Hy2UdpFrame;
use weneed_protocols::tuic::protocol::{
    InboundDatagram as TuicInboundDatagram, TuicAddress, decode_datagram as tuic_decode_datagram,
    derive_ekm_token as tuic_derive_ekm_token, encode_authenticate as tuic_encode_auth,
    encode_connect as tuic_encode_connect, encode_packet_datagrams as tuic_encode_packet_datagrams,
};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_vless_session::{
    Account as VlessAccount, OutboundSession as VlessOutboundSession,
    RequestMetadata as VlessRequestMetadata,
};
use weneed_vless_wire::{
    Address as VlessAddress, Command as VlessCommand, Destination as VlessDestination,
    HeaderAddons as VlessHeaderAddons, encode_datagram as vless_encode_datagram,
};
use weneed_vmess_wire::{
    Address as VmessAddress, BodyEncoder as VmessBodyEncoder, ClientResponse as VmessClientResponse,
    ClientSession as VmessClientSession, Command as VmessCommand, Destination as VmessDestination,
    PACKET_ADDR_MAGIC_DOMAIN, Security as VmessSecurity, decode_packet_addr, encode_packet_addr,
};

const IO_BOUND: Duration = Duration::from_secs(5);
const NEGATIVE_WAIT: Duration = Duration::from_millis(260);
const TEST_UUID_STR: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_UUID_TUIC_STR: &str = "d1a4c5e8-2b60-4f42-9c9a-33221100ffaa";

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum WireAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl WireAddr {
    fn ip(addr: SocketAddr) -> Self {
        Self::Ip(addr)
    }

    fn domain(name: &str, port: u16) -> Self {
        Self::Domain(name.to_owned(), port)
    }

    fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    fn encode_socks5(&self, out: &mut Vec<u8>) {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(dom, port) => {
                out.push(0x03);
                out.push(u8::try_from(dom.len()).expect("domain fits u8"));
                out.extend_from_slice(dom.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }

    fn decode_socks5(buf: &[u8]) -> io::Result<(Self, usize)> {
        if buf.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        match buf[0] {
            0x01 => {
                if buf.len() < 7 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            0x03 => {
                if buf.len() < 2 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                let len = usize::from(buf[1]);
                if buf.len() < 2 + len + 2 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                let dom = String::from_utf8(buf[2..2 + len].to_vec())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf8"))?;
                let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
                Ok((Self::Domain(dom, port), 4 + len))
            }
            0x04 => {
                if buf.len() < 19 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((
                    Self::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)),
                    19,
                ))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad socks5 atyp {other}"),
            )),
        }
    }

    fn read_socks5<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut atyp = [0u8; 1];
        reader.read_exact(&mut atyp)?;
        match atyp[0] {
            0x01 => {
                let mut raw = [0u8; 6];
                reader.read_exact(&mut raw)?;
                let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
                let port = u16::from_be_bytes([raw[4], raw[5]]);
                Ok(Self::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
            }
            0x03 => {
                let mut len = [0u8; 1];
                reader.read_exact(&mut len)?;
                let mut raw = vec![0u8; usize::from(len[0]) + 2];
                reader.read_exact(&mut raw)?;
                let dlen = usize::from(len[0]);
                let dom = String::from_utf8(raw[..dlen].to_vec())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf8"))?;
                let port = u16::from_be_bytes([raw[dlen], raw[dlen + 1]]);
                Ok(Self::Domain(dom, port))
            }
            0x04 => {
                let mut raw = [0u8; 18];
                reader.read_exact(&mut raw)?;
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&raw[..16]);
                let port = u16::from_be_bytes([raw[16], raw[17]]);
                Ok(Self::Ip(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(oct)),
                    port,
                )))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad socks5 atyp {other}"),
            )),
        }
    }

    fn encode_addr_parser(&self, out: &mut Vec<u8>) {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                out.push(0x00);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                out.push(0x01);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(dom, port) => {
                out.push(0x02);
                out.push(u8::try_from(dom.len()).expect("domain fits u8"));
                out.extend_from_slice(dom.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }

    fn read_addr_parser<R: Read>(reader: &mut R) -> io::Result<Self> {
        let mut atyp = [0u8; 1];
        reader.read_exact(&mut atyp)?;
        match atyp[0] {
            0x00 => {
                let mut raw = [0u8; 6];
                reader.read_exact(&mut raw)?;
                let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
                let port = u16::from_be_bytes([raw[4], raw[5]]);
                Ok(Self::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
            }
            0x01 => {
                let mut raw = [0u8; 18];
                reader.read_exact(&mut raw)?;
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&raw[..16]);
                let port = u16::from_be_bytes([raw[16], raw[17]]);
                Ok(Self::Ip(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(oct)),
                    port,
                )))
            }
            0x02 => {
                let mut len = [0u8; 1];
                reader.read_exact(&mut len)?;
                let mut raw = vec![0u8; usize::from(len[0]) + 2];
                reader.read_exact(&mut raw)?;
                let dlen = usize::from(len[0]);
                let dom = String::from_utf8(raw[..dlen].to_vec())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf8"))?;
                let port = u16::from_be_bytes([raw[dlen], raw[dlen + 1]]);
                Ok(Self::Domain(dom, port))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad addr_parser atyp {other}"),
            )),
        }
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_w3b_{name}_{}_{}",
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

fn free_tcp_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_tcp_udp_port() -> u16 {
    for _ in 0..1024 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
    panic!("failed to allocate dual TCP+UDP port");
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct LoopbackPki {
    ca_der: CertificateDer<'static>,
    srv_cert_pem: String,
    srv_key_pem: String,
}

impl LoopbackPki {
    fn build(sans: &[&str]) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_der = issuer.der().clone();

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
        Self {
            ca_der,
            srv_cert_pem: encode_pem("CERTIFICATE", leaf.der().as_ref()),
            srv_key_pem: encode_pem("PRIVATE KEY", &srv_key.serialize_der()),
        }
    }

    fn rustls_client_config(&self, alpn: &[&[u8]]) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).unwrap();
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        Arc::new(cfg)
    }

    fn server_security_json(&self) -> Value {
        json!({
            "type": "tls",
            "settings": {
                "certificates": [{
                    "cert": self.srv_cert_pem,
                    "key": self.srv_key_pem
                }]
            }
        })
    }
}

fn parse_uuid_bytes(uuid: &str) -> [u8; 16] {
    let hex: String = uuid.chars().filter(|c| *c != '-').collect();
    assert_eq!(hex.len(), 32);
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(15),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(5), session).unwrap();
    CoreHostPolicy::new(64, listener, poll, poll, Duration::from_secs(8)).unwrap()
}

fn start_core(cfg: &Value, dir: &Path) -> CoreInstance {
    let plan = load_core_config_json_at(&cfg.to_string(), dir)
        .unwrap_or_else(|e| panic!("config parse failed: {e}\n{cfg}"));
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap_or_else(|e| panic!("core prepare failed: {e:?}"))
        .start()
        .unwrap_or_else(|e| panic!("core start failed: {e:?}"))
}

fn connect_tcp_retry(port: u16) -> TcpStream {
    let deadline = Instant::now() + IO_BOUND;
    loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
            Ok(s) => {
                s.set_read_timeout(Some(IO_BOUND)).unwrap();
                s.set_write_timeout(Some(IO_BOUND)).unwrap();
                let _ = s.set_nodelay(true);
                return s;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(15)),
            Err(e) => panic!("connect to 127.0.0.1:{port} failed: {e}"),
        }
    }
}

fn connect_tls_retry(
    port: u16,
    pki: &LoopbackPki,
    sni: &str,
) -> StreamOwned<ClientConnection, TcpStream> {
    let tcp = connect_tcp_retry(port);
    let cfg = pki.rustls_client_config(&[]);
    let conn =
        ClientConnection::new(cfg, ServerName::try_from(sni.to_owned()).unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).unwrap();
    }
    tls
}

fn bind_target_udp(ip: Ipv4Addr) -> (UdpSocket, SocketAddr) {
    let sock = UdpSocket::bind((ip, 0)).unwrap();
    sock.set_read_timeout(Some(IO_BOUND)).unwrap();
    let addr = sock.local_addr().unwrap();
    (sock, addr)
}

fn recv_target_udp(sock: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 4096];
    let (n, peer) = sock.recv_from(&mut buf).expect("target UDP recv_from");
    (buf[..n].to_vec(), peer)
}

// ===========================================================================
// Protocol Multi-Target UDP Clients
// ===========================================================================

/// RFC 1928 §7 SOCKS5 `UDP ASSOCIATE` client (works for `socks` & `mixed`).
struct Socks5UdpClient {
    _ctrl: TcpStream,
    relay_addr: SocketAddr,
    udp: UdpSocket,
}

impl Socks5UdpClient {
    fn try_open(port: u16) -> io::Result<Self> {
        let mut ctrl = connect_tcp_retry(port);
        ctrl.write_all(&[0x05, 0x01, 0x00])?;
        let mut method = [0u8; 2];
        ctrl.read_exact(&mut method)?;
        if method != [0x05, 0x00] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socks5 auth mismatch",
            ));
        }
        // CMD = 0x03 (UDP ASSOCIATE), DST = 0.0.0.0:0
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
        ctrl.flush()?;
        let mut head = [0u8; 4];
        ctrl.read_exact(&mut head)?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("socks5 UDP ASSOCIATE rejected with rep={}", head[1]),
            ));
        }
        let relay_addr = match head[3] {
            0x01 => {
                let mut raw = [0u8; 6];
                ctrl.read_exact(&mut raw)?;
                let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
                let p = u16::from_be_bytes([raw[4], raw[5]]);
                SocketAddr::new(IpAddr::V4(ip), p)
            }
            0x04 => {
                let mut raw = [0u8; 18];
                ctrl.read_exact(&mut raw)?;
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&raw[..16]);
                let p = u16::from_be_bytes([raw[16], raw[17]]);
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), p)
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected socks5 reply atyp {other}"),
                ));
            }
        };
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        udp.set_read_timeout(Some(IO_BOUND))?;
        Ok(Self {
            _ctrl: ctrl,
            relay_addr,
            udp,
        })
    }

    fn open(port: u16) -> Self {
        Self::try_open(port).expect("open SOCKS5 UDP ASSOCIATE")
    }

    fn send_to(&self, dest: &WireAddr, payload: &[u8]) {
        let mut pkt = vec![0x00, 0x00, 0x00];
        dest.encode_socks5(&mut pkt);
        pkt.extend_from_slice(payload);
        self.udp.send_to(&pkt, self.relay_addr).unwrap();
    }

    fn recv_timeout(&self, timeout: Duration) -> Option<(WireAddr, Vec<u8>)> {
        self.udp.set_read_timeout(Some(timeout)).unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = match self.udp.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return None;
            }
            Err(e) => panic!("socks5 udp recv failed: {e}"),
        };
        assert!(n >= 4 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0);
        let (addr, consumed) = WireAddr::decode_socks5(&buf[3..n]).unwrap();
        Some((addr, buf[3 + consumed..n].to_vec()))
    }

    fn recv(&self) -> (WireAddr, Vec<u8>) {
        self.recv_timeout(IO_BOUND)
            .expect("timed out waiting for SOCKS5 UDP reply")
    }

    fn expect_none(&self, wait: Duration) {
        if let Some((addr, data)) = self.recv_timeout(wait) {
            panic!(
                "expected NO SOCKS5 UDP reply, got {addr:?} payload={:?}",
                String::from_utf8_lossy(&data)
            );
        }
    }

    fn clone_sender(&self) -> (UdpSocket, SocketAddr) {
        (self.udp.try_clone().unwrap(), self.relay_addr)
    }
}

/// Generic `sing-uot` v2 (`isConnect = 0`) multi-target client over any stream.
struct SingUotV2Client<IO> {
    io: IO,
}

impl SingUotV2Client<TcpStream> {
    fn open_socks5(port: u16) -> Self {
        let mut s = connect_tcp_retry(port);
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).unwrap();
        assert_eq!(method, [0x05, 0x00]);
        let dom = b"sp.v2.udp-over-tcp.arpa";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, u8::try_from(dom.len()).unwrap()];
        req.extend_from_slice(dom);
        req.extend_from_slice(&0u16.to_be_bytes());
        s.write_all(&req).unwrap();
        s.flush().unwrap();
        let mut head = [0u8; 4];
        s.read_exact(&mut head).unwrap();
        assert_eq!((head[0], head[1]), (0x05, 0x00));
        let skip = match head[3] {
            0x01 => 6,
            0x04 => 18,
            _ => panic!("bad socks reply atyp"),
        };
        let mut tail = vec![0u8; skip];
        s.read_exact(&mut tail).unwrap();
        Self::from_established(s).unwrap()
    }

    fn open_http_connect(port: u16) -> Self {
        let mut s = connect_tcp_retry(port);
        let req = "CONNECT sp.v2.udp-over-tcp.arpa:0 HTTP/1.1\r\nHost: sp.v2.udp-over-tcp.arpa:0\r\n\r\n";
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            resp.push(b[0]);
        }
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200"), "HTTP UoT CONNECT failed: {text}");
        Self::from_established(s).unwrap()
    }
}

impl<IO: Read + Write> SingUotV2Client<IO> {
    fn from_established(mut io: IO) -> io::Result<Self> {
        // UoT v2 header: isConnect=0, initial_dest=0.0.0.0:0
        io.write_all(&[0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
        io.flush()?;
        Ok(Self { io })
    }

    fn send_to(&mut self, dest: &WireAddr, payload: &[u8]) {
        let mut frame = Vec::with_capacity(32 + payload.len());
        dest.encode_addr_parser(&mut frame);
        frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(payload);
        self.io.write_all(&frame).unwrap();
        self.io.flush().unwrap();
    }

    fn recv(&mut self) -> (WireAddr, Vec<u8>) {
        let addr = WireAddr::read_addr_parser(&mut self.io).expect("uot addr_parser");
        let mut len_b = [0u8; 2];
        self.io.read_exact(&mut len_b).expect("uot len");
        let mut payload = vec![0u8; usize::from(u16::from_be_bytes(len_b))];
        self.io.read_exact(&mut payload).expect("uot payload");
        (addr, payload)
    }
}

/// Native Trojan `0x03` multi-target UDP client (plain or TLS).
struct TrojanUdpClient<IO> {
    io: IO,
}

impl TrojanUdpClient<TcpStream> {
    fn open_plain(port: u16, password: &str, init_dest: &WireAddr) -> Self {
        let mut s = connect_tcp_retry(port);
        Self::send_header(&mut s, password, init_dest);
        Self { io: s }
    }
}

impl TrojanUdpClient<StreamOwned<ClientConnection, TcpStream>> {
    fn open_tls(port: u16, pki: &LoopbackPki, sni: &str, password: &str, init_dest: &WireAddr) -> Self {
        let mut tls = connect_tls_retry(port, pki, sni);
        Self::send_header(&mut tls, password, init_dest);
        Self { io: tls }
    }
}

impl<IO: Read + Write> TrojanUdpClient<IO> {
    fn send_header(io: &mut IO, password: &str, init_dest: &WireAddr) {
        let hash = trojan_password_sha224_hex(password);
        let mut hdr = Vec::with_capacity(80);
        hdr.extend_from_slice(&hash);
        hdr.extend_from_slice(b"\r\n");
        hdr.push(0x03);
        init_dest.encode_socks5(&mut hdr);
        hdr.extend_from_slice(b"\r\n");
        io.write_all(&hdr).unwrap();
        io.flush().unwrap();
    }

    fn send_to(&mut self, dest: &WireAddr, payload: &[u8]) {
        let mut frame = Vec::with_capacity(32 + payload.len());
        dest.encode_socks5(&mut frame);
        frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(payload);
        self.io.write_all(&frame).unwrap();
        self.io.flush().unwrap();
    }

    fn recv(&mut self) -> (WireAddr, Vec<u8>) {
        let addr = WireAddr::read_socks5(&mut self.io).expect("trojan udp addr");
        let mut len_crlf = [0u8; 4];
        self.io.read_exact(&mut len_crlf).expect("trojan udp len+crlf");
        assert_eq!(&len_crlf[2..4], b"\r\n");
        let len = usize::from(u16::from_be_bytes([len_crlf[0], len_crlf[1]]));
        let mut payload = vec![0u8; len];
        self.io.read_exact(&mut payload).expect("trojan udp payload");
        (addr, payload)
    }
}

/// Shadowsocks AEAD (`aes-128-gcm`) key derivation & bare UDP + `UoT` clients.
fn ss_derive_subkey(master_key: &[u8], salt: &[u8]) -> [u8; 16] {
    struct KeyLen(usize);
    impl aws_lc_rs::hkdf::KeyType for KeyLen {
        fn len(&self) -> usize {
            self.0
        }
    }
    let prk = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(master_key);
    let mut out = [0u8; 16];
    prk.expand(&[b"ss-subkey"], KeyLen(16))
        .unwrap()
        .fill(&mut out)
        .unwrap();
    out
}

struct SsBareUdpClient {
    sock: UdpSocket,
    server: SocketAddr,
    master_key: Vec<u8>,
    salt_counter: u64,
}

impl SsBareUdpClient {
    fn open(port: u16, password: &str) -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(IO_BOUND)).unwrap();
        Self {
            sock,
            server: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            master_key: evp_bytes_to_key(password.as_bytes(), 16).to_vec(),
            salt_counter: 1,
        }
    }

    fn send_to(&mut self, dest: &WireAddr, payload: &[u8]) {
        let mut plain = Vec::with_capacity(32 + payload.len());
        dest.encode_socks5(&mut plain);
        plain.extend_from_slice(payload);
        self.salt_counter += 1;
        let mut salt = [0u8; 16];
        salt[..8].copy_from_slice(&self.salt_counter.to_be_bytes());
        salt[8..].copy_from_slice(b"w3bssudp");
        let subkey = ss_derive_subkey(&self.master_key, &salt);
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &subkey).unwrap());
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut plain,
        )
        .unwrap();
        let mut wire = Vec::with_capacity(16 + plain.len());
        wire.extend_from_slice(&salt);
        wire.extend_from_slice(&plain);
        self.sock.send_to(&wire, self.server).unwrap();
    }

    fn recv(&self) -> (WireAddr, Vec<u8>) {
        let mut buf = [0u8; 4096];
        let (n, _) = self.sock.recv_from(&mut buf).expect("ss udp recv");
        assert!(n > 32);
        let salt = &buf[..16];
        let mut ct = buf[16..n].to_vec();
        let subkey = ss_derive_subkey(&self.master_key, salt);
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &subkey).unwrap());
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key([0u8; 12]), Aad::empty(), &mut ct)
            .expect("ss udp decrypt");
        let (addr, consumed) = WireAddr::decode_socks5(plain).unwrap();
        (addr, plain[consumed..].to_vec())
    }
}

/// Shadowsocks AEAD (`aes-128-gcm`) TCP stream wrapper for `sing-uot` v2.
struct SsAeadTcpStream {
    sock: TcpStream,
    master_key: Vec<u8>,
    enc_key: LessSafeKey,
    enc_nonce: u64,
    dec_key: Option<LessSafeKey>,
    dec_nonce: u64,
    dec_buf: Vec<u8>,
    dec_off: usize,
}

impl SsAeadTcpStream {
    fn connect(port: u16, password: &str) -> Self {
        let mut sock = connect_tcp_retry(port);
        let master_key = evp_bytes_to_key(password.as_bytes(), 16);
        let salt = *b"w3bsstcp01234567";
        sock.write_all(&salt).unwrap();
        let subkey = ss_derive_subkey(&master_key, &salt);
        let enc_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &subkey).unwrap());
        Self {
            sock,
            master_key: master_key.to_vec(),
            enc_key,
            enc_nonce: 0,
            dec_key: None,
            dec_nonce: 0,
            dec_buf: Vec::new(),
            dec_off: 0,
        }
    }

    fn next_nonce(counter: &mut u64) -> Nonce {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&counter.to_le_bytes());
        *counter += 1;
        Nonce::assume_unique_for_key(n)
    }

    fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        let mut len_block = u16::try_from(data.len()).unwrap().to_be_bytes().to_vec();
        let n1 = Self::next_nonce(&mut self.enc_nonce);
        self.enc_key
            .seal_in_place_append_tag(n1, Aad::empty(), &mut len_block)
            .unwrap();
        let mut body = data.to_vec();
        let n2 = Self::next_nonce(&mut self.enc_nonce);
        self.enc_key
            .seal_in_place_append_tag(n2, Aad::empty(), &mut body)
            .unwrap();
        self.sock.write_all(&len_block)?;
        self.sock.write_all(&body)?;
        Ok(())
    }

    fn ensure_dec_chunk(&mut self) -> io::Result<()> {
        if self.dec_key.is_none() {
            let mut salt = [0u8; 16];
            self.sock.read_exact(&mut salt)?;
            let subkey = ss_derive_subkey(&self.master_key, &salt);
            self.dec_key = Some(LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, &subkey).unwrap(),
            ));
        }
        let key = self.dec_key.as_ref().unwrap();
        let mut len_ct = [0u8; 18];
        self.sock.read_exact(&mut len_ct)?;
        let n1 = Self::next_nonce(&mut self.dec_nonce);
        let len_plain = key
            .open_in_place(n1, Aad::empty(), &mut len_ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss len decrypt"))?;
        let plen = usize::from(u16::from_be_bytes([len_plain[0], len_plain[1]]));
        let mut body_ct = vec![0u8; plen + 16];
        self.sock.read_exact(&mut body_ct)?;
        let n2 = Self::next_nonce(&mut self.dec_nonce);
        let plain = key
            .open_in_place(n2, Aad::empty(), &mut body_ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss body decrypt"))?;
        self.dec_buf = plain.to_vec();
        self.dec_off = 0;
        Ok(())
    }
}

impl Write for SsAeadTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(0x3fff);
        self.write_chunk(&buf[..n])?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

impl Read for SsAeadTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.dec_off >= self.dec_buf.len() {
            self.ensure_dec_chunk()?;
        }
        let avail = &self.dec_buf[self.dec_off..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.dec_off += n;
        Ok(n)
    }
}

/// `AnyTLS` stream wrapper over TLS carrying one `sing-uot` v2 stream (`sid = 1`).
struct AnyTlsStreamIo {
    tls: StreamOwned<ClientConnection, TcpStream>,
    stream_id: u32,
    read_buf: Vec<u8>,
    read_off: usize,
}

impl AnyTlsStreamIo {
    fn open_uot_v2(port: u16, pki: &LoopbackPki, sni: &str, password: &str) -> SingUotV2Client<Self> {
        let mut tls = connect_tls_retry(port, pki, sni);
        let auth = anytls_default_auth(password.as_bytes());
        tls.write_all(&auth).unwrap();
        let scheme = AnyTlsPaddingScheme::default_scheme().unwrap();
        let settings = AnyTlsSettings::new(DEFAULT_CLIENT_VERSION, &scheme).unwrap();
        let init = anytls_encode_initial_packet(&settings, 1, &AnyTlsTargetAddress::uot_v2()).unwrap();
        tls.write_all(&init).unwrap();
        tls.flush().unwrap();
        SingUotV2Client::from_established(Self {
            tls,
            stream_id: 1,
            read_buf: Vec::new(),
            read_off: 0,
        })
        .unwrap()
    }

    fn fill_next_psh(&mut self) -> io::Result<()> {
        loop {
            let mut hdr_raw = [0u8; 7];
            self.tls.read_exact(&mut hdr_raw)?;
            let hdr = AnyTlsFrameHeader::decode(&hdr_raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
            let mut data = vec![0u8; usize::from(hdr.data_len)];
            if !data.is_empty() {
                self.tls.read_exact(&mut data)?;
            }
            match hdr.command {
                AnyTlsCommand::Psh if hdr.stream_id == self.stream_id => {
                    if !data.is_empty() {
                        self.read_buf = data;
                        self.read_off = 0;
                        return Ok(());
                    }
                }
                AnyTlsCommand::SynAck
                | AnyTlsCommand::ServerSettings
                | AnyTlsCommand::Waste
                | AnyTlsCommand::HeartResponse => {}
                AnyTlsCommand::Fin => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected AnyTLS cmd {other:?}"),
                    ));
                }
            }
        }
    }
}

impl Write for AnyTlsStreamIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(u16::MAX as usize);
        let frame = anytls_encode_frame(AnyTlsCommand::Psh, self.stream_id, &buf[..n]).unwrap();
        self.tls.write_all(&frame)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.flush()
    }
}

impl Read for AnyTlsStreamIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read_off >= self.read_buf.len() {
            self.fill_next_psh()?;
        }
        let avail = &self.read_buf[self.read_off..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.read_off += n;
        Ok(n)
    }
}

/// VLESS `packetAddr` multi-target UDP client (plain TCP).
struct VlessPacketAddrClient {
    io: TcpStream,
    resp_read: bool,
}

impl VlessPacketAddrClient {
    fn open(port: u16, uuid: [u8; 16]) -> Self {
        let mut io = connect_tcp_retry(port);
        let acct = Arc::new(VlessAccount::new(uuid, String::new(), 0, String::new()));
        let sess = VlessOutboundSession::new(
            acct,
            VlessRequestMetadata::new(
                VlessCommand::Udp,
                Some(VlessDestination {
                    address: VlessAddress::Domain(PACKET_ADDR_MAGIC_DOMAIN.to_owned()),
                    port: 666,
                }),
                VlessHeaderAddons::default(),
            ),
        );
        let _ = sess.send_request(&mut io).unwrap();
        io.flush().unwrap();
        Self {
            io,
            resp_read: false,
        }
    }

    fn send_to(&mut self, dest: SocketAddr, payload: &[u8]) {
        let inner = encode_packet_addr(dest, payload);
        let mut framed = Vec::with_capacity(2 + inner.len());
        vless_encode_datagram(&mut framed, &inner).unwrap();
        self.io.write_all(&framed).unwrap();
        self.io.flush().unwrap();
    }

    fn recv(&mut self) -> (SocketAddr, Vec<u8>) {
        if !self.resp_read {
            let mut resp = [0u8; 2];
            self.io.read_exact(&mut resp).expect("vless response header");
            assert_eq!(resp[0], 0);
            if resp[1] > 0 {
                let mut addons = vec![0u8; usize::from(resp[1])];
                self.io.read_exact(&mut addons).unwrap();
            }
            self.resp_read = true;
        }
        let mut len_b = [0u8; 2];
        self.io.read_exact(&mut len_b).expect("vless packetAddr len");
        let len = usize::from(u16::from_be_bytes(len_b));
        let mut raw = vec![0u8; len];
        self.io.read_exact(&mut raw).expect("vless packetAddr body");
        let (addr, payload) = decode_packet_addr(&raw).expect("decode packetAddr");
        (addr, payload.to_vec())
    }
}

/// VLESS `Mux.Cool` XUDP multi-target UDP client (plain TCP).
struct VlessXudpClient {
    io: TcpStream,
    resp_read: bool,
    sent_new: bool,
    session_id: u16,
    global_id: [u8; 8],
}

impl VlessXudpClient {
    fn open(port: u16, uuid: [u8; 16], global_id: [u8; 8]) -> Self {
        let mut io = connect_tcp_retry(port);
        let acct = Arc::new(VlessAccount::new(uuid, String::new(), 0, String::new()));
        let sess = VlessOutboundSession::new(
            acct,
            VlessRequestMetadata::new(VlessCommand::Mux, None, VlessHeaderAddons::default()),
        );
        let _ = sess.send_request(&mut io).unwrap();
        io.flush().unwrap();
        Self {
            io,
            resp_read: false,
            sent_new: false,
            session_id: 1,
            global_id,
        }
    }

    fn encode_mux_addr(dest: &WireAddr, out: &mut Vec<u8>) {
        out.extend_from_slice(&dest.port().to_be_bytes());
        match dest {
            WireAddr::Ip(SocketAddr::V4(v4)) => {
                out.push(1);
                out.extend_from_slice(&v4.ip().octets());
            }
            WireAddr::Domain(dom, _) => {
                out.push(2);
                out.push(u8::try_from(dom.len()).unwrap());
                out.extend_from_slice(dom.as_bytes());
            }
            WireAddr::Ip(SocketAddr::V6(v6)) => {
                out.push(3);
                out.extend_from_slice(&v6.ip().octets());
            }
        }
    }

    fn send_to(&mut self, dest: &WireAddr, payload: &[u8]) {
        let mut meta = Vec::with_capacity(64);
        meta.extend_from_slice(&self.session_id.to_be_bytes());
        let is_new = !self.sent_new;
        self.sent_new = true;
        meta.push(if is_new { 1 } else { 2 }); // New or Keep
        meta.push(1); // MUX_OPT_DATA
        meta.push(2); // MuxNet::Udp
        Self::encode_mux_addr(dest, &mut meta);
        if is_new {
            meta.extend_from_slice(&self.global_id);
        }
        let mut frame = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
        frame.extend_from_slice(&u16::try_from(meta.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(&meta);
        frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(payload);
        self.io.write_all(&frame).unwrap();
        self.io.flush().unwrap();
    }

    fn recv(&mut self) -> (WireAddr, Vec<u8>) {
        if !self.resp_read {
            let mut resp = [0u8; 2];
            self.io.read_exact(&mut resp).expect("vless mux resp");
            assert_eq!(resp[0], 0);
            if resp[1] > 0 {
                let mut addons = vec![0u8; usize::from(resp[1])];
                self.io.read_exact(&mut addons).unwrap();
            }
            self.resp_read = true;
        }
        let mut ml = [0u8; 2];
        self.io.read_exact(&mut ml).expect("mux meta len");
        let meta_len = usize::from(u16::from_be_bytes(ml));
        let mut meta = vec![0u8; meta_len];
        self.io.read_exact(&mut meta).expect("mux meta");
        // meta: [sid(2)][status(1)][opt(1)][net(1)][port(2)][atyp(1)][addr...]
        let opt = meta[3];
        assert_eq!(opt & 1, 1, "expected MUX_OPT_DATA");
        let port = u16::from_be_bytes([meta[5], meta[6]]);
        let addr = match meta[7] {
            1 => {
                let ip = Ipv4Addr::new(meta[8], meta[9], meta[10], meta[11]);
                WireAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
            }
            2 => {
                let dlen = usize::from(meta[8]);
                let dom = String::from_utf8(meta[9..9 + dlen].to_vec()).unwrap();
                WireAddr::Domain(dom, port)
            }
            other => panic!("unexpected mux atyp {other}"),
        };
        let mut dl = [0u8; 2];
        self.io.read_exact(&mut dl).expect("mux data len");
        let mut payload = vec![0u8; usize::from(u16::from_be_bytes(dl))];
        self.io.read_exact(&mut payload).expect("mux payload");
        (addr, payload)
    }
}

/// `VMess` AEAD `packetAddr` multi-target UDP client (plain TCP).
struct VmessPacketAddrClient {
    io: TcpStream,
    enc: VmessBodyEncoder,
    resp: VmessClientResponse,
    header_decoded: bool,
    raw_buf: Vec<u8>,
    ready_packets: Vec<Vec<u8>>,
}

impl VmessPacketAddrClient {
    fn open(port: u16, uuid: [u8; 16]) -> Self {
        let mut io = connect_tcp_retry(port);
        let dest = VmessDestination::new(
            VmessAddress::Domain(PACKET_ADDR_MAGIC_DOMAIN.to_owned()),
            666,
        );
        let sess = VmessClientSession::new(
            uuid,
            VmessSecurity::Aes128Gcm,
            VmessCommand::Udp,
            &dest,
        )
        .unwrap();
        let (header, enc, resp) = sess.into_parts();
        io.write_all(&header).unwrap();
        io.flush().unwrap();
        Self {
            io,
            enc,
            resp,
            header_decoded: false,
            raw_buf: Vec::new(),
            ready_packets: Vec::new(),
        }
    }

    fn send_to(&mut self, dest: SocketAddr, payload: &[u8]) {
        let inner = encode_packet_addr(dest, payload);
        let chunk = self.enc.encode_packet(&inner).unwrap();
        self.io.write_all(&chunk).unwrap();
        self.io.flush().unwrap();
    }

    fn recv(&mut self) -> (SocketAddr, Vec<u8>) {
        loop {
            if !self.ready_packets.is_empty() {
                let pkt = self.ready_packets.remove(0);
                let (addr, payload) = decode_packet_addr(&pkt).expect("vmess decode_packet_addr");
                return (addr, payload.to_vec());
            }
            let mut tmp = [0u8; 4096];
            let n = self.io.read(&mut tmp).expect("vmess read");
            assert!(n > 0, "vmess unexpected EOF");
            self.raw_buf.extend_from_slice(&tmp[..n]);
            if !self.header_decoded {
                if let Some((_hdr, consumed)) = self.resp.decode_header(&self.raw_buf).unwrap() {
                    self.raw_buf.drain(..consumed);
                    self.header_decoded = true;
                } else {
                    continue;
                }
            }
            if !self.raw_buf.is_empty() {
                let body_in = std::mem::take(&mut self.raw_buf);
                let chunks = self.resp.decode_body(&body_in).unwrap();
                self.ready_packets.extend(chunks);
            }
        }
    }
}

/// Async QUIC helper for Hysteria 2 (`session_id`) & TUIC v5 (`assoc_id` + `sing-uot`).
fn build_quinn_client_endpoint(pki: &LoopbackPki, alpn: &[&[u8]]) -> quinn::Endpoint {
    let tls_cfg = pki.rustls_client_config(alpn);
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65_536));
    transport.datagram_send_buffer_size(65_536);
    client_cfg.transport_config(Arc::new(transport));
    let mut ep = quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    ep.set_default_client_config(client_cfg);
    ep
}

fn encode_qpack_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | u8::try_from(val).unwrap());
    } else {
        out.push(prefix_mask | u8::try_from(max_prefix).unwrap());
        val -= max_prefix;
        while val >= 128 {
            out.push(u8::try_from(val & 0x7f).unwrap() | 0x80);
            val >>= 7;
        }
        out.push(u8::try_from(val).unwrap());
    }
}

fn build_h3_hy2_auth_headers_frame(password: &str) -> Vec<u8> {
    let mut qpack = vec![0x00u8, 0x00u8]; // RIC=0, DeltaBase=0
    qpack.push(0xc0 | 0x14); // :method = POST (static idx 20)
    qpack.push(0xc0 | 0x17); // :scheme = https (static idx 23)
    // :authority = hysteria (static name idx 0)
    qpack.push(0x50);
    encode_qpack_prefixed_int(&mut qpack, 7, 0x00, 8);
    qpack.extend_from_slice(b"hysteria");
    // :path = /auth (static name idx 1)
    qpack.push(0x51);
    encode_qpack_prefixed_int(&mut qpack, 7, 0x00, 5);
    qpack.extend_from_slice(b"/auth");
    // hysteria-auth: <password>
    let name = b"hysteria-auth";
    encode_qpack_prefixed_int(&mut qpack, 3, 0x20, name.len());
    qpack.extend_from_slice(name);
    encode_qpack_prefixed_int(&mut qpack, 7, 0x00, password.len());
    qpack.extend_from_slice(password.as_bytes());
    // hysteria-cc-rx: 0
    let cc = b"hysteria-cc-rx";
    encode_qpack_prefixed_int(&mut qpack, 3, 0x20, cc.len());
    qpack.extend_from_slice(cc);
    encode_qpack_prefixed_int(&mut qpack, 7, 0x00, 1);
    qpack.extend_from_slice(b"0");

    let mut frame = BytesMut::new();
    frame.put_u8(0x01); // H3 HEADERS frame type
    weneed_protocols::hysteria2::protocol::write_varint(&mut frame, qpack.len() as u64).unwrap();
    frame.extend_from_slice(&qpack);
    frame.to_vec()
}

fn parse_host_port_wire_addr(raw: &str) -> WireAddr {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return WireAddr::Ip(sa);
    }
    let (host, port_s) = raw.rsplit_once(':').expect("host:port");
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    let port = port_s.parse::<u16>().expect("u16 port");
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        WireAddr::Ip(SocketAddr::new(ip, port))
    } else {
        WireAddr::Domain(host_clean.to_owned(), port)
    }
}

trait MultiTargetClient {
    fn send_pkt(&mut self, dest: &WireAddr, payload: &[u8]);
    fn recv_pkt(&mut self) -> (WireAddr, Vec<u8>);
}

impl MultiTargetClient for Socks5UdpClient {
    fn send_pkt(&mut self, dest: &WireAddr, payload: &[u8]) {
        self.send_to(dest, payload);
    }
    fn recv_pkt(&mut self) -> (WireAddr, Vec<u8>) {
        self.recv()
    }
}

impl<IO: Read + Write> MultiTargetClient for SingUotV2Client<IO> {
    fn send_pkt(&mut self, dest: &WireAddr, payload: &[u8]) {
        self.send_to(dest, payload);
    }
    fn recv_pkt(&mut self) -> (WireAddr, Vec<u8>) {
        self.recv()
    }
}

impl<IO: Read + Write> MultiTargetClient for TrojanUdpClient<IO> {
    fn send_pkt(&mut self, dest: &WireAddr, payload: &[u8]) {
        self.send_to(dest, payload);
    }
    fn recv_pkt(&mut self) -> (WireAddr, Vec<u8>) {
        self.recv()
    }
}

impl MultiTargetClient for SsBareUdpClient {
    fn send_pkt(&mut self, dest: &WireAddr, payload: &[u8]) {
        self.send_to(dest, payload);
    }
    fn recv_pkt(&mut self) -> (WireAddr, Vec<u8>) {
        self.recv()
    }
}

impl MultiTargetClient for VlessXudpClient {
    fn send_pkt(&mut self, dest: &WireAddr, payload: &[u8]) {
        self.send_to(dest, payload);
    }
    fn recv_pkt(&mut self) -> (WireAddr, Vec<u8>) {
        self.recv()
    }
}

// ===========================================================================
// Server True Full-Cone EIM + EIF DATA_UNMAPPED
// ===========================================================================

#[test]
fn server_full_cone_shares_mappings_and_accepts_unsolicited_datagrams() {
    let dir = TempDirGuard::new("s01");
    let p_trojan = free_tcp_port();
    let p_socks = free_tcp_port();

    let (srv1, srv1_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (srv2, srv2_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (stranger, stranger_addr) = bind_target_udp(Ipv4Addr::new(127, 0, 0, 2));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "trojan-eim",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": p_trojan},
                "security": {"type": "none"},
                "settings": {"users": [{"password": "s01-pw"}]}
            },
            {
                "tag": "socks-eim",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks},
                "settings": {"versions": ["5"], "udpRelay": true}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_core(&cfg, &dir.0);

    // 1. Trojan 0x03 UDP: EIM port sharing + EIF DATA_UNMAPPED stranger
    {
        let mut trj = TrojanUdpClient::open_plain(p_trojan, "s01-pw", &WireAddr::ip(srv1_addr));
        trj.send_to(&WireAddr::ip(srv1_addr), b"s01-trj-1");
        let (d1, ep1) = recv_target_udp(&srv1);
        assert_eq!(d1, b"s01-trj-1");
        srv1.send_to(b"s01-trj-1-rep", ep1).unwrap();
        let (r1_addr, r1_data) = trj.recv();
        assert_eq!(r1_addr, WireAddr::ip(srv1_addr));
        assert_eq!(r1_data, b"s01-trj-1-rep");

        trj.send_to(&WireAddr::ip(srv2_addr), b"s01-trj-2");
        let (d2, ep2) = recv_target_udp(&srv2);
        assert_eq!(d2, b"s01-trj-2");
        assert_eq!(
            ep1.port(),
            ep2.port(),
            "S01 Trojan EIM must reuse identical server egress port"
        );
        srv2.send_to(b"s01-trj-2-rep", ep2).unwrap();
        let (r2_addr, r2_data) = trj.recv();
        assert_eq!(r2_addr, WireAddr::ip(srv2_addr));
        assert_eq!(r2_data, b"s01-trj-2-rep");

        // Unsolicited stranger 127.0.0.2 -> DATA_UNMAPPED passthrough!
        stranger.send_to(b"s01-stranger-trj", ep1).unwrap();
        let (stranger_reply_addr, stranger_reply_data) = trj.recv();
        assert_eq!(
            stranger_reply_addr,
            WireAddr::ip(stranger_addr),
            "S01 Trojan EIF DATA_UNMAPPED must preserve exact stranger IP:port"
        );
        assert_eq!(stranger_reply_data, b"s01-stranger-trj");
    }

    // 2. SOCKS5 UDP ASSOCIATE: EIM port sharing + EIF DATA_UNMAPPED stranger
    {
        let socks = Socks5UdpClient::open(p_socks);
        socks.send_to(&WireAddr::ip(srv1_addr), b"s01-socks-1");
        let (d1, ep1) = recv_target_udp(&srv1);
        assert_eq!(d1, b"s01-socks-1");
        srv1.send_to(b"s01-socks-1-rep", ep1).unwrap();
        assert_eq!(socks.recv(), (WireAddr::ip(srv1_addr), b"s01-socks-1-rep".to_vec()));

        socks.send_to(&WireAddr::ip(srv2_addr), b"s01-socks-2");
        let (d2, ep2) = recv_target_udp(&srv2);
        assert_eq!(d2, b"s01-socks-2");
        assert_eq!(
            ep1.port(),
            ep2.port(),
            "S01 SOCKS5 EIM must reuse identical server egress port"
        );
        srv2.send_to(b"s01-socks-2-rep", ep2).unwrap();
        assert_eq!(socks.recv(), (WireAddr::ip(srv2_addr), b"s01-socks-2-rep".to_vec()));

        stranger.send_to(b"s01-stranger-socks", ep1).unwrap();
        assert_eq!(
            socks.recv(),
            (WireAddr::ip(stranger_addr), b"s01-stranger-socks".to_vec()),
            "S01 SOCKS5 EIF DATA_UNMAPPED must preserve exact stranger IP:port"
        );
    }

    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "S01 shutdown report: {report:?}");
}

// ===========================================================================
// Server Filtering Matrix (EIF vs ADF vs APDF)
// ===========================================================================

#[test]
fn server_udp_filtering_supports_independent_address_and_port_restrictions() {
    let dir = TempDirGuard::new("s02");
    let p_eif = free_tcp_port();
    let p_adf = free_tcp_port();
    let apdf_socks_port = free_tcp_port();

    let (target, target_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (same_ip_diff_port, same_ip_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (other_ip, other_ip_addr) = bind_target_udp(Ipv4Addr::new(127, 0, 0, 2));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "in-eif",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_eif},
                "settings": {"udpRelay": true, "udpNat": {"filtering": "endpointIndependent"}}
            },
            {
                "tag": "in-adf",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_adf},
                "settings": {"udpRelay": true, "udpNat": {"filtering": "addressDependent"}}
            },
            {
                "tag": "in-apdf",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": apdf_socks_port},
                "settings": {"udpRelay": true, "udpNat": {"filtering": "addressAndPortDependent"}}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_core(&cfg, &dir.0);

    // EIF: allows other_ip, same_ip_diff_port, and target
    {
        let c = Socks5UdpClient::open(p_eif);
        c.send_to(&WireAddr::ip(target_addr), b"eif-ping");
        let (_, ep) = recv_target_udp(&target);

        other_ip.send_to(b"eif-other-ip", ep).unwrap();
        assert_eq!(c.recv(), (WireAddr::ip(other_ip_addr), b"eif-other-ip".to_vec()));

        same_ip_diff_port.send_to(b"eif-same-ip", ep).unwrap();
        assert_eq!(c.recv(), (WireAddr::ip(same_ip_addr), b"eif-same-ip".to_vec()));

        target.send_to(b"eif-target", ep).unwrap();
        assert_eq!(c.recv(), (WireAddr::ip(target_addr), b"eif-target".to_vec()));
    }

    // ADF: drops other_ip, allows same_ip_diff_port via DATA_UNMAPPED, allows target
    {
        let c = Socks5UdpClient::open(p_adf);
        c.send_to(&WireAddr::ip(target_addr), b"adf-ping");
        let (_, ep) = recv_target_udp(&target);

        other_ip.send_to(b"adf-other-ip-blocked", ep).unwrap();
        c.expect_none(NEGATIVE_WAIT);

        same_ip_diff_port.send_to(b"adf-same-ip-ok", ep).unwrap();
        assert_eq!(
            c.recv(),
            (WireAddr::ip(same_ip_addr), b"adf-same-ip-ok".to_vec()),
            "S02 ADF must allow same-IP different-port via DATA_UNMAPPED"
        );

        target.send_to(b"adf-target-ok", ep).unwrap();
        assert_eq!(c.recv(), (WireAddr::ip(target_addr), b"adf-target-ok".to_vec()));
    }

    // APDF: drops other_ip AND same_ip_diff_port, allows exact target only
    {
        let c = Socks5UdpClient::open(apdf_socks_port);
        c.send_to(&WireAddr::ip(target_addr), b"apdf-ping");
        let (_, ep) = recv_target_udp(&target);

        other_ip.send_to(b"apdf-other-ip-blocked", ep).unwrap();
        same_ip_diff_port.send_to(b"apdf-same-ip-blocked", ep).unwrap();
        c.expect_none(NEGATIVE_WAIT);

        target.send_to(b"apdf-target-ok", ep).unwrap();
        assert_eq!(c.recv(), (WireAddr::ip(target_addr), b"apdf-target-ok".to_vec()));
    }

    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "S02 shutdown report: {report:?}");
}

// ===========================================================================
// Server Mapping Matrix (EIM vs ADM vs APDM)
// ===========================================================================

#[test]
fn server_udp_mappings_support_independent_address_and_port_restrictions() {
    let dir = TempDirGuard::new("s03");
    let p_eim = free_tcp_port();
    let p_adm = free_tcp_port();
    let apdm_socks_port = free_tcp_port();

    let (ip1_p1, a1) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (ip1_p2, a2) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (ip2_p3, a3) = bind_target_udp(Ipv4Addr::new(127, 0, 0, 2));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "in-eim",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_eim},
                "settings": {"udpRelay": true, "udpNat": {"mapping": "endpointIndependent"}}
            },
            {
                "tag": "in-adm",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_adm},
                "settings": {"udpRelay": true, "udpNat": {"mapping": "addressDependent"}}
            },
            {
                "tag": "in-apdm",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": apdm_socks_port},
                "settings": {"udpRelay": true, "udpNat": {"mapping": "addressAndPortDependent"}}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_core(&cfg, &dir.0);

    let probe_three = |port: u16| -> (u16, u16, u16) {
        let c = Socks5UdpClient::open(port);
        c.send_to(&WireAddr::ip(a1), b"p1");
        let (_, ep1) = recv_target_udp(&ip1_p1);
        ip1_p1.send_to(b"r1", ep1).unwrap();
        assert_eq!(c.recv(), (WireAddr::ip(a1), b"r1".to_vec()));

        c.send_to(&WireAddr::ip(a2), b"p2");
        let (_, ep2) = recv_target_udp(&ip1_p2);
        ip1_p2.send_to(b"r2", ep2).unwrap();
        assert_eq!(c.recv(), (WireAddr::ip(a2), b"r2".to_vec()));

        c.send_to(&WireAddr::ip(a3), b"p3");
        let (_, ep3) = recv_target_udp(&ip2_p3);
        ip2_p3.send_to(b"r3", ep3).unwrap();
        assert_eq!(c.recv(), (WireAddr::ip(a3), b"r3".to_vec()));

        (ep1.port(), ep2.port(), ep3.port())
    };

    let (e1, e2, e3) = probe_three(p_eim);
    assert_eq!(e1, e2, "EIM same-IP diff-port must share port");
    assert_eq!(e1, e3, "EIM diff-IP must share port");

    let (d1, d2, d3) = probe_three(p_adm);
    assert_eq!(d1, d2, "ADM same-IP diff-port must share port");
    assert_ne!(d1, d3, "ADM diff-IP must allocate distinct port");

    let (p1, p2, p3) = probe_three(apdm_socks_port);
    assert_ne!(p1, p2, "APDM same-IP diff-port must allocate distinct port");
    assert_ne!(p1, p3, "APDM diff-IP must allocate distinct port");
    assert_ne!(p2, p3, "APDM all 3 targets must allocate distinct ports");

    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "S03 shutdown report: {report:?}");
}

// ===========================================================================
// Dual-Domain Collision -> On-Demand Isolation & Reverse-Order Exact Restoration
// ===========================================================================

#[test]
fn server_restores_distinct_domains_when_replies_arrive_in_reverse_order() {
    let dir = TempDirGuard::new("s04");
    let p_trojan = free_tcp_port();
    let p_socks = free_tcp_port();

    let (shared, shared_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (other, other_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-res",
                "type": "hosts",
                "settings": {
                    "entries": {
                        "cdn-a.test": ["127.0.0.1"],
                        "cdn-b.test": ["127.0.0.1"],
                        "other.test": ["127.0.0.1"]
                    }
                }
            }],
            "final": "hosts-res"
        },
        "inbound": [
            {
                "tag": "trojan-col",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": p_trojan},
                "security": {"type": "none"},
                "settings": {"users": [{"password": "s04-pw"}]}
            },
            {
                "tag": "socks-col",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks},
                "settings": {"udpRelay": true}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_core(&cfg, &dir.0);

    let dom_a = WireAddr::domain("cdn-a.test", shared_addr.port());
    let dom_b = WireAddr::domain("cdn-b.test", shared_addr.port());
    let dom_other = WireAddr::domain("other.test", other_addr.port());

    // 1. Trojan 0x03 session
    {
        let mut trj = TrojanUdpClient::open_plain(p_trojan, "s04-pw", &dom_a);
        trj.send_to(&dom_a, b"payload-a");
        let (da, ep_a) = recv_target_udp(&shared);
        assert_eq!(da, b"payload-a");

        // Non-colliding domain resolving to same IP but different port MUST reuse primary EIM port!
        trj.send_to(&dom_other, b"payload-other");
        let (do_, ep_other) = recv_target_udp(&other);
        assert_eq!(do_, b"payload-other");
        assert_eq!(
            ep_a.port(),
            ep_other.port(),
            "S04 non-colliding same-IP diff-port must keep EIM primary port"
        );
        other.send_to(b"reply-other", ep_other).unwrap();
        assert_eq!(trj.recv(), (dom_other.clone(), b"reply-other".to_vec()));

        // Colliding domain resolving to exact same (127.0.0.1, shared.port) MUST isolate!
        trj.send_to(&dom_b, b"payload-b");
        let (db, ep_b) = recv_target_udp(&shared);
        assert_eq!(db, b"payload-b");
        assert_ne!(
            ep_a.port(),
            ep_b.port(),
            "S04 colliding cdn-a.test vs cdn-b.test must allocate distinct egress ports"
        );

        // Reverse-order replies: B first, then A!
        shared.send_to(b"reply-b", ep_b).unwrap();
        assert_eq!(
            trj.recv(),
            (dom_b.clone(), b"reply-b".to_vec()),
            "S04 reverse reply B must restore exact cdn-b.test"
        );
        shared.send_to(b"reply-a", ep_a).unwrap();
        assert_eq!(
            trj.recv(),
            (dom_a.clone(), b"reply-a".to_vec()),
            "S04 reverse reply A must restore exact cdn-a.test"
        );
    }

    // 2. SOCKS5 UDP ASSOCIATE session
    {
        let socks = Socks5UdpClient::open(p_socks);
        socks.send_to(&dom_a, b"socks-a");
        let (_, ep_a) = recv_target_udp(&shared);
        socks.send_to(&dom_b, b"socks-b");
        let (_, ep_b) = recv_target_udp(&shared);
        assert_ne!(ep_a.port(), ep_b.port());

        shared.send_to(b"socks-rep-b", ep_b).unwrap();
        assert_eq!(socks.recv(), (dom_b, b"socks-rep-b".to_vec()));
        shared.send_to(b"socks-rep-a", ep_a).unwrap();
        assert_eq!(socks.recv(), (dom_a, b"socks-rep-a".to_vec()));
    }

    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "S04 shutdown report: {report:?}");
}

// ===========================================================================
// Domain <-> Literal IP Collision in Both Orders
// ===========================================================================

#[test]
fn server_isolates_domain_and_literal_ip_collisions_in_either_order() {
    let dir = TempDirGuard::new("s05");
    let p_socks = free_tcp_port();
    let (shared, shared_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-res",
                "type": "hosts",
                "settings": {"entries": {"cdn.test": ["127.0.0.1"]}}
            }],
            "final": "hosts-res"
        },
        "inbound": [{
            "tag": "socks-s05",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": p_socks},
            "settings": {"udpRelay": true}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_core(&cfg, &dir.0);

    let dom = WireAddr::domain("cdn.test", shared_addr.port());
    let lit = WireAddr::ip(shared_addr);

    // Order A: Domain first, then literal IP
    {
        let c = Socks5UdpClient::open(p_socks);
        c.send_to(&dom, b"ord-a-dom");
        let (_, ep_dom) = recv_target_udp(&shared);
        c.send_to(&lit, b"ord-a-ip");
        let (_, ep_ip) = recv_target_udp(&shared);
        assert_ne!(ep_dom.port(), ep_ip.port(), "Order A must isolate Domain vs IP");

        shared.send_to(b"rep-ip-first", ep_ip).unwrap();
        assert_eq!(c.recv(), (lit.clone(), b"rep-ip-first".to_vec()));
        shared.send_to(b"rep-dom-second", ep_dom).unwrap();
        assert_eq!(c.recv(), (dom.clone(), b"rep-dom-second".to_vec()));
    }

    // Order B: Literal IP first, then Domain
    {
        let c = Socks5UdpClient::open(p_socks);
        c.send_to(&lit, b"ord-b-ip");
        let (_, ep_ip) = recv_target_udp(&shared);
        c.send_to(&dom, b"ord-b-dom");
        let (_, ep_dom) = recv_target_udp(&shared);
        assert_ne!(ep_dom.port(), ep_ip.port(), "Order B must isolate IP vs Domain");

        shared.send_to(b"rep-dom-first", ep_dom).unwrap();
        assert_eq!(c.recv(), (dom, b"rep-dom-first".to_vec()));
        shared.send_to(b"rep-ip-second", ep_ip).unwrap();
        assert_eq!(c.recv(), (lit, b"rep-ip-second".to_vec()));
    }

    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "S05 shutdown report: {report:?}");
}

// ===========================================================================
// All 9 Proxy UDP Inbounds + udpNat Inheritance / Reset / maxSessions
// ===========================================================================

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E matrix covering all 9 proxy UDP inbounds and udpNat inheritance, reset, and maxSessions cap"
)]
fn all_nine_proxy_inbounds_support_adaptive_udp_nat_and_inherit_defaults() {
    let dir = TempDirGuard::new("s06");
    let pki = LoopbackPki::build(&["w3b.local.test", "127.0.0.1"]);

    let p_trojan = free_tcp_port();
    let p_ss = free_tcp_udp_port();
    let p_anytls = free_tcp_port();
    let p_hy2 = free_udp_port();
    let p_tuic = free_udp_port();
    let p_vless = free_tcp_port();
    let vmess_inbound_port = free_tcp_port();
    let p_socks = free_tcp_port();
    let p_mixed = free_tcp_port();
    let p_socks_inherit = free_tcp_port();
    let p_socks_cap1 = free_tcp_port();

    let (srv1, srv1_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (srv2, srv2_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (shared, shared_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (stranger, stranger_addr) = bind_target_udp(Ipv4Addr::new(127, 0, 0, 2));

    let dom_a = WireAddr::domain("cdn-a.test", shared_addr.port());
    let dom_b = WireAddr::domain("cdn-b.test", shared_addr.port());

    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {
                "inbound": {
                    "udpNat": {
                        "mapping": "addressDependent",
                        "filtering": "addressAndPortDependent",
                        "maxSessions": 32
                    }
                }
            }
        },
        "dns": {
            "resolvers": [{
                "tag": "hosts-res",
                "type": "hosts",
                "settings": {
                    "entries": {
                        "cdn-a.test": ["127.0.0.1"],
                        "cdn-b.test": ["127.0.0.1"]
                    }
                }
            }],
            "final": "hosts-res"
        },
        "inbound": [
            // 1. Trojan (reset {} -> EIM/EIF)
            {
                "tag": "in-trojan",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": p_trojan},
                "security": pki.server_security_json(),
                "settings": {"users": [{"password": "trj-pw"}], "udpNat": {}}
            },
            // 2. Shadowsocks bare UDP + sing-uot (reset {} -> EIM/EIF)
            {
                "tag": "in-ss",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": p_ss},
                "settings": {"method": "aes-128-gcm", "password": "ss-pw", "udpNat": {}}
            },
            // 3. AnyTLS sing-uot (reset {} -> EIM/EIF)
            {
                "tag": "in-anytls",
                "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": p_anytls},
                "security": pki.server_security_json(),
                "settings": {"users": [{"password": "any-pw"}], "udpNat": {}}
            },
            // 4. Hysteria 2 QUIC UDP (reset {} -> EIM/EIF)
            {
                "tag": "in-hy2",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": p_hy2},
                "security": pki.server_security_json(),
                "settings": {"users": [{"name": "u1", "password": "hy2-pw"}], "udpNat": {}}
            },
            // 5. TUIC v5 QUIC UDP + sing-uot (reset {} -> EIM/EIF)
            {
                "tag": "in-tuic",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": p_tuic},
                "security": pki.server_security_json(),
                "settings": {"users": [{"name": "u1", "uuid": TEST_UUID_TUIC_STR, "password": "tuic-pw"}], "udpNat": {}}
            },
            // 6. VLESS PacketAddr + XUDP (reset {} -> EIM/EIF)
            {
                "tag": "in-vless",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": p_vless},
                "settings": {"users": [{"uuid": TEST_UUID_STR}], "udpNat": {}}
            },
            // 7. VMess PacketAddr (reset {} -> EIM/EIF)
            {
                "tag": "in-vmess",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": vmess_inbound_port},
                "settings": {"users": [{"uuid": TEST_UUID_STR}], "udpNat": {}}
            },
            // 8. SOCKS5 UDP ASSOCIATE + sing-uot (reset {} -> EIM/EIF)
            {
                "tag": "in-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks},
                "settings": {"udpRelay": true, "udpNat": {}}
            },
            // 9. Mixed UDP ASSOCIATE + HTTP CONNECT sing-uot (reset {} -> EIM/EIF)
            {
                "tag": "in-mixed",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": p_mixed},
                "settings": {"udpRelay": true, "udpNat": {}}
            },
            // udpNat inheritance check: omits settings.udpNat -> inherits ADM + APDF from general.defaults.inbound.udpNat!
            {
                "tag": "in-socks-inherit",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks_inherit},
                "settings": {"udpRelay": true}
            },
            // maxSessions: 1 enforcement & release check!
            {
                "tag": "in-socks-cap1",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks_cap1},
                "settings": {"udpRelay": true, "udpNat": {"maxSessions": 1}}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_core(&cfg, &dir.0);

    // Helper verifying EIM port sharing + dual-domain collision + reverse-order domain echo!
    let verify_eim_and_collision = |label: &str, client: &mut dyn MultiTargetClient| {
        client.send_pkt(&WireAddr::ip(srv1_addr), b"eim-1");
        let (_, ep1) = recv_target_udp(&srv1);
        srv1.send_to(b"eim-1-ok", ep1).unwrap();
        assert_eq!(client.recv_pkt(), (WireAddr::ip(srv1_addr), b"eim-1-ok".to_vec()), "{label} srv1");

        client.send_pkt(&WireAddr::ip(srv2_addr), b"eim-2");
        let (_, ep2) = recv_target_udp(&srv2);
        assert_eq!(ep1.port(), ep2.port(), "{label} must share EIM port across srv1/srv2");
        srv2.send_to(b"eim-2-ok", ep2).unwrap();
        assert_eq!(client.recv_pkt(), (WireAddr::ip(srv2_addr), b"eim-2-ok".to_vec()), "{label} srv2");

        client.send_pkt(&dom_a, b"col-a");
        let (_, ep_a) = recv_target_udp(&shared);
        client.send_pkt(&dom_b, b"col-b");
        let (_, ep_b) = recv_target_udp(&shared);
        assert_ne!(ep_a.port(), ep_b.port(), "{label} must isolate colliding cdn-a/cdn-b");

        shared.send_to(b"col-b-ok", ep_b).unwrap();
        assert_eq!(client.recv_pkt(), (dom_b.clone(), b"col-b-ok".to_vec()), "{label} reverse reply B");
        shared.send_to(b"col-a-ok", ep_a).unwrap();
        assert_eq!(client.recv_pkt(), (dom_a.clone(), b"col-a-ok".to_vec()), "{label} reverse reply A");
    };

    // [1/9] Trojan (TLS 0x03 UDP)
    {
        let mut c = TrojanUdpClient::open_tls(p_trojan, &pki, "w3b.local.test", "trj-pw", &WireAddr::ip(srv1_addr));
        verify_eim_and_collision("1-trojan", &mut c);
    }

    // [2/9] Shadowsocks: BOTH bare UDP AND sing-uot v2!
    {
        let mut bare = SsBareUdpClient::open(p_ss, "ss-pw");
        verify_eim_and_collision("2a-ss-bare", &mut bare);

        let mut ss_tcp = SsAeadTcpStream::connect(p_ss, "ss-pw");
        let mut uot_hdr = Vec::new();
        WireAddr::domain("sp.v2.udp-over-tcp.arpa", 0).encode_socks5(&mut uot_hdr);
        ss_tcp.write_all(&uot_hdr).unwrap();
        let mut uot = SingUotV2Client::from_established(ss_tcp).unwrap();
        verify_eim_and_collision("2b-ss-uot", &mut uot);
    }

    // [3/9] AnyTLS (TLS + sing-uot v2)
    {
        let mut anytls = AnyTlsStreamIo::open_uot_v2(p_anytls, &pki, "w3b.local.test", "any-pw");
        verify_eim_and_collision("3-anytls-uot", &mut anytls);
    }

    // [4/9] Hysteria 2 (QUIC UDP session_id) & [5/9] TUIC v5 (QUIC UDP assoc_id & sing-uot v2)
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // [4/9] Hysteria 2
            {
                let ep = build_quinn_client_endpoint(&pki, &[b"h3"]);
                let conn = tokio::time::timeout(
                    IO_BOUND,
                    ep.connect((Ipv4Addr::LOCALHOST, p_hy2).into(), "w3b.local.test").unwrap(),
                )
                .await
                .unwrap()
                .unwrap();
                // H3 control stream (keep open) + /auth request stream
                let mut ctrl_uni = conn.open_uni().await.unwrap();
                ctrl_uni.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
                let (mut auth_send, mut auth_recv) = conn.open_bi().await.unwrap();
                let auth_frame = build_h3_hy2_auth_headers_frame("hy2-pw");
                auth_send.write_all(&auth_frame).await.unwrap();
                auth_send.finish().unwrap();
                let auth_rsp = tokio::time::timeout(IO_BOUND, auth_recv.read_to_end(4096))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(!auth_rsp.is_empty(), "4-hy2 auth response empty");

                let mut pkt_id = 1u16;
                let send_hy2 = |addr: &WireAddr, payload: &[u8], pid: &mut u16| {
                    let addr_str = match addr {
                        WireAddr::Ip(sa) => sa.to_string(),
                        WireAddr::Domain(d, p) => format!("{d}:{p}"),
                    };
                    let f = Hy2UdpFrame {
                        session_id: 77,
                        packet_id: *pid,
                        frag_id: 0,
                        frag_count: 1,
                        addr: addr_str,
                        data: Bytes::copy_from_slice(payload),
                    };
                    *pid += 1;
                    conn.send_datagram(f.encode().unwrap()).unwrap();
                };
                let recv_hy2 = || async {
                    let raw = tokio::time::timeout(IO_BOUND, conn.read_datagram())
                        .await
                        .unwrap()
                        .unwrap();
                    let f = Hy2UdpFrame::decode(&raw).unwrap();
                    assert_eq!(f.session_id, 77);
                    (parse_host_port_wire_addr(&f.addr), f.data.to_vec())
                };

                send_hy2(&WireAddr::ip(srv1_addr), b"hy2-1", &mut pkt_id);
                let (_, ep1) = recv_target_udp(&srv1);
                srv1.send_to(b"hy2-1-ok", ep1).unwrap();
                assert_eq!(recv_hy2().await, (WireAddr::ip(srv1_addr), b"hy2-1-ok".to_vec()));

                send_hy2(&WireAddr::ip(srv2_addr), b"hy2-2", &mut pkt_id);
                let (_, ep2) = recv_target_udp(&srv2);
                assert_eq!(ep1.port(), ep2.port(), "4-hy2 EIM port share");
                srv2.send_to(b"hy2-2-ok", ep2).unwrap();
                assert_eq!(recv_hy2().await, (WireAddr::ip(srv2_addr), b"hy2-2-ok".to_vec()));

                send_hy2(&dom_a, b"hy2-a", &mut pkt_id);
                let (_, ep_a) = recv_target_udp(&shared);
                send_hy2(&dom_b, b"hy2-b", &mut pkt_id);
                let (_, ep_b) = recv_target_udp(&shared);
                assert_ne!(ep_a.port(), ep_b.port(), "4-hy2 collision isolate");
                shared.send_to(b"hy2-b-ok", ep_b).unwrap();
                assert_eq!(recv_hy2().await, (dom_b.clone(), b"hy2-b-ok".to_vec()));
                shared.send_to(b"hy2-a-ok", ep_a).unwrap();
                assert_eq!(recv_hy2().await, (dom_a.clone(), b"hy2-a-ok".to_vec()));

                drop(ctrl_uni);
                conn.close(0u32.into(), b"done");
                ep.wait_idle().await;
            }

            // [5/9] TUIC v5 (native QUIC datagram assoc_id + sing-uot v2 bidi stream)
            {
                let ep = build_quinn_client_endpoint(&pki, &[b"h3"]);
                let conn = tokio::time::timeout(
                    IO_BOUND,
                    ep.connect((Ipv4Addr::LOCALHOST, p_tuic).into(), "w3b.local.test").unwrap(),
                )
                .await
                .unwrap()
                .unwrap();
                let uuid = parse_uuid_bytes(TEST_UUID_TUIC_STR);
                let token = tuic_derive_ekm_token(&conn, &uuid, b"tuic-pw").unwrap();
                let auth_bytes = tuic_encode_auth(&uuid, &token);
                let mut auth_uni = conn.open_uni().await.unwrap();
                auth_uni.write_all(&auth_bytes).await.unwrap();
                auth_uni.finish().unwrap();

                let to_tuic_addr = |addr: &WireAddr| match addr {
                    WireAddr::Ip(sa) => TuicAddress::Socket(*sa),
                    WireAddr::Domain(d, p) => TuicAddress::Domain(d.clone(), *p),
                };
                let from_tuic_addr = |addr: TuicAddress| match addr {
                    TuicAddress::Socket(sa) => WireAddr::Ip(sa),
                    TuicAddress::Domain(d, p) => WireAddr::Domain(d, p),
                    TuicAddress::None => panic!("unexpected TuicAddress::None"),
                };

                let mut pkt_id = 1u16;
                let send_tuic = |addr: &WireAddr, payload: &[u8], pid: &mut u16| {
                    let frames = tuic_encode_packet_datagrams(
                        42,
                        *pid,
                        &to_tuic_addr(addr),
                        payload,
                        1200,
                        None,
                    )
                    .unwrap();
                    *pid += 1;
                    for f in frames {
                        conn.send_datagram(f).unwrap();
                    }
                };
                let recv_tuic = || async {
                    let raw = tokio::time::timeout(IO_BOUND, conn.read_datagram())
                        .await
                        .unwrap()
                        .unwrap();
                    match tuic_decode_datagram(&raw).unwrap() {
                        TuicInboundDatagram::Packet(hdr, data) => {
                            assert_eq!(hdr.assoc_id, 42);
                            (from_tuic_addr(hdr.addr), data.to_vec())
                        }
                        TuicInboundDatagram::Heartbeat => panic!("unexpected heartbeat"),
                    }
                };

                send_tuic(&WireAddr::ip(srv1_addr), b"tuic-1", &mut pkt_id);
                let (_, ep1) = recv_target_udp(&srv1);
                srv1.send_to(b"tuic-1-ok", ep1).unwrap();
                assert_eq!(recv_tuic().await, (WireAddr::ip(srv1_addr), b"tuic-1-ok".to_vec()));

                send_tuic(&WireAddr::ip(srv2_addr), b"tuic-2", &mut pkt_id);
                let (_, ep2) = recv_target_udp(&srv2);
                assert_eq!(ep1.port(), ep2.port(), "5a-tuic native EIM port share");
                srv2.send_to(b"tuic-2-ok", ep2).unwrap();
                assert_eq!(recv_tuic().await, (WireAddr::ip(srv2_addr), b"tuic-2-ok".to_vec()));

                send_tuic(&dom_a, b"tuic-a", &mut pkt_id);
                let (_, ep_a) = recv_target_udp(&shared);
                send_tuic(&dom_b, b"tuic-b", &mut pkt_id);
                let (_, ep_b) = recv_target_udp(&shared);
                assert_ne!(ep_a.port(), ep_b.port(), "5a-tuic native collision isolate");
                shared.send_to(b"tuic-b-ok", ep_b).unwrap();
                assert_eq!(recv_tuic().await, (dom_b.clone(), b"tuic-b-ok".to_vec()));
                shared.send_to(b"tuic-a-ok", ep_a).unwrap();
                assert_eq!(recv_tuic().await, (dom_a.clone(), b"tuic-a-ok".to_vec()));

                // 5b: TUIC sing-uot v2 over bidi Connect(sp.v2.udp-over-tcp.arpa:0)
                let (mut send_bi, mut recv_bi) = conn.open_bi().await.unwrap();
                let uot_conn =
                    tuic_encode_connect(&TuicAddress::Domain("sp.v2.udp-over-tcp.arpa".into(), 0))
                        .unwrap();
                send_bi.write_all(&uot_conn).await.unwrap();
                send_bi.write_all(&[0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let mut f1 = Vec::new();
                dom_a.encode_addr_parser(&mut f1);
                f1.extend_from_slice(&7u16.to_be_bytes());
                f1.extend_from_slice(b"tuotuot");
                send_bi.write_all(&f1).await.unwrap();
                let (d_uot, ep_uot) = recv_target_udp(&shared);
                assert_eq!(d_uot, b"tuotuot");
                shared.send_to(b"tuot-ok", ep_uot).unwrap();
                let mut raw_rsp = vec![0u8; 64];
                let n = tokio::time::timeout(IO_BOUND, recv_bi.read(&mut raw_rsp))
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let mut cur = io::Cursor::new(&raw_rsp[..n]);
                let got_addr = WireAddr::read_addr_parser(&mut cur).unwrap();
                let mut lb = [0u8; 2];
                cur.read_exact(&mut lb).unwrap();
                let mut pbuf = vec![0u8; usize::from(u16::from_be_bytes(lb))];
                cur.read_exact(&mut pbuf).unwrap();
                assert_eq!((got_addr, pbuf), (dom_a.clone(), b"tuot-ok".to_vec()));

                conn.close(0u32.into(), b"done");
                ep.wait_idle().await;
            }
        });
    }

    // [6/9] VLESS: PacketAddr (EIM + EIF DATA_UNMAPPED) AND XUDP Mux.Cool (EIM + dual-domain collision)
    {
        let uuid = parse_uuid_bytes(TEST_UUID_STR);
        let mut paddr = VlessPacketAddrClient::open(p_vless, uuid);
        paddr.send_to(srv1_addr, b"vl-pa-1");
        let (_, ep1) = recv_target_udp(&srv1);
        srv1.send_to(b"vl-pa-1-ok", ep1).unwrap();
        assert_eq!(paddr.recv(), (srv1_addr, b"vl-pa-1-ok".to_vec()));

        paddr.send_to(srv2_addr, b"vl-pa-2");
        let (_, ep2) = recv_target_udp(&srv2);
        assert_eq!(ep1.port(), ep2.port(), "6a-vless packetAddr EIM port share");
        srv2.send_to(b"vl-pa-2-ok", ep2).unwrap();
        assert_eq!(paddr.recv(), (srv2_addr, b"vl-pa-2-ok".to_vec()));

        stranger.send_to(b"vl-pa-stranger", ep1).unwrap();
        assert_eq!(paddr.recv(), (stranger_addr, b"vl-pa-stranger".to_vec()));

        let mut xudp = VlessXudpClient::open(p_vless, uuid, *b"gid12345");
        verify_eim_and_collision("6b-vless-xudp", &mut xudp);
    }

    // [7/9] VMess: PacketAddr (EIM + EIF DATA_UNMAPPED)
    {
        let uuid = parse_uuid_bytes(TEST_UUID_STR);
        let mut vm = VmessPacketAddrClient::open(vmess_inbound_port, uuid);
        vm.send_to(srv1_addr, b"vm-pa-1");
        let (_, ep1) = recv_target_udp(&srv1);
        srv1.send_to(b"vm-pa-1-ok", ep1).unwrap();
        assert_eq!(vm.recv(), (srv1_addr, b"vm-pa-1-ok".to_vec()));

        vm.send_to(srv2_addr, b"vm-pa-2");
        let (_, ep2) = recv_target_udp(&srv2);
        assert_eq!(ep1.port(), ep2.port(), "7-vmess packetAddr EIM port share");
        srv2.send_to(b"vm-pa-2-ok", ep2).unwrap();
        assert_eq!(vm.recv(), (srv2_addr, b"vm-pa-2-ok".to_vec()));

        stranger.send_to(b"vm-pa-stranger", ep1).unwrap();
        assert_eq!(vm.recv(), (stranger_addr, b"vm-pa-stranger".to_vec()));
    }

    // [8/9] SOCKS5: BOTH UDP ASSOCIATE AND sing-uot v2!
    {
        let mut socks = Socks5UdpClient::open(p_socks);
        verify_eim_and_collision("8a-socks-assoc", &mut socks);

        let mut uot = SingUotV2Client::open_socks5(p_socks);
        verify_eim_and_collision("8b-socks-uot", &mut uot);
    }

    // [9/9] Mixed: BOTH SOCKS5 UDP ASSOCIATE AND HTTP CONNECT sing-uot v2!
    {
        let mut mixed_s = Socks5UdpClient::open(p_mixed);
        verify_eim_and_collision("9a-mixed-assoc", &mut mixed_s);

        let mut mixed_h = SingUotV2Client::open_http_connect(p_mixed);
        verify_eim_and_collision("9b-mixed-http-uot", &mut mixed_h);
    }

    // udpNat inheritance check (`in-socks-inherit` inherits ADM + APDF from general.defaults.inbound.udpNat)
    {
        let inh = Socks5UdpClient::open(p_socks_inherit);
        inh.send_to(&WireAddr::ip(srv1_addr), b"inh-1");
        let (_, ep1) = recv_target_udp(&srv1);
        inh.send_to(&WireAddr::ip(srv2_addr), b"inh-2");
        let (_, ep2) = recv_target_udp(&srv2);
        assert_eq!(ep1.port(), ep2.port(), "inherited ADM shares port for same IP");

        inh.send_to(&WireAddr::ip(stranger_addr), b"inh-3");
        let (_, ep3) = recv_target_udp(&stranger);
        assert_ne!(ep1.port(), ep3.port(), "inherited ADM splits port for different IP");

        // Inherited APDF must block unsolicited stranger on ep1
        stranger.send_to(b"inh-apdf-blocked", ep1).unwrap();
        inh.expect_none(NEGATIVE_WAIT);
    }

    // maxSessions: 1 enforcement + clean permit release on close
    {
        let c1 = Socks5UdpClient::open(p_socks_cap1);
        c1.send_to(&WireAddr::ip(srv1_addr), b"cap-1");
        let (_, ep1) = recv_target_udp(&srv1);
        srv1.send_to(b"cap-1-ok", ep1).unwrap();
        assert_eq!(c1.recv(), (WireAddr::ip(srv1_addr), b"cap-1-ok".to_vec()));

        // 2nd concurrent session MUST be rejected!
        assert!(
            Socks5UdpClient::try_open(p_socks_cap1).is_err(),
            "maxSessions: 1 must reject 2nd concurrent UDP session"
        );

        // Close 1st session -> wait briefly for teardown -> new session succeeds!
        drop(c1);
        let deadline = Instant::now() + IO_BOUND;
        let c2 = loop {
            match Socks5UdpClient::try_open(p_socks_cap1) {
                Ok(c) => break c,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                Err(e) => panic!("maxSessions: 1 permit was not released after close: {e}"),
            }
        };
        c2.send_to(&WireAddr::ip(srv1_addr), b"cap-2");
        let (_, ep2) = recv_target_udp(&srv1);
        srv1.send_to(b"cap-2-ok", ep2).unwrap();
        assert_eq!(c2.recv(), (WireAddr::ip(srv1_addr), b"cap-2-ok".to_vec()));
    }

    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "S06 shutdown report: {report:?}");
}

// ===========================================================================
// Server Route `setOptions` `udpNat` Partial Override Anti-Swallowing
// ===========================================================================

#[test]
fn server_applies_udp_nat_route_overrides_without_reusing_incompatible_mappings() {
    let dir = TempDirGuard::new("s07");
    let p_socks = free_tcp_port();

    let (srv1, srv1_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (srv2, srv2_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (srv3, srv3_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);
    let (stranger, stranger_addr) = bind_target_udp(Ipv4Addr::new(127, 0, 0, 2));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-res",
                "type": "hosts",
                "settings": {"entries": {"strict.test": ["127.0.0.1"]}}
            }],
            "final": "hosts-res"
        },
        "inbound": [{
            "tag": "socks-s07",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": p_socks},
            "settings": {"udpRelay": true, "udpNat": {}}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [{
                "when": {"domain": ["strict.test"]},
                "action": {
                    "type": "setOptions",
                    "udpNat": {
                        "mapping": "addressAndPortDependent",
                        "filtering": "addressAndPortDependent"
                    }
                }
            }],
            "final": "direct"
        }
    });
    let core = start_core(&cfg, &dir.0);

    let c = Socks5UdpClient::open(p_socks);

    // 1. Establish primary EIM/EIF bucket first
    c.send_to(&WireAddr::ip(srv1_addr), b"primary-eim");
    let (_, ep_eim) = recv_target_udp(&srv1);
    srv1.send_to(b"primary-ok", ep_eim).unwrap();
    assert_eq!(c.recv(), (WireAddr::ip(srv1_addr), b"primary-ok".to_vec()));

    // 2. Same session sends to `strict.test:p2` -> MUST NOT be swallowed by primary EIM bucket!
    let strict_p2 = WireAddr::domain("strict.test", srv2_addr.port());
    let strict_p3 = WireAddr::domain("strict.test", srv3_addr.port());
    c.send_to(&strict_p2, b"strict-2");
    let (_, ep_strict_2) = recv_target_udp(&srv2);
    assert_ne!(
        ep_strict_2.port(),
        ep_eim.port(),
        "S07 route udpNat override MUST NOT be swallowed by existing EIM bucket"
    );

    // 3. Same session sends to `strict.test:p3` -> APDM splits even same domain different port!
    c.send_to(&strict_p3, b"strict-3");
    let (_, ep_strict_3) = recv_target_udp(&srv3);
    assert_ne!(ep_strict_3.port(), ep_strict_2.port(), "S07 strict APDM splits p2 vs p3");
    assert_ne!(ep_strict_3.port(), ep_eim.port());

    // 4. Stranger blocked on strict APDF port
    stranger.send_to(b"strict-stranger-blocked", ep_strict_2).unwrap();
    c.expect_none(NEGATIVE_WAIT);

    // 5. Stranger STILL delivered via DATA_UNMAPPED on primary EIM/EIF port!
    stranger.send_to(b"primary-stranger-ok", ep_eim).unwrap();
    assert_eq!(
        c.recv(),
        (WireAddr::ip(stranger_addr), b"primary-stranger-ok".to_vec()),
        "S07 primary EIM/EIF bucket must remain intact"
    );

    // 6. Legitimate reply on strict port restores exact domain `strict.test`
    srv2.send_to(b"strict-2-ok", ep_strict_2).unwrap();
    assert_eq!(c.recv(), (strict_p2, b"strict-2-ok".to_vec()));

    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "S07 shutdown report: {report:?}");
}

// ===========================================================================
// Concurrent Barrier(8) Collision Burst & Zero-Leak Teardown
// ===========================================================================

#[test]
fn server_isolates_eight_concurrent_udp_collisions_and_releases_session_slots() {
    let dir = TempDirGuard::new("s08");
    let p_socks = free_tcp_port();
    let (shared, shared_addr) = bind_target_udp(Ipv4Addr::LOCALHOST);

    let mut entries = serde_json::Map::new();
    for i in 0..8 {
        entries.insert(format!("b{i}.test"), json!(["127.0.0.1"]));
    }

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-res",
                "type": "hosts",
                "settings": {"entries": entries}
            }],
            "final": "hosts-res"
        },
        "inbound": [{
            "tag": "socks-s08",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": p_socks},
            "settings": {"udpRelay": true, "udpNat": {"maxSessions": 1}}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_core(&cfg, &dir.0);

    let c = Socks5UdpClient::open(p_socks);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for i in 0..8usize {
        let (sock, relay) = c.clone_sender();
        let bar = Arc::clone(&barrier);
        let port = shared_addr.port();
        handles.push(thread::spawn(move || {
            let dest = WireAddr::domain(&format!("b{i}.test"), port);
            let mut pkt = vec![0x00, 0x00, 0x00];
            dest.encode_socks5(&mut pkt);
            pkt.extend_from_slice(format!("burst-{i}").as_bytes());
            bar.wait();
            sock.send_to(&pkt, relay).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Receive all 8 packets at shared target; verify 8 DISTINCT server egress ports!
    let mut by_idx: HashMap<usize, SocketAddr> = HashMap::new();
    let mut ports: HashSet<u16> = HashSet::new();
    for _ in 0..8 {
        let (data, ep) = recv_target_udp(&shared);
        let text = String::from_utf8(data).unwrap();
        let idx: usize = text
            .strip_prefix("burst-")
            .expect("burst prefix")
            .parse()
            .unwrap();
        assert!(ports.insert(ep.port()), "S08 duplicate egress port for b{idx}.test: {ep}");
        by_idx.insert(idx, ep);
    }
    assert_eq!(by_idx.len(), 8);
    assert_eq!(ports.len(), 8);

    // Reply in strict reverse order 7..=0 and verify exact domain restoration with zero crosstalk!
    for idx in (0..8usize).rev() {
        let ep = by_idx[&idx];
        let rep = format!("rev-{idx}");
        shared.send_to(rep.as_bytes(), ep).unwrap();
        let expected_dom = WireAddr::domain(&format!("b{idx}.test"), shared_addr.port());
        assert_eq!(
            c.recv(),
            (expected_dom, rep.into_bytes()),
            "S08 reverse reply mismatch for b{idx}.test"
        );
    }

    // Close session and confirm clean zero-leak re-admission under maxSessions: 1
    drop(c);
    let deadline = Instant::now() + IO_BOUND;
    let c2 = loop {
        match Socks5UdpClient::try_open(p_socks) {
            Ok(c2) => break c2,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("S08 teardown leaked maxSessions permit: {e}"),
        }
    };
    c2.send_to(&WireAddr::domain("b0.test", shared_addr.port()), b"post-teardown");
    let (data, ep) = recv_target_udp(&shared);
    assert_eq!(data, b"post-teardown");
    shared.send_to(b"post-ok", ep).unwrap();
    assert_eq!(
        c2.recv(),
        (
            WireAddr::domain("b0.test", shared_addr.port()),
            b"post-ok".to_vec()
        )
    );
    drop(c2);

    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "S08 shutdown report: {report:?}");
}
