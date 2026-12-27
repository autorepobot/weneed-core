#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "udp-relay",
    feature = "transport-mkcp",
    feature = "transport-anytls",
    feature = "transport-hysteria2",
    feature = "transport-tuic"
))]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding as _};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::{Value, json};
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreStartError, CoreStartFailure, PlatformNetwork, PlatformNetworkCoverage,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_sniff_inb_{name}_{}_{}",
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
    static USED: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let mut held = Vec::new();
    for _ in 0..1024 {
        let tcp = weneed_protocols::test_ports::reserve_v4_tcp().expect("reserve loopback tcp port");
        let port = tcp.local_addr().expect("tcp local_addr").port();
        if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            let mut used = USED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !used.contains(&port) {
                used.push(port);
                drop(used);
                drop(udp);
                drop(tcp);
                return port;
            }
        }
        held.push(tcp);
    }
    panic!("failed to reserve unique shared TCP/UDP loopback port");
}

fn free_v4_udp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_udp_port()
}

struct TcpEchoServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TcpEchoServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                        conns.push(thread::spawn(move || {
                            let mut buf = [0u8; 4096];
                            while let Ok(n) = s.read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                                if s.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                                let _ = s.flush();
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for c in conns {
                let _ = c.join();
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TcpEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let hs = SocksHandshakePolicy::new(Duration::from_secs(4), poll).unwrap();
    let sess = SocksSessionPolicy::new(hs, Duration::from_secs(6), poll).unwrap();
    let listener = SocksListenerPolicy::new(32, 64, poll, Duration::from_secs(4), sess).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(8)).unwrap()
}

fn is_addr_in_use_start_error(error: &CoreStartError) -> bool {
    matches!(
        error.failure(),
        CoreStartFailure::NativeRawSocks {
            kind: std::io::ErrorKind::AddrInUse,
        } | CoreStartFailure::DnsListener {
            kind: std::io::ErrorKind::AddrInUse,
        }
    )
}

fn try_start_core(cfg_json: &str, dir: &Path) -> Result<CoreInstance, CoreStartError> {
    let plan = load_core_config_json_at(cfg_json, dir)
        .unwrap_or_else(|e| panic!("config failed: {e}\n{cfg_json}"));
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .prepare()
        .expect("prepare core instance")
        .start()
}

fn start_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    try_start_core(cfg_json, dir).expect("start core instance")
}

fn start_core_on_fresh_ports<T>(
    dir: &Path,
    mut build: impl FnMut() -> (T, String),
) -> (T, CoreInstance) {
    const MAX_ATTEMPTS: usize = 8;
    for attempt in 0..MAX_ATTEMPTS {
        let (ports, cfg_json) = build();
        match try_start_core(&cfg_json, dir) {
            Ok(core) => return (ports, core),
            Err(err) if attempt + 1 < MAX_ATTEMPTS && is_addr_in_use_start_error(&err) => {}
            Err(err) => panic!("start core failed (attempt {}): {err:?}", attempt + 1),
        }
    }
    unreachable!("loop always returns or panics on last attempt")
}

fn socks5_tcp_echo(socks_port: u16, target_ip: Ipv4Addr, target_port: u16, msg: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut g = [0u8; 2];
    s.read_exact(&mut g)?;
    if g != [0x05, 0x00] {
        return Err(std::io::Error::other(format!("bad socks5 greeting {g:?}")));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&target_ip.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("socks5 reply code 0x{:02x}", rep[1]),
        ));
    }
    s.write_all(msg)?;
    s.flush()?;
    let mut out = vec![0u8; msg.len()];
    s.read_exact(&mut out)?;
    Ok(out)
}

fn socks5_tcp_echo_retry(socks_port: u16, target_ip: Ipv4Addr, target_port: u16, msg: &[u8]) -> Vec<u8> {
    let mut last_err = None;
    for _ in 0..25 {
        match socks5_tcp_echo(socks_port, target_ip, target_port, msg) {
            Ok(out) => return out,
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(120));
            }
        }
    }
    panic!("socks5_tcp_echo_retry failed: {last_err:?}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying direct UDP inbound detour to VLESS and Trojan mKCP carriers"
)]
fn inbound_detour_udp_supports_vless_and_trojan_mkcp_carriers() {
    let dir = TempDirGuard::new("detour_udp_mkcp");
    let echo = TcpEchoServer::start();
    let ((vless_udp_entry, trojan_udp_entry), server) = start_core_on_fresh_ports(&dir.0, || {
        let vless_udp_entry = free_v4_udp_port();
        let trojan_udp_entry = free_v4_udp_port();
        let server_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "udp-to-vless",
                    "protocol": "direct",
                    "listen": {"address": "127.0.0.1", "port": vless_udp_entry, "networks": ["udp"]},
                    "settings": {"overrideAddress": "127.0.0.1", "overridePort": 443},
                    "detour": "vless-mkcp-in"
                },
                {
                    "tag": "vless-mkcp-in",
                    "protocol": "vless",
                    "settings": {"users": [{"uuid": TEST_UUID, "name": "detour-vless"}]},
                    "transport": {"type": "mkcp", "settings": {"seed": "vless-detour-seed"}}
                },
                {
                    "tag": "udp-to-trojan",
                    "protocol": "direct",
                    "listen": {"address": "127.0.0.1", "port": trojan_udp_entry, "networks": ["udp"]},
                    "settings": {"overrideAddress": "127.0.0.1", "overridePort": 443},
                    "detour": "trojan-mkcp-in"
                },
                {
                    "tag": "trojan-mkcp-in",
                    "protocol": "trojan",
                    "settings": {"users": [{"password": "detour-trojan-pw", "name": "detour-trojan"}]},
                    "transport": {"type": "mkcp", "settings": {"seed": "trojan-detour-seed"}}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "rules": [
                    {
                        "when": {"all": [{"inbound": ["vless-mkcp-in"]}, {"inboundUser": ["detour-vless"]}]},
                        "action": {"type": "route", "outbound": "direct"}
                    },
                    {
                        "when": {"all": [{"inbound": ["trojan-mkcp-in"]}, {"inboundUser": ["detour-trojan"]}]},
                        "action": {"type": "route", "outbound": "direct"}
                    },
                    {
                        "when": {"network": ["tcp", "udp"]},
                        "action": {"type": "reject"}
                    }
                ],
                "final": "direct"
            }
        });
        ((vless_udp_entry, trojan_udp_entry), server_cfg.to_string())
    });

    let ((cli_socks_vless, cli_socks_trojan), client) = start_core_on_fresh_ports(&dir.0, || {
        let cli_socks_vless = free_v4_port();
        let cli_socks_trojan = free_v4_port();
        let client_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "s-vless",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": cli_socks_vless},
                    "settings": {"versions": ["5"], "udpRelay": false}
                },
                {
                    "tag": "s-trojan",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": cli_socks_trojan},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }
            ],
            "outbound": [
                {
                    "tag": "out-vless",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": vless_udp_entry},
                    "settings": {"uuid": TEST_UUID},
                    "transport": {"type": "mkcp", "settings": {"seed": "vless-detour-seed"}}
                },
                {
                    "tag": "out-trojan",
                    "protocol": "trojan",
                    "server": {"address": "127.0.0.1", "port": trojan_udp_entry},
                    "settings": {"password": "detour-trojan-pw"},
                    "security": {"type": "none"},
                    "transport": {"type": "mkcp", "settings": {"seed": "trojan-detour-seed"}}
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["s-vless"]}, "action": {"type": "route", "outbound": "out-vless"}},
                    {"when": {"inbound": ["s-trojan"]}, "action": {"type": "route", "outbound": "out-trojan"}}
                ],
                "final": "out-vless"
            }
        });
        ((cli_socks_vless, cli_socks_trojan), client_cfg.to_string())
    });

    assert_eq!(
        socks5_tcp_echo_retry(cli_socks_vless, Ipv4Addr::LOCALHOST, echo.port, b"detour-udp-vless-mkcp"),
        b"detour-udp-vless-mkcp"
    );
    assert_eq!(
        socks5_tcp_echo_retry(cli_socks_trojan, Ipv4Addr::LOCALHOST, echo.port, b"detour-udp-trojan-mkcp"),
        b"detour-udp-trojan-mkcp"
    );

    assert!(client.shutdown().unwrap().is_clean());
    assert!(server.shutdown().unwrap().is_clean());

    // Negative: UDP-only detour source targeting a TCP-only VLESS inbound must be rejected.
    let bad_detour_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "udp-to-tcp-vless",
                "protocol": "direct",
                "listen": {"address": "127.0.0.1", "port": free_v4_udp_port(), "networks": ["udp"]},
                "settings": {"overrideAddress": "127.0.0.1", "overridePort": 443},
                "detour": "vless-tcp-only"
            },
            {
                "tag": "vless-tcp-only",
                "protocol": "vless",
                "settings": {"users": [{"uuid": TEST_UUID, "name": "tcp-only"}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(
        load_core_config_json_at(&bad_detour_cfg.to_string(), &dir.0).is_err(),
        "UDP detour targeting TCP-only VLESS inbound must fail validation"
    );
}

#[test]
fn vless_reverse_bridge_preserves_mux_cool_source_and_local_addresses() {
    let dir = TempDirGuard::new("vless_rev_src_local");
    let echo = TcpEchoServer::start();
    let rev_uuid = "6dec0654-6382-4dfd-a88c-99a21af56925";

    let ((rev_vless_port, portal_socks_allowed, portal_socks_rejected), portal) =
        start_core_on_fresh_ports(&dir.0, || {
            let rev_vless_port = free_v4_port();
            let portal_socks_allowed = free_v4_port();
            let portal_socks_rejected = free_v4_port();
            let cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [
                    {
                        "tag": "portal-vless",
                        "protocol": "vless",
                        "listen": {"address": "127.0.0.1", "port": rev_vless_port},
                        "settings": {"udpRelay": true, "users": [{"uuid": rev_uuid, "name": "rev"}]}
                    },
                    {
                        "tag": "portal-socks-ok",
                        "protocol": "socks",
                        "listen": {"address": "127.0.0.1", "port": portal_socks_allowed},
                        "settings": {"versions": ["5"], "udpRelay": false}
                    },
                    {
                        "tag": "portal-socks-deny",
                        "protocol": "socks",
                        "listen": {"address": "127.0.0.1", "port": portal_socks_rejected},
                        "settings": {"versions": ["5"], "udpRelay": false}
                    }
                ],
                "outbound": [{
                    "tag": "rev-out",
                    "protocol": "vlessReverse",
                    "settings": {"inbound": "portal-vless", "users": [rev_uuid], "maxWorkers": 4, "maxDrainingWorkers": 2, "drainTimeoutSecs": 2}
                }],
                "route": {"final": "rev-out"}
            });
            ((rev_vless_port, portal_socks_allowed, portal_socks_rejected), cfg.to_string())
        });

    // Bridge routes to direct ONLY when preserved Mux.Cool Source IP is 127.0.0.1/32 AND
    // preserved Local port matches `portal_socks_allowed`; traffic from `portal_socks_rejected`
    // must miss this rule and hit `final: "reject"`.
    let bridge = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "rev-in",
                "protocol": "vlessReverse",
                "settings": {
                    "outbound": "to-portal",
                    "minWorkers": 1,
                    "maxWorkers": 2,
                    "maxDrainingWorkers": 1,
                    "drainTimeoutSecs": 1,
                    "reconnectIntervalSecs": 1
                }
            }],
            "outbound": [
                {
                    "tag": "to-portal",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": rev_vless_port},
                    "settings": {"uuid": rev_uuid}
                },
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [
                    {
                        "when": {
                            "all": [
                                {"inbound": ["rev-in"]},
                                {"srcIp": ["127.0.0.1/32"]},
                                {"localIp": ["127.0.0.1/32"]},
                                {"localPort": [portal_socks_allowed]}
                            ]
                        },
                        "action": {"type": "route", "outbound": "direct"}
                    },
                    {
                        "when": {"network": ["tcp", "udp"]},
                        "action": {"type": "reject"}
                    }
                ],
                "final": "direct"
            }
        })
        .to_string(),
        &dir.0,
    );

    // Positive: portal_socks_allowed preserves both Source (127.0.0.1) and Local (127.0.0.1:portal_socks_allowed).
    assert_eq!(
        socks5_tcp_echo_retry(portal_socks_allowed, Ipv4Addr::LOCALHOST, echo.port, b"rev-src-local-ok"),
        b"rev-src-local-ok"
    );

    // Negative: portal_socks_rejected carries Local port = portal_socks_rejected != portal_socks_allowed -> rejected on Bridge!
    let denied = socks5_tcp_echo(portal_socks_rejected, Ipv4Addr::LOCALHOST, echo.port, b"rev-should-reject");
    assert!(
        denied.is_err(),
        "traffic from non-matching portal localPort must be rejected by Bridge rule, got: {denied:?}"
    );

    let _ = SocketAddr::from((Ipv4Addr::LOCALHOST, portal_socks_allowed));
    assert!(bridge.shutdown().unwrap().is_clean());
    assert!(portal.shutdown().unwrap().is_clean());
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
    ca_path: String,
    srv_cert_pem: String,
    srv_key_pem: String,
}

impl LoopbackPki {
    fn build(dir: &TempDirGuard, sans: &[&str]) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_pem = encode_pem("CERTIFICATE", issuer.der().as_ref());
        let ca_file = dir.0.join("ca.pem");
        std::fs::write(&ca_file, &ca_pem).unwrap();

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
        Self {
            ca_path: ca_file.to_string_lossy().into_owned(),
            srv_cert_pem: encode_pem("CERTIFICATE", leaf.der().as_ref()),
            srv_key_pem: encode_pem("PRIVATE KEY", &srv_key.serialize_der()),
        }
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

    fn client_security_json(&self, server_name: &str) -> Value {
        json!({
            "type": "tls",
            "settings": {
                "serverName": server_name,
                "trust": {
                    "caCertFiles": [self.ca_path]
                }
            }
        })
    }
}

fn build_dns_a_query(txid: u16, domain: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn skip_dns_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return (pos + 2 <= msg.len()).then_some(pos + 2);
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        if pos > msg.len() {
            return None;
        }
    }
}

fn parse_dns_a_reply(msg: &[u8], expected_txid: u16) -> Option<Ipv4Addr> {
    if msg.len() < 12 || u16::from_be_bytes([msg[0], msg[1]]) != expected_txid {
        return None;
    }
    if (msg[2] & 0x80) == 0 || (msg[3] & 0x0f) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    if ancount == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(msg, pos)?;
        pos = pos.checked_add(4)?;
        if pos > msg.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        pos = skip_dns_name(msg, pos)?;
        if pos + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]));
        pos += 10;
        if pos + rdlen > msg.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                msg[pos],
                msg[pos + 1],
                msg[pos + 2],
                msg[pos + 3],
            ));
        }
        pos += rdlen;
    }
    None
}

fn socks5_connect(socks_port: u16, target_ip: Ipv4Addr, target_port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut g = [0u8; 2];
    s.read_exact(&mut g)?;
    if g != [0x05, 0x00] {
        return Err(std::io::Error::other(format!("bad socks5 greeting {g:?}")));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&target_ip.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("socks5 reply code 0x{:02x}", rep[1]),
        ));
    }
    Ok(s)
}

fn socks5_tcp_dns_query(
    socks_port: u16,
    target_ip: Ipv4Addr,
    target_port: u16,
    txid: u16,
    domain: &str,
) -> std::io::Result<Ipv4Addr> {
    let mut s = socks5_connect(socks_port, target_ip, target_port)?;
    let q = build_dns_a_query(txid, domain);
    let mut framed = Vec::with_capacity(2 + q.len());
    framed.extend_from_slice(&u16::try_from(q.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&q);
    s.write_all(&framed)?;
    s.flush()?;
    let mut rlen = [0u8; 2];
    s.read_exact(&mut rlen)?;
    let mut resp = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
    s.read_exact(&mut resp)?;
    parse_dns_a_reply(&resp, txid)
        .ok_or_else(|| std::io::Error::other("invalid DNS A reply"))
}

fn socks5_tcp_dns_query_retry(
    socks_port: u16,
    target_ip: Ipv4Addr,
    target_port: u16,
    txid: u16,
    domain: &str,
) -> Ipv4Addr {
    let mut last_err = None;
    for _ in 0..20 {
        match socks5_tcp_dns_query(socks_port, target_ip, target_port, txid, domain) {
            Ok(ip) => return ip,
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    panic!("socks5_tcp_dns_query_retry failed: {last_err:?}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E matrix verifying TCP sniff and hijackDns across all 9 proxy and multiplex inbounds"
)]
fn proxy_and_mux_inbounds_tcp_sniff_and_hijack_dns_e2e() {
    let dir = TempDirGuard::new("proxy_mux_tcp_sniff_hijack");
    let pki = LoopbackPki::build(&dir, &["sniff-e2e.local.test", "127.0.0.1"]);
    let echo = TcpEchoServer::start();

    let (
        (
            p_vless,
            vmess_inbound_port,
            p_trojan,
            p_ss,
            p_anytls,
            p_hy2,
            p_tuic,
            p_sing_mux,
            p_mux_cool,
        ),
        server,
    ) = start_core_on_fresh_ports(&dir.0, || {
        let p_vless = free_v4_port();
        let vmess_inbound_port = free_v4_port();
        let p_trojan = free_v4_port();
        let p_ss = free_v4_port();
        let p_anytls = free_v4_port();
        let p_hy2 = free_v4_udp_port();
        let p_tuic = free_v4_udp_port();
        let p_sing_mux = free_v4_port();
        let p_mux_cool = free_v4_port();
        let server_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [
                    {
                        "tag": "hosts-fallback",
                        "type": "hosts",
                        "settings": {
                            "entries": {
                                "hijack.test": ["203.0.113.99"]
                            }
                        }
                    }
                ],
                "rules": [
                    {
                        "when": {"all": [{"inbound": ["in-vless"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.11"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-vmess"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.12"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-trojan"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.13"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-ss"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.14"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-anytls"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.15"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-hy2"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.16"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-tuic"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.17"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-sing-mux"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.18"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-mux-cool"]}, {"domain": ["hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["hijack.test. 60 IN A 203.0.113.19"]}
                    },
                    {
                        "when": {"all": [{"inbound": ["in-vless"]}, {"domain": ["static53.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["static53.test. 60 IN A 203.0.113.53"]}
                    }
                ],
                "final": "hosts-fallback"
            },
            "inbound": [
                {
                    "tag": "in-vless",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": p_vless},
                    "settings": {"users": [{"uuid": TEST_UUID, "name": "u-vless"}]}
                },
                {
                    "tag": "in-vmess",
                    "protocol": "vmess",
                    "listen": {"address": "127.0.0.1", "port": vmess_inbound_port},
                    "settings": {"users": [{"uuid": TEST_UUID, "name": "u-vmess"}]}
                },
                {
                    "tag": "in-trojan",
                    "protocol": "trojan",
                    "listen": {"address": "127.0.0.1", "port": p_trojan},
                    "settings": {"users": [{"password": "trj-sniff-pw", "name": "u-trojan"}]}
                },
                {
                    "tag": "in-ss",
                    "protocol": "shadowsocks",
                    "listen": {"address": "127.0.0.1", "port": p_ss},
                    "settings": {"method": "aes-128-gcm", "password": "ss-sniff-pw"}
                },
                {
                    "tag": "in-anytls",
                    "protocol": "anytls",
                    "listen": {"address": "127.0.0.1", "port": p_anytls},
                    "security": pki.server_security_json(),
                    "settings": {"users": [{"password": "any-sniff-pw", "name": "u-anytls"}]}
                },
                {
                    "tag": "in-hy2",
                    "protocol": "hysteria2",
                    "listen": {"address": "127.0.0.1", "port": p_hy2},
                    "security": pki.server_security_json(),
                    "settings": {"users": [{"password": "hy2-sniff-pw", "name": "u-hy2"}]}
                },
                {
                    "tag": "in-tuic",
                    "protocol": "tuic",
                    "listen": {"address": "127.0.0.1", "port": p_tuic},
                    "security": pki.server_security_json(),
                    "settings": {"users": [{"uuid": TEST_UUID, "password": "tuic-sniff-pw", "name": "u-tuic"}]}
                },
                {
                    "tag": "in-sing-mux",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": p_sing_mux},
                    "multiplex": {"enabled": true},
                    "settings": {"users": [{"uuid": TEST_UUID, "name": "u-smux"}]}
                },
                {
                    "tag": "in-mux-cool",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": p_mux_cool},
                    "multiplex": {"enabled": true},
                    "settings": {"users": [{"uuid": TEST_UUID, "name": "u-mcool"}]}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "rules": [
                    {
                        "when": {"dstPort": [53]},
                        "action": {"type": "hijackDns"}
                    },
                    {
                        "when": {"network": ["tcp"]},
                        "action": {"type": "sniff", "overrideDest": false, "timeoutMs": 1000}
                    },
                    {
                        "when": {"protocol": ["dns"]},
                        "action": {"type": "hijackDns"}
                    },
                    {
                        "when": {"all": [{"protocol": ["http"]}, {"domain": ["sniff-allow.example"]}]},
                        "action": {"type": "route", "outbound": "direct"}
                    },
                    {
                        "when": {"network": ["tcp"]},
                        "action": {"type": "reject"}
                    }
                ],
                "final": "direct"
            }
        });
        (
            (
                p_vless,
                vmess_inbound_port,
                p_trojan,
                p_ss,
                p_anytls,
                p_hy2,
                p_tuic,
                p_sing_mux,
                p_mux_cool,
            ),
            server_cfg.to_string(),
        )
    });

    let (
        (
            s_vless,
            vmess_socks_port,
            s_trojan,
            s_ss,
            s_anytls,
            s_hy2,
            s_tuic,
            s_sing_mux,
            s_mux_cool,
        ),
        client,
    ) = start_core_on_fresh_ports(&dir.0, || {
        let s_vless = free_v4_port();
        let vmess_socks_port = free_v4_port();
        let s_trojan = free_v4_port();
        let s_ss = free_v4_port();
        let s_anytls = free_v4_port();
        let s_hy2 = free_v4_port();
        let s_tuic = free_v4_port();
        let s_sing_mux = free_v4_port();
        let s_mux_cool = free_v4_port();
        let client_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "s-vless", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_vless}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-vmess", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": vmess_socks_port}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-trojan", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_trojan}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-ss", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_ss}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-anytls", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_anytls}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-hy2", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_hy2}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-tuic", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_tuic}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-sing-mux", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_sing_mux}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "s-mux-cool", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_mux_cool}, "settings": {"versions": ["5"], "udpRelay": false}}
            ],
            "outbound": [
                {"tag": "o-vless", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_vless}, "settings": {"uuid": TEST_UUID}},
                {"tag": "o-vmess", "protocol": "vmess", "server": {"address": "127.0.0.1", "port": vmess_inbound_port}, "settings": {"uuid": TEST_UUID}},
                {"tag": "o-trojan", "protocol": "trojan", "server": {"address": "127.0.0.1", "port": p_trojan}, "security": {"type": "none"}, "settings": {"password": "trj-sniff-pw"}},
                {"tag": "o-ss", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": p_ss}, "settings": {"method": "aes-128-gcm", "password": "ss-sniff-pw"}},
                {"tag": "o-anytls", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": p_anytls}, "security": pki.client_security_json("sniff-e2e.local.test"), "settings": {"password": "any-sniff-pw"}},
                {"tag": "o-hy2", "protocol": "hysteria2", "server": {"address": "127.0.0.1", "port": p_hy2}, "security": pki.client_security_json("sniff-e2e.local.test"), "settings": {"password": "hy2-sniff-pw"}},
                {"tag": "o-tuic", "protocol": "tuic", "server": {"address": "127.0.0.1", "port": p_tuic}, "security": pki.client_security_json("sniff-e2e.local.test"), "settings": {"uuid": TEST_UUID, "password": "tuic-sniff-pw"}},
                {"tag": "o-sing-mux", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_sing_mux}, "multiplex": {"enabled": true, "protocol": "smux"}, "settings": {"uuid": TEST_UUID}},
                {"tag": "o-mux-cool", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_mux_cool}, "multiplex": {"enabled": true, "protocol": "muxCool"}, "settings": {"uuid": TEST_UUID}}
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["s-vless"]}, "action": {"type": "route", "outbound": "o-vless"}},
                    {"when": {"inbound": ["s-vmess"]}, "action": {"type": "route", "outbound": "o-vmess"}},
                    {"when": {"inbound": ["s-trojan"]}, "action": {"type": "route", "outbound": "o-trojan"}},
                    {"when": {"inbound": ["s-ss"]}, "action": {"type": "route", "outbound": "o-ss"}},
                    {"when": {"inbound": ["s-anytls"]}, "action": {"type": "route", "outbound": "o-anytls"}},
                    {"when": {"inbound": ["s-hy2"]}, "action": {"type": "route", "outbound": "o-hy2"}},
                    {"when": {"inbound": ["s-tuic"]}, "action": {"type": "route", "outbound": "o-tuic"}},
                    {"when": {"inbound": ["s-sing-mux"]}, "action": {"type": "route", "outbound": "o-sing-mux"}},
                    {"when": {"inbound": ["s-mux-cool"]}, "action": {"type": "route", "outbound": "o-mux-cool"}}
                ],
                "final": "o-vless"
            }
        });
        (
            (
                s_vless,
                vmess_socks_port,
                s_trojan,
                s_ss,
                s_anytls,
                s_hy2,
                s_tuic,
                s_sing_mux,
                s_mux_cool,
            ),
            client_cfg.to_string(),
        )
    });

    let cases: [(&str, u16, Ipv4Addr); 9] = [
        ("vless", s_vless, Ipv4Addr::new(203, 0, 113, 11)),
        ("vmess", vmess_socks_port, Ipv4Addr::new(203, 0, 113, 12)),
        ("trojan", s_trojan, Ipv4Addr::new(203, 0, 113, 13)),
        ("shadowsocks", s_ss, Ipv4Addr::new(203, 0, 113, 14)),
        ("anytls", s_anytls, Ipv4Addr::new(203, 0, 113, 15)),
        ("hysteria2", s_hy2, Ipv4Addr::new(203, 0, 113, 16)),
        ("tuic", s_tuic, Ipv4Addr::new(203, 0, 113, 17)),
        ("sing-mux", s_sing_mux, Ipv4Addr::new(203, 0, 113, 18)),
        ("mux-cool", s_mux_cool, Ipv4Addr::new(203, 0, 113, 19)),
    ];

    let http_allow = b"GET /ok HTTP/1.1\r\nHost: sniff-allow.example\r\n\r\n";
    let http_deny = b"GET /no HTTP/1.1\r\nHost: sniff-deny.example\r\n\r\n";

    for (idx, (label, socks_port, expected_dns_ip)) in cases.iter().enumerate() {
        // 1. Positive TCP sniff + lossless replay to echo server (literal IP, no domain in request)
        let echoed = socks5_tcp_echo_retry(*socks_port, Ipv4Addr::LOCALHOST, echo.port, http_allow);
        assert_eq!(
            echoed.as_slice(),
            http_allow.as_slice(),
            "{label}: sniffed HTTP bytes must replay losslessly"
        );

        // 2. Negative TCP sniff reject: non-matching HTTP Host must be rejected (no echo)
        let denied = socks5_tcp_echo(*socks_port, Ipv4Addr::LOCALHOST, echo.port, http_deny);
        assert!(
            denied.is_err(),
            "{label}: non-matching sniffed HTTP host must be rejected, got {denied:?}"
        );

        // 3. Positive TCP hijackDns via sniff protocol=["dns"] on non-53 port 5353 + DnsHijackContext
        let got_dns = socks5_tcp_dns_query_retry(
            *socks_port,
            Ipv4Addr::new(198, 18, 0, 53),
            5353,
            0x6100 + u16::try_from(idx).unwrap(),
            "hijack.test",
        );
        assert_eq!(
            got_dns, *expected_dns_ip,
            "{label}: TCP sniff hijackDns must pass full DnsHijackContext (inboundUser + protocol=dns)"
        );
    }

    // 4. Positive static port-53 precheck TCP hijackDns carrying inboundUser
    let got_static_53 = socks5_tcp_dns_query_retry(
        s_vless,
        Ipv4Addr::new(198, 18, 0, 53),
        53,
        0x6253,
        "static53.test",
    );
    assert_eq!(
        got_static_53,
        Ipv4Addr::new(203, 0, 113, 53),
        "static port-53 precheck TCP hijackDns must preserve inboundUser"
    );

    assert!(client.shutdown().unwrap().is_clean());
    assert!(server.shutdown().unwrap().is_clean());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying VLESS reverse bridge TCP sniff and hijackDns"
)]
fn vless_reverse_bridge_tcp_sniff_and_hijack_dns_e2e() {
    let dir = TempDirGuard::new("vless_rev_tcp_sniff_hijack");
    let echo = TcpEchoServer::start();
    let rev_uuid = "6dec0654-6382-4dfd-a88c-99a21af56925";

    let ((rev_vless_port, portal_socks), portal) = start_core_on_fresh_ports(&dir.0, || {
        let rev_vless_port = free_v4_port();
        let portal_socks = free_v4_port();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "portal-vless",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": rev_vless_port},
                    "settings": {"udpRelay": true, "users": [{"uuid": rev_uuid, "name": "rev"}]}
                },
                {
                    "tag": "portal-socks",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": portal_socks},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }
            ],
            "outbound": [{
                "tag": "rev-out",
                "protocol": "vlessReverse",
                "settings": {"inbound": "portal-vless", "users": [rev_uuid], "maxWorkers": 4, "maxDrainingWorkers": 2, "drainTimeoutSecs": 2}
            }],
            "route": {"final": "rev-out"}
        });
        ((rev_vless_port, portal_socks), cfg.to_string())
    });

    let bridge = start_core(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{
                    "tag": "hosts-fallback",
                    "type": "hosts",
                    "settings": {"entries": {"rev-hijack.test": ["203.0.113.99"]}}
                }],
                "rules": [{
                    "when": {"all": [{"inbound": ["rev-in"]}, {"domain": ["rev-hijack.test"]}]},
                    "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["rev-hijack.test. 60 IN A 203.0.113.20"]}
                }],
                "final": "hosts-fallback"
            },
            "inbound": [{
                "tag": "rev-in",
                "protocol": "vlessReverse",
                "settings": {
                    "outbound": "to-portal",
                    "minWorkers": 1,
                    "maxWorkers": 2,
                    "maxDrainingWorkers": 1,
                    "drainTimeoutSecs": 1,
                    "reconnectIntervalSecs": 1
                }
            }],
            "outbound": [
                {
                    "tag": "to-portal",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": rev_vless_port},
                    "settings": {"uuid": rev_uuid}
                },
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [
                    {
                        "when": {"network": ["tcp"]},
                        "action": {"type": "sniff", "overrideDest": false, "timeoutMs": 1000}
                    },
                    {
                        "when": {"protocol": ["dns"]},
                        "action": {"type": "hijackDns"}
                    },
                    {
                        "when": {"all": [{"protocol": ["http"]}, {"domain": ["rev-allow.example"]}]},
                        "action": {"type": "route", "outbound": "direct"}
                    },
                    {
                        "when": {"network": ["tcp"]},
                        "action": {"type": "reject"}
                    }
                ],
                "final": "direct"
            }
        })
        .to_string(),
        &dir.0,
    );

    let http_allow = b"GET /rev HTTP/1.1\r\nHost: rev-allow.example\r\n\r\n";
    let http_deny = b"GET /rev HTTP/1.1\r\nHost: rev-deny.example\r\n\r\n";

    assert_eq!(
        socks5_tcp_echo_retry(portal_socks, Ipv4Addr::LOCALHOST, echo.port, http_allow),
        http_allow
    );
    assert!(
        socks5_tcp_echo(portal_socks, Ipv4Addr::LOCALHOST, echo.port, http_deny).is_err(),
        "non-matching sniffed HTTP host over vlessReverse must be rejected"
    );
    assert_eq!(
        socks5_tcp_dns_query_retry(
            portal_socks,
            Ipv4Addr::new(198, 18, 0, 53),
            5353,
            0x6301,
            "rev-hijack.test",
        ),
        Ipv4Addr::new(203, 0, 113, 20),
        "vlessReverse Bridge TCP sniff hijackDns must answer with predefined record"
    );

    assert!(bridge.shutdown().unwrap().is_clean());
    assert!(portal.shutdown().unwrap().is_clean());
}

use weneed_platform_net::test_support::UdpEchoServer;

fn socks5_udp_associate(socks_port: u16) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut ctrl = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    ctrl.set_read_timeout(Some(Duration::from_secs(5)))?;
    ctrl.set_write_timeout(Some(Duration::from_secs(5)))?;
    ctrl.write_all(&[0x05, 0x01, 0x00])?;
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g)?;
    if g != [0x05, 0x00] {
        return Err(std::io::Error::other("bad socks5 greeting"));
    }
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep)?;
    if rep[1] != 0x00 || rep[3] != 0x01 {
        return Err(std::io::Error::other(format!("bad udp associate reply {rep:?}")));
    }
    let ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
    let port = u16::from_be_bytes([rep[8], rep[9]]);
    Ok((ctrl, SocketAddr::from((ip, port))))
}

fn encode_socks5_udp_v4(dst_ip: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(&[0, 0, 0, 0x01]);
    out.extend_from_slice(&dst_ip.octets());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_socks5_udp_v4(pkt: &[u8]) -> std::io::Result<(SocketAddr, Vec<u8>)> {
    if pkt.len() < 10 || pkt[3] != 0x01 {
        return Err(std::io::Error::other("malformed socks5 udp reply"));
    }
    let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let port = u16::from_be_bytes([pkt[8], pkt[9]]);
    Ok((SocketAddr::from((ip, port)), pkt[10..].to_vec()))
}

fn socks5_udp_exchange_retry(
    socks_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut last_err = None;
    for _ in 0..15 {
        let attempt = (|| -> std::io::Result<Vec<u8>> {
            let (_ctrl, relay) = socks5_udp_associate(socks_port)?;
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            udp.set_read_timeout(Some(Duration::from_millis(800)))?;
            let frame = encode_socks5_udp_v4(dst_ip, dst_port, payload);
            udp.send_to(&frame, relay)?;
            let mut buf = [0u8; 4096];
            let (n, _) = udp.recv_from(&mut buf)?;
            let (_src, body) = decode_socks5_udp_v4(&buf[..n])?;
            Ok(body)
        })();
        match attempt {
            Ok(body) => return body,
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(80));
            }
        }
    }
    panic!("socks5_udp_exchange_retry({socks_port} -> {dst_ip}:{dst_port}) failed: {last_err:?}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E matrix verifying UDP port-53 and sniff hijackDns across all 9 proxy and multiplex inbounds"
)]
fn proxy_and_mux_inbounds_udp_hijack_dns_e2e() {
    let dir = TempDirGuard::new("proxy_mux_udp_hijack");
    let pki = LoopbackPki::build(&dir, &["sniff-udp-e2e.local.test", "127.0.0.1"]);
    let udp_echo = UdpEchoServer::start();

    let (
        (
            p_vless,
            vmess_inbound_port,
            p_trojan,
            p_ss,
            p_anytls,
            p_hy2,
            p_tuic,
            p_sing_mux,
            p_mux_cool,
        ),
        server,
    ) = start_core_on_fresh_ports(&dir.0, || {
        let p_vless = free_v4_port();
        let vmess_inbound_port = free_v4_port();
        let p_trojan = free_v4_port();
        let p_ss = free_v4_port();
        let p_anytls = free_v4_port();
        let p_hy2 = free_v4_udp_port();
        let p_tuic = free_v4_udp_port();
        let p_sing_mux = free_v4_port();
        let p_mux_cool = free_v4_port();
        let server_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{
                    "tag": "hosts-fallback",
                    "type": "hosts",
                    "settings": {"entries": {"udp-hijack.test": ["203.0.113.99"]}}
                }],
                "rules": [
                    {"when": {"all": [{"inbound": ["in-vless"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.31"]}},
                    {"when": {"all": [{"inbound": ["in-vmess"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.32"]}},
                    {"when": {"all": [{"inbound": ["in-trojan"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.33"]}},
                    {"when": {"all": [{"inbound": ["in-ss"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.34"]}},
                    {"when": {"all": [{"inbound": ["in-anytls"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.35"]}},
                    {"when": {"all": [{"inbound": ["in-hy2"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.36"]}},
                    {"when": {"all": [{"inbound": ["in-tuic"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.37"]}},
                    {"when": {"all": [{"inbound": ["in-sing-mux"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.38"]}},
                    {"when": {"all": [{"inbound": ["in-mux-cool"]}, {"domain": ["udp-hijack.test"]}]}, "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["udp-hijack.test. 60 IN A 203.0.113.39"]}}
                ],
                "final": "hosts-fallback"
            },
            "inbound": [
                {"tag": "in-vless", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": p_vless}, "settings": {"udpRelay": true, "users": [{"uuid": TEST_UUID, "name": "u-vless"}], "udpNat": {}}},
                {"tag": "in-vmess", "protocol": "vmess", "listen": {"address": "127.0.0.1", "port": vmess_inbound_port}, "settings": {"udpRelay": true, "users": [{"uuid": TEST_UUID, "name": "u-vmess"}], "udpNat": {}}},
                {"tag": "in-trojan", "protocol": "trojan", "listen": {"address": "127.0.0.1", "port": p_trojan}, "settings": {"udpRelay": true, "users": [{"password": "trj-udp-pw", "name": "u-trojan"}], "udpNat": {}}},
                {"tag": "in-ss", "protocol": "shadowsocks", "listen": {"address": "127.0.0.1", "port": p_ss}, "settings": {"method": "aes-128-gcm", "password": "ss-udp-pw", "udpRelay": true, "udpNat": {}}},
                {"tag": "in-anytls", "protocol": "anytls", "listen": {"address": "127.0.0.1", "port": p_anytls}, "security": pki.server_security_json(), "settings": {"udpRelay": true, "users": [{"password": "any-udp-pw", "name": "u-anytls"}], "udpNat": {}}},
                {"tag": "in-hy2", "protocol": "hysteria2", "listen": {"address": "127.0.0.1", "port": p_hy2}, "security": pki.server_security_json(), "settings": {"udpRelay": true, "users": [{"password": "hy2-udp-pw", "name": "u-hy2"}], "udpNat": {}}},
                {"tag": "in-tuic", "protocol": "tuic", "listen": {"address": "127.0.0.1", "port": p_tuic}, "security": pki.server_security_json(), "settings": {"udpRelay": true, "users": [{"uuid": TEST_UUID, "password": "tuic-udp-pw", "name": "u-tuic"}], "udpNat": {}}},
                {"tag": "in-sing-mux", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": p_sing_mux}, "multiplex": {"enabled": true}, "settings": {"udpRelay": true, "users": [{"uuid": TEST_UUID, "name": "u-smux"}], "udpNat": {}}},
                {"tag": "in-mux-cool", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": p_mux_cool}, "multiplex": {"enabled": true}, "settings": {"udpRelay": true, "users": [{"uuid": TEST_UUID, "name": "u-mcool"}], "udpNat": {}}}
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "rules": [
                    {"when": {"dstPort": [53]}, "action": {"type": "hijackDns"}},
                    {"when": {"network": ["udp"]}, "action": {"type": "sniff", "overrideDest": false, "timeoutMs": 1000}},
                    {"when": {"protocol": ["dns"]}, "action": {"type": "hijackDns"}}
                ],
                "final": "direct"
            }
        });
        (
            (
                p_vless,
                vmess_inbound_port,
                p_trojan,
                p_ss,
                p_anytls,
                p_hy2,
                p_tuic,
                p_sing_mux,
                p_mux_cool,
            ),
            server_cfg.to_string(),
        )
    });

    let (
        (
            s_vless,
            vmess_socks_port,
            s_trojan,
            s_ss,
            s_anytls,
            s_hy2,
            s_tuic,
            s_sing_mux,
            s_mux_cool,
        ),
        client,
    ) = start_core_on_fresh_ports(&dir.0, || {
        let s_vless = free_v4_port();
        let vmess_socks_port = free_v4_port();
        let s_trojan = free_v4_port();
        let s_ss = free_v4_port();
        let s_anytls = free_v4_port();
        let s_hy2 = free_v4_port();
        let s_tuic = free_v4_port();
        let s_sing_mux = free_v4_port();
        let s_mux_cool = free_v4_port();
        let client_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "s-vless", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_vless}, "settings": {"versions": ["5"], "udpRelay": true}},
                {"tag": "s-vmess", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": vmess_socks_port}, "settings": {"versions": ["5"], "udpRelay": true}},
                {"tag": "s-trojan", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_trojan}, "settings": {"versions": ["5"], "udpRelay": true}},
                {"tag": "s-ss", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_ss}, "settings": {"versions": ["5"], "udpRelay": true}},
                {"tag": "s-anytls", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_anytls}, "settings": {"versions": ["5"], "udpRelay": true}},
                {"tag": "s-hy2", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_hy2}, "settings": {"versions": ["5"], "udpRelay": true}},
                {"tag": "s-tuic", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_tuic}, "settings": {"versions": ["5"], "udpRelay": true}},
                {"tag": "s-sing-mux", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_sing_mux}, "settings": {"versions": ["5"], "udpRelay": true}},
                {"tag": "s-mux-cool", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_mux_cool}, "settings": {"versions": ["5"], "udpRelay": true}}
            ],
            "outbound": [
                {"tag": "o-vless", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_vless}, "settings": {"uuid": TEST_UUID, "udpEncoding": "packetAddr"}},
                {"tag": "o-vmess", "protocol": "vmess", "server": {"address": "127.0.0.1", "port": vmess_inbound_port}, "settings": {"uuid": TEST_UUID, "udpEncoding": "packetAddr"}},
                {"tag": "o-trojan", "protocol": "trojan", "server": {"address": "127.0.0.1", "port": p_trojan}, "security": {"type": "none"}, "settings": {"password": "trj-udp-pw"}},
                {"tag": "o-ss", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": p_ss}, "settings": {"method": "aes-128-gcm", "password": "ss-udp-pw"}},
                {"tag": "o-anytls", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": p_anytls}, "security": pki.client_security_json("sniff-udp-e2e.local.test"), "settings": {"password": "any-udp-pw", "udpRelay": true, "udpEncoding": "sing-UoTv2"}},
                {"tag": "o-hy2", "protocol": "hysteria2", "server": {"address": "127.0.0.1", "port": p_hy2}, "security": pki.client_security_json("sniff-udp-e2e.local.test"), "settings": {"password": "hy2-udp-pw"}},
                {"tag": "o-tuic", "protocol": "tuic", "server": {"address": "127.0.0.1", "port": p_tuic}, "security": pki.client_security_json("sniff-udp-e2e.local.test"), "settings": {"uuid": TEST_UUID, "password": "tuic-udp-pw"}},
                {"tag": "o-sing-mux", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_sing_mux}, "multiplex": {"enabled": true, "protocol": "smux"}, "settings": {"uuid": TEST_UUID}},
                {"tag": "o-mux-cool", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_mux_cool}, "multiplex": {"enabled": true, "protocol": "muxCool"}, "settings": {"uuid": TEST_UUID}}
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["s-vless"]}, "action": {"type": "route", "outbound": "o-vless"}},
                    {"when": {"inbound": ["s-vmess"]}, "action": {"type": "route", "outbound": "o-vmess"}},
                    {"when": {"inbound": ["s-trojan"]}, "action": {"type": "route", "outbound": "o-trojan"}},
                    {"when": {"inbound": ["s-ss"]}, "action": {"type": "route", "outbound": "o-ss"}},
                    {"when": {"inbound": ["s-anytls"]}, "action": {"type": "route", "outbound": "o-anytls"}},
                    {"when": {"inbound": ["s-hy2"]}, "action": {"type": "route", "outbound": "o-hy2"}},
                    {"when": {"inbound": ["s-tuic"]}, "action": {"type": "route", "outbound": "o-tuic"}},
                    {"when": {"inbound": ["s-sing-mux"]}, "action": {"type": "route", "outbound": "o-sing-mux"}},
                    {"when": {"inbound": ["s-mux-cool"]}, "action": {"type": "route", "outbound": "o-mux-cool"}}
                ],
                "final": "o-vless"
            }
        });
        (
            (
                s_vless,
                vmess_socks_port,
                s_trojan,
                s_ss,
                s_anytls,
                s_hy2,
                s_tuic,
                s_sing_mux,
                s_mux_cool,
            ),
            client_cfg.to_string(),
        )
    });

    let cases: [(&str, u16, Ipv4Addr, bool); 9] = [
        ("vless-packetaddr", s_vless, Ipv4Addr::new(203, 0, 113, 31), true),
        ("vmess-packetaddr", vmess_socks_port, Ipv4Addr::new(203, 0, 113, 32), true),
        ("trojan", s_trojan, Ipv4Addr::new(203, 0, 113, 33), true),
        ("shadowsocks-bare", s_ss, Ipv4Addr::new(203, 0, 113, 34), true),
        ("anytls-uot", s_anytls, Ipv4Addr::new(203, 0, 113, 35), true),
        ("hysteria2", s_hy2, Ipv4Addr::new(203, 0, 113, 36), true),
        ("tuic", s_tuic, Ipv4Addr::new(203, 0, 113, 37), true),
        ("sing-mux", s_sing_mux, Ipv4Addr::new(203, 0, 113, 38), false),
        ("mux-cool", s_mux_cool, Ipv4Addr::new(203, 0, 113, 39), true),
    ];

    for (idx, (label, socks_port, expected_ip, check_sniff_5353)) in cases.iter().enumerate() {
        // 1. Positive UDP hijackDns on port 53
        let txid53 = 0x7100 + u16::try_from(idx).unwrap();
        let q53 = build_dns_a_query(txid53, "udp-hijack.test");
        let resp53 = socks5_udp_exchange_retry(*socks_port, Ipv4Addr::new(198, 18, 0, 53), 53, &q53);
        assert_eq!(
            parse_dns_a_reply(&resp53, txid53),
            Some(*expected_ip),
            "{label}: UDP port-53 hijackDns must return inbound-specific predefined IP"
        );

        // 2. Positive UDP sniff protocol=["dns"] -> hijackDns on non-53 port 5353 (AdaptiveUdpNatPool)
        if *check_sniff_5353 {
            let txid5353 = 0x7200 + u16::try_from(idx).unwrap();
            let q5353 = build_dns_a_query(txid5353, "udp-hijack.test");
            let resp5353 =
                socks5_udp_exchange_retry(*socks_port, Ipv4Addr::new(198, 18, 0, 53), 5353, &q5353);
            assert_eq!(
                parse_dns_a_reply(&resp5353, txid5353),
                Some(*expected_ip),
                "{label}: UDP non-53 sniff protocol=['dns'] must hit hijackDns via AdaptiveUdpNatPool"
            );
        }

        // 3. Negative (non-DNS UDP traffic): relays cleanly to UDP echo server
        let echo_msg = format!("udp-echo-{label}");
        let got_echo = socks5_udp_exchange_retry(
            *socks_port,
            Ipv4Addr::LOCALHOST,
            udp_echo.port,
            echo_msg.as_bytes(),
        );
        assert_eq!(
            got_echo,
            echo_msg.as_bytes(),
            "{label}: non-DNS UDP traffic must relay verbatim to direct echo server"
        );
    }

    let client_report = client.shutdown().expect("join UDP client");
    let server_report = server.shutdown().expect("join UDP server");
    assert!(client_report.is_clean(), "UDP client shutdown: {client_report:#?}");
    assert!(server_report.is_clean(), "UDP server shutdown: {server_report:#?}");
}

fn wg_key_pair(seed: u8) -> (String, String) {
    let mut raw = [seed; 32];
    raw[0] |= 1;
    let sk = weneed_protocols::wireguard::WgSecretKey::from_raw_bytes(raw).unwrap();
    let pk = sk.public_key().unwrap();
    (Base64::encode_string(&raw), Base64::encode_string(&pk))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying WireGuard endpoint TCP and UDP sniff and hijackDns"
)]
fn wireguard_endpoint_tcp_and_udp_sniff_and_hijack_dns_e2e() {
    let dir = TempDirGuard::new("wg_tcp_udp_sniff_hijack");
    let tcp_echo = TcpEchoServer::start();
    let udp_echo = UdpEchoServer::start();
    let (sk_a, pk_a) = wg_key_pair(31);
    let (sk_b, pk_b) = wg_key_pair(32);
    let (cli_socks, node_b, node_a) = {
        const MAX_ATTEMPTS: usize = 8;
        let mut started = None;
        for attempt in 0..MAX_ATTEMPTS {
            let client_wg_port = free_v4_udp_port();
            let server_wg_port = free_v4_udp_port();
            let cli_socks = free_v4_port();
            let server_wg_cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "dns": {
                    "resolvers": [{
                        "tag": "hosts-fallback",
                        "type": "hosts",
                        "settings": {"entries": {"wg-hijack.test": ["203.0.113.99"]}}
                    }],
                    "rules": [{
                        "when": {"all": [{"inbound": ["wg-b"]}, {"domain": ["wg-hijack.test"]}]},
                        "action": {"type": "predefined", "rcode": "NOERROR", "answer": ["wg-hijack.test. 60 IN A 203.0.113.44"]}
                    }],
                    "final": "hosts-fallback"
                },
                "endpoints": [{
                    "tag": "wg-b",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_b,
                        "address": ["10.88.0.2/24"],
                        "listen": {"address": "127.0.0.1", "port": server_wg_port},
                        "acceptInbound": true,
                        "peers": [{
                            "publicKey": pk_a,
                            "endpoint": {"address": "127.0.0.1", "port": client_wg_port},
                            "allowedIps": ["10.88.0.1/32"],
                            "name": "peer-a"
                        }]
                    }
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {
                    "rules": [
                        {"when": {"dstPort": [53]}, "action": {"type": "hijackDns"}},
                        {"when": {"network": ["tcp", "udp"]}, "action": {"type": "sniff", "overrideDest": false, "timeoutMs": 1000}},
                        {"when": {"protocol": ["dns"]}, "action": {"type": "hijackDns"}},
                        {"when": {"all": [{"network": ["tcp"]}, {"protocol": ["http"]}, {"domain": ["wg-allow.example"]}]}, "action": {"type": "route", "outbound": "direct"}},
                        {"when": {"network": ["tcp"]}, "action": {"type": "reject"}}
                    ],
                    "final": "direct"
                }
            })
            .to_string();
            let node_b = match try_start_core(&server_wg_cfg, &dir.0) {
                Ok(core) => core,
                Err(err) if attempt + 1 < MAX_ATTEMPTS && is_addr_in_use_start_error(&err) => {
                    continue;
                }
                Err(err) => panic!("start WireGuard node_b failed (attempt {}): {err:?}", attempt + 1),
            };
            let client_wg_cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": cli_socks},
                    "settings": {"versions": ["5"], "udpRelay": true}
                }],
                "endpoints": [{
                    "tag": "wg-a",
                    "type": "wireguard",
                    "settings": {
                        "privateKey": sk_a,
                        "address": ["10.88.0.1/24"],
                        "listen": {"address": "127.0.0.1", "port": client_wg_port},
                        "acceptInbound": true,
                        "peers": [{
                            "publicKey": pk_b,
                            "endpoint": {"address": "127.0.0.1", "port": server_wg_port},
                            "allowedIps": ["0.0.0.0/0"],
                            "name": "peer-b"
                        }]
                    }
                }],
                "route": {"final": "wg-a"}
            })
            .to_string();
            match try_start_core(&client_wg_cfg, &dir.0) {
                Ok(node_a) => {
                    started = Some((cli_socks, node_b, node_a));
                    break;
                }
                Err(err) if attempt + 1 < MAX_ATTEMPTS && is_addr_in_use_start_error(&err) => {
                    let _ = node_b.shutdown();
                }
                Err(err) => panic!("start WireGuard node_a failed (attempt {}): {err:?}", attempt + 1),
            }
        }
        started.expect("start paired WireGuard nodes on free loopback ports")
    };

    // 1. WireGuard TCP sniff positive (HTTP allow + lossless replay)
    let http_ok = b"GET /wg HTTP/1.1\r\nHost: wg-allow.example\r\n\r\n";
    let http_no = b"GET /wg HTTP/1.1\r\nHost: wg-deny.example\r\n\r\n";
    assert_eq!(
        socks5_tcp_echo_retry(cli_socks, Ipv4Addr::LOCALHOST, tcp_echo.port, http_ok),
        http_ok
    );

    // 2. WireGuard TCP sniff negative (non-matching HTTP host rejected)
    assert!(
        socks5_tcp_echo(cli_socks, Ipv4Addr::LOCALHOST, tcp_echo.port, http_no).is_err(),
        "WireGuard non-matching sniffed HTTP host must be rejected"
    );

    // 3. WireGuard TCP sniff protocol=["dns"] -> hijackDns on non-53 port 5353
    assert_eq!(
        socks5_tcp_dns_query_retry(
            cli_socks,
            Ipv4Addr::new(198, 18, 0, 53),
            5353,
            0x8101,
            "wg-hijack.test",
        ),
        Ipv4Addr::new(203, 0, 113, 44),
        "WireGuard TCP sniff hijackDns must answer via Core DNS"
    );

    // 4. WireGuard UDP port-53 hijackDns
    let q53 = build_dns_a_query(0x8102, "wg-hijack.test");
    let resp53 = socks5_udp_exchange_retry(cli_socks, Ipv4Addr::new(198, 18, 0, 53), 53, &q53);
    assert_eq!(
        parse_dns_a_reply(&resp53, 0x8102),
        Some(Ipv4Addr::new(203, 0, 113, 44)),
        "WireGuard UDP port-53 hijackDns must answer via Core DNS"
    );

    // 5. WireGuard UDP non-53 sniff protocol=["dns"] -> hijackDns
    let q5353 = build_dns_a_query(0x8103, "wg-hijack.test");
    let resp5353 = socks5_udp_exchange_retry(cli_socks, Ipv4Addr::new(198, 18, 0, 53), 5353, &q5353);
    assert_eq!(
        parse_dns_a_reply(&resp5353, 0x8103),
        Some(Ipv4Addr::new(203, 0, 113, 44)),
        "WireGuard UDP non-53 sniff protocol=['dns'] must hit hijackDns"
    );

    // 6. WireGuard non-DNS UDP echo (negative hijackDns)
    assert_eq!(
        socks5_udp_exchange_retry(cli_socks, Ipv4Addr::LOCALHOST, udp_echo.port, b"wg-udp-ok"),
        b"wg-udp-ok"
    );

    assert!(node_a.shutdown().unwrap().is_clean());
    assert!(node_b.shutdown().unwrap().is_clean());
}
