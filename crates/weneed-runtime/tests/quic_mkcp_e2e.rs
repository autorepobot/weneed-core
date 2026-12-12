#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-quic",
    feature = "transport-mkcp"
))]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d43b_e2e_{name}_{}_{}",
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
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_v4_udp_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_v6_udp_port() -> Option<u16> {
    let recv_udp = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).ok()?;
    let port = recv_udp.local_addr().ok()?.port();
    let _ = recv_udp.set_read_timeout(Some(Duration::from_millis(150)));
    let send_sock = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .ok()?;
    send_sock.set_only_v6(true).ok()?;
    send_sock
        .bind(&socket2::SockAddr::from(std::net::SocketAddr::from((
            Ipv6Addr::UNSPECIFIED,
            0,
        ))))
        .ok()?;
    let send_udp: UdpSocket = send_sock.into();
    send_udp
        .send_to(b"v6-probe", (Ipv6Addr::LOCALHOST, port))
        .ok()?;
    let mut buf = [0u8; 32];
    recv_udp.recv_from(&mut buf).ok()?;
    Some(port)
}

fn free_v6_bind_only_udp_port() -> Option<u16> {
    UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
        .ok()
        .and_then(|s| s.local_addr().ok())
        .map(|a| a.port())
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
            .name("d43b-echo".to_owned())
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

fn der_to_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct LoopbackPki {
    ca: String,
    srv_cert: String,
    srv_key: String,
}

fn self_signed_pki(domain: &str) -> LoopbackPki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca = der_to_pem("CERTIFICATE", issuer.der().as_ref());

    let srv_key = rcgen::KeyPair::generate().unwrap();
    let mut srv_params = rcgen::CertificateParams::new(vec![
        domain.to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ])
    .unwrap();
    srv_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
    LoopbackPki {
        ca,
        srv_cert: der_to_pem("CERTIFICATE", leaf.der().as_ref()),
        srv_key: der_to_pem("PRIVATE KEY", &srv_key.serialize_der()),
    }
}

fn test_policy(establishment_secs: u64) -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let establishment = Duration::from_secs(establishment_secs);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(establishment.min(Duration::from_secs(10)), poll).unwrap(),
        establishment,
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(10), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(15))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 2,
            max_streams_per_connection: 64,
        })
}

fn start_core(cfg_json: &str, dir: &Path, establishment_secs: u64) -> CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy(establishment_secs))
        .with_socks_execution_mode(CoreSocksExecutionMode::Sync)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

fn socks5_connect_echo_stream(socks_port: u16, target_port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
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
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks reply {}", rep[1])));
    }
    Ok(s)
}

fn socks5_tcp_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = socks5_connect_echo_stream(socks_port, target_port)?;
    s.write_all(payload)?;
    s.flush()?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out)?;
    Ok(out)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying QUIC empty key, fake headers, IPv6, maxStreamsPerConnection, and dial.detour"
)]
fn quic_empty_key_fake_header_ipv6_max_spc_and_detour_e2e() {
    let dir = TempDirGuard::new("quic");
    let echo = EchoTcpServer::start();
    let pki = self_signed_pki("quic.test");

    let v4_trojan_quic_port = free_v4_udp_port();
    let v4_vless_quic_port = free_v4_udp_port();
    let relay_trojan_port = free_v4_port();
    let socks_direct_port = free_v4_port();
    let socks_detour_port = free_v4_port();
    let v6_port = free_v6_udp_port();

    let trojan_listen_addr = if v6_port.is_some() { "::1" } else { "127.0.0.1" };
    let trojan_port = v6_port.unwrap_or(v4_trojan_quic_port);

    // Server A: PreparedNativeRawCore hosting Trojan QUIC (empty key + aes-128-gcm + wechat-video + IPv6)
    // and Trojan TCP relay (forwards UDP for dial.detour).
    let trojan_server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-relay",
                "type": "hosts",
                "settings": {"entries": {"vless-quic.test": ["127.0.0.1"]}}
            }],
            "final": "hosts-relay"
        },
        "inbound": [
            {
                "tag": "trojan-quic-in",
                "protocol": "trojan",
                "listen": {"address": trojan_listen_addr, "port": trojan_port},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "keepAliveSecs": 5,
                        "maxIdleTimeoutSecs": 20,
                        "maxIncomingStreams": 100,
                        "disablePathMtuDiscovery": true,
                        "packetEncryption": "aes-128-gcm",
                        "key": "",
                        "header": {"type": "wechat-video"}
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": pki.srv_cert, "key": pki.srv_key}]}
                },
                "settings": {"users": [{"password": "pw-quic"}]}
            },
            {
                "tag": "relay-trojan-in",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": relay_trojan_port},
                "settings": {"users": [{"password": "pw-relay"}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _server_a = start_core(&trojan_server_cfg.to_string(), &dir.0, 6);

    // Server B: Standalone VLESS QUIC server (chacha20-poly1305 + dtls fake header).
    let vless_server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-quic-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": v4_vless_quic_port},
            "transport": {
                "type": "quic",
                "settings": {
                    "keepAliveSecs": 0,
                    "maxIdleTimeoutSecs": 25,
                    "maxIncomingStreams": 64,
                    "disablePathMtuDiscovery": true,
                    "packetEncryption": "chacha20-poly1305",
                    "key": "quic-dtls-secret",
                    "header": {"type": "dtls"}
                }
            },
            "security": {
                "type": "tls",
                "settings": {"certificates": [{"cert": pki.srv_cert, "key": pki.srv_key}]}
            },
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _server_b = start_core(&vless_server_cfg.to_string(), &dir.0, 6);

    // Client Core: maxStreamsPerConnection = 1 + direct Trojan QUIC + VLESS QUIC over dial.detour.
    let client_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {"maxStreamsPerConnection": 1}
        },
        "inbound": [
            {
                "tag": "socks-direct",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_direct_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "socks-detour",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_detour_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [
            {
                "tag": "trojan-quic-out",
                "protocol": "trojan",
                "server": {"address": trojan_listen_addr, "port": trojan_port},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "keepAliveSecs": 5,
                        "maxIdleTimeoutSecs": 20,
                        "disablePathMtuDiscovery": true,
                        "packetEncryption": "aes-128-gcm",
                        "key": "",
                        "header": {"type": "wechat-video"}
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "quic.test", "trust": {"caCerts": [pki.ca]}}
                },
                "settings": {"password": "pw-quic"}
            },
            {
                "tag": "relay-trojan-out",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": relay_trojan_port},
                "security": {"type": "none"},
                "settings": {"password": "pw-relay"}
            },
            {
                "tag": "vless-quic-detour-out",
                "protocol": "vless",
                "server": {"address": "vless-quic.test", "port": v4_vless_quic_port},
                "dial": {"detour": "relay-trojan-out"},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "keepAliveSecs": 0,
                        "maxIdleTimeoutSecs": 25,
                        "disablePathMtuDiscovery": true,
                        "packetEncryption": "chacha20-poly1305",
                        "key": "quic-dtls-secret",
                        "header": {"type": "dtls"}
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "quic.test", "trust": {"caCerts": [pki.ca]}}
                },
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-detour"]}, "action": {"type": "route", "outbound": "vless-quic-detour-out"}}
            ],
            "final": "trojan-quic-out"
        }
    });
    let _client = start_core(&client_cfg.to_string(), &dir.0, 6);

    // 1. Open TWO simultaneous streams through QUIC outbound with maxStreamsPerConnection: 1
    let mut s1 = socks5_connect_echo_stream(socks_direct_port, echo.port).unwrap();
    let mut s2 = socks5_connect_echo_stream(socks_direct_port, echo.port).unwrap();
    s1.write_all(b"quic-stream-1").unwrap();
    s2.write_all(b"quic-stream-2").unwrap();
    let mut b1 = [0u8; 13];
    let mut b2 = [0u8; 13];
    s1.read_exact(&mut b1).unwrap();
    s2.read_exact(&mut b2).unwrap();
    assert_eq!(&b1, b"quic-stream-1");
    assert_eq!(&b2, b"quic-stream-2");

    // 2. Detour QUIC with PacketProtection + DTLS header + DetourDomain resolution
    let reply = socks5_tcp_echo(socks_detour_port, echo.port, b"quic-over-detour-dtls").unwrap();
    assert_eq!(&reply, b"quic-over-detour-dtls");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying mKCP salamander obfs, DNS/WireGuard headers, congestion tuning, TLS, IPv6, and dial.detour"
)]
fn mkcp_salamander_dns_header_congestion_tls_ipv6_and_detour_e2e() {
    let dir = TempDirGuard::new("mkcp");
    let echo = EchoTcpServer::start();
    let pki = self_signed_pki("mkcp.test");

    let vmess_v4_udp_port = free_v4_udp_port();
    let detour_vless_udp_port = free_v4_udp_port();
    let relay_trojan_port = free_v4_port();
    let socks_vmess_port = free_v4_port();
    let socks_detour_port = free_v4_port();
    let v6_port = free_v6_udp_port();

    let vmess_listen_addr = if v6_port.is_some() { "::1" } else { "127.0.0.1" };
    let vmess_port = v6_port.unwrap_or(vmess_v4_udp_port);

    // Server A: VMess mKCP (IPv6 + TLS + aes-128-gcm seed + dns header + salamander obfs + congestion + cwndMultiplier + ttiMs 20)
    // plus Trojan TCP relay for mKCP dial.detour.
    let vmess_server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-relay",
                "type": "hosts",
                "settings": {"entries": {"mkcp-detour.test": ["127.0.0.1"]}}
            }],
            "final": "hosts-relay"
        },
        "inbound": [
            {
                "tag": "vmess-mkcp-in",
                "protocol": "vmess",
                "listen": {"address": vmess_listen_addr, "port": vmess_port},
                "transport": {
                    "type": "mkcp",
                    "settings": {
                        "seed": "mkcp-seed-secret",
                        "header": {"type": "dns", "domain": "dns.example.org"},
                        "obfs": {"type": "salamander", "password": "mkcp-salamander-psk"},
                        "mtu": 1350,
                        "ttiMs": 20,
                        "uplinkCapacityMBps": 8,
                        "downlinkCapacityMBps": 16,
                        "congestion": true,
                        "readBufferBytes": 524_288,
                        "writeBufferBytes": 524_288,
                        "cwndMultiplier": 2,
                        "maxSendingWindowBytes": 1_048_576
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": pki.srv_cert, "key": pki.srv_key}]}
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "relay-trojan-in",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": relay_trojan_port},
                "settings": {"users": [{"password": "pw-relay-mkcp"}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _server_a = start_core(&vmess_server_cfg.to_string(), &dir.0, 6);

    // Server B: VLESS bare mKCP ("none" packetEncryption + wireguard fake header + salamander + ttiMs 120 > old 100 limit).
    let detour_vless_server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-mkcp-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": detour_vless_udp_port},
            "transport": {
                "type": "mkcp",
                "settings": {
                    "packetEncryption": "none",
                    "header": {"type": "wireguard"},
                    "obfs": {"type": "salamander", "password": "vless-mkcp-salamander"},
                    "ttiMs": 120
                }
            },
            "security": {"type": "none"},
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _server_b = start_core(&detour_vless_server_cfg.to_string(), &dir.0, 6);

    let client_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-vmess",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_vmess_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "socks-detour",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_detour_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [
            {
                "tag": "vmess-mkcp-out",
                "protocol": "vmess",
                "server": {"address": vmess_listen_addr, "port": vmess_port},
                "transport": {
                    "type": "mkcp",
                    "settings": {
                        "seed": "mkcp-seed-secret",
                        "header": {"type": "dns", "domain": "dns.example.org"},
                        "obfs": {"type": "salamander", "password": "mkcp-salamander-psk"},
                        "mtu": 1350,
                        "ttiMs": 20,
                        "uplinkCapacityMBps": 8,
                        "downlinkCapacityMBps": 16,
                        "congestion": true,
                        "readBufferBytes": 524_288,
                        "writeBufferBytes": 524_288,
                        "cwndMultiplier": 2,
                        "maxSendingWindowBytes": 1_048_576
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "mkcp.test", "trust": {"caCerts": [pki.ca]}}
                },
                "settings": {"uuid": TEST_UUID}
            },
            {
                "tag": "relay-trojan-out",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": relay_trojan_port},
                "security": {"type": "none"},
                "settings": {"password": "pw-relay-mkcp"}
            },
            {
                "tag": "vless-mkcp-detour-out",
                "protocol": "vless",
                "server": {"address": "mkcp-detour.test", "port": detour_vless_udp_port},
                "dial": {"detour": "relay-trojan-out"},
                "transport": {
                    "type": "mkcp",
                    "settings": {
                        "packetEncryption": "none",
                        "header": {"type": "wireguard"},
                        "obfs": {"type": "salamander", "password": "vless-mkcp-salamander"},
                        "ttiMs": 120
                    }
                },
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-detour"]}, "action": {"type": "route", "outbound": "vless-mkcp-detour-out"}}
            ],
            "final": "vmess-mkcp-out"
        }
    });
    let _client = start_core(&client_cfg.to_string(), &dir.0, 6);

    let reply_vmess = socks5_tcp_echo(socks_vmess_port, echo.port, b"mkcp-tls-dns-salamander-v6").unwrap();
    assert_eq!(&reply_vmess, b"mkcp-tls-dns-salamander-v6");

    let reply_detour = socks5_tcp_echo(socks_detour_port, echo.port, b"mkcp-detour-wireguard-salamander").unwrap();
    assert_eq!(&reply_detour, b"mkcp-detour-wireguard-salamander");
}

#[test]
fn ipv6_udp_listener_bind_smoke() {
    let Some(quic_v6_port) = free_v6_bind_only_udp_port() else {
        return;
    };
    let Some(mkcp_v6_port) = free_v6_bind_only_udp_port() else {
        return;
    };
    let dir = TempDirGuard::new("v6_udp_bind");
    let pki = self_signed_pki("v6bind.test");
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "trojan-quic-v6",
                "protocol": "trojan",
                "listen": {"address": "::1", "port": quic_v6_port},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "packetEncryption": "aes-128-gcm",
                        "key": "",
                        "header": {"type": "wechat-video"}
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": pki.srv_cert, "key": pki.srv_key}]}
                },
                "settings": {"users": [{"password": "pw-quic-v6"}]}
            },
            {
                "tag": "vmess-mkcp-v6",
                "protocol": "vmess",
                "listen": {"address": "::1", "port": mkcp_v6_port},
                "transport": {
                    "type": "mkcp",
                    "settings": {
                        "header": {"type": "dns", "domain": "dns.example.org"},
                        "obfs": {"type": "salamander", "password": "psk-v6-bind"}
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": pki.srv_cert, "key": pki.srv_key}]}
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _core = start_core(&cfg.to_string(), &dir.0, 3);
}
