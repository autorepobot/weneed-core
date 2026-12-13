// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls::pki_types::{CertificateDer, ServerName};
use weneed_config_adapter::load_core_config_json_at;

use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreSocksExecutionMode,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

fn free_v4_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

fn free_v6_port() -> u16 {
    crate::test_ports::free_v6_tcp_port()
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("weneed-178-{tag}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_pem(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;

    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(10);

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let hs = SocksHandshakePolicy::new(LOOPBACK_TIMEOUT, poll).unwrap();
    let ss = SocksSessionPolicy::new(hs, LOOPBACK_TIMEOUT, poll).unwrap();
    let lp = SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(4), ss).unwrap();
    CoreHostPolicy::new(16, lp, poll, poll, Duration::from_secs(8)).unwrap()
}

type EchoAndOriginHandle = (
    u16,
    u16,
    Arc<Mutex<Vec<String>>>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
    thread::JoinHandle<()>,
);

fn spawn_echo_and_origin() -> EchoAndOriginHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_echo = Arc::clone(&stop);
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    echo_listener.set_nonblocking(true).unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_echo.load(Ordering::Acquire) {
            match echo_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    workers.push(thread::spawn(move || {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = s.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let stop_orig = Arc::clone(&stop);
    let captured_heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured_heads);
    let origin_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    origin_listener.set_nonblocking(true).unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_handle = thread::spawn(move || {
        while !stop_orig.load(Ordering::Acquire) {
            match origin_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = s.read(&mut tmp) else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    captured_ref.lock().unwrap().push(text);
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\nX-Origin-Resp: yes\r\n\r\nok-orig";
                    let _ = s.write_all(resp);
                    let _ = s.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    (echo_port, origin_port, captured_heads, stop, echo_handle, origin_handle)
}

fn tls_connect(
    addr: SocketAddr,
    ca_der: CertificateDer<'static>,
    sni: &str,
    alpn: &[&[u8]],
) -> std::io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let conn = ClientConnection::new(
        Arc::new(cfg),
        ServerName::try_from(sni.to_owned()).unwrap(),
    )
    .unwrap();
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(LOOPBACK_TIMEOUT))?;
    tcp.set_write_timeout(Some(LOOPBACK_TIMEOUT))?;
    let mut tls = StreamOwned::new(conn, tcp);
    // Complete TLS handshake immediately so ALPN/SNI rejections surface now.
    while tls.conn.is_handshaking() {
        let _ = tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(tls)
}

fn read_http_head<R: Read>(stream: &mut R) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut b = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut b)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before header end",
            ));
        }
        raw.push(b[0]);
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad status"))?;
    let cl = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0u8; cl];
    if cl > 0 {
        stream.read_exact(&mut body)?;
    }
    Ok((status, head, body))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end multi-inbound HTTP/mixed/SOCKS IPv4/IPv6 TLS ALPN and SNI matrix test"
)]
fn native_multi_inbound_http_mixed_ipv4_ipv6_and_tls_alpn_sni() {
    let dir = temp_dir("multi");
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der: CertificateDer<'static> = issuer.der().clone();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![
        "proxy.local".to_owned(),
        "socks.local".to_owned(),
    ])
    .unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    std::fs::write(dir.join("leaf.crt"), test_pem("CERTIFICATE", leaf.der().as_ref())).unwrap();
    std::fs::write(dir.join("leaf.key"), test_pem("PRIVATE KEY", &leaf_key.serialize_der())).unwrap();

    let (echo_port, origin_port, captured_heads, stop, echo_h, origin_h) = spawn_echo_and_origin();
    let http_port = free_v4_port();
    let mixed_v6_port = free_v6_port();
    let mixed_port = free_v4_port();
    let socks_port = free_v4_port();

    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "dns": {{
                "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"echo.test": "127.0.0.1"}}}}}}],
                "final": "h"
            }},
            "inbound": [
                {{
                    "tag": "http-tls",
                    "protocol": "http",
                    "listen": {{"address": "127.0.0.1", "port": {http_port}}},
                    "security": {{
                        "type": "tls",
                        "settings": {{
                            "certificates": [{{"certFile": "leaf.crt", "keyFile": "leaf.key"}}],
                            "alpn": ["http/1.1"],
                            "rejectUnknownSni": true
                        }}
                    }},
                    "settings": {{
                        "users": [{{"username": "alice", "password": "\u5bc6\u7801-utf8-✓"}}]
                    }}
                }},
                {{
                    "tag": "mixed-v6",
                    "protocol": "mixed",
                    "listen": {{"address": "::1", "port": {mixed_v6_port}}},
                    "settings": {{
                        "versions": ["4", "4a", "5"],
                        "udpRelay": false,
                        "users": [
                            {{"username": "bob", "password": "secret-bob"}},
                            {{"username": "legacy4", "password": ""}}
                        ]
                    }}
                }},
                {{
                    "tag": "mixed-v4",
                    "protocol": "mixed",
                    "listen": {{"address": "127.0.0.1", "port": {mixed_port}}},
                    "settings": {{
                        "versions": ["4", "4a", "5"],
                        "udpRelay": false,
                        "users": [
                            {{"username": "bob", "password": "secret-bob"}},
                            {{"username": "legacy4", "password": ""}}
                        ]
                    }}
                }},
                {{
                    "tag": "socks-tls",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {socks_port}}},
                    "security": {{
                        "type": "tls",
                        "settings": {{
                            "certificates": [{{"certFile": "leaf.crt", "keyFile": "leaf.key"}}],
                            "rejectUnknownSni": true
                        }}
                    }},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}
            ],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );
    let plan = load_core_config_json_at(&cfg, &dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let inst = ConfiguredCoreInstanceBuilder::new(
        plan,
        weneed_routing_core::FirstAddress,
        platform,
        test_policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .unwrap()
    .start()
    .unwrap();

    let http_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, http_port));
    let mixed_v6_addr = SocketAddr::from((Ipv6Addr::LOCALHOST, mixed_v6_port));
    let mixed_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, mixed_port));
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    let bound_addrs = inst.listener_addrs();
    assert!(bound_addrs.contains(&mixed_v6_addr), "missing IPv6 mixed listener {mixed_v6_addr}: {bound_addrs:?}");
    assert!(bound_addrs.contains(&mixed_addr), "missing IPv4 mixed listener {mixed_addr}: {bound_addrs:?}");

    // 1. ALPN + rejectUnknownSni on HTTP TLS & SOCKS TLS.
    let bad_alpn_ok = tls_connect(http_addr, ca_der.clone(), "proxy.local", &[b"h2"])
        .and_then(|mut s| {
            s.write_all(b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
            read_http_head(&mut s)
        });
    assert!(bad_alpn_ok.is_err(), "HTTP TLS unexpectedly accepted h2 ALPN: {bad_alpn_ok:?}");
    let bad_sni_ok = tls_connect(http_addr, ca_der.clone(), "unknown.local", &[b"http/1.1"])
        .and_then(|mut s| {
            s.write_all(b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
            read_http_head(&mut s)
        });
    assert!(bad_sni_ok.is_err(), "HTTP TLS unexpectedly accepted unknown SNI: {bad_sni_ok:?}");

    let bad_socks_sni_ok = tls_connect(socks_addr, ca_der.clone(), "unknown.local", &[])
        .and_then(|mut s| {
            s.write_all(&[5, 1, 0])?;
            let mut g = [0u8; 2];
            s.read_exact(&mut g)?;
            Ok(g)
        });
    assert!(bad_socks_sni_ok.is_err(), "SOCKS TLS unexpectedly accepted unknown SNI: {bad_socks_sni_ok:?}");
    let mut s_tls = tls_connect(socks_addr, ca_der.clone(), "socks.local", &[]).unwrap();
    s_tls.write_all(&[5, 1, 0]).unwrap();
    let mut g = [0u8; 2];
    s_tls.read_exact(&mut g).unwrap();
    assert_eq!(g, [5, 0]);
    drop(s_tls);

    // 2. HTTP 407 UTF-8 Basic auth, 501 for unsupported schemes, anti-smuggling 400, hop-by-hop stripping.
    {
        let mut c = tls_connect(http_addr, ca_der.clone(), "proxy.local", &[b"http/1.1"]).unwrap();
        c.write_all(b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let (st, head, _) = read_http_head(&mut c).unwrap();
        assert_eq!(st, 407);
        assert!(head.contains("charset=\"UTF-8\""), "{head}");
    }
    let creds = Base64::encode_string("alice:\u{5bc6}\u{7801}-utf8-✓".as_bytes());
    {
        let mut c = tls_connect(http_addr, ca_der.clone(), "proxy.local", &[b"http/1.1"]).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{origin_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nProxy-Authorization: Basic {creds}\r\nProxy-Connection: keep-alive\r\nConnection: close, X-Secret-Hop\r\nX-Secret-Hop: drop-me\r\nX-Keep: pass\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let (st, _, body) = read_http_head(&mut c).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, b"ok-orig");
    }
    {
        let cap = captured_heads.lock().unwrap();
        let last = cap.last().unwrap();
        let lower = last.to_ascii_lowercase();
        assert!(!lower.contains("proxy-authorization"), "{last}");
        assert!(!lower.contains("proxy-connection"), "{last}");
        assert!(!lower.contains("x-secret-hop"), "{last}");
        assert!(lower.contains("x-keep: pass"), "{last}");
    }
    {
        let mut c = tls_connect(http_addr, ca_der.clone(), "proxy.local", &[b"http/1.1"]).unwrap();
        let req = format!(
            "GET https://127.0.0.1:{origin_port}/tls HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nProxy-Authorization: Basic {creds}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let (st, _, _) = read_http_head(&mut c).unwrap();
        assert_eq!(st, 501);
    }
    for bad_req in [
        format!("POST http://127.0.0.1:{origin_port}/a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"),
        format!("POST http://127.0.0.1:{origin_port}/b HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"),
        format!("GET http://127.0.0.1:{origin_port}/c HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: ok\r\n folded\r\n\r\n"),
        format!("GET http://127.0.0.1:{origin_port}/d HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: 127.0.0.1\r\n\r\n"),
        format!("GET http://127.0.0.1:{origin_port}/e HTTP/1.1\r\n\r\n"),
    ] {
        let mut c = tls_connect(http_addr, ca_der.clone(), "proxy.local", &[b"http/1.1"]).unwrap();
        c.write_all(bad_req.as_bytes()).unwrap();
        let (st, _, _) = read_http_head(&mut c).unwrap();
        assert_eq!(st, 400, "expected 400 for smuggling req: {bad_req:?}");
    }
    // CONNECT through http-tls
    {
        let mut c = tls_connect(http_addr, ca_der, "proxy.local", &[b"http/1.1"]).unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nProxy-Authorization: Basic {creds}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let (st, _, _) = read_http_head(&mut c).unwrap();
        assert_eq!(st, 200);
        c.write_all(b"ping-tls-http").unwrap();
        c.flush().unwrap();
        let mut r = [0u8; 13];
        c.read_exact(&mut r).unwrap();
        assert_eq!(&r, b"ping-tls-http");
    }

    // 3. Mixed IPv6 [::1]: SOCKS5, SOCKS4a empty-password user, and HTTP Basic isolation.
    {
        let mut m = TcpStream::connect(mixed_addr).unwrap();
        m.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        m.write_all(&[5, 1, 2]).unwrap();
        let mut g = [0u8; 2];
        m.read_exact(&mut g).unwrap();
        assert_eq!(g, [5, 2]);
        let mut auth = vec![1, 3];
        auth.extend_from_slice(b"bob");
        auth.push(10);
        auth.extend_from_slice(b"secret-bob");
        m.write_all(&auth).unwrap();
        m.read_exact(&mut g).unwrap();
        assert_eq!(g, [1, 0]);
        let mut cr = vec![5, 1, 0, 1, 127, 0, 0, 1];
        cr.extend_from_slice(&echo_port.to_be_bytes());
        m.write_all(&cr).unwrap();
        let mut rep = [0u8; 10];
        m.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0);
        m.write_all(b"mix-v6").unwrap();
        let mut buf = [0u8; 6];
        m.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"mix-v6");
    }
    {
        // SOCKS4a using legacy4 empty-password account.
        let mut m4 = TcpStream::connect(mixed_addr).unwrap();
        m4.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        let mut pkt = vec![4, 1];
        pkt.extend_from_slice(&echo_port.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 1]);
        pkt.extend_from_slice(b"legacy4\0");
        pkt.extend_from_slice(b"echo.test\0");
        m4.write_all(&pkt).unwrap();
        let mut rep = [0u8; 8];
        m4.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x5a);
        m4.write_all(b"s4a").unwrap();
        let mut r = [0u8; 3];
        m4.read_exact(&mut r).unwrap();
        assert_eq!(&r, b"s4a");
    }
    {
        // HTTP Basic with legacy4 (empty password) MUST be rejected with 407, while bob works!
        let legacy_basic = Base64::encode_string(b"legacy4:");
        let mut m_bad = TcpStream::connect(mixed_addr).unwrap();
        m_bad.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        m_bad
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nProxy-Authorization: Basic {legacy_basic}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let (st, _, _) = read_http_head(&mut m_bad).unwrap();
        assert_eq!(st, 407);

        let bob_basic = Base64::encode_string(b"bob:secret-bob");
        let mut m_ok = TcpStream::connect(mixed_addr).unwrap();
        m_ok.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        m_ok.write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nProxy-Authorization: Basic {bob_basic}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let (st, _, _) = read_http_head(&mut m_ok).unwrap();
        assert_eq!(st, 200);
        m_ok.write_all(b"mix-http").unwrap();
        let mut r = [0u8; 8];
        m_ok.read_exact(&mut r).unwrap();
        assert_eq!(&r, b"mix-http");
    }

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "cleanup: {:?}", report.cleanup_failures());
    stop.store(true, Ordering::Release);
    let _ = echo_h.join();
    let _ = origin_h.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end HTTP skipAuthIps, sing-uot rejection, and connectReply mode test"
)]
fn http_skip_auth_ips_sing_uot_and_connect_reply_on_route() {
    let dir = temp_dir("onroute");
    let closed_port = free_v4_port();
    let http_route_port = free_v4_port();
    let http_dial_port = free_v4_port();
    let socks_route_port = free_v4_port();

    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{
                    "tag": "http-onroute",
                    "protocol": "http",
                    "listen": {{"address": "127.0.0.1", "port": {http_route_port}}},
                    "settings": {{
                        "users": [{{"username": "u1", "password": "pw1"}}],
                        "skipAuthIps": ["127.0.0.1"],
                        "udpRelay": false,
                        "connectReply": "onRoute"
                    }}
                }},
                {{
                    "tag": "http-ondial",
                    "protocol": "http",
                    "listen": {{"address": "127.0.0.1", "port": {http_dial_port}}},
                    "settings": {{
                        "users": [{{"username": "u1", "password": "pw1"}}],
                        "skipAuthIps": ["127.0.0.1"],
                        "connectReply": "onDial"
                    }}
                }},
                {{
                    "tag": "socks-onroute",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {socks_route_port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false, "connectReply": "onRoute"}}
                }}
            ],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{
                "rules": [
                    {{"when": {{"domain": ["blocked.invalid"]}}, "action": {{"type": "reject"}}}},
                    {{"when": {{"domain": ["sp.v2.udp-over-tcp.arpa"]}}, "action": {{"type": "route", "outbound": "direct"}}}}
                ],
                "final": "direct"
            }}
        }}"#
    );
    let plan = load_core_config_json_at(&cfg, &dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let inst = ConfiguredCoreInstanceBuilder::new(
        plan,
        weneed_routing_core::FirstAddress,
        platform,
        test_policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .unwrap()
    .start()
    .unwrap();

    // 1. skipAuthIps bypasses 407 + sing-uot returns 403 / 0x02 before any route/dial.
    for magic in ["sp.v2.udp-over-tcp.arpa:0", "sp.udp-over-tcp.arpa:0"] {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, http_route_port)).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(format!("CONNECT {magic} HTTP/1.1\r\nHost: {magic}\r\n\r\n").as_bytes())
            .unwrap();
        let (st, _, _) = read_http_head(&mut s).unwrap();
        assert_eq!(st, 403, "expected 403 for sing-uot {magic}");
    }
    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_route_port)).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).unwrap();
        assert_eq!(g, [5, 0]);
        let host = b"sp.v2.udp-over-tcp.arpa";
        let mut req = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
        req.extend_from_slice(host);
        req.extend_from_slice(&0u16.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x02);
    }

    // 2. onRoute static reject -> 403 / 0x02 before 200.
    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, http_route_port)).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(b"CONNECT blocked.invalid:80 HTTP/1.1\r\nHost: blocked.invalid:80\r\n\r\n")
            .unwrap();
        let (st, _, _) = read_http_head(&mut s).unwrap();
        assert_eq!(st, 403);
    }

    // 3. onRoute static forward on closed port -> EXACTLY ONE 200 Connection Established, never 2nd 502!
    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, http_route_port)).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(
            format!(
                "CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut all = Vec::new();
        let _ = s.read_to_end(&mut all);
        let text = String::from_utf8_lossy(&all);
        assert!(text.starts_with("HTTP/1.1 200 "), "{text}");
        assert_eq!(text.matches("HTTP/1.1 ").count(), 1, "duplicate HTTP status line: {text}");
    }

    // 4. onDial closed port -> 502 Bad Gateway, never 200.
    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, http_dial_port)).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(
            format!(
                "CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let (st, _, _) = read_http_head(&mut s).unwrap();
        assert_eq!(st, 502);
    }

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "cleanup: {:?}", report.cleanup_failures());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end standalone HTTP inbound UDP relay toggle and sing-uot test"
)]
fn standalone_http_inbound_udp_relay_default_true_relays_sing_uot_and_false_rejects_403() {
    let dir = temp_dir("http_uot");
    let http_uot_port = free_v4_port();
    let http_no_udp_port = free_v4_port();


    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{
                    "tag": "http-uot-default",
                    "protocol": "http",
                    "listen": {{"address": "127.0.0.1", "port": {http_uot_port}}},
                    "settings": {{"connectReply": "onDial"}}
                }},
                {{
                    "tag": "http-udp-disabled",
                    "protocol": "http",
                    "listen": {{"address": "127.0.0.1", "port": {http_no_udp_port}}},
                    "settings": {{"udpRelay": false}}
                }}
            ],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );
    let plan = load_core_config_json_at(&cfg, &dir).unwrap();
    assert!(plan.inbounds()[0].http().unwrap().udp_relay());
    assert!(!plan.inbounds()[1].http().unwrap().udp_relay());
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let inst = ConfiguredCoreInstanceBuilder::new(
        plan,
        weneed_routing_core::FirstAddress,
        platform,
        test_policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .unwrap()
    .start()
    .unwrap();

    // The socket datagram dispatcher is built with tun-tcp.
    #[cfg(feature = "tun-tcp")]
    {
        // Start local UDP echo server.
        let udp_echo = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let echo_addr = udp_echo.local_addr().unwrap();
        udp_echo
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let echo_h = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_c.load(Ordering::Acquire) {
                if let Ok((n, peer)) = udp_echo.recv_from(&mut buf) {
                    let _ = udp_echo.send_to(&buf[..n], peer);
                }
            }
        });
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, http_uot_port)).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(
            b"CONNECT sp.v2.udp-over-tcp.arpa:0 HTTP/1.1\r\nHost: sp.v2.udp-over-tcp.arpa:0\r\n\r\n",
        )
        .unwrap();
        let (st, _, _) = read_http_head(&mut s).unwrap();
        assert_eq!(st, 200, "standalone HTTP inbound must reply 200 for sing-uot when udpRelay defaults true");

        // UoT v2 header: isConnect = 0 (multi-target), addr_parser IPv4 0.0.0.0:0 (atyp=0x01 for UoT header = Socks5 atyp 1).
        s.write_all(&[0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();
        // Frame: addr_parser IPv4 (atyp=0x00 in sing-box AddrParser!) + 4B IP + 2B port + 2B len + payload.
        let payload = b"http-standalone-uot-ping";
        let std::net::IpAddr::V4(v4) = echo_addr.ip() else {
            unreachable!()
        };
        let mut frame = Vec::new();
        frame.push(0x00); // sing-box AddrParser IPv4
        frame.extend_from_slice(&v4.octets());
        frame.extend_from_slice(&echo_addr.port().to_be_bytes());
        frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(payload);
        s.write_all(&frame).unwrap();
        s.flush().unwrap();

        // Read echoed AddrParser frame back.
        let mut atyp = [0u8; 1];
        s.read_exact(&mut atyp).unwrap();
        assert_eq!(atyp[0], 0x00, "expected AddrParser IPv4 atyp");
        let mut ip_port = [0u8; 6];
        s.read_exact(&mut ip_port).unwrap();
        assert_eq!(&ip_port[..4], &v4.octets());
        assert_eq!(u16::from_be_bytes([ip_port[4], ip_port[5]]), echo_addr.port());
        let mut len_b = [0u8; 2];
        s.read_exact(&mut len_b).unwrap();
        let mut echoed = vec![0u8; usize::from(u16::from_be_bytes(len_b))];
        s.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, payload);
        stop.store(true, Ordering::Release);
        echo_h.join().unwrap();
    }

    // 2. Negative: standalone HTTP inbound with udpRelay: false rejects sing-uot v1 & v2 with 403 Forbidden.
    for magic in ["sp.v2.udp-over-tcp.arpa:0", "sp.udp-over-tcp.arpa:0"] {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, http_no_udp_port)).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(format!("CONNECT {magic} HTTP/1.1\r\nHost: {magic}\r\n\r\n").as_bytes())
            .unwrap();
        let (st, _, _) = read_http_head(&mut s).unwrap();
        assert_eq!(st, 403, "expected 403 when udpRelay is false for {magic}");
    }

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "cleanup: {:?}", report.cleanup_failures());
    let _ = std::fs::remove_dir_all(&dir);
}
