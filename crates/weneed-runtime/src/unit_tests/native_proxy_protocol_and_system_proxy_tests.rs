// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Proxy Protocol and system-proxy runtime integration and unit tests:
//! `general.systemProxy`, `proxyProtocol` v1/v2, `http`/`socks` outbounds (incl. H2, 4/4a, `UoT` v1/v2),
//! `direct` TCP/UDP port-forwarding inbound, and `sniRouter` pre-TLS SNI demultiplexer.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
#[cfg(feature = "tun-tcp")]
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use bytes::Bytes;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
#[cfg(windows)]
use weneed_config_adapter::load_core_config_json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::FirstAddress;
use weneed_vless_wire::{Address, Command, Destination, HeaderAddons, RequestHeader, decode_response, encode_request};

use crate::proxy_protocol::encode_proxy_protocol_header;
use crate::reality_async::RustlsAsyncStream;
use crate::sni_router::{SniffOutcome, sniff_client_hello_sni};
#[cfg(windows)]
use crate::system_proxy::{
    ProxyAttr, ProxyValue, SystemProxyBackend, SystemProxyGuard, WindowsRegistryProxyBackend,
    active_windows_reg_key_for_test, enter_test_registry_key,
};
#[cfg(not(windows))]
use crate::system_proxy::enter_test_registry_key;
#[cfg(windows)]
use crate::{CoreReloadHost, CoreReloadOptions};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstanceBuilder,
    CoreSocksExecutionMode, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

fn free_v4_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

#[cfg(feature = "tun-tcp")]
fn free_v4_udp_port() -> u16 {
    crate::test_ports::free_v4_udp_port()
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("weneed-179-{tag}-{pid}-{nanos}"));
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

fn build_ca_and_leaf(sans: &[&str]) -> (String, CertificateDer<'static>, String, Vec<u8>, String, Vec<u8>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der: CertificateDer<'static> = issuer.der().clone();
    let ca_pem = test_pem("CERTIFICATE", ca_der.as_ref());

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let leaf_der = leaf.der().as_ref().to_vec();
    let leaf_pem = test_pem("CERTIFICATE", &leaf_der);
    let key_der = leaf_key.serialize_der();
    let key_pem = test_pem("PRIVATE KEY", &key_der);
    (ca_pem, ca_der, leaf_pem, leaf_der, key_pem, key_der)
}

// Include the proxy handshake, upstream connection and first reply in the read budget.
const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(10);

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let hs = SocksHandshakePolicy::new(LOOPBACK_TIMEOUT, poll).unwrap();
    let ss = SocksSessionPolicy::new(hs, LOOPBACK_TIMEOUT, poll).unwrap();
    let lp = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(5), ss).unwrap();
    CoreHostPolicy::new(32, lp, poll, poll, Duration::from_secs(8)).unwrap()
}

fn default_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn start_native_core(cfg_json: &str, dir: &std::path::Path) -> crate::CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let builder = if plan.dns().is_some() {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, default_platform(), test_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .unwrap()
    } else {
        struct NoDns;
        impl weneed_routing_core::Resolver for NoDns {
            fn lookup(
                &self,
                _: &weneed_routing_core::DomainName,
                _: weneed_routing_core::ResolveQuery,
            ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
                Err(weneed_routing_core::ResolveError::failed("no dns"))
            }
        }
        CoreInstanceBuilder::new(plan, NoDns, FirstAddress, default_platform(), test_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .unwrap()
    };
    builder.start().unwrap()
}

fn read_http_head<R: Read>(stream: &mut R) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..pos + 4]).into_owned();
            let status = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let rest = raw[pos + 4..].to_vec();
            return Ok((status, head, rest));
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP headers",
            ));
        }
        raw.extend_from_slice(&buf[..n]);
    }
}

fn socks5_connect_handshake(stream: &mut TcpStream, host_bytes: &[u8], atyp: u8, port: u16) {
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).unwrap();
    assert_eq!(method, [0x05, 0x00]);
    let mut req = Vec::with_capacity(8 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, atyp]);
    if atyp == 0x03 {
        req.push(u8::try_from(host_bytes.len()).unwrap());
    }
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).unwrap();
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr[0], 0x05);
    assert_eq!(hdr[1], 0x00, "SOCKS5 connect failed with rep={}", hdr[1]);
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).unwrap();
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).unwrap();
            let mut rest = vec![0u8; usize::from(l[0]) + 2];
            stream.read_exact(&mut rest).unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).unwrap();
        }
        other => panic!("unexpected SOCKS5 atyp {other}"),
    }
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
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut tls = StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        let _ = tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(tls)
}

fn spawn_tcp_echo(
    tag: &'static str,
    stop: Arc<AtomicBool>,
) -> (u16, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    hits_ref.fetch_add(1, Ordering::Relaxed);
                    workers.push(thread::spawn(move || {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let _ = tag;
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
    (port, hits, handle)
}

fn build_client_hello_wire(sni: &str) -> Vec<u8> {
    let ext_payload = {
        let name = sni.as_bytes();
        let entry_len = 1 + 2 + name.len();
        let mut sni_ext = Vec::with_capacity(4 + 2 + entry_len);
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&u16::try_from(2 + entry_len).unwrap().to_be_bytes());
        sni_ext.extend_from_slice(&u16::try_from(entry_len).unwrap().to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        sni_ext.extend_from_slice(name);
        sni_ext
    };
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xAB; 32]); // random
    body.push(0x00); // session id len = 0
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len = 2
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // compression len = 1
    body.push(0x00); // null compression
    body.extend_from_slice(&u16::try_from(ext_payload.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&ext_payload);

    let body_len = body.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01); // ClientHello
    hs.push(u8::try_from((body_len >> 16) & 0xFF).unwrap());
    hs.push(u8::try_from((body_len >> 8) & 0xFF).unwrap());
    hs.push(u8::try_from(body_len & 0xFF).unwrap());
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Windows registry snapshot, apply, restore, and reload handoff test"
)]
fn system_proxy_registry_snapshot_apply_restore_and_reload_handoff() {
    #[cfg(not(windows))]
    let _scope = enter_test_registry_key("HKCU\\Software\\WeneedCoreTest179_nonwin");

    #[cfg(windows)]
    {
        assert!(WindowsRegistryProxyBackend::for_key("invalid\\path").is_err());

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let unit_key = format!("HKCU\\Software\\WeneedCoreTest179_{pid}_{nanos}_u");
        let core_key = format!("HKCU\\Software\\WeneedCoreTest179_{pid}_{nanos}_c");

        let backend = Arc::new(WindowsRegistryProxyBackend::for_key(&unit_key).unwrap());
        backend
            .delete_test_key()
            .expect("pre-clean absent HKCU unit test key");
        // Seed baseline Windows registry values.
        backend
            .write_attr(ProxyAttr::ProxyEnable, Some(ProxyValue::Dword(1)))
            .unwrap();
        backend
            .write_attr(ProxyAttr::ProxyServer, Some(ProxyValue::String("legacy.local:7777")))
            .unwrap();
        backend
            .write_attr(ProxyAttr::ProxyOverride, Some(ProxyValue::String("<local>")))
            .unwrap();

        let sp_cfg = load_core_config_json(
            r#"{
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "systemProxy": {
                        "enabled": true,
                        "inbound": "http-in",
                        "protocol": "http",
                        "bypass": ["localhost", "127.0.0.1"]
                    }
                },
                "inbound": [
                    {"tag": "http-in", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18080}}
                ],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .unwrap();
        let plan1 = sp_cfg.system_proxy().unwrap();
        let guard1 = SystemProxyGuard::apply_with_backend(plan1, backend.clone(), None).unwrap();
        let st1 = backend.read_state().unwrap();
        assert_eq!(st1.proxy_enable, Some(1));
        assert_eq!(st1.proxy_server.as_deref(), Some("127.0.0.1:18080"));
        assert_eq!(st1.proxy_override.as_deref(), Some("localhost;127.0.0.1"));

        // External change preservation: mutate ProxyServer externally, verify restore skips clobbering it.
        backend
            .write_attr(ProxyAttr::ProxyServer, Some(ProxyValue::String("external:9999")))
            .unwrap();
        drop(guard1);
        let st_after_ext = backend.read_state().unwrap();
        assert_eq!(st_after_ext.proxy_server.as_deref(), Some("external:9999"));
        assert_eq!(st_after_ext.proxy_override.as_deref(), Some("<local>"));
        backend
            .delete_test_key()
            .expect("cleanup HKCU unit test key");

        // Full CoreReloadHost lifecycle with enter_test_registry_key + atomic reload handoff.
        let core_backend = WindowsRegistryProxyBackend::for_key(&core_key).unwrap();
        core_backend
            .delete_test_key()
            .expect("pre-clean absent HKCU core test key");
        core_backend
            .write_attr(ProxyAttr::ProxyEnable, Some(ProxyValue::Dword(1)))
            .unwrap();
        core_backend
            .write_attr(ProxyAttr::ProxyServer, Some(ProxyValue::String("legacy.local:7777")))
            .unwrap();
        core_backend
            .write_attr(ProxyAttr::ProxyOverride, Some(ProxyValue::String("<local>")))
            .unwrap();

        let dir = temp_dir("sysproxy");
        let p1 = free_v4_port();
        let p2 = free_v4_port();
        let cfg1 = format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "systemProxy": {{
                        "enabled": true,
                        "inbound": "http-in",
                        "protocol": "http",
                        "bypass": ["localhost", "127.0.0.1"]
                    }}
                }},
                "inbound": [
                    {{"tag": "http-in", "protocol": "http", "listen": {{"address": "127.0.0.1", "port": {p1}}}}}
                ],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        );
        let cfg2 = format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "systemProxy": {{
                        "enabled": true,
                        "inbound": "http-in",
                        "protocol": "http"
                    }}
                }},
                "inbound": [
                    {{"tag": "http-in", "protocol": "http", "listen": {{"address": "127.0.0.1", "port": {p2}}}}}
                ],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        );

        let _scope = enter_test_registry_key(&core_key);
        assert_eq!(
            active_windows_reg_key_for_test().as_deref(),
            Some(core_key.as_str())
        );

        let plan1 = load_core_config_json_at(&cfg1, &dir).unwrap();
        let lc1 = plan1.lifecycle();
        let active1 = start_native_core(&cfg1, &dir);
        let st_active1 = core_backend.read_state().unwrap();
        assert_eq!(st_active1.proxy_enable, Some(1));
        assert_eq!(
            st_active1.proxy_server.as_deref(),
            Some(format!("127.0.0.1:{p1}").as_str())
        );
        assert_eq!(st_active1.proxy_override.as_deref(), Some("localhost;127.0.0.1"));

        let mut host = CoreReloadHost::new(active1, lc1);
        let dir2 = dir.clone();
        let _snap = host
            .reload_with(CoreReloadOptions::default(), move || {
                let plan2 = load_core_config_json_at(&cfg2, &dir2).unwrap();
                let lc2 = plan2.lifecycle();
                let prepared = ConfiguredCoreInstanceBuilder::new(
                    plan2,
                    FirstAddress,
                    default_platform(),
                    test_policy(),
                )
                .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
                .prepare()?;
                Ok((prepared, lc2))
            })
            .unwrap();

        // Wait for retired generation drain so any clobber bug would manifest right now.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while host.snapshot().draining_generations > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for retired generation drain"
            );
            thread::sleep(Duration::from_millis(25));
        }

        let st_active2 = core_backend.read_state().unwrap();
        assert_eq!(st_active2.proxy_enable, Some(1));
        assert_eq!(
            st_active2.proxy_server.as_deref(),
            Some(format!("127.0.0.1:{p2}").as_str())
        );
        assert_eq!(
            st_active2.proxy_override.as_deref(),
            Some(crate::system_proxy::DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS)
        );

        let p3 = free_v4_port();
        let cfg3 = format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "systemProxy": {{
                        "enabled": true,
                        "inbound": "http-in",
                        "protocol": "http",
                        "bypass": []
                    }}
                }},
                "inbound": [
                    {{"tag": "http-in", "protocol": "http", "listen": {{"address": "127.0.0.1", "port": {p3}}}}}
                ],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        );
        let dir3 = dir.clone();
        let _snap3 = host
            .reload_with(CoreReloadOptions::default(), move || {
                let plan3 = load_core_config_json_at(&cfg3, &dir3).unwrap();
                let lc3 = plan3.lifecycle();
                let prepared = ConfiguredCoreInstanceBuilder::new(
                    plan3,
                    FirstAddress,
                    default_platform(),
                    test_policy(),
                )
                .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
                .prepare()?;
                Ok((prepared, lc3))
            })
            .unwrap();
        let st_active3 = core_backend.read_state().unwrap();
        assert_eq!(st_active3.proxy_override.as_deref(), Some(""));

        let (_ctrl, report_res) = host.shutdown_and_take_control();
        let report = report_res.unwrap().unwrap();
        assert!(report.is_clean(), "reload host shutdown was not clean: {report:?}");

        let st_restored = core_backend.read_state().unwrap();
        assert_eq!(st_restored.proxy_enable, Some(1));
        assert_eq!(st_restored.proxy_server.as_deref(), Some("legacy.local:7777"));
        assert_eq!(st_restored.proxy_override.as_deref(), Some("<local>"));

        core_backend
            .delete_test_key()
            .expect("cleanup HKCU core test key");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn proxy_protocol_v1_v2_and_unknown_local() {
    let dst_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
    let src_v4 = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 54321));
    let src_mapped = SocketAddr::from((
        IpAddr::V6(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped()),
        54321,
    ));
    let dst_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 8443));
    let src_v6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 60000));

    // Version 0 -> empty.
    let v0 = encode_proxy_protocol_header(0, Some(src_v4), dst_v4);
    assert!(v0.bytes.is_empty() && v0.fallback_reason.is_none());

    // Version 1 IPv4 + canonicalized IPv4-mapped IPv6.
    let v1_v4 = encode_proxy_protocol_header(1, Some(src_v4), dst_v4);
    assert_eq!(v1_v4.fallback_reason, None);
    assert_eq!(v1_v4.bytes, b"PROXY TCP4 127.0.0.2 127.0.0.1 54321 8080\r\n");
    let v1_mapped = encode_proxy_protocol_header(1, Some(src_mapped), dst_v4);
    assert_eq!(v1_mapped.bytes, v1_v4.bytes);

    // Version 1 IPv6.
    let v1_v6 = encode_proxy_protocol_header(1, Some(src_v6), dst_v6);
    assert_eq!(v1_v6.fallback_reason, None);
    assert_eq!(
        v1_v6.bytes,
        b"PROXY TCP6 2001:db8::2 ::1 60000 8443\r\n"
    );

    // Version 1 fallbacks (missing, unspecified, mixed-family) -> PROXY UNKNOWN\r\n.
    for src in [
        None,
        Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 1234))),
        Some(src_v6),
    ] {
        let fb = encode_proxy_protocol_header(1, src, dst_v4);
        assert!(fb.fallback_reason.is_some());
        assert_eq!(fb.bytes, b"PROXY UNKNOWN\r\n");
    }

    // Version 2 IPv4 (28 bytes).
    let sig = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";
    let v2_v4 = encode_proxy_protocol_header(2, Some(src_v4), dst_v4);
    assert_eq!(v2_v4.fallback_reason, None);
    assert_eq!(v2_v4.bytes.len(), 28);
    assert_eq!(&v2_v4.bytes[..12], sig);
    assert_eq!(&v2_v4.bytes[12..16], &[0x21, 0x11, 0x00, 0x0C]);
    assert_eq!(&v2_v4.bytes[16..20], &[127, 0, 0, 2]);
    assert_eq!(&v2_v4.bytes[20..24], &[127, 0, 0, 1]);
    assert_eq!(&v2_v4.bytes[24..26], &54321u16.to_be_bytes());
    assert_eq!(&v2_v4.bytes[26..28], &8080u16.to_be_bytes());

    // Version 2 IPv6 (52 bytes).
    let v2_v6 = encode_proxy_protocol_header(2, Some(src_v6), dst_v6);
    assert_eq!(v2_v6.fallback_reason, None);
    assert_eq!(v2_v6.bytes.len(), 52);
    assert_eq!(&v2_v6.bytes[..12], sig);
    assert_eq!(&v2_v6.bytes[12..16], &[0x21, 0x21, 0x00, 0x24]);

    // Version 2 fallbacks -> LOCAL (16 bytes).
    for src in [
        None,
        Some(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 1234))),
        Some(src_v4),
    ] {
        let fb = encode_proxy_protocol_header(2, src, dst_v6);
        assert!(fb.fallback_reason.is_some());
        assert_eq!(fb.bytes.len(), 16);
        assert_eq!(&fb.bytes[..12], sig);
        assert_eq!(&fb.bytes[12..16], &[0x20, 0x00, 0x00, 0x00]);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end HTTP/1.1, HTTP/2, and Freedom proxy-protocol integration test"
)]
fn http_outbound_h1_h2_and_freedom_proxy_protocol() {
    const H1_PAYLOAD: &[u8; 7] = b"ping-h1";
    let dir = temp_dir("http-pp");
    let (ca_pem, _ca_der, _leaf_pem, leaf_der, _key_pem, key_der) =
        build_ca_and_leaf(&["h2.local"]);
    std::fs::write(dir.join("ca.crt"), &ca_pem).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    // 1. Mock HTTP/1.1 CONNECT proxy asserting UTF-8 Basic auth and multi-value headers.
    let h1_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    h1_listener.set_nonblocking(true).unwrap();
    let h1_port = h1_listener.local_addr().unwrap().port();
    let expected_auth = format!("Basic {}", Base64::encode_string("utf8-\u{7528}\u{6237}:\u{5bc6}\u{7801}-h1".as_bytes()));
    let h1_heads = Arc::new(Mutex::new(Vec::<String>::new()));
    let h1_heads_ref = Arc::clone(&h1_heads);
    let stop_h1 = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        while !stop_h1.load(Ordering::Acquire) {
            match h1_listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    let (_, head, leftover) = read_http_head(&mut s).unwrap();
                    h1_heads_ref.lock().unwrap().push(head);
                    s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .unwrap();
                    // Finish the one expected exchange without waiting for an idle read timeout.
                    let mut payload = [0; H1_PAYLOAD.len()];
                    payload[..leftover.len()].copy_from_slice(&leftover);
                    s.read_exact(&mut payload[leftover.len()..]).unwrap();
                    assert_eq!(&payload, H1_PAYLOAD);
                    s.write_all(&payload).unwrap();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    }));

    // 2. Mock HTTP/2 TLS CONNECT proxy server (verifying h2 connection reuse across 2 requests).
    let h2_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let h2_port = h2_listener.local_addr().unwrap().port();
    let h2_tcp_conns = Arc::new(AtomicUsize::new(0));
    let h2_streams = Arc::new(AtomicUsize::new(0));
    let h2_tcp_ref = Arc::clone(&h2_tcp_conns);
    let h2_streams_ref = Arc::clone(&h2_streams);
    let (h2_ready_tx, h2_ready_rx) = std::sync::mpsc::channel();
    let stop_h2 = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            )
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let tls_cfg = Arc::new(tls_cfg);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            h2_listener.set_nonblocking(true).unwrap();
            let async_listener = tokio::net::TcpListener::from_std(h2_listener).unwrap();
            let _ = h2_ready_tx.send(());
            while !stop_h2.load(Ordering::Acquire) {
                tokio::select! {
                    biased;
                    res = async_listener.accept() => {
                        if let Ok((sock, _)) = res {
                            h2_tcp_ref.fetch_add(1, Ordering::Relaxed);
                            let scfg = Arc::clone(&tls_cfg);
                            let scnt = Arc::clone(&h2_streams_ref);
                            tokio::spawn(async move {
                                let conn = ServerConnection::new(scfg).unwrap();
                                let mut tls = RustlsAsyncStream::new(sock, conn);
                                if tls.complete_server_handshake().await.is_err() {
                                    return;
                                }
                                let Ok(mut h2) = h2::server::handshake(tls).await else {
                                    return;
                                };
                                while let Some(Ok((req, mut respond))) = h2.accept().await {
                                    scnt.fetch_add(1, Ordering::Relaxed);
                                    assert_eq!(req.method(), http::Method::CONNECT);
                                    let mut body = req.into_body();
                                    let resp = http::Response::builder().status(200).body(()).unwrap();
                                    let mut send = respond.send_response(resp, false).unwrap();
                                    tokio::spawn(async move {
                                        while let Some(Ok(chunk)) = body.data().await {
                                            let _ = body.flow_control().release_capacity(chunk.len());
                                            if send.send_data(chunk, false).is_err() {
                                                break;
                                            }
                                        }
                                        let _ = send.send_data(Bytes::new(), true);
                                    });
                                }
                            });
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
        });
    }));
    h2_ready_rx.recv_timeout(LOOPBACK_TIMEOUT).unwrap();

    // 3. Raw TCP backends capturing Proxy Protocol v1 and v2 headers before payload.
    let pp1_captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let pp1_ref = Arc::clone(&pp1_captured);
    let pp1_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    pp1_listener.set_nonblocking(true).unwrap();
    let pp1_port = pp1_listener.local_addr().unwrap().port();
    let stop_pp1 = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        while !stop_pp1.load(Ordering::Acquire) {
            match pp1_listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 256];
                    while !buf.windows(2).any(|w| w == b"\r\n") {
                        let Ok(n) = s.read(&mut tmp) else { break };
                        if n == 0 { break; }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let nl = buf.windows(2).position(|w| w == b"\r\n").unwrap();
                    pp1_ref.lock().unwrap().push(buf[..nl + 2].to_vec());
                    s.write_all(&buf[nl + 2..]).unwrap();
                    while let Ok(n) = s.read(&mut tmp) {
                        if n == 0 || s.write_all(&tmp[..n]).is_err() { break; }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    }));

    let pp2_captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let pp2_ref = Arc::clone(&pp2_captured);
    let pp2_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    pp2_listener.set_nonblocking(true).unwrap();
    let pp2_port = pp2_listener.local_addr().unwrap().port();
    let stop_pp2 = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        while !stop_pp2.load(Ordering::Acquire) {
            match pp2_listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    let mut hdr = [0u8; 28];
                    s.read_exact(&mut hdr).unwrap();
                    pp2_ref.lock().unwrap().push(hdr.to_vec());
                    let mut tmp = [0u8; 256];
                    while let Ok(n) = s.read(&mut tmp) {
                        if n == 0 || s.write_all(&tmp[..n]).is_err() { break; }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    }));

    let mixed_port = free_v4_port();
    let target_h1_port = 19101u16;
    let target_h2_port = 19102u16;
    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "dns": {{
                "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"h1.target": "127.0.0.1", "h2.target": "127.0.0.1"}}}}}}],
                "final": "h"
            }},
            "inbound": [
                {{"tag": "mixed-in", "protocol": "mixed", "listen": {{"address": "127.0.0.1", "port": {mixed_port}}}, "settings": {{"udpRelay": false}}}}
            ],
            "outbound": [
                {{
                    "tag": "h1-out", "protocol": "http",
                    "server": {{"address": "127.0.0.1", "port": {h1_port}}},
                    "settings": {{
                        "httpVersion": "h1",
                        "username": "utf8-\u7528\u6237",
                        "password": "\u5bc6\u7801-h1",
                        "headers": {{"X-Custom": ["val-1", "val-2"]}}
                    }}
                }},
                {{
                    "tag": "h2-out", "protocol": "http",
                    "server": {{"address": "127.0.0.1", "port": {h2_port}}},
                    "settings": {{"httpVersion": "h2"}},
                    "security": {{
                        "type": "tls",
                        "settings": {{
                            "serverName": "h2.local",
                            "alpn": ["h2"],
                            "trust": {{"caCertFiles": ["ca.crt"]}},
                            "trustAutoReload": false
                        }}
                    }}
                }},
                {{"tag": "pp1-out", "protocol": "direct", "settings": {{"proxyProtocol": 1}}}},
                {{"tag": "pp2-out", "protocol": "direct", "settings": {{"proxyProtocol": 2}}}}
            ],
            "route": {{
                "rules": [
                    {{"when": {{"dstPort": [{target_h1_port}]}}, "action": {{"type": "route", "outbound": "h1-out"}}}},
                    {{"when": {{"dstPort": [{target_h2_port}]}}, "action": {{"type": "route", "outbound": "h2-out"}}}},
                    {{"when": {{"dstPort": [{pp1_port}]}}, "action": {{"type": "route", "outbound": "pp1-out"}}}},
                    {{"when": {{"dstPort": [{pp2_port}]}}, "action": {{"type": "route", "outbound": "pp2-out"}}}}
                ],
                "final": "pp1-out"
            }}
        }}"#
    );

    let inst = start_native_core(&cfg, &dir);
    let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, mixed_port));

    // A) H1 outbound test.
    {
        let mut s = TcpStream::connect(proxy_addr).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        socks5_connect_handshake(&mut s, b"h1.target", 0x03, target_h1_port);
        s.write_all(H1_PAYLOAD).unwrap();
        let mut got = [0u8; H1_PAYLOAD.len()];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, H1_PAYLOAD);
    }
    let h1_log = h1_heads.lock().unwrap();
    assert_eq!(h1_log.len(), 1);
    assert!(h1_log[0].starts_with(&format!("CONNECT h1.target:{target_h1_port} HTTP/1.1")));
    assert!(h1_log[0].contains(&format!("Proxy-Authorization: {expected_auth}")));
    assert!(h1_log[0].contains("X-Custom: val-1") && h1_log[0].contains("X-Custom: val-2"));

    // B) H2 TLS CONNECT outbound + connection pool reuse across 2 sequential requests.
    for payload in [b"h2-first-1".as_slice(), b"h2-second2".as_slice()] {
        let mut s = TcpStream::connect(proxy_addr).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        socks5_connect_handshake(&mut s, b"h2.target", 0x03, target_h2_port);
        s.write_all(payload).unwrap();
        let mut got = vec![0u8; payload.len()];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, payload);
    }
    assert_eq!(h2_streams.load(Ordering::Relaxed), 2);
    assert_eq!(h2_tcp_conns.load(Ordering::Relaxed), 1, "H2 pool did not reuse TLS connection");

    // C) Direct PPv1 and PPv2 tests.
    let pp1_client_port;
    {
        let mut s = TcpStream::connect(proxy_addr).unwrap();
        pp1_client_port = s.local_addr().unwrap().port();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        socks5_connect_handshake(&mut s, &[127, 0, 0, 1], 0x01, pp1_port);
        s.write_all(b"pp1-data").unwrap();
        let mut got = [0u8; 8];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"pp1-data");
    }
    let pp1_line = String::from_utf8(pp1_captured.lock().unwrap()[0].clone()).unwrap();
    assert_eq!(
        pp1_line,
        format!("PROXY TCP4 127.0.0.1 127.0.0.1 {pp1_client_port} {pp1_port}\r\n")
    );

    let pp2_client_port;
    {
        let mut s = TcpStream::connect(proxy_addr).unwrap();
        pp2_client_port = s.local_addr().unwrap().port();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        socks5_connect_handshake(&mut s, &[127, 0, 0, 1], 0x01, pp2_port);
        s.write_all(b"pp2-data").unwrap();
        let mut got = [0u8; 8];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"pp2-data");
    }
    let pp2_hdr = &pp2_captured.lock().unwrap()[0];
    assert_eq!(&pp2_hdr[..16], b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21\x11\x00\x0C");
    assert_eq!(&pp2_hdr[16..20], &[127, 0, 0, 1]);
    assert_eq!(&pp2_hdr[20..24], &[127, 0, 0, 1]);
    assert_eq!(&pp2_hdr[24..26], &pp2_client_port.to_be_bytes());
    assert_eq!(&pp2_hdr[26..28], &pp2_port.to_be_bytes());

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "unclean shutdown: {report:?}");
    assert!(report.native_raw_socks().unwrap().resource_cleanup_clean);

    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end SOCKS4/4a/5 and UoT v1/v2 outbound integration test"
)]
fn socks_outbounds_4_4a_5_and_udp_native_uot() {
    let dir = temp_dir("socks-out");
    let (ca_pem, _ca_der, _leaf_pem, leaf_der, _key_pem, key_der) =
        build_ca_and_leaf(&["socks.local"]);
    std::fs::write(dir.join("ca.crt"), &ca_pem).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    // 1. Mock SOCKS4 IPv4 server.
    let s4_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s4_listener.set_nonblocking(true).unwrap();
    let s4_port = s4_listener.local_addr().unwrap().port();
    let s4_reqs = Arc::new(Mutex::new(Vec::<(Ipv4Addr, u16, String)>::new()));
    let s4_reqs_ref = Arc::clone(&s4_reqs);
    let stop_s4 = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        while !stop_s4.load(Ordering::Acquire) {
            match s4_listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    let mut hdr = [0u8; 8];
                    s.read_exact(&mut hdr).unwrap();
                    assert_eq!(hdr[0], 0x04);
                    assert_eq!(hdr[1], 0x01);
                    let port = u16::from_be_bytes([hdr[2], hdr[3]]);
                    let ip = Ipv4Addr::new(hdr[4], hdr[5], hdr[6], hdr[7]);
                    let mut uid = Vec::new();
                    let mut b = [0u8; 1];
                    loop {
                        s.read_exact(&mut b).unwrap();
                        if b[0] == 0 { break; }
                        uid.push(b[0]);
                    }
                    s4_reqs_ref
                        .lock()
                        .unwrap()
                        .push((ip, port, String::from_utf8(uid).unwrap()));
                    s.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).unwrap();
                    let mut tmp = [0u8; 256];
                    while let Ok(n) = s.read(&mut tmp) {
                        if n == 0 || s.write_all(&tmp[..n]).is_err() { break; }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    }));

    // 2. Mock SOCKS4a domain server.
    let socks4a_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socks4a_listener.set_nonblocking(true).unwrap();
    let socks4a_port = socks4a_listener.local_addr().unwrap().port();
    let socks4a_reqs = Arc::new(Mutex::new(Vec::<(String, u16, String)>::new()));
    let socks4a_ref = Arc::clone(&socks4a_reqs);
    let stop_socks4a = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        while !stop_socks4a.load(Ordering::Acquire) {
            match socks4a_listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    let mut hdr = [0u8; 8];
                    s.read_exact(&mut hdr).unwrap();
                    assert_eq!(&hdr[0..2], &[0x04, 0x01]);
                    assert_eq!(&hdr[4..8], &[0, 0, 0, 1]);
                    let port = u16::from_be_bytes([hdr[2], hdr[3]]);
                    let mut read_cstr = || {
                        let mut out = Vec::new();
                        let mut b = [0u8; 1];
                        loop {
                            s.read_exact(&mut b).unwrap();
                            if b[0] == 0 { break; }
                            out.push(b[0]);
                        }
                        String::from_utf8(out).unwrap()
                    };
                    let uid = read_cstr();
                    let host = read_cstr();
                    socks4a_ref.lock().unwrap().push((host, port, uid));
                    s.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).unwrap();
                    let mut tmp = [0u8; 256];
                    while let Ok(n) = s.read(&mut tmp) {
                        if n == 0 || s.write_all(&tmp[..n]).is_err() { break; }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    }));

    // 3. Mock SOCKS5 server handling both username/password TCP CONNECT (0x01) and UDP ASSOCIATE (0x03).
    let s5_tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s5_tcp.set_nonblocking(true).unwrap();
    let s5_native_port = s5_tcp.local_addr().unwrap().port();
    let s5_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    s5_udp.set_nonblocking(true).unwrap();
    let s5_udp_port = s5_udp.local_addr().unwrap().port();
    let stop_nat = Arc::clone(&stop);
    let stop_nat_u = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_nat.load(Ordering::Acquire) {
            match s5_tcp.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    workers.push(thread::spawn(move || {
                        let mut gh = [0u8; 2];
                        s.read_exact(&mut gh).unwrap();
                        assert_eq!(gh[0], 0x05);
                        let mut methods = vec![0u8; usize::from(gh[1])];
                        s.read_exact(&mut methods).unwrap();
                        assert!(methods.contains(&0x02), "expected user/pass method in {methods:?}");
                        s.write_all(&[0x05, 0x02]).unwrap();
                        let mut uh = [0u8; 2];
                        s.read_exact(&mut uh).unwrap();
                        let mut u = vec![0u8; usize::from(uh[1])];
                        s.read_exact(&mut u).unwrap();
                        let mut pl = [0u8; 1];
                        s.read_exact(&mut pl).unwrap();
                        let mut pw = vec![0u8; usize::from(pl[0])];
                        s.read_exact(&mut pw).unwrap();
                        assert_eq!(u, b"u5");
                        assert_eq!(pw, b"p5");
                        s.write_all(&[0x01, 0x00]).unwrap();
                        let mut cmd = [0u8; 4];
                        s.read_exact(&mut cmd).unwrap();
                        match cmd[3] {
                            0x01 => { let mut b = [0u8; 6]; s.read_exact(&mut b).unwrap(); }
                            0x04 => { let mut b = [0u8; 18]; s.read_exact(&mut b).unwrap(); }
                            0x03 => {
                                let mut l = [0u8; 1];
                                s.read_exact(&mut l).unwrap();
                                let mut b = vec![0u8; usize::from(l[0]) + 2];
                                s.read_exact(&mut b).unwrap();
                            }
                            other => panic!("unexpected cmd atyp {other}"),
                        }
                        if cmd[1] == 0x03 {
                            let mut rep = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
                            rep.extend_from_slice(&s5_udp_port.to_be_bytes());
                            s.write_all(&rep).unwrap();
                            let mut drain = [0u8; 16];
                            while s.read(&mut drain).is_ok_and(|n| n > 0) {}
                        } else if cmd[1] == 0x01 {
                            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).unwrap();
                            let mut tmp = [0u8; 256];
                            while let Ok(n) = s.read(&mut tmp) {
                                if n == 0 || s.write_all(&tmp[..n]).is_err() { break; }
                            }
                        } else {
                            panic!("unexpected SOCKS5 cmd {}", cmd[1]);
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    }));
    handles.push(thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !stop_nat_u.load(Ordering::Acquire) {
            match s5_udp.recv_from(&mut buf) {
                Ok((n, src)) => {
                    let pkt = &buf[..n];
                    assert!(pkt.len() > 10 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0);
                    let _ = s5_udp.send_to(pkt, src);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    }));

    // 4. Mock SOCKS5 sing-UoTv1 server.
    let uot1_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    uot1_listener.set_nonblocking(true).unwrap();
    let uot1_port = uot1_listener.local_addr().unwrap().port();
    let stop_uot1 = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        while !stop_uot1.load(Ordering::Acquire) {
            match uot1_listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    let mut gh = [0u8; 2];
                    s.read_exact(&mut gh).unwrap();
                    assert_eq!(gh[0], 0x05);
                    let mut methods = vec![0u8; usize::from(gh[1])];
                    s.read_exact(&mut methods).unwrap();
                    s.write_all(&[0x05, 0x00]).unwrap();
                    let mut ch = [0u8; 5];
                    s.read_exact(&mut ch).unwrap();
                    assert_eq!(&ch[..4], &[0x05, 0x01, 0x00, 0x03]);
                    let mut d = vec![0u8; usize::from(ch[4]) + 2];
                    s.read_exact(&mut d).unwrap();
                    assert_eq!(&d[..d.len() - 2], b"sp.udp-over-tcp.arpa");
                    s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).unwrap();
                    // Read UoTv1 frame: atyp(1) + addr + port(2) + len(2) + payload, echo it back.
                    let mut atyp = [0u8; 1];
                    while s.read_exact(&mut atyp).is_ok() {
                        assert_eq!(atyp[0], 0x00);
                        let mut addr_port_len = [0u8; 8];
                        s.read_exact(&mut addr_port_len).unwrap();
                        let plen = u16::from_be_bytes([addr_port_len[6], addr_port_len[7]]);
                        let mut payload = vec![0u8; usize::from(plen)];
                        s.read_exact(&mut payload).unwrap();
                        s.write_all(&[0x00]).unwrap();
                        s.write_all(&addr_port_len).unwrap();
                        s.write_all(&payload).unwrap();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    }));

    // 5. Mock SOCKS5 sing-UoTv2 over TLS server.
    let uot2_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let uot2_port = uot2_listener.local_addr().unwrap().port();
    let stop_uot2 = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let scfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf_der)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
                )
                .unwrap(),
        );
        uot2_listener.set_nonblocking(true).unwrap();
        while !stop_uot2.load(Ordering::Acquire) {
            match uot2_listener.accept() {
                Ok((sock, _)) => {
                    sock.set_nonblocking(false).unwrap();
                    let _ = sock.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                    let conn = ServerConnection::new(Arc::clone(&scfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, sock);
                    while tls.conn.is_handshaking() {
                        if tls.conn.complete_io(&mut tls.sock).is_err() {
                            return;
                        }
                    }
                    let mut gh = [0u8; 2];
                    tls.read_exact(&mut gh).unwrap();
                    assert_eq!(gh[0], 0x05);
                    let mut methods = vec![0u8; usize::from(gh[1])];
                    tls.read_exact(&mut methods).unwrap();
                    tls.write_all(&[0x05, 0x00]).unwrap();
                    let mut ch = [0u8; 5];
                    tls.read_exact(&mut ch).unwrap();
                    assert_eq!(&ch[..4], &[0x05, 0x01, 0x00, 0x03]);
                    let mut d = vec![0u8; usize::from(ch[4]) + 2];
                    tls.read_exact(&mut d).unwrap();
                    assert_eq!(&d[..d.len() - 2], b"sp.v2.udp-over-tcp.arpa");
                    tls.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .unwrap();
                    let mut is_conn = [0u8; 1];
                    tls.read_exact(&mut is_conn).unwrap();
                    assert_eq!(is_conn[0], 0x01);
                    let mut atyp = [0u8; 1];
                    tls.read_exact(&mut atyp).unwrap();
                    assert_eq!(atyp[0], 0x01);
                    let mut rest = [0u8; 6];
                    tls.read_exact(&mut rest).unwrap();
                    let mut lb = [0u8; 2];
                    while tls.read_exact(&mut lb).is_ok() {
                        let plen = u16::from_be_bytes(lb);
                        let mut payload = vec![0u8; usize::from(plen)];
                        tls.read_exact(&mut payload).unwrap();
                        tls.write_all(&lb).unwrap();
                        tls.write_all(&payload).unwrap();
                        tls.flush().unwrap();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    }));

    let mixed_port = free_v4_port();
    let udp_nat_in = free_v4_udp_port();
    let udp_uot1_in = free_v4_udp_port();
    let udp_uot2_in = free_v4_udp_port();
    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "dns": {{
                "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"local.test": "127.0.0.1"}}}}}}],
                "final": "h"
            }},
            "inbound": [
                {{"tag": "mixed-in", "protocol": "mixed", "listen": {{"address": "127.0.0.1", "port": {mixed_port}}}, "settings": {{"udpRelay": false}}}},
                {{"tag": "udp-nat", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {udp_nat_in}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": 19203, "udpTimeoutSecs": 5}}}},
                {{"tag": "udp-uot1", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {udp_uot1_in}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": 19204, "udpTimeoutSecs": 5}}}},
                {{"tag": "udp-uot2", "protocol": "direct", "listen": {{"address": "127.0.0.1", "port": {udp_uot2_in}, "networks": ["udp"]}}, "settings": {{"overrideAddress": "127.0.0.1", "overridePort": 19205, "udpTimeoutSecs": 5}}}}
            ],
            "outbound": [
                {{"tag": "s4", "protocol": "socks", "server": {{"address": "127.0.0.1", "port": {s4_port}}}, "settings": {{"version": "4", "username": "u4", "udpRelay": false}}}},
                {{"tag": "s4a", "protocol": "socks", "server": {{"address": "127.0.0.1", "port": {socks4a_port}}}, "settings": {{"version": "4a", "username": "u4a", "udpRelay": false}}}},
                {{"tag": "s5-native", "protocol": "socks", "server": {{"address": "127.0.0.1", "port": {s5_native_port}}}, "settings": {{"version": "5", "username": "u5", "password": "p5", "udpRelay": true, "udpEncoding": "native"}}}},
                {{"tag": "s5-uot1", "protocol": "socks", "server": {{"address": "127.0.0.1", "port": {uot1_port}}}, "settings": {{"version": "5", "udpRelay": true, "udpEncoding": "sing-UoTv1"}}}},
                {{"tag": "s5-uot2", "protocol": "socks", "server": {{"address": "127.0.0.1", "port": {uot2_port}}}, "settings": {{"version": "5", "udpRelay": true, "udpEncoding": "sing-UoTv2"}}, "security": {{"type": "tls", "settings": {{"serverName": "socks.local", "trust": {{"caCertFiles": ["ca.crt"]}}, "trustAutoReload": false}}}}}}
            ],
            "route": {{
                "rules": [
                    {{"when": {{"dstPort": [19201]}}, "action": {{"type": "route", "outbound": "s4"}}}},
                    {{"when": {{"dstPort": [19202]}}, "action": {{"type": "route", "outbound": "s4a"}}}},
                    {{"when": {{"dstPort": [19206]}}, "action": {{"type": "route", "outbound": "s5-native"}}}},
                    {{"when": {{"dstPort": [19203]}}, "action": {{"type": "route", "outbound": "s5-native"}}}},
                    {{"when": {{"dstPort": [19204]}}, "action": {{"type": "route", "outbound": "s5-uot1"}}}},
                    {{"when": {{"dstPort": [19205]}}, "action": {{"type": "route", "outbound": "s5-uot2"}}}}
                ],
                "final": "s4"
            }}
        }}"#
    );

    let inst = start_native_core(&cfg, &dir);
    let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, mixed_port));

    // TCP via SOCKS4 (IPv4), SOCKS4a (domain preserved on wire), and SOCKS5 (TCP + user/pass).
    {
        let mut s = TcpStream::connect(proxy_addr).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        socks5_connect_handshake(&mut s, &[127, 0, 0, 1], 0x01, 19201);
        s.write_all(b"s4-ok").unwrap();
        let mut got = [0u8; 5];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"s4-ok");
        assert_eq!(s4_reqs.lock().unwrap()[0], (Ipv4Addr::LOCALHOST, 19201, "u4".to_owned()));
    }
    {
        let mut s = TcpStream::connect(proxy_addr).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        socks5_connect_handshake(&mut s, b"s4a.target", 0x03, 19202);
        s.write_all(b"s4a-ok").unwrap();
        let mut got = [0u8; 6];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"s4a-ok");
        assert_eq!(
            socks4a_reqs.lock().unwrap()[0],
            ("s4a.target".to_owned(), 19202, "u4a".to_owned())
        );
    }
    {
        let mut s = TcpStream::connect(proxy_addr).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        socks5_connect_handshake(&mut s, b"s5tcp.target", 0x03, 19206);
        s.write_all(b"s5tcp-ok").unwrap();
        let mut got = [0u8; 8];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"s5tcp-ok");
    }

    // UDP via direct UDP inbounds -> SOCKS5 outbounds: native, sing-UoTv1, and TLS sing-UoTv2.
    {
        let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client_udp.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        for (in_port, msg) in [
            (udp_nat_in, b"nat-udp".as_slice()),
            (udp_uot1_in, b"uot1-udp".as_slice()),
            (udp_uot2_in, b"uot2-udp".as_slice()),
        ] {
            client_udp
                .send_to(msg, SocketAddr::from((Ipv4Addr::LOCALHOST, in_port)))
                .unwrap();
            let mut rbuf = [0u8; 512];
            let (n, _) = client_udp.recv_from(&mut rbuf).unwrap();
            assert_eq!(&rbuf[..n], msg, "mismatch on udp inbound port {in_port}");
        }
    }

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "unclean shutdown: {report:?}");
    assert!(report.native_raw_socks().unwrap().resource_cleanup_clean);

    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end direct TCP/UDP round-robin, portmap, and sparse inbound test"
)]
fn direct_inbound_tcp_udp_rr_portmap_and_sparse() {
    let dir = temp_dir("direct-in");
    let stop = Arc::new(AtomicBool::new(false));
    let (rr1_port, rr1_hits, h_rr1) = spawn_tcp_echo("rr1", Arc::clone(&stop));
    let (rr2_port, rr2_hits, h_rr2) = spawn_tcp_echo("rr2", Arc::clone(&stop));
    let (pm_port, pm_hits, h_pm) = spawn_tcp_echo("pm", Arc::clone(&stop));
    let (sparse_port, sparse_hits, h_sp) = spawn_tcp_echo("sparse", Arc::clone(&stop));

    let udp_backend = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp_backend.set_nonblocking(true).unwrap();
    let udp_be_port = udp_backend.local_addr().unwrap().port();
    let stop_u = Arc::clone(&stop);
    let h_u = thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_u.load(Ordering::Acquire) {
            match udp_backend.recv_from(&mut buf) {
                Ok((n, src)) => { let _ = udp_backend.send_to(&buf[..n], src); }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    });

    let rr_in_port = free_v4_port();
    let pm_in_mapped = free_v4_port();
    let pm_in_sparse = free_v4_port();
    let udp_in_port = free_v4_udp_port();
    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{
                    "tag": "direct-rr", "protocol": "direct",
                    "listen": {{"address": "127.0.0.1", "port": {rr_in_port}, "networks": ["tcp"]}},
                    "settings": {{"overrideTargets": ["127.0.0.1:{rr1_port}", "127.0.0.1:{rr2_port}"]}}
                }},
                {{
                    "tag": "direct-pm", "protocol": "direct",
                    "listen": [
                        {{"address": "127.0.0.1", "port": {pm_in_mapped}, "networks": ["tcp"]}},
                        {{"address": "127.0.0.1", "port": {pm_in_sparse}, "networks": ["tcp"]}}
                    ],
                    "settings": {{"portMap": {{"{pm_in_mapped}": "127.0.0.1:{pm_port}"}}}}
                }},
                {{
                    "tag": "direct-udp", "protocol": "direct",
                    "listen": {{"address": "127.0.0.1", "port": {udp_in_port}, "networks": ["udp"]}},
                    "settings": {{"overrideAddress": "127.0.0.1", "overridePort": {udp_be_port}, "udpTimeoutSecs": 2}}
                }}
            ],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{
                "rules": [
                    {{"when": {{"dstPort": [{pm_in_sparse}]}}, "action": {{"type": "route", "outbound": "direct", "overrideAddress": "127.0.0.1", "overridePort": {sparse_port}}}}}
                ],
                "final": "direct"
            }}
        }}"#
    );

    let inst = start_native_core(&cfg, &dir);

    // 1. Round-robin across 4 TCP connections -> 2 each on rr1 and rr2.
    for idx in 0..4 {
        let mut s = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, rr_in_port))).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        let msg = format!("rr-{idx}");
        s.write_all(msg.as_bytes()).unwrap();
        let mut got = vec![0u8; msg.len()];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, msg.as_bytes());
    }
    assert_eq!(rr1_hits.load(Ordering::Relaxed), 2);
    assert_eq!(rr2_hits.load(Ordering::Relaxed), 2);

    // 2. portMap hit + sparse miss synthesizing socket_local_port.
    {
        let mut s = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, pm_in_mapped))).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(b"pm-hit").unwrap();
        let mut got = [0u8; 6];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"pm-hit");
        assert_eq!(pm_hits.load(Ordering::Relaxed), 1);
    }
    {
        let mut s = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, pm_in_sparse))).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(b"pm-miss").unwrap();
        let mut got = [0u8; 7];
        s.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"pm-miss");
        assert_eq!(sparse_hits.load(Ordering::Relaxed), 1);
    }

    // 3. Direct UDP inbound.
    {
        let u = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        u.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        u.send_to(b"direct-udp-ok", SocketAddr::from((Ipv4Addr::LOCALHOST, udp_in_port))).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = u.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"direct-udp-ok");
    }

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "unclean shutdown: {report:?}");
    assert!(report.native_raw_socks().unwrap().resource_cleanup_clean);

    stop.store(true, Ordering::Release);
    for h in [h_rr1, h_rr2, h_pm, h_sp, h_u] {
        let _ = h.join();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end SNI router fragmented ClientHello and routing test"
)]
fn sni_router_fragmented_client_hello_and_routes() {
    // Part 1: Pure sniff_client_hello_sni boundary tests (fragmented records, non-TLS, >16 records).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let full_hello = build_client_hello_wire("Frag.Example.com");
        let hs_bytes = &full_hello[5..];
        let mut frag_wire = Vec::new();
        for chunk in hs_bytes.chunks(16) {
            frag_wire.extend_from_slice(&[0x16, 0x03, 0x01]);
            frag_wire.extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
            frag_wire.extend_from_slice(chunk);
        }
        let mut cursor = std::io::Cursor::new(frag_wire.clone());
        let cancel = CancellationToken::new();
        let out = sniff_client_hello_sni(&mut cursor, Duration::from_secs(1), &cancel)
            .await
            .unwrap();
        assert_eq!(
            out,
            SniffOutcome::Sni {
                sni: "Frag.Example.com".to_owned(),
                wire_buf: frag_wire
            }
        );

        let http_bytes = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        let mut http_cur = std::io::Cursor::new(http_bytes.clone());
        assert_eq!(
            sniff_client_hello_sni(&mut http_cur, Duration::from_secs(1), &cancel)
                .await
                .unwrap(),
            SniffOutcome::Fallback { wire_buf: http_bytes }
        );

        let mut many_recs = Vec::new();
        for chunk in hs_bytes.chunks(4).take(17) {
            many_recs.extend_from_slice(&[0x16, 0x03, 0x01]);
            many_recs.extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
            many_recs.extend_from_slice(chunk);
        }
        let mut many_cur = std::io::Cursor::new(many_recs);
        assert!(matches!(
            sniff_client_hello_sni(&mut many_cur, Duration::from_secs(1), &cancel)
                .await
                .unwrap(),
            SniffOutcome::Fallback { .. }
        ));
    });

    // Part 2: Full Core sniRouter live demux tests.
    let dir = temp_dir("sni-router");
    let (_ca_pem, ca_der, leaf_pem, _leaf_der, key_pem, _key_der) =
        build_ca_and_leaf(&["https.test", "vless.test"]);
    std::fs::write(dir.join("leaf.crt"), &leaf_pem).unwrap();
    std::fs::write(dir.join("leaf.key"), &key_pem).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    let (echo_port, _echo_hits, h_echo) = spawn_tcp_echo("echo", Arc::clone(&stop));
    handles.push(h_echo);
    let (inj_port, inj_hits, h_inj) = spawn_tcp_echo("inj", Arc::clone(&stop));
    handles.push(h_inj);

    let spawn_pp_backend = |hdr_len: usize, has_crlf: bool, cap: Arc<Mutex<Vec<Vec<u8>>>>| {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_flag = Arc::clone(&stop);
        let h = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_nonblocking(false).unwrap();
                        let _ = s.set_read_timeout(Some(LOOPBACK_TIMEOUT));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 512];
                        if has_crlf {
                            while !buf.windows(2).any(|w| w == b"\r\n") {
                                let Ok(n) = s.read(&mut tmp) else { break };
                                if n == 0 { break; }
                                buf.extend_from_slice(&tmp[..n]);
                            }
                            let nl = buf.windows(2).position(|w| w == b"\r\n").unwrap();
                            cap.lock().unwrap().push(buf[..nl + 2].to_vec());
                            let _ = s.write_all(&buf[nl + 2..]);
                        } else {
                            let mut hdr = vec![0u8; hdr_len];
                            s.read_exact(&mut hdr).unwrap();
                            cap.lock().unwrap().push(hdr);
                        }
                        while let Ok(n) = s.read(&mut tmp) {
                            if n == 0 || s.write_all(&tmp[..n]).is_err() { break; }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                    Err(_) => break,
                }
            }
        });
        (port, h)
    };

    let wild_pp2_cap = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let (wild_port, h_wild) = spawn_pp_backend(28, false, Arc::clone(&wild_pp2_cap));
    handles.push(h_wild);
    let def_pp1_cap = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let (def_port, h_def) = spawn_pp_backend(0, true, Arc::clone(&def_pp1_cap));
    handles.push(h_def);

    let sni_port = free_v4_port();
    let vless_uuid = "6dec0654-6382-4dfd-a88c-99a21af56925";
    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [
                {{
                    "tag": "sni-front", "protocol": "sniRouter",
                    "listen": {{"address": "127.0.0.1", "port": {sni_port}, "networks": ["tcp"]}},
                    "settings": {{
                        "sniffTimeoutMs": 2000,
                        "rules": [
                            {{"sni": ["*.Wild.Test."], "dest": "127.0.0.1:{wild_port}", "proxyProtocol": 2}},
                            {{"sni": ["https.test"], "inbound": "https-in"}},
                            {{"sni": ["vless.test"], "inbound": "vless-in"}},
                            {{"sni": ["raw.test"], "inbound": "direct-inj"}}
                        ],
                        "default": {{"dest": "127.0.0.1:{def_port}", "proxyProtocol": 1}}
                    }}
                }},
                {{
                    "tag": "https-in", "protocol": "http",
                    "security": {{"type": "tls", "settings": {{"alpn": ["http/1.1"], "certificates": [{{"certFile": "leaf.crt", "keyFile": "leaf.key"}}], "rejectUnknownSni": true}}}}
                }},
                {{
                    "tag": "vless-in", "protocol": "vless",
                    "settings": {{"users": [{{"uuid": "{vless_uuid}"}}], "udpRelay": false}},
                    "security": {{"type": "tls", "settings": {{"certificates": [{{"certFile": "leaf.crt", "keyFile": "leaf.key"}}]}}}},
                    "transport": {{"type": "tcp"}}
                }},
                {{
                    "tag": "direct-inj", "protocol": "direct",
                    "settings": {{"overrideTargets": ["127.0.0.1:{inj_port}"]}}
                }}
            ],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );

    let inst = start_native_core(&cfg, &dir);
    let sni_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, sni_port));

    // A) Split ClientHello write for *.wild.test -> external dest PPv2 with intact wire bytes.
    {
        let hello = build_client_hello_wire("Sub.Wild.Test.");
        let mut s = TcpStream::connect(sni_addr).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(&hello[..12]).unwrap();
        thread::sleep(Duration::from_millis(15));
        s.write_all(&hello[12..]).unwrap();
        let mut echoed = vec![0u8; hello.len()];
        s.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, hello);
        assert_eq!(&wild_pp2_cap.lock().unwrap()[0][..16], b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21\x11\x00\x0C");
    }

    // B) Multi-label a.b.wild.test misses *.wild.test -> hits default PPv1.
    {
        let hello = build_client_hello_wire("a.b.wild.test");
        let mut s = TcpStream::connect(sni_addr).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(&hello).unwrap();
        let mut echoed = vec![0u8; hello.len()];
        s.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, hello);
        let pp1 = String::from_utf8(def_pp1_cap.lock().unwrap()[0].clone()).unwrap();
        assert!(pp1.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "));
    }

    // C) Internal listenerless TLS HTTP inbound.
    {
        let mut tls = tls_connect(sni_addr, ca_der.clone(), "https.test", &[b"http/1.1"]).unwrap();
        let req = format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n");
        tls.write_all(req.as_bytes()).unwrap();
        let (st, _, _) = read_http_head(&mut tls).unwrap();
        assert_eq!(st, 200);
        tls.write_all(b"sni-https-ok").unwrap();
        let mut got = [0u8; 12];
        tls.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"sni-https-ok");
    }

    // D) Internal listenerless TLS VLESS inbound.
    {
        let mut tls = tls_connect(sni_addr, ca_der, "vless.test", &[]).unwrap();
        let uuid_bytes: [u8; 16] = [
            0x6d, 0xec, 0x06, 0x54, 0x63, 0x82, 0x4d, 0xfd,
            0xa8, 0x8c, 0x99, 0xa2, 0x1a, 0xf5, 0x69, 0x25,
        ];
        let header = RequestHeader {
            user_id: uuid_bytes,
            addons: HeaderAddons::default(),
            command: Command::Tcp,
            destination: Some(Destination {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            }),
        };
        let mut wire_hdr = Vec::new();
        encode_request(&mut wire_hdr, &header).unwrap();
        tls.write_all(&wire_hdr).unwrap();
        tls.write_all(b"sni-vless-ok").unwrap();
        tls.flush().unwrap();
        let mut resp = [0u8; 2];
        tls.read_exact(&mut resp).unwrap();
        assert!(decode_response(&mut resp.as_slice()).is_ok());
        let mut got = [0u8; 12];
        tls.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"sni-vless-ok");
    }

    // E) Internal listenerless direct inbound (injected raw.test).
    {
        let hello = build_client_hello_wire("raw.test");
        let mut s = TcpStream::connect(sni_addr).unwrap();
        s.set_read_timeout(Some(LOOPBACK_TIMEOUT)).unwrap();
        s.write_all(&hello).unwrap();
        let mut echoed = vec![0u8; hello.len()];
        s.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, hello);
        assert_eq!(inj_hits.load(Ordering::Relaxed), 1);
    }

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "unclean shutdown: {report:?}");
    assert!(report.native_raw_socks().unwrap().resource_cleanup_clean);

    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
