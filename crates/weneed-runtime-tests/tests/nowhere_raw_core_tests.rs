// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end Core lifecycle and relay tests for the Nowhere (`NW3`) protocol
//! and `nowhereEgress` reverse exit across TLS 1.3 and QUIC v1 carriers, Morph
//! grades/ciphers/preludes, global `pinnedCertSha256Only` verification, multi-port
//! QUIC hopping, UDP fragmentation, `overridePort` routing, hot-reload rollback
//! and convergence, and `vlessReverse + nowhereEgress` co-existence.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use weneed_config_adapter::{
    CoreConfigPlan, NativeLifecyclePlan, NativeLogLevel, parse_native_config_json,
};
use weneed_platform_net::connection_budget::{CoreResourceBudgets, enter_resource_budget_scope};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreInstanceBuilder, CorePrepareError, CoreReloadError, CoreReloadHost, CoreReloadOptions,
    PlatformNetwork, PlatformNetworkCoverage, PreparedCorePlan, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

#[path = "nowhere_raw_core_tests/egress_replacement.rs"]
mod egress_replacement;

const SHARED_KEY_A: &str = "0123456789abcdef0123456789abcdef";
const SHARED_KEY_B: &str = "fedcba9876543210fedcba9876543210";
const IO_BOUND: Duration = Duration::from_secs(20);

struct NoLocalDns;

impl Resolver for NoLocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

fn host_policy(max_inbounds: usize) -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll)
        .expect("valid test handshake policy");
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll)
        .expect("valid test session policy");
    let listener = SocksListenerPolicy::new(64, 128, poll, Duration::from_secs(8), session)
        .expect("valid test listener policy");
    CoreHostPolicy::new(max_inbounds, listener, poll, poll, Duration::from_secs(15))
        .expect("valid test CoreHostPolicy")
}

fn reserved_test_ports() -> &'static Mutex<HashSet<u16>> {
    static RESERVED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    RESERVED.get_or_init(|| Mutex::new(HashSet::new()))
}

fn claim_unique_port<T>(mut try_bind: impl FnMut(u16) -> io::Result<(u16, T)>) -> (u16, T) {
    const NON_EPHEMERAL_BASE: u16 = if cfg!(target_os = "freebsd") {
        4_000
    } else {
        24_000
    };
    const NON_EPHEMERAL_SPAN: u16 = 6_000;
    static NEXT_STEP: AtomicUsize = AtomicUsize::new(0);

    let pid_offset = u16::try_from(std::process::id() % 40).unwrap_or(0) * 128;
    let reserved = reserved_test_ports();

    // First probe non-ephemeral loopback ports so concurrent `bind(0)` sockets in sibling
    // tests cannot reclaim a reserved port between release and Core startup, and every port
    // handed out inside this test binary is globally unique.
    for _ in 0..256 {
        let step = NEXT_STEP.fetch_add(1, Ordering::Relaxed);
        if step >= usize::from(NON_EPHEMERAL_SPAN) {
            break;
        }
        let step_u16 = u16::try_from(step).unwrap_or(0);
        let candidate = NON_EPHEMERAL_BASE + ((pid_offset + step_u16) % NON_EPHEMERAL_SPAN);
        let Ok((port, probe)) = try_bind(candidate) else {
            continue;
        };
        if reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(port)
        {
            return (port, probe);
        }
    }

    // Fallback to OS ephemeral allocation while holding collided probes until a unique port
    // is found, preventing Windows from immediately recycling the same ephemeral port.
    let mut held_collisions = Vec::new();
    for _ in 0..256 {
        let (port, probe) = try_bind(0).expect("bind ephemeral fallback port");
        if reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(port)
        {
            return (port, probe);
        }
        held_collisions.push(probe);
    }
    panic!("exhausted unique loopback test port reservation attempts");
}

fn reserve_tcp_port() -> u16 {
    claim_unique_port(|port| {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let bound = listener.local_addr()?.port();
        Ok((bound, listener))
    })
    .0
}

fn reserve_udp_port() -> u16 {
    claim_udp_socket().0
}

// Keep negative-control sockets bound from the initial allocation. Reusing
// ephemeral endpoints from other tests can admit late unrelated packets.
fn claim_udp_socket() -> (u16, UdpSocket) {
    claim_unique_port(|port| {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, port))?;
        let bound = socket.local_addr()?.port();
        Ok((bound, socket))
    })
}

fn assert_original_udp_quiet(socket: &UdpSocket, expected: &[u8], vector: &str, egress: &str) {
    let local = socket.local_addr().expect("negative control address");
    let mut received = [0_u8; 2048];
    match socket.recv_from(&mut received) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) => {}
        Err(error) => panic!("UDP control {local} on {vector}/{egress} failed: {error}"),
        Ok((n, source)) => panic!(
            "unexpected datagram on {local} from {source}, {vector}/{egress}, bytes={n}, matches_override_payload={}",
            &received[..n] == expected
        ),
    }
}

fn sha256_hex(der: &[u8]) -> String {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        panic!("TLS13_AES_128_GCM_SHA256 must be a TLS 1.3 cipher suite");
    };
    let digest = suite.common.hash_provider.hash(der);
    let mut out = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(out, "{byte:02x}").expect("format hex byte");
    }
    out
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = format!("-----BEGIN {label}-----\n");
    for chunk in der.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(a >> 2)]));
        output.push(char::from(ALPHABET[usize::from(((a & 3) << 4) | (b >> 4))]));
        output.push(if chunk.len() > 1 {
            char::from(ALPHABET[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    write!(output, "\n-----END {label}-----\n").expect("write PEM footer");
    output
}

fn generate_self_signed_identity(dns_name: &str) -> (String, String, String) {
    let generated = rcgen::generate_simple_self_signed(vec![dns_name.to_owned()])
        .expect("generate self-signed Nowhere test certificate");
    let cert_der = generated.cert.der();
    let cert_pem = encode_pem("CERTIFICATE", cert_der.as_ref());
    let key_pem = encode_pem("PRIVATE KEY", &generated.signing_key.serialize_der());
    let pin_hex = sha256_hex(cert_der.as_ref());
    (cert_pem, key_pem, pin_hex)
}

fn prepare_core(plan: CoreConfigPlan, max_inbounds: usize) -> PreparedCorePlan {
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, host_policy(max_inbounds))
        .prepare()
        .expect("prepare Nowhere Core plan")
}

fn shutdown_cleanly(instance: CoreInstance) {
    let report = instance.shutdown().expect("Core shutdown must succeed");
    assert!(report.is_clean(), "Core report must be clean: {report:?}");
    let raw = report
        .native_raw_socks()
        .expect("native_raw_socks report must be present");
    assert!(
        raw.resource_cleanup_clean,
        "native raw cleanup must be clean: {raw:?}"
    );
    assert_eq!(raw.snapshot.active, 0, "active sessions must drain to 0");
}

fn spawn_tcp_half_close_echo_server(expected_len: usize, suffix: &'static [u8]) -> (SocketAddr, thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TCP echo target");
    let addr = listener.local_addr().expect("TCP echo local_addr");
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept TCP echo connection");
        stream
            .set_read_timeout(Some(IO_BOUND))
            .expect("set target read timeout");
        stream
            .set_write_timeout(Some(IO_BOUND))
            .expect("set target write timeout");
        let mut received = Vec::with_capacity(expected_len);
        stream
            .read_to_end(&mut received)
            .expect("read until client half-close EOF");
        assert_eq!(received.len(), expected_len);
        stream.write_all(&received).expect("echo received bytes");
        stream.write_all(suffix).expect("write post-EOF suffix");
        stream.flush().expect("flush target stream");
        let _ = stream.shutdown(Shutdown::Write);
        received
    });
    (addr, handle)
}

fn socks5_tcp_half_close_roundtrip(socks_addr: SocketAddr, target_addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(socks_addr).expect("connect to SOCKS5 listener");
    client
        .set_read_timeout(Some(IO_BOUND))
        .expect("set SOCKS5 read timeout");
    client
        .set_write_timeout(Some(IO_BOUND))
        .expect("set SOCKS5 write timeout");
    client.write_all(&[0x05, 0x01, 0x00]).expect("write SOCKS5 greeting");
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).expect("read SOCKS5 method");
    assert_eq!(method, [0x05, 0x00]);

    let SocketAddr::V4(v4) = target_addr else {
        panic!("expected IPv4 loopback target");
    };
    let ip = v4.ip().octets();
    let [port_hi, port_lo] = v4.port().to_be_bytes();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port_hi, port_lo])
        .expect("write SOCKS5 CONNECT");
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).expect("read SOCKS5 CONNECT reply");
    assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT failed: {reply:?}");

    client.write_all(payload).expect("write TCP payload");
    client.flush().expect("flush TCP payload");
    client
        .shutdown(Shutdown::Write)
        .expect("half-close SOCKS5 client write half");

    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .expect("read full downstream response until clean EOF");
    response
}

fn spawn_udp_echo_server(expected_packets: usize, tag_prefix: &'static [u8]) -> (SocketAddr, thread::JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP echo server");
    socket
        .set_read_timeout(Some(IO_BOUND))
        .expect("set UDP echo read timeout");
    socket
        .set_write_timeout(Some(IO_BOUND))
        .expect("set UDP echo write timeout");
    let addr = socket.local_addr().expect("UDP echo local_addr");
    let handle = thread::spawn(move || {
        let mut buf = vec![0_u8; 65_535];
        for _ in 0..expected_packets {
            let (n, peer) = socket.recv_from(&mut buf).expect("UDP echo recv_from");
            if n == 0 {
                socket.send_to(&[], peer).expect("UDP echo 0-byte datagram");
            } else {
                let mut out = Vec::with_capacity(tag_prefix.len() + n);
                out.extend_from_slice(tag_prefix);
                out.extend_from_slice(&buf[..n]);
                socket.send_to(&out, peer).expect("UDP echo tagged datagram");
            }
        }
    });
    (addr, handle)
}

fn encode_socks5_udp_datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(v4) = target else {
        panic!("expected IPv4 UDP target");
    };
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&v4.ip().octets());
    frame.extend_from_slice(&v4.port().to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn decode_socks5_udp_datagram(frame: &[u8]) -> (SocketAddr, &[u8]) {
    assert!(frame.len() >= 10, "SOCKS5 UDP frame too short: {}", frame.len());
    assert_eq!(&frame[..4], &[0x00, 0x00, 0x00, 0x01]);
    let ip = Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7]);
    let port = u16::from_be_bytes([frame[8], frame[9]]);
    (SocketAddr::from((ip, port)), &frame[10..])
}

fn open_socks5_udp_associate(socks_addr: SocketAddr) -> (TcpStream, UdpSocket, SocketAddr) {
    let mut control = TcpStream::connect(socks_addr).expect("connect SOCKS5 UDP control");
    control
        .set_read_timeout(Some(IO_BOUND))
        .expect("set control read timeout");
    control
        .set_write_timeout(Some(IO_BOUND))
        .expect("set control write timeout");
    control
        .write_all(&[0x05, 0x01, 0x00])
        .expect("write UDP control greeting");
    let mut method = [0_u8; 2];
    control.read_exact(&mut method).expect("read UDP control method");
    assert_eq!(method, [0x05, 0x00]);

    let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client UDP socket");
    client_udp
        .set_read_timeout(Some(IO_BOUND))
        .expect("set client UDP read timeout");
    client_udp
        .set_write_timeout(Some(IO_BOUND))
        .expect("set client UDP write timeout");

    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .expect("write SOCKS5 UDP ASSOCIATE");
    let mut reply = [0_u8; 10];
    control
        .read_exact(&mut reply)
        .expect("read SOCKS5 UDP ASSOCIATE reply");
    assert_eq!(reply[1], 0x00, "UDP ASSOCIATE failed: {reply:?}");
    assert_eq!(reply[3], 0x01, "expected IPv4 BND.ADDR");
    let relay_ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let effective_ip = if relay_ip.is_unspecified() {
        Ipv4Addr::LOCALHOST
    } else {
        relay_ip
    };
    let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
    (control, client_udp, SocketAddr::from((effective_ip, relay_port)))
}

#[test]
fn nowhere_dual_carrier_portal_and_vector_e2e_tcp_half_close_and_multi_target_fragmented_udp() {
    // Self-signed SAN uses an unrelated hostname while the client dials 127.0.0.1 with
    // `trust.pinnedCertSha256Only`, proving nameless certificate-hash pinning across TLS and QUIC.
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("nameless-portal.example");
    let portal_tls_port = reserve_tcp_port();
    let portal_quic_port = reserve_udp_port();
    let socks_tls_port = reserve_tcp_port();
    let socks_quic_port = reserve_tcp_port();

    let server_doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {"quic": {"maxMemoryBytes": 50_331_648}}
        },
        "inbound": [{
            "tag": "portal-dual",
            "protocol": "nowhere",
            "listen": [
                {"address": "127.0.0.1", "port": portal_tls_port, "networks": ["tcp"]},
                {"address": "127.0.0.1", "port": portal_quic_port, "networks": ["udp"]}
            ],
            "settings": {
                "key": SHARED_KEY_A,
                "name": "dual-node",
                "udpRelay": true,
                "morph": {"enabled": true, "grade": "full", "cipher": "chacha20-ietf"}
            },
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{"cert": cert_pem, "key": key_pem}]
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server_plan = parse_native_config_json(&server_doc.to_string()).expect("parse server plan");
    let prepared_server = prepare_core(server_plan, 2);

    let hs_diags = prepared_server.nowhere_handshake_diagnostics();
    assert_eq!(hs_diags.len(), 1);
    assert_eq!(hs_diags[0].0, NativeLogLevel::Info);
    assert!(
        hs_diags[0].1.contains("inbound \"portal-dual\" Nowhere Morph TCP effective handshakeTimeout=9.1s (9100ms, derived from SharedKey)"),
        "unexpected handshake diagnostic: {:?}",
        hs_diags[0]
    );
    let quic_diags = prepared_server.quic_capacity_diagnostics();
    assert!(
        quic_diags
            .iter()
            .any(|(_, msg)| msg.contains("inbound \"portal-dual\" Nowhere (34603008 bytes each)")),
        "expected 34603008-byte (33 MiB) QUIC memory diagnostic for portal-dual, got {quic_diags:?}"
    );
    let server_core = prepared_server.start().expect("start Nowhere Portal Core");

    let client_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-tls",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_tls_port},
                "settings": {"versions": ["5"], "udpRelay": true}
            },
            {
                "tag": "socks-quic",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_quic_port},
                "settings": {"versions": ["5"], "udpRelay": true}
            }
        ],
        "outbound": [
            {
                "tag": "vector-tls",
                "protocol": "nowhere",
                "server": {"address": "127.0.0.1", "port": portal_tls_port},
                "settings": {
                    "carrier": "tls",
                    "key": SHARED_KEY_A,
                    "udpRelay": true,
                    "morph": {"enabled": true, "grade": "full", "cipher": "chacha20-ietf", "prelude": "low7"}
                },
                "security": {
                    "type": "tls",
                    "settings": {"trust": {"pinnedCertSha256Only": [pin_hex]}}
                }
            },
            {
                "tag": "vector-quic",
                "protocol": "nowhere",
                "server": {"address": "127.0.0.1", "port": portal_quic_port},
                "settings": {
                    "carrier": "quic",
                    "key": SHARED_KEY_A,
                    "udpRelay": true,
                    "morph": {"enabled": true, "grade": "full", "cipher": "chacha20-ietf", "prelude": "full8"}
                },
                "security": {
                    "type": "tls",
                    "settings": {"trust": {"pinnedCertSha256Only": [pin_hex]}}
                }
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-tls"]}, "action": {"type": "route", "outbound": "vector-tls"}},
                {"when": {"inbound": ["socks-quic"]}, "action": {"type": "route", "outbound": "vector-quic"}}
            ],
            "final": "vector-quic"
        }
    });
    let client_plan = parse_native_config_json(&client_doc.to_string()).expect("parse client plan");
    let client_core = prepare_core(client_plan, 4)
        .start()
        .expect("start Nowhere Vector Core");

    for (label, socks_port) in [("tls", socks_tls_port), ("quic", socks_quic_port)] {
        let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
        let tcp_payload: Vec<u8> = (0..32_768_usize)
            .map(|i| u8::try_from((i.wrapping_mul(131).wrapping_add(17)) & 0xff).expect("u8 mask"))
            .collect();
        let (echo_addr, echo_join) = spawn_tcp_half_close_echo_server(tcp_payload.len(), b"|TAIL_OK");
        let received = socks5_tcp_half_close_roundtrip(socks_addr, echo_addr, &tcp_payload);
        let server_seen = echo_join.join().expect("join TCP echo target");
        assert_eq!(server_seen, tcp_payload, "{label}: upstream payload mismatch");
        let mut expected_down = tcp_payload;
        expected_down.extend_from_slice(b"|TAIL_OK");
        assert_eq!(received, expected_down, "{label}: downstream half-close tail mismatch");
    }

    // Exercise multi-target UDP over both TLS (UoT) and QUIC (RFC 9221 DATAGRAM + >MTU 0x01 fragmentation).
    exercise_multi_target_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, socks_tls_port)), 4_096);
    exercise_multi_target_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, socks_quic_port)), 20_000);

    shutdown_cleanly(client_core);
    shutdown_cleanly(server_core);
}

/// Cap raw SOCKS5 UDP test payloads to fit within BSD/Darwin's default
/// `net.inet.udp.maxdgram` (9,216 B, minus 10 B SOCKS5 UDP header and 2 B echo prefix)
/// while still exceeding QUIC path MTU (~1,200 B) by ~7x to exercise multi-fragment
/// QUIC UDP fragmentation and reassembly on every OS.
const fn os_safe_udp_test_payload_len(requested: usize) -> usize {
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        if requested > 8_192 { 8_192 } else { requested }
    }
    #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
    {
        requested
    }
}

fn exercise_multi_target_udp(socks_addr: SocketAddr, large_len: usize) {
    let large_len = os_safe_udp_test_payload_len(large_len);
    let (target_a, join_a) = spawn_udp_echo_server(2, b"A:");
    let (target_b, join_b) = spawn_udp_echo_server(1, b"B:");
    let (_control, client_udp, relay_addr) = open_socks5_udp_associate(socks_addr);
    let mut recv_buf = vec![0_u8; 65_535];

    // 1. Non-empty datagram to target B locks the SOCKS5 UDP client peer and opens multi-target relay.
    let msg_b = b"multi-target-b-payload";
    client_udp
        .send_to(&encode_socks5_udp_datagram(target_b, msg_b), relay_addr)
        .expect("send target B UDP datagram");
    let (nb, _) = client_udp.recv_from(&mut recv_buf).expect("recv target B UDP reply");
    let (src_b, body_b) = decode_socks5_udp_datagram(&recv_buf[..nb]);
    assert_eq!(src_b, target_b);
    assert_eq!(body_b, b"B:multi-target-b-payload");

    // 2. 0-byte datagram to distinct target A on the same SOCKS5 UDP association.
    let zero_pkt = encode_socks5_udp_datagram(target_a, &[]);
    client_udp
        .send_to(&zero_pkt, relay_addr)
        .expect("send 0-byte UDP datagram");
    let (n0, _) = client_udp.recv_from(&mut recv_buf).expect("recv 0-byte UDP reply");
    let (src0, body0) = decode_socks5_udp_datagram(&recv_buf[..n0]);
    assert_eq!(src0, target_a);
    assert!(body0.is_empty(), "expected 0-byte UDP echo, got {} bytes", body0.len());

    // 3. Large datagram (> QUIC path MTU when large_len == 20_000) to target A.
    let large_payload: Vec<u8> = (0..large_len)
        .map(|i| u8::try_from((i.wrapping_mul(73).wrapping_add(9)) & 0xff).expect("u8 mask"))
        .collect();
    client_udp
        .send_to(&encode_socks5_udp_datagram(target_a, &large_payload), relay_addr)
        .expect("send large UDP datagram");
    let (nl, _) = client_udp.recv_from(&mut recv_buf).expect("recv large UDP reply");
    let (src_l, body_l) = decode_socks5_udp_datagram(&recv_buf[..nl]);
    assert_eq!(src_l, target_a);
    assert_eq!(body_l.len(), 2 + large_payload.len());
    assert_eq!(&body_l[..2], b"A:");
    assert_eq!(&body_l[2..], large_payload.as_slice());

    join_a.join().expect("join UDP echo target A");
    join_b.join().expect("join UDP echo target B");
}

#[test]
fn nowhere_tls_morph_modes_plain_tls_and_explicit_handshake_timeout_diagnostics() {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("morph-matrix.example");
    let cases: [(&str, Value, Value, Option<&str>); 4] = [
        (
            "morph-off",
            json!({"enabled": false}),
            json!({"enabled": false}),
            None,
        ),
        (
            "core-aes-fade",
            json!({"enabled": true, "grade": "core", "cipher": "aes-128-ctr"}),
            json!({"enabled": true, "grade": "core", "cipher": "aes-128-ctr", "prelude": "fade"}),
            Some("(7000ms, explicit override)"),
        ),
        (
            "full-aes-full8",
            json!({"enabled": true, "grade": "full", "cipher": "aes-128-ctr"}),
            json!({"enabled": true, "grade": "full", "cipher": "aes-128-ctr", "prelude": "full8"}),
            Some("derived from SharedKey)"),
        ),
        (
            "core-chacha-low7",
            json!({"enabled": true, "grade": "core", "cipher": "chacha20-ietf"}),
            json!({"enabled": true, "grade": "core", "cipher": "chacha20-ietf", "prelude": "low7"}),
            Some("derived from SharedKey)"),
        ),
    ];

    for (label, server_morph, client_morph, expected_diag) in cases {
        let portal_port = reserve_tcp_port();
        let socks_port = reserve_tcp_port();
        let mut server_security = json!({
            "type": "tls",
            "settings": {
                "certificates": [{"cert": cert_pem, "key": key_pem}]
            }
        });
        if expected_diag == Some("(7000ms, explicit override)") {
            server_security["handshakeTimeoutSecs"] = json!(7);
        }

        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "portal",
                    "protocol": "nowhere",
                    "listen": {"address": "127.0.0.1", "port": portal_port, "networks": ["tcp"]},
                    "settings": {
                        "carriers": ["tls"],
                        "key": SHARED_KEY_B,
                        "udpRelay": false,
                        "morph": server_morph
                    },
                    "security": server_security
                },
                {
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": socks_port},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }
            ],
            "outbound": [
                {
                    "tag": "vector",
                    "protocol": "nowhere",
                    "server": {"address": "127.0.0.1", "port": portal_port},
                    "settings": {
                        "carrier": "tls",
                        "key": SHARED_KEY_B,
                        "udpRelay": false,
                        "morph": client_morph
                    },
                    "security": {
                        "type": "tls",
                        "settings": {"trust": {"pinnedCertSha256Only": [pin_hex]}}
                    }
                },
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["socks-in"]}, "action": {"type": "route", "outbound": "vector"}},
                    {"when": {"inbound": ["portal"]}, "action": {"type": "route", "outbound": "direct"}}
                ],
                "final": "direct"
            }
        });
        let plan = parse_native_config_json(&doc.to_string()).expect("parse morph matrix doc");
        let prepared = prepare_core(plan, 4);
        let diags = prepared.nowhere_handshake_diagnostics();
        match expected_diag {
            None => assert!(diags.is_empty(), "{label}: plain TLS must not emit Morph TCP diagnostic"),
            Some(substr) => {
                assert_eq!(diags.len(), 1, "{label}: expected 1 handshake diagnostic");
                assert!(
                    diags[0].1.contains(substr),
                    "{label}: expected {substr:?} in {:?}",
                    diags[0].1
                );
            }
        }

        let core = prepared.start().expect("start combined Morph matrix Core");
        let payload = format!("morph-case:{label}:payload-0123456789").into_bytes();
        let (echo_addr, echo_join) = spawn_tcp_half_close_echo_server(payload.len(), b":DONE");
        let out = socks5_tcp_half_close_roundtrip(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
            echo_addr,
            &payload,
        );
        echo_join.join().expect("join Morph matrix echo server");
        let mut expected = payload;
        expected.extend_from_slice(b":DONE");
        assert_eq!(out, expected, "{label}: echoed bytes mismatch");
        shutdown_cleanly(core);
    }
}

#[test]
fn nowhere_quic_multi_port_listener_group_and_client_port_hopping_relay() {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("hopping-portal.example");
    let quic_p1 = reserve_udp_port();
    let quic_p2 = reserve_udp_port();
    let quic_p3 = reserve_udp_port();
    let socks_port = reserve_tcp_port();
    let hop_ports = vec![
        quic_p1.to_string(),
        quic_p2.to_string(),
        quic_p3.to_string(),
    ];

    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "portal-hop",
                "protocol": "nowhere",
                "listen": [
                    {"address": "127.0.0.1", "port": quic_p1, "networks": ["udp"]},
                    {"address": "127.0.0.1", "port": quic_p2, "networks": ["udp"]},
                    {"address": "127.0.0.1", "port": quic_p3, "networks": ["udp"]}
                ],
                "settings": {
                    "carriers": ["quic"],
                    "key": SHARED_KEY_A,
                    "udpRelay": true,
                    "morph": {"enabled": true, "grade": "core", "cipher": "aes-128-ctr"}
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"cert": cert_pem, "key": key_pem}]
                    }
                }
            },
            {
                "tag": "socks-hop",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": true}
            }
        ],
        "outbound": [
            {
                "tag": "vector-hop",
                "protocol": "nowhere",
                "settings": {
                    "carrier": "quic",
                    "key": SHARED_KEY_A,
                    "udpRelay": true,
                    "hopping": {
                        "ips": ["127.0.0.1"],
                        "ports": hop_ports,
                        "intervalSecs": 0
                    },
                    "morph": {"enabled": true, "grade": "core", "cipher": "aes-128-ctr", "prelude": "fade"}
                },
                "security": {
                    "type": "tls",
                    "settings": {"trust": {"pinnedCertSha256Only": [pin_hex]}}
                }
            },
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-hop"]}, "action": {"type": "route", "outbound": "vector-hop"}},
                {"when": {"inbound": ["portal-hop"]}, "action": {"type": "route", "outbound": "direct"}}
            ],
            "final": "direct"
        }
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("parse multi-port hopping doc");
    let core = prepare_core(plan, 4)
        .start()
        .expect("start multi-port QUIC hopping Core");

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind interactive echo target");
    let echo_addr = listener.local_addr().expect("interactive echo local_addr");
    let echo_worker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept hopping stream");
        stream.set_read_timeout(Some(IO_BOUND)).expect("set read timeout");
        stream.set_write_timeout(Some(IO_BOUND)).expect("set write timeout");
        let mut chunk = [0_u8; 512];
        for _ in 0..32 {
            stream.read_exact(&mut chunk).expect("read 512B hopping chunk");
            stream.write_all(&chunk).expect("echo 512B hopping chunk");
            stream.flush().expect("flush 512B hopping chunk");
        }
    });

    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    let mut client = TcpStream::connect(socks_addr).expect("connect SOCKS5 hopping listener");
    client.set_read_timeout(Some(IO_BOUND)).expect("set client read timeout");
    client.set_write_timeout(Some(IO_BOUND)).expect("set client write timeout");
    client.write_all(&[0x05, 0x01, 0x00]).expect("greeting");
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).expect("method");
    assert_eq!(method, [0x05, 0x00]);
    let SocketAddr::V4(v4) = echo_addr else {
        panic!("expected IPv4 echo addr");
    };
    let ip = v4.ip().octets();
    let [p_hi, p_lo] = v4.port().to_be_bytes();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], p_hi, p_lo])
        .expect("SOCKS5 CONNECT");
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).expect("CONNECT reply");
    assert_eq!(reply[1], 0x00);

    for step in 0..32_u8 {
        let block = [step.wrapping_add(1); 512];
        client.write_all(&block).expect("write hopping block");
        client.flush().expect("flush hopping block");
        let mut echoed = [0_u8; 512];
        client.read_exact(&mut echoed).expect("read echoed hopping block");
        assert_eq!(echoed, block, "mismatch on hopping block {step}");
    }
    drop(client);
    echo_worker.join().expect("join interactive hopping echo target");

    // Verify UDP relay continues working cleanly over the same hopping QUIC session.
    exercise_multi_target_udp(socks_addr, 2_048);
    shutdown_cleanly(core);
}

const VLESS_UUID_A: &str = "80808080-8080-4080-8080-808080808081";
const VLESS_UUID_B: &str = "80808080-8080-4080-8080-808080808082";

struct PersistentEchoServer {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl PersistentEchoServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind persistent echo");
        listener
            .set_nonblocking(true)
            .expect("set persistent echo nonblocking");
        let addr = listener.local_addr().expect("persistent echo local_addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let accepted_cl = Arc::clone(&accepted);
        let stop_cl = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_cl.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        accepted_cl.fetch_add(1, Ordering::AcqRel);
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                        let _ = sock.set_write_timeout(Some(IO_BOUND));
                        let worker_stop = Arc::clone(&stop_cl);
                        workers.push(thread::spawn(move || {
                            let mut buf = [0_u8; 4096];
                            while !worker_stop.load(Ordering::Acquire) {
                                match sock.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        if sock.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                        let _ = sock.flush();
                                    }
                                    Err(err)
                                        if matches!(
                                            err.kind(),
                                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                        ) => {}
                                    Err(_) => break,
                                }
                            }
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });
        Self {
            addr,
            accepted,
            stop,
            join: Some(join),
        }
    }

    fn accepted_count(&self) -> usize {
        self.accepted.load(Ordering::Acquire)
    }
}

impl Drop for PersistentEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

struct TcpPassThroughCounter {
    port: u16,
    open_conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl TcpPassThroughCounter {
    fn start(target_port: u16) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TCP counter");
        listener
            .set_nonblocking(true)
            .expect("set TCP counter nonblocking");
        let port = listener.local_addr().expect("TCP counter local_addr").port();
        let open_conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let open_cl = Arc::clone(&open_conns);
        let stop_cl = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut pumps = Vec::new();
            while !stop_cl.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((inbound, _)) => {
                        let _ = inbound.set_nonblocking(false);
                        let Ok(outbound) = TcpStream::connect((Ipv4Addr::LOCALHOST, target_port))
                        else {
                            continue;
                        };
                        open_cl.fetch_add(1, Ordering::AcqRel);
                        let open_dec = Arc::clone(&open_cl);
                        let Ok(mut in_r) = inbound.try_clone() else {
                            open_dec.fetch_sub(1, Ordering::AcqRel);
                            continue;
                        };
                        let Ok(mut out_w) = outbound.try_clone() else {
                            open_dec.fetch_sub(1, Ordering::AcqRel);
                            continue;
                        };
                        let mut out_r = outbound;
                        let mut in_w = inbound;
                        let up = thread::spawn(move || {
                            let _ = io::copy(&mut in_r, &mut out_w);
                            let _ = out_w.shutdown(Shutdown::Write);
                        });
                        pumps.push(thread::spawn(move || {
                            let _ = io::copy(&mut out_r, &mut in_w);
                            let _ = in_w.shutdown(Shutdown::Write);
                            let _ = up.join();
                            open_dec.fetch_sub(1, Ordering::AcqRel);
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
            for pump in pumps {
                let _ = pump.join();
            }
        });
        Self {
            port,
            open_conns,
            stop,
            join: Some(join),
        }
    }

    fn open_count(&self) -> usize {
        self.open_conns.load(Ordering::Acquire)
    }
}

impl Drop for TcpPassThroughCounter {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn wait_until(label: &str, timeout: Duration, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(predicate(), "timed out waiting for {label}");
}

fn prepare_reloadable_plan(
    doc: &Value,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan), CorePrepareError> {
    let plan = parse_native_config_json(&doc.to_string()).expect("valid reload test config");
    let lifecycle = plan.lifecycle();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = host_policy(8).with_config_limits(&plan);
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .prepare()
        .map(|prepared| (prepared, lifecycle))
}

fn start_reload_host(doc: &Value) -> CoreReloadHost {
    let (prepared, lifecycle) = prepare_reloadable_plan(doc).expect("prepare reloadable Core plan");
    CoreReloadHost::new(
        prepared.start().expect("start reloadable Core plan"),
        lifecycle,
    )
}

fn shutdown_reload_host_cleanly(mut host: CoreReloadHost) {
    wait_until("draining generations to finish", IO_BOUND, || {
        host.snapshot().draining_generations == 0
    });
    let snap = host.snapshot();
    assert_eq!(
        snap.retired_failed_generations, 0,
        "retired generation failed: {snap:?}"
    );
    let (_ctrl, report_res) = host.shutdown_and_take_control();
    let report = report_res
        .expect("reload host wait must succeed")
        .expect("active Core report must exist");
    assert!(
        report.is_clean(),
        "reload host report must be clean: {report:?}"
    );
    let raw = report
        .native_raw_socks()
        .expect("native_raw_socks report must exist");
    assert!(
        raw.resource_cleanup_clean,
        "reload host resource cleanup must be clean: {raw:?}"
    );
    assert_eq!(raw.snapshot.active, 0, "active sessions must drain to 0");
}

fn socks5_try_open_interactive_tcp(socks_port: u16, target: SocketAddr) -> Option<TcpStream> {
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).ok()?;
    client.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    client
        .set_write_timeout(Some(Duration::from_secs(4)))
        .ok()?;
    client.write_all(&[0x05, 0x01, 0x00]).ok()?;
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).ok()?;
    if method != [0x05, 0x00] {
        return None;
    }
    let SocketAddr::V4(v4) = target else {
        panic!("expected IPv4 target");
    };
    let ip = v4.ip().octets();
    let [p_hi, p_lo] = v4.port().to_be_bytes();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], p_hi, p_lo])
        .ok()?;
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).ok()?;
    if reply[1] != 0x00 {
        return None;
    }
    client.set_read_timeout(Some(IO_BOUND)).ok()?;
    client.set_write_timeout(Some(IO_BOUND)).ok()?;
    Some(client)
}

fn wait_socks5_interactive_tcp(socks_port: u16, target: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + IO_BOUND;
    loop {
        if let Some(mut stream) = socks5_try_open_interactive_tcp(socks_port, target) {
            exchange_interactive_chunk(&mut stream, 0xA5);
            return stream;
        }
        assert!(
            Instant::now() < deadline,
            "timed out establishing SOCKS5 TCP stream on port {socks_port} -> {target}"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

fn exchange_interactive_chunk(stream: &mut TcpStream, fill: u8) {
    let tx = [fill; 37];
    stream
        .write_all(&tx)
        .expect("write interactive echo payload");
    stream.flush().expect("flush interactive echo payload");
    let mut rx = [0_u8; 37];
    stream
        .read_exact(&mut rx)
        .expect("read interactive echo payload");
    assert_eq!(rx, tx);
}

fn build_nowhere_portal_inbound_json(
    tag: &str,
    port: u16,
    carrier: &str,
    key: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Value {
    let net = if carrier == "quic" { "udp" } else { "tcp" };
    json!({
        "tag": tag,
        "protocol": "nowhere",
        "listen": [{"address": "127.0.0.1", "port": port, "networks": [net]}],
        "settings": {
            "carriers": [carrier],
            "key": key,
            "udpRelay": true,
            "morph": {"enabled": true, "grade": "core", "cipher": "aes-128-ctr"}
        },
        "security": {
            "type": "tls",
            "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
        }
    })
}

fn build_nowhere_vector_outbound_json(
    tag: &str,
    port: u16,
    carrier: &str,
    key: &str,
    pin_hex: &str,
) -> Value {
    json!({
        "tag": tag,
        "protocol": "nowhere",
        "server": {"address": "127.0.0.1", "port": port},
        "settings": {
            "carrier": carrier,
            "key": key,
            "udpRelay": true,
            "morph": {"enabled": true, "grade": "core", "cipher": "aes-128-ctr", "prelude": "fade"}
        },
        "security": {
            "type": "tls",
            "settings": {"trust": {"pinnedCertSha256Only": [pin_hex]}}
        }
    })
}

fn exercise_tcp_half_close(socks_addr: SocketAddr, payload_len: usize) {
    let tcp_payload: Vec<u8> = (0..payload_len)
        .map(|i| u8::try_from((i.wrapping_mul(131).wrapping_add(17)) & 0xff).expect("u8 mask"))
        .collect();
    let (echo_addr, echo_join) = spawn_tcp_half_close_echo_server(tcp_payload.len(), b"|TAIL_OK");
    let received = socks5_tcp_half_close_roundtrip(socks_addr, echo_addr, &tcp_payload);
    let server_seen = echo_join.join().expect("join TCP echo target");
    assert_eq!(server_seen, tcp_payload, "3-hop upstream payload mismatch");
    let mut expected_down = tcp_payload;
    expected_down.extend_from_slice(b"|TAIL_OK");
    assert_eq!(
        received, expected_down,
        "3-hop downstream half-close tail mismatch"
    );
}

fn run_three_hop_cross_carrier_leg(vector_carrier: &str, egress_carrier: &str) {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("three-hop-portal.example");
    let vec_portal_port = if vector_carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let eg_portal_port = if egress_carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let socks_port = reserve_tcp_port();

    let (_, orig_udp) = claim_udp_socket();
    orig_udp
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("set original UDP timeout");
    let orig_udp_addr = orig_udp.local_addr().expect("original UDP local_addr");

    let (overridden_udp_port, overridden_udp) = claim_udp_socket();
    overridden_udp
        .set_read_timeout(Some(IO_BOUND))
        .expect("set overridden UDP timeout");

    // Portal routes UDP with `overridePort` ONLY when inbound is `from-vec-override`;
    // `from-vec-main` routes both TCP and multi-target fragmented UDP without port override.
    let vec_override_port = if vector_carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let socks_override_port = reserve_tcp_port();

    let portal_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [
            build_nowhere_portal_inbound_json("from-vec-main", vec_portal_port, vector_carrier, SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("from-vec-override", vec_override_port, vector_carrier, SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("from-egress", eg_portal_port, egress_carrier, SHARED_KEY_B, &cert_pem, &key_pem)
        ],
        "outbound": [{
            "tag": "egress-pool",
            "protocol": "nowhereEgress",
            "settings": {"inbound": "from-egress", "tcpRelay": true, "udpRelay": true}
        }],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"inbound": ["from-vec-override"]}, {"network": ["udp"]}]},
                    "action": {"type": "route", "outbound": "egress-pool", "overridePort": overridden_udp_port}
                }
            ],
            "final": "egress-pool"
        }
    });
    let egress_settings = if egress_carrier == "tls" {
        json!({"outbound": "to-portal", "tlsPoolMax": 3, "reconnectIntervalSecs": 1})
    } else {
        json!({"outbound": "to-portal", "reconnectIntervalSecs": 1})
    };
    let egress_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "egress-worker",
            "protocol": "nowhereEgress",
            "settings": egress_settings
        }],
        "outbound": [
            build_nowhere_vector_outbound_json("to-portal", eg_portal_port, egress_carrier, SHARED_KEY_B, &pin_hex),
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "direct"}
    });
    let vector_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [
            {"tag": "socks-main", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_port}, "settings": {"versions": ["5"], "udpRelay": true}},
            {"tag": "socks-ovr", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_override_port}, "settings": {"versions": ["5"], "udpRelay": true}}
        ],
        "outbound": [
            build_nowhere_vector_outbound_json("vec-main", vec_portal_port, vector_carrier, SHARED_KEY_A, &pin_hex),
            build_nowhere_vector_outbound_json("vec-ovr", vec_override_port, vector_carrier, SHARED_KEY_A, &pin_hex)
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-ovr"]}, "action": {"type": "route", "outbound": "vec-ovr"}}
            ],
            "final": "vec-main"
        }
    });

    let portal = prepare_core(
        parse_native_config_json(&portal_doc.to_string()).expect("portal plan"),
        6,
    )
    .start()
    .expect("start 3-hop portal");
    let egress = prepare_core(
        parse_native_config_json(&egress_doc.to_string()).expect("egress plan"),
        4,
    )
    .start()
    .expect("start 3-hop egress");
    let vector = prepare_core(
        parse_native_config_json(&vector_doc.to_string()).expect("vector plan"),
        4,
    )
    .start()
    .expect("start 3-hop vector");

    // Wait for Egress to register with Portal by opening one warm-up stream.
    let warmup_echo = PersistentEchoServer::start();
    let warm_stream = wait_socks5_interactive_tcp(socks_port, warmup_echo.addr);
    drop(warm_stream);
    drop(warmup_echo);

    // 1. 3-hop TCP half-close + multi-target fragmented UDP (0B, 512B, 32,769B).
    let socks_main_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    exercise_tcp_half_close(socks_main_addr, 48 * 1024);
    exercise_multi_target_udp(socks_main_addr, 32_769);

    // 2. 3-hop unaddressed UDP routing with `overridePort` (no `dstIp` predicate!).
    let socks_ovr_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_override_port));
    let (udp_ctrl, client_udp, relay_addr) = open_socks5_udp_associate(socks_ovr_addr);
    let tx_payload = b"three-hop-override-port-check";
    client_udp
        .send_to(
            &encode_socks5_udp_datagram(orig_udp_addr, tx_payload),
            relay_addr,
        )
        .expect("send overridePort UDP datagram");

    let mut rx_buf = [0_u8; 256];
    let (n, egress_peer) = overridden_udp
        .recv_from(&mut rx_buf)
        .expect("overridden UDP socket must receive datagram");
    assert_eq!(&rx_buf[..n], tx_payload);

    let reply_payload = b"three-hop-override-port-reply";
    overridden_udp
        .send_to(reply_payload, egress_peer)
        .expect("echo reply from overridden UDP socket");
    let (reply_n, _) = client_udp
        .recv_from(&mut rx_buf)
        .expect("receive UDP reply at SOCKS5 client");
    let (client_seen_src, client_seen_body) = decode_socks5_udp_datagram(&rx_buf[..reply_n]);
    assert_eq!(
        client_seen_src, orig_udp_addr,
        "Portal reverse table must restore original destination port for client"
    );
    assert_eq!(client_seen_body, reply_payload);

    drop(client_udp);
    drop(udp_ctrl);
    shutdown_cleanly(vector);
    shutdown_cleanly(egress);
    shutdown_cleanly(portal);
    assert_original_udp_quiet(&orig_udp, tx_payload, vector_carrier, egress_carrier);
}

#[test]
fn nowhere_egress_cross_carrier_three_hop_tcp_and_udp_override_port_e2e() {
    run_three_hop_cross_carrier_leg("quic", "tls");
    run_three_hop_cross_carrier_leg("tls", "quic");
    verify_pure_network_udp_override_port("quic", "tls");
    verify_pure_network_udp_override_port("tls", "quic");
}

fn verify_pure_network_udp_override_port(vector_carrier: &str, egress_carrier: &str) {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("pure-udp-override.example");
    let vec_port = if vector_carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let eg_port = if egress_carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let socks_port = reserve_tcp_port();

    let (_, orig_udp) = claim_udp_socket();
    orig_udp
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("orig UDP timeout");
    let orig_addr = orig_udp.local_addr().expect("orig UDP addr");

    let (over_port, over_udp) = claim_udp_socket();
    over_udp
        .set_read_timeout(Some(IO_BOUND))
        .expect("over UDP timeout");

    let portal_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [
            build_nowhere_portal_inbound_json("from-vec", vec_port, vector_carrier, SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("from-eg", eg_port, egress_carrier, SHARED_KEY_B, &cert_pem, &key_pem)
        ],
        "outbound": [{
            "tag": "eg-pool",
            "protocol": "nowhereEgress",
            "settings": {"inbound": "from-eg", "tcpRelay": true, "udpRelay": true}
        }],
        "route": {
            "rules": [{
                "when": {"network": ["udp"]},
                "action": {"type": "route", "outbound": "eg-pool", "overridePort": over_port}
            }],
            "final": "eg-pool"
        }
    });
    let eg_settings = if egress_carrier == "tls" {
        json!({"outbound": "to-p", "tlsPoolMax": 2, "reconnectIntervalSecs": 1})
    } else {
        json!({"outbound": "to-p", "reconnectIntervalSecs": 1})
    };
    let egress_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "eg-in",
            "protocol": "nowhereEgress",
            "settings": eg_settings
        }],
        "outbound": [
            build_nowhere_vector_outbound_json("to-p", eg_port, egress_carrier, SHARED_KEY_B, &pin_hex),
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "direct"}
    });
    let vector_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_port}, "settings": {"versions": ["5"], "udpRelay": true}}],
        "outbound": [build_nowhere_vector_outbound_json("v", vec_port, vector_carrier, SHARED_KEY_A, &pin_hex)],
        "route": {"final": "v"}
    });

    let portal = prepare_core(parse_native_config_json(&portal_doc.to_string()).expect("portal"), 4)
        .start()
        .expect("start portal");
    let egress = prepare_core(parse_native_config_json(&egress_doc.to_string()).expect("egress"), 4)
        .start()
        .expect("start egress");
    let vector = prepare_core(parse_native_config_json(&vector_doc.to_string()).expect("vector"), 4)
        .start()
        .expect("start vector");

    let warmup = PersistentEchoServer::start();
    let warm_conn = wait_socks5_interactive_tcp(socks_port, warmup.addr);
    drop(warm_conn);
    drop(warmup);

    let (udp_ctrl, client_udp, relay_addr) =
        open_socks5_udp_associate(SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)));
    client_udp
        .send_to(
            &encode_socks5_udp_datagram(orig_addr, b"pure-network-udp-override"),
            relay_addr,
        )
        .expect("send pure network UDP datagram");
    let mut buf = [0_u8; 256];
    let (n, peer) = over_udp.recv_from(&mut buf).expect("over_udp must receive");
    assert_eq!(&buf[..n], b"pure-network-udp-override");

    over_udp
        .send_to(b"pure-network-udp-reply", peer)
        .expect("echo from over_udp");
    let (rn, _) = client_udp.recv_from(&mut buf).expect("recv reply");
    let (seen_src, seen_body) = decode_socks5_udp_datagram(&buf[..rn]);
    assert_eq!(seen_src, orig_addr);
    assert_eq!(seen_body, b"pure-network-udp-reply");

    drop(client_udp);
    drop(udp_ctrl);
    shutdown_cleanly(vector);
    shutdown_cleanly(egress);
    shutdown_cleanly(portal);
    assert_original_udp_quiet(&orig_udp, b"pure-network-udp-override", vector_carrier, egress_carrier);
}

#[test]
fn nowhere_egress_failed_reload_rollback_and_hydra_pool_shrink_convergence() {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("reload-portal.example");
    let portal_port = reserve_tcp_port();
    let socks_port = reserve_tcp_port();
    let target_a = PersistentEchoServer::start();
    let target_b = PersistentEchoServer::start();
    let counter = TcpPassThroughCounter::start(portal_port);

    let portal_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 2}},
        "inbound": [
            build_nowhere_portal_inbound_json("portal-in", portal_port, "tls", SHARED_KEY_A, &cert_pem, &key_pem),
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_port}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [{
            "tag": "egress-out",
            "protocol": "nowhereEgress",
            "settings": {"inbound": "portal-in", "tcpRelay": true, "udpRelay": true}
        }],
        "route": {"final": "egress-out"}
    });
    let build_egress_doc = |pool_max: u32, override_port: u16| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 2}},
            "inbound": [{
                "tag": "egress-in",
                "protocol": "nowhereEgress",
                "settings": {"outbound": "nw-up", "tlsPoolMax": pool_max, "tlsStandbyTtlSecs": 60, "reconnectIntervalSecs": 1}
            }],
            "outbound": [
                build_nowhere_vector_outbound_json("nw-up", counter.port, "tls", SHARED_KEY_A, &pin_hex),
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [{
                    "when": {"network": ["tcp"]},
                    "action": {"type": "route", "outbound": "direct", "overridePort": override_port}
                }],
                "final": "direct"
            }
        })
    };

    let mut portal_host = start_reload_host(&portal_doc);
    let mut egress_host = start_reload_host(&build_egress_doc(2, target_a.addr.port()));
    wait_until("initial seed standby", IO_BOUND, || counter.open_count() == 1);

    // Claim initial stream on Gen 1 (`tlsPoolMax = 2` -> 1 claimed + 2 replenished standbys = 3 physical).
    let mut initial_stream = wait_socks5_interactive_tcp(socks_port, target_a.addr);
    assert_eq!(target_a.accepted_count(), 1);
    wait_until("Gen 1 +2 standby replenishment", IO_BOUND, || {
        counter.open_count() == 3
    });

    // Failed candidate 1 (prepare failure: missing cert on extra inbound) while mutating `tcpRelay: false`.
    let mut bad_prepare_doc = portal_doc.clone();
    bad_prepare_doc["outbound"][0]["settings"]["tcpRelay"] = json!(false);
    bad_prepare_doc["inbound"]
        .as_array_mut()
        .expect("inbound array")
        .push(json!({
            "tag": "broken-extra",
            "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": reserve_tcp_port(), "networks": ["tcp"]},
            "settings": {"carriers": ["tls"], "key": SHARED_KEY_A},
            "security": {"type": "tls", "settings": {"certificates": [{"cert": "/nonexistent/cert.pem", "key": "/nonexistent/key.pem"}]}}
        }));
    let err_prep = portal_host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_reloadable_plan(&bad_prepare_doc)
        })
        .expect_err("missing certificate candidate must fail preparation");
    assert!(matches!(err_prep, CoreReloadError::Prepare(_)), "{err_prep:?}");

    // Failed candidate 2 (late post-listener start failure: occupied management API port) while mutating `tcpRelay: false`.
    let occupied_api = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("occupy API port");
    let occupied_api_port = occupied_api.local_addr().expect("occupied API addr").port();
    let mut bad_start_doc = portal_doc.clone();
    bad_start_doc["outbound"][0]["settings"]["tcpRelay"] = json!(false);
    bad_start_doc["general"]["api"] = json!({
        "enabled": true,
        "secret": "rollback-test-secret",
        "protocols": ["weneedHttp"],
        "listen": {"address": "127.0.0.1", "port": occupied_api_port}
    });
    let err_start = portal_host
        .reload_controlled(CoreReloadOptions::default(), false, || {
            prepare_reloadable_plan(&bad_start_doc)
        })
        .expect_err("occupied API port candidate must fail start");
    assert!(
        matches!(err_start, CoreReloadError::Start(_)),
        "{err_start:?}"
    );
    drop(occupied_api);
    assert_eq!(portal_host.snapshot().config_gen, 1);

    // Both existing stream AND a brand-new stream must succeed on Gen 1 (`tcpRelay: true` unpolluted).
    exchange_interactive_chunk(&mut initial_stream, 0x33);
    let mut post_rollback_stream = wait_socks5_interactive_tcp(socks_port, target_a.addr);
    exchange_interactive_chunk(&mut post_rollback_stream, 0x44);
    drop(post_rollback_stream);
    drop(initial_stream);

    // Hot-reload Egress to Gen 2 (`tlsPoolMax = 1`, `overridePort = target_b`) and verify parameter convergence.
    let gen2_doc = build_egress_doc(1, target_b.addr.port());
    let snap = egress_host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_reloadable_plan(&gen2_doc)
        })
        .expect("Egress reload to Gen 2 must succeed");
    assert_eq!(snap.config_gen, 2);
    wait_until("Gen 1 drained and Gen 2 single seed standby active", IO_BOUND, || {
        egress_host.snapshot().draining_generations == 0 && counter.open_count() == 1
    });

    let mut converged_stream = wait_socks5_interactive_tcp(socks_port, target_a.addr);
    assert_eq!(
        target_b.accepted_count(),
        1,
        "Gen 2 Egress must apply new overridePort"
    );
    wait_until("Gen 2 +1 standby replenishment", IO_BOUND, || {
        counter.open_count() == 2
    });
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        counter.open_count(),
        2,
        "Gen 2 tlsPoolMax=1 must keep 1 claimed + 1 standby (never replenish +2)"
    );
    exchange_interactive_chunk(&mut converged_stream, 0x77);
    drop(converged_stream);

    shutdown_reload_host_cleanly(egress_host);
    shutdown_reload_host_cleanly(portal_host);
}

#[test]
fn nowhere_egress_and_vless_reverse_coexistence_and_isolated_reload() {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("coexist-portal.example");
    let vless_port = reserve_tcp_port();
    let nw_port = reserve_tcp_port();
    let socks_vless_port = reserve_tcp_port();
    let socks_nw_port = reserve_tcp_port();
    let echo = PersistentEchoServer::start();

    let build_coexist_docs = |vless_uuid: &str, nw_key: &str| {
        let portal = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 15}},
            "inbound": [
                {
                    "tag": "vless-portal",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": vless_port, "networks": ["tcp"]},
                    "settings": {"udpRelay": false, "users": [{"uuid": vless_uuid, "name": "bridge"}]}
                },
                build_nowhere_portal_inbound_json("nw-portal", nw_port, "tls", nw_key, &cert_pem, &key_pem),
                {"tag": "socks-vless", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_vless_port}, "settings": {"versions": ["5"], "udpRelay": false}},
                {"tag": "socks-nw", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_nw_port}, "settings": {"versions": ["5"], "udpRelay": false}}
            ],
            "outbound": [
                {
                    "tag": "vless-rev-out",
                    "protocol": "vlessReverse",
                    "settings": {"inbound": "vless-portal", "users": [vless_uuid], "maxWorkers": 2, "maxDrainingWorkers": 2, "drainTimeoutSecs": 2}
                },
                {
                    "tag": "nw-egress-out",
                    "protocol": "nowhereEgress",
                    "settings": {"inbound": "nw-portal", "tcpRelay": true, "udpRelay": true}
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["socks-vless"]}, "action": {"type": "route", "outbound": "vless-rev-out"}},
                    {"when": {"inbound": ["socks-nw"]}, "action": {"type": "route", "outbound": "nw-egress-out"}}
                ],
                "final": "nw-egress-out"
            }
        });
        let responder = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 15}},
            "inbound": [
                {
                    "tag": "vless-bridge",
                    "protocol": "vlessReverse",
                    "settings": {"outbound": "vless-up", "minWorkers": 1, "maxWorkers": 2, "maxDrainingWorkers": 2, "drainTimeoutSecs": 2, "reconnectIntervalSecs": 1}
                },
                {
                    "tag": "nw-egress-in",
                    "protocol": "nowhereEgress",
                    "settings": {"outbound": "nw-up", "tlsPoolMax": 2, "reconnectIntervalSecs": 1}
                }
            ],
            "outbound": [
                {"tag": "vless-up", "protocol": "vless", "server": {"address": "127.0.0.1", "port": vless_port}, "settings": {"uuid": vless_uuid}},
                build_nowhere_vector_outbound_json("nw-up", nw_port, "tls", nw_key, &pin_hex),
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {"final": "direct"}
        });
        (portal, responder)
    };

    let (p_doc1, r_doc1) = build_coexist_docs(VLESS_UUID_A, SHARED_KEY_A);
    let mut portal_host = start_reload_host(&p_doc1);
    let mut responder_host = start_reload_host(&r_doc1);

    let mut vless_live = wait_socks5_interactive_tcp(socks_vless_port, echo.addr);
    let mut nw_initial = wait_socks5_interactive_tcp(socks_nw_port, echo.addr);
    exchange_interactive_chunk(&mut vless_live, 0x11);
    exchange_interactive_chunk(&mut nw_initial, 0x22);
    drop(nw_initial);

    // 1. Rotate ONLY Nowhere `key`: open `vlessReverse` stream must stay unbroken while Nowhere rotates.
    let (p_doc2, r_doc2) = build_coexist_docs(VLESS_UUID_A, SHARED_KEY_B);
    portal_host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_reloadable_plan(&p_doc2)
        })
        .expect("reload Portal Nowhere key");
    responder_host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_reloadable_plan(&r_doc2)
        })
        .expect("reload Responder Nowhere key");

    exchange_interactive_chunk(&mut vless_live, 0x33);
    let mut nw_live = wait_socks5_interactive_tcp(socks_nw_port, echo.addr);
    exchange_interactive_chunk(&mut nw_live, 0x44);
    drop(vless_live);

    // 2. Rotate ONLY `vlessReverse` `uuid`: open `nowhereEgress` stream must stay unbroken while VLESS rotates.
    let (p_doc3, r_doc3) = build_coexist_docs(VLESS_UUID_B, SHARED_KEY_B);
    portal_host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_reloadable_plan(&p_doc3)
        })
        .expect("reload Portal VLESS UUID");
    responder_host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_reloadable_plan(&r_doc3)
        })
        .expect("reload Responder VLESS UUID");

    exchange_interactive_chunk(&mut nw_live, 0x55);
    let mut vless_after = wait_socks5_interactive_tcp(socks_vless_port, echo.addr);
    exchange_interactive_chunk(&mut vless_after, 0x66);
    exchange_interactive_chunk(&mut nw_live, 0x77);

    drop(vless_after);
    drop(nw_live);
    shutdown_reload_host_cleanly(responder_host);
    shutdown_reload_host_cleanly(portal_host);
}

struct PeerRecordingUdpEchoServer {
    addr: SocketAddr,
    received: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl PeerRecordingUdpEchoServer {
    fn start(tag: u8) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind peer-recording UDP echo");
        socket
            .set_nonblocking(true)
            .expect("set peer-recording UDP echo nonblocking");
        let addr = socket.local_addr().expect("peer-recording UDP local_addr");
        let received = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let recv_cl = Arc::clone(&received);
        let stop_cl = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut buf = vec![0_u8; 65_535];
            while !stop_cl.load(Ordering::Acquire) {
                match socket.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        recv_cl.fetch_add(1, Ordering::AcqRel);
                        let mut out = Vec::with_capacity(3 + n);
                        out.push(tag);
                        out.extend_from_slice(&peer.port().to_be_bytes());
                        out.extend_from_slice(&buf[..n]);
                        let _ = socket.send_to(&out, peer);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            received,
            stop,
            join: Some(join),
        }
    }

    fn received_count(&self) -> usize {
        self.received.load(Ordering::Acquire)
    }
}

impl Drop for PeerRecordingUdpEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn socks5_udp_probe_once(socks_addr: SocketAddr, target: SocketAddr, payload: &[u8]) -> (SocketAddr, u8, u16, Vec<u8>) {
    let (_ctrl, client_udp, relay_addr) = open_socks5_udp_associate(socks_addr);
    let pkt = encode_socks5_udp_datagram(target, payload);
    client_udp
        .send_to(&pkt, relay_addr)
        .expect("send single SOCKS5 UDP probe");
    let mut rx = vec![0_u8; 4096];
    let (n, _) = client_udp
        .recv_from(&mut rx)
        .expect("recv single SOCKS5 UDP probe reply");
    let (src_addr, body) = decode_socks5_udp_datagram(&rx[..n]);
    assert!(body.len() >= 3, "expected [tag, port_hi, port_lo, ...]");
    let tag = body[0];
    let observed_egress_port = u16::from_be_bytes([body[1], body[2]]);
    (src_addr, tag, observed_egress_port, body[3..].to_vec())
}

#[test]
fn nowhere_egress_shared_key_rotation_and_sibling_pool_removal_retire_cleanly() {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("sibling-portal.example");
    let echo = PersistentEchoServer::start();

    // Part A: Rotate SharedKey on both Portal and Egress, wait until Gen 1 finishes draining,
    // and verify two fresh SOCKS5 TCP half-close streams succeed without runtime failure.
    let counter_rot = TcpPassThroughCounter::start(reserve_tcp_port());
    let portal_rot_port = reserve_tcp_port();
    let counter_rot_real = TcpPassThroughCounter::start(portal_rot_port);
    drop(counter_rot);
    let socks_rot_port = reserve_tcp_port();

    let build_rot_docs = |key: &str| {
        let portal = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 2}},
            "inbound": [
                build_nowhere_portal_inbound_json("nw-portal", portal_rot_port, "tls", key, &cert_pem, &key_pem),
                {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_rot_port}, "settings": {"versions": ["5"], "udpRelay": false}}
            ],
            "outbound": [{
                "tag": "nw-egress",
                "protocol": "nowhereEgress",
                "settings": {"inbound": "nw-portal", "tcpRelay": true, "udpRelay": true}
            }],
            "route": {"final": "nw-egress"}
        });
        let egress = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 2}},
            "inbound": [{
                "tag": "egress-in",
                "protocol": "nowhereEgress",
                "settings": {"outbound": "nw-up", "tlsPoolMax": 1, "reconnectIntervalSecs": 1}
            }],
            "outbound": [
                build_nowhere_vector_outbound_json("nw-up", counter_rot_real.port, "tls", key, &pin_hex),
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {"final": "direct"}
        });
        (portal, egress)
    };

    let (p_gen1, e_gen1) = build_rot_docs(SHARED_KEY_A);
    let mut portal_host = start_reload_host(&p_gen1);
    let mut egress_host = start_reload_host(&e_gen1);
    wait_until("Gen 1 rotation standby ready", IO_BOUND, || {
        counter_rot_real.open_count() >= 1
    });
    let payload = vec![0x5A_u8; 16 * 1024];
    let echoed = socks5_tcp_half_close_roundtrip(
        SocketAddr::from((Ipv4Addr::LOCALHOST, socks_rot_port)),
        echo.addr,
        &payload,
    );
    assert_eq!(echoed, payload);
    wait_until("Gen 1 standby replenished", IO_BOUND, || {
        counter_rot_real.open_count() >= 1
    });

    let (p_gen2, e_gen2) = build_rot_docs(SHARED_KEY_B);
    portal_host
        .reload_with(CoreReloadOptions::default(), || prepare_reloadable_plan(&p_gen2))
        .expect("reload Portal SharedKey to Gen 2");
    egress_host
        .reload_with(CoreReloadOptions::default(), || prepare_reloadable_plan(&e_gen2))
        .expect("reload Egress SharedKey to Gen 2");
    wait_until("Gen 1 retired on both Portal and Egress", IO_BOUND, || {
        portal_host.snapshot().draining_generations == 0
            && egress_host.snapshot().draining_generations == 0
            && counter_rot_real.open_count() >= 1
    });
    let p_snap = portal_host.snapshot();
    assert_eq!(p_snap.config_gen, 2);
    assert_eq!(p_snap.retired_failed_generations, 0, "Portal retire failed: {p_snap:?}");
    assert!(p_snap.last_retired_failure.is_none(), "Portal failure: {p_snap:?}");

    for round in 0..2_u8 {
        let post_payload = vec![0x61 + round; 16 * 1024];
        let post_echoed = socks5_tcp_half_close_roundtrip(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_rot_port)),
            echo.addr,
            &post_payload,
        );
        assert_eq!(post_echoed, post_payload, "post-rotation stream {round} failed");
    }
    shutdown_reload_host_cleanly(egress_host);
    shutdown_reload_host_cleanly(portal_host);

    // Part B: Two sibling Portal pools (active pool with TLS standby + idle pool with no peer);
    // deleting the idle pool must retire Gen 1 cleanly within 1s drain without shutting down
    // or waiting on the active pool's standby task.
    let active_portal_port = reserve_tcp_port();
    let idle_portal_port = reserve_tcp_port();
    let active_socks_port = reserve_tcp_port();
    let idle_socks_port = reserve_tcp_port();
    let counter_sib = TcpPassThroughCounter::start(active_portal_port);

    let portal_two_pools = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 1}},
        "inbound": [
            build_nowhere_portal_inbound_json("nw-active", active_portal_port, "tls", SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("nw-idle", idle_portal_port, "tls", SHARED_KEY_B, &cert_pem, &key_pem),
            {"tag": "socks-active", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": active_socks_port}, "settings": {"versions": ["5"], "udpRelay": false}},
            {"tag": "socks-idle", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": idle_socks_port}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [
            {"tag": "egress-active", "protocol": "nowhereEgress", "settings": {"inbound": "nw-active", "tcpRelay": true, "udpRelay": true}},
            {"tag": "egress-idle", "protocol": "nowhereEgress", "settings": {"inbound": "nw-idle", "tcpRelay": true, "udpRelay": true}}
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-active"]}, "action": {"type": "route", "outbound": "egress-active"}},
                {"when": {"inbound": ["socks-idle"]}, "action": {"type": "route", "outbound": "egress-idle"}}
            ],
            "final": "egress-active"
        }
    });
    let portal_one_pool = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 1}},
        "inbound": [
            build_nowhere_portal_inbound_json("nw-active", active_portal_port, "tls", SHARED_KEY_A, &cert_pem, &key_pem),
            {"tag": "socks-active", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": active_socks_port}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [
            {"tag": "egress-active", "protocol": "nowhereEgress", "settings": {"inbound": "nw-active", "tcpRelay": true, "udpRelay": true}}
        ],
        "route": {"final": "egress-active"}
    });
    let sib_egress_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0, "reloadDrainSecs": 1}},
        "inbound": [{
            "tag": "egress-active-in",
            "protocol": "nowhereEgress",
            "settings": {"outbound": "nw-up", "tlsPoolMax": 1, "reconnectIntervalSecs": 1}
        }],
        "outbound": [
            build_nowhere_vector_outbound_json("nw-up", counter_sib.port, "tls", SHARED_KEY_A, &pin_hex),
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "direct"}
    });

    let mut sib_portal = start_reload_host(&portal_two_pools);
    let sib_egress = start_reload_host(&sib_egress_doc);
    wait_until("active sibling standby connected", IO_BOUND, || {
        counter_sib.open_count() >= 1
    });
    let warm = vec![0x42_u8; 8 * 1024];
    assert_eq!(
        socks5_tcp_half_close_roundtrip(
            SocketAddr::from((Ipv4Addr::LOCALHOST, active_socks_port)),
            echo.addr,
            &warm,
        ),
        warm
    );
    wait_until("active sibling standby replenished", IO_BOUND, || {
        counter_sib.open_count() >= 1
    });

    sib_portal
        .reload_with(CoreReloadOptions::default(), || {
            prepare_reloadable_plan(&portal_one_pool)
        })
        .expect("reload Portal removing idle sibling pool");
    wait_until("idle sibling generation retired cleanly", IO_BOUND, || {
        sib_portal.snapshot().draining_generations == 0
    });
    let sib_snap = sib_portal.snapshot();
    assert_eq!(sib_snap.config_gen, 2);
    assert_eq!(
        sib_snap.retired_failed_generations, 0,
        "retiring idle sibling timed out or failed: {sib_snap:?}"
    );
    assert!(
        sib_snap.last_retired_failure.is_none(),
        "unexpected retired failure: {sib_snap:?}"
    );

    for round in 0..2_u8 {
        let check = vec![0x71 + round; 12 * 1024];
        assert_eq!(
            socks5_tcp_half_close_roundtrip(
                SocketAddr::from((Ipv4Addr::LOCALHOST, active_socks_port)),
                echo.addr,
                &check,
            ),
            check,
            "surviving sibling pool stream {round} failed"
        );
    }
    shutdown_reload_host_cleanly(sib_egress);
    shutdown_reload_host_cleanly(sib_portal);
}

struct LocalHttp204Server {
    addr: SocketAddr,
    served: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl LocalHttp204Server {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind local HTTP 204");
        listener
            .set_nonblocking(true)
            .expect("set local HTTP 204 nonblocking");
        let addr = listener.local_addr().expect("local HTTP 204 local_addr");
        let served = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let served_cl = Arc::clone(&served);
        let stop_cl = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop_cl.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut req_buf = [0_u8; 1024];
                        let _ = sock.read(&mut req_buf);
                        let _ = sock.write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        let _ = sock.flush();
                        let _ = sock.shutdown(Shutdown::Write);
                        served_cl.fetch_add(1, Ordering::AcqRel);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            served,
            stop,
            join: Some(join),
        }
    }

    fn served_count(&self) -> usize {
        self.served.load(Ordering::Acquire)
    }
}

impl Drop for LocalHttp204Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[test]
fn nowhere_udp_load_balance_cursor_and_single_commit_under_network_only_rules() {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("lb-router.example");
    let echo_alpha = PeerRecordingUdpEchoServer::start(b'A');
    let echo_beta = PeerRecordingUdpEchoServer::start(b'B');
    let hc_srv = LocalHttp204Server::start();
    let hc_cfg = json!({
        "url": format!("http://{}/generate_204", hc_srv.addr),
        "intervalSecs": 2,
        "timeoutSecs": 1
    });

    // Alpha and Beta leaves rewrite destination port to echo_alpha / echo_beta respectively so any
    // UDP datagram traversing Alpha returns tag b'A' and Beta returns tag b'B'.
    let alpha_leaf_port = reserve_tcp_port();
    let beta_leaf_port = reserve_tcp_port();
    let build_leaf = |port: u16, target_port: u16| {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [build_nowhere_portal_inbound_json("leaf-in", port, "tls", SHARED_KEY_A, &cert_pem, &key_pem)],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "rules": [{"when": {"network": ["udp"]}, "action": {"type": "route", "outbound": "direct", "overridePort": target_port}}],
                "final": "direct"
            }
        });
        prepare_core(parse_native_config_json(&doc.to_string()).expect("parse leaf"), 4)
            .start()
            .expect("start leaf")
    };
    let leaf_alpha = build_leaf(alpha_leaf_port, echo_alpha.addr.port());
    let leaf_beta = build_leaf(beta_leaf_port, echo_beta.addr.port());

    // Also host two nowhereEgress Portals (eg-portal-a -> echo_alpha, eg-portal-b -> echo_beta)
    // on the Router node to test mixed (nowhereEgress + direct Vector) and pure nowhereEgress groups!
    let eg_alpha_port = reserve_tcp_port();
    let eg_beta_port = reserve_tcp_port();
    let counter_eg_alpha = TcpPassThroughCounter::start(eg_alpha_port);
    let counter_eg_beta = TcpPassThroughCounter::start(eg_beta_port);

    let r_eq_tls_port = reserve_tcp_port();
    let r_eq_quic_port = reserve_udp_port();
    let r_wt_tls_port = reserve_tcp_port();
    let r_nest_tls_port = reserve_tcp_port();
    let r_mix_tls_port = reserve_tcp_port();
    let r_pure_eg_quic_port = reserve_udp_port();

    let router_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            build_nowhere_portal_inbound_json("in-eq-tls", r_eq_tls_port, "tls", SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("in-eq-quic", r_eq_quic_port, "quic", SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("in-wt-tls", r_wt_tls_port, "tls", SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("in-nest-tls", r_nest_tls_port, "tls", SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("in-mix-tls", r_mix_tls_port, "tls", SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("in-pure-eg-quic", r_pure_eg_quic_port, "quic", SHARED_KEY_A, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("eg-portal-a", eg_alpha_port, "tls", SHARED_KEY_B, &cert_pem, &key_pem),
            build_nowhere_portal_inbound_json("eg-portal-b", eg_beta_port, "tls", SHARED_KEY_B, &cert_pem, &key_pem)
        ],
        "outbound": [
            build_nowhere_vector_outbound_json("vec-a", alpha_leaf_port, "tls", SHARED_KEY_A, &pin_hex),
            build_nowhere_vector_outbound_json("vec-b", beta_leaf_port, "tls", SHARED_KEY_A, &pin_hex),
            {"tag": "eg-out-a", "protocol": "nowhereEgress", "settings": {"inbound": "eg-portal-a", "tcpRelay": true, "udpRelay": true}},
            {"tag": "eg-out-b", "protocol": "nowhereEgress", "settings": {"inbound": "eg-portal-b", "tcpRelay": true, "udpRelay": true}},
            {"tag": "lb-eq", "group": "loadBalance", "settings": {"members": ["vec-a", "vec-b"], "strategy": "roundRobin", "healthCheck": hc_cfg}},
            {"tag": "lb-wt", "group": "loadBalance", "settings": {"members": ["vec-a", "vec-b"], "strategy": "roundRobin", "weights": {"vec-a": 2, "vec-b": 1}, "healthCheck": hc_cfg}},
            {"tag": "lb-sub-a", "group": "loadBalance", "settings": {"members": ["vec-a"], "strategy": "roundRobin", "healthCheck": hc_cfg}},
            {"tag": "lb-nest", "group": "loadBalance", "settings": {"members": ["lb-sub-a", "vec-b"], "strategy": "roundRobin", "healthCheck": hc_cfg}},
            {"tag": "lb-mix", "group": "loadBalance", "settings": {"members": ["eg-out-a", "vec-b"], "strategy": "roundRobin", "healthCheck": hc_cfg}},
            {"tag": "lb-pure-eg", "group": "loadBalance", "settings": {"members": ["eg-out-a", "eg-out-b"], "strategy": "roundRobin", "healthCheck": hc_cfg}}
        ],
        "route": {
            "rules": [
                {"when": {"all": [{"inbound": ["in-eq-tls", "in-eq-quic"]}, {"network": ["udp"]}]}, "action": {"type": "route", "outbound": "lb-eq"}},
                {"when": {"all": [{"inbound": ["in-wt-tls"]}, {"network": ["udp"]}]}, "action": {"type": "route", "outbound": "lb-wt"}},
                {"when": {"all": [{"inbound": ["in-nest-tls"]}, {"network": ["udp"]}]}, "action": {"type": "route", "outbound": "lb-nest"}},
                {"when": {"all": [{"inbound": ["in-mix-tls"]}, {"network": ["udp"]}]}, "action": {"type": "route", "outbound": "lb-mix"}},
                {"when": {"all": [{"inbound": ["in-pure-eg-quic"]}, {"network": ["udp"]}]}, "action": {"type": "route", "outbound": "lb-pure-eg"}}
            ],
            "final": "vec-a"
        }
    });
    let router_core = prepare_core(
        parse_native_config_json(&router_doc.to_string()).expect("parse router config"),
        12,
    )
    .start()
    .expect("start router core");

    let build_responder = |counter_port: u16, target_port: u16| {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "tlsPoolMax": 3, "reconnectIntervalSecs": 1}}],
            "outbound": [
                build_nowhere_vector_outbound_json("nw-up", counter_port, "tls", SHARED_KEY_B, &pin_hex),
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [{"when": {"network": ["udp"]}, "action": {"type": "route", "outbound": "direct", "overridePort": target_port}}],
                "final": "direct"
            }
        });
        prepare_core(parse_native_config_json(&doc.to_string()).expect("parse responder"), 4)
            .start()
            .expect("start responder")
    };
    let responder_alpha = build_responder(counter_eg_alpha.port, echo_alpha.addr.port());
    let responder_beta = build_responder(counter_eg_beta.port, echo_beta.addr.port());
    wait_until("both responders registered standbys", IO_BOUND, || {
        counter_eg_alpha.open_count() >= 1 && counter_eg_beta.open_count() >= 1
    });
    let hc_after_standby = hc_srv.served_count();
    wait_until("all 4 leaves probed healthy with HTTP 204", IO_BOUND, || {
        hc_srv.served_count() >= hc_after_standby + 4
    });

    // Entry proxy providing SOCKS5 UDP frontends into each Router inbound.
    let s_eq_tls = reserve_tcp_port();
    let s_eq_quic = reserve_tcp_port();
    let s_wt_tls = reserve_tcp_port();
    let s_nest_tls = reserve_tcp_port();
    let s_mix_tls = reserve_tcp_port();
    let s_pure_eg_quic = reserve_tcp_port();
    let entry_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "s-eq-tls", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_eq_tls}, "settings": {"versions": ["5"], "udpRelay": true}},
            {"tag": "s-eq-quic", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_eq_quic}, "settings": {"versions": ["5"], "udpRelay": true}},
            {"tag": "s-wt-tls", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_wt_tls}, "settings": {"versions": ["5"], "udpRelay": true}},
            {"tag": "s-nest-tls", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_nest_tls}, "settings": {"versions": ["5"], "udpRelay": true}},
            {"tag": "s-mix-tls", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_mix_tls}, "settings": {"versions": ["5"], "udpRelay": true}},
            {"tag": "s-pure-eg-quic", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_pure_eg_quic}, "settings": {"versions": ["5"], "udpRelay": true}}
        ],
        "outbound": [
            build_nowhere_vector_outbound_json("v-eq-tls", r_eq_tls_port, "tls", SHARED_KEY_A, &pin_hex),
            build_nowhere_vector_outbound_json("v-eq-quic", r_eq_quic_port, "quic", SHARED_KEY_A, &pin_hex),
            build_nowhere_vector_outbound_json("v-wt-tls", r_wt_tls_port, "tls", SHARED_KEY_A, &pin_hex),
            build_nowhere_vector_outbound_json("v-nest-tls", r_nest_tls_port, "tls", SHARED_KEY_A, &pin_hex),
            build_nowhere_vector_outbound_json("v-mix-tls", r_mix_tls_port, "tls", SHARED_KEY_A, &pin_hex),
            build_nowhere_vector_outbound_json("v-pure-eg-quic", r_pure_eg_quic_port, "quic", SHARED_KEY_A, &pin_hex)
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["s-eq-tls"]}, "action": {"type": "route", "outbound": "v-eq-tls"}},
                {"when": {"inbound": ["s-eq-quic"]}, "action": {"type": "route", "outbound": "v-eq-quic"}},
                {"when": {"inbound": ["s-wt-tls"]}, "action": {"type": "route", "outbound": "v-wt-tls"}},
                {"when": {"inbound": ["s-nest-tls"]}, "action": {"type": "route", "outbound": "v-nest-tls"}},
                {"when": {"inbound": ["s-mix-tls"]}, "action": {"type": "route", "outbound": "v-mix-tls"}},
                {"when": {"inbound": ["s-pure-eg-quic"]}, "action": {"type": "route", "outbound": "v-pure-eg-quic"}}
            ],
            "final": "v-eq-tls"
        }
    });
    let entry_core = prepare_core(
        parse_native_config_json(&entry_doc.to_string()).expect("parse entry config"),
        10,
    )
    .start()
    .expect("start entry core");

    let collect_seq = |socks_port: u16, count: usize| -> Vec<u8> {
        let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            let msg = format!("probe-{idx}");
            let (_, tag, _, echoed) = socks5_udp_probe_once(socks_addr, echo_alpha.addr, msg.as_bytes());
            assert_eq!(echoed, msg.as_bytes());
            out.push(tag);
        }
        out
    };

    // 1. Equal-weight direct Vector loadBalance across TLS (3) + QUIC (3) = strict ABABAB.
    let mut eq_seq = collect_seq(s_eq_tls, 3);
    eq_seq.extend_from_slice(&collect_seq(s_eq_quic, 3));
    assert_eq!(eq_seq, b"ABABAB", "equal-weight direct Vector cursor double-stepped");

    // 2. Weighted 2:1 SWRR loadBalance = 4 A and 2 B (strictly [A, B, A, A, B, A]).
    assert_eq!(collect_seq(s_wt_tls, 6), b"ABAABA");

    // 3. Nested loadBalance (outer [lb-sub-a, vec-b]) = strict ABAB.
    assert_eq!(collect_seq(s_nest_tls, 4), b"ABAB");

    // 4. Mixed [nowhereEgress, direct Vector] loadBalance fallback = strict ABABAB.
    assert_eq!(collect_seq(s_mix_tls, 6), b"ABABAB");

    // 5. Pure [nowhereEgress_A, nowhereEgress_B] loadBalance single-commit pre-open = strict ABABAB.
    assert_eq!(collect_seq(s_pure_eg_quic, 6), b"ABABAB");

    shutdown_cleanly(entry_core);
    shutdown_cleanly(responder_alpha);
    shutdown_cleanly(responder_beta);
    shutdown_cleanly(router_core);
    shutdown_cleanly(leaf_alpha);
    shutdown_cleanly(leaf_beta);
}

fn verify_preopened_udp_destination_cap_and_override(
    portal_ingress_carrier: &str,
    cert_pem: &str,
    key_pem: &str,
    pin_hex: &str,
    target_a: &PeerRecordingUdpEchoServer,
    target_b: &PeerRecordingUdpEchoServer,
) {
    let p_in_raw = if portal_ingress_carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let p_in_override = if portal_ingress_carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let p_eg_port = reserve_udp_port();
    let socks_raw_port = reserve_tcp_port();
    let socks_ovr_port = reserve_tcp_port();

    let portal_cap1_doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {"maxUdpDestinationsPerSession": 1}
        },
        "inbound": [
            build_nowhere_portal_inbound_json("in-raw", p_in_raw, portal_ingress_carrier, SHARED_KEY_A, cert_pem, key_pem),
            build_nowhere_portal_inbound_json("in-ovr", p_in_override, portal_ingress_carrier, SHARED_KEY_A, cert_pem, key_pem),
            build_nowhere_portal_inbound_json("eg-portal", p_eg_port, "quic", SHARED_KEY_B, cert_pem, key_pem)
        ],
        "outbound": [
            {"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "eg-portal", "tcpRelay": true, "udpRelay": true}}
        ],
        "route": {
            "rules": [
                {"when": {"all": [{"inbound": ["in-ovr"]}, {"network": ["udp"]}]}, "action": {"type": "route", "outbound": "eg-out", "overridePort": target_a.addr.port()}},
                {"when": {"network": ["udp"]}, "action": {"type": "route", "outbound": "eg-out"}}
            ],
            "final": "eg-out"
        }
    });
    let responder_cap1_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "reconnectIntervalSecs": 1}}],
        "outbound": [
            build_nowhere_vector_outbound_json("nw-up", p_eg_port, "quic", SHARED_KEY_B, pin_hex),
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "direct"}
    });
    let entry_cap1_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "s-raw", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_raw_port}, "settings": {"versions": ["5"], "udpRelay": true}},
            {"tag": "s-ovr", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_ovr_port}, "settings": {"versions": ["5"], "udpRelay": true}}
        ],
        "outbound": [
            build_nowhere_vector_outbound_json("v-raw", p_in_raw, portal_ingress_carrier, SHARED_KEY_A, pin_hex),
            build_nowhere_vector_outbound_json("v-ovr", p_in_override, portal_ingress_carrier, SHARED_KEY_A, pin_hex)
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["s-raw"]}, "action": {"type": "route", "outbound": "v-raw"}},
                {"when": {"inbound": ["s-ovr"]}, "action": {"type": "route", "outbound": "v-ovr"}}
            ],
            "final": "v-raw"
        }
    });

    let portal_cap1 = prepare_core(
        parse_native_config_json(&portal_cap1_doc.to_string()).expect("parse portal cap1"),
        6,
    )
    .start()
    .expect("start portal cap1");
    let responder_cap1 = prepare_core(
        parse_native_config_json(&responder_cap1_doc.to_string()).expect("parse responder cap1"),
        4,
    )
    .start()
    .expect("start responder cap1");
    let entry_cap1 = prepare_core(
        parse_native_config_json(&entry_cap1_doc.to_string()).expect("parse entry cap1"),
        4,
    )
    .start()
    .expect("start entry cap1");

    wait_until("cap1 responder ready via warm probe", IO_BOUND, || {
        let (_c, u, r) = open_socks5_udp_associate(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            socks_raw_port,
        )));
        let _ = u.set_read_timeout(Some(Duration::from_millis(400)));
        let _ = u.send_to(&encode_socks5_udp_datagram(target_a.addr, b"warm"), r);
        let mut buf = [0_u8; 128];
        u.recv_from(&mut buf).is_ok()
    });

    let b_before = target_b.received_count();
    {
        let (_ctrl, client_udp, relay_addr) = open_socks5_udp_associate(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            socks_raw_port,
        )));
        client_udp
            .send_to(&encode_socks5_udp_datagram(target_a.addr, b"first-a"), relay_addr)
            .expect("send first-a");
        let mut rx = [0_u8; 256];
        let (n1, _) = client_udp.recv_from(&mut rx).expect("recv first-a");
        let (src1, body1) = decode_socks5_udp_datagram(&rx[..n1]);
        assert_eq!(src1, target_a.addr);
        assert_eq!(body1[0], b'A');
        assert_eq!(&body1[3..], b"first-a");

        client_udp
            .send_to(&encode_socks5_udp_datagram(target_b.addr, b"blocked-b"), relay_addr)
            .expect("send blocked-b");
        client_udp
            .set_read_timeout(Some(Duration::from_millis(180)))
            .expect("set short negative observation timeout");
        assert!(
            client_udp.recv_from(&mut rx).is_err(),
            "2nd destination B must be dropped under maxUdpDestinationsPerSession=1"
        );
        client_udp
            .set_read_timeout(Some(IO_BOUND))
            .expect("restore client UDP read timeout");

        client_udp
            .send_to(&encode_socks5_udp_datagram(target_a.addr, b"second-a"), relay_addr)
            .expect("send second-a");
        let (n2, _) = client_udp.recv_from(&mut rx).expect("recv second-a");
        let (src2, body2) = decode_socks5_udp_datagram(&rx[..n2]);
        assert_eq!(src2, target_a.addr);
        assert_eq!(&body2[3..], b"second-a");
        assert_eq!(
            target_b.received_count(),
            b_before,
            "Target B must receive 0 packets under maxUdpDestinationsPerSession=1"
        );
    }

    {
        let raw_one = SocketAddr::from((Ipv4Addr::LOCALHOST, reserve_udp_port()));
        let raw_two = SocketAddr::from((Ipv4Addr::LOCALHOST, reserve_udp_port()));
        let (_ctrl, client_udp, relay_addr) = open_socks5_udp_associate(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            socks_ovr_port,
        )));
        let mut rx = [0_u8; 256];
        for (raw_dst, msg) in [(raw_one, b"ovr-1".as_slice()), (raw_two, b"ovr-2".as_slice())] {
            client_udp
                .send_to(&encode_socks5_udp_datagram(raw_dst, msg), relay_addr)
                .expect("send overridePort datagram");
            let (n, _) = client_udp.recv_from(&mut rx).expect("recv overridePort reply");
            let (src, body) = decode_socks5_udp_datagram(&rx[..n]);
            assert_eq!(src, raw_dst, "ProxyReplyReverseTable must restore raw port");
            assert_eq!(body[0], b'A');
            assert_eq!(&body[3..], msg);
        }
    }

    shutdown_cleanly(entry_cap1);
    shutdown_cleanly(responder_cap1);
    shutdown_cleanly(portal_cap1);
}

fn verify_preopened_udp_apdm_source_port_isolation(
    portal_ingress_carrier: &str,
    cert_pem: &str,
    key_pem: &str,
    pin_hex: &str,
    target_a: &PeerRecordingUdpEchoServer,
    target_b: &PeerRecordingUdpEchoServer,
) {
    let p_in_apdm = if portal_ingress_carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let p_eg_apdm = reserve_udp_port();
    let socks_apdm_port = reserve_tcp_port();
    let mut in_apdm_json = build_nowhere_portal_inbound_json(
        "in-apdm",
        p_in_apdm,
        portal_ingress_carrier,
        SHARED_KEY_A,
        cert_pem,
        key_pem,
    );
    in_apdm_json["settings"]["udpNat"] = json!({"mapping": "addressAndPortDependent"});

    let portal_apdm_doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {"maxUdpDestinationsPerSession": 2}
        },
        "inbound": [
            in_apdm_json,
            build_nowhere_portal_inbound_json("eg-portal", p_eg_apdm, "quic", SHARED_KEY_B, cert_pem, key_pem)
        ],
        "outbound": [
            {"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "eg-portal", "tcpRelay": true, "udpRelay": true}}
        ],
        "route": {
            "rules": [{"when": {"network": ["udp"]}, "action": {"type": "route", "outbound": "eg-out"}}],
            "final": "eg-out"
        }
    });
    let responder_apdm_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "reconnectIntervalSecs": 1}}],
        "outbound": [
            build_nowhere_vector_outbound_json("nw-up", p_eg_apdm, "quic", SHARED_KEY_B, pin_hex),
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "direct"}
    });
    let entry_apdm_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "s-apdm", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_apdm_port}, "settings": {"versions": ["5"], "udpRelay": true}}
        ],
        "outbound": [
            build_nowhere_vector_outbound_json("v-apdm", p_in_apdm, portal_ingress_carrier, SHARED_KEY_A, pin_hex)
        ],
        "route": {"final": "v-apdm"}
    });

    let portal_apdm = prepare_core(
        parse_native_config_json(&portal_apdm_doc.to_string()).expect("parse portal apdm"),
        4,
    )
    .start()
    .expect("start portal apdm");
    let responder_apdm = prepare_core(
        parse_native_config_json(&responder_apdm_doc.to_string()).expect("parse responder apdm"),
        4,
    )
    .start()
    .expect("start responder apdm");
    let entry_apdm = prepare_core(
        parse_native_config_json(&entry_apdm_doc.to_string()).expect("parse entry apdm"),
        4,
    )
    .start()
    .expect("start entry apdm");

    wait_until("apdm responder ready via warm probe", IO_BOUND, || {
        let (_c, u, r) = open_socks5_udp_associate(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            socks_apdm_port,
        )));
        let _ = u.set_read_timeout(Some(Duration::from_millis(400)));
        let _ = u.send_to(&encode_socks5_udp_datagram(target_a.addr, b"warm"), r);
        let mut buf = [0_u8; 128];
        u.recv_from(&mut buf).is_ok()
    });

    {
        let (_ctrl, client_udp, relay_addr) = open_socks5_udp_associate(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            socks_apdm_port,
        )));
        let send_and_read_port = |dst: SocketAddr, expected_tag: u8, msg: &[u8]| -> u16 {
            client_udp
                .send_to(&encode_socks5_udp_datagram(dst, msg), relay_addr)
                .expect("send APDM probe");
            let mut rx = [0_u8; 256];
            let (n, _) = client_udp.recv_from(&mut rx).expect("recv APDM reply");
            let (src, body) = decode_socks5_udp_datagram(&rx[..n]);
            assert_eq!(src, dst);
            assert_eq!(body[0], expected_tag);
            assert_eq!(&body[3..], msg);
            u16::from_be_bytes([body[1], body[2]])
        };

        let first_alpha_port = send_and_read_port(target_a.addr, b'A', b"apdm-a1");
        let first_beta_port = send_and_read_port(target_b.addr, b'B', b"apdm-b1");
        let second_alpha_port = send_and_read_port(target_a.addr, b'A', b"apdm-a2");
        assert_ne!(
            first_alpha_port, first_beta_port,
            "APDM mapping on {portal_ingress_carrier} must isolate Egress source ports for A vs B"
        );
        assert_eq!(
            first_alpha_port, second_alpha_port,
            "APDM mapping on {portal_ingress_carrier} must reuse A's Egress source port"
        );
    }

    shutdown_cleanly(entry_apdm);
    shutdown_cleanly(responder_apdm);
    shutdown_cleanly(portal_apdm);
}

#[test]
fn nowhere_egress_preopened_udp_enforces_effective_destination_cap_and_apdm_mapping() {
    let (cert_pem, key_pem, pin_hex) = generate_self_signed_identity("nat-portal.example");
    let target_a = PeerRecordingUdpEchoServer::start(b'A');
    let target_b = PeerRecordingUdpEchoServer::start(b'B');

    for portal_ingress_carrier in ["tls", "quic"] {
        verify_preopened_udp_destination_cap_and_override(
            portal_ingress_carrier,
            &cert_pem,
            &key_pem,
            &pin_hex,
            &target_a,
            &target_b,
        );
        verify_preopened_udp_apdm_source_port_isolation(
            portal_ingress_carrier,
            &cert_pem,
            &key_pem,
            &pin_hex,
            &target_a,
            &target_b,
        );
    }
}

struct GeneratedIdentityWithDer {
    cert_der: rustls::pki_types::CertificateDer<'static>,
    cert_pem: String,
    key_pem: String,
    pin_hex: String,
}

fn generate_identity_with_der(dns_name: &str) -> GeneratedIdentityWithDer {
    let generated = rcgen::generate_simple_self_signed(vec![dns_name.to_owned()])
        .expect("generate self-signed Nowhere test identity");
    let cert_der = generated.cert.der().clone();
    let cert_pem = encode_pem("CERTIFICATE", cert_der.as_ref());
    let key_pem = encode_pem("PRIVATE KEY", &generated.signing_key.serialize_der());
    let pin_hex = sha256_hex(cert_der.as_ref());
    GeneratedIdentityWithDer {
        cert_der,
        cert_pem,
        key_pem,
        pin_hex,
    }
}

fn sha256_digest_bytes(data: &[u8]) -> [u8; 32] {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        panic!("TLS13_AES_128_GCM_SHA256 must be a TLS 1.3 cipher suite");
    };
    let digest = suite.common.hash_provider.hash(data);
    digest
        .as_ref()
        .try_into()
        .expect("32-byte SHA-256 digest slice")
}

fn hmac_sha256_digest(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0_u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256_digest_bytes(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    for &byte in &key_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256_digest_bytes(&inner);

    let mut outer = [0_u8; 96];
    for (idx, &byte) in key_block.iter().enumerate() {
        outer[idx] = byte ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_hash);
    sha256_digest_bytes(&outer)
}

fn dial_raw_tls_uot_stream(
    portal_tls_addr: SocketAddr,
    server_dns: &str,
    cert_der: &rustls::pki_types::CertificateDer<'static>,
    shared_key_ascii: &str,
) -> (u8, rustls::StreamOwned<rustls::ClientConnection, TcpStream>) {
    let tcp = TcpStream::connect(portal_tls_addr).expect("connect raw TLS UoT probe TCP");
    tcp.set_read_timeout(Some(IO_BOUND))
        .expect("set raw TLS probe read timeout");
    tcp.set_write_timeout(Some(IO_BOUND))
        .expect("set raw TLS probe write timeout");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert_der.clone())
        .expect("add server root cert to probe store");
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("configure TLS 1.3 version")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"nw3".to_vec()];
    let server_name = rustls::pki_types::ServerName::try_from(server_dns.to_owned())
        .expect("parse TLS probe ServerName");
    let conn = rustls::ClientConnection::new(Arc::new(client_cfg), server_name)
        .expect("create rustls ClientConnection");
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .expect("complete raw TLS 1.3 handshake");
    }

    let mut exporter = [0_u8; 32];
    stream
        .conn
        .export_keying_material(&mut exporter, b"EXPORTER-Nowhere-nw3-Auth", Some(b""))
        .expect("export NW3 TLS 1.3 keying material");
    let salt = sha256_digest_bytes(b"nowhere/nw3/auth-root");
    let auth_root = hmac_sha256_digest(&salt, shared_key_ascii.as_bytes());
    let vector_key = hmac_sha256_digest(&auth_root, b"vector-authentication\x01");
    let mut frame_input = [0_u8; 33];
    frame_input[0] = 0x01; // AuthTransport::Tls
    frame_input[1..].copy_from_slice(&exporter);
    let mac = hmac_sha256_digest(&vector_key, &frame_input);

    let mut request = [0_u8; 17];
    request[..16].copy_from_slice(&mac[..16]);
    request[16] = 0x01; // Request::Udp (FlowStart::Udp)
    stream
        .write_all(&request)
        .expect("write NW3 AuthFrame + Request::Udp");
    stream.flush().expect("flush NW3 Request::Udp");

    let mut setup_code = [0_u8; 1];
    stream
        .read_exact(&mut setup_code)
        .expect("read NW3 SetupResult byte");
    (setup_code[0], stream)
}

fn send_and_expect_tagged_socks5_udp(
    client_udp: &UdpSocket,
    relay_addr: SocketAddr,
    target_addr: SocketAddr,
    expected_tag: u8,
    payload: &[u8],
    describe_context: impl FnOnce() -> String,
) {
    let payload_text = String::from_utf8_lossy(payload);
    if let Err(err) = client_udp.send_to(&encode_socks5_udp_datagram(target_addr, payload), relay_addr)
    {
        panic!(
            "send SOCKS5 UDP datagram failed (payload={payload_text:?}, expected_tag={:?}, {}): {err:?}",
            char::from(expected_tag),
            describe_context()
        );
    }
    let mut rx = [0_u8; 256];
    let (len, _) = match client_udp.recv_from(&mut rx) {
        Ok(res) => res,
        Err(err) => panic!(
            "receive SOCKS5 UDP reply failed (payload={payload_text:?}, expected_tag={:?}, {}): {err:?}",
            char::from(expected_tag),
            describe_context()
        ),
    };
    let (source, body) = decode_socks5_udp_datagram(&rx[..len]);
    assert_eq!(
        source,
        target_addr,
        "SOCKS5 UDP reply source mismatch (payload={payload_text:?}, {})",
        describe_context()
    );
    assert_eq!(
        body[0],
        expected_tag,
        "expected exit responder tag {:?}, got {:?} (payload={payload_text:?}, {})",
        char::from(expected_tag),
        char::from(body[0]),
        describe_context()
    );
    assert_eq!(
        &body[3..],
        payload,
        "SOCKS5 UDP echoed payload mismatch (payload={payload_text:?}, {})",
        describe_context()
    );
}

fn portal_udp_slot_summary(
    budgets: &CoreResourceBudgets,
    portal_core: &CoreInstance,
    entry_core: &CoreInstance,
) -> String {
    let portal_snap = portal_core.control().native_raw_socks_snapshot();
    let entry_snap = entry_core.control().native_raw_socks_snapshot();
    format!(
        "portal_udp_occupied={}, in_dual_udp_occupied={}, portal_snap={portal_snap:?}, entry_snap={entry_snap:?}",
        budgets.udp_sessions.occupied(),
        budgets.inbound_udp_session_occupied("in-dual"),
    )
}

fn assert_portal_udp_slots_occupied(
    budgets: &CoreResourceBudgets,
    inbound_max_sessions: Option<usize>,
    stage: &str,
    entry_carrier: &str,
    global_max_udp_sessions: usize,
) {
    assert_eq!(
        budgets.udp_sessions.occupied(),
        1,
        "{stage} ({entry_carrier}, global={global_max_udp_sessions}, inbound={inbound_max_sessions:?}) must hold 1 global UDP session permit"
    );
    if inbound_max_sessions.is_some() {
        assert_eq!(
            budgets.inbound_udp_session_occupied("in-dual"),
            1,
            "{stage} ({entry_carrier}, global={global_max_udp_sessions}, inbound={inbound_max_sessions:?}) must hold 1 in-dual UDP session permit"
        );
    }
}

fn wait_portal_udp_slots_released(
    budgets: &CoreResourceBudgets,
    inbound_max_sessions: Option<usize>,
    stage: &str,
    entry_carrier: &str,
    global_max_udp_sessions: usize,
    portal_core: &CoreInstance,
    entry_core: &CoreInstance,
) {
    let deadline = Instant::now() + IO_BOUND;
    while Instant::now() < deadline {
        let global_free = budgets.udp_sessions.occupied() == 0;
        let inbound_free = inbound_max_sessions.is_none()
            || budgets.inbound_udp_session_occupied("in-dual") == 0;
        if global_free && inbound_free {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!(
        "timed out waiting for Portal UDP permits to release at {stage} ({entry_carrier}, global={global_max_udp_sessions}, inbound={inbound_max_sessions:?}, {})",
        portal_udp_slot_summary(budgets, portal_core, entry_core)
    );
}

fn start_tagged_egress_responder(
    portal_egress_port: u16,
    override_target_port: u16,
    pin_hex: &str,
) -> CoreInstance {
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "eg-in",
            "protocol": "nowhereEgress",
            "settings": {
                "outbound": "nw-up",
                "tlsPoolMax": 4,
                "reconnectIntervalSecs": 1
            }
        }],
        "outbound": [
            build_nowhere_vector_outbound_json("nw-up", portal_egress_port, "tls", SHARED_KEY_B, pin_hex),
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": [{
                "when": {"network": ["udp"]},
                "action": {"type": "route", "outbound": "direct", "overridePort": override_target_port}
            }],
            "final": "direct"
        }
    });
    prepare_core(
        parse_native_config_json(&doc.to_string()).expect("parse tagged egress responder config"),
        4,
    )
    .start()
    .expect("start tagged egress responder Core")
}

struct SelectorSingleSlotPorts {
    portal_tls: u16,
    portal_quic: u16,
    eg_alpha: u16,
    eg_beta: u16,
    socks_entry: u16,
}

fn build_selector_single_slot_configs(
    ports: &SelectorSingleSlotPorts,
    entry_carrier: &str,
    global_max_udp_sessions: usize,
    inbound_max_sessions: Option<usize>,
    identity: &GeneratedIdentityWithDer,
) -> (Value, Value) {
    let mut dual_settings = json!({
        "carriers": ["tls", "quic"],
        "key": SHARED_KEY_A,
        "udpRelay": true,
        "morph": {"enabled": false}
    });
    if let Some(cap) = inbound_max_sessions {
        dual_settings["udpNat"] = json!({"maxSessions": cap});
    }

    let portal_doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {"maxUdpSessions": global_max_udp_sessions}
        },
        "inbound": [
            {
                "tag": "in-dual",
                "protocol": "nowhere",
                "listen": [
                    {"address": "127.0.0.1", "port": ports.portal_tls, "networks": ["tcp"]},
                    {"address": "127.0.0.1", "port": ports.portal_quic, "networks": ["udp"]}
                ],
                "settings": dual_settings,
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": identity.cert_pem, "key": identity.key_pem}]}
                }
            },
            build_nowhere_portal_inbound_json("eg-portal-a", ports.eg_alpha, "tls", SHARED_KEY_B, &identity.cert_pem, &identity.key_pem),
            build_nowhere_portal_inbound_json("eg-portal-b", ports.eg_beta, "tls", SHARED_KEY_B, &identity.cert_pem, &identity.key_pem)
        ],
        "outbound": [
            {"tag": "eg-out-a", "protocol": "nowhereEgress", "settings": {"inbound": "eg-portal-a", "tcpRelay": true, "udpRelay": true}},
            {"tag": "eg-out-b", "protocol": "nowhereEgress", "settings": {"inbound": "eg-portal-b", "tcpRelay": true, "udpRelay": true}},
            {
                "tag": "choose",
                "group": "selector",
                "settings": {
                    "members": ["eg-out-a", "eg-out-b"],
                    "default": "eg-out-a",
                    "interruptExisting": true
                }
            }
        ],
        "route": {"final": "choose"}
    });

    let entry_target_port = if entry_carrier == "quic" {
        ports.portal_quic
    } else {
        ports.portal_tls
    };
    let entry_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": ports.socks_entry},
            "settings": {"versions": ["5"], "udpRelay": true}
        }],
        "outbound": [{
            "tag": "vec-out",
            "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": entry_target_port},
            "settings": {
                "carrier": entry_carrier,
                "key": SHARED_KEY_A,
                "udpRelay": true,
                "morph": {"enabled": false}
            },
            "security": {
                "type": "tls",
                "settings": {"trust": {"pinnedCertSha256Only": [identity.pin_hex]}}
            }
        }],
        "route": {"final": "vec-out"}
    });
    (portal_doc, entry_doc)
}

fn verify_portal_selector_preopened_single_slot_release(
    entry_carrier: &str,
    global_max_udp_sessions: usize,
    inbound_max_sessions: Option<usize>,
    server_dns: &str,
    identity: &GeneratedIdentityWithDer,
    echo_alpha: &PeerRecordingUdpEchoServer,
    echo_beta: &PeerRecordingUdpEchoServer,
) {
    let ports = SelectorSingleSlotPorts {
        portal_tls: reserve_tcp_port(),
        portal_quic: reserve_udp_port(),
        eg_alpha: reserve_tcp_port(),
        eg_beta: reserve_tcp_port(),
        socks_entry: reserve_tcp_port(),
    };
    let counter_alpha = TcpPassThroughCounter::start(ports.eg_alpha);
    let counter_beta = TcpPassThroughCounter::start(ports.eg_beta);
    let logical_probe_target = SocketAddr::from((Ipv4Addr::LOCALHOST, echo_alpha.addr.port()));
    let (portal_doc, entry_doc) = build_selector_single_slot_configs(
        &ports,
        entry_carrier,
        global_max_udp_sessions,
        inbound_max_sessions,
        identity,
    );

    let portal_plan =
        parse_native_config_json(&portal_doc.to_string()).expect("parse selector portal config");
    let portal_budgets = CoreResourceBudgets::from_limits(portal_plan.limits());
    let portal_core = {
        let _budget_scope = enter_resource_budget_scope(Arc::clone(&portal_budgets));
        prepare_core(portal_plan, 6)
    }
    .start()
    .expect("start selector portal Core");
    let responder_alpha =
        start_tagged_egress_responder(counter_alpha.port, echo_alpha.addr.port(), &identity.pin_hex);
    let responder_beta =
        start_tagged_egress_responder(counter_beta.port, echo_beta.addr.port(), &identity.pin_hex);
    wait_until("both egress responders registered standby seeds", IO_BOUND, || {
        counter_alpha.open_count() >= 1 && counter_beta.open_count() >= 1
    });
    let entry_core = prepare_core(
        parse_native_config_json(&entry_doc.to_string()).expect("parse selector entry config"),
        4,
    )
    .start()
    .expect("start selector entry Core");

    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ports.socks_entry));
    let portal_tls_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ports.portal_tls));
    let describe_stage = |stage: &'static str| {
        let budgets = Arc::clone(&portal_budgets);
        let portal = &portal_core;
        let entry = &entry_core;
        move || {
            format!(
                "stage={stage}, carrier={entry_carrier}, global={global_max_udp_sessions}, inbound={inbound_max_sessions:?}, {}",
                portal_udp_slot_summary(&budgets, portal, entry)
            )
        }
    };

    // 1. Claimed active UDP session: echo via A, prove single-slot saturation (SetupResult::FlowLimit = 0x02),
    // keep old SOCKS5 TCP control socket open, switch choose -> eg-out-b (+ repeated idempotent switch),
    // wait for Portal's actual UDP budget permits to release, and verify a fresh SOCKS5 UDP association
    // acquires the freed slot and echoes via B.
    let (held_old_ctrl, held_old_udp, held_old_relay) = open_socks5_udp_associate(socks_addr);
    send_and_expect_tagged_socks5_udp(
        &held_old_udp,
        held_old_relay,
        logical_probe_target,
        b'A',
        b"claimed-before-switch",
        describe_stage("claimed-before-switch"),
    );
    assert_portal_udp_slots_occupied(
        &portal_budgets,
        inbound_max_sessions,
        "claimed-before-switch",
        entry_carrier,
        global_max_udp_sessions,
    );
    let (saturated_code, saturated_probe) = dial_raw_tls_uot_stream(
        portal_tls_addr,
        server_dns,
        &identity.cert_der,
        SHARED_KEY_A,
    );
    assert_eq!(
        saturated_code, 0x02,
        "single-slot cap ({entry_carrier}, global={global_max_udp_sessions}, inbound={inbound_max_sessions:?}) must reject concurrent UoT with FlowLimit (0x02)"
    );
    drop(saturated_probe);

    assert_eq!(
        portal_core
            .control()
            .select_outbound_group("choose", "eg-out-b"),
        Ok(true),
        "switching selector choose -> eg-out-b must succeed"
    );
    assert_eq!(
        portal_core
            .control()
            .select_outbound_group("choose", "eg-out-b"),
        Ok(false),
        "repeated selector selection to eg-out-b must be idempotent"
    );

    wait_portal_udp_slots_released(
        &portal_budgets,
        inbound_max_sessions,
        "after-claimed-switch",
        entry_carrier,
        global_max_udp_sessions,
        &portal_core,
        &entry_core,
    );
    wait_until("Responder B standby replenished if needed", IO_BOUND, || {
        counter_beta.open_count() >= 1
    });
    let (fresh_ctrl, fresh_udp, fresh_relay) = open_socks5_udp_associate(socks_addr);
    send_and_expect_tagged_socks5_udp(
        &fresh_udp,
        fresh_relay,
        logical_probe_target,
        b'B',
        b"fresh-after-claimed-cancel",
        describe_stage("fresh-after-claimed-cancel"),
    );
    drop((fresh_ctrl, fresh_udp));
    drop((held_old_ctrl, held_old_udp));

    // 2. Unclaimed 0-packet UDP session: wait for prior association permits to release, open raw TLS UoT
    // stream (SetupResult::Ready = 0x00), send 0 datagrams, prove single-slot saturation (0x02), switch
    // choose -> eg-out-a while unclaimed stream stays open, wait for Portal's UDP permits to release, and
    // verify a fresh SOCKS5 UDP association over `entry_carrier` echoes via A.
    wait_portal_udp_slots_released(
        &portal_budgets,
        inbound_max_sessions,
        "before-unclaimed-open",
        entry_carrier,
        global_max_udp_sessions,
        &portal_core,
        &entry_core,
    );
    let (unclaimed_code, held_unclaimed_tls) = dial_raw_tls_uot_stream(
        portal_tls_addr,
        server_dns,
        &identity.cert_der,
        SHARED_KEY_A,
    );
    assert_eq!(
        unclaimed_code,
        0x00,
        "unclaimed UoT open must succeed after Portal UDP permits dropped to 0 ({})",
        describe_stage("unclaimed-open")()
    );
    assert_portal_udp_slots_occupied(
        &portal_budgets,
        inbound_max_sessions,
        "unclaimed-before-switch",
        entry_carrier,
        global_max_udp_sessions,
    );
    let (blocked_by_unclaimed, blocked_stream) = dial_raw_tls_uot_stream(
        portal_tls_addr,
        server_dns,
        &identity.cert_der,
        SHARED_KEY_A,
    );
    assert_eq!(
        blocked_by_unclaimed, 0x02,
        "0-packet unclaimed UoT stream must hold the sole UDP session permit until cancelled"
    );
    drop(blocked_stream);

    assert_eq!(
        portal_core
            .control()
            .select_outbound_group("choose", "eg-out-a"),
        Ok(true),
        "switching selector choose -> eg-out-a must cancel unclaimed pre-opened UoT session"
    );
    wait_portal_udp_slots_released(
        &portal_budgets,
        inbound_max_sessions,
        "after-unclaimed-switch",
        entry_carrier,
        global_max_udp_sessions,
        &portal_core,
        &entry_core,
    );
    wait_until("Responder A standby ready after switch", IO_BOUND, || {
        counter_alpha.open_count() >= 1
    });
    let (after_unclaimed_ctrl, after_unclaimed_udp, after_unclaimed_relay) =
        open_socks5_udp_associate(socks_addr);
    send_and_expect_tagged_socks5_udp(
        &after_unclaimed_udp,
        after_unclaimed_relay,
        logical_probe_target,
        b'A',
        b"fresh-after-unclaimed-cancel",
        describe_stage("fresh-after-unclaimed-cancel"),
    );
    drop((after_unclaimed_ctrl, after_unclaimed_udp));
    drop(held_unclaimed_tls);

    wait_until("Portal recorded cancelled UoT session", IO_BOUND, || {
        portal_core
            .control()
            .native_raw_socks_snapshot()
            .is_some_and(|snap| snap.cancelled >= 1)
    });
    let portal_snap = portal_core
        .control()
        .native_raw_socks_snapshot()
        .expect("Portal native_raw_socks_snapshot");
    assert_eq!(
        portal_snap.session_errors, 0,
        "selector route cancellation on {entry_carrier} must record zero session_errors: {portal_snap:?}"
    );
    assert!(
        portal_snap.cancelled >= 1,
        "Portal must record cancelled UoT sessions cleanly: {portal_snap:?}"
    );

    shutdown_cleanly(entry_core);
    shutdown_cleanly(responder_alpha);
    shutdown_cleanly(responder_beta);
    shutdown_cleanly(portal_core);
}

fn verify_selector_non_interrupt_and_non_preopened_controls(
    identity: &GeneratedIdentityWithDer,
    echo_alpha: &PeerRecordingUdpEchoServer,
    echo_beta: &PeerRecordingUdpEchoServer,
) {
    let leaf_alpha_port = reserve_tcp_port();
    let leaf_beta_port = reserve_tcp_port();
    let build_direct_leaf = |port: u16, override_port: u16| {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [build_nowhere_portal_inbound_json(
                "leaf-in",
                port,
                "tls",
                SHARED_KEY_A,
                &identity.cert_pem,
                &identity.key_pem
            )],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "rules": [{
                    "when": {"network": ["udp"]},
                    "action": {"type": "route", "outbound": "direct", "overridePort": override_port}
                }],
                "final": "direct"
            }
        });
        prepare_core(
            parse_native_config_json(&doc.to_string()).expect("parse direct leaf config"),
            4,
        )
        .start()
        .expect("start direct leaf Core")
    };
    let leaf_alpha = build_direct_leaf(leaf_alpha_port, echo_alpha.addr.port());
    let leaf_beta = build_direct_leaf(leaf_beta_port, echo_beta.addr.port());

    let portal_keep_port = reserve_tcp_port();
    let eg_alpha_port = reserve_tcp_port();
    let eg_beta_port = reserve_tcp_port();
    let counter_alpha = TcpPassThroughCounter::start(eg_alpha_port);
    let counter_beta = TcpPassThroughCounter::start(eg_beta_port);
    let socks_keep_entry_port = reserve_tcp_port();
    let socks_direct_router_port = reserve_tcp_port();

    let router_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            build_nowhere_portal_inbound_json("in-keep", portal_keep_port, "tls", SHARED_KEY_A, &identity.cert_pem, &identity.key_pem),
            build_nowhere_portal_inbound_json("eg-portal-a", eg_alpha_port, "tls", SHARED_KEY_B, &identity.cert_pem, &identity.key_pem),
            build_nowhere_portal_inbound_json("eg-portal-b", eg_beta_port, "tls", SHARED_KEY_B, &identity.cert_pem, &identity.key_pem),
            {
                "tag": "socks-direct-group",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_direct_router_port},
                "settings": {"versions": ["5"], "udpRelay": true}
            }
        ],
        "outbound": [
            {"tag": "eg-out-a", "protocol": "nowhereEgress", "settings": {"inbound": "eg-portal-a", "tcpRelay": true, "udpRelay": true}},
            {"tag": "eg-out-b", "protocol": "nowhereEgress", "settings": {"inbound": "eg-portal-b", "tcpRelay": true, "udpRelay": true}},
            build_nowhere_vector_outbound_json("vec-a", leaf_alpha_port, "tls", SHARED_KEY_A, &identity.pin_hex),
            build_nowhere_vector_outbound_json("vec-b", leaf_beta_port, "tls", SHARED_KEY_A, &identity.pin_hex),
            {
                "tag": "choose-keep",
                "group": "selector",
                "settings": {
                    "members": ["eg-out-a", "eg-out-b"],
                    "default": "eg-out-a",
                    "interruptExisting": false
                }
            },
            {
                "tag": "choose-direct",
                "group": "selector",
                "settings": {
                    "members": ["vec-a", "vec-b"],
                    "default": "vec-a",
                    "interruptExisting": true
                }
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-keep"]}, "action": {"type": "route", "outbound": "choose-keep"}},
                {"when": {"inbound": ["socks-direct-group"]}, "action": {"type": "route", "outbound": "choose-direct"}}
            ],
            "final": "choose-keep"
        }
    });
    let entry_keep_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-keep",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_keep_entry_port},
            "settings": {"versions": ["5"], "udpRelay": true}
        }],
        "outbound": [build_nowhere_vector_outbound_json(
            "vec-keep",
            portal_keep_port,
            "tls",
            SHARED_KEY_A,
            &identity.pin_hex
        )],
        "route": {"final": "vec-keep"}
    });

    let router_core = prepare_core(
        parse_native_config_json(&router_doc.to_string()).expect("parse control router config"),
        8,
    )
    .start()
    .expect("start control router Core");
    let responder_alpha =
        start_tagged_egress_responder(counter_alpha.port, echo_alpha.addr.port(), &identity.pin_hex);
    let responder_beta =
        start_tagged_egress_responder(counter_beta.port, echo_beta.addr.port(), &identity.pin_hex);
    wait_until("control egress responders registered standbys", IO_BOUND, || {
        counter_alpha.open_count() >= 1 && counter_beta.open_count() >= 1
    });
    let entry_keep_core = prepare_core(
        parse_native_config_json(&entry_keep_doc.to_string()).expect("parse entry keep config"),
        4,
    )
    .start()
    .expect("start entry keep Core");

    let logical_target = SocketAddr::from((Ipv4Addr::LOCALHOST, echo_alpha.addr.port()));

    // Control A: `interruptExisting = false` keeps existing pre-opened association on A while new ones use B.
    let socks_keep_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_keep_entry_port));
    let (keep_first_ctrl, keep_first_udp, keep_first_relay) =
        open_socks5_udp_associate(socks_keep_addr);
    send_and_expect_tagged_socks5_udp(
        &keep_first_udp,
        keep_first_relay,
        logical_target,
        b'A',
        b"keep-existing-before-switch",
        || "control=non-interrupt-before-switch".to_owned(),
    );
    assert_eq!(
        router_core
            .control()
            .select_outbound_group("choose-keep", "eg-out-b"),
        Ok(true)
    );
    let (keep_second_ctrl, keep_second_udp, keep_second_relay) =
        open_socks5_udp_associate(socks_keep_addr);
    send_and_expect_tagged_socks5_udp(
        &keep_second_udp,
        keep_second_relay,
        logical_target,
        b'B',
        b"new-session-after-non-interrupt-switch",
        || "control=non-interrupt-new-session".to_owned(),
    );
    send_and_expect_tagged_socks5_udp(
        &keep_first_udp,
        keep_first_relay,
        logical_target,
        b'A',
        b"existing-session-stays-on-alpha",
        || "control=non-interrupt-existing-session".to_owned(),
    );
    drop((keep_second_ctrl, keep_second_udp));
    drop((keep_first_ctrl, keep_first_udp));

    // Control B: Non-preopened `AdaptiveUdpNatPool` (`socks` -> `selector` over direct `Vector` outbounds
    // with `interruptExisting = true`) keeps the client SOCKS5 UDP session alive and dynamically routes
    // subsequent packets via B on the very same association.
    let socks_direct_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_direct_router_port));
    let (direct_ctrl, direct_udp, direct_relay) = open_socks5_udp_associate(socks_direct_addr);
    send_and_expect_tagged_socks5_udp(
        &direct_udp,
        direct_relay,
        logical_target,
        b'A',
        b"same-assoc-before-switch",
        || "control=non-preopened-before-switch".to_owned(),
    );
    assert_eq!(
        router_core
            .control()
            .select_outbound_group("choose-direct", "vec-b"),
        Ok(true)
    );
    send_and_expect_tagged_socks5_udp(
        &direct_udp,
        direct_relay,
        logical_target,
        b'B',
        b"same-assoc-after-switch",
        || "control=non-preopened-after-switch".to_owned(),
    );
    drop((direct_ctrl, direct_udp));

    shutdown_cleanly(entry_keep_core);
    shutdown_cleanly(responder_alpha);
    shutdown_cleanly(responder_beta);
    shutdown_cleanly(router_core);
    shutdown_cleanly(leaf_alpha);
    shutdown_cleanly(leaf_beta);
}

#[test]
fn nowhere_selector_udp_switch_releases_preopened_sessions_under_single_slot_caps_and_preserves_controls() {
    let server_dns = "selector-portal.example";
    let identity = generate_identity_with_der(server_dns);
    let echo_alpha = PeerRecordingUdpEchoServer::start(b'A');
    let echo_beta = PeerRecordingUdpEchoServer::start(b'B');

    // Cover TLS & QUIC Portal ingress across both `general.limits.maxUdpSessions = 1`
    // and per-inbound `settings.udpNat.maxSessions = 1`.
    for (carrier, global_cap, inbound_cap) in [
        ("tls", 1_usize, Some(1_usize)),
        ("quic", 1_usize, None),
        ("quic", 8_usize, Some(1_usize)),
    ] {
        verify_portal_selector_preopened_single_slot_release(
            carrier,
            global_cap,
            inbound_cap,
            server_dns,
            &identity,
            &echo_alpha,
            &echo_beta,
        );
    }

    verify_selector_non_interrupt_and_non_preopened_controls(&identity, &echo_alpha, &echo_beta);
}
