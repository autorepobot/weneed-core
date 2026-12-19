// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end Core lifecycle and relay tests for the direct Nowhere (`NW3`) protocol
//! across TLS 1.3 and QUIC v1 carriers, Morph grades/ciphers/preludes, global
//! `pinnedCertSha256Only` verification, multi-port QUIC hopping, and UDP fragmentation.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use weneed_config_adapter::{CoreConfigPlan, NativeLogLevel, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstance, CoreInstanceBuilder, PlatformNetwork,
    PlatformNetworkCoverage, PreparedCorePlan, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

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

fn reserve_tcp_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral TCP port")
        .local_addr()
        .expect("ephemeral TCP local_addr")
        .port()
}

fn reserve_udp_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral UDP port")
        .local_addr()
        .expect("ephemeral UDP local_addr")
        .port()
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

fn exercise_multi_target_udp(socks_addr: SocketAddr, large_len: usize) {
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
