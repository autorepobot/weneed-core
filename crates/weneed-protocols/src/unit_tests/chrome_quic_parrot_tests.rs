// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Wire capture and protocol tests for Official Chrome QUIC Parrot,
//! strictly aligned with `apernet-quic-go-fixed`.

use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ED25519, PKCS_RSA_SHA256, SignatureAlgorithm,
};
use rustls::client::{ClientHelloProfile, Resumption};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;
use tokio::net::UdpSocket;
use weneed_config_adapter::{BrowserFingerprint, NativeRemoteTlsPlan, TlsVersions};

use crate::tls_bridge::{RemoteTlsClientOptions, build_remote_tls_client_config};

struct GeneratedPki {
    roots: RootCertStore,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn generate_pki(alg: &'static SignatureAlgorithm) -> GeneratedPki {
    let ca_key = KeyPair::generate_for(alg).expect("generate CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("self-sign CA");

    let srv_key = KeyPair::generate_for(alg).expect("generate server key");
    let mut srv_params = CertificateParams::new(vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .expect("server params");
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params
        .signed_by(&srv_key, &issuer)
        .expect("sign server leaf");

    let mut roots = RootCertStore::empty();
    roots
        .add(issuer.der().clone())
        .expect("add CA root to RootCertStore");
    GeneratedPki {
        roots,
        cert_chain: vec![leaf.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
    }
}

fn build_server_config(pki: &GeneratedPki, alpn: &[&[u8]]) -> quinn::ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(pki.cert_chain.clone(), pki.key.clone_key())
        .expect("server cert");
    tls.alpn_protocols = alpn.iter().map(|p| (*p).to_vec()).collect();
    tls.max_early_data_size = 0;
    let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QuicServerConfig");
    quinn::ServerConfig::with_crypto(Arc::new(quic_srv))
}

fn build_client_config(
    roots: RootCertStore,
    alpn: &[&[u8]],
    chrome_parrot: bool,
) -> quinn::ClientConfig {
    let provider = weneed_tls_certs::browser_tls::provider(
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        chrome_parrot.then_some(BrowserFingerprint::Chrome133),
    )
    .expect("provider");
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    if chrome_parrot {
        tls = tls.with_client_hello_profile(ClientHelloProfile::Chrome133);
        tls.resumption = Resumption::disabled();
        tls.enable_early_data = false;
    } else {
        tls.enable_early_data = false;
    }
    tls.alpn_protocols = alpn.iter().map(|p| (*p).to_vec()).collect();
    let quic_cli =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QuicClientConfig");
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_cli));
    if chrome_parrot {
        let mut transport = quinn::TransportConfig::default();
        transport.chrome_parrot(true);
        cfg.transport_config(Arc::new(transport));
    }
    cfg
}

/// Transparent loopback UDP capture proxy that records every client -> server datagram verbatim.
struct UdpCaptureProxy {
    proxy_addr: SocketAddr,
    captured_c2s: Arc<Mutex<Vec<Vec<u8>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl UdpCaptureProxy {
    async fn start(server_addr: SocketAddr) -> Self {
        let proxy_sock = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind proxy socket"),
        );
        let upstream_sock = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind upstream socket"),
        );
        let proxy_addr = proxy_sock.local_addr().expect("proxy local addr");
        let captured_c2s: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let client_addr_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let c2s_log = Arc::clone(&captured_c2s);
        let p_in = Arc::clone(&proxy_sock);
        let u_out = Arc::clone(&upstream_sock);
        let client_slot_c2s = Arc::clone(&client_addr_slot);

        let p_out = Arc::clone(&proxy_sock);
        let u_in = Arc::clone(&upstream_sock);
        let client_slot_s2c = Arc::clone(&client_addr_slot);

        let task = tokio::spawn(async move {
            let mut c_buf = vec![0u8; 65_535];
            let mut s_buf = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    res = p_in.recv_from(&mut c_buf) => {
                        let Ok((n, from)) = res else { break };
                        *client_slot_c2s.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(from);
                        c2s_log.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(c_buf[..n].to_vec());
                        if u_out.send_to(&c_buf[..n], server_addr).await.is_err() {
                            break;
                        }
                    }
                    res = u_in.recv_from(&mut s_buf) => {
                        let Ok((n, _)) = res else { break };
                        let client = *client_slot_s2c.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(dst) = client && p_out.send_to(&s_buf[..n], dst).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            proxy_addr,
            captured_c2s,
            task,
        }
    }

    fn snapshot_c2s(&self) -> Vec<Vec<u8>> {
        self.captured_c2s
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Drop for UdpCaptureProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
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

#[derive(Debug)]
struct DecodedInitialPacket {
    datagram_len: usize,
    version: u32,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    pn_len: usize,
    pn: u64,
}

#[derive(Debug)]
struct DecodedInitialFlight {
    packets: Vec<DecodedInitialPacket>,
    client_hello: ParsedClientHello,
}

#[derive(Debug)]
struct ParsedClientHello {
    legacy_version: u16,
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    compression_methods: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl ParsedClientHello {
    fn ext(&self, id: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(ext_id, _)| *ext_id == id)
            .map(|(_, body)| body.as_slice())
    }

    fn extension_ids(&self) -> Vec<u16> {
        self.extensions.iter().map(|(id, _)| *id).collect()
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "RFC 9001 Initial packet header unmasking, AEAD decryption, and CRYPTO stream reassembly"
)]
fn decrypt_initial_flight(datagrams: &[Vec<u8>]) -> DecodedInitialFlight {
    let suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
        rustls::SupportedCipherSuite::Tls13(s) => s.quic_suite().expect("QUIC initial suite"),
        rustls::SupportedCipherSuite::Tls12(_) => unreachable!("expected TLS 1.3 suite"),
    };

    let mut packets = Vec::new();
    let mut crypto_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut initial_keys: Option<rustls::quic::Keys> = None;

    for dgram in datagrams {
        let mut off = 0usize;
        while off < dgram.len() {
            let first_enc = dgram[off];
            // Stop scanning this datagram on short header (1-RTT).
            if (first_enc & 0x80) == 0 {
                break;
            }
            let pkt_type = (first_enc & 0x30) >> 4;
            if dgram.len() < off + 7 {
                break;
            }
            let version = u32::from_be_bytes([
                dgram[off + 1],
                dgram[off + 2],
                dgram[off + 3],
                dgram[off + 4],
            ]);
            let dcid_len = usize::from(dgram[off + 5]);
            let dcid_start = off + 6;
            let scid_len_pos = dcid_start + dcid_len;
            if dgram.len() <= scid_len_pos {
                break;
            }
            let dcid = dgram[dcid_start..scid_len_pos].to_vec();
            let scid_len = usize::from(dgram[scid_len_pos]);
            let scid_start = scid_len_pos + 1;
            let mut pos = scid_start + scid_len;
            if dgram.len() < pos {
                break;
            }
            let scid = dgram[scid_start..pos].to_vec();

            if pkt_type == 0 {
                // Initial packet: token_len + token + length
                let (token_len, _) = read_quic_varint(dgram, &mut pos).expect("token_len");
                pos += usize::try_from(token_len).expect("token_len usize");
                let (pkt_len, _) = read_quic_varint(dgram, &mut pos).expect("pkt_len");
                let pkt_len = usize::try_from(pkt_len).expect("pkt_len usize");
                let pn_offset = pos;
                let pkt_end = pn_offset + pkt_len;
                assert!(pkt_end <= dgram.len(), "Initial packet length exceeds datagram");

                // RFC 9001 Section 5.2: Initial secrets are always derived from the DCID
                // of the FIRST client Initial packet, even after the client switches DCID
                // to the server's SCID on later Initial ACKs.
                let keys = initial_keys.get_or_insert_with(|| {
                    suite.keys(&dcid, rustls::Side::Server, rustls::quic::Version::V1)
                });
                let sample_start = pn_offset + 4;
                let sample_len = keys.remote.header.sample_len();
                let sample = &dgram[sample_start..sample_start + sample_len];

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
                    .expect("remove QUIC Initial header protection");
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
                    .expect("decrypt QUIC Initial payload");

                // Parse frames inside Initial plaintext.
                let mut fpos = 0usize;
                while fpos < plaintext.len() {
                    let (frame_type, _) =
                        read_quic_varint(plaintext, &mut fpos).expect("frame type");
                    match frame_type {
                        0x00 | 0x01 => {} // PADDING / PING
                        0x06 => {
                            let (c_off, _) =
                                read_quic_varint(plaintext, &mut fpos).expect("crypto offset");
                            let (c_len, _) =
                                read_quic_varint(plaintext, &mut fpos).expect("crypto len");
                            let c_len = usize::try_from(c_len).expect("crypto len usize");
                            let chunk = plaintext[fpos..fpos + c_len].to_vec();
                            fpos += c_len;
                            crypto_chunks.entry(c_off).or_insert(chunk);
                        }
                        0x02 | 0x03 => {
                            // ACK frame (skip cleanly)
                            let _ = read_quic_varint(plaintext, &mut fpos);
                            let _ = read_quic_varint(plaintext, &mut fpos);
                            let (range_count, _) =
                                read_quic_varint(plaintext, &mut fpos).expect("ack ranges");
                            let _ = read_quic_varint(plaintext, &mut fpos);
                            for _ in 0..range_count {
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                let _ = read_quic_varint(plaintext, &mut fpos);
                            }
                            if frame_type == 0x03 {
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                let _ = read_quic_varint(plaintext, &mut fpos);
                                let _ = read_quic_varint(plaintext, &mut fpos);
                            }
                        }
                        other => panic!("unexpected frame 0x{other:x} in Initial packet"),
                    }
                }

                packets.push(DecodedInitialPacket {
                    datagram_len: dgram.len(),
                    version,
                    dcid,
                    scid,
                    pn_len,
                    pn,
                });
                off = pkt_end;
            } else {
                // Skip coalesced Handshake/0-RTT long-header packet if any.
                let Some((pkt_len, _)) = read_quic_varint(dgram, &mut pos) else {
                    break;
                };
                let pkt_len = usize::try_from(pkt_len).unwrap_or(dgram.len());
                off = pos.saturating_add(pkt_len);
            }
        }
    }

    assert!(!packets.is_empty(), "captured zero client Initial packets");
    // Reassemble contiguous CRYPTO stream starting at offset 0.
    let mut crypto = Vec::new();
    for (offset, data) in crypto_chunks {
        let offset_u = usize::try_from(offset).expect("offset usize");
        match offset_u.cmp(&crypto.len()) {
            std::cmp::Ordering::Equal => crypto.extend_from_slice(&data),
            std::cmp::Ordering::Less => {
                let overlap = crypto.len() - offset_u;
                if overlap < data.len() {
                    crypto.extend_from_slice(&data[overlap..]);
                }
            }
            std::cmp::Ordering::Greater => panic!(
                "gap in Initial CRYPTO stream: expected offset {}, got {offset_u}",
                crypto.len()
            ),
        }
    }

    let client_hello = parse_client_hello(&crypto);
    DecodedInitialFlight {
        packets,
        client_hello,
    }
}

fn read_u16(buf: &[u8], pos: &mut usize) -> u16 {
    let val = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    val
}

fn parse_client_hello(hs: &[u8]) -> ParsedClientHello {
    assert!(hs.len() >= 4, "CRYPTO stream too short for TLS handshake header");
    assert_eq!(hs[0], 0x01, "expected TLS ClientHello handshake type 0x01");
    let body_len =
        (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    assert!(
        hs.len() >= 4 + body_len,
        "incomplete ClientHello: have {}, need {}",
        hs.len(),
        4 + body_len
    );
    let body = &hs[4..4 + body_len];
    let mut pos = 0usize;

    let legacy_version = read_u16(body, &mut pos);
    pos += 32; // client_random

    let sid_len = usize::from(body[pos]);
    pos += 1;
    let session_id = body[pos..pos + sid_len].to_vec();
    pos += sid_len;

    let cipher_suites_len = usize::from(read_u16(body, &mut pos));
    assert_eq!(cipher_suites_len % 2, 0);
    let mut cipher_suites = Vec::with_capacity(cipher_suites_len / 2);
    for _ in 0..cipher_suites_len / 2 {
        cipher_suites.push(read_u16(body, &mut pos));
    }

    let compression_len = usize::from(body[pos]);
    pos += 1;
    let compression_methods = body[pos..pos + compression_len].to_vec();
    pos += compression_len;

    let extensions_total_len = usize::from(read_u16(body, &mut pos));
    let extensions_end = pos + extensions_total_len;
    assert_eq!(extensions_end, body.len(), "trailing bytes after extensions");

    let mut extensions = Vec::new();
    while pos < extensions_end {
        let ext_id = read_u16(body, &mut pos);
        let entry_len = usize::from(read_u16(body, &mut pos));
        extensions.push((ext_id, body[pos..pos + entry_len].to_vec()));
        pos += entry_len;
    }

    ParsedClientHello {
        legacy_version,
        session_id,
        cipher_suites,
        compression_methods,
        extensions,
    }
}

fn parse_u16_list_ext(body: &[u8]) -> Vec<u16> {
    let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    assert_eq!(2 + len, body.len());
    body[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect()
}

fn parse_alpn_or_alps(body: &[u8]) -> Vec<Vec<u8>> {
    let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    assert_eq!(2 + len, body.len());
    let mut pos = 2usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let plen = usize::from(body[pos]);
        pos += 1;
        out.push(body[pos..pos + plen].to_vec());
        pos += plen;
    }
    out
}

fn parse_key_share_groups(body: &[u8]) -> Vec<(u16, usize)> {
    let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    assert_eq!(2 + len, body.len());
    let mut pos = 2usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let group = read_u16(body, &mut pos);
        let klen = usize::from(read_u16(body, &mut pos));
        pos += klen;
        out.push((group, klen));
    }
    out
}

fn parse_transport_parameters(body: &[u8]) -> Vec<(u64, usize, Vec<u8>)> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let (id, id_len) = read_quic_varint(body, &mut pos).expect("tp id");
        let (vlen, _) = read_quic_varint(body, &mut pos).expect("tp len");
        let vlen = usize::try_from(vlen).expect("tp len usize");
        out.push((id, id_len, body[pos..pos + vlen].to_vec()));
        pos += vlen;
    }
    out
}

fn tp_varint_value(raw: &[u8]) -> u64 {
    let mut pos = 0usize;
    let (val, _) = read_quic_varint(raw, &mut pos).expect("tp varint");
    assert_eq!(pos, raw.len(), "trailing bytes in varint TP");
    val
}

#[allow(
    clippy::too_many_lines,
    reason = "asserts full byte-level parity of Initial headers, TLS ClientHello, and QUIC Transport Parameters against apernet-quic-go-fixed"
)]
fn assert_chrome_quic_initial_flight(flight: &DecodedInitialFlight, expected_alpn: &[&[u8]]) {
    assert_chrome_quic_initial_flight_with_aes(
        flight,
        expected_alpn,
        rustls::crypto::has_aes_gcm_hardware(),
    );
}

#[allow(
    clippy::too_many_lines,
    reason = "byte-level Chrome QUIC flight parity checks form one cohesive vector table"
)]
fn assert_chrome_quic_initial_flight_with_aes(
    flight: &DecodedInitialFlight,
    expected_alpn: &[&[u8]],
    aes_hardware: bool,
) {
    // 1. Initial packets: 1250B UDP payload, QUIC v1, 8-byte DCID, 0-byte SCID, 1-byte PN.
    assert!(
        flight.packets.len() >= 2,
        "Chrome QUIC ClientHello with X25519MLKEM768 must span at least 2 Initial packets, got {}",
        flight.packets.len()
    );
    for (idx, pkt) in flight.packets.iter().enumerate() {
        assert_eq!(
            pkt.datagram_len, 1250,
            "Initial packet #{idx} UDP payload must be 1250 bytes"
        );
        assert_eq!(pkt.version, 1, "Initial packet #{idx} must be QUIC v1");
        assert_eq!(pkt.dcid.len(), 8, "Chrome initial DCID must be 8 bytes");
        assert_eq!(pkt.scid.len(), 0, "Chrome client SCID must be 0 bytes");
        assert_eq!(pkt.pn_len, 1, "Initial packet #{idx} PN must be 1 byte");
        assert_eq!(
            pkt.pn,
            u64::try_from(idx).expect("idx"),
            "Initial packet numbers must start at 0"
        );
    }

    // 2. TLS ClientHello parity vs Chromium 133 BoringSSL & apernet-quic-go-fixed.
    let ch = &flight.client_hello;
    assert_eq!(ch.legacy_version, 0x0303);
    assert!(ch.session_id.is_empty(), "QUIC ClientHello session_id must be empty");
    let expected_suites = if aes_hardware {
        vec![0x1301, 0x1302, 0x1303]
    } else {
        vec![0x1303, 0x1301, 0x1302]
    };
    assert_eq!(
        ch.cipher_suites, expected_suites,
        "Chrome QUIC suites must follow aes_hardware={aes_hardware}"
    );
    assert_eq!(ch.compression_methods, vec![0x00]);

    let ext_ids: HashSet<u16> = ch.extension_ids().into_iter().collect();
    let expected_exts: HashSet<u16> = [
        0x0000, // server_name
        0x000a, // supported_groups
        0x000d, // signature_algorithms
        0x0010, // alpn
        0x001b, // compress_certificate
        0x002b, // supported_versions
        0x002d, // psk_key_exchange_modes
        0x0033, // key_share
        0x0039, // quic_transport_parameters
        0x44cd, // application_settings (new codepoint)
        0xfe0d, // encrypted_client_hello (GREASE or real)
    ]
    .into_iter()
    .collect();
    assert_eq!(
        ext_ids, expected_exts,
        "Chrome QUIC ClientHello extensions must match exact 11-extension set (no TCP/PSK/0-RTT/GREASE-ext)"
    );

    // No GREASE extension IDs, no PSK/early_data/status_request/EMS/session_ticket/record_size_limit.
    for &id in &ch.extension_ids() {
        assert_ne!(id & 0x0f0f, 0x0a0a, "no GREASE extension IDs in Chrome QUIC CH");
    }

    // Supported groups: [X25519MLKEM768, X25519, P256, P384] (no GREASE, no P-521).
    assert_eq!(
        parse_u16_list_ext(ch.ext(0x000a).expect("supported_groups")),
        vec![0x11ec, 0x001d, 0x0017, 0x0018]
    );

    // Signature algorithms: exact 9 schemes, NO Ed25519 (0x0807).
    let sigalgs = parse_u16_list_ext(ch.ext(0x000d).expect("signature_algorithms"));
    assert_eq!(
        sigalgs,
        vec![
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201
        ]
    );
    assert!(!sigalgs.contains(&0x0807), "Ed25519 must be absent");

    // ALPN & ALPS (0x44cd) match caller ALPN.
    let expected_alpn_vecs: Vec<Vec<u8>> = expected_alpn.iter().map(|p| (*p).to_vec()).collect();
    assert_eq!(
        parse_alpn_or_alps(ch.ext(0x0010).expect("ALPN")),
        expected_alpn_vecs
    );
    assert_eq!(
        parse_alpn_or_alps(ch.ext(0x44cd).expect("ALPS 0x44cd")),
        expected_alpn_vecs
    );

    // CompressCertificate: [Brotli (0x0002)].
    assert_eq!(
        ch.ext(0x001b).expect("compress_certificate"),
        &[2, 0x00, 0x02]
    );

    // SupportedVersions: TLS 1.3 only (no GREASE, no TLS 1.2).
    assert_eq!(ch.ext(0x002b).expect("supported_versions"), &[2, 0x03, 0x04]);

    // PSKKeyExchangeModes: [psk_dhe_ke (1)].
    assert_eq!(ch.ext(0x002d).expect("psk_key_exchange_modes"), &[1, 1]);

    // KeyShare: [X25519MLKEM768 (1216B), X25519 (32B)].
    let ks = parse_key_share_groups(ch.ext(0x0033).expect("key_share"));
    assert_eq!(ks, vec![(0x11ec, 1216), (0x001d, 32)]);

    // GREASE ECH (0xfe0d): outer=0, kdf=HKDF-SHA256(1), AEAD aligned with AES hardware preference, 32B enc.
    let ech = ch.ext(0xfe0d).expect("ECH extension");
    assert_eq!(ech[0], 0, "ECH outer type");
    assert_eq!(u16::from_be_bytes([ech[1], ech[2]]), 0x0001, "HPKE HKDF-SHA256");
    let aead = u16::from_be_bytes([ech[3], ech[4]]);
    let expected_aead = if aes_hardware { 0x0001 } else { 0x0003 };
    assert_eq!(
        aead, expected_aead,
        "GREASE ECH AEAD 0x{aead:04x} must match aes_hardware={aes_hardware}"
    );
    let enc_len = usize::from(u16::from_be_bytes([ech[6], ech[7]]));
    assert_eq!(enc_len, 32, "GREASE ECH X25519 enc must be 32 bytes");
    let payload_off = 8 + enc_len;
    let payload_len = usize::from(u16::from_be_bytes([ech[payload_off], ech[payload_off + 1]]));
    assert!(
        matches!(payload_len, 144 | 176 | 208 | 240),
        "unexpected GREASE ECH payload len {payload_len}"
    );
    assert_eq!(payload_off + 2 + payload_len, ech.len());

    // 3. QUIC Transport Parameters (0x0039) parity vs transport_parameters_chrome.go.
    let tps = parse_transport_parameters(ch.ext(0x0039).expect("quic_transport_parameters"));
    assert_eq!(tps.len(), 13, "Chrome must emit exactly 13 transport parameters");

    let mut seen_known: BTreeMap<u64, &[u8]> = BTreeMap::new();
    let mut grease_count = 0usize;
    for (id, id_len, val) in &tps {
        if *id >= (1u64 << 30) && *id % 31 == 27 {
            assert_eq!(*id_len, 8, "Chrome GREASE TP ID must be a full 8-byte varint");
            assert!(val.len() <= 15, "Chrome GREASE TP payload len must be 0..=15");
            grease_count += 1;
        } else {
            assert!(seen_known.insert(*id, val.as_slice()).is_none(), "duplicate TP 0x{id:x}");
        }
    }
    assert_eq!(grease_count, 1, "expected exactly 1 Chrome GREASE TP");

    // Pinned numeric values
    assert_eq!(tp_varint_value(seen_known[&0x01]), 30_000, "max_idle_timeout");
    assert_eq!(tp_varint_value(seen_known[&0x03]), 1472, "max_udp_payload_size");
    assert_eq!(tp_varint_value(seen_known[&0x04]), 15_728_640, "initial_max_data");
    assert_eq!(tp_varint_value(seen_known[&0x05]), 6_291_456, "bidi_local");
    assert_eq!(tp_varint_value(seen_known[&0x06]), 6_291_456, "bidi_remote");
    assert_eq!(tp_varint_value(seen_known[&0x07]), 6_291_456, "uni");
    assert_eq!(tp_varint_value(seen_known[&0x08]), 100, "max_streams_bidi");
    assert_eq!(tp_varint_value(seen_known[&0x09]), 103, "max_streams_uni");
    assert!(seen_known[&0x0f].is_empty(), "initial_source_connection_id must be 0 bytes");
    assert_eq!(tp_varint_value(seen_known[&0x20]), 65_536, "max_datagram_frame_size");
    assert_eq!(seen_known[&0x3128], b"ORIG", "google_connection_options");

    // version_information (0x11): 12 bytes = [chosen=1, shuffled(1, 0x?a?a?a?a)]
    let vi = seen_known[&0x11];
    assert_eq!(vi.len(), 12, "version_information must be 12 bytes");
    let chosen = u32::from_be_bytes([vi[0], vi[1], vi[2], vi[3]]);
    let avail0 = u32::from_be_bytes([vi[4], vi[5], vi[6], vi[7]]);
    let avail1 = u32::from_be_bytes([vi[8], vi[9], vi[10], vi[11]]);
    assert_eq!(chosen, 1);
    let grease_v = if avail0 == 1 {
        avail1
    } else {
        assert_eq!(avail1, 1, "version_information must include QUIC v1");
        avail0
    };
    assert_eq!(
        grease_v & 0x0f0f_0f0f,
        0x0a0a_0a0a,
        "GREASE version must match 0x?a?a?a?a, got 0x{grease_v:08x}"
    );

    // Omitted RFC-default / non-Chrome parameters
    for omitted in [0x0a_u64, 0x0b, 0x0c, 0x0e, 0x2ab2, 0xff04_de1b] {
        assert!(
            !seen_known.contains_key(&omitted),
            "TP 0x{omitted:x} must be omitted in Chrome QUIC Parrot mode"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_capture_chrome_parrot_initial_packets_and_randomization() {
    let pki = generate_pki(&PKCS_ECDSA_P256_SHA256);
    let server_cfg = build_server_config(&pki, &[b"h3"]);
    let server = quinn::Endpoint::server(server_cfg, (Ipv4Addr::LOCALHOST, 0).into())
        .expect("start QUIC server");
    let server_addr = server.local_addr().expect("server addr");

    let accept_server = server.clone();
    let server_task = tokio::spawn(async move {
        while let Some(incoming) = accept_server.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = conn.closed().await;
                }
            });
        }
    });

    let mut tp_orders: HashSet<Vec<u64>> = HashSet::new();
    let mut ext_orders: HashSet<Vec<u16>> = HashSet::new();
    let mut grease_ids: HashSet<u64> = HashSet::new();
    let mut grease_lens: HashSet<usize> = HashSet::new();
    let mut vi_v1_first = false;
    let mut vi_grease_first = false;

    for _ in 0..24 {
        let proxy = UdpCaptureProxy::start(server_addr).await;
        let client_cfg = build_client_config(pki.roots.clone(), &[b"h3"], true);
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client udp");
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::chrome_parrot(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("client endpoint");
        endpoint.set_default_client_config(client_cfg);

        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            endpoint.connect(proxy.proxy_addr, "localhost").expect("connect"),
        )
        .await
        .expect("handshake timeout")
        .expect("Chrome QUIC Parrot ECDSA handshake must succeed");

        let captured = proxy.snapshot_c2s();
        let flight = decrypt_initial_flight(&captured);
        assert_chrome_quic_initial_flight(&flight, &[b"h3"]);

        ext_orders.insert(flight.client_hello.extension_ids());
        let tps = parse_transport_parameters(
            flight.client_hello.ext(0x0039).expect("tp ext"),
        );
        let mut order = Vec::with_capacity(tps.len());
        for (id, _, val) in &tps {
            if *id >= (1u64 << 30) && *id % 31 == 27 {
                grease_ids.insert(*id);
                grease_lens.insert(val.len());
                order.push(u64::MAX);
            } else {
                order.push(*id);
            }
            if *id == 0x11 {
                let avail0 = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
                if avail0 == 1 {
                    vi_v1_first = true;
                } else {
                    vi_grease_first = true;
                }
            }
        }
        tp_orders.insert(order);

        conn.close(0u32.into(), b"done");
        endpoint.wait_idle().await;
    }

    assert!(tp_orders.len() > 8, "TP order must be shuffled per connection, saw {}", tp_orders.len());
    assert!(ext_orders.len() > 8, "CH extension order must be shuffled per connection, saw {}", ext_orders.len());
    assert!(grease_ids.len() > 8, "GREASE TP ID must vary per connection");
    assert!(grease_lens.len() > 2, "GREASE TP payload len must vary across 0..=15");
    assert!(vi_v1_first && vi_grease_first, "version_information available order must randomize");

    server.close(0u32.into(), b"shutdown");
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wire_capture_disabled_restores_stock_quinn_and_accepts_ed25519() {
    let pki = generate_pki(&PKCS_ED25519);
    let server_cfg = build_server_config(&pki, &[b"h3"]);
    let server = quinn::Endpoint::server(server_cfg, (Ipv4Addr::LOCALHOST, 0).into())
        .expect("start Ed25519 QUIC server");
    let server_addr = server.local_addr().expect("server addr");

    let accept_server = server.clone();
    let server_task = tokio::spawn(async move {
        while let Some(incoming) = accept_server.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = conn.closed().await;
                }
            });
        }
    });

    // 1. Chrome Parrot ENABLED against Ed25519 server MUST fail closed!
    let chrome_cfg = build_client_config(pki.roots.clone(), &[b"h3"], true);
    let sock_chrome = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp");
    let mut ep_chrome = quinn::Endpoint::new(
        quinn::EndpointConfig::chrome_parrot(),
        None,
        sock_chrome,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("chrome endpoint");
    ep_chrome.set_default_client_config(chrome_cfg);
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        ep_chrome.connect(server_addr, "localhost").expect("connect"),
    )
    .await
    .expect("timeout")
    .expect_err("Chrome QUIC Parrot must fail closed against Ed25519 server");
    let _ = err;
    ep_chrome.wait_idle().await;

    // 2. Chrome Parrot DISABLED ("rustls") against Ed25519 server MUST succeed & restore stock Quinn wire format!
    let proxy = UdpCaptureProxy::start(server_addr).await;
    let stock_cfg = build_client_config(pki.roots.clone(), &[b"h3"], false);
    let sock_stock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp");
    let mut ep_stock = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        sock_stock,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("stock endpoint");
    ep_stock.set_default_client_config(stock_cfg);

    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        ep_stock.connect(proxy.proxy_addr, "localhost").expect("connect"),
    )
    .await
    .expect("timeout")
    .expect("stock Quinn/rustls must succeed against Ed25519 server");

    let flight = decrypt_initial_flight(&proxy.snapshot_c2s());
    assert_eq!(flight.packets[0].datagram_len, 1200, "stock Quinn uses 1200B Initial");
    assert_eq!(flight.packets[0].scid.len(), 8, "stock Quinn uses 8-byte SCID");
    assert_eq!(flight.packets[0].dcid.len(), 20, "stock Quinn uses 20-byte DCID");

    let sigalgs = parse_u16_list_ext(flight.client_hello.ext(0x000d).expect("sigalgs"));
    assert!(sigalgs.contains(&0x0807), "stock rustls must advertise Ed25519");
    let tp_ids: HashSet<u64> = parse_transport_parameters(
        flight.client_hello.ext(0x0039).expect("tp"),
    )
    .into_iter()
    .map(|(id, _, _)| id)
    .collect();
    assert!(!tp_ids.contains(&0x11), "stock Quinn must not emit version_information");
    assert!(!tp_ids.contains(&0x3128), "stock Quinn must not emit google_connection_options");
    assert!(tp_ids.contains(&0x2ab2), "stock Quinn emits grease_quic_bit");
    assert!(tp_ids.contains(&0xff04_de1b), "stock Quinn emits min_ack_delay");

    conn.close(0u32.into(), b"done");
    ep_stock.wait_idle().await;
    server.close(0u32.into(), b"shutdown");
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chrome_parrot_rsa_and_ecdsa_handshake_data_and_100_bidi_streams() {
    for alg in [&PKCS_ECDSA_P256_SHA256, &PKCS_RSA_SHA256] {
        let pki = generate_pki(alg);
        let server_cfg = build_server_config(&pki, &[b"h3"]);
        let server = quinn::Endpoint::server(server_cfg, (Ipv4Addr::LOCALHOST, 0).into())
            .expect("start server");
        let server_addr = server.local_addr().expect("addr");

        let client_cfg = build_client_config(pki.roots.clone(), &[b"h3"], true);
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp");
        let mut client_ep = quinn::Endpoint::new(
            quinn::EndpointConfig::chrome_parrot(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("client ep");
        client_ep.set_default_client_config(client_cfg);

        let srv_handle = tokio::spawn(async move {
            let incoming = server.accept().await.expect("incoming");
            let conn = incoming.await.expect("server handshake");
            // Verify pinned initial_max_streams_bidi == 100 by opening 100 bidi streams immediately.
            let mut opened = Vec::with_capacity(100);
            for i in 0..100 {
                let (send, recv) = tokio::time::timeout(Duration::from_secs(2), conn.open_bi())
                    .await
                    .unwrap_or_else(|_| panic!("timed out opening server bidi stream {i}"))
                    .unwrap_or_else(|e| panic!("failed opening server bidi stream {i}: {e}"));
                opened.push((send, recv));
            }
            // Send 256 KiB payload over uni stream to verify pinned flow-control windows.
            let mut uni = conn.open_uni().await.expect("open uni");
            let payload = vec![0x5Au8; 256 * 1024];
            uni.write_all(&payload).await.expect("write 256KiB");
            uni.finish().expect("finish uni");
            let _ = conn.closed().await;
            drop(opened);
            server.close(0u32.into(), b"done");
        });

        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            client_ep.connect(server_addr, "localhost").expect("connect"),
        )
        .await
        .expect("connect timeout")
        .expect("Chrome QUIC Parrot handshake must succeed for ECDSA/RSA");

        let mut recv_uni = conn.accept_uni().await.expect("accept uni");
        let received = recv_uni
            .read_to_end(300 * 1024)
            .await
            .expect("read 256KiB uni payload");
        assert_eq!(received.len(), 256 * 1024);
        assert!(received.iter().all(|&b| b == 0x5A));

        conn.close(0u32.into(), b"done");
        client_ep.wait_idle().await;
        let _ = srv_handle.await;
    }
}

#[test]
fn tls_bridge_and_quic_client_config_fail_closed_on_non_chrome() {
    let base_plan = |fp: Option<BrowserFingerprint>| NativeRemoteTlsPlan {
        fingerprint: fp,
        disable_pq_key_exchange: false,
        key_exchange_groups: None,
        tls12_cipher_suites: None,
        versions: TlsVersions::Tls13,
        session_tickets: true,
        alpn: Some(Box::new(["h3".into()])),
        server_name: Some("localhost".into()),
        verify_server_names: None,
        trust: None,
        trust_auto_reload: false,
        client_cert: None,
        insecure: true,
        ech: None,
        ktls: weneed_config_adapter::KtlsPlan::default(),
        key_log_file: None,
    };
    let opts = RemoteTlsClientOptions {
        is_initial_origin: true,
        force_tls13: true,
        default_alpn: vec![b"h3".to_vec()],
        disable_sni: false,
        apply_http1_browser_profile: false,
    };

    // Chrome succeeds and produces a valid QuicClientConfig with is_chrome_parrot() == true.
    let chrome_tls =
        build_remote_tls_client_config(Some(&base_plan(Some(BrowserFingerprint::Chrome133))), &opts)
            .expect("Chrome QUIC TLS config");
    assert_eq!(chrome_tls.client_hello_profile(), Some(ClientHelloProfile::Chrome133));
    assert!(!chrome_tls.enable_early_data);
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(chrome_tls)
        .expect("QuicClientConfig accepts Chrome133");
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    assert!(client_cfg.is_chrome_parrot());

    // Non-Chrome profiles MUST fail closed at tls_bridge and at QuicClientConfig::try_from.
    for bad_fp in [
        BrowserFingerprint::Firefox148,
        BrowserFingerprint::Safari26_3,
        BrowserFingerprint::Golang1_26_8,
        BrowserFingerprint::Randomized,
        BrowserFingerprint::RandomizedStrongShare,
    ] {
        assert!(
            build_remote_tls_client_config(Some(&base_plan(Some(bad_fp))), &opts).is_err(),
            "tls_bridge must fail closed on {bad_fp:?} for force_tls13/QUIC"
        );

        let provider = weneed_tls_certs::browser_tls::provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            Some(bad_fp),
        )
        .expect("provider");
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .expect("versions")
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth()
            .with_client_hello_profile(weneed_tls_certs::browser_tls::profile(bad_fp));
        assert!(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).is_err(),
            "QuicClientConfig must fail closed on {bad_fp:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chrome_quic_parrot_aes_hardware_override_switches_suites_and_grease_ech_aead() {
    let pki = generate_pki(&PKCS_ECDSA_P256_SHA256);
    for aes_hw in [true, false] {
        let srv_cfg = build_server_config(&pki, &[b"h3"]);
        let server = quinn::Endpoint::server(srv_cfg, (Ipv4Addr::LOCALHOST, 0).into())
            .expect("bind QUIC server");
        let server_addr = server.local_addr().expect("server addr");
        let proxy = UdpCaptureProxy::start(server_addr).await;

        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await.expect("incoming");
            let conn = incoming.await.expect("server handshake");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            let msg = recv.read_to_end(1024).await.expect("read");
            send.write_all(&msg).await.expect("write");
            send.finish().expect("finish");
            conn.closed().await;
        });

        let provider = weneed_tls_certs::browser_tls::provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            Some(BrowserFingerprint::Chrome133),
        )
        .expect("provider");
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(pki.roots.clone())
            .with_no_client_auth()
            .with_client_hello_profile(ClientHelloProfile::Chrome133);
        tls.resumption = Resumption::disabled();
        tls.enable_early_data = false;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.aes_hardware_override = Some(aes_hw);
        let quic_cli =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QuicClientConfig");
        let mut cli_cfg = quinn::ClientConfig::new(Arc::new(quic_cli));
        let mut transport = quinn::TransportConfig::default();
        transport.chrome_parrot(true);
        cli_cfg.transport_config(Arc::new(transport));

        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client udp");
        let mut client = quinn::Endpoint::new(
            quinn::EndpointConfig::chrome_parrot(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("client ep");
        client.set_default_client_config(cli_cfg);
        let conn = client
            .connect(proxy.proxy_addr, "localhost")
            .expect("connect")
            .await
            .expect("handshake");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(b"aes-override").await.expect("send");
        send.finish().expect("finish");
        let echoed = recv.read_to_end(1024).await.expect("recv");
        assert_eq!(echoed, b"aes-override");
        conn.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;

        let flight = decrypt_initial_flight(&proxy.snapshot_c2s());
        assert_chrome_quic_initial_flight_with_aes(&flight, &[b"h3"], aes_hw);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "verifies Chrome QUIC Parrot HRR CH2 offset continuity, zero overlap, 1250B padding, cookie echo, and QUIC Retry"
)]
async fn chrome_quic_parrot_hrr_with_cookie_and_quic_retry_streams_ch2_without_overlap() {
    let pki = generate_pki(&PKCS_ECDSA_P256_SHA256);
    let hrr_cookie = b"weneed-chrome-quic-hrr-cookie-v1".to_vec();

    for use_quic_retry in [false, true] {
        let mut srv_provider = rustls::crypto::aws_lc_rs::default_provider();
        srv_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1];
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(srv_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(pki.cert_chain.clone(), pki.key.clone_key())
            .expect("server cert");
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.max_early_data_size = 0;
        tls.hello_retry_request_cookie = Some(hrr_cookie.clone());
        let quic_srv =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QuicServerConfig");
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));

        let server = quinn::Endpoint::server(srv_cfg, (Ipv4Addr::LOCALHOST, 0).into())
            .expect("bind HRR QUIC server");
        let server_addr = server.local_addr().expect("server addr");
        let proxy = UdpCaptureProxy::start(server_addr).await;

        let server_task = tokio::spawn(async move {
            loop {
                let incoming = server.accept().await.expect("incoming");
                if use_quic_retry && !incoming.remote_address_validated() {
                    let _ = incoming.retry();
                    continue;
                }
                let conn = incoming.await.expect("server HRR handshake");
                let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
                let msg = recv.read_to_end(1024).await.expect("read");
                send.write_all(&msg).await.expect("write");
                send.finish().expect("finish");
                conn.closed().await;
                break;
            }
        });

        let cli_cfg = build_client_config(pki.roots.clone(), &[b"h3"], true);
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client udp");
        let mut client = quinn::Endpoint::new(
            quinn::EndpointConfig::chrome_parrot(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("client ep");
        client.set_default_client_config(cli_cfg);
        let conn = client
            .connect(proxy.proxy_addr, "localhost")
            .expect("connect")
            .await
            .expect("Chrome QUIC Parrot HRR handshake must succeed");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
        send.write_all(b"hrr-ok").await.expect("write");
        send.finish().expect("finish");
        let echoed = recv.read_to_end(1024).await.expect("read");
        assert_eq!(echoed, b"hrr-ok");
        conn.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;

        // Decrypt all client Initial packets in the active generation (post-Retry when Retry enabled).
        let datagrams = proxy.snapshot_c2s();
        let suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
            rustls::SupportedCipherSuite::Tls13(s) => s.quic_suite().expect("QUIC initial suite"),
            rustls::SupportedCipherSuite::Tls12(_) => unreachable!("TLS 1.3 suite"),
        };
        let mut initial_keys: Option<rustls::quic::Keys> = None;
        let mut retry_applied = false;
        let mut frames: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut initial_datagram_count = 0usize;

        for dgram in &datagrams {
            let mut off = 0usize;
            while off < dgram.len() {
                let first_enc = dgram[off];
                if (first_enc & 0x80) == 0 || dgram.len() < off + 7 {
                    break;
                }
                let pkt_type = (first_enc & 0x30) >> 4;
                let dcid_len = usize::from(dgram[off + 5]);
                let dcid_start = off + 6;
                let scid_len_pos = dcid_start + dcid_len;
                if dgram.len() <= scid_len_pos {
                    break;
                }
                let dcid = &dgram[dcid_start..scid_len_pos];
                let scid_len = usize::from(dgram[scid_len_pos]);
                let mut pos = scid_len_pos + 1 + scid_len;
                if dgram.len() < pos {
                    break;
                }
                if pkt_type == 0 {
                    assert_eq!(
                        dgram.len(),
                        1250,
                        "every Chrome QUIC Initial datagram must be padded to 1250B (use_quic_retry={use_quic_retry})"
                    );
                    initial_datagram_count += 1;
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
                        frames.clear();
                        initial_keys = Some(suite.keys(
                            dcid,
                            rustls::Side::Server,
                            rustls::quic::Version::V1,
                        ));
                    }
                    let keys = initial_keys.as_ref().expect("keys");
                    let sample =
                        &dgram[pn_offset + 4..pn_offset + 4 + keys.remote.header.sample_len()];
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
                        .expect("unmask");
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
                        .expect("decrypt");
                    let mut fpos = 0usize;
                    while fpos < plaintext.len() {
                        let (ft, _) = read_quic_varint(plaintext, &mut fpos).expect("ft");
                        match ft {
                            0x00 | 0x01 => {}
                            0x06 => {
                                let (c_off, _) =
                                    read_quic_varint(plaintext, &mut fpos).expect("c_off");
                                let (c_len, _) =
                                    read_quic_varint(plaintext, &mut fpos).expect("c_len");
                                let c_len = usize::try_from(c_len).expect("usize");
                                let chunk = plaintext[fpos..fpos + c_len].to_vec();
                                fpos += c_len;
                                // Deduplicate identical retransmissions; reject any partial/divergent overlap.
                                if !frames.iter().any(|(o, d)| *o == c_off && *d == chunk) {
                                    frames.push((c_off, chunk));
                                }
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
                            other => panic!("unexpected Initial frame 0x{other:x}"),
                        }
                    }
                    off = pkt_end;
                } else {
                    let Some((pkt_len, _)) = read_quic_varint(dgram, &mut pos) else {
                        break;
                    };
                    off = pos.saturating_add(usize::try_from(pkt_len).unwrap_or(dgram.len()));
                }
            }
        }

        if use_quic_retry {
            assert!(retry_applied, "expected QUIC Retry token on second flight");
        }
        assert!(initial_datagram_count >= 3, "expected CH1 + CH2 Initial datagrams");

        // Sort distinct CRYPTO frames by offset and verify strictly contiguous ZERO overlap.
        frames.sort_by_key(|(o, _)| *o);
        let mut crypto_stream = Vec::new();
        for (offset, data) in &frames {
            let offset_u = usize::try_from(*offset).expect("usize");
            assert_eq!(
                offset_u,
                crypto_stream.len(),
                "Initial CRYPTO frames must be strictly contiguous with zero overlap (got offset {offset_u}, cursor {}, use_quic_retry={use_quic_retry})",
                crypto_stream.len()
            );
            crypto_stream.extend_from_slice(data);
        }

        // Parse CH1 at offset 0 and verify CH2 starts at EXACT CH2.offset == CH1.len().
        assert_eq!(crypto_stream[0], 0x01, "CH1 handshake type");
        let ch1_body_len = (usize::from(crypto_stream[1]) << 16)
            | (usize::from(crypto_stream[2]) << 8)
            | usize::from(crypto_stream[3]);
        let ch1_len = 4 + ch1_body_len;
        assert!(
            frames.iter().any(|(o, _)| usize::try_from(*o).expect("usize") == ch1_len),
            "CH2 must start in a CRYPTO frame at exact offset == CH1.len() ({ch1_len}); frame offsets: {:?}",
            frames.iter().map(|(o, d)| (*o, d.len())).collect::<Vec<_>>()
        );
        assert!(
            crypto_stream.len() > ch1_len + 4,
            "CRYPTO stream must contain both CH1 and CH2"
        );
        let ch2_bytes = &crypto_stream[ch1_len..];
        let ch2 = parse_client_hello(ch2_bytes);
        let ch2_ks = parse_key_share_groups(ch2.ext(0x0033).expect("CH2 key_share"));
        assert_eq!(ch2_ks, vec![(0x0018, 97)], "CH2 must offer SECP384R1 key_share");
        let cookie_ext = ch2.ext(0x002c).expect("CH2 must echo HRR cookie");
        let cookie_len = usize::from(u16::from_be_bytes([cookie_ext[0], cookie_ext[1]]));
        assert_eq!(&cookie_ext[2..2 + cookie_len], hrr_cookie.as_slice());
    }
}
