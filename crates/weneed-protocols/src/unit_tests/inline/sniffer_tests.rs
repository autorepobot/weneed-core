// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_routing_core::{Condition, DomainPattern, NativeRouteRule};

async fn poll_once<F: Future>(mut future: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
    std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx))).await
}

fn build_fake_tls_client_hello_body(sni: &str, include_quic_alps: bool) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut exts = Vec::new();
    // SNI extension (0x0000)
    let server_name_list_len = 3 + sni_bytes.len();
    exts.extend_from_slice(&0x0000_u16.to_be_bytes());
    exts.extend_from_slice(&(u16::try_from(2 + server_name_list_len).unwrap()).to_be_bytes());
    exts.extend_from_slice(&(u16::try_from(server_name_list_len).unwrap()).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(u16::try_from(sni_bytes.len()).unwrap()).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    if include_quic_alps {
        // GREASE extension 0x0a0a + ALPS 0x4469 + QUIC transport params 0x0039
        exts.extend_from_slice(&0x0a0a_u16.to_be_bytes());
        exts.extend_from_slice(&0_u16.to_be_bytes());
        exts.extend_from_slice(&0x4469_u16.to_be_bytes());
        exts.extend_from_slice(&0_u16.to_be_bytes());
        exts.extend_from_slice(&0x0039_u16.to_be_bytes());
        exts.extend_from_slice(&0_u16.to_be_bytes());
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0); // session_id len
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    body.push(1);
    body.push(0); // compression null
    body.extend_from_slice(&(u16::try_from(exts.len()).unwrap()).to_be_bytes());
    body.extend_from_slice(&exts);
    body
}

fn wrap_tls_record_client_hello(sni: &str) -> Vec<u8> {
    let body = build_fake_tls_client_hello_body(sni, false);
    let len = u32::try_from(body.len()).unwrap();
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    hs.extend_from_slice(&len.to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(u16::try_from(hs.len()).unwrap()).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn encrypt_test_quic_initial_packet(
    version: u32,
    dcid: &[u8],
    pn: u64,
    crypto_offset: u64,
    crypto_slice: &[u8],
    min_payload_pad: usize,
) -> Vec<u8> {
    let (key, iv, hp_key) = derive_quic_client_initial_keys(version, dcid).unwrap();
    let mut plain = Vec::new();
    plain.push(0x06); // CRYPTO frame
    let encode_varint = |v: u64, out: &mut Vec<u8>| {
        if v < 64 {
            out.push(u8::try_from(v).unwrap());
        } else if v < 16384 {
            let raw = u16::try_from(v).unwrap() | 0x4000;
            out.extend_from_slice(&raw.to_be_bytes());
        } else {
            let raw = u32::try_from(v).unwrap() | 0x8000_0000;
            out.extend_from_slice(&raw.to_be_bytes());
        }
    };
    encode_varint(crypto_offset, &mut plain);
    encode_varint(crypto_slice.len() as u64, &mut plain);
    plain.extend_from_slice(crypto_slice);
    while plain.len() < min_payload_pad {
        plain.push(0x00); // PADDING
    }

    let pn_len = 2_u8;
    let pn_bytes = u16::try_from(pn).unwrap().to_be_bytes();
    let payload_len = usize::from(pn_len) + plain.len() + 16;

    let mut hdr = Vec::new();
    let first_clear = match version {
        QUIC_V1 => 0xc0 | (pn_len - 1),
        QUIC_V2 => 0xd0 | (pn_len - 1),
        _ => unreachable!(),
    };
    hdr.push(first_clear);
    hdr.extend_from_slice(&version.to_be_bytes());
    hdr.push(u8::try_from(dcid.len()).unwrap());
    hdr.extend_from_slice(dcid);
    hdr.push(0); // SCID len
    hdr.push(0); // Token len
    encode_varint(payload_len as u64, &mut hdr);
    let pn_offset = hdr.len();
    hdr.extend_from_slice(&pn_bytes);

    let mut nonce = iv;
    nonce[10] ^= pn_bytes[0];
    nonce[11] ^= pn_bytes[1];
    let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
    let mut ciphertext = plain;
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(hdr.as_slice()),
        &mut ciphertext,
    )
    .unwrap();

    let mut pkt = hdr;
    pkt.extend_from_slice(&ciphertext);

    let sample_start = pn_offset + 4;
    let sample: [u8; 16] = pkt[sample_start..sample_start + 16].try_into().unwrap();
    let mask = AesEcbBlockCipher::new(&hp_key).unwrap().encrypt_block(sample);
    pkt[0] ^= mask[0] & 0x0f;
    pkt[pn_offset] ^= mask[1];
    pkt[pn_offset + 1] ^= mask[2];
    pkt
}

#[test]
fn sniffs_fragmented_tls_client_hello_and_preserves_prefixed_io_bytes() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let full_rec = wrap_tls_record_client_hello("api.fragment.example");
        let mut full_stream = full_rec.clone();
        full_stream.extend_from_slice(b"TRAILING_APP_BYTES");

        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let split = full_rec.len() / 2;
        client_io.write_all(&full_stream[..split]).await.unwrap();

        let plan = SniffRulePlan {
            override_dest: true,
            protocols: SniffProtocolMask::from_slice(&[SniffProtocol::Tls]),
            timeout_ms: 1000,
            exclude_rule_sets: Box::new([]),
        };
        let mut sniff = std::pin::pin!(sniff_tcp_stream(server_io, 443, &plan, false, false));
        assert!(poll_once(sniff.as_mut()).await.is_pending(), "incomplete ClientHello");
        client_io.write_all(&full_stream[split..]).await.unwrap();
        client_io.shutdown().await.unwrap();
        let (mut prefixed, res) = sniff.await;
        let res = res.expect("TLS ClientHello must match across fragments");
        assert_eq!(res.protocol, SniffProtocol::Tls);
        assert_eq!(res.domain.as_deref(), Some("api.fragment.example"));

        let mut replayed = Vec::new();
        prefixed.read_to_end(&mut replayed).await.unwrap();
        assert_eq!(replayed, full_stream);
    });
}

#[test]
fn plaintext_server_first_port_never_stalls_while_implicit_tls_port_waits() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Port 25 (SMTP plaintext server-first): idle client must return almost instantaneously
        // without consuming the 500ms timeout!
        let (_hold_smtp, smtp_io) = tokio::io::duplex(1024);
        let plan = SniffRulePlan {
            override_dest: false,
            protocols: SniffProtocolMask::ALL,
            timeout_ms: 500,
            exclude_rule_sets: Box::new([]),
        };
        let smtp = std::pin::pin!(sniff_tcp_stream(smtp_io, 25, &plan, false, false));
        let std::task::Poll::Ready((_, smtp_res)) = poll_once(smtp).await else {
            panic!("server-first port 25 must finish its probe on the first poll");
        };
        assert!(smtp_res.is_none());

        // Implicit TLS must instead wait for the ClientHello.
        let (mut tls_client, tls_server) = tokio::io::duplex(4096);
        let ch = wrap_tls_record_client_hello("smtp.implicit.example");
        let mut tls = std::pin::pin!(sniff_tcp_stream(tls_server, 465, &plan, false, false));
        assert!(poll_once(tls.as_mut()).await.is_pending());
        tls_client.write_all(&ch).await.unwrap();
        tls_client.shutdown().await.unwrap();
        let (_prefixed_465, res_465) = tls.await;
        assert_eq!(
            res_465.as_ref().and_then(|r| r.domain.as_deref()),
            Some("smtp.implicit.example")
        );
    });
}

#[test]
fn sniffs_quic_v1_and_v2_initial_across_out_of_order_crypto_fragments() {
    let body = build_fake_tls_client_hello_body("quic.multi.example", true);
    let len = u32::try_from(body.len()).unwrap();
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    hs.extend_from_slice(&len.to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    for version in [QUIC_V1, QUIC_V2] {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let mid = hs.len() / 2;
        // Deliver second half FIRST (out-of-order), then first half!
        let pkt2 = encrypt_test_quic_initial_packet(version, &dcid, 1, mid as u64, &hs[mid..], 64);
        let pkt1 = encrypt_test_quic_initial_packet(version, &dcid, 0, 0, &hs[..mid], 64);

        let mut sniffer = QuicUdpSniffer::default();
        let mask = SniffProtocolMask::from_slice(&[SniffProtocol::Quic]);
        assert_eq!(sniffer.feed(&pkt2, mask), SniffOutcome::NeedMoreData);
        let SniffOutcome::Matched(res) = sniffer.feed(&pkt1, mask) else {
            panic!("expected QUIC ClientHello match after out-of-order completion for version {version:#x}");
        };
        assert_eq!(res.protocol, SniffProtocol::Quic);
        assert_eq!(res.domain.as_deref(), Some("quic.multi.example"));
        assert_eq!(res.client.as_deref(), Some("chromium"));
    }
}

#[test]
fn exclude_rule_sets_and_high_trust_domain_protection_enforced() {
    let excluded_pat = DomainPattern::full("excluded.local").unwrap();
    let plan_excl = SniffRulePlan {
        override_dest: true,
        protocols: SniffProtocolMask::ALL,
        timeout_ms: 300,
        exclude_rule_sets: Box::new([std::sync::Arc::new(Condition::Domain(Box::new([
            excluded_pat,
        ])))]),
    };
    let rules: [NativeRouteRule; 0] = [];
    let mut driver = RouteStepDriver::new(&rules, None);
    let mut dst = Destination::new(
        weneed_routing_core::Network::Tcp,
        Host::Ip(IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))),
        443,
    );
    let meta = apply_sniff_result(
        SniffResult {
            protocol: SniffProtocol::Tls,
            domain: Some(Box::from("excluded.local")),
            client: None,
            http_attrs: None,
        },
        &plan_excl,
        &mut dst,
        false,
        &mut driver,
    );
    assert_eq!(meta.protocol, Some(SniffProtocol::Tls));
    assert!(meta.sniffed_domain.is_none());
    assert!(!meta.overridden);
    assert!(matches!(dst.host(), Host::Ip(_)));

    // High-trust inbound domain stays unchanged when override_dest=false.
    let mut trusted_dst = Destination::new(
        weneed_routing_core::Network::Tcp,
        Host::Domain(DomainName::new("trusted.high.example").unwrap()),
        443,
    );
    let plan_no_override = SniffRulePlan {
        override_dest: false,
        ..Default::default()
    };
    let meta2 = apply_sniff_result(
        SniffResult {
            protocol: SniffProtocol::Tls,
            domain: Some(Box::from("spoofed.other.example")),
            client: None,
            http_attrs: None,
        },
        &plan_no_override,
        &mut trusted_dst,
        true,
        &mut driver,
    );
    assert!(!meta2.overridden);
    assert!(meta2.sniffed_domain.is_none());
    assert_eq!(
        match trusted_dst.host() {
            Host::Domain(d) => d.as_str(),
            Host::Ip(_) => "",
        },
        "trusted.high.example"
    );
}

#[test]
fn sniffs_http_and_h2c_http_attrs_over_async_stream() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let req = b"POST /api/v1/upload HTTP/1.1\r\nHost: upload.http.example\r\nUser-Agent: TestClient/2.0\r\nX-Custom-Tag: Alpha\r\n\r\nBODY";
        let (mut c, s) = tokio::io::duplex(2048);
        c.write_all(&req[..20]).await.unwrap();
        let plan = SniffRulePlan {
            override_dest: true,
            protocols: SniffProtocolMask::from_slice(&[SniffProtocol::Http]),
            timeout_ms: 1000,
            exclude_rule_sets: Box::new([]),
        };
        let mut sniff = std::pin::pin!(sniff_tcp_stream(s, 80, &plan, true, false));
        assert!(poll_once(sniff.as_mut()).await.is_pending(), "incomplete HTTP head");
        c.write_all(&req[20..]).await.unwrap();
        c.shutdown().await.unwrap();
        let (mut io_prefixed, matched) = sniff.await;
        let matched = matched.expect("HTTP request must match");
        assert_eq!(matched.protocol, SniffProtocol::Http);
        assert_eq!(matched.domain.as_deref(), Some("upload.http.example"));
        let attrs = matched.http_attrs.expect("http_attrs captured");
        assert_eq!(
            attrs.values_for(":method").and_then(|v| v.first()).map(Box::as_ref),
            Some("POST")
        );
        assert_eq!(
            attrs.values_for(":path").and_then(|v| v.first()).map(Box::as_ref),
            Some("/api/v1/upload")
        );
        assert_eq!(
            attrs.values_for("x-custom-tag").and_then(|v| v.first()).map(Box::as_ref),
            Some("Alpha")
        );
        let mut full = Vec::new();
        io_prefixed.read_to_end(&mut full).await.unwrap();
        assert_eq!(full, req);

        // h2c preface + static-indexed GET / + literal :authority h2c.example
        let mut h2c = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        let mut hpack = Vec::new();
        hpack.push(0x82); // :method: GET (index 2)
        hpack.push(0x84); // :path: / (index 4)
        hpack.push(0x01); // literal :authority without indexing
        let host = b"h2c.example";
        hpack.push(u8::try_from(host.len()).unwrap());
        hpack.extend_from_slice(host);
        let frame_len = u32::try_from(hpack.len()).unwrap();
        h2c.extend_from_slice(&frame_len.to_be_bytes()[1..]);
        h2c.push(0x01); // HEADERS
        h2c.push(0x04); // END_HEADERS
        h2c.extend_from_slice(&1_u32.to_be_bytes());
        h2c.extend_from_slice(&hpack);

        let (mut c2, s2) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            c2.write_all(&h2c).await.unwrap();
            let _ = c2.shutdown().await;
        });
        let (_io2, h2c_res) = sniff_tcp_stream(s2, 80, &plan, true, false).await;
        let h2c_res = h2c_res.expect("h2c preface + HEADERS must match");
        assert_eq!(h2c_res.protocol, SniffProtocol::Http);
        assert_eq!(h2c_res.domain.as_deref(), Some("h2c.example"));
        let h2c_attrs = h2c_res.http_attrs.unwrap();
        assert_eq!(
            h2c_attrs.values_for(":method").and_then(|v| v.first()).map(Box::as_ref),
            Some("GET")
        );
    });
}
