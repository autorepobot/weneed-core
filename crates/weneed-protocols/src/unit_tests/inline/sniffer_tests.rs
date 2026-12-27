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

fn decode_hex_for_test(hex_text: &str) -> Vec<u8> {
    assert_eq!(hex_text.len() % 2, 0);
    (0..hex_text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_text[i..i + 2], 16).expect("valid hex digit"))
        .collect()
}

#[test]
fn quic_sniffer_decrypts_official_rfc_9001_and_9369_initial_vectors() {
    let v1_hex = "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd46840647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934";
    let v2_hex = "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485dd04de806071bf03dceebfa162e75d6c96058bdbfb127cdfcbf903388e99ad049f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4f03b55545243cf1a12834e3f249a78d395e0d18f4d766004f1a2674802a747eaa901c3f10cda5500cb9122faa9f1df66c392079a1b40f0de1c6054196a11cbea40afb6ef5253cd6818f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff3312ae50b187c1433c0f028edcc4c2838b6a9bfc226ca4b4530e7a4ccee1bfa2a3d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c7777c023462239dd6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520bcfb7966fc49b393f0061d974a2706df8c4a9449f11d7f3d2dcbb90c6b877045636e7c0c0fe4eb0f697545460c806910d2c355f1d253bc9d2452aaa549e27a1fac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c1216ccce2d0193f958bb3850a833f7ae432b65bc5a53975c155aa4bcb4f7b2c4e54df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b8017c25ca9052ca1079d8b78aebd47876d330a30f6a8c6d61dd1ab5589329de714d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff99c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c446151adfeceb51b91abfe43960977c87471cf9ad4074d30e10d6a7f03c63bd5d4317f68ff325ba3bd80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18d703dd84045a274ae8bfa73379661388d6991fe39b0d93debb41700b41f90a15c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61f6b5b984d4d3dfa033c1bb7e4f0037febf406d91c0dccf32acf423cfa1e7071010d3f270121b493ce85054ef58bada42310138fe081adb04e2bd901f2f13458b3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e06ebfde206bfb0fcbc0edc4ebec309661bdd908d532eb0c6adc38b7ca7331dce8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d134b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1e86215c2d54e6670e07383a27bbffb5addf47d66aa85a0c6f9f32e59d85a44dd5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e38d209d0fa6536d27a5d6fbb17641cde27525d61093f1b28072d111b2b4ae5f89d5974ee12e5cf7d5da4d6a31123041f33e61407e76cffcdcfd7e19ba58cf4b536f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb199a37ddec600545473cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96ba18b2faa745b6fe189cf772a9f84cbfc";
    let crypto_expected = decode_hex_for_test("010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff");
    let dcid = decode_hex_for_test("8394c8f03e515708");

    for (version, hex_text) in [(QUIC_V1, v1_hex), (QUIC_V2, v2_hex)] {
        let pkt = decode_hex_for_test(hex_text);
        assert_eq!(pkt.len(), 1200);
        let plain = decrypt_quic_initial_packet(&pkt, version, &dcid, 18)
            .expect("RFC official Initial packet must decrypt and authenticate");
        assert!(plain.len() >= crypto_expected.len());
        assert_eq!(&plain[..crypto_expected.len() + 4], {
            let mut exp = vec![0x06_u8, 0x00, 0x40, 0xf1];
            exp.extend_from_slice(&crypto_expected);
            exp
        }.as_slice());

        let mut sniffer = QuicUdpSniffer::default();
        let outcome = sniffer.feed(&pkt, SniffProtocolMask::from_slice(&[SniffProtocol::Quic]));
        match outcome {
            SniffOutcome::Matched(res) => {
                assert_eq!(res.protocol, SniffProtocol::Quic);
                assert_eq!(res.domain.as_deref(), Some("example.com"));
            }
            other => panic!("expected Matched SNI example.com, got {other:?}"),
        }
    }
}
