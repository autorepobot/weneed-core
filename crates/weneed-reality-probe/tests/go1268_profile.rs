// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Socket-free regressions for the frozen stock-Go policy and real exchanges.
use std::io::{Read, Write};
use std::sync::Arc;

use rustls::client::ClientHelloProfile;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection,
};

fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::golang_1_26_8_provider().unwrap()
}
fn config() -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Golang1_26_8)
}
fn connection(config: ClientConfig) -> Result<ClientConnection, Error> {
    ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("example.com").unwrap(),
    )
}
fn take_wire(client: &mut ClientConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    wire
}
fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}
fn hello(records: &[u8]) -> &[u8] {
    let mut at = 0;
    while at < records.len() {
        let n = u16_at(records, at + 3);
        if records[at] == 22 {
            return &records[at + 5..at + 5 + n];
        }
        at += 5 + n;
    }
    panic!("no handshake record")
}
fn extensions(ch: &[u8]) -> Vec<(u16, &[u8])> {
    let mut at = 39 + usize::from(ch[38]);
    at += 2 + u16_at(ch, at);
    at += 1 + usize::from(ch[at]);
    let end = at + 2 + u16_at(ch, at);
    at += 2;
    let mut result = Vec::new();
    while at < end {
        let id = u16::try_from(u16_at(ch, at)).unwrap();
        let n = u16_at(ch, at + 2);
        result.push((id, &ch[at + 4..at + 4 + n]));
        at += 4 + n;
    }
    assert_eq!(at, ch.len());
    result
}
fn key_shares(ch: &[u8]) -> Vec<(u16, &[u8])> {
    let exts = extensions(ch);
    let data = exts.iter().find(|(id, _)| *id == 51).unwrap().1;
    let mut at = 2;
    let mut result = Vec::new();
    while at < data.len() {
        let id = u16::try_from(u16_at(data, at)).unwrap();
        let n = u16_at(data, at + 2);
        result.push((id, &data[at + 4..at + 4 + n]));
        at += 4 + n;
    }
    assert_eq!(at, data.len());
    result
}

#[test]
fn first_flight_has_go_order_signatures_groups_and_one_shared_x25519() {
    for alpn in [
        vec![],
        vec![b"http/1.1".to_vec()],
        vec![b"h2".to_vec()],
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    ] {
        let mut c = config();
        c.alpn_protocols = alpn.clone();
        let mut c = connection(c).unwrap();
        let wire = take_wire(&mut c);
        assert_eq!(&wire[..3], &[22, 3, 1]);
        assert_eq!(u16_at(&wire, 3) + 5, wire.len());
        let ch = hello(&wire);
        assert_eq!(&ch[4..6], &[3, 3]);
        assert_eq!(ch[38], 32);
        assert_ne!(&ch[6..38], &ch[39..71]);
        let exts = extensions(ch);
        let ids: Vec<_> = exts.iter().map(|(id, _)| *id).collect();
        let expected = if alpn.is_empty() {
            vec![0, 11, 65281, 23, 18, 5, 10, 13, 50, 43, 51]
        } else {
            vec![0, 11, 65281, 23, 18, 5, 10, 13, 50, 16, 43, 51]
        };
        assert_eq!(ids, expected);
        let ext = |id| exts.iter().find(|(v, _)| *v == id).unwrap().1;
        assert_eq!(
            ext(10),
            [
                0, 14, 0x11, 0xec, 0x11, 0xeb, 0x11, 0xed, 0, 29, 0, 23, 0, 24, 0, 25
            ]
        );
        assert_eq!(
            ext(13),
            [
                0, 20, 8, 4, 4, 3, 8, 7, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1, 5, 3, 6, 3
            ]
        );
        assert_eq!(
            ext(50),
            [
                0, 24, 8, 4, 4, 3, 8, 7, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1, 5, 3, 6, 3, 2, 1, 2, 3
            ]
        );
        assert_eq!(ext(43), [4, 3, 4, 3, 3]);
        let shares = key_shares(ch);
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[0].0, 0x11ec);
        assert_eq!(shares[1].0, 29);
        assert_eq!(shares[0].1.len(), 1216);
        assert_eq!(shares[1].1.len(), 32);
        assert_eq!(&shares[0].1[1184..], shares[1].1);
    }
}

fn pump(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    for _ in 0..32 {
        let mut moved = false;
        if client.wants_write() {
            let wire = take_wire(client);
            if !wire.is_empty() {
                moved = true;
                server.read_tls(&mut wire.as_slice()).unwrap();
                server.process_new_packets()?;
            }
        }
        if server.wants_write() {
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            if !wire.is_empty() {
                moved = true;
                client.read_tls(&mut wire.as_slice()).unwrap();
                client.process_new_packets()?;
            }
        }
        if !moved {
            return Ok(());
        }
    }
    panic!("bounded memory handshake stalled")
}

#[test]
fn all_seven_groups_complete_real_tls_and_bidirectional_data() {
    for group in [
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp256r1MLKEM768,
        NamedGroup::secp384r1MLKEM1024,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
        NamedGroup::secp521r1,
    ] {
        let identity = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(identity.cert.der().clone()).unwrap();
        let c = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
            .with_client_hello_profile(ClientHelloProfile::Golang1_26_8);
        let mut p = provider();
        p.kx_groups.retain(|g| g.name() == group);
        let s = ServerConfig::builder_with_provider(Arc::new(p))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let mut client = connection(c).unwrap();
        let mut server = ServerConnection::new(Arc::new(s)).unwrap();
        pump(&mut client, &mut server).unwrap();
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            group
        );
        assert_eq!(
            client.handshake_kind(),
            Some(
                if matches!(group, NamedGroup::X25519 | NamedGroup::X25519MLKEM768) {
                    HandshakeKind::Full
                } else {
                    HandshakeKind::FullWithHelloRetryRequest
                }
            )
        );
        client.writer().write_all(b"go profile forward").unwrap();
        server.writer().write_all(b"go profile reverse").unwrap();
        pump(&mut client, &mut server).unwrap();
        let mut forward = [0; 18];
        let mut reverse = [0; 18];
        server.reader().read_exact(&mut forward).unwrap();
        client.reader().read_exact(&mut reverse).unwrap();
        assert_eq!(&forward, b"go profile forward");
        assert_eq!(&reverse, b"go profile reverse");
    }
}

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
fn server_hello(sid: &[u8], random: &[u8; 32], key_share: &[u8], cookie: bool) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(sid);
    body.extend_from_slice(&[0x13, 1, 0]);
    let mut exts = vec![0, 43, 0, 2, 3, 4];
    if !key_share.is_empty() {
        exts.extend_from_slice(&[0, 51]);
        exts.extend_from_slice(&u16::try_from(key_share.len()).unwrap().to_be_bytes());
        exts.extend_from_slice(key_share);
    }
    if cookie {
        exts.extend_from_slice(&[0, 44, 0, 4, 0, 2, 0xab, 0xcd]);
    }
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![2];
    hs.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut wire = vec![22, 3, 3];
    wire.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(&hs);
    wire
}
fn feed(c: &mut ClientConnection, wire: &[u8]) -> Result<(), Error> {
    let mut input = wire;
    c.read_tls(&mut input).unwrap();
    c.process_new_packets().map(|_| ())
}

#[test]
fn hrr_cookie_only_reuses_both_shares_random_sid_and_fixed_order() {
    let mut client = connection(config()).unwrap();
    let first = take_wire(&mut client);
    let ch1 = hello(&first);
    feed(
        &mut client,
        &server_hello(&ch1[39..71], &HRR_RANDOM, &[], true),
    )
    .unwrap();
    let second = take_wire(&mut client);
    assert_eq!(&second[..6], &[20, 3, 3, 0, 1, 1]);
    let ch2 = hello(&second);
    assert_eq!(&ch1[6..71], &ch2[6..71]);
    assert_eq!(key_shares(ch1), key_shares(ch2));
    assert_eq!(
        extensions(ch2)
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
        vec![0, 11, 65281, 23, 18, 5, 10, 13, 50, 43, 44, 51]
    );
}

#[test]
fn hrr_hybrid_rejects_unoffered_classical_server_share() {
    for (hybrid, classical) in [
        (0x11eb_u16, NamedGroup::secp256r1),
        (0x11ed, NamedGroup::secp384r1),
    ] {
        let mut client = connection(config()).unwrap();
        let first = take_wire(&mut client);
        let ch1 = hello(&first);
        feed(
            &mut client,
            &server_hello(&ch1[39..71], &HRR_RANDOM, &hybrid.to_be_bytes(), false),
        )
        .unwrap();
        let second = take_wire(&mut client);
        let shares = key_shares(hello(&second));
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].0, hybrid);
        let kx = provider()
            .kx_groups
            .iter()
            .find(|g| g.name() == classical)
            .unwrap()
            .start()
            .unwrap();
        let mut key = u16::from(classical).to_be_bytes().to_vec();
        key.extend_from_slice(&u16::try_from(kx.pub_key().len()).unwrap().to_be_bytes());
        key.extend_from_slice(kx.pub_key());
        assert!(matches!(
            feed(
                &mut client,
                &server_hello(&ch1[39..71], &[0x42; 32], &key, false)
            ),
            Err(Error::PeerMisbehaved(
                rustls::PeerMisbehaved::WrongGroupForKeyShare
            ))
        ));
    }
}

#[test]
fn hrr_rejects_already_offered_unknown_groups_and_tls12_cipher() {
    for group in [29_u16, 0x11ec, 0x9999] {
        let mut client = connection(config()).unwrap();
        let wire = take_wire(&mut client);
        let ch = hello(&wire);
        assert!(
            feed(
                &mut client,
                &server_hello(&ch[39..71], &HRR_RANDOM, &group.to_be_bytes(), true)
            )
            .is_err()
        );
    }
    let mut client = connection(config()).unwrap();
    let wire = take_wire(&mut client);
    let ch = hello(&wire);
    let mut retry = server_hello(&ch[39..71], &HRR_RANDOM, &24_u16.to_be_bytes(), false);
    retry[76..78].copy_from_slice(&[0xc0, 0x2f]);
    assert!(feed(&mut client, &retry).is_err());
}

#[test]
fn invalid_versions_provider_alpn_and_record_settings_fail_before_first_flight() {
    let mut c = config();
    c.max_fragment_size = Some(64);
    assert!(connection(c).is_err());
    for alpn in [
        vec![vec![]],
        vec![vec![b'x'; 256]],
        vec![vec![b'x'; 255]; 255],
    ] {
        let mut c = config();
        c.alpn_protocols = alpn;
        assert!(connection(c).is_err());
    }
    let c = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Golang1_26_8);
    assert!(connection(c).is_err());
    let mut c = config();
    c.enable_early_data = true;
    assert!(connection(c).is_err());
    let c = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Golang1_26_8);
    assert!(connection(c).is_err());
}

#[test]
fn go_cipher_order_tracks_aws_lc_aes_hardware_and_preserves_overrides() {
    fn offered_suites(cfg: ClientConfig) -> Vec<u16> {
        let mut client = connection(cfg).expect("Go 1.26.8 client connection");
        let wire = take_wire(&mut client);
        let ch = hello(&wire);
        let at = 39 + usize::from(ch[38]);
        ch[at + 2..at + 2 + u16_at(ch, at)]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect()
    }

    assert_eq!(
        rustls::crypto::detect_cpu_aes_gcm_hardware(),
        aws_lc_rs::has_aes_hardware()
    );

    let native = offered_suites(config());
    let forced_chacha_cfg = rustls::crypto::with_aes_hardware_override(Some(false), config);
    let mut forced_aes_cfg = forced_chacha_cfg.clone();
    forced_aes_cfg.aes_hardware_override = Some(true);

    let chacha_suites = offered_suites(forced_chacha_cfg);
    let aes_suites = rustls::crypto::with_aes_hardware_override(Some(false), || {
        offered_suites(forced_aes_cfg)
    });

    assert_eq!(&aes_suites[aes_suites.len() - 3..], &[0x1301, 0x1302, 0x1303]);
    assert_eq!(
        &chacha_suites[chacha_suites.len() - 3..],
        &[0x1303, 0x1301, 0x1302]
    );
    assert_eq!(
        native,
        if aws_lc_rs::has_aes_hardware() {
            aes_suites
        } else {
            chacha_suites
        }
    );
}
