// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fixed-input serializer/authentication tests against independently emitted
//! pinned uTLS records. Only audited dynamic materials enter provider seams.
//! No template, extension serializer, or authentication implementation is
//! replaced. These replay providers do not perform TLS completion; separate
//! `browser_profiles` tests use real private keys and complete every exchange.
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use weneed_reality_wire::{RealitySessionIdProvider, UnixTimeError, UnixTimeSource};
use rustls::client::ClientHelloProfile;
use rustls::crypto::{
    ActiveKeyExchange, GetRandomFailed, SecureRandom, SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, Error, NamedGroup, RootCertStore};

#[derive(Debug)]
struct ReplayRandom(Mutex<VecDeque<Vec<u8>>>);
impl SecureRandom for ReplayRandom {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        let next = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected random request");
        assert_eq!(bytes.len(), next.len(), "unexpected random field length");
        bytes.copy_from_slice(&next);
        Ok(())
    }
}

#[derive(Debug)]
struct ReplayGroup {
    name: NamedGroup,
    publics: Mutex<VecDeque<Vec<u8>>>,
}
impl SupportedKxGroup for ReplayGroup {
    fn name(&self) -> NamedGroup {
        self.name
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(ReplayExchange {
            name: self.name,
            public: self
                .publics
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected key generation"),
        }))
    }
}
struct ReplayExchange {
    name: NamedGroup,
    public: Vec<u8>,
}
impl ActiveKeyExchange for ReplayExchange {
    fn group(&self) -> NamedGroup {
        self.name
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn complete(self: Box<Self>, _: &[u8]) -> Result<SharedSecret, Error> {
        Err(Error::General(
            "serializer replay cannot complete TLS".into(),
        ))
    }
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        (self.name == NamedGroup::X25519MLKEM768)
            .then(|| (NamedGroup::X25519, &self.public[1184..]))
    }
    fn extra_key_exchange_group(&self) -> Option<NamedGroup> {
        matches!(self.name, NamedGroup::X25519 | NamedGroup::X25519MLKEM768)
            .then_some(NamedGroup::X25519)
    }
    fn derive_extra_secret(&self, peer: &[u8]) -> Result<SharedSecret, Error> {
        // Public RFC7748 server material: symmetric ECDH computes exactly the
        // same shared secret for the fixed client public key, without storing
        // or replacing REALITY's HKDF/AES-GCM/authentication semantics.
        let server = PrivateKey::from_private_key(&X25519, &SERVER_PRIVATE).unwrap();
        assert_eq!(server.compute_public_key().unwrap().as_ref(), peer);
        let public = if self.name == NamedGroup::X25519MLKEM768 {
            &self.public[1184..]
        } else {
            self.public.as_slice()
        };
        agreement::agree(
            &server,
            UnparsedPublicKey::new(&X25519, public),
            (),
            |secret| Ok(SharedSecret::from(secret)),
        )
        .map_err(|()| Error::General("fixed public ECDH failed".into()))
    }
}
const SERVER_PRIVATE: [u8; 32] = [
    0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
];
#[derive(Debug)]
struct FixedTime;
impl UnixTimeSource for FixedTime {
    fn unix_seconds(&self) -> Result<u64, UnixTimeError> {
        Ok(1_792_436_400)
    }
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}
fn extensions(hello: &[u8]) -> Vec<(u16, &[u8])> {
    let mut at = 39 + usize::from(hello[38]);
    at += 2 + u16_at(hello, at);
    at += 1 + usize::from(hello[at]);
    let end = at + 2 + u16_at(hello, at);
    at += 2;
    let mut result = Vec::new();
    while at < end {
        let typ = u16::try_from(u16_at(hello, at)).unwrap();
        let size = u16_at(hello, at + 2);
        result.push((typ, &hello[at + 4..at + 4 + size]));
        at += 4 + size;
    }
    assert_eq!(at, hello.len());
    result
}

fn replay_random_inputs(
    profile: ClientHelloProfile,
    hello: &[u8],
    exts: &[(u16, &[u8])],
) -> (VecDeque<Vec<u8>>, VecDeque<Vec<u8>>) {
    let ext = |typ| exts.iter().find(|(id, _)| *id == typ).unwrap().1;
    let mut calls = VecDeque::from([hello[39..71].to_vec(), vec![0, 0]]);
    let mut grease = vec![0; 12];
    if profile != ClientHelloProfile::Firefox148 {
        let cipher_start = 39 + usize::from(hello[38]) + 2;
        let slots = [
            u16::try_from(u16_at(hello, cipher_start)).unwrap(),
            u16::try_from(u16_at(ext(10), 2)).unwrap(),
            exts[0].0,
            exts.last().unwrap().0,
            u16::try_from(u16_at(ext(43), 1)).unwrap(),
        ];
        for (slot, value) in slots.into_iter().enumerate() {
            grease[slot * 2] = (value >> 8) as u8 & 0xf0;
        }
    }
    calls.push_back(grease);
    if profile == ClientHelloProfile::Chrome133 {
        // Drive the existing Fisher-Yates routine to one fixed upstream
        // random permutation, without modifying its template or encoding.
        let mut order = vec![
            0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 0x44cd, 65037,
        ];
        let target: Vec<_> = exts[1..exts.len() - 1].iter().map(|(id, _)| *id).collect();
        for index in (1..order.len()).rev() {
            let chosen = order[..=index]
                .iter()
                .position(|id| *id == target[index])
                .unwrap();
            calls.push_back(vec![u8::try_from(chosen).unwrap()]);
            order.swap(index, chosen);
        }
        assert_eq!(order, target);
    }
    let mut x_publics = VecDeque::new();
    if profile != ClientHelloProfile::Safari26_3 {
        let ech = ext(65037);
        assert_eq!(u16_at(ech, 6), 32);
        calls.push_back(vec![ech[5]]);
        x_publics.push_back(ech[8..40].to_vec());
        let payload_len = u16_at(ech, 40);
        let choice = if profile == ClientHelloProfile::Chrome133 {
            [144, 176, 208, 240]
                .iter()
                .position(|len| *len == payload_len)
                .unwrap()
        } else {
            usize::from(u16_at(ech, 3) != 1)
        };
        calls.push_back(vec![u8::try_from(choice).unwrap()]);
        calls.push_back(ech[42..].to_vec());
    }
    calls.push_back(hello[6..38].to_vec());
    (calls, x_publics)
}

fn replay(profile: ClientHelloProfile, record: &[u8], reality: bool) {
    assert_eq!(&record[..3], &[22, 3, 1]);
    assert_eq!(u16_at(record, 3) + 5, record.len());
    let hello = &record[5..];
    let exts = extensions(hello);
    let ext = |typ| exts.iter().find(|(id, _)| *id == typ).unwrap().1;
    let (calls, mut x_publics) = replay_random_inputs(profile, hello, &exts);
    let shares = ext(51);
    let mut at = 2;
    let mut hybrid = VecDeque::new();
    let mut p256 = VecDeque::new();
    while at < shares.len() {
        let group = u16_at(shares, at);
        let len = u16_at(shares, at + 2);
        let key = shares[at + 4..at + 4 + len].to_vec();
        match group {
            0x11ec => hybrid.push_back(key),
            29 if profile != ClientHelloProfile::Firefox148 => x_publics.push_back(key),
            23 => p256.push_back(key),
            _ => {}
        }
        at += 4 + len;
    }
    let random = Box::leak(Box::new(ReplayRandom(Mutex::new(calls))));
    // Exercise the newly capable provider against the unchanged frozen full
    // records. The replay RNG/groups and oracle bytes remain the same.
    let mut provider = rustls::crypto::aws_lc_rs::tls12_cbc_compatibility_provider().unwrap();
    for group in &mut provider.kx_groups {
        let publics = match group.name() {
            NamedGroup::X25519MLKEM768 => Some(std::mem::take(&mut hybrid)),
            NamedGroup::X25519 => Some(std::mem::take(&mut x_publics)),
            NamedGroup::secp256r1 => Some(std::mem::take(&mut p256)),
            _ => None,
        };
        if let Some(publics) = publics {
            *group = Box::leak(Box::new(ReplayGroup {
                name: group.name(),
                publics: Mutex::new(publics),
            }));
        }
    }
    provider.secure_random = random;
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(profile);
    // Both pinned Chrome133 fixtures were captured with AES-GCM first.
    if profile == ClientHelloProfile::Chrome133 {
        config.aes_hardware_override = Some(true);
    }
    if reality {
        let server = PrivateKey::from_private_key(&X25519, &SERVER_PRIVATE).unwrap();
        let public: [u8; 32] = server
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        config = config.with_client_hello_session_id_provider(Arc::new(
            RealitySessionIdProvider::with_time_source(
                [26, 6, 27],
                public,
                &[1, 2, 3, 4, 5, 6, 7, 8],
                Arc::new(FixedTime),
            )
            .unwrap(),
        ));
    }
    let mut connection = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("example.com").unwrap(),
    )
    .unwrap();
    let mut actual = Vec::new();
    connection.write_tls(&mut actual).unwrap();
    assert!(random.0.lock().unwrap().is_empty());
    let differences: Vec<_> = actual
        .iter()
        .zip(record)
        .enumerate()
        .filter_map(|(offset, (a, b))| (a != b).then_some((offset, *b, *a)))
        .take(12)
        .collect();
    assert_eq!(
        actual.len(),
        record.len(),
        "{profile:?} fixed-input record length"
    );
    assert!(
        differences.is_empty(),
        "{profile:?} raw record (offset,expected,actual): {differences:?}"
    );
}

#[test]
fn fixed_inputs_reproduce_pinned_utls_raw_records_including_reality_authentication() {
    let cases: [(ClientHelloProfile, &[u8], &[u8]); 3] = [
        (
            ClientHelloProfile::Chrome133,
            include_bytes!("fixtures/browser-profiles/chrome133-tls.bin"),
            include_bytes!("fixtures/browser-profiles/chrome133-reality.bin"),
        ),
        (
            ClientHelloProfile::Firefox148,
            include_bytes!("fixtures/browser-profiles/firefox148-tls.bin"),
            include_bytes!("fixtures/browser-profiles/firefox148-reality.bin"),
        ),
        (
            ClientHelloProfile::Safari26_3,
            include_bytes!("fixtures/browser-profiles/safari26_3-tls.bin"),
            include_bytes!("fixtures/browser-profiles/safari26_3-reality.bin"),
        ),
    ];
    for (profile, tls, reality) in cases {
        replay(profile, tls, false);
        replay(profile, reality, true);
    }
}
