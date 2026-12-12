// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Public-API, socket-free checks for the opt-in Go 1.26.8 provider groups.
//! Full independent stock-Go TLS negotiation is validated separately.

use rustls::crypto::aws_lc_rs::{
    ALL_KX_GROUPS, DEFAULT_KX_GROUPS, default_provider, golang_1_26_8_provider, kx_group,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

#[test]
fn p521_roundtrip_has_tls_point_and_secret_sizes() {
    let client = kx_group::SECP521R1.start().unwrap();
    assert_eq!(client.group(), NamedGroup::secp521r1);
    assert_eq!(client.pub_key().len(), 133);
    assert_eq!(client.pub_key()[0], 0x04);
    let server = kx_group::SECP521R1
        .start_and_complete(client.pub_key())
        .unwrap();
    assert_eq!(server.secret.secret_bytes().len(), 66);
    assert_eq!(
        client.complete(&server.pub_key).unwrap().secret_bytes(),
        server.secret.secret_bytes()
    );
}

#[test]
fn p521_rejects_malformed_compressed_and_off_curve_points() {
    for mut peer in [
        vec![],
        vec![0; 132],
        vec![0; 134],
        vec![0; 133],
        vec![0x02; 67],
    ] {
        if let Some(prefix) = peer.first_mut() {
            *prefix = 0x04;
        }
        assert_eq!(
            kx_group::SECP521R1
                .start()
                .unwrap()
                .complete(&peer)
                .err()
                .unwrap(),
            INVALID_KEY_SHARE
        );
    }
    let client = kx_group::SECP521R1.start().unwrap();
    let mut compressed_prefix = client.pub_key().to_vec();
    compressed_prefix[0] = 0x02;
    assert_eq!(
        client.complete(&compressed_prefix).err().unwrap(),
        INVALID_KEY_SHARE
    );
}

#[test]
fn p384_mlkem1024_combines_independent_components_in_wire_order() {
    let client = kx_group::SECP384R1MLKEM1024.start().unwrap();
    assert_eq!(u16::from(client.group()), 0x11ed);
    assert_eq!(client.pub_key().len(), 1665);
    assert_eq!(client.pub_key()[0], 0x04);
    let classical = kx_group::SECP384R1
        .start_and_complete(&client.pub_key()[..97])
        .unwrap();
    let post_quantum = kx_group::MLKEM1024
        .start_and_complete(&client.pub_key()[97..])
        .unwrap();
    let server_share = [classical.pub_key, post_quantum.pub_key].concat();
    let expected = [
        classical.secret.secret_bytes(),
        post_quantum.secret.secret_bytes(),
    ]
    .concat();
    assert_eq!(server_share.len(), 1665);
    assert_eq!(expected.len(), 80);
    assert_eq!(
        client.complete(&server_share).unwrap().secret_bytes(),
        expected
    );
}

#[test]
fn p384_mlkem1024_server_and_client_agree() {
    let client = kx_group::SECP384R1MLKEM1024.start().unwrap();
    let server = kx_group::SECP384R1MLKEM1024
        .start_and_complete(client.pub_key())
        .unwrap();
    assert_eq!(server.pub_key.len(), 1665);
    assert_eq!(server.secret.secret_bytes().len(), 80);
    assert_eq!(
        client.complete(&server.pub_key).unwrap().secret_bytes(),
        server.secret.secret_bytes()
    );
    assert!(kx_group::SECP384R1MLKEM1024.usable_for_version(ProtocolVersion::TLSv1_3));
    assert!(!kx_group::SECP384R1MLKEM1024.usable_for_version(ProtocolVersion::TLSv1_2));
}

#[test]
fn hybrids_offer_the_same_classical_key_for_fallback() {
    for (hybrid, classical, offset, len) in [
        (kx_group::X25519MLKEM768, kx_group::X25519, 1184, 32),
        (kx_group::SECP256R1MLKEM768, kx_group::SECP256R1, 0, 65),
        (kx_group::SECP384R1MLKEM1024, kx_group::SECP384R1, 0, 97),
    ] {
        let client = hybrid.start().unwrap();
        let (group, share) = client.hybrid_component().unwrap();
        assert_eq!(group, classical.name());
        assert_eq!(share, &client.pub_key()[offset..offset + len]);
        let server = classical.start_and_complete(share).unwrap();
        assert_eq!(
            client
                .complete_hybrid_component(&server.pub_key)
                .unwrap()
                .secret_bytes(),
            server.secret.secret_bytes()
        );
    }
}

#[test]
fn hybrid_x25519_authentication_preserves_the_tls_key_exchange() {
    let client = kx_group::X25519MLKEM768.start().unwrap();
    let auth_peer = kx_group::X25519.start().unwrap();
    assert_eq!(client.extra_key_exchange_group(), Some(NamedGroup::X25519));
    let authenticated = client.derive_extra_secret(auth_peer.pub_key()).unwrap();
    let (_, same_share) = client.hybrid_component().unwrap();
    assert_eq!(
        authenticated.secret_bytes(),
        auth_peer.complete(same_share).unwrap().secret_bytes()
    );
    let server = kx_group::X25519MLKEM768
        .start_and_complete(client.pub_key())
        .unwrap();
    assert_eq!(
        client.complete(&server.pub_key).unwrap().secret_bytes(),
        server.secret.secret_bytes()
    );
}

#[test]
fn p384_mlkem1024_rejects_invalid_client_and_server_shares() {
    for len in [0, 97, 1568, 1664, 1666] {
        assert_eq!(
            kx_group::SECP384R1MLKEM1024
                .start_and_complete(&vec![0; len])
                .err()
                .unwrap(),
            INVALID_KEY_SHARE
        );
        assert_eq!(
            kx_group::SECP384R1MLKEM1024
                .start()
                .unwrap()
                .complete(&vec![0; len])
                .err()
                .unwrap(),
            INVALID_KEY_SHARE
        );
    }
    let client = kx_group::SECP384R1MLKEM1024.start().unwrap();
    let mut invalid_kem_key = client.pub_key().to_vec();
    invalid_kem_key[97..].fill(0xff);
    assert_eq!(
        kx_group::SECP384R1MLKEM1024
            .start_and_complete(&invalid_kem_key)
            .err()
            .unwrap(),
        INVALID_KEY_SHARE
    );
    let mut invalid_point = client.pub_key().to_vec();
    invalid_point[..97].fill(0);
    invalid_point[0] = 0x04;
    assert_eq!(
        kx_group::SECP384R1MLKEM1024
            .start_and_complete(&invalid_point)
            .err()
            .unwrap(),
        INVALID_KEY_SHARE
    );
    assert_eq!(
        client.complete(&invalid_point).err().unwrap(),
        INVALID_KEY_SHARE
    );
}

#[test]
fn additional_go_profile_groups_are_opt_in() {
    for optional in [kx_group::SECP521R1, kx_group::SECP384R1MLKEM1024] {
        assert!(
            DEFAULT_KX_GROUPS
                .iter()
                .all(|group| group.name() != optional.name())
        );
        assert!(
            ALL_KX_GROUPS
                .iter()
                .all(|group| group.name() != optional.name())
        );
    }
}

#[test]
fn frozen_go_provider_has_all_seven_groups_without_changing_defaults() {
    let provider = golang_1_26_8_provider().unwrap();
    assert_eq!(
        provider
            .kx_groups
            .iter()
            .map(|group| u16::from(group.name()))
            .collect::<Vec<_>>(),
        [0x11ec, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018, 0x0019]
    );
    let defaults = default_provider().cipher_suites;
    assert_eq!(&provider.cipher_suites[..defaults.len()], defaults);
    assert_eq!(
        provider.cipher_suites[defaults.len()..]
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .collect::<Vec<_>>(),
        [0xc009, 0xc00a, 0xc013, 0xc014]
    );
    assert_eq!(default_provider().kx_groups.len(), 4);
}
