use aws_lc_rs::kem;

use crate::crypto::aws_lc_rs::kx_group;
use crate::crypto::aws_lc_rs::pq::mlkem::MlKem;
use crate::crypto::SupportedKxGroup;
use crate::{Error, NamedGroup, PeerMisbehaved};

mod hybrid;
mod mlkem;

/// This is the [X25519MLKEM768] key exchange.
///
/// [X25519MLKEM768]: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>
pub static X25519MLKEM768: &dyn SupportedKxGroup = &hybrid::Hybrid {
    classical: kx_group::X25519,
    post_quantum: MLKEM768,
    name: NamedGroup::X25519MLKEM768,
    layout: hybrid::Layout {
        classical_share_len: X25519_LEN,
        post_quantum_client_share_len: MLKEM768_ENCAP_LEN,
        post_quantum_server_share_len: MLKEM768_CIPHERTEXT_LEN,
        post_quantum_first: true,
    },
};

/// This is the [SECP256R1MLKEM768] key exchange.
///
/// [SECP256R1MLKEM768]: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>
pub static SECP256R1MLKEM768: &dyn SupportedKxGroup = &hybrid::Hybrid {
    classical: kx_group::SECP256R1,
    post_quantum: MLKEM768,
    name: NamedGroup::secp256r1MLKEM768,
    layout: hybrid::Layout {
        classical_share_len: SECP256R1_LEN,
        post_quantum_client_share_len: MLKEM768_ENCAP_LEN,
        post_quantum_server_share_len: MLKEM768_CIPHERTEXT_LEN,
        post_quantum_first: false,
    },
};

/// This is the [SecP384r1MLKEM1024] key exchange.
///
/// Shares and shared secrets place the P-384 component before ML-KEM-1024.
/// This group is opt-in and is not included in the default provider group list.
///
/// [SecP384r1MLKEM1024]: <https://www.ietf.org/archive/id/draft-ietf-tls-ecdhe-mlkem-04.html>
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &hybrid::Hybrid {
    classical: kx_group::SECP384R1,
    post_quantum: MLKEM1024,
    name: NamedGroup::secp384r1MLKEM1024,
    layout: hybrid::Layout {
        classical_share_len: SECP384R1_LEN,
        post_quantum_client_share_len: MLKEM1024_ENCAP_LEN,
        post_quantum_server_share_len: MLKEM1024_CIPHERTEXT_LEN,
        post_quantum_first: false,
    },
};

/// This is the [MLKEM] key encapsulation mechanism in NIST with security category 3.
///
/// [MLKEM]: https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem
pub static MLKEM768: &dyn SupportedKxGroup = &MlKem {
    alg: &kem::ML_KEM_768,
    group: NamedGroup::MLKEM768,
};

/// This is the [MLKEM] key encapsulation mechanism in NIST with security category 5.
///
/// [MLKEM]: https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem
pub static MLKEM1024: &dyn SupportedKxGroup = &MlKem {
    alg: &kem::ML_KEM_1024,
    group: NamedGroup::MLKEM1024,
};

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

const X25519_LEN: usize = 32;
const SECP256R1_LEN: usize = 65;
const SECP384R1_LEN: usize = 97;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const MLKEM768_ENCAP_LEN: usize = 1184;
const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;
const MLKEM1024_ENCAP_LEN: usize = 1568;

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn p384_mlkem1024_combines_independent_components_in_wire_order() {
        let client = SECP384R1MLKEM1024.start().unwrap();
        assert_eq!(u16::from(client.group()), 0x11ed);
        assert_eq!(client.pub_key().len(), 1665);
        assert_eq!(client.pub_key()[0], 0x04);

        let classical = kx_group::SECP384R1
            .start_and_complete(&client.pub_key()[..97])
            .unwrap();
        let post_quantum = MLKEM1024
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
        let client = SECP384R1MLKEM1024.start().unwrap();
        let server = SECP384R1MLKEM1024
            .start_and_complete(client.pub_key())
            .unwrap();
        assert_eq!(server.pub_key.len(), 1665);
        assert_eq!(server.secret.secret_bytes().len(), 80);
        assert_eq!(
            client.complete(&server.pub_key).unwrap().secret_bytes(),
            server.secret.secret_bytes()
        );
        assert!(SECP384R1MLKEM1024.usable_for_version(crate::ProtocolVersion::TLSv1_3));
        assert!(!SECP384R1MLKEM1024.usable_for_version(crate::ProtocolVersion::TLSv1_2));
    }

    #[test]
    fn hybrids_offer_the_same_classical_key_for_fallback() {
        for (hybrid, classical, offset, len) in [
            (X25519MLKEM768, kx_group::X25519, 1184, 32),
            (SECP256R1MLKEM768, kx_group::SECP256R1, 0, 65),
            (SECP384R1MLKEM1024, kx_group::SECP384R1, 0, 97),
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
        let client = X25519MLKEM768.start().unwrap();
        let auth_peer = kx_group::X25519.start().unwrap();
        assert_eq!(client.extra_key_exchange_group(), Some(NamedGroup::X25519));
        let authenticated = client.derive_extra_secret(auth_peer.pub_key()).unwrap();
        let (_, same_share) = client.hybrid_component().unwrap();
        assert_eq!(
            authenticated.secret_bytes(),
            auth_peer.complete(same_share).unwrap().secret_bytes()
        );
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(
            client.complete(&server.pub_key).unwrap().secret_bytes(),
            server.secret.secret_bytes()
        );
    }

    #[test]
    fn p384_mlkem1024_rejects_invalid_client_and_server_shares() {
        for len in [0, 97, 1568, 1664, 1666] {
            assert_eq!(
                SECP384R1MLKEM1024
                    .start_and_complete(&vec![0; len])
                    .err()
                    .unwrap(),
                INVALID_KEY_SHARE
            );
            assert_eq!(
                SECP384R1MLKEM1024
                    .start()
                    .unwrap()
                    .complete(&vec![0; len])
                    .err()
                    .unwrap(),
                INVALID_KEY_SHARE
            );
        }

        let client = SECP384R1MLKEM1024.start().unwrap();
        let mut invalid_kem_key = client.pub_key().to_vec();
        // ML-KEM encapsulation keys must contain canonical field elements.
        invalid_kem_key[97..].fill(0xff);
        assert_eq!(
            SECP384R1MLKEM1024
                .start_and_complete(&invalid_kem_key)
                .err()
                .unwrap(),
            INVALID_KEY_SHARE
        );

        let mut invalid_point = client.pub_key().to_vec();
        invalid_point[..97].fill(0);
        invalid_point[0] = 0x04;
        assert_eq!(
            SECP384R1MLKEM1024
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
}
