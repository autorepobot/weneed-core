use alloc::boxed::Box;
use alloc::vec::Vec;

use super::ring_like::agreement;
use super::ring_like::rand::SystemRandom;
use crate::crypto::{ActiveKeyExchange, FfdheGroup, SharedSecret, SupportedKxGroup};
use crate::rand::GetRandomFailed;
use crate::{Error, NamedGroup, PeerMisbehaved};

// Keep the established groups identical to the shared ring implementation.
pub use super::kx_shared::{SECP256R1, SECP384R1, X25519};

/// Ephemeral ECDH on secp521r1 (NIST P-521), using AWS-LC's safe agreement API.
///
/// This group is opt-in and is not included in the default provider group list.
pub static SECP521R1: &dyn SupportedKxGroup = &P521;

#[derive(Debug)]
struct P521;

impl SupportedKxGroup for P521 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let priv_key =
            super::ring_shim::PrivateKey::generate(&agreement::ECDH_P521, &SystemRandom::new())
                .map_err(|_| GetRandomFailed)?;
        let pub_key = priv_key.compute_public_key().map_err(|_| GetRandomFailed)?;
        Ok(Box::new(ActiveP521 { priv_key, pub_key }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }

    fn fips(&self) -> bool {
        super::fips()
    }
}

struct ActiveP521 {
    priv_key: super::ring_shim::PrivateKey,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveP521 {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        // RFC 8446 permits only the fixed-size, uncompressed point encoding.
        // AWS-LC then checks that the point is valid and lies on this curve.
        if peer.len() != 133 || peer[0] != 0x04 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        self.priv_key
            .agree(peer)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn p521_roundtrip_has_tls_point_and_secret_sizes() {
        let client = SECP521R1.start().unwrap();
        assert_eq!(client.group(), NamedGroup::secp521r1);
        assert_eq!(client.pub_key().len(), 133);
        assert_eq!(client.pub_key()[0], 0x04);
        let server = SECP521R1.start_and_complete(client.pub_key()).unwrap();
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
            // Even an uncompressed prefix cannot make these points valid.
            if let Some(prefix) = peer.first_mut() {
                *prefix = 0x04;
            }
            assert_eq!(
                SECP521R1.start().unwrap().complete(&peer).err().unwrap(),
                Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
            );
        }
        let client = SECP521R1.start().unwrap();
        let mut compressed_prefix = client.pub_key().to_vec();
        compressed_prefix[0] = 0x02;
        assert_eq!(
            client.complete(&compressed_prefix).err().unwrap(),
            Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
        );
    }
}
