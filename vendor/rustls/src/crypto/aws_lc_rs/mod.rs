use alloc::vec::Vec;

// aws-lc-rs has a -- roughly -- ring-compatible API, so we just reuse all that
// glue here.  The shared files should always use `super::ring_like` to access a
// ring-compatible crate, and `super::ring_shim` to bridge the gaps where they are
// small.
pub(crate) use aws_lc_rs as ring_like;
use pki_types::PrivateKeyDer;
use webpki::aws_lc_rs as webpki_algs;
use zeroize::Zeroizing;

use crate::crypto::{CryptoProvider, KeyProvider, SecureRandom, SupportedKxGroup};
use crate::enums::SignatureScheme;
use crate::rand::GetRandomFailed;
use crate::sign::SigningKey;
use crate::suites::SupportedCipherSuite;
use crate::sync::Arc;
use crate::webpki::WebPkiSupportedAlgorithms;
use crate::{Error, OtherError};

/// Hybrid public key encryption (HPKE).
pub mod hpke;
/// Post-quantum secure algorithms.
pub(crate) mod pq;
/// Using software keys for authentication.
pub mod sign;

#[path = "../ring/hash.rs"]
pub(crate) mod hash;
#[path = "../ring/hmac.rs"]
pub(crate) mod hmac;
pub(crate) mod kx;
#[path = "../ring/kx.rs"]
mod kx_shared;
#[path = "../ring/quic.rs"]
pub(crate) mod quic;
#[cfg(feature = "std")]
pub(crate) mod ticketer;
#[cfg(feature = "tls12")]
pub(crate) mod tls12;
#[cfg(all(feature = "tls12", not(feature = "fips")))]
mod tls12_cbc;
#[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
mod tls12_legacy;
#[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
mod tls12_rsa;
pub(crate) mod tls13;

/// A `CryptoProvider` backed by aws-lc-rs.
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: default_kx_groups(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &AwsLcRs,
        key_provider: &AwsLcRs,
    }
}

/// Add four explicit TLS1.2 ECDHE AES-CBC/HMAC-SHA1 compatibility suites.
///
/// Existing cipher implementations and their order, RNG, signature policy,
/// groups and signing-key provider are preserved. CBC is appended after them;
/// the default provider is never changed. This is not a TLS1.0/1.1, static-RSA,
/// FIPS, or kernel TLS compatibility extension.
///
/// # Errors
/// Returns an error without TLS1.2 support or for a FIPS provider/backend.
pub fn with_tls12_cbc(provider: CryptoProvider) -> Result<CryptoProvider, Error> {
    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    {
        if provider.fips() || fips() {
            return Err(Error::General(
                "CBC compatibility is not FIPS-qualified".into(),
            ));
        }
        let mut provider = provider;
        for suite in TLS12_CBC_CIPHER_SUITES {
            if !provider
                .cipher_suites
                .iter()
                .any(|s| s.suite() == suite.suite())
            {
                provider.cipher_suites.push(*suite);
            }
        }
        Ok(provider)
    }
    #[cfg(any(not(feature = "tls12"), feature = "fips"))]
    {
        let _ = provider;
        Err(Error::General(
            "CBC compatibility requires non-FIPS TLS1.2 support".into(),
        ))
    }
}

/// An opt-in compatibility provider, with CBC after the unchanged modern defaults.
///
/// # Errors
/// Returns an error in the cases described by [`with_tls12_cbc`].
pub fn tls12_cbc_compatibility_provider() -> Result<CryptoProvider, Error> {
    with_tls12_cbc(default_provider())
}

/// Add the six explicit frozen-profile legacy suites after the existing CBC set.
///
/// The ordinary provider and `with_tls12_cbc` semantics are unchanged. Static
/// RSA uses a real client encryption path; the server separately requires a
/// TLS-specific decrypter. Three-key DES is limited to non-FIPS explicit use.
///
/// # Errors
/// Returns an error without the legacy feature/TLS1.2 or for a FIPS provider.
pub fn with_tls12_legacy(provider: CryptoProvider) -> Result<CryptoProvider, Error> {
    #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
    {
        if provider.fips() || fips() {
            return Err(Error::General(
                "legacy TLS1.2 compatibility is not FIPS-qualified".into(),
            ));
        }
        let mut provider = with_tls12_cbc(provider)?;
        for suite in TLS12_LEGACY_CIPHER_SUITES {
            if !provider
                .cipher_suites
                .iter()
                .any(|s| s.suite() == suite.suite())
            {
                provider.cipher_suites.push(*suite);
            }
        }
        Ok(provider)
    }
    #[cfg(any(not(feature = "legacy-tls12"), feature = "fips"))]
    {
        let _ = provider;
        Err(Error::General(
            "legacy compatibility requires non-FIPS legacy-tls12 support".into(),
        ))
    }
}

/// An opt-in provider with modern, CBC and six frozen-profile legacy suites.
///
/// # Errors
/// Returns an error in the cases described by [`with_tls12_legacy`].
pub fn tls12_legacy_compatibility_provider() -> Result<CryptoProvider, Error> {
    with_tls12_legacy(default_provider())
}

/// The four non-default TLS1.2 ECDHE CBC compatibility suites, in fixed order.
#[cfg(all(feature = "tls12", not(feature = "fips")))]
pub static TLS12_CBC_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    tls12_cbc::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    tls12_cbc::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    tls12_cbc::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    tls12_cbc::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
];

/// The six non-default TLS1.2 frozen-profile legacy suites, in fixed order.
#[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
pub static TLS12_LEGACY_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    tls12_legacy::TLS_RSA_WITH_AES_128_GCM_SHA256,
    tls12_legacy::TLS_RSA_WITH_AES_256_GCM_SHA384,
    tls12_legacy::TLS_RSA_WITH_AES_128_CBC_SHA,
    tls12_legacy::TLS_RSA_WITH_AES_256_CBC_SHA,
    tls12_legacy::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
    tls12_legacy::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
];

/// An opt-in AWS-LC provider with the groups supported by Go 1.26.8's default
/// non-FIPS TLS client, in its frozen preference order.
///
/// This does not by itself apply the Go ClientHello wire profile. It provides
/// real implementations for every group that the profile advertises, including
/// groups that a server may select with HelloRetryRequest. The ordinary provider
/// and its group lists are unchanged.
///
/// # Errors
///
/// Returns an error when AWS-LC is in FIPS mode. The frozen profile covers the
/// upstream non-FIPS defaults and must not silently substitute FIPS algorithms.
pub fn golang_1_26_8_provider() -> Result<CryptoProvider, Error> {
    if fips() {
        return Err(Error::General(
            "the Go 1.26.8 ClientHello profile requires a non-FIPS AWS-LC provider".into(),
        ));
    }
    let mut provider = default_provider();
    provider.kx_groups = alloc::vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::SECP384R1MLKEM1024,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
        kx_group::SECP521R1,
    ];
    #[cfg(feature = "tls12")]
    let provider = with_tls12_cbc(provider)?;
    Ok(provider)
}

/// An AWS-LC `CryptoProvider` exposing all nine modern negotiable key-exchange
/// groups (hybrid PQ, pure ML-KEM, and modern ECDHE) and modern AEAD cipher
/// suites used by [`crate::client::ClientHelloProfile::Randomized`] and
/// [`crate::client::ClientHelloProfile::RandomizedStrongShare`] (no legacy/CBC
/// suites).
pub fn randomized_provider() -> CryptoProvider {
    let mut kx_groups = alloc::vec![
        kx_group::SECP384R1MLKEM1024,
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::MLKEM1024,
        kx_group::MLKEM768,
        kx_group::SECP521R1,
        kx_group::SECP384R1,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    if fips() {
        kx_groups.retain(|group| group.fips());
    }
    let mut provider = default_provider();
    provider.kx_groups = kx_groups;
    provider
}

fn default_kx_groups() -> Vec<&'static dyn SupportedKxGroup> {
    #[cfg(feature = "fips")]
    {
        DEFAULT_KX_GROUPS
            .iter()
            .filter(|cs| cs.fips())
            .copied()
            .collect()
    }
    #[cfg(not(feature = "fips"))]
    {
        DEFAULT_KX_GROUPS.to_vec()
    }
}

#[derive(Debug)]
struct AwsLcRs;

impl SecureRandom for AwsLcRs {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        use ring_like::rand::SecureRandom;

        ring_like::rand::SystemRandom::new()
            .fill(buf)
            .map_err(|_| GetRandomFailed)
    }

    fn fips(&self) -> bool {
        fips()
    }
}

impl KeyProvider for AwsLcRs {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        sign::any_supported_type(&Zeroizing::new(key_der))
    }

    #[cfg(feature = "tls12")]
    fn encrypt_tls12_premaster(
        &self,
        certificate: &pki_types::CertificateDer<'_>,
        premaster: &[u8; 48],
    ) -> Result<Vec<u8>, Error> {
        #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
        {
            tls12_rsa::encrypt_premaster(certificate, premaster)
        }
        #[cfg(any(not(feature = "legacy-tls12"), feature = "fips"))]
        {
            let _ = (certificate, premaster);
            Err(Error::General(
                "TLS1.2 static RSA requires the non-FIPS legacy-tls12 feature".into(),
            ))
        }
    }

    fn fips(&self) -> bool {
        fips()
    }
}

/// The cipher suite configuration that an application should use by default.
///
/// This will be [`ALL_CIPHER_SUITES`] sans any supported cipher suites that
/// shouldn't be enabled by most applications.
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    // TLS1.3 suites
    tls13::TLS13_AES_256_GCM_SHA384,
    tls13::TLS13_AES_128_GCM_SHA256,
    #[cfg(not(feature = "fips"))]
    tls13::TLS13_CHACHA20_POLY1305_SHA256,
    // TLS1.2 suites
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// A list of all the cipher suites supported by the rustls aws-lc-rs provider.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    // TLS1.3 suites
    tls13::TLS13_AES_256_GCM_SHA384,
    tls13::TLS13_AES_128_GCM_SHA256,
    tls13::TLS13_CHACHA20_POLY1305_SHA256,
    // TLS1.2 suites
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    tls12_cbc::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    tls12_cbc::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    tls12_cbc::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    tls12_cbc::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
    tls12_legacy::TLS_RSA_WITH_AES_128_GCM_SHA256,
    #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
    tls12_legacy::TLS_RSA_WITH_AES_256_GCM_SHA384,
    #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
    tls12_legacy::TLS_RSA_WITH_AES_128_CBC_SHA,
    #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
    tls12_legacy::TLS_RSA_WITH_AES_256_CBC_SHA,
    #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
    tls12_legacy::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
    #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
    tls12_legacy::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
];

/// All defined cipher suites supported by aws-lc-rs appear in this module.
pub mod cipher_suite {
    #[cfg(feature = "tls12")]
    pub use super::tls12::{
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    pub use super::tls12_cbc::{
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    };
    #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
    pub use super::tls12_legacy::{
        TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, TLS_RSA_WITH_3DES_EDE_CBC_SHA,
        TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_128_GCM_SHA256,
        TLS_RSA_WITH_AES_256_CBC_SHA, TLS_RSA_WITH_AES_256_GCM_SHA384,
    };
    pub use super::tls13::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
}

/// A `WebPkiSupportedAlgorithms` value that reflects webpki's capabilities when
/// compiled against aws-lc-rs.
static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki_algs::ECDSA_P256_SHA256,
        webpki_algs::ECDSA_P256_SHA384,
        webpki_algs::ECDSA_P256_SHA512,
        webpki_algs::ECDSA_P384_SHA256,
        webpki_algs::ECDSA_P384_SHA384,
        webpki_algs::ECDSA_P384_SHA512,
        webpki_algs::ECDSA_P521_SHA256,
        webpki_algs::ECDSA_P521_SHA384,
        webpki_algs::ECDSA_P521_SHA512,
        webpki_algs::ED25519,
        webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki_algs::RSA_PKCS1_2048_8192_SHA256,
        webpki_algs::RSA_PKCS1_2048_8192_SHA384,
        webpki_algs::RSA_PKCS1_2048_8192_SHA512,
        webpki_algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        webpki_algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        webpki_algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        webpki_algs::ML_DSA_44,
        webpki_algs::ML_DSA_65,
        webpki_algs::ML_DSA_87,
    ],
    mapping: &[
        // Note: for TLS1.2 the curve is not fixed by SignatureScheme. For TLS1.3 it is.
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[
                webpki_algs::ECDSA_P384_SHA384,
                webpki_algs::ECDSA_P256_SHA384,
                webpki_algs::ECDSA_P521_SHA384,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[
                webpki_algs::ECDSA_P256_SHA256,
                webpki_algs::ECDSA_P384_SHA256,
                webpki_algs::ECDSA_P521_SHA256,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[
                webpki_algs::ECDSA_P521_SHA512,
                webpki_algs::ECDSA_P384_SHA512,
                webpki_algs::ECDSA_P256_SHA512,
            ],
        ),
        (SignatureScheme::ED25519, &[webpki_algs::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[webpki_algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[webpki_algs::RSA_PKCS1_2048_8192_SHA256],
        ),
        (SignatureScheme::ML_DSA_44, &[webpki_algs::ML_DSA_44]),
        (SignatureScheme::ML_DSA_65, &[webpki_algs::ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[webpki_algs::ML_DSA_87]),
    ],
};

/// All defined key exchange groups supported by aws-lc-rs appear in this module.
///
/// [`ALL_KX_GROUPS`] provides the general-purpose provider group list. Additional
/// opt-in groups are exported here for explicitly configured profiles.
/// [`DEFAULT_KX_GROUPS`] is provided as an array of this provider's defaults.
pub mod kx_group {
    pub use super::kx::{SECP256R1, SECP384R1, SECP521R1, X25519};
    pub use super::pq::{
        MLKEM1024, MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519MLKEM768,
    };
}

/// A list of the default key exchange groups supported by this provider.
///
/// This does not contain MLKEM768; by default MLKEM768 is only offered
/// in hybrid with X25519.
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    #[cfg(feature = "prefer-post-quantum")]
    kx_group::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
    #[cfg(not(feature = "prefer-post-quantum"))]
    kx_group::X25519MLKEM768,
];

/// The general-purpose key exchange groups supported by this provider.
///
/// The opt-in [`kx_group::SECP521R1`] and [`kx_group::SECP384R1MLKEM1024`] groups
/// must be added explicitly and do not alter existing provider group lists.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    #[cfg(feature = "prefer-post-quantum")]
    kx_group::X25519MLKEM768,
    #[cfg(feature = "prefer-post-quantum")]
    kx_group::SECP256R1MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
    #[cfg(not(feature = "prefer-post-quantum"))]
    kx_group::X25519MLKEM768,
    #[cfg(not(feature = "prefer-post-quantum"))]
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM768,
    kx_group::MLKEM1024,
];

#[cfg(feature = "std")]
pub use ticketer::Ticketer;

/// Compatibility shims between ring 0.16.x and 0.17.x API
mod ring_shim {
    use alloc::vec::Vec;

    use super::ring_like;
    use crate::crypto::SharedSecret;

    pub(super) struct PrivateKey {
        algorithm: &'static ring_like::agreement::Algorithm,
        inner: ring_like::agreement::PrivateKey,
    }

    impl PrivateKey {
        pub(super) fn generate(
            algorithm: &'static ring_like::agreement::Algorithm,
            _rng: &dyn ring_like::rand::SecureRandom,
        ) -> Result<Self, ()> {
            let inner = ring_like::agreement::PrivateKey::generate(algorithm).map_err(|_| ())?;
            Ok(Self { algorithm, inner })
        }

        pub(super) fn compute_public_key(&self) -> Result<Vec<u8>, ()> {
            self.inner
                .compute_public_key()
                .map(|key| key.as_ref().to_vec())
                .map_err(|_| ())
        }

        pub(super) fn agree(self, peer: &[u8]) -> Result<SharedSecret, ()> {
            self.agree_inner(peer)
        }

        pub(super) fn supports_extra_agreement(&self) -> bool {
            true
        }

        pub(super) fn agree_extra(&self, peer: &[u8]) -> Result<SharedSecret, ()> {
            self.agree_inner(peer)
        }

        fn agree_inner(&self, peer: &[u8]) -> Result<SharedSecret, ()> {
            let peer_key = ring_like::agreement::UnparsedPublicKey::new(self.algorithm, peer);
            ring_like::agreement::agree(&self.inner, peer_key, (), |secret| {
                Ok(SharedSecret::from(secret))
            })
        }
    }
}

/// Are we in FIPS mode?
pub(super) fn fips() -> bool {
    aws_lc_rs::try_fips_mode().is_ok()
}

pub(super) fn unspecified_err(_e: aws_lc_rs::error::Unspecified) -> Error {
    #[cfg(feature = "std")]
    {
        Error::Other(OtherError(Arc::new(_e)))
    }
    #[cfg(not(feature = "std"))]
    {
        Error::Other(OtherError())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use std::collections::HashSet;

    #[cfg(not(feature = "fips"))]
    #[test]
    fn frozen_go_provider_has_all_seven_groups_without_changing_defaults() {
        let provider = super::golang_1_26_8_provider().unwrap();
        assert_eq!(
            provider
                .kx_groups
                .iter()
                .map(|group| u16::from(group.name()))
                .collect::<Vec<_>>(),
            [0x11ec, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018, 0x0019]
        );
        let ordinary = super::default_provider();
        assert_eq!(ordinary.cipher_suites, super::DEFAULT_CIPHER_SUITES);
        #[cfg(feature = "tls12")]
        {
            assert_eq!(
                ordinary
                    .cipher_suites
                    .iter()
                    .map(|suite| u16::from(suite.suite()))
                    .collect::<Vec<_>>(),
                [0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8]
            );
            let modern = super::DEFAULT_CIPHER_SUITES.len();
            assert_eq!(
                provider.cipher_suites.len(),
                modern + super::TLS12_CBC_CIPHER_SUITES.len()
            );
            assert_eq!(
                &provider.cipher_suites[..modern],
                super::DEFAULT_CIPHER_SUITES
            );
            assert_eq!(
                &provider.cipher_suites[modern..],
                super::TLS12_CBC_CIPHER_SUITES
            );
            assert_eq!(
                provider.cipher_suites[modern..]
                    .iter()
                    .map(|suite| u16::from(suite.suite()))
                    .collect::<Vec<_>>(),
                [0xc009, 0xc00a, 0xc013, 0xc014]
            );
        }
        #[cfg(not(feature = "tls12"))]
        {
            assert_eq!(
                ordinary
                    .cipher_suites
                    .iter()
                    .map(|suite| u16::from(suite.suite()))
                    .collect::<Vec<_>>(),
                [0x1302, 0x1301, 0x1303]
            );
            assert_eq!(provider.cipher_suites, super::DEFAULT_CIPHER_SUITES);
        }
        assert_eq!(super::default_provider().kx_groups.len(), 4);
    }

    #[cfg(all(feature = "tls12", not(feature = "fips")))]
    #[test]
    fn explicit_cbc_mac_and_aead_key_block_shapes_remain_distinct() {
        let expected = [(0xc009, 16), (0xc00a, 32), (0xc013, 16), (0xc014, 32)];
        for (suite, (id, key_len)) in super::TLS12_CBC_CIPHER_SUITES.iter().zip(expected) {
            let crate::suites::SupportedCipherSuite::Tls12(suite) = suite else {
                panic!("CBC must be TLS1.2")
            };
            let shape = suite.aead_alg.key_block_shape();
            assert_eq!(u16::from(suite.common.suite), id);
            assert_eq!(suite.aead_alg.mac_key_len(), 20);
            assert_eq!(shape.enc_key_len, key_len);
            assert_eq!(shape.fixed_iv_len, 0);
            assert_eq!(shape.explicit_nonce_len, 0);
            assert!(!suite.fips());
        }
        for suite in super::DEFAULT_CIPHER_SUITES {
            if let crate::suites::SupportedCipherSuite::Tls12(suite) = suite {
                assert_eq!(suite.aead_alg.mac_key_len(), 0);
            }
        }
    }

    #[cfg(feature = "fips")]
    #[test]
    fn frozen_go_provider_rejects_fips() {
        assert!(super::golang_1_26_8_provider().is_err());
    }

    #[cfg(feature = "fips")]
    #[test]
    fn legacy_provider_rejects_fips() {
        assert!(super::with_tls12_legacy(super::default_provider()).is_err());
    }

    #[cfg(not(feature = "tls12"))]
    #[test]
    fn legacy_provider_requires_tls12() {
        assert!(super::with_tls12_legacy(super::default_provider()).is_err());
    }

    #[test]
    fn additional_go_profile_groups_are_opt_in() {
        for optional in [
            super::kx_group::SECP521R1,
            super::kx_group::SECP384R1MLKEM1024,
        ] {
            assert!(super::DEFAULT_KX_GROUPS
                .iter()
                .all(|group| group.name() != optional.name()));
            assert!(super::ALL_KX_GROUPS
                .iter()
                .all(|group| group.name() != optional.name()));
        }
    }

    #[cfg(feature = "fips")]
    #[test]
    fn default_suites_are_fips() {
        assert!(super::DEFAULT_CIPHER_SUITES.iter().all(|scs| scs.fips()));
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn default_suites() {
        assert_eq!(
            super::DEFAULT_CIPHER_SUITES,
            &super::ALL_CIPHER_SUITES[..super::DEFAULT_CIPHER_SUITES.len()]
        );
        #[cfg(feature = "tls12")]
        assert_eq!(
            &super::ALL_CIPHER_SUITES[super::DEFAULT_CIPHER_SUITES.len()..][..4],
            super::TLS12_CBC_CIPHER_SUITES
        );
        #[cfg(all(feature = "legacy-tls12", not(feature = "fips")))]
        assert_eq!(
            &super::ALL_CIPHER_SUITES[super::DEFAULT_CIPHER_SUITES.len()..][4..],
            super::TLS12_LEGACY_CIPHER_SUITES
        );
        #[cfg(all(feature = "tls12", not(feature = "legacy-tls12")))]
        assert_eq!(
            super::ALL_CIPHER_SUITES.len(),
            super::DEFAULT_CIPHER_SUITES.len() + super::TLS12_CBC_CIPHER_SUITES.len()
        );
        #[cfg(not(feature = "tls12"))]
        assert_eq!(super::ALL_CIPHER_SUITES, super::DEFAULT_CIPHER_SUITES);
    }

    #[test]
    fn certificate_sig_algs() {
        // `all` should not contain duplicates (not incorrect, but a waste of time)
        assert_eq!(
            super::SUPPORTED_SIG_ALGS
                .all
                .iter()
                .map(|alg| {
                    (
                        alg.public_key_alg_id().as_ref().to_vec(),
                        alg.signature_alg_id().as_ref().to_vec(),
                    )
                })
                .collect::<HashSet<_>>()
                .len(),
            super::SUPPORTED_SIG_ALGS.all.len(),
        );
    }
}
