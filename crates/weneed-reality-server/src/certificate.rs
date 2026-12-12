// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use aws_lc_rs::hmac::{self, HMAC_SHA512};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed};
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, KeyPair, SerialNumber};
use rustls::Error as RustlsError;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::server::ServerHelloCertificateResolver;
use rustls::sign::{CertifiedKey, SigningKey};
use x509_parser::oid_registry::OID_SIG_ED25519;
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

use crate::AuthenticatedRealityClient;

const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ML_DSA_65_SIGNATURE_LEN: usize = 3_309;
const ML_DSA_65_VERIFY_KEY_LEN: usize = 1_952;
const ML_DSA_65_EXTENSION_OID: &[u64] = &[0, 0];
const CLIENT_HELLO_HANDSHAKE_TYPE: u8 = 1;
const SERVER_HELLO_HANDSHAKE_TYPE: u8 = 2;
const HANDSHAKE_HEADER_LEN: usize = 4;
const MAX_CLIENT_HELLO_LEN: usize = 128 * 1024;
const MAX_SERVER_HELLO_LEN: usize = 64 * 1024;

/// A rejected reusable Reality certificate template.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RealityCertificateError {
    InvalidCertificate,
    TrailingCertificateData,
    CertificateIsNotEd25519,
    InvalidPublicKeyLength { actual: usize },
    InvalidSignatureLength { actual: usize },
    SignatureIsNotDerSuffix,
    MissingMldsa65Extension,
    InvalidMldsa65ExtensionOid { actual: String },
    CriticalMldsa65Extension,
    InvalidMldsa65SignatureLength { actual: usize },
    Mldsa65ExtensionOutsideCertificate,
    InvalidPrivateKey,
    PublicPrivateKeyMismatch,
}

impl fmt::Display for RealityCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCertificate => f.write_str("invalid Reality certificate DER"),
            Self::TrailingCertificateData => {
                f.write_str("Reality certificate DER has trailing data")
            }
            Self::CertificateIsNotEd25519 => {
                f.write_str("Reality certificate public key is not Ed25519")
            }
            Self::InvalidPublicKeyLength { actual } => write!(
                f,
                "Reality certificate public key is {actual} bytes; expected {ED25519_PUBLIC_KEY_LEN}"
            ),
            Self::InvalidSignatureLength { actual } => write!(
                f,
                "Reality certificate signature is {actual} bytes; expected {}",
                HMAC_SHA512.tag_len()
            ),
            Self::SignatureIsNotDerSuffix => {
                f.write_str("Reality certificate signature is not the DER suffix")
            }
            Self::MissingMldsa65Extension => {
                f.write_str("Reality ML-DSA-65 certificate has no first extension")
            }
            Self::InvalidMldsa65ExtensionOid { actual } => write!(
                f,
                "Reality ML-DSA-65 first extension uses OID {actual}; expected 0.0"
            ),
            Self::CriticalMldsa65Extension => {
                f.write_str("Reality ML-DSA-65 first extension must not be critical")
            }
            Self::InvalidMldsa65SignatureLength { actual } => write!(
                f,
                "Reality ML-DSA-65 extension is {actual} bytes; expected {ML_DSA_65_SIGNATURE_LEN}"
            ),
            Self::Mldsa65ExtensionOutsideCertificate => {
                f.write_str("Reality ML-DSA-65 extension is outside the certificate DER")
            }
            Self::InvalidPrivateKey => f.write_str("invalid Ed25519 PKCS#8 private key"),
            Self::PublicPrivateKeyMismatch => {
                f.write_str("Reality certificate and private key do not match")
            }
        }
    }
}

impl std::error::Error for RealityCertificateError {}

/// Failure to generate one process-lifetime Reality certificate template.
#[derive(Debug)]
pub enum RealityCertificateGenerationError {
    Generation {
        operation: &'static str,
        source: rcgen::Error,
    },
    Template(RealityCertificateError),
}

impl fmt::Display for RealityCertificateGenerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generation { operation, source } => write!(f, "{operation}: {source}"),
            Self::Template(source) => write!(f, "validating generated Reality template: {source}"),
        }
    }
}

impl std::error::Error for RealityCertificateGenerationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Generation { source, .. } => Some(source),
            Self::Template(source) => Some(source),
        }
    }
}

/// Validated Ed25519 certificate and matching PKCS#8 key reused as a template.
pub struct RealityCertificateTemplate {
    certificate_der: Vec<u8>,
    signing_key: Arc<dyn SigningKey>,
    public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    signature_offset: usize,
    mldsa65: Option<RealityMldsa65Template>,
}

struct RealityMldsa65Template {
    signing_key: Arc<ExpandedSigningKey<MlDsa65>>,
    verifying_key: Box<[u8]>,
    signature_range: Range<usize>,
}

impl fmt::Debug for RealityCertificateTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityCertificateTemplate")
            .field("certificate_len", &self.certificate_der.len())
            .field("signing_key", &"[redacted]")
            .field("uses_mldsa65", &self.mldsa65.is_some())
            .finish_non_exhaustive()
    }
}

impl RealityCertificateTemplate {
    /// Generates the ephemeral Ed25519 template used for this process lifetime.
    ///
    /// The template deliberately has no names or X.509 extensions. Reality
    /// authenticates its connection-local HMAC signature rather than a PKI
    /// identity, and a compact template leaves more room for target-flight
    /// shaping. The generated key never leaves this object.
    ///
    /// # Errors
    ///
    /// Returns an error when the platform RNG, Ed25519 generation, certificate
    /// encoding, or the shared template validator fails.
    pub fn generate() -> Result<Self, RealityCertificateGenerationError> {
        Self::generate_with_optional_mldsa65(None)
    }

    /// Generates an ephemeral Ed25519 template carrying an ML-DSA-65 proof
    /// extension.
    ///
    /// The seed is expanded synchronously and is not retained by the returned
    /// template. The expanded key is zeroized when the template is dropped.
    ///
    /// # Errors
    ///
    /// Returns an error when certificate generation or startup validation
    /// fails.
    pub fn generate_with_mldsa65_seed(
        seed: &[u8; 32],
    ) -> Result<Self, RealityCertificateGenerationError> {
        let seed = Zeroizing::new(Seed::from(*seed));
        let signing_key = Arc::new(ExpandedSigningKey::<MlDsa65>::from_seed(&seed));
        Self::generate_with_optional_mldsa65(Some(signing_key))
    }

    fn generate_with_optional_mldsa65(
        mldsa65_signing_key: Option<Arc<ExpandedSigningKey<MlDsa65>>>,
    ) -> Result<Self, RealityCertificateGenerationError> {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|source| {
            RealityCertificateGenerationError::Generation {
                operation: "generating ephemeral Reality Ed25519 key",
                source,
            }
        })?;
        let mut parameters = CertificateParams::default();
        parameters.serial_number = Some(SerialNumber::from(0_u64));
        parameters.distinguished_name = DistinguishedName::new();
        if mldsa65_signing_key.is_some() {
            parameters
                .custom_extensions
                .push(CustomExtension::from_oid_content(
                    ML_DSA_65_EXTENSION_OID,
                    vec![0; ML_DSA_65_SIGNATURE_LEN],
                ));
        }
        let certificate = parameters.self_signed(&key_pair).map_err(|source| {
            RealityCertificateGenerationError::Generation {
                operation: "encoding ephemeral Reality certificate",
                source,
            }
        })?;
        Self::new_with_optional_mldsa65(
            certificate.der().to_vec(),
            key_pair.serialize_der(),
            mldsa65_signing_key,
        )
        .map_err(RealityCertificateGenerationError::Template)
    }

    /// Validates the complete certificate/key relationship once at startup.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed DER, non-Ed25519 material, unsupported
    /// signature layout, or a mismatched private key.
    pub fn new(
        certificate_der: Vec<u8>,
        private_key_der: Vec<u8>,
    ) -> Result<Self, RealityCertificateError> {
        Self::new_with_optional_mldsa65(certificate_der, private_key_der, None)
    }

    fn new_with_optional_mldsa65(
        certificate_der: Vec<u8>,
        private_key_der: Vec<u8>,
        mldsa65_signing_key: Option<Arc<ExpandedSigningKey<MlDsa65>>>,
    ) -> Result<Self, RealityCertificateError> {
        let private_key_der = Zeroizing::new(private_key_der);
        let (remaining, certificate) = parse_x509_certificate(&certificate_der)
            .map_err(|_| RealityCertificateError::InvalidCertificate)?;
        if !remaining.is_empty() {
            return Err(RealityCertificateError::TrailingCertificateData);
        }
        let subject_public_key = certificate.public_key();
        if subject_public_key.algorithm.algorithm != OID_SIG_ED25519
            || subject_public_key.algorithm.parameters.is_some()
        {
            return Err(RealityCertificateError::CertificateIsNotEd25519);
        }
        let public_key = subject_public_key.subject_public_key.data.as_ref();
        if public_key.len() != ED25519_PUBLIC_KEY_LEN {
            return Err(RealityCertificateError::InvalidPublicKeyLength {
                actual: public_key.len(),
            });
        }
        let mut public_key_array = [0u8; ED25519_PUBLIC_KEY_LEN];
        public_key_array.copy_from_slice(public_key);
        let signature = certificate.signature_value.data.as_ref();
        if signature.len() != HMAC_SHA512.tag_len() {
            return Err(RealityCertificateError::InvalidSignatureLength {
                actual: signature.len(),
            });
        }
        if !certificate_der.ends_with(signature) {
            return Err(RealityCertificateError::SignatureIsNotDerSuffix);
        }
        let signature_offset = certificate_der.len() - signature.len();

        let mldsa65 = if let Some(signing_key) = mldsa65_signing_key {
            let extension = certificate
                .extensions()
                .first()
                .ok_or(RealityCertificateError::MissingMldsa65Extension)?;
            if extension.oid.as_bytes() != [0] {
                return Err(RealityCertificateError::InvalidMldsa65ExtensionOid {
                    actual: extension.oid.to_id_string(),
                });
            }
            if extension.critical {
                return Err(RealityCertificateError::CriticalMldsa65Extension);
            }
            if extension.value.len() != ML_DSA_65_SIGNATURE_LEN {
                return Err(RealityCertificateError::InvalidMldsa65SignatureLength {
                    actual: extension.value.len(),
                });
            }
            let certificate_start = certificate_der.as_ptr() as usize;
            let extension_start = extension.value.as_ptr() as usize;
            let start = extension_start
                .checked_sub(certificate_start)
                .ok_or(RealityCertificateError::Mldsa65ExtensionOutsideCertificate)?;
            let end = start
                .checked_add(extension.value.len())
                .ok_or(RealityCertificateError::Mldsa65ExtensionOutsideCertificate)?;
            if certificate_der.get(start..end) != Some(extension.value) {
                return Err(RealityCertificateError::Mldsa65ExtensionOutsideCertificate);
            }
            let encoded_verifying_key = signing_key.verifying_key().encode();
            debug_assert_eq!(encoded_verifying_key.len(), ML_DSA_65_VERIFY_KEY_LEN);
            Some(RealityMldsa65Template {
                signing_key,
                verifying_key: encoded_verifying_key.as_slice().to_vec().into_boxed_slice(),
                signature_range: start..end,
            })
        } else {
            None
        };

        let key_pair = Ed25519KeyPair::from_pkcs8(private_key_der.as_slice())
            .map_err(|_| RealityCertificateError::InvalidPrivateKey)?;
        if key_pair.public_key().as_ref() != public_key_array {
            return Err(RealityCertificateError::PublicPrivateKeyMismatch);
        }
        let rustls_key_der = PrivatePkcs8KeyDer::from(private_key_der.as_slice());
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_eddsa_type(&rustls_key_der)
            .map_err(|_| RealityCertificateError::InvalidPrivateKey)?;

        Ok(Self {
            certificate_der,
            signing_key,
            public_key: public_key_array,
            signature_offset,
            mldsa65,
        })
    }

    /// Returns the public ML-DSA-65 verification key for client configuration.
    #[must_use]
    pub fn mldsa65_verify_key(&self) -> Option<&[u8]> {
        self.mldsa65
            .as_ref()
            .map(|mldsa65| mldsa65.verifying_key.as_ref())
    }

    /// Produces connection-local Rustls material with the Reality HMAC signature.
    #[must_use]
    pub fn material_for(
        &self,
        authenticated: &AuthenticatedRealityClient,
    ) -> RealityCertificateMaterial {
        let mut certificate_der = self.certificate_der.clone();
        let key = hmac::Key::new(HMAC_SHA512, authenticated.auth_key());
        let signature = hmac::sign(&key, &self.public_key);
        if let Some(slot) = certificate_der.get_mut(self.signature_offset..) {
            slot.copy_from_slice(signature.as_ref());
        }
        let certificate_resolver = self.mldsa65.as_ref().map(|mldsa65| {
            let resolver: Arc<dyn ServerHelloCertificateResolver> =
                Arc::new(RealityMldsa65CertificateResolver {
                    expected_certificate: certificate_der.clone(),
                    auth_key: Zeroizing::new(*authenticated.auth_key()),
                    certificate_public_key: self.public_key,
                    signature_range: mldsa65.signature_range.clone(),
                    signing_key: Arc::clone(&mldsa65.signing_key),
                });
            resolver
        });
        RealityCertificateMaterial {
            certificate_der,
            signing_key: Arc::clone(&self.signing_key),
            certificate_resolver,
        }
    }
}

struct RealityMldsa65CertificateResolver {
    expected_certificate: Vec<u8>,
    auth_key: Zeroizing<[u8; 32]>,
    certificate_public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    signature_range: Range<usize>,
    signing_key: Arc<ExpandedSigningKey<MlDsa65>>,
}

impl fmt::Debug for RealityMldsa65CertificateResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityMldsa65CertificateResolver")
            .field("certificate_len", &self.expected_certificate.len())
            .field("auth_key", &"[redacted]")
            .field("signing_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ServerHelloCertificateResolver for RealityMldsa65CertificateResolver {
    fn resolve_certificate(
        &self,
        client_hello: &[u8],
        server_hello: &[u8],
        current_end_entity: &CertificateDer<'static>,
    ) -> Result<CertificateDer<'static>, RustlsError> {
        if current_end_entity.as_ref() != self.expected_certificate {
            return Err(RustlsError::General(
                "Reality ML-DSA-65 certificate template changed before proof generation".into(),
            ));
        }
        validate_handshake_encoding(
            client_hello,
            CLIENT_HELLO_HANDSHAKE_TYPE,
            MAX_CLIENT_HELLO_LEN,
            "Reality ML-DSA-65 proof received an invalid ClientHello encoding",
        )?;
        validate_handshake_encoding(
            server_hello,
            SERVER_HELLO_HANDSHAKE_TYPE,
            MAX_SERVER_HELLO_LEN,
            "Reality ML-DSA-65 proof received an invalid ServerHello encoding",
        )?;

        let signature = sign_mldsa65_transcript(
            &self.signing_key,
            &self.auth_key,
            &self.certificate_public_key,
            client_hello,
            server_hello,
        )?;
        if self.signature_range.len() != signature.len() {
            return Err(RustlsError::General(
                "Reality ML-DSA-65 proof range has an invalid length".into(),
            ));
        }
        let mut certificate = self.expected_certificate.clone();
        let destination = certificate
            .get_mut(self.signature_range.clone())
            .ok_or_else(|| {
                RustlsError::General(
                    "Reality ML-DSA-65 proof range is outside the certificate".into(),
                )
            })?;
        destination.copy_from_slice(&signature);
        Ok(CertificateDer::from(certificate))
    }
}

fn validate_handshake_encoding(
    encoded: &[u8],
    expected_type: u8,
    maximum_len: usize,
    error: &'static str,
) -> Result<(), RustlsError> {
    let Some(&[msg_type, b1, b2, b3]) = encoded.first_chunk::<HANDSHAKE_HEADER_LEN>() else {
        return Err(RustlsError::General(error.into()));
    };
    if encoded.len() > maximum_len || msg_type != expected_type {
        return Err(RustlsError::General(error.into()));
    }
    let declared_len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
    if declared_len != encoded.len() - HANDSHAKE_HEADER_LEN {
        return Err(RustlsError::General(error.into()));
    }
    Ok(())
}

fn sign_mldsa65_transcript(
    signing_key: &ExpandedSigningKey<MlDsa65>,
    auth_key: &[u8; 32],
    certificate_public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    client_hello: &[u8],
    server_hello: &[u8],
) -> Result<Vec<u8>, RustlsError> {
    let key = hmac::Key::new(HMAC_SHA512, auth_key);
    let mut transcript = hmac::Context::with_key(&key);
    transcript.update(certificate_public_key);
    transcript.update(client_hello);
    transcript.update(server_hello);
    let message = transcript.sign();
    let signature = signing_key
        .sign_deterministic(message.as_ref(), &[])
        .map_err(|_| RustlsError::General("Reality ML-DSA-65 proof signing failed".into()))?;
    Ok(signature.encode().as_slice().to_vec())
}

/// Connection-local certificate bytes suitable for a Rustls server config.
pub struct RealityCertificateMaterial {
    certificate_der: Vec<u8>,
    signing_key: Arc<dyn SigningKey>,
    certificate_resolver: Option<Arc<dyn ServerHelloCertificateResolver>>,
}

impl fmt::Debug for RealityCertificateMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityCertificateMaterial")
            .field("certificate_len", &self.certificate_der.len())
            .field("signing_key", &"[redacted]")
            .field("uses_mldsa65", &self.certificate_resolver.is_some())
            .finish_non_exhaustive()
    }
}

impl RealityCertificateMaterial {
    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    /// Converts to the Rustls certificate and optional connection-local
    /// `ServerHello` proof resolver.
    #[must_use]
    pub fn into_rustls_parts(
        self,
    ) -> (
        CertifiedKey,
        Option<Arc<dyn ServerHelloCertificateResolver>>,
    ) {
        (
            CertifiedKey::new(
                vec![CertificateDer::from(self.certificate_der)],
                self.signing_key,
            ),
            self.certificate_resolver,
        )
    }

    /// Converts to a connection-local certificate paired with the template's
    /// already parsed signing key.
    #[must_use]
    pub fn into_certified_key(self) -> CertifiedKey {
        self.into_rustls_parts().0
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::thread;

    use super::*;

    const MLDSA65_CIRCL_PUBLIC: &[u8] =
        include_bytes!("../../weneed-reality-wire/tests/fixtures/mldsa65-circl-public.bin");
    const MLDSA65_CIRCL_SIGNATURE: &[u8] =
        include_bytes!("../../weneed-reality-wire/tests/fixtures/mldsa65-circl-signature.bin");
    const MLDSA65_CERTIFICATE_PUBLIC: &[u8] =
        include_bytes!("../../weneed-reality-wire/tests/fixtures/mldsa65-certificate-public.bin");
    const MLDSA65_CLIENT_HELLO: &[u8] =
        include_bytes!("../../weneed-reality-wire/tests/fixtures/mldsa65-clienthello.bin");
    const MLDSA65_SERVER_HELLO: &[u8] =
        include_bytes!("../../weneed-reality-wire/tests/fixtures/mldsa65-serverhello.bin");
    const FIXTURE_SEED: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    const FIXTURE_AUTH_KEY: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    #[test]
    fn generated_template_stays_compact() {
        let template = RealityCertificateTemplate::generate().unwrap();
        assert!(
            template.certificate_der.len() < 512,
            "ephemeral Reality certificate unexpectedly grew to {} bytes",
            template.certificate_der.len()
        );
    }

    #[test]
    fn rustcrypto_signing_matches_circl_reality_fixture() {
        let seed = Zeroizing::new(Seed::from(FIXTURE_SEED));
        let signing_key = ExpandedSigningKey::<MlDsa65>::from_seed(&seed);
        assert_eq!(
            signing_key.verifying_key().encode().as_slice(),
            MLDSA65_CIRCL_PUBLIC
        );
        let mut certificate_public = [0u8; ED25519_PUBLIC_KEY_LEN];
        certificate_public.copy_from_slice(MLDSA65_CERTIFICATE_PUBLIC);
        let signature = sign_mldsa65_transcript(
            &signing_key,
            &FIXTURE_AUTH_KEY,
            &certificate_public,
            MLDSA65_CLIENT_HELLO,
            MLDSA65_SERVER_HELLO,
        )
        .unwrap();
        assert_eq!(signature, MLDSA65_CIRCL_SIGNATURE);
    }

    #[test]
    fn generated_mldsa65_template_has_exact_first_extension() {
        let template = RealityCertificateTemplate::generate_with_mldsa65_seed(&FIXTURE_SEED)
            .expect("ML-DSA-65 template must generate");
        assert_eq!(template.mldsa65_verify_key(), Some(MLDSA65_CIRCL_PUBLIC));
        let (remaining, certificate) = parse_x509_certificate(&template.certificate_der).unwrap();
        assert_eq!(remaining, [] as [u8; 0]);
        let extension = certificate.extensions().first().unwrap();
        assert_eq!(extension.oid.as_bytes(), &[0]);
        assert!(!extension.critical);
        assert_eq!(extension.value.len(), ML_DSA_65_SIGNATURE_LEN);
        assert!(extension.value.iter().all(|byte| *byte == 0));
        let debug = format!("{template:?}");
        assert!(debug.contains("uses_mldsa65: true"));
        assert!(!debug.contains("128, 129"));
    }

    #[test]
    fn mldsa65_resolvers_are_concurrency_isolated() {
        let seed = Zeroizing::new(Seed::from(FIXTURE_SEED));
        let signing_key = Arc::new(ExpandedSigningKey::<MlDsa65>::from_seed(&seed));
        let signatures = (0u8..4)
            .map(|identity| {
                let signing_key = Arc::clone(&signing_key);
                thread::spawn(move || {
                    let mut auth_key = FIXTURE_AUTH_KEY;
                    auth_key[31] ^= identity;
                    let client_hello = [CLIENT_HELLO_HANDSHAKE_TYPE, 0, 0, 1, identity];
                    let server_hello = [SERVER_HELLO_HANDSHAKE_TYPE, 0, 0, 1, !identity];
                    let expected_certificate = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
                    let resolver = RealityMldsa65CertificateResolver {
                        expected_certificate: expected_certificate.clone(),
                        auth_key: Zeroizing::new(auth_key),
                        certificate_public_key: [identity; ED25519_PUBLIC_KEY_LEN],
                        signature_range: 0..ML_DSA_65_SIGNATURE_LEN,
                        signing_key,
                    };
                    resolver
                        .resolve_certificate(
                            &client_hello,
                            &server_hello,
                            &CertificateDer::from(expected_certificate),
                        )
                        .unwrap()
                        .as_ref()
                        .to_vec()
                })
            })
            .map(|worker| worker.join().unwrap())
            .collect::<HashSet<_>>();
        assert_eq!(signatures.len(), 4);
    }

    #[test]
    fn mldsa65_resolver_rejects_wrong_template_and_framing() {
        let seed = Zeroizing::new(Seed::from(FIXTURE_SEED));
        let resolver = RealityMldsa65CertificateResolver {
            expected_certificate: vec![0u8; ML_DSA_65_SIGNATURE_LEN],
            auth_key: Zeroizing::new(FIXTURE_AUTH_KEY),
            certificate_public_key: [0; ED25519_PUBLIC_KEY_LEN],
            signature_range: 0..ML_DSA_65_SIGNATURE_LEN,
            signing_key: Arc::new(ExpandedSigningKey::<MlDsa65>::from_seed(&seed)),
        };
        assert!(
            resolver
                .resolve_certificate(
                    MLDSA65_CLIENT_HELLO,
                    MLDSA65_SERVER_HELLO,
                    &CertificateDer::from(vec![1u8; ML_DSA_65_SIGNATURE_LEN]),
                )
                .is_err()
        );
        assert!(
            resolver
                .resolve_certificate(
                    &[CLIENT_HELLO_HANDSHAKE_TYPE, 0, 0, 2, 0],
                    MLDSA65_SERVER_HELLO,
                    &CertificateDer::from(vec![0u8; ML_DSA_65_SIGNATURE_LEN]),
                )
                .is_err()
        );
    }
}
