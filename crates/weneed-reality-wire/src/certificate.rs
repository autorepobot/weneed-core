// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use aws_lc_rs::hmac::{self, HMAC_SHA512};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa65, Signature as MldsaSignature, Verifier as _, VerifyingKey,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientHandshakeObserver, ClientHelloSessionIdProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use x509_parser::oid_registry::OID_SIG_ED25519;
use x509_parser::parse_x509_certificate;

use crate::auth_state::{AuthKeyStateError, SharedAuthKeyState};
use crate::handshake_state::{HandshakeStateError, RealityHandshakeState, RealityHelloTranscript};
use crate::session_id::{
    RealityAuthError, RealitySessionIdProvider, SystemUnixTime, UnixTimeSource,
};

/// Byte length of a raw FIPS 204 ML-DSA-65 verifying key.
pub const ML_DSA_65_VERIFY_KEY_LEN: usize = 1952;

/// A parsed ML-DSA-65 verifying key reusable across Reality connections.
#[derive(Clone)]
pub struct RealityMldsa65Verifier {
    key: Arc<VerifyingKey<MlDsa65>>,
}

impl fmt::Debug for RealityMldsa65Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityMldsa65Verifier")
            .field("key", &"[public key omitted]")
            .finish()
    }
}

impl RealityMldsa65Verifier {
    /// Parses a raw FIPS 204 ML-DSA-65 verifying key.
    ///
    /// # Errors
    ///
    /// Returns an error unless `encoded` is exactly 1952 bytes.
    pub fn from_bytes(encoded: &[u8]) -> Result<Self, RealityAuthError> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(encoded).map_err(|_| {
            RealityAuthError::InvalidMldsa65VerifyKeyLength {
                actual: encoded.len(),
            }
        })?;
        Ok(Self {
            key: Arc::new(VerifyingKey::decode(&encoded)),
        })
    }

    fn verify(&self, message: &[u8], encoded_signature: &[u8]) -> bool {
        let Ok(signature) = MldsaSignature::<MlDsa65>::try_from(encoded_signature) else {
            return false;
        };
        self.key.verify(message, &signature).is_ok()
    }
}

/// A one-connection pair of Reality `ClientHello` authentication and certificate verification.
///
/// Create a fresh value, client configuration, and [`rustls::ClientConnection`] together. The
/// pair is intentionally one-shot and rejects reuse across connections.
pub struct RealityClientAuth {
    session_id_provider: Arc<RealitySessionIdProvider>,
    certificate_verifier: Arc<RealityServerCertVerifier>,
    handshake_observer: Option<Arc<RealityHandshakeState>>,
    verification_outcome: Arc<VerificationOutcomeState>,
}

impl fmt::Debug for RealityClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityClientAuth")
            .field("session_id_provider", &self.session_id_provider)
            .field("certificate_verifier", &self.certificate_verifier)
            .field("uses_mldsa65", &self.handshake_observer.is_some())
            .field("verification_outcome", &self.verification_outcome())
            .finish_non_exhaustive()
    }
}

impl RealityClientAuth {
    /// Creates one Reality authentication pair backed by the operating system wall clock.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an invalid short ID or a raw-public-key fallback
    /// verifier. Reality requires an X.509 leaf certificate.
    pub fn new(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<Self, RealityAuthError> {
        Self::with_time_source(
            client_version,
            server_public_key,
            short_id,
            Arc::new(SystemUnixTime),
            fallback_verifier,
        )
    }

    /// Creates one Reality authentication pair with ML-DSA-65 certificate verification.
    ///
    /// The parsed ML-DSA key may be shared across connections.  Each call still
    /// creates fresh one-shot session authentication and hello-transcript state.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an invalid short ID or a raw-public-key fallback
    /// verifier. Reality requires an X.509 leaf certificate.
    pub fn new_with_mldsa65(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        mldsa65_verifier: Arc<RealityMldsa65Verifier>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<Self, RealityAuthError> {
        Self::with_time_source_and_optional_mldsa65(
            client_version,
            server_public_key,
            short_id,
            Arc::new(SystemUnixTime),
            Some(mldsa65_verifier),
            fallback_verifier,
        )
    }

    /// Creates one Reality authentication pair with an injectable time source.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an invalid short ID or a raw-public-key fallback
    /// verifier. Reality requires an X.509 leaf certificate.
    pub fn with_time_source(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        time_source: Arc<dyn UnixTimeSource>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<Self, RealityAuthError> {
        Self::with_time_source_and_optional_mldsa65(
            client_version,
            server_public_key,
            short_id,
            time_source,
            None,
            fallback_verifier,
        )
    }

    /// Creates one Reality authentication pair with an injectable time source
    /// and ML-DSA-65 certificate verification.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an invalid short ID or a raw-public-key fallback
    /// verifier. Reality requires an X.509 leaf certificate.
    pub fn with_time_source_and_mldsa65(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        time_source: Arc<dyn UnixTimeSource>,
        mldsa65_verifier: Arc<RealityMldsa65Verifier>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<Self, RealityAuthError> {
        Self::with_time_source_and_optional_mldsa65(
            client_version,
            server_public_key,
            short_id,
            time_source,
            Some(mldsa65_verifier),
            fallback_verifier,
        )
    }

    fn with_time_source_and_optional_mldsa65(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        time_source: Arc<dyn UnixTimeSource>,
        mldsa65_verifier: Option<Arc<RealityMldsa65Verifier>>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<Self, RealityAuthError> {
        if fallback_verifier.requires_raw_public_keys() {
            return Err(RealityAuthError::RawPublicKeyFallbackUnsupported);
        }

        let auth_state = Arc::new(SharedAuthKeyState::new());
        let verification_outcome = Arc::new(VerificationOutcomeState::new());
        let (handshake_observer, mldsa65) = match mldsa65_verifier {
            Some(verifier) => {
                let handshake_state = Arc::new(RealityHandshakeState::new());
                (
                    Some(Arc::clone(&handshake_state)),
                    Some(Mldsa65Verification {
                        verifier,
                        handshake_state,
                    }),
                )
            }
            None => (None, None),
        };
        let session_id_provider =
            Arc::new(RealitySessionIdProvider::with_time_source_and_auth_state(
                client_version,
                server_public_key,
                short_id,
                time_source,
                Arc::clone(&auth_state),
            )?);
        let certificate_verifier = Arc::new(RealityServerCertVerifier {
            auth_state,
            fallback_verifier,
            mldsa65,
            verification_outcome: Arc::clone(&verification_outcome),
        });
        Ok(Self {
            session_id_provider,
            certificate_verifier,
            handshake_observer,
            verification_outcome,
        })
    }

    /// Returns the session-ID provider half of this connection pair.
    #[must_use]
    pub fn session_id_provider(&self) -> Arc<dyn ClientHelloSessionIdProvider> {
        self.session_id_provider.clone()
    }

    /// Returns the certificate verifier half of this connection pair.
    #[must_use]
    pub fn certificate_verifier(&self) -> Arc<dyn ServerCertVerifier> {
        self.certificate_verifier.clone()
    }

    /// Returns the hello observer required by optional ML-DSA-65 verification.
    ///
    /// Callers must install this on the same [`rustls::ClientConfig`] as the
    /// session-ID provider and certificate verifier.  It is `None` for base
    /// Reality authentication, which therefore retains its previous allocation
    /// and handshake behavior.
    #[must_use]
    pub fn client_handshake_observer(&self) -> Option<Arc<dyn ClientHandshakeObserver>> {
        self.handshake_observer.as_ref().map(|observer| {
            let observer: Arc<dyn ClientHandshakeObserver> = observer.clone();
            observer
        })
    }

    /// Reports which certificate path succeeded for this connection.
    ///
    /// `Pending` also covers a verification attempt that failed. Callers should only interpret a
    /// non-pending value after the complete TLS handshake succeeds.
    #[must_use]
    pub fn verification_outcome(&self) -> RealityCertificateVerification {
        self.verification_outcome.load()
    }
}

/// The successful certificate-verification branch selected for one connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RealityCertificateVerification {
    /// No certificate path has successfully completed.
    Pending = 0,
    /// Xray's HMAC-authenticated temporary Reality certificate was accepted.
    RealityAuthenticated = 1,
    /// The ordinary target certificate was accepted by the configured `WebPKI` verifier.
    WebPkiFallback = 2,
}

struct VerificationOutcomeState {
    value: AtomicU8,
}

impl fmt::Debug for VerificationOutcomeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerificationOutcomeState")
            .field(&self.load())
            .finish()
    }
}

impl VerificationOutcomeState {
    const fn new() -> Self {
        Self {
            value: AtomicU8::new(RealityCertificateVerification::Pending as u8),
        }
    }

    fn load(&self) -> RealityCertificateVerification {
        match self.value.load(Ordering::Acquire) {
            value if value == RealityCertificateVerification::RealityAuthenticated as u8 => {
                RealityCertificateVerification::RealityAuthenticated
            }
            value if value == RealityCertificateVerification::WebPkiFallback as u8 => {
                RealityCertificateVerification::WebPkiFallback
            }
            _ => RealityCertificateVerification::Pending,
        }
    }

    fn record(&self, outcome: RealityCertificateVerification) -> Result<(), Error> {
        debug_assert_ne!(outcome, RealityCertificateVerification::Pending);
        self.value
            .compare_exchange(
                RealityCertificateVerification::Pending as u8,
                outcome as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|_| {
                Error::General(
                    "Reality certificate verification outcome was already recorded".to_owned(),
                )
            })
    }
}

/// Verifies either Xray's authenticated Reality leaf or an ordinary `WebPKI` certificate.
pub struct RealityServerCertVerifier {
    auth_state: Arc<SharedAuthKeyState>,
    fallback_verifier: Arc<dyn ServerCertVerifier>,
    mldsa65: Option<Mldsa65Verification>,
    verification_outcome: Arc<VerificationOutcomeState>,
}

struct Mldsa65Verification {
    verifier: Arc<RealityMldsa65Verifier>,
    handshake_state: Arc<RealityHandshakeState>,
}

impl fmt::Debug for RealityServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityServerCertVerifier")
            .field("auth_state", &self.auth_state)
            .field("fallback_verifier", &self.fallback_verifier)
            .field("uses_mldsa65", &self.mldsa65.is_some())
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for RealityServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let auth_key = self
            .auth_state
            .take()
            .map_err(auth_state_verification_error)?;
        if is_authenticated_reality_certificate(
            end_entity.as_ref(),
            auth_key.as_ref(),
            self.mldsa65.as_ref(),
        )? {
            self.verification_outcome
                .record(RealityCertificateVerification::RealityAuthenticated)?;
            return Ok(ServerCertVerified::assertion());
        }

        let verified = self.fallback_verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.verification_outcome
            .record(RealityCertificateVerification::WebPkiFallback)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.fallback_verifier
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.fallback_verifier
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.fallback_verifier.supported_verify_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.fallback_verifier.root_hint_subjects()
    }
}

fn is_authenticated_reality_certificate(
    certificate_der: &[u8],
    auth_key: &[u8],
    mldsa65: Option<&Mldsa65Verification>,
) -> Result<bool, Error> {
    let (remaining, certificate) = parse_x509_certificate(certificate_der)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if !remaining.is_empty() {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }

    let public_key = certificate.public_key();
    if public_key.algorithm.algorithm != OID_SIG_ED25519
        || public_key.algorithm.parameters.is_some()
    {
        return Ok(false);
    }

    let public_key = public_key.subject_public_key.data.as_ref();
    let signature = certificate.signature_value.data.as_ref();
    if public_key.len() != 32 || signature.len() != HMAC_SHA512.tag_len() {
        return Ok(false);
    }

    let key = hmac::Key::new(HMAC_SHA512, auth_key);
    if hmac::verify(&key, public_key, signature).is_err() {
        return Ok(false);
    }

    let Some(mldsa65) = mldsa65 else {
        return Ok(true);
    };
    let Some(extension) = certificate.extensions().first() else {
        return Ok(false);
    };
    let transcript = mldsa65
        .handshake_state
        .take()
        .map_err(handshake_state_verification_error)?;
    Ok(verify_mldsa65_transcript(
        &key,
        public_key,
        &transcript,
        extension.value,
        &mldsa65.verifier,
    ))
}

fn verify_mldsa65_transcript(
    hmac_key: &hmac::Key,
    certificate_public_key: &[u8],
    transcript: &RealityHelloTranscript,
    signature: &[u8],
    verifier: &RealityMldsa65Verifier,
) -> bool {
    let mut hmac = hmac::Context::with_key(hmac_key);
    hmac.update(certificate_public_key);
    hmac.update(&transcript.client_hello);
    hmac.update(&transcript.server_hello);
    verifier.verify(hmac.sign().as_ref(), signature)
}

fn auth_state_verification_error(error: AuthKeyStateError) -> Error {
    let reason = match error {
        AuthKeyStateError::Missing => "authentication key is not ready",
        AuthKeyStateError::Consumed => "authentication key was already consumed",
        AuthKeyStateError::AlreadyPublished => "authentication key was published twice",
        AuthKeyStateError::Poisoned => "authentication state is unavailable",
    };
    Error::General(format!("Reality certificate verification: {reason}"))
}

fn handshake_state_verification_error(error: HandshakeStateError) -> Error {
    Error::General(format!(
        "Reality ML-DSA-65 transcript verification: {error}"
    ))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use aws_lc_rs::agreement::{PrivateKey, X25519};
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
    use zeroize::Zeroizing;

    use super::*;
    use crate::auth_state::REALITY_AUTH_KEY_LEN;
    use crate::session_id::UnixTimeError;

    const REALITY_CERTIFICATE: &[u8] = include_bytes!("../tests/fixtures/reality-ed25519.der");
    const REALITY_PRIVATE_KEY: &[u8] =
        include_bytes!("../tests/fixtures/reality-ed25519-key.pkcs8.der");
    const ORDINARY_ROOT: &[u8] = include_bytes!("../tests/fixtures/ordinary-root.der");
    const ORDINARY_LEAF: &[u8] = include_bytes!("../tests/fixtures/ordinary-leaf.der");
    const ORDINARY_LARGE_LEAF: &[u8] = include_bytes!("../tests/fixtures/ordinary-large-leaf.der");
    const ORDINARY_PRIVATE_KEY: &[u8] =
        include_bytes!("../tests/fixtures/ordinary-leaf-key.pkcs8.der");
    const MLDSA65_CIRCL_PUBLIC: &[u8] =
        include_bytes!("../tests/fixtures/mldsa65-circl-public.bin");
    const MLDSA65_CIRCL_SIGNATURE: &[u8] =
        include_bytes!("../tests/fixtures/mldsa65-circl-signature.bin");
    const MLDSA65_REALITY_MESSAGE: &[u8] =
        include_bytes!("../tests/fixtures/mldsa65-reality-message.bin");
    const MLDSA65_CERTIFICATE_PUBLIC: &[u8] =
        include_bytes!("../tests/fixtures/mldsa65-certificate-public.bin");
    const MLDSA65_CLIENT_HELLO: &[u8] = include_bytes!("../tests/fixtures/mldsa65-clienthello.bin");
    const MLDSA65_SERVER_HELLO: &[u8] = include_bytes!("../tests/fixtures/mldsa65-serverhello.bin");
    const FIXTURE_AUTH_KEY: [u8; REALITY_AUTH_KEY_LEN] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const SERVER_PRIVATE_KEY: [u8; 32] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a,
        0x69, 0x78,
    ];

    #[derive(Debug)]
    struct FixedTime;

    impl UnixTimeSource for FixedTime {
        fn unix_seconds(&self) -> Result<u64, UnixTimeError> {
            Ok(1_751_234_567)
        }
    }

    fn fallback_verifier() -> Arc<dyn ServerCertVerifier> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ORDINARY_ROOT))
            .expect("fixture root must parse");
        WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .expect("fixture WebPKI verifier must build")
    }

    fn verifier_with_key(key: [u8; REALITY_AUTH_KEY_LEN]) -> RealityServerCertVerifier {
        let auth_state = Arc::new(SharedAuthKeyState::new());
        auth_state
            .publish(Zeroizing::new(key))
            .expect("fresh state must accept one key");
        RealityServerCertVerifier {
            auth_state,
            fallback_verifier: fallback_verifier(),
            mldsa65: None,
            verification_outcome: Arc::new(VerificationOutcomeState::new()),
        }
    }

    #[test]
    fn rustcrypto_verifies_circl_reality_transcript_fixture() {
        let verifier = RealityMldsa65Verifier::from_bytes(MLDSA65_CIRCL_PUBLIC)
            .expect("CIRCL fixture public key must parse");
        assert!(verifier.verify(MLDSA65_REALITY_MESSAGE, MLDSA65_CIRCL_SIGNATURE));

        let transcript = RealityHelloTranscript {
            client_hello: MLDSA65_CLIENT_HELLO.to_vec(),
            server_hello: MLDSA65_SERVER_HELLO.to_vec(),
        };
        let key = hmac::Key::new(HMAC_SHA512, &FIXTURE_AUTH_KEY);
        assert!(verify_mldsa65_transcript(
            &key,
            MLDSA65_CERTIFICATE_PUBLIC,
            &transcript,
            MLDSA65_CIRCL_SIGNATURE,
            &verifier,
        ));
    }

    #[test]
    fn mldsa65_fixture_rejects_every_changed_input_class() {
        let verifier = RealityMldsa65Verifier::from_bytes(MLDSA65_CIRCL_PUBLIC).unwrap();

        let mut changed_message = MLDSA65_REALITY_MESSAGE.to_vec();
        changed_message[0] ^= 0x01;
        assert!(!verifier.verify(&changed_message, MLDSA65_CIRCL_SIGNATURE));

        let mut changed_signature = MLDSA65_CIRCL_SIGNATURE.to_vec();
        let middle = changed_signature.len() / 2;
        changed_signature[middle] ^= 0x01;
        assert!(!verifier.verify(MLDSA65_REALITY_MESSAGE, &changed_signature));

        let mut changed_public = MLDSA65_CIRCL_PUBLIC.to_vec();
        changed_public[0] ^= 0x01;
        let wrong_verifier = RealityMldsa65Verifier::from_bytes(&changed_public).unwrap();
        assert!(!wrong_verifier.verify(MLDSA65_REALITY_MESSAGE, MLDSA65_CIRCL_SIGNATURE));

        let mut changed_client_hello = MLDSA65_CLIENT_HELLO.to_vec();
        *changed_client_hello.last_mut().unwrap() ^= 0x01;
        let transcript = RealityHelloTranscript {
            client_hello: changed_client_hello,
            server_hello: MLDSA65_SERVER_HELLO.to_vec(),
        };
        let key = hmac::Key::new(HMAC_SHA512, &FIXTURE_AUTH_KEY);
        assert!(!verify_mldsa65_transcript(
            &key,
            MLDSA65_CERTIFICATE_PUBLIC,
            &transcript,
            MLDSA65_CIRCL_SIGNATURE,
            &verifier,
        ));
    }

    #[test]
    fn mldsa65_verifier_rejects_wrong_key_length() {
        let error = RealityMldsa65Verifier::from_bytes(
            &MLDSA65_CIRCL_PUBLIC[..ML_DSA_65_VERIFY_KEY_LEN - 1],
        )
        .expect_err("a truncated ML-DSA-65 public key must fail");
        assert!(matches!(
            error,
            RealityAuthError::InvalidMldsa65VerifyKeyLength { actual }
                if actual == ML_DSA_65_VERIFY_KEY_LEN - 1
        ));
    }

    fn server_name() -> ServerName<'static> {
        ServerName::try_from("www.microsoft.com")
            .expect("fixture server name must be valid")
            .to_owned()
    }

    fn fixture_time() -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_hours(500_000))
    }

    fn verify_leaf(
        verifier: &dyn ServerCertVerifier,
        certificate: &'static [u8],
    ) -> Result<ServerCertVerified, Error> {
        verifier.verify_server_cert(
            &CertificateDer::from(certificate),
            &[],
            &server_name(),
            &[],
            fixture_time(),
        )
    }

    fn server_config(certificate: &'static [u8], private_key: &'static [u8]) -> Arc<ServerConfig> {
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key.to_vec()));
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 must be available")
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(certificate)], private_key)
            .expect("fixture certificate and key must match"),
        )
    }

    fn reality_server_config() -> Arc<ServerConfig> {
        server_config(REALITY_CERTIFICATE, REALITY_PRIVATE_KEY)
    }

    fn drive_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        for _ in 0..16 {
            let mut progressed = false;
            if client.wants_write() {
                let mut wire = Vec::new();
                client
                    .write_tls(&mut wire)
                    .expect("client TLS write must succeed");
                progressed |= !wire.is_empty();
                server
                    .read_tls(&mut Cursor::new(wire))
                    .expect("server TLS read must succeed");
                server
                    .process_new_packets()
                    .expect("server handshake processing must succeed");
            }
            if server.wants_write() {
                let mut wire = Vec::new();
                server
                    .write_tls(&mut wire)
                    .expect("server TLS write must succeed");
                progressed |= !wire.is_empty();
                client
                    .read_tls(&mut Cursor::new(wire))
                    .expect("client TLS read must succeed");
                client
                    .process_new_packets()
                    .expect("client handshake processing must succeed");
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return;
            }
            assert!(progressed, "TLS handshake stopped making progress");
        }
        panic!("TLS handshake exceeded the bounded test loop");
    }

    #[test]
    fn accepts_authenticated_reality_certificate() {
        let verifier = verifier_with_key(FIXTURE_AUTH_KEY);
        verify_leaf(&verifier, REALITY_CERTIFICATE)
            .expect("matching Reality HMAC must authenticate the leaf");
        assert_eq!(
            verifier.verification_outcome.load(),
            RealityCertificateVerification::RealityAuthenticated
        );
    }

    #[test]
    fn every_truncated_reality_certificate_fails_as_bad_encoding() {
        for length in 0..REALITY_CERTIFICATE.len() {
            let error = is_authenticated_reality_certificate(
                &REALITY_CERTIFICATE[..length],
                &FIXTURE_AUTH_KEY,
                None,
            )
            .expect_err("every proper prefix must be incomplete DER");
            assert_eq!(
                error,
                Error::InvalidCertificate(CertificateError::BadEncoding),
                "accepted a truncated certificate of {length} bytes"
            );
        }
    }

    #[test]
    fn every_reality_hmac_byte_is_authenticated() {
        let (_, certificate) = parse_x509_certificate(REALITY_CERTIFICATE).unwrap();
        let signature = certificate.signature_value.data.as_ref();
        assert_eq!(signature.len(), HMAC_SHA512.tag_len());
        assert!(REALITY_CERTIFICATE.ends_with(signature));
        let signature_start = REALITY_CERTIFICATE.len() - signature.len();

        for offset in signature_start..REALITY_CERTIFICATE.len() {
            let mut mutated = REALITY_CERTIFICATE.to_vec();
            mutated[offset] ^= 0x01;
            assert!(
                !is_authenticated_reality_certificate(&mutated, &FIXTURE_AUTH_KEY, None).unwrap(),
                "accepted an HMAC mutation at certificate offset {offset}"
            );
        }
    }

    #[test]
    fn reality_leaf_still_requires_tls13_certificate_verify() {
        let verifier = verifier_with_key(FIXTURE_AUTH_KEY);
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 must be available")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
        );
        let mut client = ClientConnection::new(client_config, server_name())
            .expect("Reality fixture client must initialize");
        let mut server = ServerConnection::new(reality_server_config())
            .expect("Reality fixture server must initialize");

        drive_handshake(&mut client, &mut server);
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
    }

    #[test]
    fn wrong_reality_hmac_does_not_bypass_webpki() {
        let verifier = verifier_with_key([0x55; REALITY_AUTH_KEY_LEN]);
        assert!(verify_leaf(&verifier, REALITY_CERTIFICATE).is_err());
        assert_eq!(
            verifier.verification_outcome.load(),
            RealityCertificateVerification::Pending
        );
    }

    #[test]
    fn ordinary_certificate_uses_webpki_fallback() {
        let verifier = verifier_with_key(FIXTURE_AUTH_KEY);
        verify_leaf(&verifier, ORDINARY_LEAF)
            .expect("trusted ordinary certificate must pass the WebPKI fallback");
        assert_eq!(
            verifier.verification_outcome.load(),
            RealityCertificateVerification::WebPkiFallback
        );
    }

    #[test]
    fn target_certificate_larger_than_8192_bytes_completes_webpki_fallback() {
        assert!(ORDINARY_LARGE_LEAF.len() > 8192);
        let verifier = verifier_with_key(FIXTURE_AUTH_KEY);
        let outcome = verifier.verification_outcome.clone();
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 must be available")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
        );
        let mut client = ClientConnection::new(client_config, server_name())
            .expect("large-certificate client must initialize");
        let mut server =
            ServerConnection::new(server_config(ORDINARY_LARGE_LEAF, ORDINARY_PRIVATE_KEY))
                .expect("large-certificate server must initialize");

        drive_handshake(&mut client, &mut server);
        assert_eq!(
            outcome.load(),
            RealityCertificateVerification::WebPkiFallback
        );
    }

    #[test]
    fn malformed_certificate_fails_as_bad_encoding() {
        let verifier = verifier_with_key(FIXTURE_AUTH_KEY);
        let malformed = CertificateDer::from(&b"not a certificate"[..]);
        let error = verifier
            .verify_server_cert(&malformed, &[], &server_name(), &[], fixture_time())
            .expect_err("malformed DER must fail");
        assert_eq!(
            error,
            Error::InvalidCertificate(CertificateError::BadEncoding)
        );
    }

    #[test]
    fn certificate_authentication_state_is_one_shot() {
        let verifier = verifier_with_key(FIXTURE_AUTH_KEY);
        verify_leaf(&verifier, REALITY_CERTIFICATE).expect("first verification must succeed");
        let error = verify_leaf(&verifier, REALITY_CERTIFICATE)
            .expect_err("a second verification must not reuse the key");
        assert!(matches!(
            error,
            Error::General(message) if message.contains("already consumed")
        ));
    }

    #[test]
    fn missing_authentication_state_fails_closed() {
        let verifier = RealityServerCertVerifier {
            auth_state: Arc::new(SharedAuthKeyState::new()),
            fallback_verifier: fallback_verifier(),
            mldsa65: None,
            verification_outcome: Arc::new(VerificationOutcomeState::new()),
        };
        let error = verify_leaf(&verifier, ORDINARY_LEAF)
            .expect_err("certificate verification before ClientHello must fail");
        assert!(matches!(
            error,
            Error::General(message) if message.contains("not ready")
        ));
    }

    #[test]
    fn reusing_connection_auth_rejects_second_client() {
        let server_private = PrivateKey::from_private_key(&X25519, &SERVER_PRIVATE_KEY)
            .expect("fixture X25519 key must be valid");
        let server_public: [u8; 32] = server_private
            .compute_public_key()
            .expect("fixture public key must derive")
            .as_ref()
            .try_into()
            .expect("X25519 public key must be 32 bytes");
        let auth = RealityClientAuth::with_time_source(
            [26, 6, 27],
            server_public,
            &[0x10, 0x20, 0x30, 0x40],
            Arc::new(FixedTime),
            fallback_verifier(),
        )
        .expect("connection auth must build");
        assert_eq!(
            auth.verification_outcome(),
            RealityCertificateVerification::Pending
        );
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be available")
        .dangerous()
        .with_custom_certificate_verifier(auth.certificate_verifier())
        .with_no_client_auth()
        .with_client_hello_session_id_provider(auth.session_id_provider());
        let config = Arc::new(config);

        ClientConnection::new(Arc::clone(&config), server_name())
            .expect("first client must initialize the auth state");
        let error = ClientConnection::new(config, server_name())
            .expect_err("second client must not share a connection auth pair");
        assert!(matches!(
            error,
            Error::General(message) if message.contains("already initialized")
        ));
    }
}
