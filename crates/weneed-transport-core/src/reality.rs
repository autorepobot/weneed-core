// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow aliases for the audited Reality Stage D runtime.
//!
//! R4 deliberately does not wrap or duplicate the handshake. These aliases
//! make the physical-connection ownership boundary explicit to later adapters.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use weneed_reality_wire::{
    RealityAuthError, RealityCertificateVerification, RealityClientAuth, RealityMldsa65Verifier,
    UnixTimeSource,
};
use rustls::client::ClientHelloProfile;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, ClientConnection};

pub use weneed_reality_server_runtime::{
    AcceptedConnection as AcceptedRealityConnection,
    AuthenticatedSession as AuthenticatedRealitySession, FallbackSession as FallbackRealitySession,
    RealityServerRuntime as RealityRuntime,
};

const REALITY_SHORT_ID_MAX_BYTES: usize = 8;

/// Immutable inputs that mint fresh Reality authentication for physical TLS connections.
///
/// The provider, fallback verifier, parsed ML-DSA key, and `ClientHello` profile may be shared.
/// Connection authentication, the certificate-verification outcome, the Rustls configuration,
/// and the Rustls connection are rebuilt for every [`Self::lease`] call.
pub struct RealityClientConnectionFactory {
    client_version: [u8; 3],
    server_public_key: [u8; 32],
    short_id: Box<[u8]>,
    crypto_provider: Arc<CryptoProvider>,
    fallback_verifier: Arc<dyn ServerCertVerifier>,
    mldsa65_verifier: Option<Arc<RealityMldsa65Verifier>>,
    client_hello_profile: Option<ClientHelloProfile>,
    disable_pq_key_exchange: bool,
    alpn_protocols: Option<Arc<[Vec<u8>]>>,
    time_source: Option<Arc<dyn UnixTimeSource>>,
    time_provider: Option<Arc<dyn TimeProvider>>,
    key_log: Option<Arc<dyn rustls::KeyLog>>,
    enable_secret_extraction: bool,
}

impl fmt::Debug for RealityClientConnectionFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityClientConnectionFactory")
            .field("client_version", &self.client_version)
            .field("short_id_len", &self.short_id.len())
            .field("uses_mldsa65", &self.mldsa65_verifier.is_some())
            .field("client_hello_profile", &self.client_hello_profile)
            .field("disable_pq_key_exchange", &self.disable_pq_key_exchange)
            .field("alpn_protocols", &self.alpn_protocols)
            .finish_non_exhaustive()
    }
}

impl RealityClientConnectionFactory {
    /// Creates a base Reality physical-connection factory.
    ///
    /// `crypto_provider` must be the provider used to construct the fallback verifier. The
    /// factory deliberately owns the provider so later callers cannot accidentally select a
    /// different provider for an individual physical connection.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when the short ID is longer than eight bytes or the
    /// fallback verifier requires raw public keys, which Reality cannot authenticate.
    pub fn new(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
        client_hello_profile: Option<ClientHelloProfile>,
    ) -> Result<Self, RealityAuthError> {
        Self::build(
            client_version,
            server_public_key,
            short_id,
            crypto_provider,
            fallback_verifier,
            None,
            client_hello_profile,
        )
    }

    /// Creates a Reality factory that also verifies ML-DSA-65 handshake signatures.
    ///
    /// The parsed verifier is safe to share, but every lease still receives fresh transcript
    /// observation and authentication state.
    ///
    /// # Errors
    ///
    /// Returns the same configuration errors as [`Self::new`].
    pub fn new_with_mldsa65(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
        mldsa65_verifier: Arc<RealityMldsa65Verifier>,
        client_hello_profile: Option<ClientHelloProfile>,
    ) -> Result<Self, RealityAuthError> {
        Self::build(
            client_version,
            server_public_key,
            short_id,
            crypto_provider,
            fallback_verifier,
            Some(mldsa65_verifier),
            client_hello_profile,
        )
    }

    fn build(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
        mldsa65_verifier: Option<Arc<RealityMldsa65Verifier>>,
        client_hello_profile: Option<ClientHelloProfile>,
    ) -> Result<Self, RealityAuthError> {
        if short_id.len() > REALITY_SHORT_ID_MAX_BYTES {
            return Err(RealityAuthError::ShortIdTooLong {
                actual: short_id.len(),
            });
        }
        if fallback_verifier.requires_raw_public_keys() {
            return Err(RealityAuthError::RawPublicKeyFallbackUnsupported);
        }

        Ok(Self {
            client_version,
            server_public_key,
            short_id: short_id.into(),
            crypto_provider,
            fallback_verifier,
            mldsa65_verifier,
            client_hello_profile,
            disable_pq_key_exchange: false,
            alpn_protocols: None,
            time_source: None,
            time_provider: None,
            key_log: None,
            enable_secret_extraction: false,
        })
    }

    /// Configures a custom Unix time source (e.g. NTP-adjusted clock) for Reality client auth.
    #[must_use]
    pub fn with_time_source(mut self, time_source: Arc<dyn UnixTimeSource>) -> Self {
        self.time_source = Some(time_source);
        self
    }

    /// Configures a custom rustls `TimeProvider` for fallback certificate verification.
    #[must_use]
    pub fn with_time_provider(mut self, time_provider: Arc<dyn TimeProvider>) -> Self {
        self.time_provider = Some(time_provider);
        self
    }

    /// Configures whether post-quantum key-exchange groups are disabled for connections from
    /// this factory.
    #[must_use]
    pub const fn with_disable_pq_key_exchange(mut self, disable: bool) -> Self {
        self.disable_pq_key_exchange = disable;
        self
    }

    /// Overrides the profile's ALPN with the physical transport's actual offer.
    ///
    /// An empty list omits ALPN. The immutable, non-secret list is shared by
    /// leases; each lease still owns fresh authentication and TLS state.
    #[must_use]
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = Some(protocols.into());
        self
    }

    /// Configures an SSLKEYLOGFILE sink for TLS sessions created from this factory.
    #[must_use]
    pub fn with_key_log(mut self, key_log: Option<Arc<dyn rustls::KeyLog>>) -> Self {
        self.key_log = key_log;
        self
    }

    /// Enables Rustls traffic-secret extraction for kernel TLS offload when supported.
    #[must_use]
    pub const fn with_secret_extraction(mut self, enable: bool) -> Self {
        self.enable_secret_extraction = enable;
        self
    }

    /// Mints authentication state for exactly one future physical TLS connection.
    ///
    /// A failed TCP dial or abandoned parent must drop this lease. A later physical dial must
    /// request another lease rather than retaining a Rustls configuration from this one.
    ///
    /// # Errors
    ///
    /// Returns an authentication-construction error if the frozen factory inputs can no longer
    /// create the one-shot Reality pair.
    pub fn lease(&self) -> Result<RealityClientConnectionLease, RealityAuthError> {
        let auth = match (&self.mldsa65_verifier, &self.time_source) {
            (Some(verifier), Some(ts)) => RealityClientAuth::with_time_source_and_mldsa65(
                self.client_version,
                self.server_public_key,
                &self.short_id,
                Arc::clone(ts),
                Arc::clone(verifier),
                Arc::clone(&self.fallback_verifier),
            )?,
            (Some(verifier), None) => RealityClientAuth::new_with_mldsa65(
                self.client_version,
                self.server_public_key,
                &self.short_id,
                Arc::clone(verifier),
                Arc::clone(&self.fallback_verifier),
            )?,
            (None, Some(ts)) => RealityClientAuth::with_time_source(
                self.client_version,
                self.server_public_key,
                &self.short_id,
                Arc::clone(ts),
                Arc::clone(&self.fallback_verifier),
            )?,
            (None, None) => RealityClientAuth::new(
                self.client_version,
                self.server_public_key,
                &self.short_id,
                Arc::clone(&self.fallback_verifier),
            )?,
        };

        Ok(RealityClientConnectionLease {
            auth,
            crypto_provider: Arc::clone(&self.crypto_provider),
            client_hello_profile: self.client_hello_profile,
            disable_pq_key_exchange: self.disable_pq_key_exchange,
            alpn_protocols: self.alpn_protocols.clone(),
            time_provider: self.time_provider.clone(),
            key_log: self.key_log.clone(),
            enable_secret_extraction: self.enable_secret_extraction,
        })
    }
}

/// One-shot Reality authentication reserved for a single physical TLS connection.
///
/// The type is intentionally neither `Clone` nor `Copy`, and connection construction consumes
/// it. This prevents a logical session, HTTP parent, or retry loop from reusing one Reality
/// authentication pair.
///
/// ```compile_fail
/// use weneed_transport_core::RealityClientConnectionLease;
///
/// fn cannot_reuse(lease: RealityClientConnectionLease) {
///     drop(lease);
///     drop(lease);
/// }
/// ```
pub struct RealityClientConnectionLease {
    auth: RealityClientAuth,
    crypto_provider: Arc<CryptoProvider>,
    client_hello_profile: Option<ClientHelloProfile>,
    disable_pq_key_exchange: bool,
    alpn_protocols: Option<Arc<[Vec<u8>]>>,
    time_provider: Option<Arc<dyn TimeProvider>>,
    key_log: Option<Arc<dyn rustls::KeyLog>>,
    enable_secret_extraction: bool,
}

impl fmt::Debug for RealityClientConnectionLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityClientConnectionLease")
            .field(
                "uses_mldsa65",
                &self.auth.client_handshake_observer().is_some(),
            )
            .field("client_hello_profile", &self.client_hello_profile)
            .field("disable_pq_key_exchange", &self.disable_pq_key_exchange)
            .field("alpn_protocols", &self.alpn_protocols)
            .finish_non_exhaustive()
    }
}

impl RealityClientConnectionLease {
    /// Consumes this lease and creates one TLS client connection.
    ///
    /// TLS 1.2 remains offered because frozen profiles require the complete version
    /// surface it was measured with. Reality adapters must still require a negotiated TLS 1.3
    /// connection before treating certificate verification as authenticated.
    ///
    /// # Errors
    ///
    /// Returns a Rustls configuration or connection-construction error.
    pub fn into_connection(
        self,
        server_name: ServerName<'static>,
    ) -> Result<PhysicalRealityClientConnection, RealityClientConnectionError> {
        let observer = self.auth.client_handshake_observer();
        let crypto_provider = if self.client_hello_profile.is_none() && self.disable_pq_key_exchange {
            let mut filtered = (*self.crypto_provider).clone();
            filtered.kx_groups.retain(|group| {
                !matches!(
                    group.name(),
                    rustls::NamedGroup::X25519MLKEM768
                        | rustls::NamedGroup::secp256r1MLKEM768
                        | rustls::NamedGroup::secp384r1MLKEM1024
                        | rustls::NamedGroup::MLKEM512
                        | rustls::NamedGroup::MLKEM768
                        | rustls::NamedGroup::MLKEM1024
                )
            });
            Arc::new(filtered)
        } else {
            self.crypto_provider
        };
        let builder = match self.time_provider {
            Some(tp) => ClientConfig::builder_with_details(crypto_provider, tp),
            None => ClientConfig::builder_with_provider(crypto_provider),
        };
        let config = builder
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .dangerous()
            .with_custom_certificate_verifier(self.auth.certificate_verifier())
            .with_no_client_auth();
        let mut config = match self.client_hello_profile {
            Some(profile) => config.with_client_hello_profile(profile),
            None => config,
        };
        config.disable_pq_key_exchange = self.disable_pq_key_exchange;
        if let Some(protocols) = self.alpn_protocols {
            config.alpn_protocols = protocols.to_vec();
        }
        if let Some(key_log) = self.key_log {
            config.key_log = key_log;
        }
        config.enable_secret_extraction = self.enable_secret_extraction;
        let config = config.with_client_hello_session_id_provider(self.auth.session_id_provider());
        let config = match observer {
            Some(observer) => config.with_client_handshake_observer(observer),
            None => config,
        };
        let connection = ClientConnection::new(Arc::new(config), server_name)?;

        Ok(PhysicalRealityClientConnection {
            connection,
            auth: self.auth,
        })
    }
}

/// A Rustls client connection coupled to its one-shot Reality verification state.
///
/// The underlying [`ClientConfig`] is not exposed, so another `ClientConnection` cannot be
/// created from the same authentication state. Adapters drive TLS through the borrowed accessors
/// and retain this wrapper until they have interpreted the completed verification outcome.
pub struct PhysicalRealityClientConnection {
    connection: ClientConnection,
    auth: RealityClientAuth,
}

impl fmt::Debug for PhysicalRealityClientConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhysicalRealityClientConnection")
            .field("is_handshaking", &self.connection.is_handshaking())
            .field("verification_outcome", &self.auth.verification_outcome())
            .finish_non_exhaustive()
    }
}

impl PhysicalRealityClientConnection {
    /// Borrows the Rustls state for inspection.
    #[must_use]
    pub const fn connection(&self) -> &ClientConnection {
        &self.connection
    }

    /// Mutably borrows the Rustls state so an adapter can drive one physical socket.
    pub const fn connection_mut(&mut self) -> &mut ClientConnection {
        &mut self.connection
    }

    /// Consumes this wrapper and returns the underlying Rustls [`ClientConnection`].
    #[must_use]
    pub fn into_inner(self) -> ClientConnection {
        self.connection
    }

    /// Reports the certificate path selected for this physical connection.
    ///
    /// Callers must only interpret this after the TLS handshake has completed successfully and
    /// must separately require negotiated TLS 1.3 for Reality authentication.
    #[must_use]
    pub fn verification_outcome(&self) -> RealityCertificateVerification {
        self.auth.verification_outcome()
    }
}

/// Failure to create the Rustls half of a physical Reality connection.
#[derive(Debug)]
pub enum RealityClientConnectionError {
    /// Rustls rejected the selected provider, version/profile combination, or server name.
    Tls(rustls::Error),
}

impl fmt::Display for RealityClientConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(f, "failed to create Reality TLS connection: {error}"),
        }
    }
}

impl Error for RealityClientConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
        }
    }
}

impl From<rustls::Error> for RealityClientConnectionError {
    fn from(value: rustls::Error) -> Self {
        Self::Tls(value)
    }
}

#[cfg(test)]
mod tests {
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;

    use super::*;

    const TEST_PUBLIC_KEY: [u8; 32] = [
        0xed, 0x79, 0xf2, 0xc6, 0xbb, 0x9e, 0xf5, 0xc0, 0x43, 0x67, 0x34, 0x32, 0x34, 0xe1, 0x54,
        0x84, 0xc5, 0x55, 0x45, 0x54, 0xdb, 0x39, 0x78, 0x0d, 0x50, 0xa6, 0xa6, 0xbc, 0x6b, 0x82,
        0xfa, 0x36,
    ];

    fn fallback_verifier(provider: &Arc<CryptoProvider>) -> Arc<dyn ServerCertVerifier> {
        let roots = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .cloned()
            .collect::<RootCertStore>();
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
            .build()
            .expect("public roots and AWS-LC provider must build a fallback verifier")
    }

    fn factory() -> RealityClientConnectionFactory {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        RealityClientConnectionFactory::new(
            [26, 6, 27],
            TEST_PUBLIC_KEY,
            &[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80],
            Arc::clone(&provider),
            fallback_verifier(&provider),
            Some(ClientHelloProfile::Chrome133),
        )
        .expect("test Reality factory must build")
    }

    fn server_name() -> ServerName<'static> {
        ServerName::try_from("www.cloudflare.com")
            .expect("fixture server name must be valid")
            .to_owned()
    }

    fn first_flight(connection: &mut PhysicalRealityClientConnection) -> Vec<u8> {
        let mut encoded = Vec::new();
        connection
            .connection_mut()
            .write_tls(&mut encoded)
            .expect("fresh Reality ClientHello must encode");
        assert_ne!(encoded, [] as [u8; 0]);
        encoded
    }

    fn golang_factory(mldsa65: bool, public_key: [u8; 32]) -> RealityClientConnectionFactory {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::golang_1_26_8_provider().unwrap());
        let fallback = fallback_verifier(&provider);
        let profile = Some(ClientHelloProfile::Golang1_26_8);
        if mldsa65 {
            RealityClientConnectionFactory::new_with_mldsa65(
                [26, 6, 27],
                public_key,
                &[0x10, 0x20, 0x30, 0x40],
                provider,
                fallback,
                Arc::new(
                    RealityMldsa65Verifier::from_bytes(include_bytes!(
                        "../../weneed-reality-wire/tests/fixtures/mldsa65-circl-public.bin"
                    ))
                    .unwrap(),
                ),
                profile,
            )
            .unwrap()
        } else {
            RealityClientConnectionFactory::new(
                [26, 6, 27],
                public_key,
                &[0x10, 0x20, 0x30, 0x40],
                provider,
                fallback,
                profile,
            )
            .unwrap()
        }
    }

    #[test]
    fn golang_factories_offer_the_physical_transport_alpn_in_memory() {
        for mldsa65 in [false, true] {
            for protocols in [
                vec![],
                vec![b"http/1.1".to_vec()],
                vec![b"h2".to_vec()],
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            ] {
                let factory =
                    golang_factory(mldsa65, TEST_PUBLIC_KEY).with_alpn_protocols(protocols.clone());
                let mut connection = factory
                    .lease()
                    .unwrap()
                    .into_connection(server_name())
                    .unwrap();
                let wire = first_flight(&mut connection);
                let mut acceptor = rustls::server::Acceptor::default();
                acceptor.read_tls(&mut wire.as_slice()).unwrap();
                let accepted = acceptor.accept().unwrap().unwrap();
                let offered = accepted
                    .client_hello()
                    .alpn()
                    .map_or_else(Vec::new, |protocols| {
                        protocols.map(<[u8]>::to_vec).collect::<Vec<_>>()
                    });
                assert_eq!(offered, protocols);
                assert_eq!(
                    connection.verification_outcome(),
                    RealityCertificateVerification::Pending
                );
            }
        }
    }

    #[test]
    fn golang_leases_keep_fresh_authenticated_session_ids_and_reject_invalid_x25519() {
        // First record + handshake header + legacy_version + random.
        const SESSION_ID_LENGTH_OFFSET: usize = 5 + 4 + 2 + 32;
        let factory = golang_factory(false, TEST_PUBLIC_KEY);
        let mut first = factory
            .lease()
            .unwrap()
            .into_connection(server_name())
            .unwrap();
        let mut second = factory
            .lease()
            .unwrap()
            .into_connection(server_name())
            .unwrap();
        let first = first_flight(&mut first);
        let second = first_flight(&mut second);
        let start = SESSION_ID_LENGTH_OFFSET + 1;
        assert_eq!(first[SESSION_ID_LENGTH_OFFSET], 32);
        assert_eq!(second[SESSION_ID_LENGTH_OFFSET], 32);
        assert_ne!(&first[start..start + 32], &[0; 32]);
        assert_ne!(&first[start..start + 32], &second[start..start + 32]);

        let error = golang_factory(false, [0; 32])
            .lease()
            .unwrap()
            .into_connection(server_name())
            .unwrap_err();
        assert!(matches!(
            error,
            RealityClientConnectionError::Tls(rustls::Error::General(message))
                if message.contains("Reality X25519 agreement failed")
        ));
    }

    #[test]
    fn factory_mints_fresh_auth_for_every_physical_connection() {
        let factory = factory();
        let mut first = factory
            .lease()
            .expect("first lease must build")
            .into_connection(server_name())
            .expect("first connection must build");
        let mut second = factory
            .lease()
            .expect("second lease must build")
            .into_connection(server_name())
            .expect("second connection must build");

        let first_encoded = first_flight(&mut first);
        let second_encoded = first_flight(&mut second);

        assert_ne!(first_encoded, second_encoded);
        assert_eq!(
            first.verification_outcome(),
            RealityCertificateVerification::Pending
        );
        assert_eq!(
            second.verification_outcome(),
            RealityCertificateVerification::Pending
        );
    }

    #[test]
    fn mldsa_factory_installs_fresh_handshake_observers() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = Arc::new(
            RealityMldsa65Verifier::from_bytes(include_bytes!(
                "../../weneed-reality-wire/tests/fixtures/mldsa65-circl-public.bin"
            ))
            .expect("frozen ML-DSA-65 fixture must parse"),
        );
        let factory = RealityClientConnectionFactory::new_with_mldsa65(
            [26, 6, 27],
            TEST_PUBLIC_KEY,
            &[0x10, 0x20, 0x30, 0x40],
            Arc::clone(&provider),
            fallback_verifier(&provider),
            verifier,
            Some(ClientHelloProfile::Chrome133),
        )
        .expect("ML-DSA Reality factory must build");

        let mut first = factory
            .lease()
            .expect("first ML-DSA lease must build")
            .into_connection(server_name())
            .expect("first ML-DSA connection must build");
        let mut second = factory
            .lease()
            .expect("second ML-DSA lease must build")
            .into_connection(server_name())
            .expect("second ML-DSA connection must build");

        assert_ne!(first_flight(&mut first), first_flight(&mut second));
    }

    #[test]
    fn factory_rejects_an_oversized_short_id_before_leasing() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let error = RealityClientConnectionFactory::new(
            [26, 6, 27],
            TEST_PUBLIC_KEY,
            &[0u8; REALITY_SHORT_ID_MAX_BYTES + 1],
            Arc::clone(&provider),
            fallback_verifier(&provider),
            Some(ClientHelloProfile::Chrome133),
        )
        .expect_err("oversized short ID must fail at factory construction");

        assert_eq!(
            error,
            RealityAuthError::ShortIdTooLong {
                actual: REALITY_SHORT_ID_MAX_BYTES + 1
            }
        );
    }
}
