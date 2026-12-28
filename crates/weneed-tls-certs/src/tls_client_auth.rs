// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Immutable client certificate trust compiled during listener preparation.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use weneed_config_adapter::{TlsClientAuthPlan, TlsClientTrust, TlsMaterial};
use x509_parser::parse_x509_certificate;

use crate::RawTlsConfigError;
use crate::raw_tls_config::read_ca_certificates;

const MAX_CA_CERTIFICATES: usize = 128;
const MAX_DIRECTORY_ENTRIES: usize = 1024;
const MAX_PEER_CHAIN: usize = 16;

static NEXT_CLIENT_AUTH_SCOPE_ID: AtomicU64 = AtomicU64::new(1);

/// Conservative mTLS principal identity: leaf certificate DER SHA-256 + trust scope ID.
///
/// Only populated when `clientAuth.enabled: true && clientAuth.verify: true` and the peer
/// presented a verified client certificate (`verify: false` and `required: false` without cert
/// produce `None`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ClientPrincipalIdentity {
    pub leaf_sha256: [u8; 32],
    pub scope_id: u64,
}

/// Current validity state of an admitted mTLS connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientAuthStatus {
    /// Admission matches the current `serverClientAuthGen` and is within certificate `notAfter`.
    Valid,
    /// `serverClientAuthGen` rotated after handshake.
    /// `still_verified == true` permits bounded draining for already-admitted requests;
    /// `still_verified == false` means the subject is explicitly revoked (or unauthenticated when
    /// now required) and must be torn down immediately.
    GenerationRotated { still_verified: bool },
    /// Client certificate (or trust chain) naturally expired under the configured NTP/wall clock.
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WatchTarget {
    Invalidation,
    Revocation,
}

/// Computes the spec-mandated mTLS bounded drain cap (`minNonZero(connIdleTimeoutSecs, 30s)`).
/// When `conn_idle_timeout` is `None` or `Duration::ZERO`, returns `30s`.
#[must_use]
pub const fn mtls_drain_timeout(conn_idle_timeout: Option<Duration>) -> Duration {
    const MAX_DRAIN: Duration = Duration::from_secs(30);
    match conn_idle_timeout {
        Some(d) if !d.is_zero() && d.as_nanos() < MAX_DRAIN.as_nanos() => d,
        _ => MAX_DRAIN,
    }
}

#[derive(Debug)]
pub struct ClientCertificateVerifier {
    required: bool,
    trust: Option<Trust>,
    algorithms: WebPkiSupportedAlgorithms,
    has_negation: bool,
    ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
    scope_id: u64,
}

fn now_unix_time(clock: Option<&Arc<weneed_platform_net::NtpClock>>) -> UnixTime {
    clock.map_or_else(UnixTime::now, |c| {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(c.now_unix_secs()))
    })
}

#[derive(Debug)]
enum Trust {
    Authorities(Vec<Authority>),
    Leaf(Box<[[u8; 32]]>),
    Ca(Box<[[u8; 32]]>),
    PublicKey(Box<[[u8; 32]]>),
    All(Box<[Self]>),
    Any(Box<[Self]>),
    Not(Box<Self>),
}

#[derive(Debug)]
struct Authority {
    anchor: TrustAnchor<'static>,
    validity: Validity,
}

#[derive(Clone, Copy, Debug)]
struct Validity {
    start: i64,
    end: i64,
}

impl Validity {
    fn from_certificate(cert: &x509_parser::certificate::X509Certificate<'_>) -> Self {
        Self {
            start: cert.validity().not_before.timestamp(),
            end: cert.validity().not_after.timestamp(),
        }
    }

    fn expiry_at(self, now: UnixTime) -> Option<u64> {
        let now = i64::try_from(now.as_secs()).ok()?;
        if self.start <= now && now <= self.end {
            u64::try_from(self.end).ok()
        } else {
            None
        }
    }
}

impl Authority {
    fn new(der: &CertificateDer<'_>) -> Result<Self, RawTlsConfigError> {
        let cert = parse_certificate(der).ok_or(RawTlsConfigError::InvalidCertificate)?;
        let anchor = webpki::anchor_from_trusted_cert(der)
            .map_err(|_| RawTlsConfigError::InvalidCertificate)?
            .to_owned();
        Ok(Self {
            anchor,
            validity: Validity::from_certificate(&cert),
        })
    }

    fn verifies<'a>(
        &'a self,
        identity: &Identity<'a>,
        intermediates: &'a [CertificateDer<'a>],
    ) -> Option<u64> {
        let until = self.validity.expiry_at(identity.now)?.min(identity.expiry);
        let path = identity
            .certificate
            .verify_for_usage(
                identity.algorithms.all,
                std::slice::from_ref(&self.anchor),
                intermediates,
                identity.now,
                webpki::KeyUsage::client_auth(),
                None,
                None,
            )
            .ok()?;
        path.intermediate_certificates()
            .try_fold(until, |expiry, member| {
                let der = member.der();
                let cert = parse_certificate(&der)?;
                Some(expiry.min(Validity::from_certificate(&cert).expiry_at(identity.now)?))
            })
    }
}

struct Identity<'a> {
    leaf_hash: [u8; 32],
    spki_hash: [u8; 32],
    certificate: webpki::EndEntityCert<'a>,
    intermediates: &'a [CertificateDer<'a>],
    algorithms: &'a WebPkiSupportedAlgorithms,
    expiry: u64,
    now: UnixTime,
}

impl Trust {
    fn load(plan: &TlsClientTrust, available: &mut usize) -> Result<Self, RawTlsConfigError> {
        let read = |source: &TlsMaterial, available: &mut usize| {
            let certificates = read_ca_certificates(source, *available)?;
            *available -= certificates.len();
            certificates
                .iter()
                .map(Authority::new)
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(match plan {
            TlsClientTrust::CaCertificates(sources) => {
                let mut authorities = Vec::new();
                for source in sources {
                    authorities.extend(read(source, available)?);
                }
                Self::Authorities(authorities)
            }
            TlsClientTrust::CaDirectories(directories) => {
                let mut authorities = Vec::new();
                for directory in directories {
                    let mut loaded = 0;
                    let entries = fs::read_dir(directory.as_ref())
                        .map_err(|_| RawTlsConfigError::MaterialRead)?;
                    for (index, entry) in entries.enumerate() {
                        if index == MAX_DIRECTORY_ENTRIES {
                            return Err(RawTlsConfigError::MaterialLimit);
                        }
                        let path = entry.map_err(|_| RawTlsConfigError::MaterialRead)?.path();
                        if !path
                            .extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| {
                                ["pem", "crt", "cer"]
                                    .iter()
                                    .any(|candidate| ext.eq_ignore_ascii_case(candidate))
                            })
                        {
                            continue;
                        }
                        let file = path
                            .to_str()
                            .ok_or(RawTlsConfigError::InvalidMaterialPath)?;
                        let roots = read(&TlsMaterial::File(file.into()), available)?;
                        loaded += roots.len();
                        authorities.extend(roots);
                    }
                    if loaded == 0 {
                        return Err(RawTlsConfigError::EmptyMaterial);
                    }
                }
                Self::Authorities(authorities)
            }
            TlsClientTrust::PinnedCertificate(pins) => Self::Leaf(pins.clone()),
            TlsClientTrust::PinnedCaCertificate(pins) => Self::Ca(pins.clone()),
            TlsClientTrust::PinnedPublicKey(pins) => Self::PublicKey(pins.clone()),
            TlsClientTrust::All(items) | TlsClientTrust::Any(items) => {
                let loaded = items
                    .iter()
                    .map(|item| Self::load(item, available))
                    .collect::<Result<_, _>>()?;
                if matches!(plan, TlsClientTrust::All(_)) {
                    Self::All(loaded)
                } else {
                    Self::Any(loaded)
                }
            }
            TlsClientTrust::Not(inner) => Self::Not(Box::new(Self::load(inner, available)?)),
        })
    }

    fn contains_not(&self) -> bool {
        match self {
            Self::All(items) | Self::Any(items) => items.iter().any(Self::contains_not),
            Self::Not(_) => true,
            _ => false,
        }
    }

    /// Feeds a canonical, unambiguous encoding of this trust expression into `context`.
    /// Every variable-length field is length-prefixed with an explicit big-endian `u64`.
    fn digest_into(&self, context: &mut aws_lc_rs::digest::Context) {
        fn field(context: &mut aws_lc_rs::digest::Context, bytes: &[u8]) {
            context.update(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
            context.update(bytes);
        }
        fn count(context: &mut aws_lc_rs::digest::Context, len: usize) {
            context.update(&u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes());
        }
        fn pins(context: &mut aws_lc_rs::digest::Context, tag: u8, pins: &[[u8; 32]]) {
            context.update(&[tag]);
            count(context, pins.len());
            for pin in pins {
                context.update(pin);
            }
        }
        match self {
            Self::Authorities(authorities) => {
                context.update(&[1]);
                count(context, authorities.len());
                for authority in authorities {
                    field(context, authority.anchor.subject.as_ref());
                    field(context, authority.anchor.subject_public_key_info.as_ref());
                    match &authority.anchor.name_constraints {
                        None => context.update(&[0]),
                        Some(constraints) => {
                            context.update(&[1]);
                            field(context, constraints.as_ref());
                        }
                    }
                    context.update(&authority.validity.start.to_be_bytes());
                    context.update(&authority.validity.end.to_be_bytes());
                }
            }
            Self::Leaf(items) => pins(context, 2, items),
            Self::Ca(items) => pins(context, 3, items),
            Self::PublicKey(items) => pins(context, 4, items),
            Self::All(items) | Self::Any(items) => {
                context.update(&[if matches!(self, Self::All(_)) { 5 } else { 6 }]);
                count(context, items.len());
                for item in items {
                    item.digest_into(context);
                }
            }
            Self::Not(inner) => {
                context.update(&[7]);
                inner.digest_into(context);
            }
        }
    }

    fn valid_until(&self, identity: &Identity<'_>) -> Option<u64> {
        match self {
            Self::Authorities(authorities) => authorities
                .iter()
                .filter_map(|root| root.verifies(identity, identity.intermediates))
                .max(),
            Self::Leaf(pins) => pins
                .contains(&identity.leaf_hash)
                .then_some(identity.expiry),
            Self::PublicKey(pins) => pins
                .contains(&identity.spki_hash)
                .then_some(identity.expiry),
            Self::Ca(pins) => identity
                .intermediates
                .iter()
                .enumerate()
                .filter_map(|(index, der)| {
                    if !pins.contains(&sha256(der.as_ref())) || !parse_certificate(der)?.is_ca() {
                        return None;
                    }
                    Authority::new(der).ok()?.verifies(
                        identity,
                        identity.intermediates.get(..index).unwrap_or_default(),
                    )
                })
                .max(),
            Self::All(items) => items.iter().try_fold(identity.expiry, |expiry, item| {
                Some(expiry.min(item.valid_until(identity)?))
            }),
            Self::Any(items) => items
                .iter()
                .filter_map(|item| item.valid_until(identity))
                .max(),
            Self::Not(item) => item
                .valid_until(identity)
                .is_none()
                .then_some(identity.expiry),
        }
    }
}

fn parse_certificate(bytes: &[u8]) -> Option<x509_parser::certificate::X509Certificate<'_>> {
    let (tail, certificate) = parse_x509_certificate(bytes).ok()?;
    tail.is_empty().then_some(certificate)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest_val = digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    for (dst, &src) in out.iter_mut().zip(digest_val.as_ref()) {
        *dst = src;
    }
    out
}

/// Lightweight marker error returned when client-certificate admission rejects a peer chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientCertRejected;

impl std::fmt::Display for ClientCertRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("client certificate rejected")
    }
}

impl std::error::Error for ClientCertRejected {}

impl ClientCertificateVerifier {
    /// Compiles an immutable client certificate verifier from `plan`.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if any configured trust CA material cannot
    /// be read, exceeds limits, or fails X.509 parsing.
    pub fn new(
        plan: &TlsClientAuthPlan,
        algorithms: WebPkiSupportedAlgorithms,
    ) -> Result<Self, RawTlsConfigError> {
        let mut available = MAX_CA_CERTIFICATES;
        let trust = plan
            .trust
            .as_ref()
            .map(|trust| Trust::load(trust, &mut available))
            .transpose()?;
        let has_negation = trust.as_ref().is_some_and(Trust::contains_not);
        Ok(Self {
            required: plan.required,
            trust,
            algorithms,
            has_negation,
            ntp_clock: crate::live_reload::current_registry().map(|reg| reg.ntp_clock()),
            scope_id: NEXT_CLIENT_AUTH_SCOPE_ID.fetch_add(1, Ordering::Relaxed),
        })
    }

    #[must_use]
    pub const fn scope_id(&self) -> u64 {
        self.scope_id
    }

    /// SHA-256 digest of the effective admission policy: the `required` flag and the loaded
    /// trust expression, including every trust anchor and pin. Two verifiers with equal
    /// digests admit exactly the same client certificates; scope IDs, clocks, and file paths
    /// are excluded so the digest only changes when trust material or policy changes.
    #[must_use]
    pub fn policy_digest(&self) -> [u8; 32] {
        let mut context = aws_lc_rs::digest::Context::new(&SHA256);
        context.update(b"weneed-client-auth-policy-v1");
        context.update(&[u8::from(self.required)]);
        match &self.trust {
            None => context.update(&[0]),
            Some(trust) => trust.digest_into(&mut context),
        }
        let mut out = [0u8; 32];
        for (dst, &src) in out.iter_mut().zip(context.finish().as_ref()) {
            *dst = src;
        }
        out
    }

    pub(crate) const fn with_scope_id(mut self, scope_id: u64) -> Self {
        self.scope_id = scope_id;
        self
    }

    #[must_use]
    pub fn with_ntp_clock(
        mut self,
        clock: Option<Arc<weneed_platform_net::NtpClock>>,
    ) -> Self {
        self.ntp_clock = clock;
        self
    }

    fn valid_until(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Option<u64> {
        let cert = parse_certificate(leaf)?;
        if intermediates.len() >= MAX_PEER_CHAIN {
            return None;
        }
        let Some(trust) = self.trust.as_ref() else {
            return Some(u64::MAX);
        };
        if cert
            .extended_key_usage()
            .ok()?
            .is_some_and(|usage| !usage.value.client_auth && !usage.value.any)
        {
            return None;
        }
        let expiry = Validity::from_certificate(&cert).expiry_at(now)?;
        let identity = Identity {
            leaf_hash: sha256(leaf.as_ref()),
            spki_hash: sha256(cert.public_key().raw),
            certificate: webpki::EndEntityCert::try_from(leaf).ok()?,
            intermediates,
            algorithms: &self.algorithms,
            expiry,
            now,
        };
        trust.valid_until(&identity)
    }

    /// Evaluates a presented peer certificate chain and returns an admission handle.
    ///
    /// # Errors
    ///
    /// Returns [`ClientCertRejected`] when client auth is required and no certificate was
    /// presented, or when the chain fails trust or validity verification.
    pub fn admit(
        self: &Arc<Self>,
        peer: Option<&[CertificateDer<'static>]>,
    ) -> Result<ClientCertificateAdmission, ClientCertRejected> {
        let Some(chain) = peer else {
            return if self.required {
                Err(ClientCertRejected)
            } else {
                Ok(ClientCertificateAdmission {
                    expires: None,
                    recheck: None,
                    live: None,
                    registry_watch: None,
                    ntp_clock: self.ntp_clock.clone(),
                    verified_principal: None,
                    auth_scope_id: self.scope_id,
                    has_client_auth_policy: true,
                })
            };
        };
        let Some((leaf, intermediates)) = chain.split_first() else {
            return if self.required {
                Err(ClientCertRejected)
            } else {
                Ok(ClientCertificateAdmission {
                    expires: None,
                    recheck: None,
                    live: None,
                    registry_watch: None,
                    ntp_clock: self.ntp_clock.clone(),
                    verified_principal: None,
                    auth_scope_id: self.scope_id,
                    has_client_auth_policy: true,
                })
            };
        };
        let expires = self
            .valid_until(leaf, intermediates, now_unix_time(self.ntp_clock.as_ref()))
            .ok_or(ClientCertRejected)?;
        let verified_principal = self.trust.as_ref().map(|_| ClientPrincipalIdentity {
            leaf_sha256: sha256(leaf.as_ref()),
            scope_id: self.scope_id,
        });
        let recheck = self.has_negation.then(|| {
            Arc::new(NegatedTrust {
                verifier: Arc::clone(self),
                chain: chain.into(),
            })
        });
        Ok(ClientCertificateAdmission {
            expires: (expires < u64::MAX).then_some(expires),
            recheck,
            live: None,
            registry_watch: None,
            ntp_clock: self.ntp_clock.clone(),
            verified_principal,
            auth_scope_id: self.scope_id,
            has_client_auth_policy: true,
        })
    }

    /// Evaluates a peer certificate chain against a live-reloading verifier and
    /// binds generation monitoring to the returned admission handle.
    ///
    /// # Errors
    ///
    /// Returns [`ClientCertRejected`] when client authentication fails under the current
    /// live verifier snapshot.
    pub fn admit_with_live(
        live: &Arc<crate::live_reload::LiveClientCertVerifier>,
        peer: Option<&[CertificateDer<'static>]>,
    ) -> Result<ClientCertificateAdmission, ClientCertRejected> {
        let admitted_auth_gen = live.current_server_client_auth_gen();
        let (epoch, verifier) = live.snapshot();
        let mut admission = verifier.admit(peer)?;
        admission.auth_scope_id = live.scope_id();
        if let Some(ref mut principal) = admission.verified_principal {
            principal.scope_id = live.scope_id();
        }
        admission.live = Some(Arc::new(LiveRecheck {
            live: Arc::clone(live),
            generation: epoch,
            admitted_auth_gen,
            chain: peer.map(Arc::from),
        }));
        Ok(admission)
    }
}

impl ClientCertVerifier for ClientCertificateVerifier {
    fn client_auth_mandatory(&self) -> bool {
        self.required
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.valid_until(leaf, intermediates, now)
            .map(|_| ClientCertVerified::assertion())
            .ok_or(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[derive(Clone, Default)]
pub struct ClientCertificateAdmission {
    expires: Option<u64>,
    recheck: Option<Arc<NegatedTrust>>,
    live: Option<Arc<LiveRecheck>>,
    registry_watch: Option<Arc<RegistryAuthWatch>>,
    ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
    verified_principal: Option<ClientPrincipalIdentity>,
    auth_scope_id: u64,
    has_client_auth_policy: bool,
}

struct NegatedTrust {
    verifier: Arc<ClientCertificateVerifier>,
    chain: Arc<[CertificateDer<'static>]>,
}

struct LiveRecheck {
    live: Arc<crate::live_reload::LiveClientCertVerifier>,
    generation: u64,
    admitted_auth_gen: u64,
    chain: Option<Arc<[CertificateDer<'static>]>>,
}

struct RegistryAuthWatch {
    admitted_auth_gen: u64,
    current_auth_gen: Arc<AtomicU64>,
    watch_tx: tokio::sync::watch::Sender<u64>,
    still_verified_on_rotation: bool,
}

impl ClientCertificateAdmission {
    /// Attaches a `LiveReloadRegistry` generation watcher to a static mTLS admission so
    /// config/registry `serverClientAuthGen` rotations also invalidate it cleanly.
    pub(crate) fn with_registry_watch(
        mut self,
        registry: &crate::live_reload::LiveReloadRegistry,
    ) -> Self {
        if self.live.is_none() && self.has_client_auth_policy {
            let handle = registry.server_client_auth_gen_handle();
            let admitted = handle.load(Ordering::Acquire);
            self.registry_watch = Some(Arc::new(RegistryAuthWatch {
                admitted_auth_gen: admitted,
                current_auth_gen: handle,
                watch_tx: registry.server_client_auth_watch_sender(),
                still_verified_on_rotation: true,
            }));
        }
        self
    }

    /// Constructs a watch-backed mTLS admission for unit/integration testing of live rotation
    /// and NTP-adjusted certificate expiry without requiring filesystem certificate fixtures.
    #[doc(hidden)]
    #[must_use]
    pub fn from_watch_for_test(
        admitted_auth_gen: u64,
        current_auth_gen: Arc<AtomicU64>,
        watch_tx: tokio::sync::watch::Sender<u64>,
        still_verified_on_rotation: bool,
        expires_unix_secs: Option<u64>,
        ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
        verified_principal: Option<ClientPrincipalIdentity>,
    ) -> Self {
        Self {
            expires: expires_unix_secs,
            recheck: None,
            live: None,
            registry_watch: Some(Arc::new(RegistryAuthWatch {
                admitted_auth_gen,
                current_auth_gen,
                watch_tx,
                still_verified_on_rotation,
            })),
            ntp_clock,
            verified_principal,
            auth_scope_id: verified_principal.map_or(0, |p| p.scope_id),
            has_client_auth_policy: true,
        }
    }

    #[must_use]
    pub fn has_client_auth_policy(&self) -> bool {
        self.has_client_auth_policy
    }

    #[must_use]
    pub fn verified_principal(&self) -> Option<ClientPrincipalIdentity> {
        self.verified_principal
    }

    #[must_use]
    pub fn auth_scope_id(&self) -> u64 {
        self.auth_scope_id
    }

    #[must_use]
    pub fn admitted_auth_gen(&self) -> u64 {
        if let Some(live) = &self.live {
            live.admitted_auth_gen
        } else if let Some(watch) = &self.registry_watch {
            watch.admitted_auth_gen
        } else {
            0
        }
    }

    #[must_use]
    pub fn current_auth_gen(&self) -> u64 {
        if let Some(live) = &self.live {
            live.live.current_server_client_auth_gen()
        } else if let Some(watch) = &self.registry_watch {
            watch.current_auth_gen.load(Ordering::Acquire)
        } else {
            0
        }
    }

    #[must_use]
    pub fn current_auth_gen_handle(&self) -> Option<Arc<AtomicU64>> {
        if let Some(live) = &self.live {
            Some(live.live.server_client_auth_gen_handle())
        } else if let Some(watch) = &self.registry_watch {
            Some(Arc::clone(&watch.current_auth_gen))
        } else {
            None
        }
    }

    #[must_use]
    pub fn expires_unix_secs(&self) -> Option<u64> {
        self.expires
    }

    #[must_use]
    pub fn needs_monitoring(&self) -> bool {
        self.live.is_some() || self.registry_watch.is_some() || self.expires.is_some()
    }

    #[must_use]
    pub fn status(&self) -> ClientAuthStatus {
        if let Some(live) = &self.live {
            let (current_gen, verifier) = live.live.snapshot();
            let current_auth_gen = live.live.current_server_client_auth_gen();
            if current_gen != live.generation || current_auth_gen != live.admitted_auth_gen {
                let still_verified = verifier.admit(live.chain.as_deref()).is_ok();
                return ClientAuthStatus::GenerationRotated { still_verified };
            }
        }
        if let Some(watch) = &self.registry_watch
            && watch.current_auth_gen.load(Ordering::Acquire) != watch.admitted_auth_gen
        {
            return ClientAuthStatus::GenerationRotated {
                still_verified: watch.still_verified_on_rotation,
            };
        }
        if let Some(expires) = self.expires {
            let now = now_unix_time(self.ntp_clock.as_ref());
            if now.as_secs() > expires {
                return ClientAuthStatus::Expired;
            }
            if let Some(recheck) = &self.recheck {
                let Some((leaf, intermediates)) = recheck.chain.split_first() else {
                    return ClientAuthStatus::Expired;
                };
                if recheck
                    .verifier
                    .valid_until(leaf, intermediates, now)
                    .is_none()
                {
                    return ClientAuthStatus::Expired;
                }
            }
        }
        ClientAuthStatus::Valid
    }

    #[must_use]
    pub fn allows_request(&self) -> bool {
        self.status() == ClientAuthStatus::Valid
    }

    #[must_use]
    pub fn is_explicitly_revoked(&self) -> bool {
        matches!(
            self.status(),
            ClientAuthStatus::GenerationRotated {
                still_verified: false
            }
        )
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.status() == ClientAuthStatus::Expired
    }

    /// Asynchronously waits until this mTLS admission becomes invalid due to
    /// `serverClientAuthGen` rotation or certificate expiration (honoring `NtpClock` jumps).
    ///
    /// Returns immediately if already invalid; pends forever if `!self.needs_monitoring()`.
    pub async fn wait_invalidated(&self) -> ClientAuthStatus {
        self.wait_for_status(WatchTarget::Invalidation).await
    }

    /// Wait for an explicit withdrawal while an admitted request is draining.
    /// The caller owns the original drain deadline. Soft rotations and natural
    /// expiry cannot rearm it or turn an already stale admission into a busy loop.
    pub async fn wait_explicit_revocation(&self) {
        self.wait_for_status(WatchTarget::Revocation).await;
    }

    async fn wait_for_status(&self, target: WatchTarget) -> ClientAuthStatus {
        if !self.needs_monitoring() {
            return std::future::pending().await;
        }
        let watch_expiry = target == WatchTarget::Invalidation;
        let mut live_verifier_rx = self
            .live
            .as_ref()
            .map(|l| l.live.subscribe_verifier_gen());
        let mut auth_gen_rx = if let Some(live) = &self.live {
            Some(live.live.subscribe_server_client_auth_gen())
        } else {
            self.registry_watch
                .as_ref()
                .map(|w| w.watch_tx.subscribe())
        };
        loop {
            // Register wakeups BEFORE checking state so no reload or NTP jump can be missed.
            if let Some(rx) = live_verifier_rx.as_mut() {
                let _ = rx.borrow_and_update();
            }
            if let Some(rx) = auth_gen_rx.as_mut() {
                let _ = rx.borrow_and_update();
            }
            let ntp_notified = self.ntp_clock.as_ref().filter(|_| watch_expiry).map(|clock| clock.notified());
            tokio::pin!(ntp_notified);
            if let Some(fut) = ntp_notified.as_mut().as_pin_mut() {
                fut.enable();
            }

            let st = self.status();
            if (watch_expiry && st != ClientAuthStatus::Valid)
                || matches!(st, ClientAuthStatus::GenerationRotated { still_verified: false })
            {
                return st;
            }

            // During a drain only a new verifier or trust generation can
            // advance this wait. Expiry may already be in the past.
            let sleep_dur = self.expires.filter(|_| watch_expiry).map(|exp| {
                let now_ms: u64 = if let Some(clock) = &self.ntp_clock {
                    u64::try_from(clock.now_unix_ms()).unwrap_or(0)
                } else {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                };
                // Valid while now_secs <= exp; expires once now_secs >= exp + 1.
                let expiry_ms = exp.saturating_add(1).saturating_mul(1_000);
                let rem_ms = expiry_ms.saturating_sub(now_ms).max(10);
                Duration::from_millis(rem_ms.min(3_600_000))
            });

            tokio::select! {
                biased;
                res = async {
                    match live_verifier_rx.as_mut() {
                        Some(rx) => rx.changed().await.is_ok(),
                        None => std::future::pending::<bool>().await,
                    }
                } => {
                    if !res {
                        live_verifier_rx = None;
                    }
                }
                res = async {
                    match auth_gen_rx.as_mut() {
                        Some(rx) => rx.changed().await.is_ok(),
                        None => std::future::pending::<bool>().await,
                    }
                } => {
                    if !res {
                        auth_gen_rx = None;
                    }
                }
                () = async {
                    match ntp_notified.as_mut().as_pin_mut() {
                        Some(fut) => fut.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {}
                () = async {
                    match sleep_dur {
                        Some(dur) => tokio::time::sleep(dur).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {}
            }
        }
    }
}

/// Drop guard that aborts the lightweight mTLS revalidation monitor when a connection ends.
pub struct MtlsMonitorGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for MtlsMonitorGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Binds a child [`CancellationToken`] that cancels immediately when `parent` cancels OR when
/// `admission` is invalidated by `serverClientAuthGen` rotation or certificate expiration.
///
/// Zero-cost when `!admission.needs_monitoring()` (returns `parent.clone()` without spawning).
#[must_use]
pub fn bind_mtls_cancellation(
    parent: &weneed_reality_server_flight::CancellationToken,
    admission: &ClientCertificateAdmission,
) -> (
    weneed_reality_server_flight::CancellationToken,
    MtlsMonitorGuard,
) {
    if !admission.needs_monitoring() {
        return (parent.clone(), MtlsMonitorGuard { handle: None });
    }
    let child = weneed_reality_server_flight::CancellationToken::new();
    if parent.is_cancelled() || !admission.allows_request() {
        child.cancel();
        return (child, MtlsMonitorGuard { handle: None });
    }
    let parent_bg = parent.clone();
    let child_bg = child.clone();
    let admission_bg = admission.clone();
    let handle = tokio::spawn(async move {
        tokio::select! {
            biased;
            () = child_bg.cancelled() => {}
            () = parent_bg.cancelled() => {
                child_bg.cancel();
            }
            _ = admission_bg.wait_invalidated() => {
                child_bg.cancel();
            }
        }
    });
    (
        child,
        MtlsMonitorGuard {
            handle: Some(handle),
        },
    )
}

#[cfg(test)]
mod policy_digest_tests {
    use super::*;

    fn verifier(required: bool, trust: Option<TlsClientTrust>) -> ClientCertificateVerifier {
        let plan = TlsClientAuthPlan {
            required,
            trust,
            auto_reload: false,
        };
        ClientCertificateVerifier::new(
            &plan,
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
        .expect("pin-only client auth plan loads without files")
    }

    fn pins(seed: u8) -> TlsClientTrust {
        TlsClientTrust::PinnedCertificate(Box::new([[seed; 32]]))
    }

    #[test]
    fn policy_digest_tracks_trust_material_and_policy_but_not_scope() {
        let base = verifier(true, Some(pins(1))).policy_digest();
        assert_eq!(
            verifier(true, Some(pins(1))).policy_digest(),
            base,
            "identical policy must digest identically across verifier instances"
        );
        assert_ne!(verifier(true, Some(pins(2))).policy_digest(), base, "replaced pin");
        assert_ne!(verifier(false, Some(pins(1))).policy_digest(), base, "relaxed requirement");
        assert_ne!(verifier(true, None).policy_digest(), base, "removed trust");
        let leaf_pin = Some(TlsClientTrust::PinnedPublicKey(Box::new([[1; 32]])));
        assert_ne!(
            verifier(true, leaf_pin).policy_digest(),
            base,
            "same bytes under a different pin kind"
        );
        let negated = Some(TlsClientTrust::Not(Box::new(TlsClientTrust::PinnedCertificate(
            Box::new([[1; 32]]),
        ))));
        assert_ne!(verifier(true, negated).policy_digest(), base, "negated trust");
    }
}