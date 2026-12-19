// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io;
use std::sync::Arc;

use aws_lc_rs::digest::{Context, SHA256};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use weneed_config_adapter::{
    BrowserFingerprint, KtlsPlan, NativeRemoteTlsPlan, RawTlsClientPlan, RemoteTlsTrustExpr,
    TlsVersions,
};

use super::material::{
    CERTIFICATE_FILE_LIMIT, ROOT_LIMIT, certificates, load_client_identity, read_material,
};
use super::{RawTlsConfigError, versions};

pub struct SslKeyLogFile {
    writer: std::sync::Mutex<std::io::BufWriter<std::fs::File>>,
}

impl fmt::Debug for SslKeyLogFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SslKeyLogFile")
            .field("writer", &"[redacted]")
            .finish()
    }
}

impl SslKeyLogFile {
    /// Opens or creates an NSS `SSLKEYLOGFILE` destination for TLS key logging.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if opening or creating the file fails.
    pub fn open(path: &str) -> io::Result<Arc<dyn rustls::KeyLog>> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        Ok(Arc::new(Self {
            writer: std::sync::Mutex::new(std::io::BufWriter::new(file)),
        }))
    }
}

impl rustls::KeyLog for SslKeyLogFile {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        use std::fmt::Write as _;
        use std::io::Write as _;

        let mut line = String::with_capacity(
            label.len() + 2 + client_random.len() * 2 + secret.len() * 2 + 1,
        );
        line.push_str(label);
        line.push(' ');
        for byte in client_random {
            let _ = write!(&mut line, "{byte:02x}");
        }
        line.push(' ');
        for byte in secret {
            let _ = write!(&mut line, "{byte:02x}");
        }
        line.push('\n');

        let mut guard = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = guard.write_all(line.as_bytes());
        let _ = guard.flush();
    }

    fn will_log(&self, _label: &str) -> bool {
        true
    }
}

fn finish_sha256(context: Context) -> [u8; 32] {
    let digest_val = context.finish();
    let mut out = [0u8; 32];
    for (dst, &src) in out.iter_mut().zip(digest_val.as_ref()) {
        *dst = src;
    }
    out
}

/// Builds a prepared `rustls::ClientConfig` from a raw TLS client plan.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if SNI, crypto provider, trust verifier, or
/// client certificate configuration fails.
pub fn prepared_client(
    plan: &RawTlsClientPlan,
) -> Result<Arc<ClientConfig>, RawTlsConfigError> {
    crate::client_tls_verifier::effective_client_server_name(plan, None)?;
    let registry = crate::live_reload::current_registry();
    let provider = client_crypto_provider(plan)?;
    let verifier = crate::client_tls_verifier::build_raw_client_verifier(plan, None, &provider)?;
    build_client_config(plan, &provider, verifier, registry.as_ref())
}

/// Builds a prepared `rustls::ClientConfig` and deterministic SHA-256 auth
/// identity digest for encrypted DNS clients (DoT/DoH/DoQ/DoH3).
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if root certificates, SNI, crypto provider, or
/// TLS configuration fails.
pub fn prepared_dns_client(
    plan: &RawTlsClientPlan,
) -> Result<(Arc<ClientConfig>, [u8; 32]), RawTlsConfigError> {
    let (meta, identity) = prepared_dns_client_meta(plan)?;
    Ok((meta.config, identity))
}

/// Builds a prepared encrypted DNS client TLS configuration together with live
/// generation/expiry tracking metadata and deterministic SHA-256 auth identity digest.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if root certificates, SNI, crypto provider, or
/// TLS configuration fails.
pub fn prepared_dns_client_meta(
    plan: &RawTlsClientPlan,
) -> Result<(PreparedClientTlsMeta, [u8; 32]), RawTlsConfigError> {
    crate::client_tls_verifier::effective_client_server_name(plan, None)?;
    let registry = crate::live_reload::current_registry();
    let roots = if plan.root_certificates().is_none()
        && let Some(reg) = &registry
    {
        (*reg.default_roots_snapshot()).clone()
    } else {
        read_client_roots(plan)?
    };
    let identity = compute_dns_tls_auth_identity(plan, &roots);
    let meta = if plan.trust().is_none()
        && !plan.insecure()
        && plan.verify_server_names().is_none()
        && plan.root_certificates().is_some()
        && !plan.trust_auto_reload()
    {
        prepared_client_with_roots_meta(plan, &roots)?
    } else {
        prepared_client_meta(plan)?
    };
    Ok((meta, identity))
}

fn collect_sorted_root_hashes(roots: &RootCertStore) -> Vec<[u8; 32]> {
    let mut authorities = roots
        .roots
        .iter()
        .map(|anchor| {
            let mut identity = Context::new(&SHA256);
            hash_identity_field(&mut identity, anchor.subject.as_ref());
            hash_identity_field(&mut identity, anchor.subject_public_key_info.as_ref());
            hash_identity_field(
                &mut identity,
                anchor.name_constraints.as_ref().map_or(&[], AsRef::as_ref),
            );
            finish_sha256(identity)
        })
        .collect::<Vec<_>>();
    authorities.sort_unstable();
    authorities.dedup();
    authorities
}

fn compute_dns_tls_auth_identity(plan: &RawTlsClientPlan, roots: &RootCertStore) -> [u8; 32] {
    let authorities = collect_sorted_root_hashes(roots);
    let mut identity = Context::new(&SHA256);
    identity.update(b"weneed/dns/tls-auth/1\0");
    hash_identity_field(&mut identity, plan.server_name().as_bytes());
    let version = match plan.options().versions {
        TlsVersions::Tls12 => 1,
        TlsVersions::Tls13 => 2,
        TlsVersions::Tls12And13 => 3,
    };
    let fingerprint = match plan.fingerprint() {
        None => 0,
        Some(BrowserFingerprint::Chrome133) => 1,
        Some(BrowserFingerprint::Firefox148) => 2,
        Some(BrowserFingerprint::Safari26_3) => 3,
        Some(BrowserFingerprint::Golang1_26_8) => 4,
        Some(BrowserFingerprint::Randomized) => 5,
        Some(BrowserFingerprint::RandomizedStrongShare) => 6,
    };
    identity.update(&[
        version,
        fingerprint,
        u8::from(plan.fingerprint_http1_only()),
        u8::from(plan.options().session_tickets),
        u8::from(plan.disable_pq_key_exchange()),
        u8::from(plan.insecure()),
        u8::from(plan.disable_sni()),
        u8::from(plan.trust_auto_reload()),
    ]);
    match plan.key_exchange_groups() {
        None => identity.update(&[0]),
        Some(groups) => {
            identity.update(&[1]);
            identity.update(&(groups.len() as u64).to_be_bytes());
            for group in groups {
                identity.update(&group.wire_code().to_be_bytes());
            }
        }
    }
    match plan.tls12_cipher_suites() {
        None => identity.update(&[0]),
        Some(suites) => {
            identity.update(&[1]);
            identity.update(&(suites.len() as u64).to_be_bytes());
            for suite in suites {
                identity.update(&suite.wire_code().to_be_bytes());
            }
        }
    }
    identity.update(&(plan.alpn().len() as u64).to_be_bytes());
    for protocol in plan.alpn() {
        hash_identity_field(&mut identity, protocol.as_bytes());
    }
    match plan.verify_server_names() {
        None => identity.update(&[0]),
        Some(names) => {
            identity.update(&[1]);
            identity.update(&(names.len() as u64).to_be_bytes());
            for name in names {
                hash_identity_field(&mut identity, name.as_bytes());
            }
        }
    }
    match plan.trust() {
        None => identity.update(&[0]),
        Some(trust) => {
            identity.update(&[1]);
            let mut encoded = Vec::new();
            trust.encode_identity(&mut encoded);
            hash_identity_field(&mut identity, &encoded);
        }
    }
    identity.update(&(authorities.len() as u64).to_be_bytes());
    for authority in authorities {
        identity.update(&authority);
    }
    if let Some(client_cert) = plan.client_cert() {
        identity.update(b"\x01");
        if let Ok((chain, _)) = load_client_identity(client_cert) {
            for cert in chain {
                hash_identity_field(&mut identity, cert.as_ref());
            }
        }
    }
    crate::ech_client::append_client_ech_identity(&mut identity, plan.ech());
    match plan.key_log_file() {
        None => identity.update(&[0]),
        Some(path) => {
            identity.update(&[1]);
            hash_identity_field(&mut identity, path.as_bytes());
        }
    }
    finish_sha256(identity)
}

fn hash_identity_field(context: &mut Context, bytes: &[u8]) {
    context.update(&(bytes.len() as u64).to_be_bytes());
    context.update(bytes);
}

/// Reads client root certificates from `plan.root_certificates()`, or falls back
/// to `webpki-roots` when none are configured.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if any configured root file cannot be read,
/// exceeds limits, or contains invalid PEM/X.509 certificates.
pub fn read_client_roots(plan: &RawTlsClientPlan) -> Result<RootCertStore, RawTlsConfigError> {
    let mut roots = RootCertStore::empty();
    if let Some(files) = plan.root_certificates() {
        let mut count = 0;
        for path in files {
            let pem = read_material(path, CERTIFICATE_FILE_LIMIT)?;
            let certificates = certificates(&pem, ROOT_LIMIT - count)?;
            count += certificates.len();
            for certificate in certificates {
                roots
                    .add(certificate)
                    .map_err(|_| RawTlsConfigError::InvalidCertificate)?;
            }
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(roots)
}

fn client_crypto_provider(
    plan: &RawTlsClientPlan,
) -> Result<Arc<rustls::crypto::CryptoProvider>, RawTlsConfigError> {
    let default_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    crate::browser_tls::provider_with_overrides(
        &default_provider,
        plan.fingerprint(),
        plan.disable_pq_key_exchange(),
        plan.key_exchange_groups(),
        plan.tls12_cipher_suites(),
    )
    .map_err(|_| RawTlsConfigError::TlsConfiguration)
}

fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    ctx.update(bytes);
    finish_sha256(ctx)
}

/// Post-handshake peer certificate `notAfter` enforcement policy for pooled client TLS/QUIC sessions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum PeerCertExpiryPolicy {
    /// Enforce the minimum `notAfter` across the presented peer certificate chain.
    #[default]
    Enforce,
    /// Skip peer certificate `notAfter` tracking because `insecure: true` is configured.
    BypassInsecure,
    /// Evaluate [`RemoteTlsTrustExpr::exempts_peer_expiry_for_leaf`] against `SHA256(peer_certs[0])`.
    ByTrustExpr(RemoteTlsTrustExpr),
}

impl PeerCertExpiryPolicy {
    /// Derives the peer certificate expiry policy from a validated [`RawTlsClientPlan`].
    #[must_use]
    pub fn from_raw_client_plan(plan: &RawTlsClientPlan) -> Self {
        if plan.insecure() {
            Self::BypassInsecure
        } else if let Some(trust) = plan.trust() {
            Self::ByTrustExpr(trust.clone())
        } else {
            Self::Enforce
        }
    }

    /// Derives the peer certificate expiry policy from an optional [`NativeRemoteTlsPlan`].
    #[must_use]
    pub fn from_remote_tls_plan(plan: Option<&NativeRemoteTlsPlan>) -> Self {
        let Some(plan) = plan else {
            return Self::Enforce;
        };
        if plan.insecure {
            Self::BypassInsecure
        } else if let Some(trust) = &plan.trust {
            Self::ByTrustExpr(trust.clone())
        } else {
            Self::Enforce
        }
    }

    /// Returns `true` when peer certificate chain `notAfter` must be enforced for `peer_certs`.
    #[must_use]
    pub fn enforces_peer_expiry(&self, peer_certs: Option<&[CertificateDer<'_>]>) -> bool {
        match self {
            Self::Enforce => true,
            Self::BypassInsecure => false,
            Self::ByTrustExpr(expr) => {
                let Some(leaf) = peer_certs.and_then(|certs| certs.first()) else {
                    return true;
                };
                let leaf_sha256 = sha256_digest(leaf.as_ref());
                !expr.exempts_peer_expiry_for_leaf(&leaf_sha256)
            }
        }
    }
}

pub struct PreparedClientTlsMeta {
    pub config: Arc<ClientConfig>,
    pub tls_auth_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub client_cert_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub client_cert_resolver: Option<Arc<crate::live_reload::LiveClientCertResolver>>,
    pub static_client_leaf_der: Option<CertificateDer<'static>>,
    pub ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
    pub peer_expiry_policy: PeerCertExpiryPolicy,
}

impl PreparedClientTlsMeta {
    #[must_use]
    pub fn session_template(&self) -> ClientTlsSessionTemplate {
        ClientTlsSessionTemplate {
            tls_auth_gen: self.tls_auth_gen.clone(),
            client_cert_gen: self.client_cert_gen.clone(),
            client_cert_resolver: self.client_cert_resolver.clone(),
            static_client_leaf_der: self.static_client_leaf_der.clone(),
            ntp_clock: self.ntp_clock.clone(),
            peer_expiry_policy: self.peer_expiry_policy.clone(),
        }
    }
}

/// Reusable client TLS generation/clock/expiry template used to snapshot per-connection
/// [`ClientTlsSessionGuard`] instances after each TLS handshake.
#[derive(Clone, Default)]
pub struct ClientTlsSessionTemplate {
    pub tls_auth_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub client_cert_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub client_cert_resolver: Option<Arc<crate::live_reload::LiveClientCertResolver>>,
    pub static_client_leaf_der: Option<CertificateDer<'static>>,
    pub ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
    pub peer_expiry_policy: PeerCertExpiryPolicy,
}

impl fmt::Debug for ClientTlsSessionTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTlsSessionTemplate")
            .field("has_tls_auth_gen", &self.tls_auth_gen.is_some())
            .field("has_client_cert_gen", &self.client_cert_gen.is_some())
            .field("has_client_cert_resolver", &self.client_cert_resolver.is_some())
            .field("has_static_client_leaf", &self.static_client_leaf_der.is_some())
            .field("has_ntp_clock", &self.ntp_clock.is_some())
            .field("peer_expiry_policy", &self.peer_expiry_policy)
            .finish()
    }
}

impl ClientTlsSessionTemplate {
    #[must_use]
    pub fn from_live_reload(registry: &Arc<crate::live_reload::LiveReloadRegistry>) -> Self {
        Self {
            tls_auth_gen: Some(registry.tls_auth_gen_handle()),
            client_cert_gen: None,
            client_cert_resolver: None,
            static_client_leaf_der: None,
            ntp_clock: Some(registry.ntp_clock()),
            peer_expiry_policy: PeerCertExpiryPolicy::Enforce,
        }
    }

    /// Builds a template carrying [`PeerCertExpiryPolicy::from_raw_client_plan`] and any active
    /// thread-local [`crate::live_reload::LiveReloadRegistry`] generation/NTP handles.
    #[must_use]
    pub fn for_raw_client_plan(plan: &RawTlsClientPlan) -> Self {
        let mut base = crate::live_reload::current_registry()
            .as_ref()
            .map_or_else(Self::default, Self::from_live_reload);
        base.peer_expiry_policy = PeerCertExpiryPolicy::from_raw_client_plan(plan);
        base
    }

    /// Builds a template for an optional [`NativeRemoteTlsPlan`], resolving mTLS client identity
    /// expiry and live-reload handles when `is_initial_origin` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if loading or registering a configured mTLS `client_cert` fails.
    pub fn for_remote_tls_plan(
        plan: Option<&NativeRemoteTlsPlan>,
        is_initial_origin: bool,
    ) -> Result<Self, RawTlsConfigError> {
        let registry = crate::live_reload::current_registry();
        let mut client_cert_gen = None;
        let mut client_cert_resolver = None;
        let mut static_client_leaf_der = None;
        if is_initial_origin
            && let Some(p) = plan
            && let Some(material) = &p.client_cert
        {
            if material.auto_reload()
                && let Some(reg) = registry.as_ref()
            {
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let resolver = reg.client_cert_resolver(material, &provider)?;
                client_cert_gen = Some(resolver.generation_handle());
                client_cert_resolver = Some(resolver);
            } else {
                let (chain, _) = load_client_identity(material)?;
                static_client_leaf_der = chain.first().cloned();
            }
        }
        Ok(Self {
            tls_auth_gen: registry.as_ref().map(|reg| reg.tls_auth_gen_handle()),
            client_cert_gen,
            client_cert_resolver,
            static_client_leaf_der,
            ntp_clock: registry.as_ref().map(|reg| reg.ntp_clock()),
            peer_expiry_policy: PeerCertExpiryPolicy::from_remote_tls_plan(plan),
        })
    }

    /// Overrides the peer certificate expiry policy on this template.
    #[must_use]
    pub fn with_peer_expiry_policy(mut self, policy: PeerCertExpiryPolicy) -> Self {
        self.peer_expiry_policy = policy;
        self
    }

    /// Captures a per-connection session guard using this template's stored
    /// [`PeerCertExpiryPolicy`], while always enforcing mTLS `client_not_after`.
    #[must_use]
    pub fn capture(&self, peer_certs: Option<&[CertificateDer<'_>]>) -> ClientTlsSessionGuard {
        self.capture_with_policy(peer_certs, &self.peer_expiry_policy)
    }

    /// Captures a per-connection session guard evaluating `plan`'s exact
    /// [`PeerCertExpiryPolicy`] against `peer_certs`, while always enforcing mTLS `client_not_after`.
    #[must_use]
    pub fn capture_for_plan(
        &self,
        plan: &RawTlsClientPlan,
        peer_certs: Option<&[CertificateDer<'_>]>,
    ) -> ClientTlsSessionGuard {
        let policy = PeerCertExpiryPolicy::from_raw_client_plan(plan);
        self.capture_with_policy(peer_certs, &policy)
    }

    fn capture_with_policy(
        &self,
        peer_certs: Option<&[CertificateDer<'_>]>,
        policy: &PeerCertExpiryPolicy,
    ) -> ClientTlsSessionGuard {
        let enforce_peer_expiry = policy.enforces_peer_expiry(peer_certs);
        let server_not_after = enforce_peer_expiry
            .then(|| peer_certs.and_then(min_cert_chain_not_after_unix_secs))
            .flatten();
        let client_leaf = self.static_client_leaf_der.clone().or_else(|| {
            self.client_cert_resolver
                .as_ref()
                .and_then(|resolver| resolver.current_leaf_der())
        });
        let client_not_after = client_leaf
            .as_ref()
            .and_then(|der| cert_not_after_unix_secs(der.as_ref()));
        let cert_not_after_unix_secs = match (server_not_after, client_not_after) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        ClientTlsSessionGuard {
            tls_auth_gen: self.tls_auth_gen.as_ref().map(|g| {
                (
                    Arc::clone(g),
                    g.load(std::sync::atomic::Ordering::Acquire),
                )
            }),
            client_cert_gen: self.client_cert_gen.as_ref().map(|g| {
                (
                    Arc::clone(g),
                    g.load(std::sync::atomic::Ordering::Acquire),
                )
            }),
            cert_not_after_unix_secs,
            ntp_clock: self.ntp_clock.clone(),
        }
    }
}

/// Snapshot of `tlsAuthGen`, `clientCertGen`, and minimum certificate chain `notAfter`
/// bound to one established pooled TLS/QUIC connection (RFC 9846 §4.7.1).
#[derive(Clone, Default)]
pub struct ClientTlsSessionGuard {
    pub tls_auth_gen: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
    pub client_cert_gen: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
    pub cert_not_after_unix_secs: Option<i64>,
    pub ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
}

impl fmt::Debug for ClientTlsSessionGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTlsSessionGuard")
            .field("tls_auth_gen_snap", &self.tls_auth_gen.as_ref().map(|(_, s)| *s))
            .field(
                "client_cert_gen_snap",
                &self.client_cert_gen.as_ref().map(|(_, s)| *s),
            )
            .field("cert_not_after_unix_secs", &self.cert_not_after_unix_secs)
            .field("has_ntp_clock", &self.ntp_clock.is_some())
            .finish()
    }
}

impl ClientTlsSessionGuard {
    #[must_use]
    pub fn from_peer_certs(
        peer_certs: Option<&[CertificateDer<'_>]>,
        ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
    ) -> Self {
        Self {
            tls_auth_gen: None,
            client_cert_gen: None,
            cert_not_after_unix_secs: peer_certs.and_then(min_cert_chain_not_after_unix_secs),
            ntp_clock,
        }
    }

    /// Builds a session guard from peer certificates while honoring `plan`'s expiry policy.
    #[must_use]
    pub fn from_peer_certs_for_plan(
        plan: &RawTlsClientPlan,
        peer_certs: Option<&[CertificateDer<'_>]>,
        ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
    ) -> Self {
        let enforce_peer_expiry =
            PeerCertExpiryPolicy::from_raw_client_plan(plan).enforces_peer_expiry(peer_certs);
        Self {
            tls_auth_gen: None,
            client_cert_gen: None,
            cert_not_after_unix_secs: enforce_peer_expiry
                .then(|| peer_certs.and_then(min_cert_chain_not_after_unix_secs))
                .flatten(),
            ntp_clock,
        }
    }

    #[must_use]
    pub fn current_unix_secs(&self) -> i64 {
        self.ntp_clock.as_ref().map_or_else(
            || weneed_platform_net::ntp_clock::system_now_unix_ms().div_euclid(1000),
            |clock| clock.now_unix_ms().div_euclid(1000),
        )
    }

    /// Returns `true` when `tlsAuthGen` or `clientCertGen` has advanced since the
    /// connection authenticated, or when the minimum peer/client certificate `notAfter`
    /// has expired under the active NTP-adjusted clock.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        if let Some((watch, snap)) = &self.tls_auth_gen
            && watch.load(std::sync::atomic::Ordering::Acquire) != *snap
        {
            return true;
        }
        if let Some((watch, snap)) = &self.client_cert_gen
            && watch.load(std::sync::atomic::Ordering::Acquire) != *snap
        {
            return true;
        }
        if let Some(not_after) = self.cert_not_after_unix_secs
            && self.current_unix_secs() >= not_after
        {
            return true;
        }
        false
    }
}

#[must_use]
pub fn cert_not_after_unix_secs(der: &[u8]) -> Option<i64> {
    let (_, parsed) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(parsed.validity().not_after.timestamp())
}

/// Computes the earliest `notAfter` Unix timestamp across all certificates in a
/// verified certificate chain (RFC 9846 §4.7.1).
#[must_use]
pub fn min_cert_chain_not_after_unix_secs(certs: &[CertificateDer<'_>]) -> Option<i64> {
    certs
        .iter()
        .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
        .min()
}

/// Builds a prepared client TLS configuration together with generation/cert metadata.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if SNI, crypto provider, trust verifier, or
/// client certificate configuration fails.
pub fn prepared_client_meta(
    plan: &RawTlsClientPlan,
) -> Result<PreparedClientTlsMeta, RawTlsConfigError> {
    crate::client_tls_verifier::effective_client_server_name(plan, None)?;
    let registry = crate::live_reload::current_registry();
    let provider = client_crypto_provider(plan)?;
    let verifier = crate::client_tls_verifier::build_raw_client_verifier(plan, None, &provider)?;
    build_client_config_meta(plan, &provider, verifier, registry.as_ref())
}

/// Builds a prepared client TLS configuration using an explicit [`RootCertStore`].
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if crypto provider, trust verifier, or client
/// TLS configuration fails.
pub fn prepared_client_with_roots(
    plan: &RawTlsClientPlan,
    roots: &RootCertStore,
) -> Result<Arc<ClientConfig>, RawTlsConfigError> {
    prepared_client_with_roots_meta(plan, roots).map(|meta| meta.config)
}

/// Builds a prepared client TLS configuration and generation/expiry metadata
/// using an explicit [`RootCertStore`].
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if crypto provider, trust verifier, or client
/// TLS configuration fails.
pub fn prepared_client_with_roots_meta(
    plan: &RawTlsClientPlan,
    roots: &RootCertStore,
) -> Result<PreparedClientTlsMeta, RawTlsConfigError> {
    let registry = crate::live_reload::current_registry();
    let provider = client_crypto_provider(plan)?;
    let verifier =
        crate::client_tls_verifier::build_raw_client_verifier(plan, Some(roots), &provider)?;
    build_client_config_meta(plan, &provider, verifier, registry.as_ref())
}

/// Builds a prepared client TLS configuration with caller-supplied crypto
/// provider and server certificate verifier.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if protocol versions, browser profile, keylog,
/// or client identity setup fails.
pub fn prepared_client_with_verifier(
    plan: &RawTlsClientPlan,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
) -> Result<Arc<ClientConfig>, RawTlsConfigError> {
    let registry = crate::live_reload::current_registry();
    build_client_config(plan, provider, verifier, registry.as_ref())
}

fn build_client_config(
    plan: &RawTlsClientPlan,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<Arc<ClientConfig>, RawTlsConfigError> {
    build_client_config_meta(plan, provider, verifier, registry).map(|meta| meta.config)
}

fn build_client_config_meta(
    plan: &RawTlsClientPlan,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<PreparedClientTlsMeta, RawTlsConfigError> {
    // A frozen ClientHello offers the template's TLS1.2/1.3 surface when
    // TLS 1.3 is enabled. Callers requiring TLS 1.3 enforce negotiated TLSv1_3
    // post-handshake.
    let supports_tls12_and_13 = match plan.options().versions {
        TlsVersions::Tls12 => false,
        TlsVersions::Tls13 => plan
            .fingerprint()
            .is_some_and(BrowserFingerprint::is_frozen_template),
        TlsVersions::Tls12And13 => true,
    };
    let offered = if supports_tls12_and_13 {
        versions(TlsVersions::Tls12And13)
    } else {
        versions(plan.options().versions)
    };
    let time_provider = registry.map_or_else(
        || Arc::new(rustls::time_provider::DefaultTimeProvider) as Arc<dyn rustls::time_provider::TimeProvider>,
        |reg| reg.time_provider(),
    );
    let builder = ClientConfig::builder_with_details(Arc::clone(provider), time_provider)
        .with_protocol_versions(offered)
        .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
    let wants_auth = builder.dangerous().with_custom_certificate_verifier(verifier);
    let mut client_cert_resolver = None;
    let mut static_client_leaf_der = None;
    let (mut config, client_cert_gen) = if let Some(material) = plan.client_cert() {
        if material.auto_reload()
            && let Some(reg) = registry
        {
            let resolver = reg.client_cert_resolver(material, provider)?;
            let cert_gen = resolver.generation_handle();
            client_cert_resolver = Some(Arc::clone(&resolver));
            (wants_auth.with_client_cert_resolver(resolver), Some(cert_gen))
        } else {
            let (chain, key) = load_client_identity(material)?;
            static_client_leaf_der = chain.first().cloned();
            let cfg = wants_auth
                .with_client_auth_cert(chain, key)
                .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
            (cfg, None)
        }
    } else {
        (wants_auth.with_no_client_auth(), None)
    };
    config.alpn_protocols = plan
        .alpn()
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect();
    let config = crate::browser_tls::apply_native(
        config,
        plan.fingerprint(),
        plan.fingerprint_http1_only(),
        supports_tls12_and_13,
    )
    .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
    let mut config = crate::browser_tls::apply_client_overrides(
        config,
        plan.disable_pq_key_exchange(),
        plan.key_exchange_groups(),
        plan.tls12_cipher_suites(),
    );
    if let Some(key_log_path) = plan.key_log_file() {
        config.key_log = SslKeyLogFile::open(key_log_path).map_err(|_| RawTlsConfigError::KeyLogFile)?;
    }
    if plan.ktls().is_enabled() && cfg!(target_os = "linux") {
        config.enable_secret_extraction = true;
    }
    config.enable_sni = !plan.disable_sni() && !plan.server_name().is_empty();
    if plan.options().session_tickets {
        if let Some(reg) = registry {
            config.resumption = Arc::new(crate::live_reload::GenerationClientSessionStore::new(
                reg.tls_auth_gen_handle(),
                client_cert_gen.clone(),
            ))
            .into_resumption();
        } else {
            config.resumption = rustls::client::Resumption::default();
        }
    } else {
        config.resumption = rustls::client::Resumption::disabled();
    }
    let config = Arc::new(config);
    if plan.ktls().is_enabled() {
        register_client_config_ktls(&config, plan.ktls());
    }
    Ok(PreparedClientTlsMeta {
        config,
        tls_auth_gen: registry.map(|reg| reg.tls_auth_gen_handle()),
        client_cert_gen,
        client_cert_resolver,
        static_client_leaf_der,
        ntp_clock: registry.map(|reg| reg.ntp_clock()),
        peer_expiry_policy: PeerCertExpiryPolicy::from_raw_client_plan(plan),
    })
}

#[derive(Clone, Copy, Default)]
pub struct ClientConfigExtras {
    pub ktls: KtlsPlan,
    pub vision_flow: bool,
}

type ClientConfigExtrasMap =
    std::collections::HashMap<usize, (std::sync::Weak<ClientConfig>, ClientConfigExtras)>;

fn client_config_extras_store() -> &'static std::sync::Mutex<ClientConfigExtrasMap> {
    static STORE: std::sync::OnceLock<std::sync::Mutex<ClientConfigExtrasMap>> =
        std::sync::OnceLock::new();
    STORE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub fn register_client_config_ktls(cfg: &Arc<ClientConfig>, ktls: KtlsPlan) {
    let weak_cfg = Arc::downgrade(cfg);
    let mut map = client_config_extras_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((weak, extras)) = map.get_mut(&(Arc::as_ptr(cfg) as usize))
        && std::sync::Weak::ptr_eq(weak, &weak_cfg)
    {
        extras.ktls = ktls;
        return;
    }
    if map.len() > 64 {
        map.retain(|_, (weak, _)| weak.strong_count() > 0);
    }
    map.insert(
        Arc::as_ptr(cfg) as usize,
        (
            weak_cfg,
            ClientConfigExtras {
                ktls,
                vision_flow: false,
            },
        ),
    );
}

pub fn mark_client_config_vision(cfg: &Arc<ClientConfig>) {
    let weak_cfg = Arc::downgrade(cfg);
    let mut map = client_config_extras_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((weak, extras)) = map.get_mut(&(Arc::as_ptr(cfg) as usize))
        && std::sync::Weak::ptr_eq(weak, &weak_cfg)
    {
        extras.vision_flow = true;
        return;
    }
    if map.len() > 64 {
        map.retain(|_, (weak, _)| weak.strong_count() > 0);
    }
    map.insert(
        Arc::as_ptr(cfg) as usize,
        (
            weak_cfg,
            ClientConfigExtras {
                ktls: KtlsPlan::default(),
                vision_flow: true,
            },
        ),
    );
}

#[must_use]
pub fn lookup_client_config_extras(cfg: &Arc<ClientConfig>) -> ClientConfigExtras {
    let weak_cfg = Arc::downgrade(cfg);
    let map = client_config_extras_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get(&(Arc::as_ptr(cfg) as usize))
        .filter(|(weak, _)| std::sync::Weak::ptr_eq(weak, &weak_cfg))
        .map_or_else(ClientConfigExtras::default, |(_, extras)| *extras)
}

