// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use weneed_config_adapter::{
    KtlsPlan, RawTlsServerPlan, ServerCertEntryPlan, ServerEchKeyEntry, ServerEchSource,
    TlsKeyExchangePreference,
};

use crate::tls_client_auth::{
    ClientCertRejected, ClientCertificateAdmission, ClientCertificateVerifier,
};

use super::client::SslKeyLogFile;
use super::material::{
    CERTIFICATE_FILE_LIMIT, CHAIN_LIMIT, PRIVATE_KEY_FILE_LIMIT, certificates, pem_sections,
    static_material,
};
use super::{RawTlsConfigError, versions};

/// Prepares a `rustls` `ServerConfig` from `plan`.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if certificate/key material, client auth, ECH, or TLS
/// configuration parameters are invalid.
pub fn prepared_server(
    plan: &RawTlsServerPlan,
) -> Result<Arc<ServerConfig>, RawTlsConfigError> {
    prepared_server_with_admission(plan).map(|server| server.config)
}

#[derive(Clone)]
pub enum PreparedClientAuth {
    Static(Arc<ClientCertificateVerifier>),
    Live(Arc<crate::live_reload::LiveClientCertVerifier>),
}

impl PreparedClientAuth {
    /// Digest of the currently effective client certificate admission policy.
    #[must_use]
    pub fn policy_digest(&self) -> [u8; 32] {
        match self {
            Self::Static(verifier) => verifier.policy_digest(),
            Self::Live(verifier) => verifier.current_verifier().policy_digest(),
        }
    }
}

#[derive(Clone)]
enum PreparedLeafEntry {
    Fixed(Arc<rustls::sign::CertifiedKey>),
    Live(Arc<crate::live_reload::LiveServerCertResolver>),
    ProviderTag(Box<str>),
}

#[derive(Clone, Default)]
pub struct ServerConfigExtras {
    pub watched_ech: Option<Arc<crate::live_reload::WatchedServerEchFile>>,
    pub inline_ech: Option<Arc<ServerEchKeySet>>,
    pub ktls: KtlsPlan,
    pub vision_flow: bool,
    pub client_auth: Option<PreparedClientAuth>,
    pub registry: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
}

type ServerConfigExtrasMap =
    std::collections::HashMap<usize, (std::sync::Weak<ServerConfig>, ServerConfigExtras)>;

fn server_config_extras_store() -> &'static std::sync::Mutex<ServerConfigExtrasMap> {
    static STORE: std::sync::OnceLock<std::sync::Mutex<ServerConfigExtrasMap>> =
        std::sync::OnceLock::new();
    STORE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub fn register_server_config_extras(cfg: &Arc<ServerConfig>, extras: ServerConfigExtras) {
    let mut map = server_config_extras_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if map.len() > 64 {
        map.retain(|_, (weak, _)| weak.strong_count() > 0);
    }
    map.insert(Arc::as_ptr(cfg) as usize, (Arc::downgrade(cfg), extras));
}

pub fn lookup_server_config_extras(cfg: &Arc<ServerConfig>) -> Option<ServerConfigExtras> {
    let weak_cfg = Arc::downgrade(cfg);
    let map = server_config_extras_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.get(&(Arc::as_ptr(cfg) as usize))
        .filter(|(weak, _)| std::sync::Weak::ptr_eq(weak, &weak_cfg))
        .map(|(_, extras)| extras.clone())
}

pub fn mark_server_config_vision(cfg: &Arc<ServerConfig>) {
    let weak_cfg = Arc::downgrade(cfg);
    let mut map = server_config_extras_store()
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
            ServerConfigExtras {
                vision_flow: true,
                ..ServerConfigExtras::default()
            },
        ),
    );
}

#[derive(Debug)]
pub struct ScopedAddrCertResolver {
    pub inner: Arc<dyn rustls::server::ResolvesServerCert>,
    pub peer_ip: Option<IpAddr>,
    pub local_ip: Option<IpAddr>,
}

impl rustls::server::ResolvesServerCert for ScopedAddrCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let _guard = enter_tls_handshake_addrs(self.peer_ip, self.local_ip);
        self.inner.resolve(client_hello)
    }
}

/// Non-REALITY ordinary TLS server default key-exchange group list in
/// cryptographic-strength descending order (hybrid PQ ahead of pure PQ).
fn default_server_kx_groups(fips: bool) -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = vec![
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
    if fips {
        groups.retain(|group| group.fips());
    }
    groups
}

fn server_crypto_provider(
    plan: &RawTlsServerPlan,
) -> Result<Arc<rustls::crypto::CryptoProvider>, RawTlsConfigError> {
    let mut selected = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(suites) = plan.tls12_cipher_suites() {
        let needs_legacy = suites.iter().any(|requested| {
            let code = requested.wire_code();
            !selected
                .cipher_suites
                .iter()
                .any(|cs| u16::from(cs.suite()) == code)
        });
        if needs_legacy {
            selected = rustls::crypto::aws_lc_rs::with_tls12_legacy(selected)
                .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
        }
    }
    if let Some(groups) = plan.key_exchange_groups() {
        let mut ordered = Vec::with_capacity(groups.len());
        for requested in groups {
            let named = rustls::NamedGroup::from(requested.wire_code());
            let impl_group = selected
                .kx_groups
                .iter()
                .find(|g| g.name() == named)
                .copied()
                .or_else(|| crate::browser_tls::aws_kx_group_for_name(named))
                .ok_or(RawTlsConfigError::TlsConfiguration)?;
            if selected.fips() && !impl_group.fips() {
                return Err(RawTlsConfigError::TlsConfiguration);
            }
            ordered.push(impl_group);
        }
        selected.kx_groups = ordered;
    } else {
        selected.kx_groups = default_server_kx_groups(selected.fips());
    }
    if let Some(suites) = plan.tls12_cipher_suites() {
        let mut filtered: Vec<rustls::SupportedCipherSuite> = selected
            .cipher_suites
            .iter()
            .copied()
            .filter(|cs| cs.version().version == rustls::ProtocolVersion::TLSv1_3)
            .collect();
        for requested in suites {
            let found = selected
                .cipher_suites
                .iter()
                .copied()
                .find(|cs| u16::from(cs.suite()) == requested.wire_code())
                .ok_or(RawTlsConfigError::TlsConfiguration)?;
            if found.version().version != rustls::ProtocolVersion::TLSv1_2
                || (selected.fips() && !found.fips())
            {
                return Err(RawTlsConfigError::TlsConfiguration);
            }
            filtered.push(found);
        }
        selected.cipher_suites = filtered;
    }
    Ok(Arc::new(selected))
}

fn select_server_ech_hpke_suites(
    entry: &ServerEchKeyEntry,
) -> Vec<&'static dyn rustls::crypto::hpke::Hpke> {
    let raw = entry.raw_config();
    let Some(body) = raw.get(4..) else {
        return Vec::new();
    };
    let Some((&[_, _, _, pk_hi, pk_lo], after_pk_len)) = body.split_first_chunk::<5>() else {
        return Vec::new();
    };
    let pk_len = usize::from(u16::from_be_bytes([pk_hi, pk_lo]));
    let Some(after_pk) = after_pk_len.get(pk_len..) else {
        return Vec::new();
    };
    let Some((&[s_hi, s_lo], suite_tail)) = after_pk.split_first_chunk::<2>() else {
        return Vec::new();
    };
    let suites_len = usize::from(u16::from_be_bytes([s_hi, s_lo]));
    let Some(suites_bytes) = suite_tail.get(..suites_len) else {
        return Vec::new();
    };
    let kem_id = entry.kem_id();
    let mut matched = Vec::new();
    let (chunks, _) = suites_bytes.as_chunks::<4>();
    for &[k0, k1, a0, a1] in chunks {
        let kdf_id = u16::from_be_bytes([k0, k1]);
        let aead_id = u16::from_be_bytes([a0, a1]);
        if let Some(hpke) = rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES
            .iter()
            .find(|hpke| {
                let s = hpke.suite();
                u16::from(s.kem) == kem_id
                    && u16::from(s.sym.kdf_id) == kdf_id
                    && u16::from(s.sym.aead_id) == aead_id
            })
            && !matched
                .iter()
                .any(|existing: &&'static dyn rustls::crypto::hpke::Hpke| {
                    existing.suite() == hpke.suite()
                })
        {
            matched.push(*hpke);
        }
    }
    matched
}

#[derive(Clone, Debug)]
pub struct ServerEchKeyEntryConfig {
    pub config_id: u8,
    pub kdf_id: u16,
    pub aead_id: u16,
    pub config: Arc<rustls::server::ServerEchConfig>,
}

#[derive(Clone, Debug)]
pub struct ServerEchKeySet {
    pub primary: Arc<rustls::server::ServerEchConfig>,
    pub candidates: Arc<[ServerEchKeyEntryConfig]>,
}

impl ServerEchKeySet {
    #[must_use]
    pub fn select_for_hello(
        &self,
        raw_hello: Option<&[u8]>,
    ) -> Arc<rustls::server::ServerEchConfig> {
        if let Some(hello) = raw_hello
            && let Some((config_id, kdf_id, aead_id)) =
                extract_outer_client_hello_ech_selector(hello)
            && let Some(found) = self.candidates.iter().find(|cand| {
                cand.config_id == config_id && cand.kdf_id == kdf_id && cand.aead_id == aead_id
            })
        {
            return Arc::clone(&found.config);
        }
        Arc::clone(&self.primary)
    }
}

/// Extracts `(config_id, kdf_id, aead_id)` from the `encrypted_client_hello` (`0xfe0d`,
/// outer type `0x00`) extension of a recorded plaintext TLS `ClientHelloOuter` record stream.
#[must_use]
pub fn extract_outer_client_hello_ech_selector(raw_tls_records: &[u8]) -> Option<(u8, u16, u16)> {
    let mut handshake = Vec::new();
    let mut records = raw_tls_records;
    while let Some((&[rec_type, _, _, len_hi, len_lo], rest)) = records.split_first_chunk::<5>() {
        let rec_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        let (payload, remaining) = rest.split_at_checked(rec_len)?;
        records = remaining;
        if rec_type == 22 {
            handshake.extend_from_slice(payload);
            if let Some(&[_, h1, h2, h3]) = handshake.first_chunk::<4>() {
                let hs_len =
                    (usize::from(h1) << 16) | (usize::from(h2) << 8) | usize::from(h3);
                if handshake.len() >= 4 + hs_len {
                    break;
                }
            }
        }
    }
    let (&[1, h1, h2, h3], hs_tail) = handshake.split_first_chunk::<4>()? else {
        return None;
    };
    let hs_len = (usize::from(h1) << 16) | (usize::from(h2) << 8) | usize::from(h3);
    let body = hs_tail.get(..hs_len)?;
    // legacy_version (2) + random (32)
    let mut off = 34usize;
    let sid_len = usize::from(*body.get(off)?);
    off = off.checked_add(1)?.checked_add(sid_len)?;
    let cs_len = usize::from(u16::from_be_bytes([*body.get(off)?, *body.get(off + 1)?]));
    off = off.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = usize::from(*body.get(off)?);
    off = off.checked_add(1)?.checked_add(comp_len)?;
    let total_extensions_len =
        usize::from(u16::from_be_bytes([*body.get(off)?, *body.get(off + 1)?]));
    off = off.checked_add(2)?;
    let mut exts = body.get(off..off.checked_add(total_extensions_len)?)?;
    while let Some((&[et0, et1, el0, el1], after_hdr)) = exts.split_first_chunk::<4>() {
        let ext_type = u16::from_be_bytes([et0, et1]);
        let ext_len = usize::from(u16::from_be_bytes([el0, el1]));
        let (ext_data, rest_exts) = after_hdr.split_at_checked(ext_len)?;
        exts = rest_exts;
        // RFC 9849 encrypted_client_hello extension (0xfe0d), ECHClientHelloType::outer (0x00):
        // type(1) || cipher_suite { kdf_id(2), aead_id(2) } || config_id(1) || enc(...) || payload(...)
        if ext_type == 0xfe0d
            && let Some(&[0x00, k0, k1, a0, a1, config_id]) = ext_data.first_chunk::<6>()
        {
            let kdf_id = u16::from_be_bytes([k0, k1]);
            let aead_id = u16::from_be_bytes([a0, a1]);
            return Some((config_id, kdf_id, aead_id));
        }
    }
    None
}

/// Builds a `ServerEchKeySet` covering all HPKE suites declared by `entries`.
///
/// # Errors
///
/// Returns [`RawTlsConfigError::TlsConfiguration`] if `entries` is empty or any entry
/// has malformed ECH config bytes, unsupported HPKE suites, or invalid key material.
pub fn build_rustls_server_ech_set(
    entries: &[ServerEchKeyEntry],
    retry_config_list: &[u8],
) -> Result<Arc<ServerEchKeySet>, RawTlsConfigError> {
    if entries.is_empty() {
        return Err(RawTlsConfigError::TlsConfiguration);
    }
    let mut candidates = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw_cfg = entry.raw_config();
        let config_id = *raw_cfg
            .get(4)
            .ok_or(RawTlsConfigError::TlsConfiguration)?;
        let cfg_len =
            u16::try_from(raw_cfg.len()).map_err(|_| RawTlsConfigError::TlsConfiguration)?;
        let mut single_list = Vec::with_capacity(2 + raw_cfg.len());
        single_list.extend_from_slice(&cfg_len.to_be_bytes());
        single_list.extend_from_slice(raw_cfg);
        let suites = select_server_ech_hpke_suites(entry);
        if suites.is_empty() {
            return Err(RawTlsConfigError::TlsConfiguration);
        }
        for hpke_suite in suites {
            let private_key =
                rustls::crypto::hpke::HpkePrivateKey::from(entry.private_key().to_vec());
            let server_ech = rustls::server::ServerEchConfig::from_config_list_bytes(
                &single_list,
                hpke_suite,
                private_key,
                Some(retry_config_list),
                None,
            )
            .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
            let suite = hpke_suite.suite();
            candidates.push(ServerEchKeyEntryConfig {
                config_id,
                kdf_id: u16::from(suite.sym.kdf_id),
                aead_id: u16::from(suite.sym.aead_id),
                config: Arc::new(server_ech),
            });
        }
    }
    let primary = Arc::clone(
        &candidates
            .first()
            .ok_or(RawTlsConfigError::TlsConfiguration)?
            .config,
    );
    Ok(Arc::new(ServerEchKeySet {
        primary,
        candidates: Arc::from(candidates),
    }))
}

/// Builds the primary `rustls::server::ServerEchConfig` from `entries`.
///
/// # Errors
///
/// Returns [`RawTlsConfigError::TlsConfiguration`] if building the ECH key set fails.
pub fn build_rustls_server_ech(
    entries: &[ServerEchKeyEntry],
    retry_config_list: &[u8],
) -> Result<Arc<rustls::server::ServerEchConfig>, RawTlsConfigError> {
    build_rustls_server_ech_set(entries, retry_config_list).map(|set| Arc::clone(&set.primary))
}

#[derive(Clone)]
pub struct PreparedServerTls {
    pub config: Arc<ServerConfig>,
    pub client_auth: Option<PreparedClientAuth>,
    pub inplace_acme_tags: Arc<[Box<str>]>,
    pub reject_unknown_sni: bool,
    pub registry: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
    entries: Arc<[PreparedLeafEntry]>,
}

/// Lightweight TLS server endpoint bundling `ServerConfig`, in-place ACME tags, and reload registry.
#[derive(Clone)]
pub struct ServerTlsEndpoint {
    pub config: Arc<ServerConfig>,
    pub inplace_acme_tags: Arc<[Box<str>]>,
    pub reject_unknown_sni: bool,
    pub registry: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
}

impl From<Arc<ServerConfig>> for ServerTlsEndpoint {
    fn from(config: Arc<ServerConfig>) -> Self {
        Self {
            config,
            inplace_acme_tags: Arc::from([]),
            reject_unknown_sni: false,
            registry: crate::live_reload::current_registry(),
        }
    }
}

std::thread_local! {
    static TLS_HANDSHAKE_ADDRS: std::cell::Cell<(Option<IpAddr>, Option<IpAddr>)> =
        const { std::cell::Cell::new((None, None)) };
}

pub struct TlsHandshakeAddrGuard {
    prev: (Option<IpAddr>, Option<IpAddr>),
}

impl Drop for TlsHandshakeAddrGuard {
    fn drop(&mut self) {
        TLS_HANDSHAKE_ADDRS.with(|cell| cell.set(self.prev));
    }
}

#[must_use]
pub fn enter_tls_handshake_addrs(
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
) -> TlsHandshakeAddrGuard {
    let prev = TLS_HANDSHAKE_ADDRS.with(|cell| {
        cell.replace((
            peer_ip.map(|ip| ip.to_canonical()),
            local_ip.map(|ip| ip.to_canonical()),
        ))
    });
    TlsHandshakeAddrGuard { prev }
}

#[must_use]
pub fn current_tls_handshake_addrs() -> (Option<IpAddr>, Option<IpAddr>) {
    TLS_HANDSHAKE_ADDRS.with(std::cell::Cell::get)
}

#[derive(Clone)]
enum ResolvedCertSource {
    Static(StaticEntrySource),
    Provider { tag: Box<str> },
}

#[derive(Clone)]
enum StaticEntrySource {
    Fixed(Arc<rustls::sign::CertifiedKey>),
    Live(Arc<crate::live_reload::LiveServerCertResolver>),
}

impl StaticEntrySource {
    fn current(&self) -> Arc<rustls::sign::CertifiedKey> {
        match self {
            Self::Fixed(k) => Arc::clone(k),
            Self::Live(live) => live.current_certified_key(),
        }
    }
}

struct MultiServerCertResolver {
    entries: Vec<ResolvedCertSource>,
    reject_unknown_sni: bool,
    registry: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
}

impl fmt::Debug for MultiServerCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiServerCertResolver")
            .field("entry_count", &self.entries.len())
            .field("reject_unknown_sni", &self.reject_unknown_sni)
            .finish_non_exhaustive()
    }
}

/// Match specificity rank for server certificate selection (`exact > wildcard > localCa`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CertMatchRank {
    /// Dynamic `localCa` leaf signing (invoked only if no static/ACME/OriginCA cert matched).
    LocalCa,
    /// Single-label wildcard match `*.<suffix>` (longer suffix wins over shorter suffix).
    Wildcard(usize),
    /// Exact DNS SAN/CN or exact IP SAN match.
    Exact,
}

impl rustls::server::ResolvesServerCert for MultiServerCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = client_hello.server_name();
        let (peer_ip, local_ip) = current_tls_handshake_addrs();
        let backend = self
            .registry
            .as_ref()
            .and_then(|r| r.cert_backend().cloned())
            .or_else(|| crate::live_reload::current_registry().and_then(|r| r.cert_backend().cloned()));

        // Pass 1: Match static/direct and non-localCa providers strictly by rank:
        // exact domain/IP > wildcard (longer suffix first) > declaration order.
        let mut best: Option<(CertMatchRank, Arc<rustls::sign::CertifiedKey>)> = None;
        let match_local_ip = if sni.is_some() { None } else { local_ip };
        for entry in &self.entries {
            match entry {
                ResolvedCertSource::Static(src) => {
                    let ck = src.current();
                    let Some(leaf) = ck.cert.first() else {
                        continue;
                    };
                    let Some(rank) = cert_match_rank(leaf.as_ref(), sni, match_local_ip) else {
                        continue;
                    };
                    if rank == CertMatchRank::Exact {
                        return Some(ck);
                    }
                    if best.as_ref().is_none_or(|(best_rank, _)| rank > *best_rank) {
                        best = Some((rank, ck));
                    }
                }
                ResolvedCertSource::Provider { tag } => {
                    if let Some(ref b) = backend {
                        if b.is_local_ca_provider(tag) {
                            continue;
                        }
                        if let Some((rank, ck)) = b.resolve_provider_ranked(tag, sni, peer_ip, local_ip) {
                            if rank == CertMatchRank::Exact {
                                return Some(ck);
                            }
                            if best.as_ref().is_none_or(|(best_rank, _)| rank > *best_rank) {
                                best = Some((rank, ck));
                            }
                        }
                    }
                }
            }
        }
        if let Some((_, ck)) = best {
            return Some(ck);
        }

        // Pass 2: Fall back to dynamic `localCa` providers only after all static/ACME/OriginCA
        // entries failed to match, avoiding unnecessary dynamic leaf signing.
        if let Some(ref b) = backend {
            for entry in &self.entries {
                if let ResolvedCertSource::Provider { tag } = entry
                    && b.is_local_ca_provider(tag)
                    && let Some(ck) = b.resolve_provider(tag, sni, peer_ip, local_ip)
                {
                    return Some(ck);
                }
            }
        }

        if self.reject_unknown_sni {
            return None;
        }

        for entry in &self.entries {
            match entry {
                ResolvedCertSource::Static(src) => return Some(src.current()),
                ResolvedCertSource::Provider { tag } => {
                    if let Some(ref b) = backend
                        && let Some(ck) = b.fallback_provider(tag, peer_ip)
                    {
                        return Some(ck);
                    }
                }
            }
        }
        None
    }
}

#[must_use]
pub fn cert_match_rank(
    leaf_der: &[u8],
    sni: Option<&str>,
    local_ip: Option<IpAddr>,
) -> Option<CertMatchRank> {
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(leaf_der) else {
        return None;
    };
    let san_ext = parsed
        .subject_alternative_name()
        .ok()
        .flatten();
    if let Some(host) = sni {
        let host_norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = host_norm.parse::<IpAddr>() {
            return san_contains_ip(san_ext.as_ref().map(|e| e.value), ip)
                .then_some(CertMatchRank::Exact);
        }
        if let Some(san) = san_ext {
            let mut best: Option<CertMatchRank> = None;
            for gn in &san.value.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(dns) = gn
                    && let Some(rank) = dns_pattern_match_rank(dns, &host_norm)
                {
                    if rank == CertMatchRank::Exact {
                        return Some(CertMatchRank::Exact);
                    }
                    if best.is_none_or(|b| rank > b) {
                        best = Some(rank);
                    }
                }
            }
            return best;
        }
        // RFC 6125 fallback to CN only when SAN is absent
        let mut best: Option<CertMatchRank> = None;
        for attr in parsed.subject().iter_common_name() {
            if let Ok(cn) = attr.as_str()
                && let Some(rank) = dns_pattern_match_rank(cn, &host_norm)
            {
                if rank == CertMatchRank::Exact {
                    return Some(CertMatchRank::Exact);
                }
                if best.is_none_or(|b| rank > b) {
                    best = Some(rank);
                }
            }
        }
        return best;
    }
    if let Some(ip) = local_ip {
        return san_contains_ip(san_ext.as_ref().map(|e| e.value), ip.to_canonical())
            .then_some(CertMatchRank::Exact);
    }
    None
}

#[must_use]
pub fn cert_matches_server_name_or_ip(
    leaf_der: &[u8],
    sni: Option<&str>,
    local_ip: Option<IpAddr>,
) -> bool {
    cert_match_rank(leaf_der, sni, local_ip).is_some()
}

fn san_contains_ip(
    san: Option<&x509_parser::extensions::SubjectAlternativeName<'_>>,
    ip: IpAddr,
) -> bool {
    let Some(san) = san else {
        return false;
    };
    let canon = ip.to_canonical();
    let target: &[u8] = match &canon {
        IpAddr::V4(v4) => &v4.octets(),
        IpAddr::V6(v6) => &v6.octets(),
    };
    san.general_names.iter().any(|gn| match gn {
        x509_parser::extensions::GeneralName::IPAddress(bytes) => *bytes == target,
        _ => false,
    })
}

fn dns_pattern_match_rank(pattern: &str, host_lower: &str) -> Option<CertMatchRank> {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat == host_lower {
        return Some(CertMatchRank::Exact);
    }
    if let Some(suffix) = pat.strip_prefix("*.")
        && let Some((first_label, rest)) = host_lower.split_once('.')
        && !first_label.is_empty()
        && rest == suffix
    {
        return Some(CertMatchRank::Wildcard(suffix.len()));
    }
    None
}

pub enum AcceptSyncServerTlsOutcome {
    Established(Box<rustls::ServerConnection>),
    AcmeChallengeServed,
}

fn read_sync_client_hello(
    socket: &mut std::net::TcpStream,
    record_hello: bool,
    deadline: std::time::Instant,
    is_cancelled: &dyn Fn() -> bool,
) -> io::Result<(rustls::server::Accepted, Option<Vec<u8>>)> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut recorded_hello = record_hello.then(|| Vec::with_capacity(2048));
    loop {
        if is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "TLS handshake cancelled",
            ));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake timed out reading ClientHello",
            ));
        }
        let slice = remaining.min(std::time::Duration::from_millis(25));
        let _ = socket.set_read_timeout(Some(slice));
        let mut buf = [0u8; 4096];
        let n = match socket.read(&mut buf) {
            Ok(n) => n,
            Err(err)
                if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading TLS ClientHello",
            ));
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short buffer reading TLS ClientHello",
            ));
        };
        if let Some(ref mut raw) = recorded_hello {
            if raw.len().saturating_add(n) > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS ClientHello exceeds 64 KiB",
                ));
            }
            raw.extend_from_slice(chunk);
        }
        let mut cursor = io::Cursor::new(chunk);
        while usize::try_from(cursor.position()).is_ok_and(|pos| pos < n) {
            acceptor
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => return Ok((accepted, recorded_hello)),
            Ok(None) => {}
            Err((err, mut alert)) => {
                let _ = socket.set_write_timeout(Some(remaining));
                let _ = alert.write_all(socket);
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
    }
}

fn resolve_sync_acme_alpn01(
    endpoint: &ServerTlsEndpoint,
    sni: Option<&str>,
    local_ip: Option<IpAddr>,
    listener_addr: Option<SocketAddr>,
) -> Option<(Arc<ServerConfig>, Box<dyn std::any::Any + Send + Sync>)> {
    let looked_up = if endpoint.inplace_acme_tags.is_empty() && endpoint.registry.is_none() {
        crate::live_reload::LiveReloadRegistry::lookup_acme_for_server_config(&endpoint.config)
    } else {
        None
    };
    let (effective_reg, effective_tags): (
        Option<&crate::live_reload::LiveReloadRegistry>,
        &[Box<str>],
    ) = match &looked_up {
        Some((reg, tags)) => (Some(reg.as_ref()), tags.as_ref()),
        None => (
            endpoint.registry.as_deref(),
            endpoint.inplace_acme_tags.as_ref(),
        ),
    };
    let backend = (!effective_tags.is_empty())
        .then(|| {
            effective_reg
                .and_then(|r| r.cert_backend().cloned())
                .or_else(|| {
                    crate::live_reload::current_registry().and_then(|r| r.cert_backend().cloned())
                })
        })
        .flatten()?;
    backend.resolve_alpn01_challenge(effective_tags, sni, local_ip, listener_addr)
}

/// Accepts a synchronous server TLS handshake over a std `TcpStream`, handling in-place
/// `acme-tls/1` validation challenges cleanly before handing `ServerConnection` to mio.
///
/// # Errors
///
/// Returns an `io::Error` if the handshake is cancelled, times out, hits EOF, or fails
/// TLS parsing/protocol validation.
pub fn accept_server_tls_sync(
    socket: &mut std::net::TcpStream,
    endpoint: &ServerTlsEndpoint,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    listener_addr: Option<SocketAddr>,
    deadline: std::time::Instant,
    is_cancelled: &dyn Fn() -> bool,
) -> io::Result<AcceptSyncServerTlsOutcome> {
    let _ = socket.set_nonblocking(false);
    let (accepted, recorded_hello) = read_sync_client_hello(
        socket,
        endpoint.config.ech_config.is_some(),
        deadline,
        is_cancelled,
    )?;

    let ch = accepted.client_hello();
    let is_acme_alpn = ch
        .alpn()
        .is_some_and(|mut protocols| protocols.any(|proto| proto == b"acme-tls/1"));
    if is_acme_alpn
        && let Some((chal_cfg, _l06_guard)) =
            resolve_sync_acme_alpn01(endpoint, ch.server_name(), local_ip, listener_addr)
    {
        let mut conn = match accepted.into_connection(chal_cfg) {
            Ok(conn) => conn,
            Err((err, mut alert)) => {
                let _ = alert.write_all(socket);
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        };
        let stream = rustls::Stream::new(&mut conn, socket);
        while stream.conn.is_handshaking() {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tls-alpn-01 timed out",
                ));
            }
            let _ = stream.sock.set_read_timeout(Some(remaining));
            let _ = stream.sock.set_write_timeout(Some(remaining));
            stream.conn.complete_io(stream.sock)?;
        }
        stream.conn.send_close_notify();
        let _ = stream.conn.write_tls(stream.sock);
        return Ok(AcceptSyncServerTlsOutcome::AcmeChallengeServed);
    }

    let active_cfg = refresh_server_config_ech_for_hello(&endpoint.config, recorded_hello.as_deref());
    let conn = if let Some(raw_hello) = recorded_hello {
        drop(accepted);
        let mut conn = rustls::ServerConnection::new(active_cfg)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut cursor = io::Cursor::new(raw_hello.as_slice());
        while usize::try_from(cursor.position()).is_ok_and(|pos| pos < raw_hello.len()) {
            let read_n = conn
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let proc_res = {
                let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
                conn.process_new_packets()
            };
            if let Err(err) = proc_res {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                let _ = socket.set_write_timeout(Some(remaining.max(std::time::Duration::from_millis(25))));
                while conn.wants_write() {
                    match conn.write_tls(socket) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
            if read_n == 0 {
                break;
            }
        }
        conn
    } else {
        let conn_res = {
            let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
            accepted.into_connection(active_cfg)
        };
        match conn_res {
            Ok(conn) => conn,
            Err((err, mut alert)) => {
                let _ = alert.write_all(socket);
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
    };
    Ok(AcceptSyncServerTlsOutcome::Established(Box::new(conn)))
}

/// Convenience wrapper around [`accept_server_tls_sync`] for a bare `Arc<ServerConfig>`.
///
/// # Errors
///
/// Propagates any handshake, timeout, cancellation, or I/O error from [`accept_server_tls_sync`].
pub fn accept_server_tls_for_config_sync(
    socket: &mut std::net::TcpStream,
    config: &Arc<ServerConfig>,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    listener_addr: Option<SocketAddr>,
    deadline: std::time::Instant,
    is_cancelled: &dyn Fn() -> bool,
) -> io::Result<AcceptSyncServerTlsOutcome> {
    let endpoint = ServerTlsEndpoint {
        config: Arc::clone(config),
        inplace_acme_tags: Arc::from([]),
        reject_unknown_sni: false,
        registry: None,
    };
    accept_server_tls_sync(
        socket,
        &endpoint,
        peer_ip,
        local_ip,
        listener_addr,
        deadline,
        is_cancelled,
    )
}

#[must_use]
pub fn refresh_server_config_ech(cfg: &Arc<ServerConfig>) -> Arc<ServerConfig> {
    refresh_server_config_ech_for_hello(cfg, None)
}

#[must_use]
pub fn refresh_server_config_ech_for_hello(
    cfg: &Arc<ServerConfig>,
    raw_hello: Option<&[u8]>,
) -> Arc<ServerConfig> {
    let Some(extras) = lookup_server_config_extras(cfg) else {
        return Arc::clone(cfg);
    };
    let key_set = if let Some(watched) = extras.watched_ech {
        watched.snapshot_key_set()
    } else if let Some(inline) = extras.inline_ech {
        inline
    } else {
        return Arc::clone(cfg);
    };
    let latest = key_set.select_for_hello(raw_hello);
    if cfg
        .ech_config
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, &latest))
    {
        return Arc::clone(cfg);
    }
    let mut cloned = (**cfg).clone();
    cloned.ech_config = Some(latest);
    let rebound = Arc::new(cloned);
    rebind_acme_server_config(cfg, &rebound);
    rebound
}

/// Derives an HTTP/3 `Arc<ServerConfig>` from `base` without detaching live-reload extras
/// or overwriting generation-gated session storage/ticketer state.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if creating a fresh TLS session ticketer fails.
pub fn clone_server_config_for_h3(
    base: &Arc<ServerConfig>,
    mixed: bool,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<Arc<ServerConfig>, RawTlsConfigError> {
    let mut cloned = (**base).clone();
    if mixed {
        cloned.alpn_protocols.retain(|a| a == b"h3");
        if cloned.session_storage.can_cache() && cloned.ticketer.enabled() {
            let reg = registry
                .cloned()
                .or_else(crate::live_reload::current_registry);
            if let Some(reg) = reg {
                let cert_gen = Some(reg.server_cert_gen_handle());
                let client_auth_gen = Some(reg.server_client_auth_gen_handle());
                cloned.session_storage = Arc::new(crate::live_reload::GenerationSessionStorage::new(
                    cert_gen.clone(),
                    client_auth_gen.clone(),
                ));
                cloned.ticketer = Arc::new(crate::live_reload::GenerationTicketer::new(
                    cert_gen,
                    client_auth_gen,
                )?);
            } else {
                cloned.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
                cloned.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()
                    .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
            }
        }
    } else if !cloned.alpn_protocols.iter().any(|a| a == b"h3") {
        cloned.alpn_protocols = vec![b"h3".to_vec()];
    }
    let rebound = Arc::new(cloned);
    rebind_acme_server_config(base, &rebound);
    Ok(rebound)
}

pub fn rebind_acme_server_config(old_cfg: &Arc<ServerConfig>, new_cfg: &Arc<ServerConfig>) {
    if let Some((reg, tags)) = crate::live_reload::LiveReloadRegistry::lookup_acme_for_server_config(old_cfg) {
        reg.register_server_config_acme_tags(new_cfg, tags);
    }
    if let Some(extras) = lookup_server_config_extras(old_cfg) {
        register_server_config_extras(new_cfg, extras);
    }
}

impl PreparedServerTls {
    #[must_use]
    pub fn current_config(&self) -> Arc<ServerConfig> {
        refresh_server_config_ech(&self.config)
    }

    #[must_use]
    pub fn with_alpn(mut self, alpn: Vec<Vec<u8>>) -> Self {
        let mut cloned = (*self.current_config()).clone();
        cloned.alpn_protocols = alpn;
        let rebound = Arc::new(cloned);
        rebind_acme_server_config(&self.config, &rebound);
        self.config = rebound;
        self
    }

    /// Derives an HTTP/3 `PreparedServerTls` from this server TLS configuration.
    ///
    /// # Errors
    ///
    /// Propagates any error from [`clone_server_config_for_h3`].
    pub fn for_h3(&self, mixed: bool) -> Result<Self, RawTlsConfigError> {
        let mut cloned = self.clone();
        cloned.config =
            clone_server_config_for_h3(&self.config, mixed, self.registry.as_ref())?;
        Ok(cloned)
    }

    #[must_use]
    pub fn endpoint(&self) -> ServerTlsEndpoint {
        ServerTlsEndpoint {
            config: self.current_config(),
            inplace_acme_tags: Arc::clone(&self.inplace_acme_tags),
            reject_unknown_sni: self.reject_unknown_sni,
            registry: self.registry.clone(),
        }
    }

    #[must_use]
    pub fn current_leaf_der(&self) -> Option<CertificateDer<'static>> {
        let backend = self
            .registry
            .as_ref()
            .and_then(|r| r.cert_backend().cloned())
            .or_else(|| {
                crate::live_reload::current_registry().and_then(|r| r.cert_backend().cloned())
            });
        for entry in self.entries.iter() {
            match entry {
                PreparedLeafEntry::Fixed(k) => {
                    if let Some(c) = k.cert.first() {
                        return Some(c.clone());
                    }
                }
                PreparedLeafEntry::Live(live) => {
                    if let Some(c) = live.current_leaf_der() {
                        return Some(c);
                    }
                }
                PreparedLeafEntry::ProviderTag(tag) => {
                    if let Some(c) = backend.as_ref().and_then(|b| b.provider_current_leaf(tag)) {
                        return Some(c);
                    }
                }
            }
        }
        None
    }

    #[must_use]
    pub fn matches_sni_or_local_ip(
        &self,
        sni: Option<&str>,
        local_ip: Option<IpAddr>,
    ) -> bool {
        let backend = self
            .registry
            .as_ref()
            .and_then(|r| r.cert_backend().cloned())
            .or_else(|| {
                crate::live_reload::current_registry().and_then(|r| r.cert_backend().cloned())
            });
        for entry in self.entries.iter() {
            match entry {
                PreparedLeafEntry::Fixed(k) => {
                    if let Some(leaf) = k.cert.first()
                        && cert_matches_server_name_or_ip(leaf.as_ref(), sni, local_ip)
                    {
                        return true;
                    }
                }
                PreparedLeafEntry::Live(live) => {
                    if let Some(leaf) = live.current_leaf_der()
                        && cert_matches_server_name_or_ip(leaf.as_ref(), sni, local_ip)
                    {
                        return true;
                    }
                }
                PreparedLeafEntry::ProviderTag(tag) => {
                    if let Some(ref b) = backend
                        && b.provider_matches_sni_or_local_ip(tag, sni, local_ip)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Evaluates post-handshake client-certificate admission for `peer`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientCertRejected`] when client-certificate admission rejects the peer chain.
    pub fn client_admission(
        &self,
        peer: Option<&[CertificateDer<'static>]>,
    ) -> Result<ClientCertificateAdmission, ClientCertRejected> {
        admit_for_client_auth(self.client_auth.as_ref(), self.registry.as_ref(), peer)
    }
}

/// Evaluates post-handshake client-certificate admission for a `ServerConfig` registered with extras.
///
/// # Errors
///
/// Returns [`ClientCertRejected`] when client-certificate admission rejects the peer chain.
pub fn client_admission_for_server_config(
    cfg: &Arc<ServerConfig>,
    peer: Option<&[CertificateDer<'static>]>,
) -> Result<ClientCertificateAdmission, ClientCertRejected> {
    let Some(extras) = lookup_server_config_extras(cfg) else {
        return Ok(ClientCertificateAdmission::default());
    };
    admit_for_client_auth(extras.client_auth.as_ref(), extras.registry.as_ref(), peer)
}

fn admit_for_client_auth(
    client_auth: Option<&PreparedClientAuth>,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
    peer: Option<&[CertificateDer<'static>]>,
) -> Result<ClientCertificateAdmission, ClientCertRejected> {
    match client_auth {
        None => Ok(ClientCertificateAdmission::default()),
        Some(PreparedClientAuth::Static(verifier)) => {
            let adm = verifier.admit(peer)?;
            Ok(match registry {
                Some(reg) => adm.with_registry_watch(reg),
                None => adm,
            })
        }
        Some(PreparedClientAuth::Live(verifier)) => {
            ClientCertificateVerifier::admit_with_live(verifier, peer)
        }
    }
}

/// Loads and validates a `rustls` `CertifiedKey` from static certificate/key material.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if reading, PEM decoding, certificate/key parsing, or
/// public-key matching fails.
pub fn load_certified_key(
    material: &weneed_config_adapter::StaticTlsMaterial,
    pkcs8_only: bool,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<rustls::sign::CertifiedKey, RawTlsConfigError> {
    let certificate_pem = static_material(material.certificate(), CERTIFICATE_FILE_LIMIT)?;
    let chain = validated_chain(&certificate_pem)?;
    let key_pem = static_material(material.key(), PRIVATE_KEY_FILE_LIMIT)?;
    certified_key_for_chain(chain, &key_pem, pkcs8_only, provider)
}

pub(crate) fn certified_key_from_pem(
    certificate_pem: &[u8],
    key_pem: &[u8],
    pkcs8_only: bool,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<rustls::sign::CertifiedKey, RawTlsConfigError> {
    certified_key_for_chain(
        validated_chain(certificate_pem)?,
        key_pem,
        pkcs8_only,
        provider,
    )
}

fn validated_chain(
    certificate_pem: &[u8],
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, RawTlsConfigError> {
    let chain = certificates(certificate_pem, CHAIN_LIMIT)?;
    for certificate in &chain {
        rustls::server::ParsedCertificate::try_from(certificate)
            .map_err(|_| RawTlsConfigError::InvalidCertificate)?;
    }
    Ok(chain)
}

fn certified_key_for_chain(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key_pem: &[u8],
    pkcs8_only: bool,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<rustls::sign::CertifiedKey, RawTlsConfigError> {
    let key = if pkcs8_only {
        if pem_sections(key_pem, "PRIVATE KEY", 1)? != 1 {
            return Err(RawTlsConfigError::InvalidPrivateKey);
        }
        PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from_pem_slice(key_pem)
                .map_err(|_| RawTlsConfigError::InvalidPrivateKey)?,
        )
    } else {
        let mut iter = PrivateKeyDer::pem_slice_iter(key_pem);
        let first = match iter.next() {
            Some(Ok(key)) => key,
            Some(Err(_)) => return Err(RawTlsConfigError::MalformedPem),
            None => return Err(RawTlsConfigError::InvalidPrivateKey),
        };
        if let Some(extra) = iter.next() {
            return Err(match extra {
                Ok(_) => RawTlsConfigError::MaterialLimit,
                Err(_) => RawTlsConfigError::MalformedPem,
            });
        }
        first
    };
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| RawTlsConfigError::InvalidPrivateKey)?;
    let certified = rustls::sign::CertifiedKey::new(chain, signing_key);
    certified
        .keys_match()
        .map_err(|_| RawTlsConfigError::CertificateKeyMismatch)?;
    Ok(certified)
}

fn prepare_server_cert_sources(
    plan: &RawTlsServerPlan,
    provider: &Arc<rustls::crypto::CryptoProvider>,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<(Vec<ResolvedCertSource>, Vec<PreparedLeafEntry>, bool), RawTlsConfigError> {
    let mut resolved_sources = Vec::with_capacity(plan.entries().len());
    let mut prepared_entries = Vec::with_capacity(plan.entries().len());
    let mut any_dynamic_cert = false;

    for entry in plan.entries() {
        match entry {
            ServerCertEntryPlan::Static {
                material,
                ocsp_stapling,
            } => {
                if (material.auto_reload() || *ocsp_stapling)
                    && let Some(reg) = registry
                {
                    let live = reg.server_cert_resolver(material, provider)?;
                    if *ocsp_stapling {
                        reg.register_inline_ocsp_resolver(Arc::clone(&live));
                    }
                    any_dynamic_cert = true;
                    resolved_sources.push(ResolvedCertSource::Static(StaticEntrySource::Live(
                        Arc::clone(&live),
                    )));
                    prepared_entries.push(PreparedLeafEntry::Live(live));
                } else if *ocsp_stapling {
                    let live = crate::live_reload::LiveServerCertResolver::standalone(
                        Arc::clone(material),
                        Arc::clone(provider),
                    )?;
                    any_dynamic_cert = true;
                    resolved_sources.push(ResolvedCertSource::Static(StaticEntrySource::Live(
                        Arc::clone(&live),
                    )));
                    prepared_entries.push(PreparedLeafEntry::Live(live));
                } else {
                    let certified = Arc::new(load_certified_key(material, false, provider)?);
                    resolved_sources.push(ResolvedCertSource::Static(StaticEntrySource::Fixed(
                        Arc::clone(&certified),
                    )));
                    prepared_entries.push(PreparedLeafEntry::Fixed(certified));
                }
            }
            ServerCertEntryPlan::ProviderRef { tag } => {
                any_dynamic_cert = true;
                resolved_sources.push(ResolvedCertSource::Provider { tag: tag.clone() });
                prepared_entries.push(PreparedLeafEntry::ProviderTag(tag.clone()));
            }
        }
    }

    if resolved_sources.is_empty() {
        return Err(RawTlsConfigError::MissingCertificateProvider);
    }

    Ok((resolved_sources, prepared_entries, any_dynamic_cert))
}

type ServerClientAuthPair = (
    Option<PreparedClientAuth>,
    Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
);

type ServerEchPair = (
    Option<Arc<crate::live_reload::WatchedServerEchFile>>,
    Option<Arc<ServerEchKeySet>>,
);

fn prepare_server_client_auth(
    plan: &RawTlsServerPlan,
    provider: &rustls::crypto::CryptoProvider,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<ServerClientAuthPair, RawTlsConfigError> {
    let Some(auth_plan) = plan.client_auth_arc() else {
        return Ok((None, None));
    };
    let pair = if auth_plan.auto_reload
        && let Some(reg) = registry
    {
        let live = reg.client_cert_verifier(auth_plan, provider.signature_verification_algorithms)?;
        (
            PreparedClientAuth::Live(Arc::clone(&live)),
            live as Arc<dyn rustls::server::danger::ClientCertVerifier>,
        )
    } else {
        let static_v = Arc::new(
            ClientCertificateVerifier::new(auth_plan, provider.signature_verification_algorithms)?
                .with_ntp_clock(registry.map(|reg| reg.ntp_clock())),
        );
        (
            PreparedClientAuth::Static(Arc::clone(&static_v)),
            static_v as Arc<dyn rustls::server::danger::ClientCertVerifier>,
        )
    };
    Ok((Some(pair.0), Some(pair.1)))
}

fn prepare_server_ech(
    plan: &RawTlsServerPlan,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
    config: &mut ServerConfig,
) -> Result<ServerEchPair, RawTlsConfigError> {
    let Some(ech_plan) = plan.ech() else {
        return Ok((None, None));
    };
    let initial_set = build_rustls_server_ech_set(
        ech_plan.initial_keys(),
        ech_plan.initial_retry_config_list(),
    )?;
    config.ech_config = Some(Arc::clone(&initial_set.primary));
    match &ech_plan.source {
        ServerEchSource::Inline { .. } => Ok((None, Some(initial_set))),
        ServerEchSource::File {
            path, auto_reload, ..
        } => {
            let watcher = if let Some(reg) = registry {
                reg.server_ech_file(path, Arc::clone(&initial_set), *auto_reload)
            } else {
                crate::live_reload::WatchedServerEchFile::standalone(
                    path,
                    Arc::clone(&initial_set),
                    *auto_reload,
                )
            };
            Ok((Some(watcher), None))
        }
    }
}

fn build_server_cert_resolver(
    resolved_sources: Vec<ResolvedCertSource>,
    reject_unknown_sni: bool,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Arc<dyn rustls::server::ResolvesServerCert> {
    if resolved_sources.len() == 1
        && !reject_unknown_sni
        && let Some(single) = resolved_sources.first()
    {
        match single {
            ResolvedCertSource::Static(StaticEntrySource::Fixed(k)) => {
                Arc::new(rustls::sign::SingleCertAndKey::from((**k).clone()))
            }
            ResolvedCertSource::Static(StaticEntrySource::Live(live)) => Arc::clone(live) as _,
            ResolvedCertSource::Provider { .. } => Arc::new(MultiServerCertResolver {
                entries: resolved_sources,
                reject_unknown_sni,
                registry: registry.cloned(),
            }),
        }
    } else {
        Arc::new(MultiServerCertResolver {
            entries: resolved_sources,
            reject_unknown_sni,
            registry: registry.cloned(),
        })
    }
}

/// Prepares a [`PreparedServerTls`] bundle (TLS config, client admission, live reload, ECH, ACME).
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if provider setup, certificates/keys, client-auth verifier,
/// session ticketer, ECH configuration, or key-log initialization fails.
pub fn prepared_server_with_admission(
    plan: &RawTlsServerPlan,
) -> Result<PreparedServerTls, RawTlsConfigError> {
    let provider = server_crypto_provider(plan)?;
    let registry = crate::live_reload::current_registry();
    let (resolved_sources, prepared_entries, any_dynamic_cert) =
        prepare_server_cert_sources(plan, &provider, registry.as_ref())?;

    let cert_gen = registry.as_ref().map(|reg| reg.server_cert_gen_handle());
    let cert_resolver =
        build_server_cert_resolver(resolved_sources, plan.reject_unknown_sni(), registry.as_ref());
    let (client_auth, verifier_arc) =
        prepare_server_client_auth(plan, &provider, registry.as_ref())?;
    let time_provider: Arc<dyn rustls::time_provider::TimeProvider> = registry
        .as_ref()
        .map_or_else(
            || Arc::new(rustls::time_provider::DefaultTimeProvider) as _,
            |reg| reg.time_provider(),
        );
    let builder = ServerConfig::builder_with_details(provider, time_provider)
        .with_protocol_versions(versions(plan.options().versions))
        .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
    let builder = match verifier_arc {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(cert_resolver);
    config.alpn_protocols = plan
        .alpn()
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect();
    if !plan.options().session_tickets || client_auth.is_some() {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.ticketer = Arc::new(crate::live_reload::DisabledTicketer);
        config.send_tls13_tickets = 0;
    } else if any_dynamic_cert || cert_gen.is_some() {
        let client_auth_gen = registry.as_ref().map(|reg| reg.server_client_auth_gen_handle());
        config.session_storage = Arc::new(crate::live_reload::GenerationSessionStorage::new(
            cert_gen.clone(),
            client_auth_gen.clone(),
        ));
        config.ticketer = Arc::new(crate::live_reload::GenerationTicketer::new(
            cert_gen,
            client_auth_gen,
        )?);
    }
    config.max_early_data_size = 0;
    config.ignore_client_order = false;
    config.key_exchange_preference = match plan.key_exchange_preference() {
        TlsKeyExchangePreference::OfferedKeyShare => {
            rustls::server::KeyExchangePreference::OfferedKeyShare
        }
        TlsKeyExchangePreference::PreferStrongerTier => {
            rustls::server::KeyExchangePreference::PreferStrongerTier
        }
        TlsKeyExchangePreference::ServerOrder => {
            rustls::server::KeyExchangePreference::ServerOrder
        }
    };
    let (watched_ech, inline_ech) = prepare_server_ech(plan, registry.as_ref(), &mut config)?;
    if let Some(key_log_path) = plan.key_log_file() {
        config.key_log =
            SslKeyLogFile::open(key_log_path).map_err(|_| RawTlsConfigError::KeyLogFile)?;
    }
    if plan.ktls().is_enabled() && cfg!(target_os = "linux") {
        config.enable_secret_extraction = true;
    }
    let config = Arc::new(config);
    if watched_ech.is_some()
        || inline_ech.is_some()
        || plan.ktls().is_enabled()
        || client_auth.is_some()
    {
        register_server_config_extras(
            &config,
            ServerConfigExtras {
                watched_ech,
                inline_ech,
                ktls: plan.ktls(),
                vision_flow: false,
                client_auth: client_auth.clone(),
                registry: registry.clone(),
            },
        );
    }
    let inplace_acme_tags: Arc<[Box<str>]> = Arc::from(plan.inplace_acme_tags().to_vec());
    if !inplace_acme_tags.is_empty()
        && let Some(reg) = &registry
    {
        reg.register_server_config_acme_tags(&config, Arc::clone(&inplace_acme_tags));
    }
    Ok(PreparedServerTls {
        config,
        client_auth,
        inplace_acme_tags,
        reject_unknown_sni: plan.reject_unknown_sni(),
        registry,
        entries: Arc::from(prepared_entries),
    })
}
