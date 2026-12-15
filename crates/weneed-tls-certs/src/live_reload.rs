// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, Resumption, ResolvesClientCert,
    Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, ProducesTickets, ResolvesServerCert, ServerSessionMemoryCache,
    StoresServerSessions,
};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, Error, NamedGroup, RootCertStore, SignatureScheme};
use weneed_config_adapter::{
    LiveHostsTable, NativeDnsPlan, NativeDnsResolverKind, NativeTrustPlan, NativeTrustStore,
    StaticTlsMaterial, TlsClientAuthPlan, TlsClientTrust, TlsMaterial, decode_server_ech_keys_text,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DnsResolverId, DomainName};

use crate::raw_tls_config::{
    CERTIFICATE_FILE_LIMIT, RawTlsConfigError, certificates, load_certified_key, read_material,
};
use crate::tls_client_auth::ClientCertificateVerifier;

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_DIR_ENTRIES: usize = 1024;
const ECH_CONFIG_FILE_LIMIT: usize = 256 * 1024;
const SESSION_CACHE_CAPACITY: usize = 256;
const ROOT_LIMIT: usize = 512;

thread_local! {
    static ACTIVE_REGISTRY: RefCell<Option<Arc<LiveReloadRegistry>>> = const { RefCell::new(None) };
}

static ACTIVE_REGISTRIES: Mutex<Vec<std::sync::Weak<LiveReloadRegistry>>> = Mutex::new(Vec::new());

/// RAII scope installing a [`LiveReloadRegistry`] on the current thread during Core prepare/start.
pub struct PrepareScopeGuard {
    previous: Option<Arc<LiveReloadRegistry>>,
}

impl Drop for PrepareScopeGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ACTIVE_REGISTRY.with(|cell| {
            *cell.borrow_mut() = previous;
        });
    }
}

pub fn enter_prepare_scope(registry: &Arc<LiveReloadRegistry>) -> PrepareScopeGuard {
    let previous = ACTIVE_REGISTRY.with(|cell| cell.borrow_mut().replace(Arc::clone(registry)));
    PrepareScopeGuard { previous }
}

#[must_use]
pub fn current_registry() -> Option<Arc<LiveReloadRegistry>> {
    ACTIVE_REGISTRY.with(|cell| cell.borrow().clone())
}

/// Read-only observability snapshot of live resource generations and reload outcomes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceReloadSnapshot {
    pub tls_auth_gen: u64,
    pub server_client_auth_gen: u64,
    pub server_cert_gen: u64,
    pub hosts_gen: u64,
    pub reload_successes: u64,
    pub reload_failures: u64,
}

pub trait WatchedResource: Send + Sync {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool>;
}

/// Central coordinator and generation tracker for live-reloaded TLS/DNS resources in one Core instance.
/// Dynamic certificate-provider lookup backend implemented by `CertificateProviderRegistry`.
pub trait CertProviderBackend: Send + Sync + fmt::Debug {
    fn resolve_provider(
        &self,
        tag: &str,
        sni: Option<&str>,
        peer_ip: Option<std::net::IpAddr>,
        local_ip: Option<std::net::IpAddr>,
    ) -> Option<Arc<CertifiedKey>>;

    fn fallback_provider(
        &self,
        tag: &str,
        peer_ip: Option<std::net::IpAddr>,
    ) -> Option<Arc<CertifiedKey>>;

    fn provider_current_leaf(&self, tag: &str) -> Option<CertificateDer<'static>>;

    fn provider_matches_sni_or_local_ip(
        &self,
        tag: &str,
        sni: Option<&str>,
        local_ip: Option<std::net::IpAddr>,
    ) -> bool;

    fn resolve_alpn01_challenge(
        &self,
        inplace_tags: &[Box<str>],
        sni: Option<&str>,
        local_ip: Option<std::net::IpAddr>,
        listener_addr: Option<std::net::SocketAddr>,
    ) -> Option<(Arc<rustls::ServerConfig>, Box<dyn std::any::Any + Send + Sync>)>;

    fn is_local_ca_provider(&self, _tag: &str) -> bool {
        false
    }

    fn resolve_provider_ranked(
        &self,
        tag: &str,
        sni: Option<&str>,
        peer_ip: Option<std::net::IpAddr>,
        local_ip: Option<std::net::IpAddr>,
    ) -> Option<(crate::raw_tls_config::CertMatchRank, Arc<CertifiedKey>)> {
        let ck = self.resolve_provider(tag, sni, peer_ip, local_ip)?;
        let rank = if self.is_local_ca_provider(tag) {
            crate::raw_tls_config::CertMatchRank::LocalCa
        } else {
            let match_local_ip = if sni.is_some() { None } else { local_ip };
            ck.cert
                .first()
                .and_then(|leaf| {
                    crate::raw_tls_config::cert_match_rank(leaf.as_ref(), sni, match_local_ip)
                })
                .unwrap_or(crate::raw_tls_config::CertMatchRank::Exact)
        };
        Some((rank, ck))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HttpsEchLookupOutcome {
    Configs(Vec<Vec<u8>>),
    NoRecord,
    Failed,
}

pub trait DnsEchLookupBackend: Send + Sync {
    fn lookup_https_ech_configs(
        &self,
        domain: &DomainName,
        resolver: Option<DnsResolverId>,
        deadline: Instant,
        resolver_scope: Option<weneed_platform_net::ResolverScope>,
    ) -> HttpsEchLookupOutcome;
}

pub struct LiveReloadRegistry {
    default_roots: RwLock<Arc<RootCertStore>>,
    has_custom_default_trust: bool,
    ntp_clock: Arc<weneed_platform_net::NtpClock>,
    tls_auth_gen: Arc<AtomicU64>,
    server_client_auth_gen: Arc<AtomicU64>,
    server_client_auth_watch: tokio::sync::watch::Sender<u64>,
    server_cert_gen: Arc<AtomicU64>,
    hosts_gen: Arc<AtomicU64>,
    reload_successes: AtomicU64,
    reload_failures: AtomicU64,
    event_bus: Mutex<Option<Arc<weneed_platform_net::EventBus>>>,
    cert_backend: std::sync::OnceLock<Arc<dyn CertProviderBackend>>,
    ech_dns_backend: Mutex<Option<Arc<dyn DnsEchLookupBackend>>>,
    state: Mutex<RegistryState>,
}

type ServerConfigAcmeTagsEntry = (std::sync::Weak<rustls::ServerConfig>, Arc<[Box<str>]>);
type ServerConfigAcmeLookup = (Arc<LiveReloadRegistry>, Arc<[Box<str>]>);

#[derive(Default)]
struct RegistryState {
    default_trust_watcher: Option<Arc<WatchedDefaultTrust>>,
    server_certs: HashMap<usize, Arc<LiveServerCertResolver>>,
    client_certs: HashMap<usize, Arc<LiveClientCertResolver>>,
    custom_roots: HashMap<Box<[Box<str>]>, Arc<WatchedCustomRoots>>,
    remote_verifiers: HashMap<Vec<u8>, Arc<WatchedRemoteVerifier>>,
    ech_config_files: HashMap<PathBuf, Arc<WatchedEchConfigFile>>,
    server_ech_files: HashMap<PathBuf, Arc<WatchedServerEchFile>>,
    inline_ocsp_resolvers: Vec<Arc<LiveServerCertResolver>>,
    server_config_acme_tags: Vec<ServerConfigAcmeTagsEntry>,
    hosts_seen: HashSetPtr,
    watchers: Vec<Arc<dyn WatchedResource>>,
}

#[derive(Default)]
struct HashSetPtr(std::collections::HashSet<usize>);

impl fmt::Debug for LiveReloadRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveReloadRegistry")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl LiveReloadRegistry {
    /// Initializes a live-reload registry and builds the initial default root
    /// certificate store from `trust`.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if building the initial trust store fails.
    pub fn new(trust: &NativeTrustPlan) -> Result<Arc<Self>, RawTlsConfigError> {
        let has_custom_default_trust = !matches!(trust.store(), NativeTrustStore::System)
            || !trust.ca_cert_files().is_empty()
            || !trust.ca_cert_dirs().is_empty()
            || !trust.ca_certs().is_empty();
        let initial_roots = Arc::new(build_trust_root_store(trust)?);
        let initial_hash = hash_files_and_dirs(trust.ca_cert_files(), trust.ca_cert_dirs());
        let (server_client_auth_watch, _) = tokio::sync::watch::channel(1u64);
        let registry = Arc::new(Self {
            default_roots: RwLock::new(Arc::clone(&initial_roots)),
            has_custom_default_trust,
            ntp_clock: Arc::new(weneed_platform_net::NtpClock::new(false)),
            tls_auth_gen: Arc::new(AtomicU64::new(1)),
            server_client_auth_gen: Arc::new(AtomicU64::new(1)),
            server_client_auth_watch,
            server_cert_gen: Arc::new(AtomicU64::new(1)),
            hosts_gen: Arc::new(AtomicU64::new(1)),
            reload_successes: AtomicU64::new(0),
            reload_failures: AtomicU64::new(0),
            event_bus: Mutex::new(None),
            cert_backend: std::sync::OnceLock::new(),
            ech_dns_backend: Mutex::new(None),
            state: Mutex::new(RegistryState::default()),
        });
        if trust.auto_reload() {
            let watcher = Arc::new(WatchedDefaultTrust {
                plan: trust.clone(),
                last_hash: Mutex::new(initial_hash),
                verifiers: Mutex::new(Vec::new()),
            });
            let mut state = registry.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            state.default_trust_watcher = Some(Arc::clone(&watcher));
            state.watchers.push(watcher);
        }
        {
            let mut regs = ACTIVE_REGISTRIES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            regs.retain(|w| w.strong_count() > 0);
            regs.push(Arc::downgrade(&registry));
        }
        Ok(registry)
    }

    pub fn set_event_bus(&self, bus: Arc<weneed_platform_net::EventBus>) {
        *self
            .event_bus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bus);
    }

    fn emit_cert_reload(&self, target: &str, generation: u64) {
        let bus = self
            .event_bus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(bus) = bus {
            let _ = bus.publish_certificate_reload(target, generation);
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> ResourceReloadSnapshot {
        ResourceReloadSnapshot {
            tls_auth_gen: self.tls_auth_gen.load(Ordering::Acquire),
            server_client_auth_gen: self.server_client_auth_gen.load(Ordering::Acquire),
            server_cert_gen: self.server_cert_gen.load(Ordering::Acquire),
            hosts_gen: self.hosts_gen.load(Ordering::Acquire),
            reload_successes: self.reload_successes.load(Ordering::Acquire),
            reload_failures: self.reload_failures.load(Ordering::Acquire),
        }
    }

    pub const fn has_custom_default_trust(&self) -> bool {
        self.has_custom_default_trust
    }

    pub fn set_ntp_enabled(&self, enabled: bool) {
        self.ntp_clock.set_enabled(enabled);
    }

    pub fn ntp_clock(&self) -> Arc<weneed_platform_net::NtpClock> {
        Arc::clone(&self.ntp_clock)
    }

    pub fn time_provider(&self) -> Arc<dyn rustls::time_provider::TimeProvider> {
        Arc::new(crate::ntp_time_provider::NtpTimeProvider(Arc::clone(&self.ntp_clock)))
    }

    pub fn tls_auth_gen_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.tls_auth_gen)
    }

    pub fn server_client_auth_gen_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.server_client_auth_gen)
    }

    pub fn subscribe_server_client_auth_gen(&self) -> tokio::sync::watch::Receiver<u64> {
        self.server_client_auth_watch.subscribe()
    }

    pub fn server_client_auth_watch_sender(&self) -> tokio::sync::watch::Sender<u64> {
        self.server_client_auth_watch.clone()
    }

    /// Atomically advances `serverClientAuthGen` and wakes all watching mTLS connections.
    pub fn advance_server_client_auth_gen(&self) -> u64 {
        let next = self.server_client_auth_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.server_client_auth_watch.send(next);
        next
    }

    pub fn server_cert_gen_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.server_cert_gen)
    }

    pub fn set_cert_backend(&self, backend: Arc<dyn CertProviderBackend>) {
        let _ = self.cert_backend.set(backend);
    }

    pub fn cert_backend(&self) -> Option<&Arc<dyn CertProviderBackend>> {
        self.cert_backend.get()
    }

    pub fn set_ech_dns_backend(&self, backend: Arc<dyn DnsEchLookupBackend>) {
        *self
            .ech_dns_backend
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(backend);
    }

    pub fn ech_dns_backend(&self) -> Option<Arc<dyn DnsEchLookupBackend>> {
        self.ech_dns_backend
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn ech_config_file(
        &self,
        path: &Path,
        initial: &Arc<[u8]>,
        auto_reload: bool,
    ) -> Arc<WatchedEchConfigFile> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = state.ech_config_files.get(path).cloned() {
            if auto_reload && !existing.watching.swap(true, Ordering::AcqRel) {
                state.watchers.push(Arc::clone(&existing) as Arc<dyn WatchedResource>);
            }
            return existing;
        }
        let initial_hash = hash_files_and_dirs(std::slice::from_ref(&path.to_path_buf()), &[]);
        let entry = Arc::new(WatchedEchConfigFile {
            path: path.to_path_buf(),
            current: RwLock::new(Arc::clone(initial)),
            last_hash: Mutex::new(initial_hash),
            watching: AtomicBool::new(auto_reload),
        });
        state
            .ech_config_files
            .insert(path.to_path_buf(), Arc::clone(&entry));
        if auto_reload {
            state.watchers.push(Arc::clone(&entry) as Arc<dyn WatchedResource>);
        }
        entry
    }

    pub fn server_ech_file(
        &self,
        path: &Path,
        initial: Arc<crate::raw_tls_config::ServerEchKeySet>,
        auto_reload: bool,
    ) -> Arc<WatchedServerEchFile> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = state.server_ech_files.get(path).cloned() {
            if auto_reload && !existing.watching.swap(true, Ordering::AcqRel) {
                state
                    .watchers
                    .push(Arc::clone(&existing) as Arc<dyn WatchedResource>);
            }
            return existing;
        }
        let entry = WatchedServerEchFile::standalone(path, initial, auto_reload);
        state
            .server_ech_files
            .insert(path.to_path_buf(), Arc::clone(&entry));
        if auto_reload {
            state
                .watchers
                .push(Arc::clone(&entry) as Arc<dyn WatchedResource>);
        }
        entry
    }

    pub fn notify_server_cert_rotated(&self, target: &str) {
        let next = self.server_cert_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.emit_cert_reload(target, next);
    }

    pub fn add_watcher(&self, watcher: Arc<dyn WatchedResource>) {
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.watchers.push(watcher);
    }

    pub fn register_inline_ocsp_resolver(&self, resolver: Arc<LiveServerCertResolver>) {
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.inline_ocsp_resolvers.push(resolver);
    }

    pub fn inline_ocsp_resolvers(&self) -> Vec<Arc<LiveServerCertResolver>> {
        let state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.inline_ocsp_resolvers.clone()
    }

    pub fn register_server_config_acme_tags(
        &self,
        cfg: &Arc<rustls::ServerConfig>,
        tags: Arc<[Box<str>]>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .server_config_acme_tags
            .retain(|(w, _)| w.strong_count() > 0);
        state
            .server_config_acme_tags
            .push((Arc::downgrade(cfg), tags));
    }

    pub fn lookup_acme_for_server_config(
        cfg: &Arc<rustls::ServerConfig>,
    ) -> Option<ServerConfigAcmeLookup> {
        let candidates: Vec<Arc<LiveReloadRegistry>> = {
            let mut regs = ACTIVE_REGISTRIES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            regs.retain(|w| w.strong_count() > 0);
            regs.iter().filter_map(std::sync::Weak::upgrade).collect()
        };
        for reg in candidates {
            let mut state = reg.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            state
                .server_config_acme_tags
                .retain(|(w, _)| w.strong_count() > 0);
            for (weak_cfg, tags) in &state.server_config_acme_tags {
                if let Some(upgraded) = weak_cfg.upgrade()
                    && Arc::ptr_eq(&upgraded, cfg)
                {
                    return Some((Arc::clone(&reg), Arc::clone(tags)));
                }
            }
        }
        None
    }

    pub fn default_roots_snapshot(&self) -> Arc<RootCertStore> {
        self.default_roots
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Creates a dynamic client-side server certificate verifier backed by the
    /// live-reloading default root certificate store.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError::TlsConfiguration`] if constructing the
    /// underlying `WebPki` verifier fails.
    pub fn default_trust_verifier(
        &self,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Arc<DynamicServerCertVerifier>, RawTlsConfigError> {
        let roots = self.default_roots_snapshot();
        let inner = build_webpki_verifier(roots, provider)?;
        let verifier = Arc::new(DynamicServerCertVerifier::new(
            inner,
            Arc::clone(&self.tls_auth_gen),
        ));
        if let Some(watcher) = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .default_trust_watcher
            .clone()
        {
            watcher
                .verifiers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((Arc::clone(provider), Arc::downgrade(&verifier)));
        }
        Ok(verifier)
    }

    /// Creates a dynamic server certificate verifier backed by custom PEM root files.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if reading or parsing `files`, or creating
    /// the `WebPki` verifier, fails.
    pub fn custom_roots_verifier(
        &self,
        files: &[Box<str>],
        provider: &Arc<CryptoProvider>,
    ) -> Result<Arc<DynamicServerCertVerifier>, RawTlsConfigError> {
        let key: Box<[Box<str>]> = files.to_vec().into_boxed_slice();
        let watcher = {
            let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = state.custom_roots.get(&key) {
                Arc::clone(existing)
            } else {
                let paths: Vec<PathBuf> = key.iter().map(|s| PathBuf::from(s.as_ref())).collect();
                let initial_hash = hash_files_and_dirs(&paths, &[]);
                let initial_roots = Arc::new(read_custom_roots(&key)?);
                let watcher = Arc::new(WatchedCustomRoots {
                    files: key.clone(),
                    roots: RwLock::new(initial_roots),
                    last_hash: Mutex::new(initial_hash),
                    verifiers: Mutex::new(Vec::new()),
                });
                state.custom_roots.insert(key, Arc::clone(&watcher));
                state.watchers.push(watcher.clone());
                watcher
            }
        };
        let roots = watcher
            .roots
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let inner = build_webpki_verifier(roots, provider)?;
        let verifier = Arc::new(DynamicServerCertVerifier::new(
            inner,
            Arc::clone(&self.tls_auth_gen),
        ));
        watcher
            .verifiers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((Arc::clone(provider), Arc::downgrade(&verifier)));
        Ok(verifier)
    }

    pub fn watch_remote_verifier(
        &self,
        dedup_key: Vec<u8>,
        initial: Arc<dyn ServerCertVerifier>,
        files: Vec<PathBuf>,
        dirs: Vec<PathBuf>,
        rebuild: Arc<
            dyn Fn() -> Result<Arc<dyn ServerCertVerifier>, RawTlsConfigError> + Send + Sync,
        >,
    ) -> Arc<DynamicServerCertVerifier> {
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = state.remote_verifiers.get(&dedup_key) {
            return Arc::clone(&existing.verifier);
        }
        let initial_hash = hash_files_and_dirs(&files, &dirs);
        let verifier = Arc::new(DynamicServerCertVerifier::new(
            initial,
            Arc::clone(&self.tls_auth_gen),
        ));
        let watcher = Arc::new(WatchedRemoteVerifier {
            verifier: Arc::clone(&verifier),
            files,
            dirs,
            rebuild,
            last_hash: Mutex::new(initial_hash),
        });
        state.remote_verifiers.insert(dedup_key, Arc::clone(&watcher));
        state.watchers.push(watcher);
        verifier
    }

    /// Returns (or initializes) a deduplicated live-reloading server certificate resolver.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if loading the initial certificate/key fails.
    pub fn server_cert_resolver(
        &self,
        material: &Arc<StaticTlsMaterial>,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Arc<LiveServerCertResolver>, RawTlsConfigError> {
        let key_ptr = Arc::as_ptr(material) as usize;
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = state.server_certs.get(&key_ptr) {
            return Ok(Arc::clone(existing));
        }
        let resolver = Arc::new(LiveServerCertResolver::new(
            Arc::clone(material),
            Arc::clone(provider),
        )?);
        state.server_certs.insert(key_ptr, Arc::clone(&resolver));
        if material.auto_reload() {
            state.watchers.push(resolver.clone());
        }
        Ok(resolver)
    }

    /// Returns (or initializes) a deduplicated live-reloading mTLS client certificate resolver.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if loading the initial client certificate/key fails.
    pub fn client_cert_resolver(
        &self,
        material: &Arc<StaticTlsMaterial>,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Arc<LiveClientCertResolver>, RawTlsConfigError> {
        let key_ptr = Arc::as_ptr(material) as usize;
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = state.client_certs.get(&key_ptr) {
            return Ok(Arc::clone(existing));
        }
        let resolver = Arc::new(LiveClientCertResolver::new(
            Arc::clone(material),
            Arc::clone(provider),
        )?);
        state.client_certs.insert(key_ptr, Arc::clone(&resolver));
        if material.auto_reload() {
            state.watchers.push(resolver.clone());
        }
        Ok(resolver)
    }

    /// Creates a live-reloading server-side mTLS client certificate verifier.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if compiling the initial client-auth policy fails.
    pub fn client_cert_verifier(
        &self,
        plan: &Arc<TlsClientAuthPlan>,
        algorithms: WebPkiSupportedAlgorithms,
    ) -> Result<Arc<LiveClientCertVerifier>, RawTlsConfigError> {
        let verifier = Arc::new(LiveClientCertVerifier::new(
            Arc::clone(plan),
            algorithms,
            Some(Arc::clone(&self.ntp_clock)),
            Arc::clone(&self.server_client_auth_gen),
            self.server_client_auth_watch.clone(),
        )?);
        if plan.auto_reload {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .watchers
                .push(verifier.clone());
        }
        Ok(verifier)
    }

    pub fn register_dns_plan(&self, dns: Option<&weneed_config_adapter::DnsPlan>) {
        let Some(native) = dns.and_then(|plan| plan.native()) else {
            return;
        };
        let tables = native.live_hosts_tables();
        if tables.is_empty() {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for table in tables {
            let ptr = Arc::as_ptr(&table) as usize;
            if state.hosts_seen.0.insert(ptr) {
                let hash = hash_files_and_dirs(table.files(), &[]);
                state.watchers.push(Arc::new(WatchedHostsTable {
                    table,
                    last_hash: Mutex::new(hash),
                }));
            }
        }
    }

    /// Runs one synchronous poll cycle over all registered auto-reloading resources.
    /// Returns the number of resources that successfully reloaded and changed state.
    pub fn poll_once(&self) -> usize {
        let watchers = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .watchers
            .clone();
        let mut successes = 0usize;
        for watcher in watchers {
            match watcher.poll_reload(self) {
                Some(true) => {
                    self.reload_successes.fetch_add(1, Ordering::AcqRel);
                    successes += 1;
                }
                Some(false) => {
                    self.reload_failures.fetch_add(1, Ordering::AcqRel);
                }
                None => {}
            }
        }
        successes
    }

    /// Ensures hosts resolvers in `NativeDnsResolverKind` stay tracked even if constructed dynamically.
    pub fn register_hosts_table(&self, table: Arc<LiveHostsTable>) {
        if !table.auto_reload() {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let ptr = Arc::as_ptr(&table) as usize;
        if state.hosts_seen.0.insert(ptr) {
            let hash = hash_files_and_dirs(table.files(), &[]);
            state.watchers.push(Arc::new(WatchedHostsTable {
                table,
                last_hash: Mutex::new(hash),
            }));
        }
    }

    pub fn register_native_dns(&self, native: &NativeDnsPlan) {
        for resolver in native.resolvers() {
            if let NativeDnsResolverKind::Hosts(table) = resolver {
                self.register_hosts_table(Arc::clone(table));
            }
        }
    }
}

/// Owned background watcher thread joining deterministically on shutdown.
pub struct ResourceReloadManager {
    stop: CancellationToken,
    join: Option<JoinHandle<()>>,
}

impl ResourceReloadManager {
    /// Spawns the background resource reload polling thread.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError::TlsConfiguration`] if spawning the OS thread fails.
    pub fn start(
        registry: Arc<LiveReloadRegistry>,
        parent_stop: CancellationToken,
    ) -> Result<Self, RawTlsConfigError> {
        let local_stop = CancellationToken::new();
        let worker_stop = local_stop.clone();
        let handle = thread::Builder::new()
            .name("weneed-live-reload".to_owned())
            .spawn(move || {
                let _scope = enter_prepare_scope(&registry);
                loop {
                    if parent_stop.is_cancelled() || worker_stop.is_cancelled() {
                        break;
                    }
                    let deadline = Instant::now() + POLL_INTERVAL;
                    while Instant::now() < deadline {
                        if parent_stop.is_cancelled() || worker_stop.is_cancelled() {
                            return;
                        }
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        thread::park_timeout(CANCEL_POLL_INTERVAL.min(remaining));
                    }
                    if parent_stop.is_cancelled() || worker_stop.is_cancelled() {
                        break;
                    }
                    let _ = registry.poll_once();
                }
            })
            .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
        Ok(Self {
            stop: local_stop,
            join: Some(handle),
        })
    }

    fn request_cancel(&self) {
        self.stop.cancel();
        if let Some(join) = &self.join {
            join.thread().unpark();
        }
    }

    pub fn cancel(&self) {
        self.request_cancel();
    }

    #[must_use]
    pub fn finish(mut self) -> bool {
        self.request_cancel();
        match self.join.take() {
            Some(join) => join.join().is_ok(),
            None => true,
        }
    }
}

impl Drop for ResourceReloadManager {
    fn drop(&mut self) {
        self.request_cancel();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Dynamic client-side server verifier atomically swapped on CA file/directory reload.
pub struct DynamicServerCertVerifier {
    inner: RwLock<Arc<dyn ServerCertVerifier>>,
    tls_auth_gen: Arc<AtomicU64>,
}

impl fmt::Debug for DynamicServerCertVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DynamicServerCertVerifier")
            .field("tls_auth_gen", &self.tls_auth_gen.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl DynamicServerCertVerifier {
    fn new(initial: Arc<dyn ServerCertVerifier>, tls_auth_gen: Arc<AtomicU64>) -> Self {
        Self {
            inner: RwLock::new(initial),
            tls_auth_gen,
        }
    }

    fn current(&self) -> Arc<dyn ServerCertVerifier> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn replace(&self, next: Arc<dyn ServerCertVerifier>) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }
}

impl ServerCertVerifier for DynamicServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.current()
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.current().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.current().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.current().supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.current().requires_raw_public_keys()
    }
}

struct ReloadableKeyPair {
    material: Arc<StaticTlsMaterial>,
    provider: Arc<CryptoProvider>,
    pkcs8_only: bool,
    key: RwLock<Arc<CertifiedKey>>,
    ocsp: RwLock<Option<Vec<u8>>>,
    generation: Arc<AtomicU64>,
    cert_reload_gen: AtomicU64,
    cert_reloaded: Arc<tokio::sync::Notify>,
    last_hash: Mutex<[u8; 32]>,
}

impl ReloadableKeyPair {
    fn new(
        material: Arc<StaticTlsMaterial>,
        provider: Arc<CryptoProvider>,
        pkcs8_only: bool,
    ) -> Result<Self, RawTlsConfigError> {
        let hash = hash_tls_material(&material);
        let certified = Arc::new(load_certified_key(&material, pkcs8_only, &provider)?);
        Ok(Self {
            material,
            provider,
            pkcs8_only,
            key: RwLock::new(certified),
            ocsp: RwLock::new(None),
            generation: Arc::new(AtomicU64::new(1)),
            cert_reload_gen: AtomicU64::new(1),
            cert_reloaded: Arc::new(tokio::sync::Notify::new()),
            last_hash: Mutex::new(hash),
        })
    }

    fn current(&self) -> Arc<CertifiedKey> {
        self.key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_ocsp(&self, ocsp_der: Option<Vec<u8>>) {
        self.ocsp
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone_from(&ocsp_der);
        let mut key_guard = self
            .key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let updated = CertifiedKey {
            cert: key_guard.cert.clone(),
            key: Arc::clone(&key_guard.key),
            ocsp: ocsp_der,
        };
        *key_guard = Arc::new(updated);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    fn poll(&self) -> Option<bool> {
        let next_hash = hash_tls_material(&self.material);
        let mut hash_guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *hash_guard == next_hash {
            return None;
        }
        *hash_guard = next_hash;
        drop(hash_guard);

        match load_certified_key(&self.material, self.pkcs8_only, &self.provider) {
            Ok(certified) => {
                *self
                    .ocsp
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                *self.key.write().unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Arc::new(certified);
                self.generation.fetch_add(1, Ordering::AcqRel);
                self.cert_reload_gen.fetch_add(1, Ordering::AcqRel);
                self.cert_reloaded.notify_waiters();
                Some(true)
            }
            Err(_) => Some(false),
        }
    }
}

/// Live-reloading server certificate/key resolver shared across inbounds referencing a provider.
pub struct LiveServerCertResolver(ReloadableKeyPair);

impl fmt::Debug for LiveServerCertResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveServerCertResolver")
            .field("generation", &self.0.generation.load(Ordering::Acquire))
            .finish()
    }
}

impl LiveServerCertResolver {
    fn new(
        material: Arc<StaticTlsMaterial>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, RawTlsConfigError> {
        Ok(Self(ReloadableKeyPair::new(material, provider, false)?))
    }

    /// Creates a standalone server certificate resolver without registering it in a registry.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if loading the initial certificate/key fails.
    pub fn standalone(
        material: Arc<StaticTlsMaterial>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<Self>, RawTlsConfigError> {
        Ok(Arc::new(Self::new(material, provider)?))
    }

    pub fn generation_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.0.generation)
    }

    pub fn current_certified_key(&self) -> Arc<CertifiedKey> {
        self.0.current()
    }

    pub fn current_chain(&self) -> Vec<CertificateDer<'static>> {
        self.0.current().cert.clone()
    }

    pub fn current_leaf_der(&self) -> Option<CertificateDer<'static>> {
        self.0.current().cert.first().cloned()
    }

    pub fn bump_ocsp(&self, registry: Option<&LiveReloadRegistry>, ocsp_der: Option<Vec<u8>>) {
        self.0.set_ocsp(ocsp_der);
        if let Some(reg) = registry {
            reg.notify_server_cert_rotated("ocsp");
        }
    }

    /// Monotonic counter bumped only when the underlying static certificate reloads from disk
    /// (excludes OCSP-only updates so OCSP workers can detect certificate rotation cleanly).
    pub fn cert_reload_generation(&self) -> u64 {
        self.0.cert_reload_gen.load(Ordering::Acquire)
    }

    /// Notifier signaled immediately when the underlying static certificate reloads from disk.
    pub fn cert_reload_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.0.cert_reloaded)
    }
}

impl ResolvesServerCert for LiveServerCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.current())
    }
}

impl WatchedResource for LiveServerCertResolver {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let result = self.0.poll();
        if result == Some(true) {
            let next_gen = registry.server_cert_gen.fetch_add(1, Ordering::AcqRel) + 1;
            registry.emit_cert_reload("serverCert", next_gen);
        }
        result
    }
}

/// Live-reloading mTLS client certificate/key resolver.
pub struct LiveClientCertResolver(ReloadableKeyPair);

impl fmt::Debug for LiveClientCertResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveClientCertResolver")
            .field("generation", &self.0.generation.load(Ordering::Acquire))
            .finish()
    }
}

impl LiveClientCertResolver {
    fn new(
        material: Arc<StaticTlsMaterial>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, RawTlsConfigError> {
        Ok(Self(ReloadableKeyPair::new(material, provider, false)?))
    }

    pub fn generation_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.0.generation)
    }

    pub fn current_leaf_der(&self) -> Option<CertificateDer<'static>> {
        self.0.current().cert.first().cloned()
    }
}

impl ResolvesClientCert for LiveClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.0.current())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl WatchedResource for LiveClientCertResolver {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let result = self.0.poll();
        if result == Some(true) {
            registry.tls_auth_gen.fetch_add(1, Ordering::AcqRel);
            let next_gen = self.0.generation.load(Ordering::Acquire);
            registry.emit_cert_reload("clientCert", next_gen);
        }
        result
    }
}

/// Generation-gated server session cache flushing TLS 1.2/1.3 tickets immediately on cert/auth rotation.
pub struct GenerationSessionStorage {
    cert_gen: Option<Arc<AtomicU64>>,
    client_auth_gen: Option<Arc<AtomicU64>>,
    inner: Mutex<((u64, u64), Arc<ServerSessionMemoryCache>)>,
}

impl fmt::Debug for GenerationSessionStorage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("GenerationSessionStorage").finish()
    }
}

impl GenerationSessionStorage {
    #[must_use]
    pub fn new(
        cert_gen: Option<Arc<AtomicU64>>,
        client_auth_gen: Option<Arc<AtomicU64>>,
    ) -> Self {
        let initial = (
            cert_gen.as_ref().map_or(0, |a| a.load(Ordering::Acquire)),
            client_auth_gen.as_ref().map_or(0, |a| a.load(Ordering::Acquire)),
        );
        Self {
            cert_gen,
            client_auth_gen,
            inner: Mutex::new((initial, ServerSessionMemoryCache::new(SESSION_CACHE_CAPACITY))),
        }
    }

    fn current_store(&self) -> Arc<ServerSessionMemoryCache> {
        let epoch = (
            self.cert_gen.as_ref().map_or(0, |a| a.load(Ordering::Acquire)),
            self.client_auth_gen
                .as_ref()
                .map_or(0, |a| a.load(Ordering::Acquire)),
        );
        let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.0 != epoch {
            guard.0 = epoch;
            guard.1 = ServerSessionMemoryCache::new(SESSION_CACHE_CAPACITY);
        }
        Arc::clone(&guard.1)
    }
}

impl StoresServerSessions for GenerationSessionStorage {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.current_store().put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.current_store().get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.current_store().take(key)
    }

    fn can_cache(&self) -> bool {
        self.current_store().can_cache()
    }
}

/// Server session ticketer that completely disables stateless TLS 1.2/1.3 session tickets.
#[derive(Debug, Default)]
pub struct DisabledTicketer;

impl ProducesTickets for DisabledTicketer {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Generation-gated server session ticketer that rotates STEKs immediately whenever
/// `server_cert_gen` or `server_client_auth_gen` advances so previously issued stateless
/// TLS 1.2/1.3 tickets can no longer be decrypted after cert or client-auth rotation.
pub struct GenerationTicketer {
    cert_gen: Option<Arc<AtomicU64>>,
    client_auth_gen: Option<Arc<AtomicU64>>,
    inner: Mutex<((u64, u64), Arc<dyn ProducesTickets>)>,
}

impl fmt::Debug for GenerationTicketer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("GenerationTicketer").finish()
    }
}

impl GenerationTicketer {
    /// Initializes a generation-gated server TLS session ticketer.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError::TlsConfiguration`] if creating the initial
    /// `aws-lc-rs` ticket key fails.
    pub fn new(
        cert_gen: Option<Arc<AtomicU64>>,
        client_auth_gen: Option<Arc<AtomicU64>>,
    ) -> Result<Self, RawTlsConfigError> {
        let initial = (
            cert_gen.as_ref().map_or(0, |a| a.load(Ordering::Acquire)),
            client_auth_gen
                .as_ref()
                .map_or(0, |a| a.load(Ordering::Acquire)),
        );
        let ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()
            .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
        Ok(Self {
            cert_gen,
            client_auth_gen,
            inner: Mutex::new((initial, ticketer)),
        })
    }

    fn current_ticketer(&self) -> Arc<dyn ProducesTickets> {
        let epoch = (
            self.cert_gen
                .as_ref()
                .map_or(0, |a| a.load(Ordering::Acquire)),
            self.client_auth_gen
                .as_ref()
                .map_or(0, |a| a.load(Ordering::Acquire)),
        );
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.0 != epoch {
            guard.0 = epoch;
            guard.1 = rustls::crypto::aws_lc_rs::Ticketer::new()
                .unwrap_or_else(|_| Arc::new(DisabledTicketer));
        }
        Arc::clone(&guard.1)
    }
}

impl ProducesTickets for GenerationTicketer {
    fn enabled(&self) -> bool {
        self.current_ticketer().enabled()
    }

    fn lifetime(&self) -> u32 {
        self.current_ticketer().lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.current_ticketer().encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.current_ticketer().decrypt(cipher)
    }
}

/// Generation-gated client TLS session cache flushing PSK/tickets on `tlsAuthGen` or `clientCert` rotation.
pub struct GenerationClientSessionStore {
    tls_auth_gen: Arc<AtomicU64>,
    client_cert_gen: Option<Arc<AtomicU64>>,
    inner: Mutex<((u64, u64), Arc<ClientSessionMemoryCache>)>,
}

impl fmt::Debug for GenerationClientSessionStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("GenerationClientSessionStore").finish()
    }
}

impl GenerationClientSessionStore {
    pub fn new(tls_auth_gen: Arc<AtomicU64>, client_cert_gen: Option<Arc<AtomicU64>>) -> Self {
        let initial = (
            tls_auth_gen.load(Ordering::Acquire),
            client_cert_gen
                .as_ref()
                .map_or(0, |a| a.load(Ordering::Acquire)),
        );
        Self {
            tls_auth_gen,
            client_cert_gen,
            inner: Mutex::new((
                initial,
                Arc::new(ClientSessionMemoryCache::new(SESSION_CACHE_CAPACITY)),
            )),
        }
    }

    pub fn into_resumption(self: Arc<Self>) -> Resumption {
        Resumption::store(self)
    }

    fn current_store(&self) -> Arc<ClientSessionMemoryCache> {
        let epoch = (
            self.tls_auth_gen.load(Ordering::Acquire),
            self.client_cert_gen
                .as_ref()
                .map_or(0, |a| a.load(Ordering::Acquire)),
        );
        let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.0 != epoch {
            guard.0 = epoch;
            guard.1 = Arc::new(ClientSessionMemoryCache::new(SESSION_CACHE_CAPACITY));
        }
        Arc::clone(&guard.1)
    }
}

impl ClientSessionStore for GenerationClientSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.current_store().set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.current_store().kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        server_name: ServerName<'static>,
        value: Tls12ClientSessionValue,
    ) {
        self.current_store().set_tls12_session(server_name, value);
    }

    fn tls12_session(
        &self,
        server_name: &ServerName<'_>,
    ) -> Option<Tls12ClientSessionValue> {
        self.current_store().tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.current_store().remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        self.current_store().insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        self.current_store().take_tls13_ticket(server_name)
    }
}

/// Live-reloading server mTLS client certificate verifier.
pub struct LiveClientCertVerifier {
    plan: Arc<TlsClientAuthPlan>,
    algorithms: WebPkiSupportedAlgorithms,
    ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
    current: RwLock<(u64, Arc<ClientCertificateVerifier>)>,
    last_hash: Mutex<[u8; 32]>,
    server_client_auth_gen: Arc<AtomicU64>,
    server_client_auth_watch: tokio::sync::watch::Sender<u64>,
    verifier_gen_tx: tokio::sync::watch::Sender<u64>,
    scope_id: u64,
}

impl fmt::Debug for LiveClientCertVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveClientCertVerifier")
            .field("generation", &self.generation())
            .field("scope_id", &self.scope_id)
            .finish_non_exhaustive()
    }
}

impl LiveClientCertVerifier {
    fn new(
        plan: Arc<TlsClientAuthPlan>,
        algorithms: WebPkiSupportedAlgorithms,
        ntp_clock: Option<Arc<weneed_platform_net::NtpClock>>,
        server_client_auth_gen: Arc<AtomicU64>,
        server_client_auth_watch: tokio::sync::watch::Sender<u64>,
    ) -> Result<Self, RawTlsConfigError> {
        let initial = Arc::new(
            ClientCertificateVerifier::new(&plan, algorithms)?.with_ntp_clock(ntp_clock.clone()),
        );
        let scope_id = initial.scope_id();
        let (files, dirs) = collect_client_trust_paths(plan.trust.as_ref());
        let initial_hash = hash_files_and_dirs(&files, &dirs);
        let (verifier_gen_tx, _) = tokio::sync::watch::channel(1u64);
        Ok(Self {
            plan,
            algorithms,
            ntp_clock,
            files,
            dirs,
            current: RwLock::new((1, initial)),
            last_hash: Mutex::new(initial_hash),
            server_client_auth_gen,
            server_client_auth_watch,
            verifier_gen_tx,
            scope_id,
        })
    }

    pub fn generation(&self) -> u64 {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
    }

    pub const fn scope_id(&self) -> u64 {
        self.scope_id
    }

    pub fn current_server_client_auth_gen(&self) -> u64 {
        self.server_client_auth_gen.load(Ordering::Acquire)
    }

    pub fn server_client_auth_gen_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.server_client_auth_gen)
    }

    pub fn subscribe_verifier_gen(&self) -> tokio::sync::watch::Receiver<u64> {
        self.verifier_gen_tx.subscribe()
    }

    pub fn subscribe_server_client_auth_gen(&self) -> tokio::sync::watch::Receiver<u64> {
        self.server_client_auth_watch.subscribe()
    }

    pub fn current_verifier(&self) -> Arc<ClientCertificateVerifier> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .1,
        )
    }

    pub fn snapshot(&self) -> (u64, Arc<ClientCertificateVerifier>) {
        let guard = self
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.0, Arc::clone(&guard.1))
    }
}

impl ClientCertVerifier for LiveClientCertVerifier {
    fn client_auth_mandatory(&self) -> bool {
        self.current_verifier().client_auth_mandatory()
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
        self.current_verifier()
            .verify_client_cert(leaf, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.current_verifier()
            .verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.current_verifier()
            .verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.current_verifier().supported_verify_schemes()
    }
}

impl WatchedResource for LiveClientCertVerifier {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let next_hash = hash_files_and_dirs(&self.files, &self.dirs);
        let mut guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard == next_hash {
            return None;
        }
        *guard = next_hash;
        drop(guard);

        match ClientCertificateVerifier::new(&self.plan, self.algorithms) {
            Ok(next) => {
                let next = next
                    .with_ntp_clock(self.ntp_clock.clone().or_else(|| Some(registry.ntp_clock())))
                    .with_scope_id(self.scope_id);
                let mut current = self
                    .current
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let next_gen = current.0.saturating_add(1);
                *current = (next_gen, Arc::new(next));
                drop(current);
                let auth_gen = registry.advance_server_client_auth_gen();
                let _ = self.verifier_gen_tx.send(next_gen);
                registry.emit_cert_reload("clientAuthCa", auth_gen);
                Some(true)
            }
            Err(_) => Some(false),
        }
    }
}

struct WatchedDefaultTrust {
    plan: NativeTrustPlan,
    last_hash: Mutex<[u8; 32]>,
    verifiers: Mutex<Vec<(Arc<CryptoProvider>, Weak<DynamicServerCertVerifier>)>>,
}

impl WatchedResource for WatchedDefaultTrust {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let next_hash = hash_files_and_dirs(self.plan.ca_cert_files(), self.plan.ca_cert_dirs());
        let mut hash_guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *hash_guard == next_hash {
            return None;
        }
        *hash_guard = next_hash;
        drop(hash_guard);

        let Ok(next_roots) = build_trust_root_store(&self.plan).map(Arc::new) else {
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "security.tls",
                "failed to reload general.trust CA sources; keeping previous root store",
            );
            return Some(false);
        };
        let mut verifiers = self
            .verifiers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut updates = Vec::with_capacity(verifiers.len());
        let mut failed = false;
        verifiers.retain(|(provider, weak)| {
            let Some(verifier) = weak.upgrade() else {
                return false;
            };
            match build_webpki_verifier(Arc::clone(&next_roots), provider) {
                Ok(built) => updates.push((verifier, built)),
                Err(_) => failed = true,
            }
            true
        });
        drop(verifiers);
        if failed {
            return Some(false);
        }
        *registry
            .default_roots
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_roots;
        for (verifier, built) in updates {
            verifier.replace(built);
        }
        let next_gen = registry.tls_auth_gen.fetch_add(1, Ordering::AcqRel) + 1;
        registry.emit_cert_reload("defaultTrust", next_gen);
        Some(true)
    }
}

struct WatchedCustomRoots {
    files: Box<[Box<str>]>,
    roots: RwLock<Arc<RootCertStore>>,
    last_hash: Mutex<[u8; 32]>,
    verifiers: Mutex<Vec<(Arc<CryptoProvider>, Weak<DynamicServerCertVerifier>)>>,
}

impl WatchedResource for WatchedCustomRoots {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let paths: Vec<PathBuf> = self
            .files
            .iter()
            .map(|item| PathBuf::from(item.as_ref()))
            .collect();
        let next_hash = hash_files_and_dirs(&paths, &[]);
        let mut hash_guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *hash_guard == next_hash {
            return None;
        }
        *hash_guard = next_hash;
        drop(hash_guard);

        let Ok(next_roots) = read_custom_roots(&self.files).map(Arc::new) else {
            return Some(false);
        };
        let mut verifiers = self
            .verifiers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut updates = Vec::with_capacity(verifiers.len());
        let mut failed = false;
        verifiers.retain(|(provider, weak)| {
            let Some(verifier) = weak.upgrade() else {
                return false;
            };
            match build_webpki_verifier(Arc::clone(&next_roots), provider) {
                Ok(built) => updates.push((verifier, built)),
                Err(_) => failed = true,
            }
            true
        });
        drop(verifiers);
        if failed {
            return Some(false);
        }
        *self
            .roots
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_roots;
        for (verifier, built) in updates {
            verifier.replace(built);
        }
        registry.tls_auth_gen.fetch_add(1, Ordering::AcqRel);
        Some(true)
    }
}

struct WatchedRemoteVerifier {
    verifier: Arc<DynamicServerCertVerifier>,
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
    rebuild: Arc<dyn Fn() -> Result<Arc<dyn ServerCertVerifier>, RawTlsConfigError> + Send + Sync>,
    last_hash: Mutex<[u8; 32]>,
}

impl WatchedResource for WatchedRemoteVerifier {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let next_hash = hash_files_and_dirs(&self.files, &self.dirs);
        let mut hash_guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *hash_guard == next_hash {
            return None;
        }
        *hash_guard = next_hash;
        drop(hash_guard);

        match (self.rebuild)() {
            Ok(built) => {
                self.verifier.replace(built);
                registry.tls_auth_gen.fetch_add(1, Ordering::AcqRel);
                Some(true)
            }
            Err(_) => Some(false),
        }
    }
}

struct WatchedHostsTable {
    table: Arc<LiveHostsTable>,
    last_hash: Mutex<[u8; 32]>,
}

impl WatchedResource for WatchedHostsTable {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let next_hash = hash_files_and_dirs(self.table.files(), &[]);
        let mut hash_guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *hash_guard == next_hash {
            return None;
        }
        *hash_guard = next_hash;
        drop(hash_guard);

        match self.table.reload() {
            Ok(true) => {
                registry.hosts_gen.fetch_add(1, Ordering::AcqRel);
                Some(true)
            }
            Ok(false) => None,
            Err(_) => Some(false),
        }
    }
}

pub struct WatchedEchConfigFile {
    path: PathBuf,
    current: RwLock<Arc<[u8]>>,
    last_hash: Mutex<[u8; 32]>,
    watching: AtomicBool,
}

impl fmt::Debug for WatchedEchConfigFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WatchedEchConfigFile")
            .field("watching", &self.watching.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WatchedEchConfigFile {
    pub fn snapshot(&self) -> Arc<[u8]> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl WatchedResource for WatchedEchConfigFile {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let next_hash = hash_files_and_dirs(std::slice::from_ref(&self.path), &[]);
        let mut hash_guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *hash_guard == next_hash {
            return None;
        }
        *hash_guard = next_hash;
        drop(hash_guard);

        let Some(path_str) = self.path.to_str() else {
            return Some(false);
        };
        let Ok(bytes) = read_material(path_str, ECH_CONFIG_FILE_LIMIT) else {
            return Some(false);
        };
        let Ok(text) = std::str::from_utf8(bytes.as_slice()) else {
            return Some(false);
        };
        let Ok((decoded, _)) = weneed_config_adapter::decode_ech_config_list_text(text) else {
            return Some(false);
        };
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::from(decoded);
        registry.tls_auth_gen.fetch_add(1, Ordering::AcqRel);
        Some(true)
    }
}

pub struct WatchedServerEchFile {
    path: PathBuf,
    current: RwLock<Arc<crate::raw_tls_config::ServerEchKeySet>>,
    last_hash: Mutex<[u8; 32]>,
    watching: AtomicBool,
}

impl fmt::Debug for WatchedServerEchFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WatchedServerEchFile")
            .field("watching", &self.watching.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WatchedServerEchFile {
    #[must_use]
    pub fn standalone(
        path: &Path,
        initial: Arc<crate::raw_tls_config::ServerEchKeySet>,
        auto_reload: bool,
    ) -> Arc<Self> {
        let initial_hash = hash_files_and_dirs(std::slice::from_ref(&path.to_path_buf()), &[]);
        Arc::new(Self {
            path: path.to_path_buf(),
            current: RwLock::new(initial),
            last_hash: Mutex::new(initial_hash),
            watching: AtomicBool::new(auto_reload),
        })
    }

    pub fn snapshot_key_set(&self) -> Arc<crate::raw_tls_config::ServerEchKeySet> {
        if self.watching.load(Ordering::Acquire) {
            let _ = self.refresh_if_changed(None);
        }
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    pub fn snapshot(&self) -> Arc<rustls::server::ServerEchConfig> {
        Arc::clone(&self.snapshot_key_set().primary)
    }

    fn refresh_if_changed(&self, registry: Option<&LiveReloadRegistry>) -> Option<bool> {
        let next_hash = hash_files_and_dirs(std::slice::from_ref(&self.path), &[]);
        let mut hash_guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *hash_guard == next_hash {
            return None;
        }
        *hash_guard = next_hash;
        drop(hash_guard);

        let Some(path_str) = self.path.to_str() else {
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "security.tls",
                "failed to reload server ECH key file due to non-UTF-8 path; keeping previous ECH key",
            );
            return Some(false);
        };
        let Ok(bytes) = read_material(path_str, ECH_CONFIG_FILE_LIMIT) else {
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "security.tls",
                &format!(
                    "failed to read server ECH key file '{}' during hot reload; keeping previous ECH key",
                    self.path.display()
                ),
            );
            return Some(false);
        };
        let Ok(text) = std::str::from_utf8(bytes.as_slice()) else {
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "security.tls",
                &format!(
                    "failed to decode server ECH key file '{}' as UTF-8 during hot reload; keeping previous ECH key",
                    self.path.display()
                ),
            );
            return Some(false);
        };
        let Ok((entries, retry_config_list)) = decode_server_ech_keys_text(text) else {
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "security.tls",
                &format!(
                    "failed to parse server ECH key file '{}' during hot reload; keeping previous ECH key",
                    self.path.display()
                ),
            );
            return Some(false);
        };
        let Ok(reloaded) =
            crate::raw_tls_config::build_rustls_server_ech_set(&entries, &retry_config_list)
        else {
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "security.tls",
                &format!(
                    "failed to build server ECH runtime config from '{}' during hot reload; keeping previous ECH key",
                    self.path.display()
                ),
            );
            return Some(false);
        };
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = reloaded;
        if let Some(reg) = registry {
            reg.tls_auth_gen.fetch_add(1, Ordering::AcqRel);
        }
        Some(true)
    }
}

impl WatchedResource for WatchedServerEchFile {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        self.refresh_if_changed(Some(registry))
    }
}

fn build_webpki_verifier(
    roots: Arc<RootCertStore>,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, RawTlsConfigError> {
    rustls::client::WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(provider))
        .build()
        .map(|verifier| verifier as Arc<dyn ServerCertVerifier>)
        .map_err(|_| RawTlsConfigError::TlsConfiguration)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn load_unix_system_cert_file(store: &mut RootCertStore, path: &Path) -> usize {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return 0;
    }
    let Ok(bytes) = fs::read(path) else {
        return 0;
    };
    let mut found_pem = false;
    let mut certs = Vec::new();
    for cert in CertificateDer::pem_slice_iter(&bytes).flatten() {
        found_pem = true;
        certs.push(cert);
    }
    if !found_pem && bytes.starts_with(&[0x30]) {
        certs.push(CertificateDer::from(bytes));
    }
    if certs.is_empty() {
        0
    } else {
        let (ok_count, _) = store.add_parsable_certificates(certs);
        ok_count
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn load_unix_system_cert_dir(store: &mut RootCertStore, dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut paths = Vec::new();
    for (idx, entry) in entries.enumerate() {
        if idx >= 2048 {
            break;
        }
        if let Ok(entry) = entry {
            let path = entry.path();
            if fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                paths.push(path);
            }
        }
    }
    paths.sort();
    let mut total = 0usize;
    for path in paths {
        total = total.saturating_add(load_unix_system_cert_file(store, &path));
    }
    total
}

fn load_system_root_certs_into(store: &mut RootCertStore) -> Result<(), RawTlsConfigError> {
    #[cfg(windows)]
    {
        let ders = weneed_network_source::load_windows_system_root_certs()
            .map_err(|_| RawTlsConfigError::MaterialRead)?;
        let (added, _) =
            store.add_parsable_certificates(ders.into_iter().map(CertificateDer::from));
        if added == 0 {
            return Err(RawTlsConfigError::InvalidCertificate);
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let ders = weneed_network_source::darwin::load_macos_system_root_certs()
            .map_err(|_| RawTlsConfigError::MaterialRead)?;
        let (added, _) =
            store.add_parsable_certificates(ders.into_iter().map(CertificateDer::from));
        if added == 0 {
            return Err(RawTlsConfigError::InvalidCertificate);
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut added = 0usize;
        if let Some(env_file) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
            added = added.saturating_add(load_unix_system_cert_file(store, Path::new(&env_file)));
        }
        if let Some(env_dir) = std::env::var_os("SSL_CERT_DIR").filter(|v| !v.is_empty()) {
            for entry in std::env::split_paths(&env_dir) {
                added = added.saturating_add(load_unix_system_cert_dir(store, &entry));
            }
        }
        if added == 0 {
            const SYSTEM_BUNDLE_FILES: &[&str] = &[
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                "/usr/local/share/certs/ca-root-nss.crt",
                "/etc/ssl/cert.pem",
                "/private/etc/ssl/cert.pem",
                "/usr/local/etc/ssl/cert.pem",
            ];
            for candidate in SYSTEM_BUNDLE_FILES {
                added = added.saturating_add(load_unix_system_cert_file(store, Path::new(candidate)));
                if added > 0 {
                    break;
                }
            }
        }
        if added == 0 {
            const SYSTEM_CERT_DIRS: &[&str] = &[
                "/apex/com.android.conscrypt/cacerts",
                "/system/etc/security/cacerts",
                "/etc/ssl/certs",
            ];
            for dir in SYSTEM_CERT_DIRS {
                added = added.saturating_add(load_unix_system_cert_dir(store, Path::new(dir)));
                if added > 0 {
                    break;
                }
            }
        }
        #[cfg(target_os = "ios")]
        if added == 0 {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            added = store.len();
        }
        if added == 0 {
            return Err(RawTlsConfigError::InvalidCertificate);
        }
        Ok(())
    }
}

fn trust_anchor_dedup_key(anchor: &rustls::pki_types::TrustAnchor<'_>) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    ctx.update(&u64::try_from(anchor.subject.as_ref().len()).unwrap_or(u64::MAX).to_be_bytes());
    ctx.update(anchor.subject.as_ref());
    ctx.update(
        &u64::try_from(anchor.subject_public_key_info.as_ref().len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    ctx.update(anchor.subject_public_key_info.as_ref());
    match anchor.name_constraints.as_ref() {
        Some(nc) => {
            ctx.update(&[1]);
            ctx.update(&u64::try_from(nc.as_ref().len()).unwrap_or(u64::MAX).to_be_bytes());
            ctx.update(nc.as_ref());
        }
        None => ctx.update(&[0]),
    }
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    for (dst, &src) in out.iter_mut().zip(digest.as_ref()) {
        *dst = src;
    }
    out
}

fn dedup_root_cert_store(store: &mut RootCertStore) {
    let mut seen = std::collections::HashSet::with_capacity(store.roots.len());
    store
        .roots
        .retain(|anchor| seen.insert(trust_anchor_dedup_key(anchor)));
}

/// Builds a deduplicated [`RootCertStore`] according to `plan`.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if loading required base roots or configured
/// CA files/directories fails, or if the resulting store is empty.
pub fn build_trust_root_store(
    plan: &NativeTrustPlan,
) -> Result<RootCertStore, RawTlsConfigError> {
    let mut store = RootCertStore::empty();
    match plan.store() {
        NativeTrustStore::System => {
            load_system_root_certs_into(&mut store)?;
        }
        NativeTrustStore::Mozilla => {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        NativeTrustStore::Chrome => {
            crate::chrome_roots::load_chrome_roots_into(&mut store)?;
        }
        NativeTrustStore::SystemAndMozilla => {
            if load_system_root_certs_into(&mut store).is_err() {
                weneed_platform_net::log_runtime::emit_global_runtime_warn(
                    "security.tls",
                    "failed to load OS system root CAs for store \"systemAndMozilla\"; continuing with Mozilla built-in roots",
                );
            }
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        NativeTrustStore::SystemAndChrome => {
            if load_system_root_certs_into(&mut store).is_err() {
                weneed_platform_net::log_runtime::emit_global_runtime_warn(
                    "security.tls",
                    "failed to load OS system root CAs for store \"systemAndChrome\"; continuing with Chrome built-in roots",
                );
            }
            crate::chrome_roots::load_chrome_roots_into(&mut store)?;
        }
        NativeTrustStore::None => {}
    }
    let mut loaded = 0usize;
    for path in plan.ca_cert_files() {
        let certs = load_trust_ca_file_certs(path, ROOT_LIMIT.saturating_sub(loaded))?;
        loaded += certs.len();
        for cert in certs {
            store
                .add(cert)
                .map_err(|_| RawTlsConfigError::InvalidCertificate)?;
        }
    }
    for dir in plan.ca_cert_dirs() {
        for path in sorted_cert_files_in_dir(dir, true)? {
            let remaining = ROOT_LIMIT.saturating_sub(loaded);
            if remaining == 0 {
                break;
            }
            let certs = load_trust_ca_dir_entry_certs(&path, remaining);
            for cert in certs {
                if store.add(cert).is_ok() {
                    loaded += 1;
                } else {
                    weneed_platform_net::log_runtime::emit_global_runtime_warn(
                        "security.tls",
                        &format!(
                            "skipping unusable CA certificate in directory entry '{}'",
                            path.display()
                        ),
                    );
                }
            }
        }
    }
    for pem in plan.ca_certs() {
        let certs = certificates(pem.as_bytes(), ROOT_LIMIT.saturating_sub(loaded))?;
        loaded += certs.len();
        for cert in certs {
            store
                .add(cert)
                .map_err(|_| RawTlsConfigError::InvalidCertificate)?;
        }
    }
    dedup_root_cert_store(&mut store);
    if store.is_empty() {
        return Err(RawTlsConfigError::InvalidCertificate);
    }
    Ok(store)
}

fn read_custom_roots(files: &[Box<str>]) -> Result<RootCertStore, RawTlsConfigError> {
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    for path in files {
        let pem = read_material(path, CERTIFICATE_FILE_LIMIT)?;
        let certs = certificates(&pem, ROOT_LIMIT.saturating_sub(count))?;
        count += certs.len();
        for certificate in certs {
            roots
                .add(certificate)
                .map_err(|_| RawTlsConfigError::InvalidCertificate)?;
        }
    }
    Ok(roots)
}

fn load_trust_ca_file_certs(
    path: &Path,
    limit: usize,
) -> Result<Vec<CertificateDer<'static>>, RawTlsConfigError> {
    let path_str = path.to_str().ok_or(RawTlsConfigError::InvalidMaterialPath)?;
    let pem = match read_material(path_str, CERTIFICATE_FILE_LIMIT) {
        Ok(bytes) => bytes,
        Err(RawTlsConfigError::EmptyMaterial) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let text = std::str::from_utf8(&pem).map_err(|_| RawTlsConfigError::MalformedPem)?;
    let mut inside = false;
    let mut count = 0usize;
    for line in text.lines().map(str::trim) {
        if line.is_empty() {
            continue;
        }
        if !inside && line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
            count += 1;
            if count > limit {
                return Err(RawTlsConfigError::MaterialLimit);
            }
        } else if inside && line == "-----END CERTIFICATE-----" {
            inside = false;
        } else if !inside {
            if !line.starts_with('#') {
                return Err(RawTlsConfigError::MalformedPem);
            }
        } else if line.starts_with("-----") {
            return Err(RawTlsConfigError::MalformedPem);
        }
    }
    if inside {
        return Err(RawTlsConfigError::MalformedPem);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let parsed = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RawTlsConfigError::MalformedPem)?;
    if parsed.len() != count {
        return Err(RawTlsConfigError::MalformedPem);
    }
    Ok(parsed)
}

fn load_trust_ca_dir_entry_certs(
    path: &Path,
    remaining_limit: usize,
) -> Vec<CertificateDer<'static>> {
    load_trust_ca_dir_entry_certs_with_warn(path, remaining_limit, |msg| {
        weneed_platform_net::log_runtime::emit_global_runtime_warn("security.tls", &msg);
    })
}

fn load_trust_ca_dir_entry_certs_with_warn(
    path: &Path,
    remaining_limit: usize,
    mut on_warn: impl FnMut(String),
) -> Vec<CertificateDer<'static>> {
    if remaining_limit == 0 {
        return Vec::new();
    }
    let Some(path_str) = path.to_str() else {
        on_warn(format!(
            "skipping non-UTF-8 CA directory entry '{}'",
            path.display()
        ));
        return Vec::new();
    };
    let bytes = match read_material(path_str, CERTIFICATE_FILE_LIMIT) {
        Ok(bytes) => bytes,
        Err(RawTlsConfigError::MaterialLimit) => {
            on_warn(format!(
                "skipping oversized CA directory entry '{}'",
                path.display()
            ));
            return Vec::new();
        }
        Err(_) => {
            on_warn(format!(
                "skipping unreadable CA directory entry '{}'",
                path.display()
            ));
            return Vec::new();
        }
    };
    if bytes.is_empty() {
        on_warn(format!(
            "skipping empty CA directory entry '{}'",
            path.display()
        ));
        return Vec::new();
    }
    let mut certs = Vec::new();
    let mut saw_pem_error = false;
    for item in CertificateDer::pem_slice_iter(&bytes) {
        if let Ok(cert) = item {
            if certs.len() >= remaining_limit {
                break;
            }
            certs.push(cert);
        } else {
            saw_pem_error = true;
            on_warn(format!(
                "skipping malformed PEM block in CA directory entry '{}'",
                path.display()
            ));
        }
    }
    if certs.is_empty() {
        if bytes.first() == Some(&0x30) {
            let candidate = CertificateDer::from(bytes.to_vec());
            if webpki::anchor_from_trusted_cert(&candidate).is_ok() {
                certs.push(candidate);
            } else {
                on_warn(format!(
                    "skipping non-certificate binary entry '{}' in CA directory",
                    path.display()
                ));
            }
        } else if !saw_pem_error {
            on_warn(format!(
                "skipping plain non-PEM entry '{}' in CA directory",
                path.display()
            ));
        }
    }
    certs
}

fn is_trust_dir_cert_filename(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    if ["pem", "crt", "cer"]
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
    {
        return true;
    }
    if !ext.is_empty()
        && ext.bytes().all(|b| b.is_ascii_digit())
        && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
    {
        return stem.len() == 8 && stem.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn sorted_cert_files_in_dir(
    dir: &Path,
    emit_warnings: bool,
) -> Result<Vec<PathBuf>, RawTlsConfigError> {
    sorted_cert_files_in_dir_with_warn(dir, |msg| {
        if emit_warnings {
            weneed_platform_net::log_runtime::emit_global_runtime_warn("security.tls", &msg);
        }
    })
}

fn sorted_cert_files_in_dir_with_warn(
    dir: &Path,
    mut on_warn: impl FnMut(String),
) -> Result<Vec<PathBuf>, RawTlsConfigError> {
    let entries = fs::read_dir(dir).map_err(|_| RawTlsConfigError::MaterialRead)?;
    let mut paths = Vec::new();
    for (index, entry) in entries.enumerate() {
        if index >= MAX_DIR_ENTRIES {
            return Err(RawTlsConfigError::MaterialLimit);
        }
        let Ok(entry) = entry else {
            on_warn(format!(
                "skipping unreadable entry in CA directory '{}'",
                dir.display()
            ));
            continue;
        };
        let path = entry.path();
        match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                on_warn(format!(
                    "skipping subdirectory '{}' in CA directory",
                    path.display()
                ));
            }
            Ok(meta) if !meta.is_file() => {
                on_warn(format!(
                    "skipping non-regular file '{}' in CA directory",
                    path.display()
                ));
            }
            Ok(_) => {
                if is_trust_dir_cert_filename(&path) {
                    paths.push(path);
                } else {
                    on_warn(format!(
                        "skipping non-certificate filename '{}' in CA directory",
                        path.display()
                    ));
                }
            }
            Err(_) => {
                on_warn(format!(
                    "skipping unreadable CA directory entry '{}'",
                    path.display()
                ));
            }
        }
    }
    paths.sort();
    Ok(paths)
}

fn collect_client_trust_paths(trust: Option<&TlsClientTrust>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    fn visit(node: &TlsClientTrust, files: &mut Vec<PathBuf>, dirs: &mut Vec<PathBuf>) {
        match node {
            TlsClientTrust::CaCertificates(sources) => {
                for src in sources {
                    if let TlsMaterial::File(path) = src {
                        files.push(PathBuf::from(path.as_ref()));
                    }
                }
            }
            TlsClientTrust::CaDirectories(dir_list) => {
                for dir in dir_list {
                    dirs.push(PathBuf::from(dir.as_ref()));
                }
            }
            TlsClientTrust::PinnedCertificate(_)
            | TlsClientTrust::PinnedCaCertificate(_)
            | TlsClientTrust::PinnedPublicKey(_) => {}
            TlsClientTrust::All(children) | TlsClientTrust::Any(children) => {
                for child in children {
                    visit(child, files, dirs);
                }
            }
            TlsClientTrust::Not(inner) => visit(inner, files, dirs),
        }
    }
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    if let Some(tree) = trust {
        visit(tree, &mut files, &mut dirs);
    }
    (files, dirs)
}

fn finish_sha256(ctx: Context) -> [u8; 32] {
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    for (dst, &src) in out.iter_mut().zip(digest.as_ref()) {
        *dst = src;
    }
    out
}

fn hash_tls_material(material: &StaticTlsMaterial) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    hash_material_source(&mut ctx, material.certificate());
    ctx.update(b"\x00");
    hash_material_source(&mut ctx, material.key());
    finish_sha256(ctx)
}

fn hash_material_source(ctx: &mut Context, material: &TlsMaterial) {
    match material {
        TlsMaterial::File(path) => {
            ctx.update(b"F");
            hash_file_contents(ctx, Path::new(path.as_ref()));
        }
        TlsMaterial::Inline(_) => {
            ctx.update(b"I");
        }
    }
}

fn hash_files_and_dirs(files: &[PathBuf], dirs: &[PathBuf]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    ctx.update(&(files.len() as u64).to_be_bytes());
    for file in files {
        hash_file_contents(&mut ctx, file);
    }
    ctx.update(&(dirs.len() as u64).to_be_bytes());
    for dir in dirs {
        match sorted_cert_files_in_dir(dir, false) {
            Ok(dir_files) => {
                ctx.update(b"D");
                ctx.update(&(dir_files.len() as u64).to_be_bytes());
                for file in dir_files {
                    if let Some(name) = file.file_name().and_then(|n| n.to_str()) {
                        ctx.update(&(name.len() as u64).to_be_bytes());
                        ctx.update(name.as_bytes());
                    }
                    hash_file_contents(&mut ctx, &file);
                }
            }
            Err(_) => ctx.update(b"E"),
        }
    }
    finish_sha256(ctx)
}

fn hash_file_contents(ctx: &mut Context, path: &Path) {
    let Ok(file) = File::open(path) else {
        ctx.update(b"M");
        return;
    };
    ctx.update(b"O");
    let mut buf = Vec::new();
    let limit = (CERTIFICATE_FILE_LIMIT as u64).max(16 * 1024 * 1024);
    if file.take(limit + 1).read_to_end(&mut buf).is_ok() {
        ctx.update(&(buf.len() as u64).to_be_bytes());
        ctx.update(&buf);
    } else {
        ctx.update(b"R");
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/live_reload_tests.rs"]
mod tests;
