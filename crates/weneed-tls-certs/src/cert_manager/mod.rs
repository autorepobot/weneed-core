#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


mod acme;
mod challenges;
mod dns01;
mod generation;
mod local_ca;
mod store;
mod workers;

use std::collections::{HashMap, HashSet};
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use tokio::net::TcpListener;
use weneed_config_adapter::{
    AcmeChallengePlan, CoreConfigPlan, NativeAcmePlan, NativeCertificateProviderKind,
    NativeCloudflareOriginCaPlan, NativeLogLevel,
};
use weneed_platform_net::log_runtime::LogRuntime;
use weneed_platform_net::platform_network::PlatformNetwork;
use weneed_reality_server_flight::CancellationToken;

use weneed_platform_net::accept_stop::AcceptStopSignal;
use crate::cert_crypto::ManagedSigningKey;
use crate::cert_http::{CertHttpClient, CertHttpTrust};
use crate::live_reload::{CertProviderBackend, LiveReloadRegistry, LiveServerCertResolver};
use crate::raw_tls_config::{PRIVATE_KEY_FILE_LIMIT, ServerTlsEndpoint};
use crate::simple_tls::CertUrlTransport;

pub use challenges::{
    ActiveAlpn01Challenge, CertificateProviderRegistry, Http01ChallengeRegistry,
    ProviderBackendEntry, TlsAlpn01Coordinator,
};
pub use dns01::wait_dns01_propagation;
pub use local_ca::LocalCaProviderState;
pub use store::DynamicCertSlot;

use acme::run_acme_provider_worker;
use challenges::{
    NoFallbackResolver, bind_default_http01_port_on, serve_http01_listener,
    serve_standalone_alpn01_listener,
};
use local_ca::WatchedLocalCa;
use store::{
    ensure_writable_dir, fingerprint_acme, fingerprint_cf, hash_tls_material_pair,
    read_tls_material_text,
};
use workers::{run_cloudflare_origin_ca_worker, run_dynamic_ocsp_worker, run_static_ocsp_worker};

#[cfg(test)]
use aws_lc_rs::digest;
#[cfg(test)]
use rustls::pki_types::CertificateDer;
#[cfg(test)]
use rustls::sign::{CertifiedKey, SingleCertAndKey};
#[cfg(test)]
use std::net::{IpAddr, Ipv4Addr};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use weneed_config_adapter::{
    AcmeCaPlan, AcmeIdentifierPlan, CertKeyType, NativeLocalCaPlan, PersistedCertMetadataWire,
    TlsMaterial,
};
#[cfg(test)]
use crate::cert_crypto::{
    SanEntry, compute_ari_cert_id, now_unix_secs, pem_encode, sign_local_ca_leaf_at,
    validate_and_load_local_ca_at,
};
#[cfg(test)]
use acme::{ordered_acme_domains, unreplaced_ari_cert_id};
#[cfg(test)]
use challenges::normalize_http01_host;
#[cfg(test)]
use dns01::build_alidns_signed_query;
#[cfg(test)]
use local_ca::LOCAL_CA_RATE_LIMIT_MAX_PER_IP;
#[cfg(test)]
use store::{ATOMIC_TMP_SEQ, atomic_write_private_key, persist_issued_cert, write_flat_fixture};

// ---------- PreparedCertificateManager & CertificateRuntimeManager ----------

struct PreparedAcmeMeta {
    tag: Box<str>,
    plan: NativeAcmePlan,
    slot: Arc<DynamicCertSlot>,
    trust: CertHttpTrust,
    initial_account_key: Option<ManagedSigningKey>,
}

impl PreparedAcmeMeta {
    fn register_replacements(&self, live: &LiveReloadRegistry) {
        let scope = crate::live_reload::ReplacementScope::new(
            &self.plan.data_dir,
            &fingerprint_acme(&self.plan),
        );
        live.issuance.register(scope);
    }
}

struct PreparedCfMeta {
    tag: Box<str>,
    plan: NativeCloudflareOriginCaPlan,
    slot: Arc<DynamicCertSlot>,
}

struct PreparedStaticMeta {
    resolver: Arc<LiveServerCertResolver>,
    ocsp_stapling: bool,
}

pub struct PreparedCertificateManager {
    registry: Arc<CertificateProviderRegistry>,
    static_entries: Vec<PreparedStaticMeta>,
    cf_entries: Vec<PreparedCfMeta>,
    acme_entries: Vec<PreparedAcmeMeta>,
    url_transport: Option<Arc<dyn CertUrlTransport>>,
    detour_groups: weneed_routing_core::DetourGroups,
    platform: Option<PlatformNetwork>,
    live_reload: Arc<LiveReloadRegistry>,
    user_agent: Box<str>,
    acme_planned_challenge_addrs: Vec<SocketAddr>,
    allow_unbound_warning: bool,
}

impl PreparedCertificateManager {
    /// Prepares all configured certificate providers (static, local CA, Cloudflare
    /// Origin CA, and ACME) and installs the backend on `live_reload`.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string if any provider material, data directory,
    /// warm-cache bootstrap constraint, or key/certificate validation fails.
    pub fn prepare_registry(
        config: &CoreConfigPlan,
        live_reload: &Arc<LiveReloadRegistry>,
    ) -> Result<Self, String> {
        let plans = config.certificate_providers();
        let crypto_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

        let mut backend_map: HashMap<Box<str>, ProviderBackendEntry> = HashMap::new();
        let mut static_entries = Vec::new();
        let mut cf_entries = Vec::new();
        let mut acme_entries = Vec::new();
        let mut acme_planned_challenge_addrs = Vec::new();

        let ntp_clock = live_reload.ntp_clock();
        for p in plans {
            match &p.kind {
                NativeCertificateProviderKind::Static {
                    material,
                    ocsp_stapling,
                } => {
                    let resolver = live_reload
                        .server_cert_resolver(material, &crypto_provider)
                        .map_err(|err| format!("invalid static certificate provider '{}': {err}", p.tag))?;
                    backend_map.insert(
                        p.tag.clone(),
                        ProviderBackendEntry::Static(Arc::clone(&resolver)),
                    );
                    static_entries.push(PreparedStaticMeta {
                        resolver,
                        ocsp_stapling: *ocsp_stapling,
                    });
                }
                NativeCertificateProviderKind::LocalCa(local_ca) => {
                    let state = Arc::new(LocalCaProviderState::new(
                        local_ca.clone(),
                        Arc::clone(&ntp_clock),
                    )?);
                    if local_ca.auto_reload {
                        let initial_hash =
                            hash_tls_material_pair(&local_ca.ca_cert, &local_ca.ca_key);
                        live_reload.add_watcher(Arc::new(WatchedLocalCa {
                            state: Arc::clone(&state),
                            last_hash: Mutex::new(initial_hash),
                        }));
                    }
                    backend_map.insert(p.tag.clone(), ProviderBackendEntry::LocalCa(state));
                }
                NativeCertificateProviderKind::CloudflareOriginCa(cf) => {
                    let entry = prepare_cf_provider(&p.tag, cf, &ntp_clock)?;
                    backend_map.insert(
                        p.tag.clone(),
                        ProviderBackendEntry::Dynamic(Arc::clone(&entry.slot)),
                    );
                    cf_entries.push(entry);
                }
                NativeCertificateProviderKind::Acme(acme) => {
                    let entry = prepare_acme_provider(
                        &p.tag,
                        acme,
                        &ntp_clock,
                        &mut acme_planned_challenge_addrs,
                    )?;
                    entry.register_replacements(live_reload);
                    backend_map.insert(
                        p.tag.clone(),
                        ProviderBackendEntry::Dynamic(Arc::clone(&entry.slot)),
                    );
                    acme_entries.push(entry);
                }
            }
        }

        let registry = Arc::new(CertificateProviderRegistry {
            providers: backend_map,
            http01: Arc::new(Http01ChallengeRegistry::default()),
            alpn01: Arc::new(TlsAlpn01Coordinator::default()),
        });
        live_reload.set_cert_backend(Arc::clone(&registry) as Arc<dyn CertProviderBackend>);

        let runtime = &config.log().runtime;
        let allow_unbound_warning = runtime.effective_level_for("certificates")
            <= NativeLogLevel::Warn
            && runtime.outputs.iter().any(|output| {
                matches!(
                    output.target,
                    weneed_config_adapter::NativeLogOutputTarget::Stderr
                )
            });
        Ok(Self {
            registry,
            static_entries,
            cf_entries,
            acme_entries,
            url_transport: None,
            detour_groups: weneed_routing_core::DetourGroups::default(),
            platform: None,
            live_reload: Arc::clone(live_reload),
            user_agent: config.user_agent().into(),
            acme_planned_challenge_addrs,
            allow_unbound_warning,
        })
    }

    #[must_use]
    pub fn detour_indices(&self) -> Vec<usize> {
        let mut detour_indices = Vec::new();
        for cf in &self.cf_entries {
            if let Some(idx) = cf.plan.detour_index {
                detour_indices.push(idx);
            }
        }
        for acme in &self.acme_entries {
            if let Some(idx) = acme.plan.detour_index {
                detour_indices.push(idx);
            }
        }
        detour_indices
    }

    pub fn bind_transport(
        &mut self,
        platform: PlatformNetwork,
        url_transport: Arc<dyn CertUrlTransport>,
        detour_groups: weneed_routing_core::DetourGroups,
    ) {
        self.platform = Some(platform);
        self.url_transport = Some(url_transport);
        self.detour_groups = detour_groups;
    }

    /// Supply the live selector before the certificate workers can issue requests.
    ///
    /// # Errors
    /// A group detour must be bound to exactly one instance.
    pub fn bind_detour_groups(
        &self,
        selector: Option<Arc<dyn weneed_routing_core::DetourSelector>>,
    ) -> Result<(), weneed_routing_core::DetourGroupError> {
        self.detour_groups.bind(selector)
    }

    #[must_use]
    pub fn planned_challenge_addrs(&self) -> &[SocketAddr] {
        &self.acme_planned_challenge_addrs
    }

    /// Binds required ACME challenge listeners and starts background certificate
    /// issuance, ARI renewal, and OCSP stapling workers.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string if binding challenge sockets,
    /// initializing the ALPN-01 fallback TLS config, or spawning the manager
    /// thread fails.
    pub fn start(
        self,
        log_runtime: Option<Arc<LogRuntime>>,
        parent_cancel: CancellationToken,
    ) -> Result<CertificateRuntimeManager, String> {
        let registry = Arc::clone(&self.live_reload);
        let manager = self.start_staged(log_runtime, parent_cancel)?;
        registry.activate_certificate_publication();
        Ok(manager)
    }

    /// Bind a candidate without issuing, migrating or recovering certificates.
    /// The owner must activate the registry only after successful promotion.
    ///
    /// # Errors
    /// Returns the same binding and startup failures as the immediate start path.
    pub fn start_staged(
        self,
        log_runtime: Option<Arc<LogRuntime>>,
        parent_cancel: CancellationToken,
    ) -> Result<CertificateRuntimeManager, String> {
        if !self.detour_groups.is_ready() {
            return Err("certificate provider detour group is unbound".to_owned());
        }
        let inline_ocsp = self.live_reload.inline_ocsp_resolvers();
        if self.static_entries.is_empty()
            && self.cf_entries.is_empty()
            && self.acme_entries.is_empty()
            && inline_ocsp.is_empty()
        {
            let accept_stop = AcceptStopSignal::new();
            accept_stop.mark_stopped();
            return Ok(CertificateRuntimeManager {
                stop: CancellationToken::new(),
                accept_stop,
                join: None,
                bound_challenge_addrs: Box::new([]),
            });
        }

        let (all_bound_addrs, std_http01, std_alpn01) =
            bind_acme_challenge_listeners(&self.acme_entries)?;
        let alpn_fallback_cfg = build_alpn01_fallback_config()?;

        let stop = CancellationToken::new();
        let accept_stop = AcceptStopSignal::new();
        let worker_stop = stop.clone();
        let worker_accept_stop = accept_stop.clone();
        let link_stop = stop.clone();
        let join = std::thread::Builder::new()
            .name("weneed-cert-mgr".to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                struct ExitGuard(AcceptStopSignal);
                impl Drop for ExitGuard {
                    fn drop(&mut self) {
                        self.0.mark_stopped();
                    }
                }
                let _exit_guard = ExitGuard(worker_accept_stop.clone());
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return false;
                };
                let transport = self.url_transport.clone();
                let publication = Arc::clone(&self.live_reload);
                rt.block_on(async move {
                    let cancel_link = tokio::spawn(async move {
                        tokio::select! {
                            () = parent_cancel.cancelled() => link_stop.cancel(),
                            () = publication.issuance.retired() => link_stop.cancel(),
                            () = link_stop.cancelled() => {}
                        }
                    });
                    let workers_clean = Box::pin(run_certificate_manager_loop(
                        self,
                        PreparedChallengeListeners {
                            std_http01,
                            std_alpn01,
                            alpn_fallback_cfg,
                        },
                        inline_ocsp,
                        log_runtime,
                        worker_stop,
                        worker_accept_stop,
                    ))
                    .await;
                    cancel_link.abort();
                    let link_clean = cancel_link.await.map_or_else(|error| error.is_cancelled(), |()| true);
                    let transport_clean = match transport {
                        Some(transport) => transport.shutdown(Instant::now() + Duration::from_secs(5)).await,
                        None => true,
                    };
                    workers_clean && link_clean && transport_clean
                })
            })
            .map_err(|e| format!("failed spawning certificate manager thread: {e}"))?;

        Ok(CertificateRuntimeManager {
            stop,
            accept_stop,
            join: Some(join),
            bound_challenge_addrs: all_bound_addrs.into_boxed_slice(),
        })
    }
}

type BoundChallengeListeners = (
    Vec<SocketAddr>,
    Vec<(std::net::TcpListener, SocketAddr)>,
    Vec<(std::net::TcpListener, SocketAddr, Vec<Box<str>>)>,
);

fn prepare_cf_provider(
    tag: &str,
    cf: &NativeCloudflareOriginCaPlan,
    ntp_clock: &Arc<weneed_platform_net::NtpClock>,
) -> Result<PreparedCfMeta, String> {
    ensure_writable_dir(&cf.data_dir)?;
    let fp = fingerprint_cf(cf);
    let slot = Arc::new(DynamicCertSlot::new(Box::<str>::from(tag), false));
    let storage = generation::Store::cloudflare(cf, &fp);
    slot.prepare(&storage, ntp_clock)?;
    if cf.detour_solely_self_dependent && slot.current().is_none() {
        return Err(format!(
            "cold-start certificate bootstrap deadlock for provider '{tag}': warm cache is missing, expired, or mismatched while detour relies solely on this provider"
        ));
    }
    Ok(PreparedCfMeta {
        tag: Box::<str>::from(tag),
        plan: cf.clone(),
        slot,
    })
}

fn prepare_acme_provider(
    tag: &str,
    acme: &NativeAcmePlan,
    ntp_clock: &Arc<weneed_platform_net::NtpClock>,
    acme_planned_challenge_addrs: &mut Vec<SocketAddr>,
) -> Result<PreparedAcmeMeta, String> {
    ensure_writable_dir(&acme.data_dir)?;
    // An absent directory can have a different lexical form before the
    // first start. Resolve it once after creation, outside the lifecycle
    // locks. Preparation, the receipt scope and the worker use this plan.
    let mut prepared = acme.clone();
    prepared.data_dir = std::fs::canonicalize(&acme.data_dir)
        .map_err(|_| "cannot resolve the prepared ACME provider directory".to_owned())?;
    let trust = CertHttpTrust::from_tls_material(acme.ca_cert.as_ref())?;
    let initial_account_key = if let Some(mat) = &acme.account_key {
        let pem = read_tls_material_text(mat, PRIVATE_KEY_FILE_LIMIT)?;
        Some(ManagedSigningKey::from_pem_str(&pem)?)
    } else {
        None
    };
    match &acme.challenge {
        AcmeChallengePlan::Http01 {
            listen,
            default_port_80,
        } => {
            if *default_port_80 {
                acme_planned_challenge_addrs.push(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 80)));
            } else {
                acme_planned_challenge_addrs.extend_from_slice(listen);
            }
        }
        AcmeChallengePlan::TlsAlpn01 { listen } => {
            acme_planned_challenge_addrs.extend_from_slice(listen);
        }
        AcmeChallengePlan::Dns01(_) => {}
    }
    let fp = fingerprint_acme(&prepared);
    let slot = Arc::new(DynamicCertSlot::new(Box::<str>::from(tag), acme.ocsp_stapling));
    let storage = generation::Store::acme(&prepared, &fp);
    slot.prepare(&storage, ntp_clock)?;
    if acme.detour_solely_self_dependent && slot.current().is_none() {
        return Err(format!(
            "cold-start certificate bootstrap deadlock for provider '{tag}': warm cache is missing, expired, or mismatched while detour relies solely on this provider"
        ));
    }
    Ok(PreparedAcmeMeta {
        tag: Box::<str>::from(tag),
        plan: prepared,
        slot,
        trust,
        initial_account_key,
    })
}

fn bind_acme_challenge_listeners(
    acme_entries: &[PreparedAcmeMeta],
) -> Result<BoundChallengeListeners, String> {
    let mut seen_http01_addrs: HashSet<SocketAddr> = HashSet::new();
    let mut seen_http01_default = false;
    let mut seen_alpn01_addrs: HashMap<SocketAddr, usize> = HashMap::new();
    let mut all_bound_addrs = Vec::new();
    let mut std_http01: Vec<(std::net::TcpListener, SocketAddr)> = Vec::new();
    let mut std_alpn01: Vec<(std::net::TcpListener, SocketAddr, Vec<Box<str>>)> = Vec::new();

    for entry in acme_entries {
        match &entry.plan.challenge {
            AcmeChallengePlan::Http01 {
                listen,
                default_port_80,
            } => {
                if *default_port_80 {
                    if !seen_http01_default {
                        seen_http01_default = true;
                        let (std_listener, local) = bind_default_http01_port_on(80)?;
                        all_bound_addrs.push(local);
                        std_http01.push((std_listener, local));
                    }
                } else {
                    for &addr in listen {
                        if addr.port() != 0 && !seen_http01_addrs.insert(addr) {
                            continue;
                        }
                        let std_listener = std::net::TcpListener::bind(addr)
                            .map_err(|e| format!("failed to bind ACME http01 listener {addr}: {e}"))?;
                        std_listener
                            .set_nonblocking(true)
                            .map_err(|e| format!("failed configuring nonblocking http01 listener: {e}"))?;
                        let local = std_listener
                            .local_addr()
                            .map_err(|e| format!("failed querying bound http01 address: {e}"))?;
                        all_bound_addrs.push(local);
                        std_http01.push((std_listener, local));
                    }
                }
            }
            AcmeChallengePlan::TlsAlpn01 { listen } if !listen.is_empty() => {
                for &addr in listen {
                    if addr.port() != 0
                        && let Some(&existing_idx) = seen_alpn01_addrs.get(&addr)
                    {
                        if let Some((_, _, tags)) = std_alpn01.get_mut(existing_idx)
                            && !tags.contains(&entry.tag)
                        {
                            tags.push(entry.tag.clone());
                        }
                        continue;
                    }
                    let std_listener = std::net::TcpListener::bind(addr)
                        .map_err(|e| format!("failed to bind ACME tlsAlpn01 listener {addr}: {e}"))?;
                    std_listener
                        .set_nonblocking(true)
                        .map_err(|e| format!("failed configuring nonblocking tlsAlpn01 listener: {e}"))?;
                    let local = std_listener
                        .local_addr()
                        .map_err(|e| format!("failed querying bound tlsAlpn01 address: {e}"))?;
                    all_bound_addrs.push(local);
                    let slot_idx = std_alpn01.len();
                    std_alpn01.push((std_listener, local, vec![entry.tag.clone()]));
                    if addr.port() != 0 {
                        seen_alpn01_addrs.insert(addr, slot_idx);
                    }
                }
            }
            _ => {}
        }
    }
    Ok((all_bound_addrs, std_http01, std_alpn01))
}

fn build_alpn01_fallback_config() -> Result<Arc<ServerConfig>, String> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("failed initializing ALPN-01 fallback TLS config: {e}"))?
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(NoFallbackResolver));
    cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    Ok(Arc::new(cfg))
}

pub struct CertificateRuntimeManager {
    stop: CancellationToken,
    accept_stop: AcceptStopSignal,
    join: Option<JoinHandle<bool>>,
    bound_challenge_addrs: Box<[SocketAddr]>,
}

impl CertificateRuntimeManager {
    #[must_use]
    pub fn bound_challenge_addrs(&self) -> &[SocketAddr] {
        &self.bound_challenge_addrs
    }

    pub fn cancel(&self) {
        self.stop.cancel();
    }

    #[must_use]
    pub fn accept_stop_signal(&self) -> AcceptStopSignal {
        self.accept_stop.clone()
    }

    /// Stops certificate work and reports whether the worker joined normally.
    #[must_use]
    pub fn finish(mut self) -> bool {
        self.join()
    }

    fn join(&mut self) -> bool {
        self.cancel();
        self.join.take().is_none_or(|handle| handle.join().is_ok_and(std::convert::identity))
    }
}

impl Drop for CertificateRuntimeManager {
    fn drop(&mut self) {
        if !self.join() {
            eprintln!("certificate worker panicked during rollback");
        }
    }
}

fn emit_cert_log(log: Option<&Arc<LogRuntime>>, level: NativeLogLevel, msg: &str) {
    if let Some(l) = log {
        l.emit_runtime(level, "certificates", msg);
    }
}

fn spawn_challenge_listeners(
    prep: &PreparedCertificateManager,
    std_http01: Vec<(std::net::TcpListener, SocketAddr)>,
    std_alpn01: Vec<(std::net::TcpListener, SocketAddr, Vec<Box<str>>)>,
    alpn_fallback_cfg: &Arc<ServerConfig>,
    stop: &CancellationToken,
    accept_stop: AcceptStopSignal,
) -> tokio::task::JoinHandle<()> {
    let challenge_stop = CancellationToken::new();
    let mut challenge_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    for (std_listener, addr) in std_http01 {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            continue;
        };
        let registry = Arc::clone(&prep.registry.http01);
        let cancel = challenge_stop.clone();
        challenge_handles.push(tokio::spawn(async move {
            serve_http01_listener(listener, addr, registry, cancel).await;
        }));
    }
    for (std_listener, addr, acme_tags) in std_alpn01 {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            continue;
        };
        let endpoint = ServerTlsEndpoint {
            config: Arc::clone(alpn_fallback_cfg),
            inplace_acme_tags: acme_tags.into_boxed_slice().into(),
            reject_unknown_sni: true,
            registry: Some(Arc::clone(&prep.live_reload)),
        };
        let cancel = challenge_stop.clone();
        challenge_handles.push(tokio::spawn(async move {
            serve_standalone_alpn01_listener(listener, addr, endpoint, cancel).await;
        }));
    }
    let stop_link = stop.clone();
    tokio::spawn(async move {
        tokio::select! {
            biased;
            () = stop_link.cancelled() => {}
            () = accept_stop.cancel.cancelled() => {}
        }
        challenge_stop.cancel();
        for ch in challenge_handles {
            let _ = ch.await;
        }
        accept_stop.mark_stopped();
    })
}

struct PreparedChallengeListeners {
    std_http01: Vec<(std::net::TcpListener, SocketAddr)>,
    std_alpn01: Vec<(std::net::TcpListener, SocketAddr, Vec<Box<str>>)>,
    alpn_fallback_cfg: Arc<ServerConfig>,
}

struct OcspWorkerPools {
    static_entries: Vec<PreparedStaticMeta>,
    inline_ocsp: Vec<Arc<LiveServerCertResolver>>,
    ocsp_dynamic_slots: Vec<(Arc<DynamicCertSlot>, CertHttpClient)>,
}

fn spawn_ocsp_workers(
    pools: OcspWorkerPools,
    default_http: &CertHttpClient,
    live_reload: &Arc<LiveReloadRegistry>,
    log: Option<&Arc<LogRuntime>>,
    stop: &CancellationToken,
    handles: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    let OcspWorkerPools {
        static_entries,
        inline_ocsp,
        ocsp_dynamic_slots,
    } = pools;
    let mut seen_resolver_ptrs: HashSet<usize> = HashSet::new();
    for r in inline_ocsp {
        if seen_resolver_ptrs.insert(Arc::as_ptr(&r) as usize) {
            let http = default_http.clone();
            let lr = Arc::clone(live_reload);
            let log_cloned = log.cloned();
            let cancel = stop.clone();
            handles.push(tokio::spawn(async move {
                run_static_ocsp_worker(r, http, lr, log_cloned, cancel).await;
            }));
        }
    }
    for s in static_entries {
        if s.ocsp_stapling && seen_resolver_ptrs.insert(Arc::as_ptr(&s.resolver) as usize) {
            let http = default_http.clone();
            let lr = Arc::clone(live_reload);
            let log_cloned = log.cloned();
            let cancel = stop.clone();
            handles.push(tokio::spawn(async move {
                run_static_ocsp_worker(s.resolver, http, lr, log_cloned, cancel).await;
            }));
        }
    }
    for (slot, http) in ocsp_dynamic_slots {
        let lr = Arc::clone(live_reload);
        let log_cloned = log.cloned();
        let cancel = stop.clone();
        handles.push(tokio::spawn(async move {
            run_dynamic_ocsp_worker(slot, http, lr, log_cloned, cancel).await;
        }));
    }
}

async fn run_certificate_manager_loop(
    prep: PreparedCertificateManager,
    listeners: PreparedChallengeListeners,
    inline_ocsp: Vec<Arc<LiveServerCertResolver>>,
    log: Option<Arc<LogRuntime>>,
    stop: CancellationToken,
    accept_stop: AcceptStopSignal,
) -> bool {
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    handles.push(spawn_challenge_listeners(
        &prep,
        listeners.std_http01,
        listeners.std_alpn01,
        &listeners.alpn_fallback_cfg,
        &stop,
        accept_stop,
    ));

    let default_platform = prep.platform.clone().unwrap_or_default();
    for cf in prep.cf_entries {
        let http = CertHttpClient {
            platform: default_platform.clone(),
            live_reload: Some(Arc::clone(&prep.live_reload)),
            transport: prep.url_transport.clone(),
            detour_index: cf.plan.detour_index,
            domain_resolver: cf.plan.domain_resolver,
            user_agent: prep.user_agent.clone(),
            trust: CertHttpTrust::Default,
        };
        let live_reload = Arc::clone(&prep.live_reload);
        let log_cloned = log.clone();
        let cancel = stop.clone();
        handles.push(tokio::spawn(async move {
            if !live_reload.issuance.wait(&cancel).await {
                return;
            }
            Box::pin(run_cloudflare_origin_ca_worker(cf, http, live_reload, log_cloned, cancel))
                .await;
        }));
    }

    let mut ocsp_dynamic_slots: Vec<(Arc<DynamicCertSlot>, CertHttpClient)> = Vec::new();
    for acme in prep.acme_entries {
        let detour_index = acme.plan.detour_index;
        let acme_ca_http = CertHttpClient {
            platform: default_platform.clone(),
            live_reload: Some(Arc::clone(&prep.live_reload)),
            transport: prep.url_transport.clone(),
            detour_index,
            domain_resolver: acme.plan.domain_resolver,
            user_agent: prep.user_agent.clone(),
            trust: acme.trust.clone(),
        };
        let acme_ext_http = CertHttpClient {
            platform: default_platform.clone(),
            live_reload: Some(Arc::clone(&prep.live_reload)),
            transport: prep.url_transport.clone(),
            detour_index,
            domain_resolver: acme.plan.domain_resolver,
            user_agent: prep.user_agent.clone(),
            trust: CertHttpTrust::Default,
        };
        if acme.slot.ocsp_stapling {
            ocsp_dynamic_slots.push((Arc::clone(&acme.slot), acme_ext_http.clone()));
        }
        let registry = Arc::clone(&prep.registry);
        let live_reload = Arc::clone(&prep.live_reload);
        // An optional embedding logger does not override an explicit choice
        // to suppress warnings or to exclude the stderr destination.
        let log_cloned = log
            .clone()
            .or_else(|| (!prep.allow_unbound_warning).then(LogRuntime::disabled));
        let cancel = stop.clone();
        handles.push(tokio::spawn(async move {
            if !live_reload.issuance.wait(&cancel).await {
                return;
            }
            Box::pin(run_acme_provider_worker(
                acme,
                acme_ca_http,
                acme_ext_http,
                registry,
                live_reload,
                log_cloned,
                cancel,
            ))
            .await;
        }));
    }

    let default_http = CertHttpClient {
        platform: default_platform,
        live_reload: Some(Arc::clone(&prep.live_reload)),
        transport: prep.url_transport.clone(),
        detour_index: None,
        domain_resolver: None,
        user_agent: prep.user_agent.clone(),
        trust: CertHttpTrust::Default,
    };
    spawn_ocsp_workers(
        OcspWorkerPools {
            static_entries: prep.static_entries,
            inline_ocsp,
            ocsp_dynamic_slots,
        },
        &default_http,
        &prep.live_reload,
        log.as_ref(),
        &stop,
        &mut handles,
    );

    stop.cancelled().await;
    let mut workers_clean = true;
    for h in handles {
        if let Err(error) = h.await
            && !error.is_cancelled()
        {
            workers_clean = false;
        }
    }
    workers_clean
}

#[cfg(test)]
#[path = "../unit_tests/inline/cert_manager_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../unit_tests/issued_activation_tests.rs"]
mod issued_activation_tests;

#[cfg(test)]
#[path = "../unit_tests/certificate_fixtures.rs"]
mod fixtures;
