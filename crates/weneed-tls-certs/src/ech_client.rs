// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime client ECH resolution, outer-cert authentication, `retry_configs` 1x recovery,
//! and XHTTP download credential/header gating (`merged-184`).
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use aws_lc_rs::digest::Context;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{EchConfig, EchMode};
use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use weneed_config_adapter::{ClientEchPlan, ClientEchSource, RawTlsClientPlan};
use weneed_routing_core::DomainName;

use crate::live_reload::{HttpsEchLookupOutcome, LiveReloadRegistry, WatchedEchConfigFile};
use crate::raw_tls_config::RawTlsConfigError;

/// Callback notified when rustls receives ECH `retry_configs` from an outer rejection.
pub type RetryObserver = Arc<dyn Fn(&[u8]) + Send + Sync>;

#[derive(Clone, Default)]
pub struct RetryConfigsSlot(Arc<Mutex<Option<Vec<u8>>>>);

impl RetryConfigsSlot {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn observer(&self) -> RetryObserver {
        let slot = Arc::clone(&self.0);
        Arc::new(move |bytes: &[u8]| {
            if bytes.is_empty() {
                return;
            }
            let mut guard = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_none() {
                *guard = Some(bytes.to_vec());
            }
        })
    }

    pub fn take(&self) -> Option<Vec<u8>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// Shared ECH `public_name` gate linking an XHTTP main upload leg to an independent download leg.
#[derive(Clone)]
pub struct SharedMainEchIdentity(Arc<SharedMainEchInner>);

#[cfg(test)]
#[path = "ech_identity_tests.rs"]
mod identity_tests;

struct SharedMainEchInner {
    state: Mutex<MainEchState>,
    cv: Condvar,
    watch: tokio::sync::watch::Sender<bool>,
}

enum MainEchState {
    Pending(usize),
    Authenticated(Option<Box<str>>),
    Failed,
}

impl Default for SharedMainEchIdentity {
    fn default() -> Self {
        let (watch, _rx) = tokio::sync::watch::channel(false);
        Self(Arc::new(SharedMainEchInner {
            state: Mutex::new(MainEchState::Pending(0)),
            cv: Condvar::new(),
            watch,
        }))
    }
}

impl SharedMainEchIdentity {
    fn begin(&self) -> MainEchAttempt {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &mut *state {
            MainEchState::Pending(count) => *count += 1,
            MainEchState::Failed => *state = MainEchState::Pending(1),
            MainEchState::Authenticated(_) => {}
        }
        MainEchAttempt {
            identity: self.clone(),
            settled: AtomicBool::new(false),
        }
    }

    fn finish_unsuccessful(&self, owned: bool) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let MainEchState::Pending(count) = &mut *state {
            if owned {
                *count -= 1;
            }
            if *count == 0 {
                *state = MainEchState::Failed;
                self.0.watch.send_replace(true);
                self.0.cv.notify_all();
            }
        }
    }

    #[must_use]
    pub fn matches_authenticated(&self, public_name: Option<&str>) -> bool {
        let state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        matches!(&*state, MainEchState::Authenticated(name) if name.as_deref() == public_name)
    }

    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, public_name: Option<&str>) {
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = MainEchState::Authenticated(public_name.map(Box::from));
        let _ = self.0.watch.send(true);
        self.0.cv.notify_all();
    }

    pub fn record_failed(&self) {
        self.finish_unsuccessful(false);
    }

    pub fn wait_check_download_sync(
        &self,
        public_name: Option<&str>,
        deadline: Instant,
    ) -> bool {
        let mut guard = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            match &*guard {
                MainEchState::Authenticated(main_name) => {
                    return main_name.as_deref() == public_name;
                }
                MainEchState::Failed => return false,
                MainEchState::Pending(_) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return false;
                    }
                    let (next, wait_res) = self
                        .0
                        .cv
                        .wait_timeout(guard, deadline.saturating_duration_since(now))
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = next;
                    if wait_res.timed_out() && matches!(&*guard, MainEchState::Pending(_)) {
                        return false;
                    }
                }
            }
        }
    }

    pub async fn wait_check_download_async(
        &self,
        public_name: Option<&str>,
        deadline: Instant,
    ) -> bool {
        let mut rx = self.0.watch.subscribe();
        loop {
            {
                let guard = self
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match &*guard {
                    MainEchState::Authenticated(main_name) => {
                        return main_name.as_deref() == public_name;
                    }
                    MainEchState::Failed => return false,
                    MainEchState::Pending(_) => {}
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            if tokio::time::timeout_at(deadline.into(), rx.changed())
                .await
                .is_err()
            {
                let guard = self
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                return matches!(
                    &*guard,
                    MainEchState::Authenticated(main_name)
                        if main_name.as_deref() == public_name
                );
            }
        }
    }
}

/// One live owner of the main identity decision, including cancellation.
pub struct MainEchAttempt {
    identity: SharedMainEchIdentity,
    settled: AtomicBool,
}

impl MainEchAttempt {
    fn fail(&self) {
        if !self.settled.swap(true, Ordering::AcqRel) {
            self.identity.finish_unsuccessful(true);
        }
    }
}

impl Drop for MainEchAttempt {
    fn drop(&mut self) {
        self.fail();
    }
}

#[derive(Clone)]
pub enum EchPairRole {
    Main(SharedMainEchIdentity),
    DownloadGate(SharedMainEchIdentity),
}

/// Fail-closed outer verifier used when a config enables `insecure: true`:
/// outer ECH rejection certificates and `retry_configs` are never trusted.
#[derive(Debug)]
pub struct AlwaysRejectOuterVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl AlwaysRejectOuterVerifier {
    #[must_use]
    pub fn new(provider: &CryptoProvider) -> Self {
        Self {
            algorithms: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for AlwaysRejectOuterVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Err(Error::General(
            "ECH outer certificate fallback is rejected when insecure=true".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General(
            "ECH outer signature verification rejected when insecure=true".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General(
            "ECH outer signature verification rejected when insecure=true".into(),
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Builds a CA-only ECH outer verifier for raw TLS clients.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if outer trust verifier initialization fails.
pub fn pure_ca_verifier_for_raw_client(
    plan: &RawTlsClientPlan,
    custom_roots: Option<&RootCertStore>,
    provider: &Arc<CryptoProvider>,
    registry: Option<&Arc<LiveReloadRegistry>>,
) -> Result<Arc<dyn ServerCertVerifier>, RawTlsConfigError> {
    crate::client_tls_verifier::build_raw_ech_outer_verifier(plan, custom_roots, provider, registry)
}

#[derive(Clone)]
pub struct PreparedClientEch {
    plan: Option<ClientEchPlan>,
    outer_verifier: Option<Arc<dyn ServerCertVerifier>>,
    watched_file: Option<Arc<WatchedEchConfigFile>>,
    registry: Option<Arc<LiveReloadRegistry>>,
    is_quic: bool,
    is_doq: bool,
    insecure: bool,
    role: Option<EchPairRole>,
}

impl std::fmt::Debug for PreparedClientEch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedClientEch")
            .field("has_plan", &self.plan.is_some())
            .field("is_quic", &self.is_quic)
            .field("is_doq", &self.is_doq)
            .finish_non_exhaustive()
    }
}

impl PreparedClientEch {
    /// Prepares ECH runtime state for a raw TLS client plan, if ECH is configured.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if crypto provider overrides or the ECH
    /// outer verifier cannot be constructed.
    pub fn prepare_raw(
        plan: &RawTlsClientPlan,
        custom_roots: Option<&RootCertStore>,
        is_quic: bool,
        is_doq: bool,
    ) -> Result<Option<Self>, RawTlsConfigError> {
        let Some(ech_plan) = plan.ech() else {
            return Ok(None);
        };
        let registry = crate::live_reload::current_registry();
        let default_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let provider = crate::browser_tls::provider_with_overrides(
            &default_provider,
            plan.fingerprint(),
            plan.disable_pq_key_exchange(),
            plan.key_exchange_groups(),
            plan.tls12_cipher_suites(),
        )
        .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
        let outer_verifier =
            pure_ca_verifier_for_raw_client(plan, custom_roots, &provider, registry.as_ref())?;
        let watched_file = match (&ech_plan.source, &registry) {
            (
                ClientEchSource::StaticFile {
                    path,
                    initial_config_list,
                    auto_reload,
                    ..
                },
                Some(reg),
            ) => Some(reg.ech_config_file(path, initial_config_list, *auto_reload)),
            _ => None,
        };
        Ok(Some(Self {
            plan: Some(ech_plan.clone()),
            outer_verifier: Some(outer_verifier),
            watched_file,
            registry,
            is_quic,
            is_doq,
            insecure: plan.insecure(),
            role: None,
        }))
    }

    pub fn prepare_remote(
        ech_plan: &ClientEchPlan,
        outer_verifier: Arc<dyn ServerCertVerifier>,
        insecure: bool,
    ) -> Self {
        let registry = crate::live_reload::current_registry();
        let watched_file = match (&ech_plan.source, &registry) {
            (
                ClientEchSource::StaticFile {
                    path,
                    initial_config_list,
                    auto_reload,
                    ..
                },
                Some(reg),
            ) => Some(reg.ech_config_file(path, initial_config_list, *auto_reload)),
            _ => None,
        };
        Self {
            plan: Some(ech_plan.clone()),
            outer_verifier: Some(outer_verifier),
            watched_file,
            registry,
            is_quic: false,
            is_doq: false,
            insecure,
            role: None,
        }
    }

    #[must_use]
    pub fn gate_only(role: EchPairRole) -> Self {
        Self {
            plan: None,
            outer_verifier: None,
            watched_file: None,
            registry: None,
            is_quic: false,
            is_doq: false,
            insecure: false,
            role: Some(role),
        }
    }

    #[must_use]
    pub fn with_role(mut self, role: EchPairRole) -> Self {
        self.role = Some(role);
        self
    }

    #[must_use]
    pub const fn with_quic(mut self, is_quic: bool) -> Self {
        self.is_quic = is_quic;
        self
    }

    pub fn mark_main_failed(&self) {
        if let Some(EchPairRole::Main(identity)) = &self.role {
            identity.record_failed();
        }
    }

    #[must_use]
    pub fn begin_main_attempt(&self) -> Option<MainEchAttempt> {
        match &self.role {
            Some(EchPairRole::Main(identity)) => Some(identity.begin()),
            _ => None,
        }
    }

    /// Identity required when opening a new request on a pooled connection.
    #[must_use]
    pub fn paired_identity(&self) -> Option<&SharedMainEchIdentity> {
        match &self.role {
            Some(EchPairRole::DownloadGate(gate) | EchPairRole::Main(gate)) => Some(gate),
            None => None,
        }
    }

    /// Synchronously resolves ECH configuration and builds a [`PreparedAttempt`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if ECH config resolution, DNS lookup, or download
    /// leg `public_name` gating fails.
    pub fn resolve_sync(
        &self,
        base: &Arc<ClientConfig>,
        deadline: Instant,
    ) -> io::Result<PreparedAttempt> {
        let main = self.begin_main_attempt();
        let selected = self.select_sync(deadline)?;
        self.finalize_attempt_sync(base, selected, deadline, main)
    }

    fn select_sync(&self, deadline: Instant) -> io::Result<Option<(EchConfig, RetryConfigsSlot)>> {
        match &self.plan {
            None => Ok(None),
            Some(ech_plan) => match &ech_plan.source {
                ClientEchSource::StaticInline { config_list, .. } => {
                    Ok(Some(self.select_from_lists(ech_plan, std::slice::from_ref(config_list))?))
                }
                ClientEchSource::StaticFile {
                    initial_config_list,
                    ..
                } => {
                    let bytes = self
                        .watched_file
                        .as_ref()
                        .map_or_else(|| Arc::clone(initial_config_list), |w| w.snapshot());
                    Ok(Some(self.select_from_lists(ech_plan, &[&bytes[..]])?))
                }
                ClientEchSource::DynamicDns {
                    query_server_name,
                    domain_resolver,
                    ..
                } => {
                    let backend = self.registry.as_ref().and_then(|r| r.ech_dns_backend()).ok_or_else(
                        || io::Error::new(io::ErrorKind::NotFound, "dynamic ECH requires active DNS resolver"),
                    )?;
                    let domain = DomainName::new(query_server_name.as_ref()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid dynamic ECH queryServerName")
                    })?;
                    let outcome = backend.lookup_https_ech_configs(&domain, *domain_resolver, deadline, None);
                    self.resolve_dynamic_outcome(ech_plan, outcome)
                }
            },
        }
    }

    /// Asynchronously resolves ECH configuration and builds a [`PreparedAttempt`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if ECH config resolution, DNS lookup, or download
    /// leg `public_name` gating fails.
    pub async fn resolve_async(
        &self,
        base: &Arc<ClientConfig>,
        deadline: Instant,
    ) -> io::Result<PreparedAttempt> {
        self.resolve_async_with_backend(base, deadline, None).await
    }

    /// Asynchronously resolves ECH configuration using an optional fallback DNS
    /// HTTPS-record backend.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if ECH config resolution, DNS lookup, or download
    /// leg `public_name` gating fails.
    pub async fn resolve_async_with_backend(
        &self,
        base: &Arc<ClientConfig>,
        deadline: Instant,
        fallback_backend: Option<Arc<dyn crate::live_reload::DnsEchLookupBackend>>,
    ) -> io::Result<PreparedAttempt> {
        let main = self.begin_main_attempt();
        let selected = self.select_async(deadline, fallback_backend).await?;
        self.finalize_attempt_async(base, selected, deadline, main)
            .await
    }

    async fn select_async(
        &self,
        deadline: Instant,
        fallback_backend: Option<Arc<dyn crate::live_reload::DnsEchLookupBackend>>,
    ) -> io::Result<Option<(EchConfig, RetryConfigsSlot)>> {
        match &self.plan {
            None => Ok(None),
            Some(ech_plan) => match &ech_plan.source {
                ClientEchSource::StaticInline { config_list, .. } => {
                    Ok(Some(self.select_from_lists(ech_plan, std::slice::from_ref(config_list))?))
                }
                ClientEchSource::StaticFile {
                    initial_config_list,
                    ..
                } => {
                    let bytes = self
                        .watched_file
                        .as_ref()
                        .map_or_else(|| Arc::clone(initial_config_list), |w| w.snapshot());
                    Ok(Some(self.select_from_lists(ech_plan, &[&bytes[..]])?))
                }
                ClientEchSource::DynamicDns {
                    query_server_name,
                    domain_resolver,
                    ..
                } => {
                    let backend = self
                        .registry
                        .as_ref()
                        .and_then(|r| r.ech_dns_backend())
                        .or(fallback_backend)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                "dynamic ECH requires active DNS resolver",
                            )
                        })?;
                    let domain = DomainName::new(query_server_name.as_ref()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid dynamic ECH queryServerName")
                    })?;
                    let resolver = *domain_resolver;
                    let outcome = tokio::task::spawn_blocking(move || {
                        backend.lookup_https_ech_configs(&domain, resolver, deadline, None)
                    })
                    .await
                    .map_err(|err| io::Error::other(format!("dynamic ECH lookup task failed: {err}")))?;
                    self.resolve_dynamic_outcome(ech_plan, outcome)
                }
            },
        }
    }

    fn resolve_dynamic_outcome(
        &self,
        ech_plan: &ClientEchPlan,
        outcome: HttpsEchLookupOutcome,
    ) -> io::Result<Option<(EchConfig, RetryConfigsSlot)>> {
        match outcome {
            HttpsEchLookupOutcome::Configs(lists) => {
                Ok(Some(self.select_from_lists(ech_plan, &lists)?))
            }
            HttpsEchLookupOutcome::NoRecord => {
                if ech_plan.allow_no_record_fallback {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "dynamic ECH found no HTTPS ech record and allowNoRecordFallback=false",
                    ))
                }
            }
            HttpsEchLookupOutcome::Failed => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "dynamic ECH DNS HTTPS lookup failed (fail-closed)",
            )),
        }
    }

    fn select_from_lists<T: AsRef<[u8]>>(
        &self,
        ech_plan: &ClientEchPlan,
        lists: &[T],
    ) -> io::Result<(EchConfig, RetryConfigsSlot)> {
        let outer_verifier = self
            .outer_verifier
            .as_ref()
            .ok_or_else(|| io::Error::other("missing ECH outer verifier"))?;
        let retry_slot = RetryConfigsSlot::new();
        for list in lists {
            let Ok(ech_cfg) = self.build_rustls_ech(
                ech_plan,
                list.as_ref(),
                outer_verifier,
                (!self.insecure).then_some(&retry_slot),
            ) else {
                continue;
            };
            return Ok((ech_cfg, retry_slot));
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no compatible RFC 9849 v18 ECHConfig entry available",
        ))
    }

    fn build_rustls_ech(
        &self,
        ech_plan: &ClientEchPlan,
        list_bytes: &[u8],
        outer_verifier: &Arc<dyn ServerCertVerifier>,
        retry_slot: Option<&RetryConfigsSlot>,
    ) -> io::Result<EchConfig> {
        let mut cfg = EchConfig::new(EchConfigListBytes::from(list_bytes), ALL_SUPPORTED_SUITES)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ECH config invalid: {e}")))?;
        // Route B: an omitted `outerAlpn` installs no override, so ClientHelloOuter follows
        // the ClientHelloInner ALPN (h2/http1.1, http/1.1, h3, doq, or none) and a non-empty
        // value is compressed into `ech_outer_extensions`. Only explicit `[]` (RFC 9849 §10.5
        // omission) and explicit lists (e.g. Xray-style WS dual-ALPN cover) override it.
        if let Some(outer_alpn) = ech_plan.outer_alpn.outer_override_wire() {
            if outer_alpn.is_empty() && self.is_quic {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "QUIC TLS forbids an empty ech.outerAlpn",
                ));
            }
            cfg = cfg
                .with_outer_alpn(Some(outer_alpn))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("ECH outerAlpn invalid: {e}")))?;
        }
        cfg = cfg.with_outer_verifier(Arc::clone(outer_verifier));
        if let Some(slot) = retry_slot {
            cfg = cfg.with_retry_observer(slot.observer());
        }
        Ok(cfg)
    }

    fn build_attempt_material(
        base: &Arc<ClientConfig>,
        selected: Option<(EchConfig, RetryConfigsSlot)>,
    ) -> (Arc<ClientConfig>, Option<RetryConfigsSlot>, Option<Box<str>>) {
        match selected {
            Some((ech_cfg, retry_slot)) => {
                let public_name: Option<Box<str>> =
                    ech_cfg.public_name().map(|d| d.as_ref().into());
                let mut cloned = (**base).clone();
                cloned.ech_mode = Some(EchMode::Enable(ech_cfg));
                (Arc::new(cloned), Some(retry_slot), public_name)
            }
            None => (Arc::clone(base), None, None),
        }
    }

    fn download_mismatch_error(has_ech: bool) -> io::Error {
        let msg = if has_ech {
            "XHTTP download ECH public_name mismatches authenticated main leg"
        } else {
            "XHTTP download missing ECH mismatches authenticated main leg"
        };
        io::Error::new(io::ErrorKind::PermissionDenied, msg)
    }

    fn finalize_attempt_sync(
        &self,
        base: &Arc<ClientConfig>,
        selected: Option<(EchConfig, RetryConfigsSlot)>,
        deadline: Instant,
        main: Option<MainEchAttempt>,
    ) -> io::Result<PreparedAttempt> {
        let (config, retry_slot, public_name) = Self::build_attempt_material(base, selected);
        if let Some(EchPairRole::DownloadGate(gate)) = &self.role
            && !gate.wait_check_download_sync(public_name.as_deref(), deadline)
        {
            return Err(Self::download_mismatch_error(public_name.is_some()));
        }
        Ok(PreparedAttempt {
            config,
            retry_slot,
            public_name,
            main,
        })
    }

    async fn finalize_attempt_async(
        &self,
        base: &Arc<ClientConfig>,
        selected: Option<(EchConfig, RetryConfigsSlot)>,
        deadline: Instant,
        main: Option<MainEchAttempt>,
    ) -> io::Result<PreparedAttempt> {
        let (config, retry_slot, public_name) = Self::build_attempt_material(base, selected);
        if let Some(EchPairRole::DownloadGate(gate)) = &self.role
            && !gate
                .wait_check_download_async(public_name.as_deref(), deadline)
                .await
        {
            return Err(Self::download_mismatch_error(public_name.is_some()));
        }
        Ok(PreparedAttempt {
            config,
            retry_slot,
            public_name,
            main,
        })
    }

    /// Builds a one-shot retry attempt using server-provided ECH `retry_configs`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if no ECH plan/outer verifier is present, if
    /// `retry_bytes` fail validation, or if the download leg `public_name` mismatches.
    pub fn build_retry_attempt(
        &self,
        base: &Arc<ClientConfig>,
        retry_bytes: &[u8],
        deadline: Instant,
    ) -> io::Result<PreparedAttempt> {
        let Some(ech_plan) = &self.plan else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ECH retry invoked without active ECH plan",
            ));
        };
        let Some(outer_verifier) = self.outer_verifier.as_ref() else {
            return Err(io::Error::other("missing ECH outer verifier"));
        };
        let ech_cfg = self.build_rustls_ech(ech_plan, retry_bytes, outer_verifier, None)?;
        let public_name: Option<Box<str>> = ech_cfg.public_name().map(|d| d.as_ref().into());
        if let Some(EchPairRole::DownloadGate(gate)) = &self.role
            && !gate.wait_check_download_sync(public_name.as_deref(), deadline)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "XHTTP download ECH retry_configs public_name mismatches main leg",
            ));
        }
        let mut cloned = (**base).clone();
        cloned.ech_mode = Some(EchMode::Enable(ech_cfg));
        Ok(PreparedAttempt {
            config: Arc::new(cloned),
            retry_slot: None,
            public_name,
            main: self.begin_main_attempt(),
        })
    }
}

pub struct PreparedAttempt {
    pub config: Arc<ClientConfig>,
    retry_slot: Option<RetryConfigsSlot>,
    public_name: Option<Box<str>>,
    main: Option<MainEchAttempt>,
}

impl PreparedAttempt {
    #[must_use]
    pub fn public_name(&self) -> Option<&str> {
        self.public_name.as_deref()
    }

    pub fn take_retry_configs(&self) -> Option<Vec<u8>> {
        self.retry_slot.as_ref().and_then(RetryConfigsSlot::take)
    }

    pub fn mark_authenticated(&self) {
        if let Some(main) = &self.main
            && !main.settled.swap(true, Ordering::AcqRel)
        {
            main.identity.record(self.public_name.as_deref());
        }
    }

    pub fn mark_failed(&self) {
        if let Some(main) = &self.main {
            main.fail();
        }
    }
}

pub fn append_client_ech_identity(ctx: &mut Context, ech: Option<&ClientEchPlan>) {
    let Some(ech) = ech else {
        ctx.update(b"\x00");
        return;
    };
    ctx.update(b"\x01");
    ctx.update(&[u8::from(ech.allow_no_record_fallback)]);
    match &ech.outer_alpn {
        weneed_config_adapter::ClientEchOuterAlpn::DefaultCarrier => ctx.update(b"\x00"),
        weneed_config_adapter::ClientEchOuterAlpn::Omit => ctx.update(b"\x01"),
        weneed_config_adapter::ClientEchOuterAlpn::Explicit(items) => {
            ctx.update(b"\x02");
            ctx.update(&(items.len() as u64).to_be_bytes());
            for item in items {
                let bytes = item.as_bytes();
                ctx.update(&(bytes.len() as u64).to_be_bytes());
                ctx.update(bytes);
            }
        }
    }
    match &ech.source {
        ClientEchSource::StaticInline { config_list, .. } => {
            ctx.update(b"\x00");
            ctx.update(&(config_list.len() as u64).to_be_bytes());
            ctx.update(config_list);
        }
        ClientEchSource::StaticFile {
            path,
            initial_config_list,
            auto_reload,
            ..
        } => {
            ctx.update(b"\x01");
            ctx.update(&[u8::from(*auto_reload)]);
            let p = path.to_string_lossy();
            let p_bytes = p.as_bytes();
            ctx.update(&(p_bytes.len() as u64).to_be_bytes());
            ctx.update(p_bytes);
            ctx.update(&(initial_config_list.len() as u64).to_be_bytes());
            ctx.update(initial_config_list);
        }
        ClientEchSource::DynamicDns {
            query_server_name,
            domain_resolver_tag,
            ..
        } => {
            ctx.update(b"\x02");
            let q = query_server_name.as_bytes();
            ctx.update(&(q.len() as u64).to_be_bytes());
            ctx.update(q);
            match domain_resolver_tag {
                Some(tag) => {
                    ctx.update(b"\x01");
                    let t = tag.as_bytes();
                    ctx.update(&(t.len() as u64).to_be_bytes());
                    ctx.update(t);
                }
                None => ctx.update(b"\x00"),
            }
        }
    }
}
