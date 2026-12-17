// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Server DNS scopes and bounded compatibility work for synchronous resolvers.
//!
//! Configured requests cancel their owned I/O. Legacy/system lookup calls cannot
//! be interrupted portably: the caller may leave, but each original worker stays
//! registered and occupies one process-wide slot until its actual thread exits.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::str::FromStr;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_config_adapter::{AddressPlan, NativeDnsIpStrategy, ServerDiscoveryPlan, ServerDiscoveryType};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, DnsQueryOptions, DnsResolverId, DomainName, Host, ResolveError, ResolveQuery,
    Resolver,
};

use crate::ConfiguredDnsResolver;

const LEGACY_WORKER_LIMIT: usize = 4;
const CALLER_POLL: Duration = Duration::from_millis(10);
const PENDING: u8 = 0;
const COMPLETED: u8 = 1;
const ABANDONED: u8 = 2;

static LEGACY_POOL: OnceLock<Arc<LegacyResolutionPool>> = OnceLock::new();

/// The active legacy count can include work whose caller has already returned.
/// Such work is bounded and tracked; cancellation does not terminate OS lookup.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LegacyResolutionSnapshot {
    pub worker_limit: usize,
    pub active: usize,
    pub retained_after_return: usize,
    pub peak_active: usize,
    pub workers_started: usize,
    pub workers_completed: usize,
    pub workers_joined: usize,
    pub requests_rejected: usize,
    pub late_results_discarded: usize,
    pub waiting_callers: usize,
    pub peak_waiting_callers: usize,
    pub cancelled_callers: usize,
    pub timed_out_callers: usize,
    pub resolver_panics: usize,
}

/// Returns process-wide legacy DNS ownership counters and reaps exited workers.
/// This never starts a thread or DNS operation.
#[must_use]
pub fn legacy_resolution_snapshot() -> LegacyResolutionSnapshot {
    LEGACY_POOL.get().map_or_else(
        || LegacyResolutionSnapshot {
            worker_limit: LEGACY_WORKER_LIMIT,
            ..Default::default()
        },
        |pool| pool.snapshot(),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct LegacyWorkerTestHandle {
    state: Arc<AtomicU8>,
    joined: Arc<std::sync::atomic::AtomicBool>,
    late_result_discarded: Arc<std::sync::atomic::AtomicBool>,
    exit_pause: Arc<OnceLock<LegacyWorkerExitPause>>,
}

#[cfg(any(test, feature = "test-support"))]
struct LegacyWorkerExitPause {
    entered: Arc<std::sync::atomic::AtomicBool>,
    release: Mutex<mpsc::Receiver<()>>,
}

#[cfg(any(test, feature = "test-support"))]
impl LegacyWorkerTestHandle {
    fn new(state: Arc<AtomicU8>) -> Self {
        Self {
            state,
            joined: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            late_result_discarded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            exit_pause: Arc::new(OnceLock::new()),
        }
    }

    #[must_use]
    pub fn is_joined(&self) -> bool {
        self.joined.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn is_abandoned(&self) -> bool {
        self.state.load(Ordering::Acquire) == ABANDONED
    }

    #[must_use]
    pub fn worker_discarded_late_result(&self) -> bool {
        self.late_result_discarded.load(Ordering::Acquire)
    }

    /// Hold this worker after result publication until the sender releases it.
    /// Dropping the sender also releases the hold during test failure cleanup.
    ///
    /// # Panics
    ///
    /// Panics if called more than once on the same test worker handle.
    #[must_use]
    pub fn pause_before_exit(
        &self,
    ) -> (Arc<std::sync::atomic::AtomicBool>, mpsc::SyncSender<()>) {
        let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (release, receiver) = mpsc::sync_channel(0);
        assert!(
            self.exit_pause
                .set(LegacyWorkerExitPause {
                    entered: Arc::clone(&entered),
                    release: Mutex::new(receiver),
                })
                .is_ok(),
            "one exit hold per worker"
        );
        (entered, release)
    }

    fn wait_before_exit(&self) {
        if let Some(pause) = self.exit_pause.get() {
            pause.entered.store(true, Ordering::Release);
            let _ = pause
                .release
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv();
        }
    }
}

/// Observe the original worker handles owned by this exact resolver allocation.
/// The returned metadata signals actual join and retains no thread handle.
#[cfg(any(test, feature = "test-support"))]
pub fn legacy_worker_handles_for_test(
    resolver: &Arc<dyn Resolver>,
) -> Vec<LegacyWorkerTestHandle> {
    let Some(pool) = LEGACY_POOL.get() else {
        return Vec::new();
    };
    let identity = Arc::downgrade(resolver);
    let workers = pool
        .workers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    workers
        .iter()
        .filter(|worker| worker.test_resolver.ptr_eq(&identity))
        .map(|worker| worker.test_handle.clone())
        .collect()
}

#[derive(Clone)]
pub enum ServerResolutionBackend {
    Configured(Arc<OnceLock<ConfiguredDnsResolver>>),
    Legacy(Arc<dyn Resolver>),
}

impl ServerResolutionBackend {
    #[cfg(any(test, feature = "experimental-vless-raw-async"))]
    pub fn configured(slot: Arc<OnceLock<ConfiguredDnsResolver>>) -> Self {
        Self::Configured(slot)
    }

    #[cfg(any(test, feature = "experimental-vless-raw-async"))]
    pub fn legacy(resolver: Arc<dyn Resolver>) -> Self {
        Self::Legacy(resolver)
    }

    #[must_use]
    pub const fn is_configured(&self) -> bool {
        matches!(self, Self::Configured(_))
    }

    #[must_use]
    pub fn fake_ip_registry(
        &self,
    ) -> Option<Arc<weneed_dns::config_driven_dns::fake_ip::FakeIpRegistry>> {
        match self {
            Self::Configured(slot) => slot.get()?.fake_ip_registry().cloned(),
            Self::Legacy(_) => None,
        }
    }

    #[must_use]
    pub fn scoped(
        &self,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> ScopedServerResolver {
        ScopedServerResolver {
            backend: self.clone(),
            deadline,
            cancellation: cancellation.clone(),
        }
    }

    #[must_use]
    pub fn configured_slot(&self) -> Option<Arc<OnceLock<ConfiguredDnsResolver>>> {
        match self {
            Self::Configured(slot) => Some(Arc::clone(slot)),
            Self::Legacy(_) => None,
        }
    }

    /// Resolves `domain` under an optional resolver scope.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] if cancelled, timed out, or the backend lookup fails.
    pub fn lookup_with_context_scoped(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_context_selected(domain, query, None, deadline, cancellation, scope)
    }

    /// Resolves `domain` using an optional named DNS resolver and scope.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] if cancelled, timed out, or the backend lookup fails.
    pub fn lookup_with_context_selected(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        selected: Option<DnsResolverId>,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_query_options(domain, query, selected, DnsQueryOptions::default(), deadline, cancellation, scope)
    }

    /// Resolves `domain` with explicit DNS query options, optional named resolver, and scope.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] if cancelled, timed out, or the backend lookup fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "DNS resolution context carries domain, query, named resolver, options, deadline, cancellation, and scope"
    )]
    pub fn lookup_with_query_options(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        selected: Option<DnsResolverId>,
        options: DnsQueryOptions,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_query_options_and_ingress(
            domain,
            query,
            selected,
            options,
            None,
            deadline,
            cancellation,
            scope,
        )
    }

    /// Resolves `domain` with explicit DNS query options, optional named resolver, route/outbound
    /// source-context [`weneed_dns::config_driven_dns::DnsIngress`], and scope.
    ///
    /// Always runs with `is_external_client_query = false` so `dns.rules[].when.*` source
    /// predicates match while `type: "fakeIp"` and external DDR rules remain decoupled.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] if cancelled, timed out, or the backend lookup fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "DNS resolution context carries domain, query, named resolver, options, ingress, deadline, cancellation, and scope"
    )]
    pub fn lookup_with_query_options_and_ingress(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        selected: Option<DnsResolverId>,
        options: DnsQueryOptions,
        ingress: Option<weneed_dns::config_driven_dns::DnsIngress>,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        check_context(deadline, cancellation)?;
        match self {
            Self::Configured(slot) => slot
                .get()
                .ok_or_else(|| ResolveError::failed("configured server DNS is not started"))?
                .lookup_with_query_options_and_ingress(
                    domain,
                    query,
                    selected,
                    options,
                    ingress,
                    deadline,
                    cancellation,
                    scope,
                ),
            Self::Legacy(_) if selected.is_some() => Err(ResolveError::failed(
                "named DNS resolution requires the configured DNS owner",
            )),
            Self::Legacy(resolver) => legacy_pool().lookup(
                Arc::clone(resolver),
                domain.clone(),
                query,
                deadline,
                cancellation,
            ),
        }
    }
    /// Resolves `domain` with the default backend and no explicit resolver scope.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] if cancelled, timed out, or the backend lookup fails.
    pub fn lookup_with_context(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_context_scoped(domain, query, deadline, cancellation, None)
    }
    /// Preserves legacy Freedom `AsIs`/domain-fallback system DNS semantics.
    /// Configured DNS never falls back to the system resolver on failure.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] if cancelled, timed out, or the lookup fails.
    pub fn lookup_dial_target_with_context(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        match self {
            Self::Configured(_) => self.lookup_with_context(domain, query, deadline, cancellation),
            Self::Legacy(_) => lookup_system(domain, query, deadline, cancellation),
        }
    }

    /// Queries raw DNS discovery records (`SRV`/`TXT`/`AAAA`) through the configured DNS engine.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] if cancelled, timed out, configured DNS is absent, or the query fails.
    pub fn lookup_discovery_records(
        &self,
        domain: &DomainName,
        qtype: u16,
        selected: Option<DnsResolverId>,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<weneed_dns::config_driven_dns::DiscoveryRecordLookup, ResolveError> {
        check_context(deadline, cancellation)?;
        match self {
            Self::Configured(slot) => slot
                .get()
                .ok_or_else(|| ResolveError::failed("configured server DNS is not started"))?
                .lookup_discovery_records(domain, qtype, selected, deadline, cancellation, scope),
            Self::Legacy(_) => Err(ResolveError::failed(
                "server discovery requires configured DNS engine",
            )),
        }
    }
}

/// Physical server resolution outcome (`Socket` for concrete dialing, or
/// `DetourDomain` when `dial.detour` delegates DNS resolution to the upstream proxy).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResolvedServerTarget {
    Socket {
        addr: SocketAddr,
        /// Ordered candidate endpoints for RFC 8305 Happy Eyeballs multi-IP racing.
        /// Always non-empty with `candidates[0] == addr`.
        candidates: Box<[SocketAddr]>,
        effective_host: Host,
        scope: Option<crate::ResolverScope>,
    },
    DetourDomain {
        domain: DomainName,
        port: u16,
        scope: Option<crate::ResolverScope>,
    },
}

impl ResolvedServerTarget {
    #[must_use]
    pub fn single_socket(addr: SocketAddr, scope: Option<crate::ResolverScope>) -> Self {
        let canonical_ip = addr.ip().to_canonical();
        let canonical = SocketAddr::new(canonical_ip, addr.port());
        Self::Socket {
            addr: canonical,
            candidates: Box::new([canonical]),
            effective_host: Host::Ip(canonical_ip),
            scope,
        }
    }

    #[must_use]
    pub fn candidate_addrs(&self) -> &[SocketAddr] {
        match self {
            Self::Socket { candidates, .. } => candidates,
            Self::DetourDomain { .. } => &[],
        }
    }
    #[must_use]
    pub fn destination(&self) -> weneed_routing_core::Destination {
        match self {
            Self::Socket { addr, .. } => weneed_routing_core::Destination::new(
                weneed_routing_core::Network::Tcp,
                Host::Ip(addr.ip().to_canonical()),
                addr.port(),
            ),
            Self::DetourDomain { domain, port, .. } => weneed_routing_core::Destination::new(
                weneed_routing_core::Network::Tcp,
                Host::Domain(domain.clone()),
                *port,
            ),
        }
    }

    #[must_use]
    pub fn effective_host(&self) -> Host {
        match self {
            Self::Socket { effective_host, .. } => effective_host.clone(),
            Self::DetourDomain { domain, .. } => Host::Domain(domain.clone()),
        }
    }

    #[must_use]
    pub const fn scope(&self) -> Option<crate::ResolverScope> {
        match self {
            Self::Socket { scope, .. } | Self::DetourDomain { scope, .. } => *scope,
        }
    }

    #[must_use]
    pub fn detour_domain(&self) -> Option<DomainName> {
        match self {
            Self::Socket { .. } => None,
            Self::DetourDomain { domain, .. } => Some(domain.clone()),
        }
    }

    #[must_use]
    pub fn pool_or_peer_socket_addr(&self) -> SocketAddr {
        match self {
            Self::Socket { addr, .. } => *addr,
            Self::DetourDomain { domain, port, .. } => {
                let canonical = domain.as_str().to_ascii_lowercase();
                let digest = aws_lc_rs::digest::digest(
                    &aws_lc_rs::digest::SHA256,
                    canonical.as_bytes(),
                );
                let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11] = digest
                    .as_ref()
                    .first_chunk::<12>()
                    .copied()
                    .unwrap_or([0; 12]);
                let ip = Ipv6Addr::new(
                    0xfd00,
                    0xde10,
                    u16::from_be_bytes([b0, b1]),
                    u16::from_be_bytes([b2, b3]),
                    u16::from_be_bytes([b4, b5]),
                    u16::from_be_bytes([b6, b7]),
                    u16::from_be_bytes([b8, b9]),
                    u16::from_be_bytes([b10, b11]),
                );
                SocketAddr::new(IpAddr::V6(ip), *port)
            }
        }
    }
}

/// Shared resolver supporting `outbound[].server.discovery` (`srv`/`txt`/`ip4p`),
/// `dial.domainResolver`, `dial.ipStrategy`, and `dial.detour` domain passthrough.
#[derive(Clone)]
pub struct ServerEndpointResolver {
    base_address: AddressPlan,
    base_port: u16,
    discovery: Option<ServerDiscoveryPlan>,
    named_resolver: Option<DnsResolverId>,
    pass_domain_to_detour: bool,
    allow_ipv6: bool,
    ip_strategy: Option<NativeDnsIpStrategy>,
    backend: Option<ServerResolutionBackend>,
    selector: Arc<dyn AddressSelector>,
    authority: crate::NetworkAuthority,
    bridge: crate::ws_resolution::ResolutionBlockingBridge,
}

impl ServerEndpointResolver {
    #[allow(
        clippy::too_many_arguments,
        reason = "Endpoint resolver constructor captures explicit discovery, IP strategy, DNS backend, selector, and network authority"
    )]
    pub fn new(
        base_address: AddressPlan,
        base_port: u16,
        discovery: Option<ServerDiscoveryPlan>,
        named_resolver: Option<DnsResolverId>,
        pass_domain_to_detour: bool,
        allow_ipv6: bool,
        ip_strategy: Option<NativeDnsIpStrategy>,
        backend: Option<ServerResolutionBackend>,
        selector: Arc<dyn AddressSelector>,
        authority: crate::NetworkAuthority,
    ) -> Self {
        Self {
            base_address,
            base_port,
            discovery,
            named_resolver,
            pass_domain_to_detour,
            allow_ipv6,
            ip_strategy,
            backend,
            selector,
            authority,
            bridge: crate::ws_resolution::ResolutionBlockingBridge::default(),
        }
    }

    /// Resolves the configured outbound server endpoint (including optional DNS discovery).
    ///
    /// # Errors
    ///
    /// Returns [`crate::TcpDispatchError`] if cancelled, timed out, discovery or DNS lookup fails,
    /// or no candidate address satisfies the configured IP strategy.
    #[allow(
        clippy::too_many_lines,
        reason = "Unified endpoint resolution coordinates discovery lookup, IP strategy filtering, Happy Eyeballs ordering, and scope publication"
    )]
    pub async fn resolve_target(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<ResolvedServerTarget, crate::TcpDispatchError> {
        crate::tcp_session::check_dispatch_lifetime(deadline, cancel)?;
        let need_scope = self.discovery.is_some()
            || (!matches!(self.base_address, AddressPlan::Ip(_)) && !self.pass_domain_to_detour);
        let scope = if need_scope {
            let s = expected_scope.unwrap_or_else(|| self.authority.resolver_scope());
            self.authority
                .publish_resolution(s, ())
                .map_err(|e| crate::TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(e)))?;
            Some(s)
        } else {
            expected_scope
        };

        let (effective_address, effective_port) = if let Some(disc) = &self.discovery {
            let backend = self.backend.clone().ok_or(crate::TcpDispatchError::DnsFailure)?;
            let record_domain = DomainName::new(disc.record_name.to_string())
                .map_err(|_| crate::TcpDispatchError::InvalidDestination)?;
            let qtype = disc.kind.qtype();
            let named = self.named_resolver;
            let cancel_c = cancel.clone();
            let lookup = self
                .bridge
                .run(deadline, cancel, move || {
                    backend.lookup_discovery_records(
                        &record_domain,
                        qtype,
                        named,
                        deadline,
                        &cancel_c,
                        scope,
                    )
                })
                .await;
            crate::tcp_session::check_dispatch_lifetime(deadline, cancel)?;
            let lookup = lookup.map_err(|err| self.classify_scoped_resolve_err(scope, &err))?;
            let (disc_addr, disc_port) = select_discovery_candidate(disc, &lookup, self.selector.as_ref())?;
            let addr = if disc.override_mode.overrides_address() {
                disc_addr
            } else {
                self.base_address.clone()
            };
            let port = if disc.override_mode.overrides_port() {
                disc_port
            } else {
                self.base_port
            };
            (addr, port)
        } else {
            (self.base_address.clone(), self.base_port)
        };

        let allow_v4 = self.ip_strategy != Some(NativeDnsIpStrategy::Ipv6Only);
        let allow_v6 = self.allow_ipv6 && self.ip_strategy != Some(NativeDnsIpStrategy::Ipv4Only);

        match effective_address {
            AddressPlan::Ip(ip) => {
                let ip = ip.to_canonical();
                if (ip.is_ipv4() && !allow_v4) || (ip.is_ipv6() && !allow_v6) {
                    return Err(crate::TcpDispatchError::InvalidDestination);
                }
                let addr = SocketAddr::new(ip, effective_port);
                Ok(ResolvedServerTarget::Socket {
                    addr,
                    candidates: Box::new([addr]),
                    effective_host: Host::Ip(ip),
                    scope,
                })
            }
            AddressPlan::Domain(domain_str) => {
                let domain = DomainName::new(domain_str)
                    .map_err(|_| crate::TcpDispatchError::InvalidDestination)?;
                if self.pass_domain_to_detour {
                    return Ok(ResolvedServerTarget::DetourDomain {
                        domain,
                        port: effective_port,
                        scope,
                    });
                }
                let backend = self.backend.clone().ok_or(crate::TcpDispatchError::DnsFailure)?;
                let query = match (allow_v4, allow_v6) {
                    (true, true) => ResolveQuery::BOTH,
                    (true, false) => ResolveQuery::IPV4,
                    (false, true) => ResolveQuery::IPV6,
                    (false, false) => return Err(crate::TcpDispatchError::InvalidDestination),
                };
                let named = self.named_resolver;
                let dom_c = domain.clone();
                let cancel_c = cancel.clone();
                let scope_val = scope.unwrap_or_else(|| self.authority.resolver_scope());
                let ips = self
                    .bridge
                    .run(deadline, cancel, move || {
                        backend.lookup_with_context_selected(
                            &dom_c,
                            query,
                            named,
                            deadline,
                            &cancel_c,
                            Some(scope_val),
                        )
                    })
                    .await;
                crate::tcp_session::check_dispatch_lifetime(deadline, cancel)?;
                let ips =
                    ips.map_err(|err| self.classify_scoped_resolve_err(Some(scope_val), &err))?;
                let mut unique = Vec::with_capacity(ips.len());
                for raw in ips {
                    let ip = raw.to_canonical();
                    if ((ip.is_ipv4() && allow_v4) || (ip.is_ipv6() && allow_v6))
                        && !unique.contains(&ip)
                    {
                        unique.push(ip);
                    }
                }
                if unique.is_empty() {
                    return Err(crate::TcpDispatchError::DnsNoAddress);
                }
                match self.ip_strategy {
                    Some(NativeDnsIpStrategy::PreferIpv4) => {
                        unique.sort_by_key(|ip| u8::from(ip.is_ipv6()));
                    }
                    Some(NativeDnsIpStrategy::PreferIpv6) => {
                        unique.sort_by_key(|ip| u8::from(ip.is_ipv4()));
                    }
                    _ => {}
                }
                let idx = self.selector.select(&unique).min(unique.len() - 1);
                if idx > 0 {
                    unique.rotate_left(idx);
                }
                let Some(&ip) = unique.first() else {
                    return Err(crate::TcpDispatchError::DnsNoAddress);
                };
                let candidates: Box<[SocketAddr]> = unique
                    .into_iter()
                    .map(|candidate_ip| SocketAddr::new(candidate_ip, effective_port))
                    .collect();
                let Some(&addr) = candidates.first() else {
                    return Err(crate::TcpDispatchError::DnsNoAddress);
                };
                if let Some(s) = scope {
                    self.authority
                        .publish_resolution(s, ())
                        .map_err(|e| crate::TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(e)))?;
                }
                Ok(ResolvedServerTarget::Socket {
                    addr,
                    candidates,
                    effective_host: Host::Ip(ip),
                    scope,
                })
            }
        }
    }

    fn classify_scoped_resolve_err(
        &self,
        scope: Option<crate::ResolverScope>,
        err: &ResolveError,
    ) -> crate::TcpDispatchError {
        if let Some(s) = scope
            && let Err(admission) = self.authority.publish_resolution(s, ())
        {
            return crate::TcpDispatchError::Platform(
                crate::PlatformNetworkError::NetworkAdmission(admission),
            );
        }
        map_discovery_resolve_err(err)
    }
}

fn map_discovery_resolve_err(err: &ResolveError) -> crate::TcpDispatchError {
    match err {
        ResolveError::Cancelled => crate::TcpDispatchError::Cancelled,
        ResolveError::EmptyResponse => crate::TcpDispatchError::DnsNoAddress,
        ResolveError::UnexpectedFamily { .. } => crate::TcpDispatchError::DnsContract,
        ResolveError::Failed(_) => crate::TcpDispatchError::DnsFailure,
    }
}

fn csprng_u64() -> Result<u64, crate::TcpDispatchError> {
    let mut buf = [0u8; 8];
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| crate::TcpDispatchError::Internal)?;
    Ok(u64::from_le_bytes(buf))
}

fn csprng_u64_inclusive(max: u64) -> Result<u64, crate::TcpDispatchError> {
    if max == 0 {
        return Ok(0);
    }
    if max == u64::MAX {
        return csprng_u64();
    }
    let span = max + 1;
    let limit = u64::MAX - (u64::MAX % span);
    loop {
        let v = csprng_u64()?;
        if v < limit {
            return Ok(v % span);
        }
    }
}

fn csprng_usize_below(upper: usize) -> Result<usize, crate::TcpDispatchError> {
    if upper <= 1 {
        return Ok(0);
    }
    let chosen = csprng_u64_inclusive(u64::try_from(upper - 1).map_err(|_| crate::TcpDispatchError::Internal)?)?;
    usize::try_from(chosen).map_err(|_| crate::TcpDispatchError::Internal)
}

fn decode_uncompressed_dns_name(bytes: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut out = String::new();
    loop {
        let &len = bytes.get(pos)?;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let end = pos.checked_add(usize::from(len))?;
        let label = std::str::from_utf8(bytes.get(pos..end)?).ok()?;
        if label.is_empty() || label.contains('.') {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(label);
        pos = end;
    }
    if pos != bytes.len() || out.is_empty() {
        return None;
    }
    Some(out)
}

fn parse_host_string(raw: &str) -> Option<AddressPlan> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Some(AddressPlan::Ip(ip.to_canonical()));
    }
    DomainName::new(trimmed.to_owned())
        .ok()
        .map(|d| AddressPlan::Domain(d.as_str().to_owned()))
}

fn parse_host_port_string(raw: &str) -> Option<(AddressPlan, u16)> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host_str, port_str) = rest.split_once("]:")?;
        let ip = IpAddr::from_str(host_str).ok()?.to_canonical();
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        return Some((AddressPlan::Ip(ip), port));
    }
    let (host_str, port_str) = s.rsplit_once(':')?;
    if host_str.contains(':') {
        return None;
    }
    let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
    let addr = parse_host_string(host_str)?;
    Some((addr, port))
}

#[derive(Clone)]
struct SrvCandidate {
    priority: u16,
    weight: u16,
    port: u16,
    address: AddressPlan,
}

/// Selects a server `(address, port)` candidate from a raw DNS discovery response (`SRV`/`TXT`/`IP4P`).
///
/// # Errors
///
/// Returns [`crate::TcpDispatchError`] if the DNS response has a non-zero `RCODE`, contains no
/// valid discovery candidates, or CSPRNG selection fails.
#[allow(
    clippy::too_many_lines,
    reason = "Parses SRV (RFC 2782 weighted), TXT, and IP4P discovery records in one dispatch function"
)]
pub fn select_discovery_candidate(
    disc: &ServerDiscoveryPlan,
    lookup: &weneed_dns::config_driven_dns::DiscoveryRecordLookup,
    selector: &dyn AddressSelector,
) -> Result<(AddressPlan, u16), crate::TcpDispatchError> {
    if lookup.rcode != 0 {
        return Err(crate::TcpDispatchError::DnsFailure);
    }
    let Some(records) = lookup.records.as_ref() else {
        return Err(crate::TcpDispatchError::DnsNoAddress);
    };
    let answers = &records.sections[0];
    match disc.kind {
        ServerDiscoveryType::Srv => {
            let mut candidates = Vec::new();
            for rr in answers {
                if rr.kind != 33 || rr.class != 1 {
                    continue;
                }
                let Some((&[p0, p1, w0, w1, pt0, pt1], target_bytes)) =
                    rr.rdata.split_first_chunk::<6>()
                else {
                    continue;
                };
                if target_bytes.is_empty() {
                    continue;
                }
                if target_bytes == [0] {
                    return Err(crate::TcpDispatchError::DnsNoAddress);
                }
                let priority = u16::from_be_bytes([p0, p1]);
                let weight = u16::from_be_bytes([w0, w1]);
                let port = u16::from_be_bytes([pt0, pt1]);
                if disc.override_mode.overrides_port() && port == 0 {
                    continue;
                }
                let Some(target_name) = decode_uncompressed_dns_name(target_bytes) else {
                    continue;
                };
                let Some(address) = parse_host_string(&target_name) else {
                    continue;
                };
                candidates.push(SrvCandidate {
                    priority,
                    weight,
                    port,
                    address,
                });
            }
            let Some(min_prio) = candidates.iter().map(|c| c.priority).min() else {
                return Err(crate::TcpDispatchError::DnsNoAddress);
            };
            candidates.retain(|c| c.priority == min_prio);
            candidates.sort_by_key(|c| u8::from(c.weight > 0));
            let total_weight: u64 = candidates.iter().map(|c| u64::from(c.weight)).sum();
            let chosen = if total_weight == 0 {
                let idx = csprng_usize_below(candidates.len())?;
                candidates
                    .get(idx)
                    .ok_or(crate::TcpDispatchError::DnsNoAddress)?
            } else {
                let r = csprng_u64_inclusive(total_weight)?;
                let mut acc = 0u64;
                let mut selected = candidates
                    .last()
                    .ok_or(crate::TcpDispatchError::DnsNoAddress)?;
                for cand in &candidates {
                    acc = acc.saturating_add(u64::from(cand.weight));
                    if acc >= r {
                        selected = cand;
                        break;
                    }
                }
                selected
            };
            Ok((chosen.address.clone(), chosen.port))
        }
        ServerDiscoveryType::Txt => {
            for rr in answers {
                if rr.kind != 16 || rr.class != 1 || rr.rdata.is_empty() {
                    continue;
                }
                let mut rest: &[u8] = &rr.rdata;
                let mut joined = Vec::new();
                let mut valid = true;
                while let Some((&slen_byte, after_len)) = rest.split_first() {
                    let slen = usize::from(slen_byte);
                    let Some((chunk, next)) = after_len.split_at_checked(slen) else {
                        valid = false;
                        break;
                    };
                    joined.extend_from_slice(chunk);
                    rest = next;
                }
                if !valid || joined.is_empty() {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&joined) else {
                    continue;
                };
                if let Some((addr, port)) = parse_host_port_string(text) {
                    return Ok((addr, port));
                }
            }
            Err(crate::TcpDispatchError::DnsNoAddress)
        }
        ServerDiscoveryType::Ip4p => {
            let mut candidates: Vec<(IpAddr, u16)> = Vec::new();
            for rr in answers {
                if rr.kind != 28 || rr.class != 1 {
                    continue;
                }
                let Some((prefix, tail)) = rr.rdata.split_first_chunk::<10>() else {
                    continue;
                };
                let Some((&[p0, p1, a, b, c, d], [])) = tail.split_first_chunk::<6>() else {
                    continue;
                };
                if *prefix != [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0] {
                    continue;
                }
                let port = u16::from_be_bytes([p0, p1]);
                if port == 0 {
                    continue;
                }
                let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
                candidates.push((ip, port));
            }
            if candidates.is_empty() {
                return Err(crate::TcpDispatchError::DnsNoAddress);
            }
            let ips: Vec<IpAddr> = candidates.iter().map(|(ip, _)| *ip).collect();
            let idx = selector.select(&ips);
            let (ip, port) = candidates
                .get(idx)
                .copied()
                .ok_or(crate::TcpDispatchError::DnsNoAddress)?;
            Ok((AddressPlan::Ip(ip), port))
        }
    }
}

pub struct ScopedServerResolver {
    backend: ServerResolutionBackend,
    deadline: Instant,
    cancellation: CancellationToken,
}

impl Resolver for ScopedServerResolver {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.backend
            .lookup_with_context(domain, query, self.deadline, &self.cancellation)
    }

    fn lookup_named(
        &self,
        resolver: DnsResolverId,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.backend.lookup_with_context_selected(
            domain,
            query,
            Some(resolver),
            self.deadline,
            &self.cancellation,
            None,
        )
    }

    fn lookup_with_options(
        &self, resolver: Option<DnsResolverId>, domain: &DomainName, query: ResolveQuery, options: DnsQueryOptions,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.backend.lookup_with_query_options(
            domain, query, resolver, options, self.deadline, &self.cancellation, None,
        )
    }
}

struct SystemResolver;

/// Performs a bounded system DNS lookup on the legacy worker pool.
///
/// # Errors
///
/// Returns [`ResolveError`] if cancelled, timed out, no worker slot is available, or resolution fails.
pub fn lookup_system(
    domain: &DomainName,
    query: ResolveQuery,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Vec<IpAddr>, ResolveError> {
    legacy_pool().lookup(
        Arc::new(SystemResolver),
        domain.clone(),
        query,
        deadline,
        cancellation,
    )
}

impl Resolver for SystemResolver {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        let mut answers = Vec::new();
        for address in (domain.as_str(), 0)
            .to_socket_addrs()
            .map_err(|error| ResolveError::failed(error.to_string()))?
        {
            let ip = address.ip();
            if ((ip.is_ipv4() && query.wants_ipv4()) || (ip.is_ipv6() && query.wants_ipv6()))
                && !answers.contains(&ip)
            {
                answers.push(ip);
            }
        }
        if answers.is_empty() {
            Err(ResolveError::EmptyResponse)
        } else {
            Ok(answers)
        }
    }
}

fn legacy_pool() -> &'static Arc<LegacyResolutionPool> {
    LEGACY_POOL.get_or_init(|| Arc::new(LegacyResolutionPool::new(LEGACY_WORKER_LIMIT)))
}

fn check_context(deadline: Instant, cancellation: &CancellationToken) -> Result<(), ResolveError> {
    if cancellation.is_cancelled() {
        Err(ResolveError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(ResolveError::failed(
            "server DNS lookup exceeded its deadline",
        ))
    } else {
        Ok(())
    }
}

#[derive(Default)]
struct Counters {
    peak_active: AtomicUsize,
    workers_started: AtomicUsize,
    workers_completed: AtomicUsize,
    workers_joined: AtomicUsize,
    requests_rejected: AtomicUsize,
    late_results_discarded: AtomicUsize,
    waiting_callers: AtomicUsize,
    peak_waiting_callers: AtomicUsize,
    cancelled_callers: AtomicUsize,
    timed_out_callers: AtomicUsize,
    resolver_panics: AtomicUsize,
}

struct TrackedWorker {
    thread: JoinHandle<()>,
    state: Arc<AtomicU8>,
    #[cfg(any(test, feature = "test-support"))]
    test_resolver: std::sync::Weak<dyn Resolver>,
    #[cfg(any(test, feature = "test-support"))]
    test_handle: LegacyWorkerTestHandle,
}

struct LegacyLookup {
    resolver: Arc<dyn Resolver>,
    domain: DomainName,
    query: ResolveQuery,
    deadline: Instant,
    cancellation: CancellationToken,
    #[cfg(any(test, feature = "test-support"))]
    test_handle: LegacyWorkerTestHandle,
}

struct LegacyResolutionPool {
    limit: usize,
    workers: Mutex<Vec<TrackedWorker>>,
    changed: Condvar,
    counters: Counters,
}

impl LegacyResolutionPool {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            workers: Mutex::new(Vec::with_capacity(limit)),
            changed: Condvar::new(),
            counters: Counters::default(),
        }
    }

    fn reap(&self, workers: &mut Vec<TrackedWorker>) {
        let mut index = 0;
        while let Some(worker_ref) = workers.get(index) {
            if worker_ref.thread.is_finished() {
                let worker = workers.swap_remove(index);
                let _ = worker.thread.join();
                self.counters.workers_joined.fetch_add(1, Ordering::Relaxed);
                #[cfg(any(test, feature = "test-support"))]
                worker.test_handle.joined.store(true, Ordering::Release);
            } else {
                index += 1;
            }
        }
    }

    fn snapshot(&self) -> LegacyResolutionSnapshot {
        let mut workers = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.reap(&mut workers);
        LegacyResolutionSnapshot {
            worker_limit: self.limit,
            active: workers.len(),
            retained_after_return: workers
                .iter()
                .filter(|worker| worker.state.load(Ordering::Acquire) == ABANDONED)
                .count(),
            peak_active: self.counters.peak_active.load(Ordering::Relaxed),
            workers_started: self.counters.workers_started.load(Ordering::Relaxed),
            workers_completed: self.counters.workers_completed.load(Ordering::Relaxed),
            workers_joined: self.counters.workers_joined.load(Ordering::Relaxed),
            requests_rejected: self.counters.requests_rejected.load(Ordering::Relaxed),
            late_results_discarded: self.counters.late_results_discarded.load(Ordering::Relaxed),
            waiting_callers: self.counters.waiting_callers.load(Ordering::Relaxed),
            peak_waiting_callers: self.counters.peak_waiting_callers.load(Ordering::Relaxed),
            cancelled_callers: self.counters.cancelled_callers.load(Ordering::Relaxed),
            timed_out_callers: self.counters.timed_out_callers.load(Ordering::Relaxed),
            resolver_panics: self.counters.resolver_panics.load(Ordering::Relaxed),
        }
    }

    fn stopped(&self, deadline: Instant, cancellation: &CancellationToken) -> Option<ResolveError> {
        let error = check_context(deadline, cancellation).err()?;
        if matches!(&error, ResolveError::Cancelled) {
            self.counters
                .cancelled_callers
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters
                .timed_out_callers
                .fetch_add(1, Ordering::Relaxed);
        }
        Some(error)
    }

    fn abandon(&self, state: &AtomicU8) {
        if state.swap(ABANDONED, Ordering::AcqRel) == COMPLETED {
            self.counters
                .late_results_discarded
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn spawn_worker(
        self: &Arc<Self>,
        work: LegacyLookup,
        state: Arc<AtomicU8>,
        sender: mpsc::SyncSender<Result<Vec<IpAddr>, ResolveError>>,
    ) -> Result<JoinHandle<()>, ResolveError> {
        let pool = Arc::clone(self);
        thread::Builder::new()
            .name("weneed-a9-legacy-dns".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    work.resolver.lookup(&work.domain, work.query)
                }))
                .unwrap_or_else(|_| {
                    pool.counters
                        .resolver_panics
                        .fetch_add(1, Ordering::Relaxed);
                    Err(ResolveError::failed("legacy server DNS resolver panicked"))
                });
                pool.counters
                    .workers_completed
                    .fetch_add(1, Ordering::Relaxed);
                let result = result.and_then(|answers| {
                    check_context(work.deadline, &work.cancellation).map(|()| answers)
                });
                if state
                    .compare_exchange(PENDING, COMPLETED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    if sender.try_send(result).is_err()
                        && state
                            .compare_exchange(
                                COMPLETED,
                                ABANDONED,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                    {
                        pool.counters
                            .late_results_discarded
                            .fetch_add(1, Ordering::Relaxed);
                        #[cfg(any(test, feature = "test-support"))]
                        work.test_handle
                            .late_result_discarded
                            .store(true, Ordering::Release);
                    }
                } else {
                    pool.counters
                        .late_results_discarded
                        .fetch_add(1, Ordering::Relaxed);
                    #[cfg(any(test, feature = "test-support"))]
                    work.test_handle
                        .late_result_discarded
                        .store(true, Ordering::Release);
                }
                pool.changed.notify_all();
                #[cfg(any(test, feature = "test-support"))]
                work.test_handle.wait_before_exit();
            })
            .map_err(|error| {
                self.counters
                    .requests_rejected
                    .fetch_add(1, Ordering::Relaxed);
                ResolveError::failed(format!("cannot start bounded DNS worker: {error}"))
            })
    }

    fn deliver_response(
        &self,
        state: &AtomicU8,
        result: Result<Vec<IpAddr>, ResolveError>,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        let answers = result?;
        if let Some(error) = self.stopped(deadline, cancellation) {
            self.abandon(state);
            return Err(error);
        }
        Ok(answers)
    }

    fn lookup(
        self: &Arc<Self>,
        resolver: Arc<dyn Resolver>,
        domain: DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        let mut workers = self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut waiting = AdmissionWait::new(&self.counters);
        loop {
            if let Some(error) = self.stopped(deadline, cancellation) {
                self.counters
                    .requests_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return Err(error);
            }
            self.reap(&mut workers);
            if workers.len() < self.limit {
                break;
            }
            waiting.enter();
            let wait = CALLER_POLL.min(deadline.saturating_duration_since(Instant::now()));
            (workers, _) = self
                .changed
                .wait_timeout(workers, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        drop(waiting);
        let state = Arc::new(AtomicU8::new(PENDING));
        #[cfg(any(test, feature = "test-support"))]
        let test_resolver = Arc::downgrade(&resolver);
        #[cfg(any(test, feature = "test-support"))]
        let test_handle = LegacyWorkerTestHandle::new(Arc::clone(&state));
        let (sender, receiver) = mpsc::sync_channel(1);
        let work = LegacyLookup {
            resolver,
            domain,
            query,
            deadline,
            cancellation: cancellation.clone(),
            #[cfg(any(test, feature = "test-support"))]
            test_handle: test_handle.clone(),
        };
        let thread = self.spawn_worker(work, Arc::clone(&state), sender)?;
        workers.push(TrackedWorker {
            thread,
            state: Arc::clone(&state),
            #[cfg(any(test, feature = "test-support"))]
            test_resolver,
            #[cfg(any(test, feature = "test-support"))]
            test_handle,
        });
        self.counters
            .workers_started
            .fetch_add(1, Ordering::Relaxed);
        self.counters
            .peak_active
            .fetch_max(workers.len(), Ordering::Relaxed);
        drop(workers);
        loop {
            // An already-published hard failure is not relabelled merely
            // because the caller token changed before this thread resumed.
            match receiver.try_recv() {
                Ok(result) => return self.deliver_response(&state, result, deadline, cancellation),
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(ResolveError::failed(
                        "legacy server DNS result channel closed",
                    ));
                }
            }
            if let Some(error) = self.stopped(deadline, cancellation) {
                self.abandon(&state);
                return Err(error);
            }
            let wait = CALLER_POLL.min(deadline.saturating_duration_since(Instant::now()));
            match receiver.recv_timeout(wait) {
                Ok(result) => {
                    return self.deliver_response(&state, result, deadline, cancellation);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(ResolveError::failed(
                        "legacy server DNS result channel closed",
                    ));
                }
            }
        }
    }
}

struct AdmissionWait<'a> {
    counters: &'a Counters,
    entered: bool,
}

impl<'a> AdmissionWait<'a> {
    fn new(counters: &'a Counters) -> Self {
        Self {
            counters,
            entered: false,
        }
    }

    fn enter(&mut self) {
        if !self.entered {
            self.entered = true;
            let waiting = self
                .counters
                .waiting_callers
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            self.counters
                .peak_waiting_callers
                .fetch_max(waiting, Ordering::Relaxed);
        }
    }
}

impl Drop for AdmissionWait<'_> {
    fn drop(&mut self) {
        if self.entered {
            self.counters
                .waiting_callers
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/server_resolution_tests.rs"]
mod tests;

// =========================================================================
// Per-request memoized resolver (moved from routing_resolution for ServerNetwork)
// =========================================================================

type RequestMemoAnswer = (
    weneed_routing_core::DomainName,
    weneed_routing_core::ResolveQuery,
    Option<weneed_routing_core::DnsResolverId>,
    weneed_routing_core::DnsQueryOptions,
    Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError>,
);

pub struct RequestResolver {
    pub backend: ServerResolutionBackend,
    pub authority: crate::NetworkAuthority,
    pub scope: crate::ResolverScope,
    ingress: Option<weneed_dns::config_driven_dns::DnsIngress>,
    used: std::sync::atomic::AtomicBool,
    dns_elapsed_us: std::sync::atomic::AtomicU64,
    dns_queries: std::sync::atomic::AtomicU32,
    answers: std::sync::Mutex<Vec<RequestMemoAnswer>>,
    pub deadline: std::time::Instant,
    pub cancellation: weneed_reality_server_flight::CancellationToken,
}

impl RequestResolver {
    #[must_use]
    pub fn new(
        backend: ServerResolutionBackend,
        authority: crate::NetworkAuthority,
        deadline: std::time::Instant,
        cancellation: &weneed_reality_server_flight::CancellationToken,
        identity_scope: Option<crate::ResolverScope>,
    ) -> Self {
        Self {
            backend,
            scope: identity_scope.unwrap_or_else(|| authority.resolver_scope()),
            authority,
            ingress: None,
            used: std::sync::atomic::AtomicBool::new(identity_scope.is_some()),
            dns_elapsed_us: std::sync::atomic::AtomicU64::new(0),
            dns_queries: std::sync::atomic::AtomicU32::new(0),
            answers: std::sync::Mutex::new(Vec::new()),
            deadline,
            cancellation: cancellation.clone(),
        }
    }

    #[must_use]
    pub fn with_ingress(mut self, ingress: Option<weneed_dns::config_driven_dns::DnsIngress>) -> Self {
        self.ingress = ingress;
        self
    }

    /// Total microsecond duration spent in actual DNS lookups for this request, or `None` if no
    /// DNS query ran.
    #[must_use]
    pub fn dns_elapsed_us(&self) -> Option<u64> {
        (self.dns_queries.load(std::sync::atomic::Ordering::Acquire) > 0)
            .then(|| self.dns_elapsed_us.load(std::sync::atomic::Ordering::Acquire))
    }

    #[must_use]
    pub fn used_scope(&self) -> Option<crate::ResolverScope> {
        self.used
            .load(std::sync::atomic::Ordering::Acquire)
            .then_some(self.scope)
    }

    /// Validates that any resolver scope observed during this request is still admitted.
    ///
    /// # Errors
    ///
    /// Returns [`crate::NetworkAdmissionError`] if the resolver view has expired or been revoked.
    pub fn validate_used_scope(&self) -> Result<(), crate::NetworkAdmissionError> {
        if let Some(scope) = self.used_scope() {
            self.authority.publish_resolution(scope, ())?;
        }
        Ok(())
    }

    /// Resolves a dial target domain using either the configured resolver or legacy system DNS.
    ///
    /// # Errors
    ///
    /// Returns [`weneed_routing_core::ResolveError`] if scope validation, cancellation, timeout,
    /// or DNS resolution fails.
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    pub fn lookup_dial_target(
        &self,
        domain: &weneed_routing_core::DomainName,
        query: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        use weneed_routing_core::Resolver as _;
        if self.backend.is_configured() {
            return self.lookup(domain, query);
        }
        self.used.store(true, std::sync::atomic::Ordering::Release);
        self.check_scope()?;
        let started = std::time::Instant::now();
        let answer = self.backend.lookup_dial_target_with_context(
            domain,
            query,
            self.deadline,
            &self.cancellation,
        );
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.dns_elapsed_us
            .fetch_add(elapsed_us, std::sync::atomic::Ordering::AcqRel);
        self.dns_queries
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.check_scope()?;
        answer
    }

    fn check_scope(&self) -> Result<(), weneed_routing_core::ResolveError> {
        self.authority
            .publish_resolution(self.scope, ())
            .map_err(|_| weneed_routing_core::ResolveError::failed("native route resolver view expired"))
    }

    /// Finalizes a request dispatch result after re-checking dispatch lifetime and resolver scope.
    ///
    /// # Errors
    ///
    /// Returns [`crate::TcpDispatchError`] if the deadline/cancellation elapsed, resolver scope
    /// validation failed, or `result` is `Err`.
    pub fn finish<T>(&self, result: Result<T, crate::TcpDispatchError>) -> Result<T, crate::TcpDispatchError> {
        crate::tcp_session::check_dispatch_lifetime(self.deadline, &self.cancellation)?;
        self.validate_used_scope()
            .map_err(|e| crate::TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(e)))?;
        result
    }

    fn lookup_selected(
        &self,
        domain: &weneed_routing_core::DomainName,
        query: weneed_routing_core::ResolveQuery,
        selected: Option<weneed_routing_core::DnsResolverId>,
        options: weneed_routing_core::DnsQueryOptions,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        self.used.store(true, std::sync::atomic::Ordering::Release);
        self.check_scope()?;
        if self.cancellation.is_cancelled() {
            return Err(weneed_routing_core::ResolveError::Cancelled);
        }
        if std::time::Instant::now() >= self.deadline {
            return Err(weneed_routing_core::ResolveError::failed("native route DNS deadline exceeded"));
        }
        let mut answers = self
            .answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, _, _, _, answer)) = answers.iter().find(|(name, family, resolver, cached, _)| {
            name == domain && *family == query && *resolver == selected && *cached == options
        }) {
            return answer.clone();
        }
        let started = std::time::Instant::now();
        let answer = self.backend.lookup_with_query_options_and_ingress(
            domain,
            query,
            selected,
            options,
            self.ingress.clone(),
            self.deadline,
            &self.cancellation,
            Some(self.scope),
        );
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.dns_elapsed_us
            .fetch_add(elapsed_us, std::sync::atomic::Ordering::AcqRel);
        self.dns_queries
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.check_scope()?;
        answers.push((domain.clone(), query, selected, options, answer.clone()));
        answer
    }
}

impl weneed_routing_core::Resolver for RequestResolver {
    fn lookup(
        &self,
        domain: &weneed_routing_core::DomainName,
        query: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        self.lookup_selected(domain, query, None, weneed_routing_core::DnsQueryOptions::default())
    }

    fn lookup_named(
        &self,
        resolver: weneed_routing_core::DnsResolverId,
        domain: &weneed_routing_core::DomainName,
        query: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        self.lookup_selected(domain, query, Some(resolver), weneed_routing_core::DnsQueryOptions::default())
    }

    fn lookup_with_options(
        &self,
        resolver: Option<weneed_routing_core::DnsResolverId>,
        domain: &weneed_routing_core::DomainName,
        query: weneed_routing_core::ResolveQuery,
        options: weneed_routing_core::DnsQueryOptions,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        self.lookup_selected(domain, query, resolver, options)
    }
}
