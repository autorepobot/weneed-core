// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One startup-only WS physical-address resolution on the existing DNS backend.
//!
//! This initializer is consumed before the native socket/runtime owner starts.
//! It never resolves VLESS business destinations and never falls back to system
//! DNS in place of the injected resolver. Configured requests belong to their
//! existing Core DNS owner; legacy workers retain that backend's bounded,
//! explicitly tracked cancellation contract.

use std::net::{IpAddr, SocketAddr};
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use weneed_config_adapter::NativeDnsIpStrategy;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, DnsResolverId, DomainName, ResolveError, ResolveQuery, Resolver,
};

fn resolve_query_and_families(
    allow_ipv6: Option<bool>,
    ip_strategy: Option<NativeDnsIpStrategy>,
) -> Result<(ResolveQuery, bool, bool), TcpDispatchError> {
    let allow_v4 = ip_strategy != Some(NativeDnsIpStrategy::Ipv6Only);
    let effective_v6 = allow_ipv6.unwrap_or_else(|| ip_strategy.is_some());
    let allow_v6 = effective_v6 && ip_strategy != Some(NativeDnsIpStrategy::Ipv4Only);
    let query = match (allow_v4, allow_v6) {
        (true, true) => ResolveQuery::BOTH,
        (true, false) => ResolveQuery::IPV4,
        (false, true) => ResolveQuery::IPV6,
        (false, false) => return Err(TcpDispatchError::InvalidDestination),
    };
    Ok((query, allow_v4, allow_v6))
}

fn filter_and_order_answers(
    answers: Vec<IpAddr>,
    allow_v4: bool,
    allow_v6: bool,
    ip_strategy: Option<NativeDnsIpStrategy>,
) -> Result<Vec<IpAddr>, TcpDispatchError> {
    let mut unique = Vec::with_capacity(answers.len());
    for raw in answers {
        let ip = raw.to_canonical();
        if (ip.is_ipv6() && !allow_v6) || (ip.is_ipv4() && !allow_v4) {
            return Err(TcpDispatchError::DnsContract);
        }
        if !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    if unique.is_empty() {
        return Err(TcpDispatchError::DnsNoAddress);
    }
    match ip_strategy {
        Some(NativeDnsIpStrategy::PreferIpv4) => {
            unique.sort_by_key(|ip| u8::from(ip.is_ipv6()));
        }
        Some(NativeDnsIpStrategy::PreferIpv6) => {
            unique.sort_by_key(|ip| u8::from(ip.is_ipv4()));
        }
        _ => {}
    }
    Ok(unique)
}

use crate::TcpDispatchError;
use crate::server_resolution::ServerResolutionBackend;
use crate::tcp_dispatcher::check_dispatch_lifetime;

pub struct SharedWsResolver<R>(pub Arc<R>);

impl<R: Resolver> Resolver for SharedWsResolver<R> {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup(domain, query)
    }

    fn lookup_named(
        &self,
        resolver: weneed_routing_core::DnsResolverId,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_named(resolver, domain, query)
    }

    fn lookup_with_options(
        &self,
        resolver: Option<weneed_routing_core::DnsResolverId>,
        domain: &DomainName,
        query: ResolveQuery,
        options: weneed_routing_core::DnsQueryOptions,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_with_options(resolver, domain, query, options)
    }
}

pub struct SharedWsSelector<S>(pub Arc<S>);

impl<S: AddressSelector> AddressSelector for SharedWsSelector<S> {
    fn select(&self, candidates: &[IpAddr]) -> usize {
        self.0.select(candidates)
    }
}

#[derive(Clone)]
pub struct ScopedServerResolver {
    domain: DomainName,
    port: u16,
    named_resolver: Option<DnsResolverId>,
    allow_ipv6: Option<bool>,
    ip_strategy: Option<NativeDnsIpStrategy>,
    backend: ServerResolutionBackend,
    selector: Arc<dyn AddressSelector>,
    authority: crate::NetworkAuthority,
    bridge: ResolutionBlockingBridge,
}

#[cfg(any(test, feature = "test-support"))]
struct BridgeWaitingGuard(Arc<AtomicUsize>);

#[cfg(any(test, feature = "test-support"))]
impl Drop for BridgeWaitingGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
#[derive(Clone)]
pub struct ResolutionBlockingBridge {
    permits: Arc<tokio::sync::Semaphore>,
    #[cfg(any(test, feature = "test-support"))]
    waiting: Arc<AtomicUsize>,
}

impl Default for ResolutionBlockingBridge {
    fn default() -> Self {
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(2)),
            #[cfg(any(test, feature = "test-support"))]
            waiting: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ResolutionBlockingBridge {
    /// Runs blocking DNS work on a bounded permit pool subject to `deadline` and `cancellation`.
    ///
    /// # Errors
    /// Returns a `ResolveError` if cancelled, timed out, bridge unavailable, or the lookup fails.
    pub async fn run<T, F>(
        &self,
        deadline: Instant,
        cancellation: &CancellationToken,
        work: F,
    ) -> Result<T, ResolveError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, ResolveError> + Send + 'static,
    {
        if cancellation.is_cancelled() {
            return Err(ResolveError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(ResolveError::failed(
                "server DNS lookup exceeded its deadline",
            ));
        }
        #[cfg(any(test, feature = "test-support"))]
        let waiting = {
            self.waiting.fetch_add(1, Ordering::AcqRel);
            BridgeWaitingGuard(Arc::clone(&self.waiting))
        };
        let acquire = Arc::clone(&self.permits).acquire_owned();
        tokio::pin!(acquire);
        let permit = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(ResolveError::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => {
                return Err(ResolveError::failed("server DNS lookup exceeded its deadline"));
            }
            result = &mut acquire => result.map_err(|_| ResolveError::failed("server DNS blocking bridge is unavailable"))?,
        };
        #[cfg(any(test, feature = "test-support"))]
        drop(waiting);
        let mut task = tokio::task::spawn_blocking(move || {
            // Detaching the caller cannot release the real work permit early.
            let _permit = permit;
            work()
        });
        tokio::select! {
            biased;
            result = &mut task => result.unwrap_or_else(|_| Err(ResolveError::failed("server DNS blocking bridge terminated"))),
            () = cancellation.cancelled() => Err(ResolveError::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => Err(ResolveError::failed("server DNS lookup exceeded its deadline")),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct ResolvedPhysicalServer {
    address: SocketAddr,
    scope: crate::ResolverScope,
}

impl ResolvedPhysicalServer {
    #[must_use]
    pub const fn address(self) -> SocketAddr {
        self.address
    }

    #[must_use]
    pub const fn scope(self) -> crate::ResolverScope {
        self.scope
    }
}

impl ScopedServerResolver {
    pub fn new(
        domain: DomainName,
        port: u16,
        backend: ServerResolutionBackend,
        selector: Arc<dyn AddressSelector>,
        authority: crate::NetworkAuthority,
    ) -> Self {
        Self {
            domain,
            port,
            named_resolver: None,
            allow_ipv6: None,
            ip_strategy: None,
            backend,
            selector,
            authority,
            bridge: ResolutionBlockingBridge::default(),
        }
    }

    #[must_use]
    pub fn with_named_resolver(mut self, resolver: Option<DnsResolverId>) -> Self {
        self.named_resolver = resolver;
        self
    }

    #[must_use]
    pub const fn with_ipv6(mut self, allow_ipv6: bool) -> Self {
        self.allow_ipv6 = Some(allow_ipv6);
        self
    }

    #[must_use]
    pub const fn with_ip_strategy(mut self, ip_strategy: Option<NativeDnsIpStrategy>) -> Self {
        self.ip_strategy = ip_strategy;
        self
    }

    /// Resolves the physical server address asynchronously under the current resolver scope.
    ///
    /// # Errors
    /// Returns a `TcpDispatchError` if dispatch lifetime, DNS resolution, or admission fails.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn resolve_async(
        &self,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<ResolvedPhysicalServer, TcpDispatchError> {
        self.resolve_async_scoped(deadline, cancellation, None)
            .await
    }

    /// Resolves the physical server address asynchronously for an optional expected resolver scope.
    ///
    /// # Errors
    /// Returns a `TcpDispatchError` if dispatch lifetime, DNS resolution, or admission fails.
    pub async fn resolve_async_scoped(
        &self,
        deadline: Instant,
        cancellation: &CancellationToken,
        expected: Option<crate::ResolverScope>,
    ) -> Result<ResolvedPhysicalServer, TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        let scope = expected.unwrap_or_else(|| self.authority.resolver_scope());
        self.authority
            .publish_resolution(scope, ())
            .map_err(|error| {
                TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(error))
            })?;
        let (query, allow_v4, allow_v6) =
            resolve_query_and_families(self.allow_ipv6, self.ip_strategy)?;
        let backend = self.backend.clone();
        let domain = self.domain.clone();
        let named_resolver = self.named_resolver;
        let work_cancellation = cancellation.clone();
        let answers = self
            .bridge
            .run(deadline, cancellation, move || {
                backend.lookup_with_context_selected(
                    &domain,
                    query,
                    named_resolver,
                    deadline,
                    &work_cancellation,
                    Some(scope),
                )
            })
            .await;
        check_dispatch_lifetime(deadline, cancellation)?;
        let answers = answers.map_err(|error| self.classify_scoped_error(scope, error))?;
        self.publish_answers(scope, answers, (allow_v4, allow_v6), deadline, cancellation)
    }

    /// Resolves ordered candidate socket addresses asynchronously for an optional resolver scope.
    ///
    /// # Errors
    /// Returns a `TcpDispatchError` if dispatch lifetime, DNS resolution, or admission fails.
    pub async fn resolve_candidates_async_scoped(
        &self,
        deadline: Instant,
        cancellation: &CancellationToken,
        expected: Option<crate::ResolverScope>,
    ) -> Result<(Box<[SocketAddr]>, crate::ResolverScope), TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        let scope = expected.unwrap_or_else(|| self.authority.resolver_scope());
        self.authority
            .publish_resolution(scope, ())
            .map_err(|error| {
                TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(error))
            })?;
        let (query, allow_v4, allow_v6) =
            resolve_query_and_families(self.allow_ipv6, self.ip_strategy)?;
        let backend = self.backend.clone();
        let domain = self.domain.clone();
        let named_resolver = self.named_resolver;
        let work_cancellation = cancellation.clone();
        let answers = self
            .bridge
            .run(deadline, cancellation, move || {
                backend.lookup_with_context_selected(
                    &domain,
                    query,
                    named_resolver,
                    deadline,
                    &work_cancellation,
                    Some(scope),
                )
            })
            .await;
        check_dispatch_lifetime(deadline, cancellation)?;
        let answers = answers.map_err(|error| self.classify_scoped_error(scope, error))?;
        check_dispatch_lifetime(deadline, cancellation)?;
        let mut unique = filter_and_order_answers(answers, allow_v4, allow_v6, self.ip_strategy)?;
        let idx = self.selector.select(&unique).min(unique.len() - 1);
        if idx > 0 {
            unique.rotate_left(idx);
        }
        let candidates: Box<[SocketAddr]> = unique
            .into_iter()
            .map(|ip| SocketAddr::new(ip, self.port))
            .collect();
        self.authority
            .publish_resolution(scope, ())
            .map_err(|error| {
                TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(error))
            })?;
        Ok((candidates, scope))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn bridge_available_permits_for_test(&self) -> usize {
        self.bridge.permits.available_permits()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn bridge_waiting_for_test(&self) -> usize {
        self.bridge.waiting.load(Ordering::Acquire)
    }
    fn publish_answers(
        &self,
        scope: crate::ResolverScope,
        answers: Vec<IpAddr>,
        (allow_v4, allow_v6): (bool, bool),
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<ResolvedPhysicalServer, TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        let unique = filter_and_order_answers(answers, allow_v4, allow_v6, self.ip_strategy)?;
        let address = unique
            .get(self.selector.select(&unique))
            .copied()
            .ok_or(TcpDispatchError::DnsContract)?;
        let resolved = ResolvedPhysicalServer {
            address: SocketAddr::new(address, self.port),
            scope,
        };
        self.authority
            .publish_resolution(scope, resolved)
            .map_err(|error| {
                TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(error))
            })
    }

    fn classify_scoped_error(
        &self,
        scope: crate::ResolverScope,
        error: ResolveError,
    ) -> TcpDispatchError {
        match self.authority.publish_resolution(scope, ()) {
            Ok(()) => classify_resolution_error(error),
            Err(error) => {
                TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(error))
            }
        }
    }
}
/// The endpoint's immutable address is published once, before any listener.
pub struct WsPhysicalResolution {
    pub outbound_index: usize,
    domain: DomainName,
    port: u16,
    named_resolver: Option<DnsResolverId>,
    allow_ipv6: Option<bool>,
    ip_strategy: Option<NativeDnsIpStrategy>,
    backend: ServerResolutionBackend,
    selector: Arc<dyn AddressSelector>,
    destination: Arc<OnceLock<SocketAddr>>,
}

impl WsPhysicalResolution {
    pub fn new(
        outbound_index: usize,
        domain: DomainName,
        port: u16,
        backend: ServerResolutionBackend,
        selector: Arc<dyn AddressSelector>,
        destination: Arc<OnceLock<SocketAddr>>,
    ) -> Self {
        Self {
            outbound_index,
            domain,
            port,
            named_resolver: None,
            allow_ipv6: None,
            ip_strategy: None,
            backend,
            selector,
            destination,
        }
    }

    #[must_use]
    pub fn with_named_resolver(mut self, resolver: Option<DnsResolverId>) -> Self {
        self.named_resolver = resolver;
        self
    }

    #[must_use]
    pub const fn with_ipv6(mut self, allow_ipv6: bool) -> Self {
        self.allow_ipv6 = Some(allow_ipv6);
        self
    }

    #[must_use]
    pub const fn with_ip_strategy(mut self, ip_strategy: Option<NativeDnsIpStrategy>) -> Self {
        self.ip_strategy = ip_strategy;
        self
    }

    /// Consuming the initializer rules out retries after a partial startup.
    ///
    /// # Errors
    /// Returns a `TcpDispatchError` if the address was already published, resolution fails,
    /// the deadline expires, or cancellation occurs.
    pub fn resolve(
        self,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<(), TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        if self.destination.get().is_some() {
            return Err(TcpDispatchError::Internal);
        }
        let (query, allow_v4, allow_v6) =
            resolve_query_and_families(self.allow_ipv6, self.ip_strategy)?;
        let answers = self
            .backend
            .lookup_with_context_selected(
                &self.domain,
                query,
                self.named_resolver,
                deadline,
                cancellation,
                None,
            )
            .map_err(classify_resolution_error)?;
        check_dispatch_lifetime(deadline, cancellation)?;
        let unique = filter_and_order_answers(answers, allow_v4, allow_v6, self.ip_strategy)?;
        let address = unique
            .get(self.selector.select(&unique))
            .copied()
            .ok_or(TcpDispatchError::DnsContract)?;
        check_dispatch_lifetime(deadline, cancellation)?;
        self.destination
            .set(SocketAddr::new(address, self.port))
            .map_err(|_| TcpDispatchError::Internal)
    }
}

fn classify_resolution_error(error: ResolveError) -> TcpDispatchError {
    match error {
        ResolveError::Cancelled => TcpDispatchError::Cancelled,
        ResolveError::EmptyResponse => TcpDispatchError::DnsNoAddress,
        ResolveError::UnexpectedFamily { .. } => TcpDispatchError::DnsContract,
        // Resolver's shared public trait has no deadline variant. These are the
        // two existing backends' fixed deadline categories, not arbitrary
        // post-return token checks that could overwrite an original hard error.
        ResolveError::Failed(message)
            if matches!(
                message.as_ref(),
                "server DNS lookup exceeded its deadline"
                    | "configured DNS lookup exceeded its deadline"
            ) =>
        {
            TcpDispatchError::DeadlineExceeded
        }
        ResolveError::Failed(_) => TcpDispatchError::DnsFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, mpsc};
    use std::thread;
    use std::time::Duration;
    use weneed_routing_core::FirstAddress;

    const WAIT: Duration = Duration::from_secs(3);

    struct Answers {
        calls: Arc<Mutex<Vec<(String, ResolveQuery)>>>,
        result: Result<Vec<IpAddr>, ResolveError>,
    }
    impl Resolver for Answers {
        fn lookup(
            &self,
            domain: &DomainName,
            query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            self.calls
                .lock()
                .unwrap()
                .push((domain.as_str().to_owned(), query));
            self.result.clone()
        }
    }

    fn planned(
        backend: ServerResolutionBackend,
        selector: Arc<dyn AddressSelector>,
    ) -> (WsPhysicalResolution, Arc<OnceLock<SocketAddr>>) {
        let slot = Arc::new(OnceLock::new());
        let plan = WsPhysicalResolution::new(
            1,
            DomainName::new("injected-only.invalid").unwrap(),
            443,
            backend,
            selector,
            Arc::clone(&slot),
        );
        (plan, slot)
    }

    #[test]
    fn ws_physical_resolution_is_deferred_and_uses_injected_ipv4_answers_once() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let backend = ServerResolutionBackend::legacy(Arc::new(Answers {
            calls: Arc::clone(&calls),
            result: Ok(vec!["127.0.0.9".parse().unwrap()]),
        }));
        let (plan, slot) = planned(backend, Arc::new(FirstAddress));
        assert!(calls.lock().unwrap().is_empty());
        assert!(slot.get().is_none());
        plan.resolve(Instant::now() + WAIT, &CancellationToken::new())
            .unwrap();
        assert_eq!(slot.get(), Some(&"127.0.0.9:443".parse().unwrap()));
        assert_eq!(
            *calls.lock().unwrap(),
            vec![("injected-only.invalid".to_owned(), ResolveQuery::IPV4)]
        );
    }

    #[test]
    fn ws_physical_resolution_keeps_configured_slot_and_existing_owner() {
        let config = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
                "dns":{
                    "resolvers":[{
                        "tag":"hosts",
                        "type":"hosts",
                        "settings":{"entries":{"injected-only.invalid":"127.0.0.8"}}
                    }],
                    "final":"hosts"
                },
                "outbound":[{"tag":"direct","protocol":"direct"}],
                "route":{"final":"direct"}
            }"#,
        )
        .unwrap();
        let dns = config.dns().unwrap();
        let prepared = crate::config_driven_dns::prepare_dns_plan_with_remote_and_quic_limits(
            Some(dns),
            weneed_config_adapter::NativeQuicGeneralPlan::default(),
            weneed_config_adapter::GeneralQuicLimits::default(),
        )
        .unwrap();
        let parts = crate::config_driven_dns::spawn_configured_network(&prepared).unwrap();
        let resolver_slot = Arc::new(OnceLock::new());
        resolver_slot.set(parts.resolver).unwrap();
        drop(parts.dialer);
        let (plan, slot) = planned(
            ServerResolutionBackend::configured(resolver_slot),
            Arc::new(FirstAddress),
        );
        plan.resolve(Instant::now() + WAIT, &CancellationToken::new())
            .unwrap();
        assert_eq!(slot.get(), Some(&"127.0.0.8:443".parse().unwrap()));
        let report = parts.owner.finish().unwrap();
        assert_eq!(report.lookups_succeeded(), 1);
        assert_eq!(report.lookups_failed(), 0);
    }

    #[test]
    fn ws_physical_resolution_never_replaces_unstarted_configured_dns() {
        let (plan, slot) = planned(
            ServerResolutionBackend::configured(Arc::new(OnceLock::new())),
            Arc::new(FirstAddress),
        );
        assert_eq!(
            plan.resolve(Instant::now() + WAIT, &CancellationToken::new()),
            Err(TcpDispatchError::DnsFailure)
        );
        assert!(slot.get().is_none());
    }

    #[test]
    fn ws_physical_resolution_validates_ipv4_and_selector_contracts() {
        struct BadSelector;
        impl AddressSelector for BadSelector {
            fn select(&self, _: &[IpAddr]) -> usize {
                usize::MAX
            }
        }
        for (answers, selector, expected) in [
            (
                vec![],
                Arc::new(FirstAddress) as Arc<dyn AddressSelector>,
                TcpDispatchError::DnsNoAddress,
            ),
            (
                vec!["::1".parse().unwrap()],
                Arc::new(FirstAddress),
                TcpDispatchError::DnsContract,
            ),
            (
                vec!["127.0.0.1".parse().unwrap()],
                Arc::new(BadSelector),
                TcpDispatchError::DnsContract,
            ),
        ] {
            let (plan, slot) = planned(
                ServerResolutionBackend::legacy(Arc::new(Answers {
                    calls: Arc::new(Mutex::new(Vec::new())),
                    result: Ok(answers),
                })),
                selector,
            );
            assert_eq!(
                plan.resolve(Instant::now() + WAIT, &CancellationToken::new()),
                Err(expected)
            );
            assert!(slot.get().is_none());
        }
    }

    struct Blocked {
        entered: mpsc::SyncSender<()>,
        release: Mutex<mpsc::Receiver<()>>,
        exited: mpsc::SyncSender<()>,
    }
    impl Resolver for Blocked {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            self.entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
            self.exited.send(()).unwrap();
            Ok(vec!["127.0.0.1".parse().unwrap()])
        }
    }

    #[test]
    fn ws_physical_resolution_cancel_and_deadline_leave_no_published_address() {
        for cancelled in [true, false] {
            let (entered_tx, entered) = mpsc::sync_channel(1);
            let (release, release_rx) = mpsc::sync_channel(1);
            let (exited_tx, exited) = mpsc::sync_channel(1);
            let (plan, slot) = planned(
                ServerResolutionBackend::legacy(Arc::new(Blocked {
                    entered: entered_tx,
                    release: Mutex::new(release_rx),
                    exited: exited_tx,
                })),
                Arc::new(FirstAddress),
            );
            let cancel = CancellationToken::new();
            let worker_cancel = cancel.clone();
            let deadline = Instant::now()
                + if cancelled {
                    WAIT
                } else {
                    Duration::from_millis(150)
                };
            let (result_tx, result) = mpsc::sync_channel(1);
            let caller = thread::spawn(move || {
                result_tx
                    .send(plan.resolve(deadline, &worker_cancel))
                    .unwrap();
            });
            entered.recv_timeout(WAIT).unwrap();
            if cancelled {
                cancel.cancel();
            }
            let outcome = result.recv_timeout(WAIT);
            // Release and join the original resolver even if the assertion fails.
            release.send(()).unwrap();
            exited.recv_timeout(WAIT).unwrap();
            caller.join().unwrap();
            assert_eq!(
                outcome.unwrap(),
                Err(if cancelled {
                    TcpDispatchError::Cancelled
                } else {
                    TcpDispatchError::DeadlineExceeded
                })
            );
            assert!(slot.get().is_none());
        }
    }

    #[test]
    fn ws_physical_resolution_preserves_original_hard_error_category() {
        assert_eq!(
            classify_resolution_error(ResolveError::failed("original resolver error")),
            TcpDispatchError::DnsFailure
        );
        assert_eq!(
            classify_resolution_error(ResolveError::Cancelled),
            TcpDispatchError::Cancelled
        );
        assert_eq!(
            classify_resolution_error(ResolveError::EmptyResponse),
            TcpDispatchError::DnsNoAddress
        );
    }

    #[test]
    fn a37_ws_physical_resolution_honors_ipv6_and_ip_strategy() {
        let v4: IpAddr = "198.51.100.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::10".parse().unwrap();

        // 1. with_ipv6(true) queries BOTH and accepts IPv6 answers.
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (plan, slot) = planned(
            ServerResolutionBackend::legacy(Arc::new(Answers {
                calls: Arc::clone(&calls),
                result: Ok(vec![v6]),
            })),
            Arc::new(FirstAddress),
        );
        plan.with_ipv6(true)
            .resolve(Instant::now() + WAIT, &CancellationToken::new())
            .unwrap();
        assert_eq!(slot.get(), Some(&SocketAddr::new(v6, 443)));
        assert_eq!(calls.lock().unwrap()[0].1, ResolveQuery::BOTH);

        // 2. Ipv6Only queries IPV6, accepts IPv6, and rejects unexpected IPv4 with DnsContract.
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (plan, slot) = planned(
            ServerResolutionBackend::legacy(Arc::new(Answers {
                calls: Arc::clone(&calls),
                result: Ok(vec![v6]),
            })),
            Arc::new(FirstAddress),
        );
        plan.with_ip_strategy(Some(NativeDnsIpStrategy::Ipv6Only))
            .resolve(Instant::now() + WAIT, &CancellationToken::new())
            .unwrap();
        assert_eq!(slot.get(), Some(&SocketAddr::new(v6, 443)));
        assert_eq!(calls.lock().unwrap()[0].1, ResolveQuery::IPV6);

        let (plan_bad, slot_bad) = planned(
            ServerResolutionBackend::legacy(Arc::new(Answers {
                calls: Arc::new(Mutex::new(Vec::new())),
                result: Ok(vec![v4]),
            })),
            Arc::new(FirstAddress),
        );
        assert_eq!(
            plan_bad
                .with_ip_strategy(Some(NativeDnsIpStrategy::Ipv6Only))
                .resolve(Instant::now() + WAIT, &CancellationToken::new()),
            Err(TcpDispatchError::DnsContract)
        );
        assert!(slot_bad.get().is_none());

        // 3. PreferIpv6 / PreferIpv4 reorder dual-stack answers deterministically.
        let (plan_p6, slot_p6) = planned(
            ServerResolutionBackend::legacy(Arc::new(Answers {
                calls: Arc::new(Mutex::new(Vec::new())),
                result: Ok(vec![v4, v6]),
            })),
            Arc::new(FirstAddress),
        );
        plan_p6
            .with_ip_strategy(Some(NativeDnsIpStrategy::PreferIpv6))
            .resolve(Instant::now() + WAIT, &CancellationToken::new())
            .unwrap();
        assert_eq!(slot_p6.get(), Some(&SocketAddr::new(v6, 443)));

        let (plan_p4, slot_p4) = planned(
            ServerResolutionBackend::legacy(Arc::new(Answers {
                calls: Arc::new(Mutex::new(Vec::new())),
                result: Ok(vec![v6, v4]),
            })),
            Arc::new(FirstAddress),
        );
        plan_p4
            .with_ip_strategy(Some(NativeDnsIpStrategy::PreferIpv4))
            .resolve(Instant::now() + WAIT, &CancellationToken::new())
            .unwrap();
        assert_eq!(slot_p4.get(), Some(&SocketAddr::new(v4, 443)));

        // 4. Explicit with_ipv6(false) + Ipv6Only fails cleanly with InvalidDestination.
        let (plan_conflict, _) = planned(
            ServerResolutionBackend::legacy(Arc::new(Answers {
                calls: Arc::new(Mutex::new(Vec::new())),
                result: Ok(vec![v6]),
            })),
            Arc::new(FirstAddress),
        );
        assert_eq!(
            plan_conflict
                .with_ipv6(false)
                .with_ip_strategy(Some(NativeDnsIpStrategy::Ipv6Only))
                .resolve(Instant::now() + WAIT, &CancellationToken::new()),
            Err(TcpDispatchError::InvalidDestination)
        );
    }

    #[tokio::test]
    async fn a37_scoped_server_resolver_honors_ipv6_and_ip_strategy() {
        let v4: IpAddr = "198.51.100.20".parse().unwrap();
        let v6: IpAddr = "2001:db8::20".parse().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let scoped = ScopedServerResolver::new(
            DomainName::new("scoped-v6.invalid").unwrap(),
            8443,
            ServerResolutionBackend::legacy(Arc::new(Answers {
                calls: Arc::clone(&calls),
                result: Ok(vec![v4, v6]),
            })),
            Arc::new(FirstAddress),
            crate::NetworkAuthority::default(),
        )
        .with_ip_strategy(Some(NativeDnsIpStrategy::PreferIpv6));

        let (candidates, _) = scoped
            .resolve_candidates_async_scoped(Instant::now() + WAIT, &CancellationToken::new(), None)
            .await
            .unwrap();
        assert_eq!(
            candidates.as_ref(),
            &[SocketAddr::new(v6, 8443), SocketAddr::new(v4, 8443)]
        );
        assert_eq!(calls.lock().unwrap()[0].1, ResolveQuery::BOTH);

        // Ipv4Only rejects IPv6-only answers with DnsContract.
        let scoped_v4_only = ScopedServerResolver::new(
            DomainName::new("scoped-v4.invalid").unwrap(),
            8443,
            ServerResolutionBackend::legacy(Arc::new(Answers {
                calls: Arc::new(Mutex::new(Vec::new())),
                result: Ok(vec![v6]),
            })),
            Arc::new(FirstAddress),
            crate::NetworkAuthority::default(),
        )
        .with_ipv6(true)
        .with_ip_strategy(Some(NativeDnsIpStrategy::Ipv4Only));
        assert_eq!(
            scoped_v4_only
                .resolve_candidates_async_scoped(
                    Instant::now() + WAIT,
                    &CancellationToken::new(),
                    None
                )
                .await,
            Err(TcpDispatchError::DnsContract)
        );
    }
}
