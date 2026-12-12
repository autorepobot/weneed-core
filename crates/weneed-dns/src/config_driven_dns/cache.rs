// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicUsize, CACHE_CAPACITY, CacheRefresh, DnsDomainKind, DohConnectionPool,
    DohTrustIdentity, FrontendDnsMetadata, HashMap, HashSet, Instant, IpAddr, LookupFailure,
    NativeDnsCacheExpiry, PreparedDnsPlan, PreparedDnsTransport, PreparedDohEndpoint,
    PreparedDomainRule, PreparedIpRule, PreparedRemoteDispatcher, PreparedServer, QueryFamily,
    RemoteDnsProtocol, RemoteRouteBinding, SharedCounters, SocketAddr, TcpStream, native,
    saturating_increment, wire_records,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct EndpointGeneration(pub(super) u64);

impl EndpointGeneration {
    pub(super) const IMMUTABLE: Self = Self(0);
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct DohExecutionIdentity {
    pub(super) server_index: usize,
    pub(super) endpoint: PreparedDohEndpoint,
    pub(super) selected_endpoint: SocketAddr,
    pub(super) routed_endpoint: SocketAddr,
    pub(super) remote_binding: RemoteRouteBinding,
    pub(super) endpoint_generation: EndpointGeneration,
    pub(super) source: DohEndpointSourceIdentity,
    pub(super) trust: DohTrustIdentity,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum DohEndpointSourceIdentity {
    Literal,
    StaticHosts,
    Bootstrap(Box<BootstrapSourceIdentity>),
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct DohConnectionKey {
    pub(super) execution: DohExecutionIdentity,
    pub(super) policy_id: u32,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

pub(super) type ConfiguredDohPool = DohConnectionPool<DohConnectionKey>;

#[derive(Clone)]
pub(super) struct DohQueryContext {
    pub(super) server_index: usize,
    pub(super) endpoint: PreparedDohEndpoint,
    pub(super) remote_binding: RemoteRouteBinding,
    pub(super) endpoint_generation: EndpointGeneration,
    pub(super) source: DohEndpointSourceIdentity,
    pub(super) pool: ConfiguredDohPool,
    pub(super) policy_id: u32,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

#[derive(Clone)]
pub(super) struct DohEndpointQueryContext {
    pub(super) execution: DohExecutionIdentity,
    pub(super) pool: ConfiguredDohPool,
    pub(super) policy_id: u32,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

impl DohQueryContext {
    pub(super) fn for_endpoint(
        &self,
        dispatcher: &PreparedRemoteDispatcher,
        selected_endpoint: SocketAddr,
    ) -> Result<DohEndpointQueryContext, LookupFailure> {
        if selected_endpoint.port() != self.endpoint.port()
            || self.remote_binding.port != self.endpoint.port()
            || self.remote_binding.protocol != RemoteDnsProtocol::Https
        {
            return Err(LookupFailure::RemoteDispatchInvariant);
        }
        match (
            self.endpoint.literal_socket(),
            self.endpoint.domain(),
            self.remote_binding.literal_endpoint,
        ) {
            (Some(literal), None, Some(bound))
                if literal == selected_endpoint
                    && bound == selected_endpoint
                    && self.remote_binding.authority.as_ref()
                        == selected_endpoint.ip().to_string() => {}
            (None, Some(domain), None) if domain == self.remote_binding.authority.as_ref() => {}
            _ => return Err(LookupFailure::RemoteDispatchInvariant),
        }
        let routed_endpoint =
            dispatcher.doh_routed_endpoint(&self.remote_binding, selected_endpoint)?;
        Ok(DohEndpointQueryContext {
            execution: DohExecutionIdentity {
                server_index: self.server_index,
                endpoint: self.endpoint.clone(),
                selected_endpoint,
                routed_endpoint,
                remote_binding: self.remote_binding.clone(),
                endpoint_generation: self.endpoint_generation,
                source: self.source.clone(),
                trust: self.pool.trust_identity(),
            },
            pool: self.pool.clone(),
            policy_id: self.policy_id,
            resolver_scope: self.resolver_scope,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(super) enum EffectiveEdnsCapability {
    #[default]
    Edns0,
    NoOpt,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) enum EdnsCapabilityKey {
    Endpoint(SocketAddr),
    Unix(Box<str>),
}

#[derive(Default)]
pub(super) struct EdnsCapabilityRegistry {
    pub(super) scope_gen: Option<crate::ResolverScope>,
    pub(super) no_opt: HashSet<EdnsCapabilityKey>,
}

impl EdnsCapabilityRegistry {
    pub(super) fn sync_scope(&mut self, scope: Option<crate::ResolverScope>) {
        if scope.is_some() && self.scope_gen != scope {
            self.scope_gen = scope;
            self.no_opt.clear();
        }
    }

    pub(super) fn effective_for_endpoint(
        &mut self,
        endpoint: SocketAddr,
        scope: Option<crate::ResolverScope>,
    ) -> EffectiveEdnsCapability {
        self.sync_scope(scope);
        if self.no_opt.contains(&EdnsCapabilityKey::Endpoint(endpoint)) {
            EffectiveEdnsCapability::NoOpt
        } else {
            EffectiveEdnsCapability::Edns0
        }
    }

    pub(super) fn mark_endpoint_no_opt(
        &mut self,
        endpoint: SocketAddr,
        scope: Option<crate::ResolverScope>,
    ) {
        self.sync_scope(scope);
        self.no_opt.insert(EdnsCapabilityKey::Endpoint(endpoint));
    }

    pub(super) fn effective_for_unix(
        &mut self,
        path: &str,
        scope: Option<crate::ResolverScope>,
    ) -> EffectiveEdnsCapability {
        self.sync_scope(scope);
        if self.no_opt.contains(&EdnsCapabilityKey::Unix(Box::from(path))) {
            EffectiveEdnsCapability::NoOpt
        } else {
            EffectiveEdnsCapability::Edns0
        }
    }

    pub(super) fn mark_unix_no_opt(&mut self, path: &str, scope: Option<crate::ResolverScope>) {
        self.sync_scope(scope);
        self.no_opt.insert(EdnsCapabilityKey::Unix(Box::from(path)));
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) enum CacheServerIdentity {
    Literal {
        transport: PreparedDnsTransport,
        endpoint: SocketAddr,
    },
    Domain {
        transport: PreparedDnsTransport,
        server_index: usize,
        endpoint: SocketAddr,
        generation: EndpointGeneration,
        remote_binding: Option<RemoteRouteBinding>,
    },
    Doh {
        execution: DohExecutionIdentity,
    },
    Unix {
        transport: PreparedDnsTransport,
        identity_digest: [u8; 32],
        generation: u64,
    },
    Dynamic {
        tag: Box<str>,
        identity_digest: [u8; 32],
        generation: u64,
    },
    NoOpt(Box<CacheServerIdentity>),
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) struct CacheKey {
    pub(super) domain: Box<str>,
    pub(super) question: CacheQuestion,
    pub(super) server: CacheServerIdentity,
    pub(super) policy_id: u32,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) enum CacheQuestion {
    Address(QueryFamily),
    Record(wire_records::RecordCacheKey),
}

#[derive(Clone)]
pub(super) struct CacheEntry {
    pub(super) result: Result<Box<[IpAddr]>, LookupFailure>,
    pub(super) expires: Instant,
    pub(super) metadata: FrontendDnsMetadata,
}

#[derive(Clone)]
pub(super) struct AnswerCache {
    pub(super) capacity: usize,
    pub(super) expiry: NativeDnsCacheExpiry,
    pub(super) entries: HashMap<CacheKey, CacheEntry>,
    pub(super) order: std::collections::VecDeque<CacheKey>,
    pub(super) resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
}

impl Default for AnswerCache {
    fn default() -> Self {
        Self::new(CACHE_CAPACITY)
    }
}

impl AnswerCache {
    pub(super) fn new(capacity: usize) -> Self {
        debug_assert!(capacity > 0);
        Self {
            capacity,
            expiry: NativeDnsCacheExpiry::Ttl,
            entries: HashMap::new(),
            order: std::collections::VecDeque::new(),
            resource_budgets: None,
        }
    }

    pub(super) fn with_resource_budgets(
        mut self,
        resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    ) -> Self {
        self.resource_budgets = resource_budgets;
        self
    }

    pub(super) fn effective_capacity(&self) -> usize {
        let Some(budgets) = &self.resource_budgets else {
            return self.capacity;
        };
        let max_bytes = budgets.max_memory_bytes();
        if max_bytes == 0 {
            return self.capacity;
        }
        // ~1 KiB soft budget per retained DNS answer when `general.limits.maxMemoryBytes` is finite (`Spec L224`).
        let mem_cap = usize::try_from((max_bytes / 1024).max(1)).unwrap_or(usize::MAX);
        self.capacity.min(mem_cap)
    }

    pub(super) fn frontend_entry(
        &self,
        key: &CacheKey,
        now: Instant,
    ) -> Option<(CacheKey, &CacheEntry)> {
        self.entry(key, now, false)
    }

    pub(super) fn entry(&self, key: &CacheKey, now: Instant, optimistic: bool) -> Option<(CacheKey, &CacheEntry)> {
        let usable = |entry: &CacheEntry| Self::reusable(self.expiry, entry, now, optimistic);
        if let Some(entry) = self.entries.get(key).filter(|entry| usable(entry)) {
            return Some((key.clone(), entry));
        }
        if key.question != CacheQuestion::Address(QueryFamily::Ipv6) {
            return None;
        }
        let name_key = CacheKey {
            question: CacheQuestion::Address(QueryFamily::Ipv4),
            ..key.clone()
        };
        let entry = self.entries.get(&name_key).filter(|entry| {
            usable(entry) && entry.result == Err(LookupFailure::ResponseCode(3))
        })?;
        Some((name_key, entry))
    }

    pub(super) fn reusable(expiry: NativeDnsCacheExpiry, entry: &CacheEntry, now: Instant, optimistic: bool) -> bool {
        entry.expires > now || match expiry {
            NativeDnsCacheExpiry::Ttl => false,
            NativeDnsCacheExpiry::CapacityOnly => true,
            NativeDnsCacheExpiry::Optimistic { stale_window } => optimistic
                && stale_window.is_none_or(|window| now.saturating_duration_since(entry.expires) <= window),
        }
    }
    #[cfg(test)]
    pub(super) fn peek_entry(&self, key: &CacheKey, now: Instant) -> Option<(Vec<IpAddr>, Instant)> {
        self.entries
            .get(key)
            .filter(|entry| entry.expires > now)
            .and_then(|entry| {
                entry.result.as_ref().ok().map(|addresses| (addresses.to_vec(), entry.expires))
            })
    }

    #[cfg(test)]
    pub(super) fn peek(&self, key: &CacheKey, now: Instant) -> Option<Vec<IpAddr>> {
        self.peek_entry(key, now).map(|(addresses, _)| addresses)
    }

    pub(super) fn touch(&mut self, key: &CacheKey, now: Instant) {
        if self
            .entries
            .get(key)
            .is_some_and(|entry| Self::reusable(self.expiry, entry, now, true))
        {
            self.order.retain(|candidate| candidate != key);
            self.order.push_back(key.clone());
        }
    }

    #[cfg(test)]
    pub(super) fn insert(
        &mut self,
        key: CacheKey,
        addresses: Vec<IpAddr>,
        expires: Instant,
        now: Instant,
    ) -> bool {
        self.insert_with_metadata(key, addresses, expires, now, FrontendDnsMetadata::default())
    }

    pub(super) fn insert_with_metadata(
        &mut self,
        key: CacheKey,
        addresses: Vec<IpAddr>,
        expires: Instant,
        now: Instant,
        metadata: FrontendDnsMetadata,
    ) -> bool {
        if addresses.is_empty() {
            return false;
        }
        self.insert_entry(
            key,
            CacheEntry { result: Ok(addresses.into_boxed_slice()), expires, metadata },
            now,
        )
    }

    pub(super) fn insert_entry(&mut self, mut key: CacheKey, entry: CacheEntry, now: Instant) -> bool {
        if entry.expires <= now {
            return false;
        }
        if matches!(key.question, CacheQuestion::Address(_)) && entry.result == Err(LookupFailure::ResponseCode(3)) {
            key.question = CacheQuestion::Address(QueryFamily::Ipv6);
            self.entries.remove(&key);
            key.question = CacheQuestion::Address(QueryFamily::Ipv4);
        } else if key.question == CacheQuestion::Address(QueryFamily::Ipv6) {
            let name_key = CacheKey {
                question: CacheQuestion::Address(QueryFamily::Ipv4),
                ..key.clone()
            };
            if self.entries.get(&name_key).is_some_and(|previous| {
                previous.result == Err(LookupFailure::ResponseCode(3))
            }) {
                self.entries.remove(&name_key);
            }
        }
        let expiry = self.expiry;
        self.entries.retain(|_, entry| Self::reusable(expiry, entry, now, true));
        self.order
            .retain(|candidate| self.entries.contains_key(candidate));
        self.order.retain(|candidate| candidate != &key);
        let effective_capacity = self.effective_capacity();
        while self.entries.len() >= effective_capacity && !self.entries.contains_key(&key) {
            let Some(oldest) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(key.clone(), entry);
        self.order.push_back(key);
        true
    }

    pub(super) fn remove_old_domain_generations(
        &mut self,
        server_index: usize,
        generation: EndpointGeneration,
    ) {
        self.entries.retain(|key, _| retain_server_identity(&key.server, server_index, generation));
        self.order
            .retain(|candidate| self.entries.contains_key(candidate));
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

pub(super) fn retain_server_identity(
    mut server: &CacheServerIdentity,
    server_index: usize,
    generation: EndpointGeneration,
) -> bool {
    while let CacheServerIdentity::NoOpt(inner) = server {
        server = inner;
    }
    match server {
        CacheServerIdentity::Domain {
            server_index: candidate,
            generation: candidate_generation,
            ..
        } => *candidate != server_index || *candidate_generation == generation,
        CacheServerIdentity::Doh { execution } => {
            execution.server_index != server_index || execution.endpoint_generation == generation
        }
        CacheServerIdentity::Literal { .. }
        | CacheServerIdentity::Unix { .. }
        | CacheServerIdentity::Dynamic { .. }
        | CacheServerIdentity::NoOpt(_) => true,
    }
}

pub(super) enum CacheAction {
    Hit(CacheKey),
    HitNegative(CacheKey),
    Refresh(Box<CacheRefresh>),
    Insert {
        key: CacheKey,
        addresses: Vec<IpAddr>,
        expires: Instant,
        metadata: FrontendDnsMetadata,
    },
    InsertEntry { key: CacheKey, entry: CacheEntry },
}

#[derive(Clone)]
pub(super) struct BootstrapCacheEntry {
    pub(super) endpoints: Arc<[SocketAddr]>,
    pub(super) expires: Instant,
    pub(super) generation: EndpointGeneration,
    pub(super) source: BootstrapSourceIdentity,
    pub(super) remote_binding: Option<RemoteRouteBinding>,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

pub(super) struct BootstrapCacheCommit {
    pub(super) server_index: usize,
    pub(super) endpoints: Arc<[SocketAddr]>,
    pub(super) expires: Option<Instant>,
    pub(super) generation: EndpointGeneration,
    pub(super) source: BootstrapSourceIdentity,
    pub(super) remote_binding: Option<RemoteRouteBinding>,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct DohBootstrapSource {
    pub(super) identity: DohExecutionIdentity,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct BootstrapSourceIdentity {
    pub(super) index: usize,
    pub(super) policy_id: u32,
    pub(super) transport: PreparedDnsTransport,
    pub(super) endpoint: SocketAddr,
    pub(super) doh: Option<DohExecutionIdentity>,
}

#[derive(Clone)]
pub(super) struct BootstrapCache {
    pub(super) entries: Vec<Option<BootstrapCacheEntry>>,
    pub(super) last_endpoints: Vec<Option<Arc<[SocketAddr]>>>,
}

impl BootstrapCache {
    pub(super) fn new(server_count: usize) -> Self {
        Self {
            entries: vec![None; server_count],
            last_endpoints: vec![None; server_count],
        }
    }

    pub(super) fn peek(
        &self,
        server_index: usize,
        remote_binding: Option<&RemoteRouteBinding>,
        resolver_scope: Option<crate::ResolverScope>,
        now: Instant,
    ) -> Option<BootstrapCacheEntry> {
        self.entries
            .get(server_index)
            .and_then(Option::as_ref)
            .filter(|entry| {
                entry.expires > now
                    && entry.remote_binding.as_ref() == remote_binding
                    && entry.resolver_scope == resolver_scope
            })
            .cloned()
    }

    pub(super) fn generation(&self, server_index: usize) -> Option<EndpointGeneration> {
        self.entries
            .get(server_index)
            .and_then(Option::as_ref)
            .map(|entry| entry.generation)
    }

    pub(super) fn remove_generation(&mut self, server_index: usize, generation: EndpointGeneration) -> bool {
        let Some(entry) = self.entries.get_mut(server_index) else {
            return false;
        };
        if entry
            .as_ref()
            .is_some_and(|entry| entry.generation == generation)
        {
            *entry = None;
            true
        } else {
            false
        }
    }

    pub(super) fn commit(
        &mut self,
        update: BootstrapCacheCommit,
        now: Instant,
    ) -> (bool, bool, Option<EndpointGeneration>) {
        let BootstrapCacheCommit {
            server_index,
            endpoints,
            expires,
            generation,
            source,
            remote_binding,
            resolver_scope,
        } = update;
        let previous_generation = self
            .entries
            .get(server_index)
            .and_then(Option::as_ref)
            .map(|entry| entry.generation);
        let rebound = self
            .last_endpoints
            .get(server_index)
            .and_then(Option::as_ref)
            .is_some_and(|previous| previous.as_ref() != endpoints.as_ref());
        let Some(last_slot) = self.last_endpoints.get_mut(server_index) else {
            return (false, false, previous_generation);
        };
        let Some(entry_slot) = self.entries.get_mut(server_index) else {
            return (false, false, previous_generation);
        };
        *last_slot = Some(Arc::clone(&endpoints));
        let inserted = expires.is_some_and(|expires| expires > now);
        *entry_slot =
            expires
                .filter(|expires| *expires > now)
                .map(|expires| BootstrapCacheEntry {
                    endpoints,
                    expires,
                    generation,
                    source,
                    remote_binding,
                    resolver_scope,
                });
        (inserted, rebound, previous_generation)
    }
}

pub(super) fn doh_bootstrap_sources(actions: &[BootstrapCacheAction]) -> Vec<DohBootstrapSource> {
    let mut sources = Vec::new();
    for action in actions {
        let BootstrapCacheAction::Commit(update) = action else {
            continue;
        };
        if let Some(identity) = update.source.doh.clone() {
            let source = DohBootstrapSource {
                identity,
                resolver_scope: update.resolver_scope,
            };
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
    }
    sources
}
pub(super) enum BootstrapCacheAction {
    Hit {
        server_index: usize,
        source: BootstrapSourceIdentity,
        remote_binding: Option<RemoteRouteBinding>,
    },
    Commit(BootstrapCacheCommit),
}

pub(super) fn domain_rule_matches(rule: &PreparedDomainRule, domain: &str) -> bool {
    match rule.kind {
        DnsDomainKind::Full => domain == rule.value.as_ref(),
        DnsDomainKind::Suffix => {
            domain == rule.value.as_ref()
                || domain
                    .strip_suffix(rule.value.as_ref())
                    .is_some_and(|prefix| prefix.ends_with('.'))
        }
        DnsDomainKind::Substring => domain.contains(rule.value.as_ref()),
    }
}

pub(super) fn select_server_candidates(plan: &PreparedDnsPlan, domain: &str) -> Vec<usize> {
    let mut selected = Vec::with_capacity(plan.servers.len());
    let mut used = vec![false; plan.servers.len()];
    let mut matched = false;
    let mut final_query = false;

    for (index, (server, was_used)) in plan.servers.iter().zip(used.iter_mut()).enumerate() {
        if !server
            .domains
            .iter()
            .any(|rule| domain_rule_matches(rule, domain))
        {
            continue;
        }
        matched = true;
        *was_used = true;
        selected.push(index);
        if server.final_query() {
            final_query = true;
            break;
        }
    }

    let fallback_disabled =
        plan.disable_fallback() || (plan.disable_fallback_if_match() && matched);
    if !final_query && !fallback_disabled {
        for (index, (server, &was_used)) in plan.servers.iter().zip(used.iter()).enumerate() {
            if was_used || server.skip_fallback() {
                continue;
            }
            selected.push(index);
            if server.final_query() {
                break;
            }
        }
    }

    // Legacy DNS policy always falls back to client zero when policy construction
    // otherwise yields no candidate, including disableFallback with no match.
    if selected.is_empty() && !plan.servers.is_empty() {
        selected.push(0);
    }
    selected
}

pub(super) fn ip_rule_matches(rule: PreparedIpRule, address: IpAddr) -> bool {
    match (rule.address, address) {
        (IpAddr::V4(rule_address), IpAddr::V4(candidate)) => {
            let mask = if rule.prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(rule.prefix))
            };
            u32::from(rule_address) & mask == u32::from(candidate) & mask
        }
        (IpAddr::V6(rule_address), IpAddr::V6(candidate)) => {
            let mask = if rule.prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(rule.prefix))
            };
            u128::from(rule_address) & mask == u128::from(candidate) & mask
        }
        _ => false,
    }
}

pub(super) fn matches_any_ip_rule(rules: &[PreparedIpRule], address: IpAddr) -> bool {
    rules
        .iter()
        .copied()
        .any(|rule| ip_rule_matches(rule, address))
}

pub(super) fn filter_server_addresses(
    server: &PreparedServer,
    mut addresses: Vec<IpAddr>,
) -> Result<(Vec<IpAddr>, bool), LookupFailure> {
    let original = addresses.clone();

    if !server.act_prior() && !server.expected_ips.is_empty() {
        addresses.retain(|address| matches_any_ip_rule(&server.expected_ips, *address));
        if addresses.is_empty() {
            return Err(LookupFailure::EmptyResponse);
        }
    }
    if !server.act_unprior() && !server.unexpected_ips.is_empty() {
        addresses.retain(|address| !matches_any_ip_rule(&server.unexpected_ips, *address));
        if addresses.is_empty() {
            return Err(LookupFailure::EmptyResponse);
        }
    }
    if server.act_prior() {
        let preferred = addresses
            .iter()
            .copied()
            .filter(|address| matches_any_ip_rule(&server.expected_ips, *address))
            .collect::<Vec<_>>();
        if !preferred.is_empty() {
            addresses = preferred;
        }
    }
    if server.act_unprior() {
        let preferred = addresses
            .iter()
            .copied()
            .filter(|address| !matches_any_ip_rule(&server.unexpected_ips, *address))
            .collect::<Vec<_>>();
        if !preferred.is_empty() {
            addresses = preferred;
        }
    }

    let changed = addresses != original;
    Ok((addresses, changed))
}

pub(super) fn restrict_cache_actions(actions: &mut Vec<CacheAction>, accepted: &[IpAddr]) {
    actions.retain_mut(|action| match action {
        CacheAction::Hit(key) => match key.question {
            CacheQuestion::Address(family) => accepted.iter().copied().any(|address| family.accepts(address)),
            CacheQuestion::Record(_) => true,
        },
        CacheAction::Insert { addresses, .. } => {
            addresses.retain(|address| accepted.contains(address));
            !addresses.is_empty()
        }
        CacheAction::HitNegative(_) | CacheAction::InsertEntry { .. } | CacheAction::Refresh(_) => true,
    });
}

pub(super) struct LookupOutcome {
    pub(super) result: Result<Vec<IpAddr>, LookupFailure>,
    pub(super) cache_actions: Vec<CacheAction>,
    pub(super) bootstrap_actions: Vec<BootstrapCacheAction>,
    pub(super) observed_expiry: Option<Instant>,
    pub(super) bootstrap_source: Option<BootstrapSourceIdentity>,
    pub(super) doh_publication: Option<DohPublicationScope>,
    pub(super) metadata: FrontendDnsMetadata,
}

impl LookupOutcome {
    pub(super) fn discard(&mut self, failure: LookupFailure) {
        self.result = Err(failure);
        self.cache_actions.clear();
        self.bootstrap_actions.clear();
    }

    pub(super) fn with_metadata(mut self, metadata: FrontendDnsMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    pub(super) fn with_expiry(mut self, expiry: Option<Instant>) -> Self {
        self.observed_expiry = expiry;
        self
    }

    pub(super) fn failure(error: LookupFailure) -> Self {
        Self {
            result: Err(error),
            cache_actions: Vec::new(),
            bootstrap_actions: Vec::new(),
            observed_expiry: None,
            bootstrap_source: None,
            doh_publication: None,
            metadata: FrontendDnsMetadata::default(),
        }
    }

    pub(super) fn with_doh_publication(mut self, publication: Option<DohPublicationScope>) -> Self {
        self.doh_publication = publication;
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DohPublicationScope {
    pub(super) server_index: usize,
    pub(super) generation: EndpointGeneration,
    pub(super) fresh: bool,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

pub(super) fn apply_server_filters(
    server: &PreparedServer,
    outcome: LookupOutcome,
    counters: &SharedCounters,
) -> LookupOutcome {
    apply_server_filters_counted(server, outcome, &counters.filtered_answers)
}

pub(super) fn apply_server_filters_counted(
    server: &PreparedServer,
    mut outcome: LookupOutcome,
    filtered_counter: &AtomicUsize,
) -> LookupOutcome {
    let addresses = match std::mem::replace(&mut outcome.result, Err(LookupFailure::EmptyResponse))
    {
        Ok(addresses) => addresses,
        Err(error) => {
            outcome.cache_actions.clear();
            outcome.bootstrap_actions.clear();
            outcome.result = Err(error);
            return outcome;
        }
    };
    match filter_server_addresses(server, addresses) {
        Ok((addresses, changed)) => {
            if changed {
                saturating_increment(filtered_counter);
            }
            restrict_cache_actions(&mut outcome.cache_actions, &addresses);
            outcome.result = Ok(addresses);
        }
        Err(error) => {
            saturating_increment(filtered_counter);
            outcome.cache_actions.clear();
            outcome.bootstrap_actions.clear();
            outcome.result = Err(error);
        }
    }
    outcome
}

pub(super) struct DialOutcome {
    pub(super) result: Result<TcpStream, LookupFailure>,
    pub(super) cache_actions: Vec<CacheAction>,
    pub(super) bootstrap_actions: Vec<BootstrapCacheAction>,
    pub(super) doh_publication: Option<DohPublicationScope>,
    pub(super) evaluations: Vec<Arc<native::EvaluationTasks>>,
}

