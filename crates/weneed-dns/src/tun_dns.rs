// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded DNS packet frontend and conservative, per-client real-IP identity.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{DnsSvcbRecord, NativeDnsIpStrategy, NativeDnsPredefined, NativeDnsQueryPolicy, NativeDnsRecord, NativeTunDnsPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, InboundIdentity, Network, ResolveQuery};

use crate::config_driven_dns::{
    ConfiguredDnsResolver, DnsIngress, FrontendDnsAnswer, FrontendDnsPolicy, FrontendDnsSource, LookupFailure,
};
use crate::config_driven_dns::wire_records::{RecordQuestion, RecordResponse};
use crate::dns_edns::{ClientSubnet, EdnsOption, QueryOptions as EdnsQueryOptions};
use crate::{NetworkAuthority, ResolverScope};

pub const MAX_MESSAGE: usize = 8192;
pub const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
const MAX_RECORDS: usize = 128;

/// Explicit interception address; no host DNS or route settings are changed.
#[derive(Clone, Debug)]
pub struct TunDnsConfig {
    pub destination: Ipv4Addr,
    pub max_requests: usize,
    pub max_tcp_connections: usize,
    pub association_capacity: usize,
    pub request_timeout: Duration,
    pub tcp_idle_timeout: Duration,
    pub sibling_tun_ips: Vec<(Ipv4Addr, Ipv6Addr)>,
}
impl Default for TunDnsConfig {
    fn default() -> Self {
        Self {
            destination: Ipv4Addr::new(198, 18, 0, 53),
            max_requests: 32,
            max_tcp_connections: 16,
            association_capacity: 256,
            request_timeout: Duration::from_secs(4),
            tcp_idle_timeout: Duration::from_secs(30),
            sibling_tun_ips: Vec::new(),
        }
    }
}
impl TunDnsConfig {
    /// Validates interception address, concurrency bounds, and timeout limits.
    ///
    /// # Errors
    ///
    /// Returns an `InvalidInput` I/O error if the destination address or any limit is out of bounds.
    pub fn validate(&self) -> io::Result<()> {
        if self.destination.is_unspecified()
            || self.destination.is_multicast()
            || self.destination.is_broadcast()
            || !(1..=256).contains(&self.max_requests)
            || !(1..=128).contains(&self.max_tcp_connections)
            || !(1..=4096).contains(&self.association_capacity)
            || self.request_timeout.is_zero()
            || self.request_timeout > Duration::from_mins(1)
            || self.tcp_idle_timeout.is_zero()
            || self.tcp_idle_timeout > Duration::from_mins(5)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN DNS limits",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunDnsSnapshot {
    pub queries: u64,
    pub responses: u64,
    pub malformed: u64,
    pub refused: u64,
    pub failed: u64,
    pub timed_out: u64,
    pub nxdomain: u64,
    pub nodata: u64,
    pub cancelled: u64,
    pub truncated: u64,
    pub upstream: u64,
    pub cache: u64,
    pub hosts: u64,
    pub policy: u64,
    pub badvers: u64,
    pub active_requests: usize,
    pub active_tcp_connections: usize,
    pub tcp_connections: u64,
    pub peak_requests: usize,
    pub capacity_drops: u64,
    pub stale_drops: u64,
    pub associations: usize,
    pub expired: u64,
    pub identity_hits: u64,
    pub identity_misses: u64,
    pub ambiguous: u64,
    pub zero_ttl: u64,
}

#[derive(Clone, Debug)]
pub struct TunDnsIdentity {
    pub domain: DomainName,
    pub scope: ResolverScope,
    pub valid_until: Instant,
}

pub struct TunDnsReply {
    pub bytes: Vec<u8>,
    pub scope: ResolverScope,
    association: Option<PendingAssociation>,
}

impl TunDnsReply {
    fn untracked(bytes: Vec<u8>, scope: ResolverScope) -> Self {
        Self {
            bytes,
            scope,
            association: None,
        }
    }
}

impl std::fmt::Debug for TunDnsReply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TunDnsReply")
            .field("length", &self.bytes.len())
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct TunDnsAssociation {
    pub client: IpAddr,
    pub address: IpAddr,
    pub query: String,
    pub cnames: Vec<(String, String)>,
    pub scope: ResolverScope,
    pub remaining_ttl: u32,
    pub source: String,
    pub server: Option<SocketAddr>,
}

#[derive(Clone, Debug, Default)]
pub struct TunDnsReport {
    pub snapshot: TunDnsSnapshot,
    pub records: Vec<TunDnsAssociation>,
}

#[derive(Clone)]
struct Association {
    expires: Instant,
    cnames: Vec<(String, String)>,
    scope: ResolverScope,
    source: String,
    usable: bool,
    server: Option<SocketAddr>,
}
type AssociationKey = (IpAddr, IpAddr, String);
#[derive(Default)]
struct State {
    snapshot: TunDnsSnapshot,
    entries: BTreeMap<AssociationKey, Association>,
    reserved: BTreeMap<(ResolverScope, AssociationKey), usize>,
    #[cfg(target_os = "linux")]
    host_ips_cache: Option<(ResolverScope, Instant, BTreeSet<IpAddr>)>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AssociationPublication {
    Disabled,
    Immediate,
    OnDelivery,
}

struct PendingAssociation {
    state: Arc<Mutex<State>>,
    keys: BTreeSet<AssociationKey>,
    client: IpAddr,
    question: Question,
    answer: FrontendDnsAnswer,
    expires: Instant,
}

impl Drop for PendingAssociation {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let scope = self.answer.resolver_scope;
        for key in std::mem::take(&mut self.keys) {
            if let std::collections::btree_map::Entry::Occupied(mut slot) =
                state.reserved.entry((scope, key))
            {
                if *slot.get() == 1 {
                    slot.remove();
                } else {
                    *slot.get_mut() -= 1;
                }
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct DnsHijackContext {
    pub source: Option<SocketAddr>,
    pub target_port: Option<u16>,
    pub source_rewritten: bool,
    pub inbound_user: Option<weneed_routing_core::OwnedInboundUser>,
    pub inbound_route_id: Option<u16>,
    pub sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    pub capture_domain: Option<Box<str>>,
}

#[derive(Clone)]
pub struct SocketDnsHijack {
    slot: std::sync::Arc<std::sync::OnceLock<ConfiguredDnsResolver>>,
    authority: NetworkAuthority,
    query_timeout: Duration,
}

impl SocketDnsHijack {
    pub fn new(
        slot: std::sync::Arc<std::sync::OnceLock<ConfiguredDnsResolver>>,
        authority: NetworkAuthority,
        query_timeout: Duration,
    ) -> Self {
        Self {
            slot,
            authority,
            query_timeout,
        }
    }

    /// Constructs a socket-ingress [`TunDns`] frontend bound to `identity`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if no active DNS resolver is installed or configuration validation fails.
    pub fn for_inbound(&self, identity: Arc<InboundIdentity>) -> io::Result<TunDns> {
        let resolver = self
            .slot
            .get()
            .ok_or_else(|| io::Error::other("route hijackDns requires active Core DNS"))?
            .clone();
        TunDns::for_socket_ingress(
            resolver,
            self.authority.clone(),
            TunDnsConfig::default(),
            identity,
            self.query_timeout,
        )
    }
}

#[derive(Clone)]
pub struct TunDns {
    resolver: ConfiguredDnsResolver,
    authority: NetworkAuthority,
    pub config: TunDnsConfig,
    interception: NativeTunDnsPlan,
    publication: AssociationPublication,
    inbound: Option<Arc<InboundIdentity>>,
    capture_domain: Option<Box<str>>,
    excluded_host_ips: Arc<BTreeSet<IpAddr>>,
    wire_capacity: usize,
    state: Arc<Mutex<State>>,
}
impl TunDns {
    /// Creates a [`TunDns`] frontend configured for direct socket ingress.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `config` fails validation.
    pub fn for_socket_ingress(
        resolver: ConfiguredDnsResolver,
        authority: NetworkAuthority,
        config: TunDnsConfig,
        inbound: Arc<InboundIdentity>,
        query_timeout: Duration,
    ) -> io::Result<Self> {
        let mut service = Self::with_interception(resolver, authority, config, NativeTunDnsPlan::Disabled, false, inbound)?;
        service.config.request_timeout = query_timeout;
        service.wire_capacity = MAX_DNS_MESSAGE;
        Ok(service)
    }

    /// Creates a [`TunDns`] frontend intercepting queries addressed to `config.destination`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `config` fails validation.
    pub fn new(
        resolver: ConfiguredDnsResolver,
        authority: NetworkAuthority,
        config: TunDnsConfig,
    ) -> io::Result<Self> {
        let interception =
            NativeTunDnsPlan::HijackAddresses(Arc::from([IpAddr::V4(config.destination)]));
        Self::with_policy(
            resolver,
            authority,
            config,
            interception,
            AssociationPublication::Immediate,
        )
    }

    /// Creates a [`TunDns`] frontend with an explicit interception plan and reverse-mapping mode.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `config` fails validation.
    pub fn with_interception(
        resolver: ConfiguredDnsResolver,
        authority: NetworkAuthority,
        config: TunDnsConfig,
        interception: NativeTunDnsPlan,
        reverse_mapping: bool,
        inbound: Arc<InboundIdentity>,
    ) -> io::Result<Self> {
        let publication = if reverse_mapping {
            AssociationPublication::OnDelivery
        } else {
            AssociationPublication::Disabled
        };
        let mut dns = Self::with_policy(resolver, authority, config, interception, publication)?;
        dns.inbound = Some(inbound);
        Ok(dns)
    }

    #[must_use]
    pub fn with_capture_domain(mut self, capture_domain: Option<Box<str>>) -> Self {
        self.capture_domain = capture_domain;
        self
    }

    /// Configures additional host-own interface IPs that must not be intercepted under
    /// `NativeTunDnsPlan::HijackAll` (`systemAndHijack`).
    #[must_use]
    pub fn with_excluded_host_ips(mut self, ips: impl IntoIterator<Item = IpAddr>) -> Self {
        let mut set: BTreeSet<IpAddr> = (*self.excluded_host_ips).clone();
        set.extend(ips.into_iter().map(|ip| ip.to_canonical()));
        self.excluded_host_ips = Arc::new(set);
        self
    }

    fn with_policy(
        resolver: ConfiguredDnsResolver,
        authority: NetworkAuthority,
        config: TunDnsConfig,
        interception: NativeTunDnsPlan,
        publication: AssociationPublication,
    ) -> io::Result<Self> {
        config.validate()?;
        Ok(Self {
            resolver,
            authority,
            config,
            interception,
            publication,
            inbound: None,
            capture_domain: None,
            excluded_host_ips: Arc::new(BTreeSet::new()),
            wire_capacity: MAX_MESSAGE,
            state: Arc::default(),
        })
    }

    fn is_excluded_hijack_all_ip(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        // Exclude loopback (`127.0.0.0/8`, `::1`, including Linux `127.0.0.53`) and any
        // explicitly registered host-own interface IPs.
        if canonical.is_loopback() || self.excluded_host_ips.contains(&canonical) {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            const HOST_IPS_TTL: Duration = Duration::from_secs(5);
            let scope = self.authority.resolver_scope();
            let now = Instant::now();
            self.update(|state| {
                let refresh = state.host_ips_cache.as_ref().is_none_or(
                    |(cached_scope, cached_at, _)| {
                        *cached_scope != scope || now.saturating_duration_since(*cached_at) >= HOST_IPS_TTL
                    },
                );
                if refresh {
                    let mut ips = BTreeSet::new();
                    if let Ok(ifaces) = weneed_network_source::linux::query_linux_interfaces() {
                        for iface in ifaces {
                            // Skip point-to-point TUN devices so TUN virtual DNS endpoints remain eligible,
                            // while excluding physical/bridge/loopback host-own interface IPs.
                            if (iface.flags & weneed_network_source::linux::IFF_POINTOPOINT) != 0 {
                                continue;
                            }
                            for addr in iface.addresses {
                                ips.insert(addr.addr.to_canonical());
                            }
                        }
                    }
                    state.host_ips_cache = Some((scope, now, ips));
                }
                state
                    .host_ips_cache
                    .as_ref()
                    .is_some_and(|(_, _, ips)| ips.contains(&canonical))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    #[must_use]
    pub fn intercepts(&self, destination: SocketAddr) -> bool {
        destination.port() == 53
            && match &self.interception {
                NativeTunDnsPlan::Disabled => false,
                NativeTunDnsPlan::HijackAll => !self.is_excluded_hijack_all_ip(destination.ip()),
                NativeTunDnsPlan::HijackAddresses(addresses) => {
                    let ip = destination.ip().to_canonical();
                    addresses.iter().any(|addr| addr.to_canonical() == ip)
                }
            }
    }
    #[must_use]
    pub fn max_requests(&self) -> usize {
        self.config.max_requests
    }
    #[must_use]
    pub fn max_tcp_connections(&self) -> usize {
        self.config.max_tcp_connections
    }
    fn update<T>(&self, operation: impl FnOnce(&mut State) -> T) -> T {
        operation(
            &mut self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
    fn reap(state: &mut State, scope: ResolverScope, now: Instant) {
        let before = state.entries.len();
        state
            .entries
            .retain(|_, entry| entry.expires > now && entry.scope == scope);
        state.snapshot.expired += u64::try_from(before - state.entries.len()).unwrap_or(u64::MAX);
        state.snapshot.associations = state.entries.len();
    }
    #[must_use]
    pub fn contains_fake_ip(&self, ip: IpAddr) -> bool {
        self.resolver
            .fake_ip_registry()
            .is_some_and(|reg| reg.contains_fake_ip(ip))
    }
    #[must_use]
    pub fn identity(&self, client: IpAddr, address: IpAddr) -> Option<TunDnsIdentity> {
        let address = address.to_canonical();
        if let Some(fake_reg) = self.resolver.fake_ip_registry()
            && fake_reg.contains_fake_ip(address)
        {
            let scope = self.authority.resolver_scope();
            return self
                .authority
                .with_establishment_admission(None, Some(scope), || {
                    let now = Instant::now();
                    match fake_reg.lookup_ip(address, now) {
                        crate::config_driven_dns::fake_ip::FakeIpReverseLookup::Mapped(domain) => {
                            self.update(|state| state.snapshot.identity_hits += 1);
                            Some(TunDnsIdentity {
                                domain,
                                scope,
                                valid_until: now + Duration::from_secs(3600),
                            })
                        }
                        crate::config_driven_dns::fake_ip::FakeIpReverseLookup::UnmappedInFakeRange
                        | crate::config_driven_dns::fake_ip::FakeIpReverseLookup::NotFakeIp => {
                            self.update(|state| state.snapshot.identity_misses += 1);
                            None
                        }
                    }
                })
                .ok()
                .flatten();
        }
        if self.publication == AssociationPublication::Disabled {
            return None;
        }
        let client = client.to_canonical();
        let sibling_client = self.config.sibling_tun_ips.iter().find_map(|(v4, v6)| {
            if client == IpAddr::V4(*v4) {
                Some(IpAddr::V6(*v6))
            } else if client == IpAddr::V6(*v6) {
                Some(IpAddr::V4(*v4))
            } else {
                None
            }
        });
        let scope = self.authority.resolver_scope();
        self.authority
            .with_establishment_admission(None, Some(scope), || {
                self.update(|state| {
                    Self::reap(state, scope, Instant::now());
                    let mut matching = state
                        .entries
                        .iter()
                        .filter(|((c, a, _), _)| *c == client && *a == address);
                    let first = matching.next();
                    let (mut matched_entry, mut is_ambiguous) = match first {
                        Some(entry) => (Some(entry), matching.next().is_some()),
                        None => (None, false),
                    };
                    if matched_entry.is_none()
                        && let Some(sib) = sibling_client
                    {
                        let mut sib_matching = state
                            .entries
                            .iter()
                            .filter(|((c, a, _), _)| *c == sib && *a == address);
                        if let Some(entry) = sib_matching.next() {
                            is_ambiguous = sib_matching.next().is_some();
                            matched_entry = Some(entry);
                        }
                    }
                    if is_ambiguous {
                        state.snapshot.ambiguous += 1;
                        return None;
                    }
                    let Some(((_, _, domain), entry)) = matched_entry else {
                        state.snapshot.identity_misses += 1;
                        return None;
                    };
                    if !entry.usable {
                        state.snapshot.identity_misses += 1;
                        return None;
                    }
                    let identity = TunDnsIdentity {
                        domain: DomainName::new(domain.clone()).ok()?,
                        scope,
                        valid_until: entry.expires,
                    };
                    state.snapshot.identity_hits += 1;
                    Some(identity)
                })
            })
            .ok()
            .flatten()
    }
    #[must_use]
    pub fn snapshot(&self) -> TunDnsSnapshot {
        self.update(|s| s.snapshot)
    }
    #[must_use]
    pub fn clean(&self) -> bool {
        let snapshot = self.snapshot();
        snapshot.active_requests == 0
            && snapshot.active_tcp_connections == 0
            && snapshot.associations == 0
            && self.update(|state| state.reserved.is_empty())
    }
    #[must_use]
    pub fn report(&self) -> TunDnsReport {
        let scope = self.authority.resolver_scope();
        self.update(|s| {
            Self::reap(s, scope, Instant::now());
            TunDnsReport {
                snapshot: s.snapshot,
                records: s
                    .entries
                    .iter()
                    .map(|((client, address, query), entry)| TunDnsAssociation {
                        client: *client,
                        address: *address,
                        query: query.clone(),
                        cnames: entry.cnames.clone(),
                        scope: entry.scope,
                        remaining_ttl: remaining(entry.expires),
                        source: entry.source.clone(),
                        server: entry.server,
                    })
                    .collect(),
            }
        })
    }
    pub fn clear(&self) {
        self.update(|s| {
            s.entries.clear();
            s.reserved.clear();
            s.snapshot.associations = 0;
        });
    }
    pub fn capacity_drop(&self) {
        self.update(|s| s.snapshot.capacity_drops += 1);
    }
    pub fn stale_drop(&self) {
        self.update(|s| s.snapshot.stale_drops += 1);
    }
    fn admit_request(&self) -> Option<RequestGuard> {
        self.update(|s| {
            s.snapshot.queries += 1;
            if s.snapshot.active_requests == self.config.max_requests {
                s.snapshot.capacity_drops += 1;
                return None;
            }
            s.snapshot.active_requests += 1;
            s.snapshot.peak_requests = s.snapshot.peak_requests.max(s.snapshot.active_requests);
            Some(RequestGuard(self.clone()))
        })
    }
    fn parse_query(
        &self,
        bytes: &[u8],
        scope: ResolverScope,
    ) -> Result<Question, Option<Box<TunDnsReply>>> {
        let within_limit = bytes.len() <= self.wire_capacity;
        if within_limit && let Ok(question) = Question::parse(bytes) {
            return Ok(question);
        }
        let rcode = if within_limit && unsupported_message(bytes).unwrap_or(false) {
            self.update(|s| s.snapshot.refused += 1);
            4
        } else {
            self.update(|s| s.snapshot.malformed += 1);
            1
        };
        if let Some(question) = Question::error_question(bytes) {
            self.update(|s| s.snapshot.responses += 1);
            return Err(Some(Box::new(TunDnsReply::untracked(
                question.response(rcode, &[], false),
                scope,
            ))));
        }
        let Some((&[id0, id1, flags, ..], _)) = bytes.split_first_chunk::<12>() else {
            return Err(None);
        };
        if flags & 0x80 != 0 {
            return Err(None);
        }
        let reply = vec![
            id0,
            id1,
            0x80 | (flags & 0x79),
            0x80 | rcode,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        self.update(|s| s.snapshot.responses += 1);
        Err(Some(Box::new(TunDnsReply::untracked(reply, scope))))
    }
    fn record_answer_source(&self, answer: &FrontendDnsAnswer) {
        self.update(|s| {
            match answer.source {
                FrontendDnsSource::StaticHosts => s.snapshot.hosts += 1,
                FrontendDnsSource::Upstream => s.snapshot.upstream += 1,
                FrontendDnsSource::Cache => s.snapshot.cache += 1,
                FrontendDnsSource::Policy => s.snapshot.policy += 1,
            }
            let code = answer.records.as_ref().map_or(u16::from(answer.rcode), |records| records.rcode);
            match code {
                3 => s.snapshot.nxdomain += 1,
                5 => s.snapshot.refused += 1,
                2 => s.snapshot.failed += 1,
                0 if answer.addresses.is_empty() && answer.records.as_ref().is_none_or(|records| records.sections[0].is_empty()) => s.snapshot.nodata += 1,
                _ => {}
            }
        });
    }
    fn protocol_rejection(&self, question: &Question, scope: ResolverScope) -> Option<TunDnsReply> {
        let code = if question.opcode != 0 || unsupported_question_type(question.kind) {
            self.update(|s| s.snapshot.refused += 1);
            4
        } else if question.edns_version != 0 {
            self.update(|s| s.snapshot.badvers += 1);
            16
        } else {
            return None;
        };
        self.update(|s| s.snapshot.responses += 1);
        Some(TunDnsReply::untracked(
            question.response(code, &[], false),
            scope,
        ))
    }

    fn publish(
        &self,
        client: IpAddr,
        question: &Question,
        answer: &FrontendDnsAnswer,
        expires: Instant,
    ) -> bool {
        let client = client.to_canonical();
        // The authority lock serializes association publication with view changes.
        self.authority
            .with_establishment_admission(None, Some(answer.resolver_scope), || {
                self.record_association(client, question, answer, expires)
            })
            .unwrap_or(false)
    }

    fn record_association(
        &self,
        client: IpAddr,
        question: &Question,
        answer: &FrontendDnsAnswer,
        expires: Instant,
    ) -> bool {
        let client = client.to_canonical();
        self.update(|s| {
            let now = Instant::now();
            Self::reap(s, answer.resolver_scope, now);
            let addresses: Vec<IpAddr> = answer
                .addresses
                .iter()
                .map(IpAddr::to_canonical)
                .collect();
            if expires <= now {
                s.snapshot.zero_ttl += 1;
                // A zero-TTL conflicting answer must not inherit an older name.
                let guards: Vec<_> = addresses
                    .into_iter()
                    .filter_map(|address| {
                        let retained = s
                            .entries
                            .iter()
                            .filter(|((c, a, _), _)| *c == client && *a == address)
                            .map(|(_, v)| v.expires)
                            .max();
                        retained.map(|expiry| {
                            (
                                (client, address, question.name.to_ascii_lowercase()),
                                expiry,
                            )
                        })
                    })
                    .collect();
                let added = guards
                    .iter()
                    .filter(|(key, _)| !s.entries.contains_key(key))
                    .count();
                if s.entries.len() + added > self.config.association_capacity {
                    s.snapshot.capacity_drops += 1;
                    return false;
                }
                for (key, retained) in guards {
                    s.entries.insert(
                        key,
                        Association {
                            expires: retained,
                            cnames: Vec::new(),
                            scope: answer.resolver_scope,
                            source: "zero-TTL ambiguity guard".into(),
                            usable: false,
                            server: answer.server,
                        },
                    );
                }
                s.snapshot.associations = s.entries.len();
                return true;
            }
            let keys: Vec<_> = addresses
                .iter()
                .map(|ip| (client, *ip, question.name.to_ascii_lowercase()))
                .collect();
            let added = keys
                .iter()
                .filter(|key| !s.entries.contains_key(*key))
                .count();
            if s.entries.len() + added > self.config.association_capacity {
                s.snapshot.capacity_drops += 1;
                return false;
            }
            for key in keys {
                s.entries.insert(
                    key,
                    Association {
                        expires,
                        cnames: answer
                            .cnames
                            .iter()
                            .map(|c| (c.owner.clone(), c.target.clone()))
                            .collect(),
                        scope: answer.resolver_scope,
                        source: format!("{:?}", answer.source),
                        usable: true,
                        server: answer.server,
                    },
                );
            }
            s.snapshot.associations = s.entries.len();
            true
        })
    }

    fn reserve_keys(
        &self,
        client: IpAddr,
        question: &Question,
        answer: &FrontendDnsAnswer,
    ) -> Option<BTreeSet<AssociationKey>> {
        let client = client.to_canonical();
        let scope = answer.resolver_scope;
        let keys = answer
            .addresses
            .iter()
            .map(|address| (client, address.to_canonical(), question.name.to_ascii_lowercase()))
            .collect::<BTreeSet<_>>();
        self.authority
            .with_establishment_admission(None, Some(scope), || {
                self.update(|state| {
                    Self::reap(state, scope, Instant::now());
                    state.reserved.retain(|(current, _), _| *current == scope);
                    let held = state
                        .reserved
                        .keys()
                        .filter(|(_, key)| !state.entries.contains_key(key))
                        .count();
                    let added = keys
                        .iter()
                        .filter(|key| {
                            !state.entries.contains_key(*key)
                                && !state.reserved.contains_key(&(scope, (*key).clone()))
                        })
                        .count();
                    if state.entries.len() + held + added > self.config.association_capacity {
                        state.snapshot.capacity_drops += 1;
                        return None;
                    }
                    for key in &keys {
                        *state.reserved.entry((scope, key.clone())).or_default() += 1;
                    }
                    Some(keys)
                })
            })
            .ok()
            .flatten()
    }

    fn record_delivered(&self, association: &PendingAssociation) {
        let stored = self.record_association(
            association.client,
            &association.question,
            &association.answer,
            association.expires,
        );
        debug_assert!(stored, "delivered association keys remain reserved");
    }

    /// Each caller is bounded by the owner and this independent shared quota.
    #[cfg(all(test, feature = "tun-tcp"))]
    pub async fn query(
        &self,
        client: IpAddr,
        bytes: &[u8],
        udp_limit: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<TunDnsReply> {
        let network = if udp_limit.is_some() { Network::Udp } else { Network::Tcp };
        let ingress = self.ingress(Some(SocketAddr::new(client.to_canonical(), 0)), None, network);
        self.query_from(ingress, bytes, udp_limit, cancel).await
    }

    fn ingress(
        &self,
        source: Option<SocketAddr>,
        target_port: Option<u16>,
        network: Network,
    ) -> DnsIngress {
        DnsIngress {
            source,
            target_port,
            network,
            inbound: self.inbound.clone(),
            client_subnet: None,
            dnssec_requested: false,
            record: None,
            source_rewritten: false,
            process_owner: Arc::new(std::sync::OnceLock::new()),
            inbound_user: None,
            inbound_route_id: None,
            sniff_protocol: None,
            capture_domain: self.capture_domain.clone(),
        }
    }

    pub async fn answer_stream_message(
        &self,
        source: Option<SocketAddr>,
        local_port: u16,
        network: Network,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Option<TunDnsReply> {
        self.answer_stream_message_with_rewrite(source, local_port, network, bytes, cancel, false)
            .await
    }

    pub async fn answer_stream_message_with_rewrite(
        &self,
        source: Option<SocketAddr>,
        local_port: u16,
        network: Network,
        bytes: &[u8],
        cancel: &CancellationToken,
        source_rewritten: bool,
    ) -> Option<TunDnsReply> {
        self.answer_stream_message_with_context(
            DnsHijackContext {
                source,
                target_port: Some(local_port),
                source_rewritten,
                sniff_protocol: Some(weneed_routing_core::SniffProtocol::Dns),
                ..DnsHijackContext::default()
            },
            network,
            bytes,
            cancel,
        )
        .await
    }

    pub async fn answer_stream_message_with_context(
        &self,
        ctx: DnsHijackContext,
        network: Network,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Option<TunDnsReply> {
        let mut ingress = self.ingress(ctx.source, ctx.target_port, network);
        ingress.source_rewritten = ctx.source_rewritten;
        ingress.inbound_user = ctx.inbound_user;
        ingress.inbound_route_id = ctx.inbound_route_id;
        ingress.sniff_protocol = ctx.sniff_protocol;
        if ctx.capture_domain.is_some() {
            ingress.capture_domain = ctx.capture_domain;
        }
        self.query_from(ingress, bytes, None, cancel).await
    }

    pub fn publish_response<T>(&self, scope: ResolverScope, operation: impl FnOnce() -> T) -> Option<T> {
        if let Ok(result) = self
            .authority
            .with_establishment_admission(None, Some(scope), operation)
        {
            Some(result)
        } else {
            self.stale_drop();
            None
        }
    }

    /// Writes `bytes` to `stream` while holding resolver-scope admission and flushes `stream`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the resolver scope becomes stale, `stream` returns `WriteZero`,
    /// or the underlying write/flush fails.
    pub async fn write_response<T: AsyncWrite + Unpin>(
        &self,
        stream: &mut T,
        scope: ResolverScope,
        bytes: &[u8],
    ) -> io::Result<()> {
        let mut offset = 0;
        std::future::poll_fn(|cx| {
            let Some(remaining) = bytes.get(offset..) else {
                return Poll::Ready(Err(io::Error::other("DNS write offset out of bounds")));
            };
            match self.publish_response(scope, || {
                std::pin::Pin::new(&mut *stream).poll_write(cx, remaining)
            }) {
                None => Poll::Ready(Err(io::Error::other("DNS resolver scope changed"))),
                Some(Poll::Ready(Ok(0))) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Some(Poll::Ready(Ok(count))) => {
                    offset = offset.saturating_add(count);
                    if offset >= bytes.len() {
                        Poll::Ready(Ok(()))
                    } else {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
                Some(result) => result.map(|result| result.map(|_| ())),
            }
        }).await?;
        stream.flush().await
    }

    fn respond_policy_rcode(
        &self,
        question: &Question,
        code: u8,
        scope: ResolverScope,
        cancel: &CancellationToken,
    ) -> Option<TunDnsReply> {
        if cancel.is_cancelled() || self.authority.publish_resolution(scope, ()).is_err() {
            return None;
        }
        self.update(|state| {
            state.snapshot.policy += 1;
            match code {
                0 => state.snapshot.nodata += 1,
                3 => state.snapshot.nxdomain += 1,
                5 => state.snapshot.refused += 1,
                2 => state.snapshot.failed += 1,
                _ => {}
            }
            state.snapshot.responses += 1;
        });
        Some(TunDnsReply::untracked(question.response(code, &[], false), scope))
    }

    fn respond_policy_predefined(
        &self,
        ctx: &ReplyContext<'_>,
        answer: &NativeDnsPredefined,
        policy: NativeDnsQueryPolicy,
        cancel: &CancellationToken,
    ) -> Option<TunDnsReply> {
        if cancel.is_cancelled() || self.authority.publish_resolution(ctx.scope, ()).is_err() {
            return None;
        }
        let reply = ctx.question.predefined_response(
            answer,
            policy,
            ctx.output_limit,
            ctx.udp_limit.is_some(),
        );
        self.update(|state| {
            state.snapshot.policy += 1;
            state.snapshot.responses += 1;
            state.snapshot.truncated += u64::from(reply.truncated);
        });
        Some(TunDnsReply::untracked(reply.bytes, ctx.scope))
    }

    fn handle_lookup_error(
        &self,
        question: &Question,
        scope: ResolverScope,
        error: LookupFailure,
    ) -> Option<TunDnsReply> {
        match error {
            LookupFailure::PolicyDiscarded => {
                self.update(|s| s.snapshot.policy += 1);
                None
            }
            LookupFailure::Cancelled => {
                self.update(|s| s.snapshot.cancelled += 1);
                None
            }
            LookupFailure::NetworkScope => {
                // Reserved for a stale candidate/resolver view. A missing path
                // in this current view is a Network failure and gets SERVFAIL.
                self.stale_drop();
                None
            }
            error => {
                self.update(|s| {
                    s.snapshot.failed += 1;
                    s.snapshot.responses += 1;
                    s.snapshot.timed_out +=
                        u64::from(matches!(error, LookupFailure::DeadlineExceeded));
                });
                Some(TunDnsReply::untracked(question.response(2, &[], false), scope))
            }
        }
    }

    fn finish_record_reply(
        &self,
        ctx: &ReplyContext<'_>,
        answer: &FrontendDnsAnswer,
        records: &RecordResponse,
        now: Instant,
        stale: bool,
    ) -> TunDnsReply {
        let mut reply = ctx.question.upstream_response(
            records,
            answer,
            ctx.output_limit,
            ctx.udp_limit.is_some(),
            stale,
        );
        let cache_fresh = answer
            .valid_until
            .map_or(answer.source != FrontendDnsSource::Cache, |expiry| expiry > now);
        if !reply.truncated
            && !reply.hints_changed
            && !reply.zero_ttl
            && cache_fresh
            && (ctx.question.header_flags.ad || ctx.question.do_bit)
            && reply
                .bytes
                .get(3)
                .is_some_and(|flags| u16::from(flags & 15) == records.rcode)
            && records.has_authenticated_data()
            && let Some(flags) = reply.bytes.get_mut(3)
        {
            *flags |= 0x20;
        }
        let reply_rcode = reply.bytes.get(3).map(|flags| flags & 15);
        let association = if !stale
            && !reply.truncated
            && !reply.zero_ttl
            && !records.predefined
            && records.rcode == 0
            && reply_rcode == Some(0)
        {
            let expires = answer.valid_until.unwrap_or_else(Instant::now);
            if let Ok(association) =
                self.prepare_association(ctx.client, ctx.question, answer, expires)
            {
                association
            } else {
                self.update(|state| state.snapshot.failed += 1);
                reply.bytes = ctx.question.response(2, &[], false);
                None
            }
        } else {
            None
        };
        self.update(|state| {
            state.snapshot.responses += 1;
            state.snapshot.truncated += u64::from(reply.truncated);
        });
        TunDnsReply {
            bytes: reply.bytes,
            scope: ctx.scope,
            association,
        }
    }

    fn finish_address_reply(
        &self,
        ctx: &ReplyContext<'_>,
        answer: FrontendDnsAnswer,
        stale: bool,
    ) -> Option<TunDnsReply> {
        // Static hosts have no backend expiration; expose a documented 60s lease.
        let (ttl, answer) = if ctx.question.edns.client_subnet.is_some() {
            (0, FrontendDnsAnswer { rewrite_ttl: Some(0), ..answer })
        } else if stale {
            (1, FrontendDnsAnswer { rewrite_ttl: Some(1), ..answer })
        } else {
            (answer.valid_until.map_or(60, remaining), answer)
        };
        let expires = Instant::now() + Duration::from_secs(u64::from(ttl));
        let Some(records) = answer_records(ctx.question, &answer, ttl) else {
            self.update(|s| {
                s.snapshot.failed += 1;
                s.snapshot.responses += 1;
            });
            return Some(TunDnsReply::untracked(
                ctx.question.response(2, &[], false),
                ctx.scope,
            ));
        };
        let mut response = ctx.question.response(answer.rcode, &records, false);
        let limit = ctx
            .udp_limit
            .map(|mtu_limit| mtu_limit.min(ctx.question.udp_capacity).min(MAX_MESSAGE));
        let truncated = limit.is_some_and(|limit| response.len() > limit);
        let mut association = None;
        if truncated {
            response = ctx.question.response(answer.rcode, &[], true);
            self.update(|s| s.snapshot.truncated += 1);
        } else if !stale && answer.rcode == 0 && ttl != 0 {
            if let Ok(prepared) =
                self.prepare_association(ctx.client, ctx.question, &answer, expires)
            {
                association = prepared;
            } else {
                response = ctx.question.response(2, &[], false);
                self.update(|s| s.snapshot.failed += 1);
            }
        }
        if self.authority.publish_resolution(ctx.scope, ()).is_err() {
            self.stale_drop();
            return None;
        }
        self.update(|s| s.snapshot.responses += 1);
        Some(TunDnsReply {
            bytes: response,
            scope: ctx.scope,
            association,
        })
    }

    fn resolve_query_kind(
        &self,
        question: &Question,
        native: bool,
        scope: ResolverScope,
    ) -> Result<ResolveQuery, Box<TunDnsReply>> {
        if !native && question.edns.forwarded.is_some() {
            self.update(|state| {
                state.snapshot.responses += 1;
                state.snapshot.refused += 1;
            });
            return Err(Box::new(TunDnsReply::untracked(
                question.response(4, &[], false),
                scope,
            )));
        }
        match (question.class, question.kind) {
            (1, 1) => Ok(ResolveQuery::IPV4),
            (1, 28) => Ok(ResolveQuery::IPV6),
            _ if native => Ok(ResolveQuery::BOTH),
            _ => {
                self.update(|state| {
                    state.snapshot.responses += 1;
                    state.snapshot.refused += 1;
                });
                Err(Box::new(TunDnsReply::untracked(
                    question.response(5, &[], false),
                    scope,
                )))
            }
        }
    }

    async fn query_from(
        &self,
        mut ingress: DnsIngress,
        bytes: &[u8],
        udp_limit: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<TunDnsReply> {
        let client = ingress.source.map(|source| source.ip().to_canonical());
        let scope = self.authority.resolver_scope();
        let _guard = self.admit_request()?;
        let mut question = match self.parse_query(bytes, scope) {
            Ok(question) => question,
            Err(reply) => return reply.map(|reply| *reply),
        };
        question.response_capacity = u16::try_from(
            udp_limit.unwrap_or(self.wire_capacity).clamp(512, self.wire_capacity),
        ).ok()?;
        if let Some(reply) = self.protocol_rejection(&question, scope) {
            return Some(reply);
        }
        let domain = DomainName::new(if question.name.is_empty() {
            ".".to_owned()
        } else {
            question.name.clone()
        }).ok()?;
        let output_limit = udp_limit.map_or(self.wire_capacity, |limit| {
            limit.min(question.udp_capacity).min(self.wire_capacity)
        });
        let reply_ctx = ReplyContext {
            client,
            question: &question,
            scope,
            udp_limit,
            output_limit,
        };
        ingress.client_subnet = question.edns.client_subnet;
        ingress.dnssec_requested = question.do_bit;
        let deadline = Instant::now().checked_add(self.config.request_timeout)?;
        let policy = self.resolver
            .frontend_policy_before(&domain, &ingress, question.kind, deadline, cancel)
            .await;
        if self.authority.publish_resolution(scope, ()).is_err() {
            self.stale_drop();
            return None;
        }
        let policy = match policy {
            Ok(selection) => selection,
            Err(error) => return self.handle_lookup_error(&question, scope, error),
        };
        let (native, selected) = match policy {
            None => (false, None),
            Some(FrontendDnsPolicy::Resolver(path)) => (true, Some(path)),
            Some(FrontendDnsPolicy::EvaluateRules) => (true, None),
            Some(FrontendDnsPolicy::Drop) => {
                if !cancel.is_cancelled() && self.authority.publish_resolution(scope, ()).is_ok() {
                    self.update(|state| state.snapshot.policy += 1);
                }
                return None;
            }
            Some(FrontendDnsPolicy::Rcode(code)) => {
                return self.respond_policy_rcode(&question, code, scope, cancel);
            }
            Some(FrontendDnsPolicy::Predefined(answer, policy)) => {
                return self.respond_policy_predefined(&reply_ctx, answer, policy, cancel);
            }
        };
        let query = match self.resolve_query_kind(&question, native, scope) {
            Ok(query) => query,
            Err(reply) => return Some(*reply),
        };
        if native {
            ingress.record = Some(question.record_question());
        }
        let answer = self
            .resolver
            .lookup_frontend_external_with_context(&domain, query, deadline, cancel, scope, ingress, selected)
            .await;
        if cancel.is_cancelled() {
            self.update(|s| s.snapshot.cancelled += 1);
            return None;
        }
        if self.authority.publish_resolution(scope, ()).is_err() {
            self.stale_drop();
            return None;
        }
        let answer = match answer {
            Ok(answer) => answer,
            Err(error) => return self.handle_lookup_error(&question, scope, error),
        };
        self.record_answer_source(&answer);
        let now = Instant::now();
        let stale = answer.source == FrontendDnsSource::Cache
            && answer.valid_until.is_some_and(|expiry| expiry <= now);
        if let Some(records) = answer.records.as_ref() {
            return Some(self.finish_record_reply(&reply_ctx, &answer, records, now, stale));
        }
        self.finish_address_reply(&reply_ctx, answer, stale)
    }

    fn prepare_association(
        &self,
        client: Option<IpAddr>,
        question: &Question,
        answer: &FrontendDnsAnswer,
        expires: Instant,
    ) -> Result<Option<PendingAssociation>, ()> {
        if question.edns.non_simple {
            return Ok(None);
        }
        if self
            .resolver
            .fake_ip_registry()
            .is_some_and(|reg| answer.addresses.iter().any(|ip| reg.contains_fake_ip(*ip)))
        {
            return Ok(None);
        }
        let Some(client) = client else { return Ok(None) };
        match self.publication {
            AssociationPublication::Immediate => {
                self.publish(client, question, answer, expires).then_some(None).ok_or(())
            }
            AssociationPublication::OnDelivery if !answer.addresses.is_empty() => {
                let keys = self.reserve_keys(client, question, answer).ok_or(())?;
                Ok(Some(PendingAssociation {
                    state: Arc::clone(&self.state),
                    keys,
                    client,
                    question: question.clone(),
                    answer: answer.clone(),
                    expires,
                }))
            }
            _ => Ok(None),
        }
    }

    /// Serves length-prefixed DNS-over-TCP queries on `stream` for `source`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if connection capacity is exceeded, idle/request timeouts expire,
    /// client certificate admission fails, framing is invalid, or stream I/O fails.
    pub async fn serve_tcp<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        source: SocketAddr,
        target_port: Option<u16>,
        stream: &mut T,
        cancel: &CancellationToken,
        certificate: Option<&crate::tls_client_auth::ClientCertificateAdmission>,
    ) -> io::Result<()> {
        self.serve_tcp_with_source(Some(source), target_port, stream, cancel, certificate)
            .await
    }

    /// Serves length-prefixed DNS-over-TCP queries on `stream` with an optional client `source`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if connection capacity is exceeded, timeouts expire, client
    /// certificate admission fails, framing is invalid, or stream I/O fails.
    pub async fn serve_tcp_with_source<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        source: Option<SocketAddr>,
        target_port: Option<u16>,
        stream: &mut T,
        cancel: &CancellationToken,
        certificate: Option<&crate::tls_client_auth::ClientCertificateAdmission>,
    ) -> io::Result<()> {
        self.serve_tcp_with_source_and_rewrite(
            source,
            target_port,
            stream,
            cancel,
            certificate,
            false,
        )
        .await
    }

    /// Serves length-prefixed DNS-over-TCP queries on `stream` with source-rewrite metadata.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if connection capacity is exceeded, timeouts expire, client
    /// certificate admission fails, framing is invalid, or stream I/O fails.
    pub async fn serve_tcp_with_source_and_rewrite<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        source: Option<SocketAddr>,
        target_port: Option<u16>,
        stream: &mut T,
        cancel: &CancellationToken,
        certificate: Option<&crate::tls_client_auth::ClientCertificateAdmission>,
        source_rewritten: bool,
    ) -> io::Result<()> {
        self.serve_tcp_with_context(
            DnsHijackContext {
                source,
                target_port,
                source_rewritten,
                sniff_protocol: Some(weneed_routing_core::SniffProtocol::Dns),
                ..DnsHijackContext::default()
            },
            stream,
            cancel,
            certificate,
        )
        .await
    }

    /// Serves length-prefixed DNS-over-TCP queries on `stream` using hijack context `ctx`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if connection capacity is exceeded, timeouts expire, client
    /// certificate admission fails, framing is invalid, or stream I/O fails.
    pub async fn serve_tcp_with_context<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        ctx: DnsHijackContext,
        stream: &mut T,
        cancel: &CancellationToken,
        certificate: Option<&crate::tls_client_auth::ClientCertificateAdmission>,
    ) -> io::Result<()> {
        self.serve_tcp_with_destination_and_context(None, ctx, stream, cancel, certificate)
            .await
    }

    async fn respond_if_tcp_loop<T: AsyncWrite + Unpin>(
        &self,
        peer_source: Option<SocketAddr>,
        target_dst: SocketAddr,
        bytes: &[u8],
        stream: &mut T,
    ) -> io::Result<bool> {
        let Some(peer_src) = peer_source else {
            return Ok(false);
        };
        let Some(qname) = crate::config_driven_dns::loop_guard::extract_dns_wire_qname(bytes)
        else {
            return Ok(false);
        };
        if !crate::config_driven_dns::loop_guard::any_active_inbound_loop(
            &qname, false, peer_src, target_dst,
        ) {
            return Ok(false);
        }
        let Some(servfail) = crate::config_driven_dns::loop_guard::build_dns_servfail_reply(bytes)
        else {
            return Ok(false);
        };
        self.update(|s| {
            s.snapshot.failed += 1;
            s.snapshot.responses += 1;
        });
        let frame = build_tcp_frame(&servfail)?;
        stream.write_all(&frame).await?;
        stream.flush().await?;
        Ok(true)
    }

    /// Serves length-prefixed DNS-over-TCP queries on `stream` with explicit destination and
    /// hijack context `ctx`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if connection capacity is exceeded, timeouts expire, client
    /// certificate admission fails, framing or response length is invalid, or stream I/O fails.
    pub async fn serve_tcp_with_destination_and_context<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        destination: Option<SocketAddr>,
        ctx: DnsHijackContext,
        stream: &mut T,
        cancel: &CancellationToken,
        certificate: Option<&crate::tls_client_auth::ClientCertificateAdmission>,
    ) -> io::Result<()> {
        let admitted = self.update(|s| {
            if s.snapshot.active_tcp_connections == self.config.max_tcp_connections {
                s.snapshot.capacity_drops += 1;
                return false;
            }
            s.snapshot.active_tcp_connections += 1;
            s.snapshot.tcp_connections += 1;
            true
        });
        if !admitted {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "DNS connection capacity",
            ));
        }
        let _connection = ConnectionGuard(self.clone());
        let peer_source = ctx.source;
        let target_dst = destination.unwrap_or_else(|| {
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                ctx.target_port.unwrap_or(53),
            )
        });
        let mut ingress = self.ingress(ctx.source, ctx.target_port, Network::Tcp);
        ingress.source_rewritten = ctx.source_rewritten;
        ingress.inbound_user = ctx.inbound_user;
        ingress.inbound_route_id = ctx.inbound_route_id;
        ingress.sniff_protocol = ctx.sniff_protocol;
        if ctx.capture_domain.is_some() {
            ingress.capture_domain = ctx.capture_domain;
        }
        loop {
            let mut prefix = [0; 2];
            let read = async {
                let [first, second] = &mut prefix;
                let n = stream.read(std::slice::from_mut(first)).await?;
                if n == 0 {
                    return Ok(false);
                }
                stream.read_exact(std::slice::from_mut(second)).await?;
                Ok::<_, io::Error>(true)
            };
            let has_message = tokio::select! {biased;()=cancel.cancelled()=>return Ok(()),r=tokio::time::timeout(self.config.tcp_idle_timeout,read)=>r.map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"DNS idle"))??};
            if !has_message {
                return Ok(());
            }
            let length = usize::from(u16::from_be_bytes(prefix));
            if !(12..=self.wire_capacity).contains(&length) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS TCP length"));
            }
            let mut bytes = vec![0; length];
            let work = async {
                stream.read_exact(&mut bytes).await?;
                if certificate.is_some_and(|certificate| !certificate.allows_request()) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                if self
                    .respond_if_tcp_loop(peer_source, target_dst, &bytes, stream)
                    .await?
                {
                    return Ok(());
                }
                if let Some(reply) = self.query_from(ingress.clone(), &bytes, None, cancel).await
                {
                    let frame = build_tcp_frame(&reply.bytes)?;
                    self.write_response(stream, reply.scope, &frame).await?;
                    if let Some(association) = reply.association.as_ref()
                        && self
                            .authority
                            .with_establishment_admission(None, Some(reply.scope), || {
                                self.record_delivered(association);
                            })
                            .is_err()
                    {
                        self.stale_drop();
                    }
                }
                Ok::<_, io::Error>(())
            };
            tokio::select! {biased;()=cancel.cancelled()=>return Ok(()),r=tokio::time::timeout(self.config.request_timeout,work)=>r.map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"DNS request"))??}
        }
    }

    pub async fn answer_socket(
        &self,
        source: SocketAddr,
        local_port: u16,
        bytes: &[u8],
        socket: &tokio::net::UdpSocket,
        cancel: &CancellationToken,
    ) {
        self.answer_socket_with_context(
            DnsHijackContext {
                source: Some(source),
                target_port: Some(local_port),
                sniff_protocol: Some(weneed_routing_core::SniffProtocol::Dns),
                ..DnsHijackContext::default()
            },
            source,
            bytes,
            socket,
            cancel,
        )
        .await;
    }

    pub async fn answer_socket_with_context(
        &self,
        ctx: DnsHijackContext,
        source: SocketAddr,
        bytes: &[u8],
        socket: &tokio::net::UdpSocket,
        cancel: &CancellationToken,
    ) {
        let mut ingress = self.ingress(ctx.source.or(Some(source)), ctx.target_port, Network::Udp);
        ingress.source_rewritten = ctx.source_rewritten;
        ingress.inbound_user = ctx.inbound_user;
        ingress.inbound_route_id = ctx.inbound_route_id;
        ingress.sniff_protocol = ctx.sniff_protocol;
        if ctx.capture_domain.is_some() {
            ingress.capture_domain = ctx.capture_domain;
        }
        let Some(reply) = self.query_from(ingress, bytes, Some(MAX_MESSAGE), cancel).await else {
            return;
        };
        let send = std::future::poll_fn(|cx| {
            match self.authority.with_establishment_admission(None, Some(reply.scope), || {
                socket.poll_send_to(cx, &reply.bytes, source)
            }) {
                Ok(result) => result.map(Ok),
                Err(error) => Poll::Ready(Err(error)),
            }
        });
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            result = send => if result.is_err() { self.stale_drop(); },
        }
    }

    pub async fn query_datagram(
        &self,
        source: SocketAddr,
        local_port: u16,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Option<Vec<u8>> {
        self.query_datagram_with_source(Some(source), local_port, bytes, cancel)
            .await
    }

    pub async fn query_datagram_with_source(
        &self,
        source: Option<SocketAddr>,
        local_port: u16,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Option<Vec<u8>> {
        self.query_datagram_with_source_and_rewrite(source, local_port, bytes, cancel, false)
            .await
    }

    pub async fn query_datagram_with_source_and_rewrite(
        &self,
        source: Option<SocketAddr>,
        local_port: u16,
        bytes: &[u8],
        cancel: &CancellationToken,
        source_rewritten: bool,
    ) -> Option<Vec<u8>> {
        self.query_datagram_with_context(
            DnsHijackContext {
                source,
                target_port: Some(local_port),
                source_rewritten,
                sniff_protocol: Some(weneed_routing_core::SniffProtocol::Dns),
                ..DnsHijackContext::default()
            },
            bytes,
            cancel,
        )
        .await
    }

    pub async fn query_datagram_with_context(
        &self,
        ctx: DnsHijackContext,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Option<Vec<u8>> {
        self.query_datagram_with_destination_and_context(None, ctx, bytes, cancel)
            .await
    }

    pub async fn query_datagram_with_destination_and_context(
        &self,
        destination: Option<SocketAddr>,
        ctx: DnsHijackContext,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Option<Vec<u8>> {
        if let Some(peer_src) = ctx.source
            && let Some(qname) = crate::config_driven_dns::loop_guard::extract_dns_wire_qname(bytes)
        {
            let target_dst = destination.unwrap_or_else(|| {
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    ctx.target_port.unwrap_or(53),
                )
            });
            if crate::config_driven_dns::loop_guard::any_active_inbound_loop(
                &qname, true, peer_src, target_dst,
            ) {
                self.update(|s| {
                    s.snapshot.failed += 1;
                    s.snapshot.responses += 1;
                });
                return crate::config_driven_dns::loop_guard::build_dns_servfail_reply(bytes);
            }
        }
        let mut ingress = self.ingress(ctx.source, ctx.target_port, Network::Udp);
        ingress.source_rewritten = ctx.source_rewritten;
        ingress.inbound_user = ctx.inbound_user;
        ingress.inbound_route_id = ctx.inbound_route_id;
        ingress.sniff_protocol = ctx.sniff_protocol;
        if ctx.capture_domain.is_some() {
            ingress.capture_domain = ctx.capture_domain;
        }
        let reply = self.query_from(ingress, bytes, Some(MAX_MESSAGE), cancel).await?;
        if self
            .authority
            .with_establishment_admission(None, Some(reply.scope), || {
                if let Some(association) = reply.association.as_ref() {
                    self.record_delivered(association);
                }
            })
            .is_err()
        {
            self.stale_drop();
            return None;
        }
        Some(reply.bytes)
    }

    #[cfg(feature = "tun-tcp")]
    pub async fn answer_udp(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        bytes: &[u8],
        outgoing: &weneed_tun_tcp::TunUdpSender,
        cancel: &CancellationToken,
    ) {
        self.answer_udp_with_context(
            DnsHijackContext {
                source: Some(source),
                target_port: Some(destination.port()),
                sniff_protocol: Some(weneed_routing_core::SniffProtocol::Dns),
                ..DnsHijackContext::default()
            },
            source,
            destination,
            bytes,
            outgoing,
            cancel,
        )
        .await;
    }

    #[cfg(feature = "tun-tcp")]
    pub async fn answer_udp_with_context(
        &self,
        ctx: DnsHijackContext,
        source: SocketAddr,
        destination: SocketAddr,
        bytes: &[u8],
        outgoing: &weneed_tun_tcp::TunUdpSender,
        cancel: &CancellationToken,
    ) {
        if let Some(qname) = crate::config_driven_dns::loop_guard::extract_dns_wire_qname(bytes)
            && crate::config_driven_dns::loop_guard::any_active_inbound_loop(
                &qname,
                true,
                source,
                destination,
            )
            && let Some(servfail) =
                crate::config_driven_dns::loop_guard::build_dns_servfail_reply(bytes)
        {
            self.update(|s| {
                s.snapshot.failed += 1;
                s.snapshot.responses += 1;
            });
            let _ = outgoing.try_send(weneed_tun_tcp::UdpDatagram {
                source: destination,
                destination: source,
                payload: servfail,
            });
            return;
        }
        let mut ingress = self.ingress(
            ctx.source.or(Some(source)),
            ctx.target_port.or(Some(destination.port())),
            Network::Udp,
        );
        ingress.source_rewritten = ctx.source_rewritten;
        ingress.inbound_user = ctx.inbound_user;
        ingress.inbound_route_id = ctx.inbound_route_id;
        ingress.sniff_protocol = ctx.sniff_protocol;
        if ctx.capture_domain.is_some() {
            ingress.capture_domain = ctx.capture_domain;
        }
        let Some(reply) = self
            .query_from(
                ingress,
                bytes,
                Some(outgoing.max_payload_for(source.is_ipv6())),
                cancel,
            )
            .await
        else {
            return;
        };
        let sent = self
            .authority
            .with_establishment_admission(None, Some(reply.scope), || {
                let sent = outgoing.try_send(weneed_tun_tcp::UdpDatagram {
                    source: destination,
                    destination: source,
                    payload: reply.bytes,
                });
                if sent.is_ok()
                    && let Some(association) = reply.association.as_ref()
                {
                    self.record_delivered(association);
                }
                sent
            });
        match sent {
            Err(_) => self.stale_drop(),
            Ok(Err(_)) => self.capacity_drop(),
            Ok(Ok(())) => {}
        }
    }
}
struct RequestGuard(TunDns);
impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.0.update(|s| s.snapshot.active_requests -= 1);
    }
}
struct ConnectionGuard(TunDns);
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.update(|s| s.snapshot.active_tcp_connections -= 1);
    }
}
fn remaining(expires: Instant) -> u32 {
    u32::try_from(expires.saturating_duration_since(Instant::now()).as_secs()).unwrap_or(u32::MAX)
}

fn build_tcp_frame(payload: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DNS response too large"))?;
    let mut frame = Vec::with_capacity(payload.len().saturating_add(2));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

struct ReplyContext<'a> {
    client: Option<IpAddr>,
    question: &'a Question,
    scope: ResolverScope,
    udp_limit: Option<usize>,
    output_limit: usize,
}

#[derive(Clone, Copy, Debug)]
struct QuestionHeaderFlags {
    rd: bool,
    cd: bool,
    ad: bool,
}

#[derive(Clone, Debug)]
struct Question {
    id: [u8; 2],
    name: String,
    wire_name: Box<[u8]>,
    kind: u16,
    class: u16,
    header_flags: QuestionHeaderFlags,
    opcode: u8,
    udp_capacity: usize,
    has_opt: bool,
    edns_version: u8,
    do_bit: bool,
    edns: EdnsQueryOptions,
    response_capacity: u16,
}

#[derive(Clone, Copy)]
struct ReplyTtlFlags {
    zero_ttl: bool,
    stale: bool,
}

struct ResourceOutput<'a> {
    limit: usize,
    udp: bool,
    expand_wildcards: bool,
    rewrite_ttl: Option<u32>,
    ip_strategy: NativeDnsIpStrategy,
    client_subnet: Option<ClientSubnet>,
    edns_options: &'a [EdnsOption],
    ttl_flags: ReplyTtlFlags,
}

struct ResourceReply {
    bytes: Vec<u8>,
    truncated: bool,
    hints_changed: bool,
    zero_ttl: bool,
}
fn word(bytes: &[u8], offset: usize) -> Result<u16, ()> {
    let end = offset.checked_add(2).ok_or(())?;
    Ok(u16::from_be_bytes(
        bytes
            .get(offset..end)
            .ok_or(())?
            .try_into()
            .map_err(|_| ())?,
    ))
}

fn unsupported_question_type(kind: u16) -> bool {
    matches!(kind, 249..=252) // TKEY, TSIG, IXFR, AXFR
}

// Distinguish valid but unsupported message shapes from damaged wire data.
// Ordinary single-question queries use Question::parse directly.
fn unsupported_message(bytes: &[u8]) -> Result<bool, ()> {
    inspect_message(bytes).map(|(unsupported, _)| unsupported)
}

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[must_use]
pub fn has_doq_keepalive(bytes: &[u8]) -> bool {
    inspect_message(bytes).is_ok_and(|(_, keepalive)| keepalive)
}

fn inspect_message(bytes: &[u8]) -> Result<(bool, bool), ()> {
    if bytes.len() > MAX_DNS_MESSAGE {
        return Err(());
    }
    let Some((&[_, _, flags, ..], _)) = bytes.split_first_chunk::<12>() else {
        return Err(());
    };
    if flags & 0x80 != 0 {
        return Err(());
    }
    let questions = usize::from(word(bytes, 4)?);
    let sections = [word(bytes, 6)?, word(bytes, 8)?, word(bytes, 10)?];
    let record_count: usize = sections.iter().copied().map(usize::from).sum();
    if questions > MAX_RECORDS || record_count > MAX_RECORDS {
        return Err(());
    }
    let mut offset = 12;
    let mut first_type = None;
    for index in 0..questions {
        read_name(bytes, &mut offset)?;
        let kind = word(bytes, offset)?;
        word(bytes, offset.checked_add(2).ok_or(())?)?; // QCLASS
        if index == 0 {
            first_type = Some(kind);
        }
        offset = offset.checked_add(4).ok_or(())?;
    }
    let mut has_opt = false;
    let mut keepalive = false;
    let mut has_transaction_record = false;
    for (section, count) in sections.into_iter().enumerate() {
        for _ in 0..count {
            let owner = offset;
            let name = read_name(bytes, &mut offset)?;
            let kind = word(bytes, offset)?;
            let length = usize::from(word(bytes, offset.checked_add(8).ok_or(())?)?);
            let data_start = offset.checked_add(10).ok_or(())?;
            let end = data_start.checked_add(length).ok_or(())?;
            let data = bytes.get(data_start..end).ok_or(())?;
            match kind {
                41 => {
                    if has_opt
                        || section != 2
                        || !name.is_empty()
                        || bytes.get(owner) != Some(&0)
                        || bytes.get(offset.saturating_add(4)) != Some(&0)
                    {
                        return Err(());
                    }
                    keepalive = EdnsQueryOptions::parse(data).map_err(|_| ())?.keepalive;
                    has_opt = true;
                }
                249 | 250 => has_transaction_record = true,
                24 if data.starts_with(&[0, 0]) => has_transaction_record = true, // SIG(0)
                _ => {}
            }
            offset = end;
        }
    }
    if offset != bytes.len() {
        return Err(());
    }
    let opcode = (flags >> 3) & 15;
    let unsupported = opcode != 0 || questions == 0 || (questions == 1
        && (has_transaction_record || first_type.is_some_and(unsupported_question_type)));
    Ok((unsupported, keepalive))
}

impl Question {
    fn parse(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.len() > MAX_DNS_MESSAGE {
            return Err(());
        }
        let Some((&[id0, id1, flags0, flags1, ..], _)) = bytes.split_first_chunk::<12>() else {
            return Err(());
        };
        if flags0 & 0x80 != 0
            || word(bytes, 4)? != 1
            || word(bytes, 6)? != 0
            || word(bytes, 8)? != 0
            || word(bytes, 10)? > 1
        {
            return Err(());
        }
        let mut offset = 12;
        let name = read_name(bytes, &mut offset)?;
        let mut wire_name = Vec::new();
        write_name(&mut wire_name, &name).ok_or(())?;
        let kind = word(bytes, offset)?;
        let class = word(bytes, offset.checked_add(2).ok_or(())?)?;
        offset = offset.checked_add(4).ok_or(())?;
        let mut udp_capacity = 512;
        let has_opt = word(bytes, 10)? == 1;
        let mut edns_version = 0;
        let mut do_bit = false;
        let mut edns = EdnsQueryOptions::default();
        if has_opt {
            if bytes.get(offset) != Some(&0) {
                return Err(());
            }
            offset = offset.checked_add(1).ok_or(())?;
            if word(bytes, offset)? != 41 {
                return Err(());
            }
            udp_capacity = usize::from(word(bytes, offset.checked_add(2).ok_or(())?)?).max(512);
            if bytes.get(offset.checked_add(4).ok_or(())?).copied().ok_or(())? != 0 {
                return Err(());
            }
            edns_version = *bytes.get(offset.checked_add(5).ok_or(())?).ok_or(())?;
            do_bit = bytes.get(offset.checked_add(6).ok_or(())?).copied().ok_or(())? & 0x80 != 0;
            let length = usize::from(word(bytes, offset.checked_add(8).ok_or(())?)?);
            offset = offset.checked_add(10).ok_or(())?;
            let end = offset.checked_add(length).ok_or(())?;
            let opt_data = bytes.get(offset..end).ok_or(())?;
            edns = EdnsQueryOptions::parse(opt_data).map_err(|_| ())?;
            offset = end;
        }
        if offset != bytes.len() {
            return Err(());
        }
        Ok(Self {
            id: [id0, id1],
            name,
            wire_name: wire_name.into_boxed_slice(),
            kind,
            class,
            header_flags: QuestionHeaderFlags {
                rd: flags0 & 1 != 0,
                cd: flags1 & 0x10 != 0,
                ad: flags1 & 0x20 != 0,
            },
            opcode: (flags0 >> 3) & 15,
            udp_capacity,
            has_opt,
            edns_version,
            do_bit,
            edns,
            response_capacity: u16::try_from(MAX_MESSAGE).map_err(|_| ())?,
        })
    }
    fn error_question(bytes: &[u8]) -> Option<Self> {
        let (&[_, _, flags, ..], _) = bytes.split_first_chunk::<12>()?;
        if flags & 0x80 != 0 || word(bytes, 4).ok()? != 1 {
            return None;
        }
        let mut offset = 12;
        read_name(bytes, &mut offset).ok()?;
        let end = offset.checked_add(4)?;
        let mut base = bytes.get(..end)?.to_vec();
        base.get_mut(10..12)?.fill(0);
        let mut question = Self::parse(&base).ok()?;
        if word(bytes, 10).ok()? > 0
            && bytes.get(end) == Some(&0)
            && word(bytes, end.checked_add(1)?).ok() == Some(41)
        {
            question.has_opt = true;
            question.response_capacity = 512;
            question.do_bit = bytes
                .get(end.checked_add(7)?)
                .is_some_and(|opt_flags| opt_flags & 0x80 != 0);
        }
        Some(question)
    }
    fn response(&self, rcode: u8, records: &[Vec<u8>], tc: bool) -> Vec<u8> {
        self.response_records(u16::from(rcode), records, tc)
    }

    fn minimal_servfail(&self) -> Vec<u8> {
        let mut out = self.prefix(2, false);
        let _ = self.append_opt(&mut out, 2, None, &[]);
        out
    }

    fn prefix(&self, rcode: u16, tc: bool) -> Vec<u8> {
        let [id0, id1] = self.id;
        let [_, low_rcode] = rcode.to_be_bytes();
        let header = [
            id0,
            id1,
            0x80 | (self.opcode << 3) | u8::from(self.header_flags.rd) | (u8::from(tc) << 1),
            0x80 | (u8::from(self.header_flags.cd) << 4) | (low_rcode & 0x0f),
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let mut out = Vec::with_capacity(12 + self.wire_name.len() + 4);
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.wire_name);
        out.extend_from_slice(&self.kind.to_be_bytes());
        out.extend_from_slice(&self.class.to_be_bytes());
        out
    }

    fn response_records(&self, rcode: u16, records: &[Vec<u8>], tc: bool) -> Vec<u8> {
        let mut out = self.prefix(rcode, tc);
        let Ok(count) = u16::try_from(records.len()) else {
            return self.minimal_servfail();
        };
        if let Some(ancount) = out.get_mut(6..8) {
            ancount.copy_from_slice(&count.to_be_bytes());
        }
        for record in records {
            out.extend_from_slice(record);
        }
        if !self.append_opt(&mut out, rcode, None, &[]) {
            return self.minimal_servfail();
        }
        out
    }

    fn append_opt(
        &self,
        out: &mut Vec<u8>,
        rcode: u16,
        client_subnet: Option<ClientSubnet>,
        options: &[EdnsOption],
    ) -> bool {
        if !self.has_opt {
            return true;
        }
        let Ok(ext_rcode) = u8::try_from(rcode >> 4) else {
            return false;
        };
        let len = usize::from(client_subnet.map_or(0, ClientSubnet::wire_len))
            .saturating_add(options.iter().map(EdnsOption::wire_len).sum::<usize>());
        let Ok(rdlength) = u16::try_from(len) else {
            return false;
        };
        let Some(arcount) = out.get_mut(10..12) else {
            return false;
        };
        let Ok(arcount_bytes): Result<[u8; 2], _> = (&*arcount).try_into() else {
            return false;
        };
        let Some(additional) = u16::from_be_bytes(arcount_bytes).checked_add(1) else {
            return false;
        };
        arcount.copy_from_slice(&additional.to_be_bytes());
        out.extend_from_slice(&[0, 0, 41]);
        out.extend_from_slice(&self.response_capacity.to_be_bytes());
        out.extend_from_slice(&[ext_rcode, 0, if self.do_bit { 0x80 } else { 0 }, 0]);
        out.extend_from_slice(&rdlength.to_be_bytes());
        if let Some(option) = client_subnet {
            option.append(out);
        }
        for option in options {
            option.append(out);
        }
        true
    }

    fn predefined_response(&self, answer: &NativeDnsPredefined, policy: NativeDnsQueryPolicy, limit: usize, udp: bool) -> ResourceReply {
        let output = ResourceOutput {
            limit, udp, expand_wildcards: true, rewrite_ttl: policy.rewrite_ttl, ip_strategy: policy.ip_strategy,
            client_subnet: None, edns_options: &[], ttl_flags: ReplyTtlFlags { zero_ttl: self.edns.client_subnet.is_some(), stale: false },
        };
        self.resource_response(answer.rcode, [&answer.answer, &answer.authority, &answer.additional], &output, |ttl| ttl)
    }

    fn record_question(&self) -> RecordQuestion {
        RecordQuestion {
            name: self.wire_name.clone(), kind: self.kind, class: self.class,
            recursion_desired: self.header_flags.rd, checking_disabled: self.header_flags.cd, authentic_data_requested: self.header_flags.ad,
            edns: true, dnssec_ok: self.do_bit,
            client_subnet: None,
            non_simple: self.edns.non_simple,
            edns_options: self.edns.forwarded.clone(),
        }
    }

    fn upstream_response(
        &self, records: &RecordResponse, answer: &FrontendDnsAnswer, limit: usize, udp: bool, stale: bool,
    ) -> ResourceReply {
        let now = Instant::now();
        let sections = records.sections.each_ref().map(Vec::as_slice);
        let (client_subnet, zero_ttl) = records.subnet_for_client(self.edns.client_subnet);
        let output = ResourceOutput {
            limit, udp, expand_wildcards: records.predefined, rewrite_ttl: answer.rewrite_ttl, ip_strategy: answer.ip_strategy,
            client_subnet, edns_options: &records.edns_options, ttl_flags: ReplyTtlFlags { zero_ttl, stale },
        };
        self.resource_response(records.rcode, sections, &output, |ttl| {
            if records.predefined { ttl } else { records.ttl(ttl, now) }
        })
    }

    fn truncated_or_servfail_reply(
        &self,
        rcode: u16,
        output: &ResourceOutput<'_>,
        hints_changed: bool,
    ) -> ResourceReply {
        if output.udp {
            let mut bytes = self.prefix(rcode, true);
            if self.append_opt(&mut bytes, rcode, output.client_subnet, output.edns_options) {
                return ResourceReply {
                    bytes,
                    truncated: true,
                    hints_changed,
                    zero_ttl: output.ttl_flags.zero_ttl,
                };
            }
        }
        ResourceReply {
            bytes: self.minimal_servfail(),
            truncated: false,
            hints_changed,
            zero_ttl: output.ttl_flags.zero_ttl,
        }
    }

    fn resource_response(
        &self,
        rcode: u16,
        sections: [&[NativeDnsRecord]; 3],
        output: &ResourceOutput<'_>,
        remaining_ttl: impl Fn(u32) -> u32,
    ) -> ResourceReply {
        let servfail = || ResourceReply {
            bytes: self.minimal_servfail(),
            truncated: false,
            hints_changed: false,
            zero_ttl: output.ttl_flags.zero_ttl,
        };
        if (rcode > 15 && !self.has_opt) || rcode > 0x0fff {
            return servfail();
        }
        let mut out = self.prefix(rcode, false);
        let question = &self.wire_name;
        let restrict_hints = matches!(
            output.ip_strategy,
            NativeDnsIpStrategy::Ipv4Only | NativeDnsIpStrategy::Ipv6Only
        );
        let signed = (output.rewrite_ttl.is_some() || restrict_hints).then(|| {
            crate::dns_ttl::SignedTtlLimits::new(sections, question, output.expand_wildcards)
        });
        let opt_len = if self.has_opt {
            11 + usize::from(output.client_subnet.map_or(0, ClientSubnet::wire_len))
                + output.edns_options.iter().map(EdnsOption::wire_len).sum::<usize>()
        } else {
            0
        };
        let room = output.limit.saturating_sub(opt_len);
        if out.len() > room {
            let bytes = if output.udp {
                self.response_records(rcode, &[], true)
            } else {
                self.minimal_servfail()
            };
            return ResourceReply { bytes, truncated: output.udp, hints_changed: false, zero_ttl: output.ttl_flags.zero_ttl };
        }
        let mut hints_changed = false;
        for (header, records) in [6, 8, 10].into_iter().zip(sections) {
            let mut written = 0_u16;
            for record in records {
                let owner = if output.expand_wildcards { record.owner_for(question) } else { record.owner.as_ref() };
                let rdata = if restrict_hints && matches!(record.kind, 64 | 65)
                    && !signed.as_ref().is_some_and(|limits| limits.covers(record, owner))
                {
                    let Some(data) = DnsSvcbRecord::parse(&record.rdata)
                        .and_then(|svc| svc.project(output.ip_strategy)) else {
                        hints_changed = true;
                        continue;
                    };
                    hints_changed |= matches!(&data, Cow::Owned(_));
                    data
                } else {
                    Cow::Borrowed(record.rdata.as_ref())
                };
                if out.len().saturating_add(owner.len()).saturating_add(10).saturating_add(rdata.len()) > room {
                    return self.truncated_or_servfail_reply(rcode, output, hints_changed);
                }
                let (Ok(rdlength), Some(next_written)) = (u16::try_from(rdata.len()), written.checked_add(1)) else {
                    return servfail();
                };
                out.extend_from_slice(owner);
                out.extend_from_slice(&record.kind.to_be_bytes());
                out.extend_from_slice(&record.class.to_be_bytes());
                let ttl = match (output.ttl_flags.zero_ttl, output.ttl_flags.stale, output.rewrite_ttl.zip(signed.as_ref())) {
                    (true, _, _) => 0,
                    (false, true, _) => 1,
                    (false, false, Some((rewrite, limits))) => limits.rewrite(rewrite, record, owner),
                    (false, false, None) => remaining_ttl(record.ttl),
                };
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&rdlength.to_be_bytes());
                out.extend_from_slice(&rdata);
                written = next_written;
            }
            if let Some(section_count) = out.get_mut(header..header + 2) {
                section_count.copy_from_slice(&written.to_be_bytes());
            }
        }
        if !self.append_opt(&mut out, rcode, output.client_subnet, output.edns_options) {
            return servfail();
        }
        ResourceReply { bytes: out, truncated: false, hints_changed, zero_ttl: output.ttl_flags.zero_ttl }
    }
}
fn read_name(bytes: &[u8], offset: &mut usize) -> Result<String, ()> {
    let mut cursor = *offset;
    let mut end = None;
    let mut labels = Vec::new();
    let mut expanded = 1usize;
    // Each jump must be to a prior suffix and reduce the readable prefix.
    let mut bound = bytes.len();
    while cursor < bound {
        let length = *bytes.get(cursor).ok_or(())?;
        if length & 0xc0 == 0xc0 {
            let pointer = usize::from(word(bytes, cursor)? & 0x3fff);
            if pointer < 12 || pointer >= cursor || cursor + 2 > bound {
                return Err(());
            }
            bound = cursor;
            end.get_or_insert(cursor + 2);
            cursor = pointer;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err(());
        }
        cursor += 1;
        if length == 0 {
            *offset = end.unwrap_or(cursor);
            return Ok(labels.join("."));
        }
        let label = bytes.get(cursor..cursor + usize::from(length)).ok_or(())?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'.' | b'\\'))
        {
            return Err(());
        }
        expanded += label.len() + 1;
        if expanded > 255 {
            return Err(());
        }
        labels.push(std::str::from_utf8(label).map_err(|_| ())?.to_owned());
        cursor += label.len();
    }
    Err(())
}
pub fn write_name(out: &mut Vec<u8>, name: &str) -> Option<()> {
    if name.is_empty() || name == "." {
        out.push(0);
        return Some(());
    }
    if name.len() > 253 {
        return None;
    }
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(u8::try_from(label.len()).ok()?);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Some(())
}
fn record(owner: &str, kind: u16, ttl: u32, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    write_name(&mut out, owner)?;
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
    out.extend_from_slice(data);
    Some(out)
}
fn answer_records(
    question: &Question,
    answer: &FrontendDnsAnswer,
    ttl: u32,
) -> Option<Vec<Vec<u8>>> {
    let mut records = Vec::new();
    let mut owner = question.name.as_str();
    let mut visited = BTreeSet::from([owner.to_ascii_lowercase()]);
    for cname in &answer.cnames {
        // Hosts aliases and upstream CNAMEs share one wire chain. Its terminal
        // address owner must remain distinct from every alias in that chain.
        if !cname.owner.eq_ignore_ascii_case(owner)
            || !visited.insert(cname.target.to_ascii_lowercase())
        {
            return None;
        }
        let mut data = Vec::new();
        write_name(&mut data, &cname.target)?;
        records.push(record(&cname.owner, 5, answer.rewrite_ttl.unwrap_or_else(|| ttl.min(cname.ttl)), &data)?);
        owner = &cname.target;
    }
    for address in &answer.addresses {
        match address {
            IpAddr::V4(ip) if question.kind == 1 => {
                records.push(record(owner, 1, answer.rewrite_ttl.unwrap_or(ttl), &ip.octets())?);
            }
            IpAddr::V6(ip) if question.kind == 28 => {
                records.push(record(owner, 28, answer.rewrite_ttl.unwrap_or(ttl), &ip.octets())?);
            }
            _ => {}
        }
    }
    if records.len() > MAX_RECORDS {
        return None;
    }
    let size: usize = records.iter().map(Vec::len).sum();
    if size + question.name.len() + 18 + usize::from(question.has_opt) * 11 > MAX_MESSAGE {
        return None;
    }
    Some(records)
}

#[cfg(all(test, feature = "tun-tcp"))]
#[path = "unit_tests/tun_dns_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "unit_tests/frontend_name_pointer_budget_tests.rs"]
mod frontend_name_pointer_budget_tests;
