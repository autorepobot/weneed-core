// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unambiguous same-view DNS reverse-mapping table (`dns.reverseMapping`).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use weneed_routing_core::{DomainName, InboundIdentity, InboundUser};

const DEFAULT_REVERSE_MAPPING_CAPACITY: usize = 16_384;

/// Canonical view-isolation key (`capture_domain`) for `dns.reverseMapping`, scoping
/// captured IP -> domain associations by network namespace / explicit capture domain,
/// inbound identity, and authenticated inbound user so unrelated views never cross-match.
///
/// When all three inputs are `None`, returns `"default"` for backward compatibility with
/// unscoped callers.
#[must_use]
pub fn derive_capture_domain(
    explicit_domain: Option<&str>,
    inbound: Option<&InboundIdentity>,
    user: Option<InboundUser<'_>>,
) -> Box<str> {
    let explicit = explicit_domain.map(str::trim).filter(|s| !s.is_empty());
    if explicit.is_none() && inbound.is_none() && user.is_none() {
        return Box::from("default");
    }
    let mut key = String::with_capacity(64);
    if let Some(domain) = explicit {
        let _ = write!(key, "dom={}:{}", domain.len(), domain);
    }
    if let Some(id) = inbound {
        if !key.is_empty() {
            key.push('|');
        }
        let tag = id.tag();
        let _ = write!(key, "in={:?}:{}:{}", id.protocol(), tag.len(), tag);
    }
    if let Some(u) = user {
        if !key.is_empty() {
            key.push('|');
        }
        match u {
            InboundUser::Username(name) => {
                let _ = write!(key, "u=raw:{}:{}", name.len(), name);
            }
            InboundUser::Vless { uuid, .. } => {
                let _ = write!(key, "u=vless:{uuid:02x?}");
            }
            InboundUser::Vmess { uuid, .. } => {
                let _ = write!(key, "u=vmess:{uuid:02x?}");
            }
            InboundUser::Tuic { uuid, .. } => {
                let _ = write!(key, "u=tuic:{uuid:02x?}");
            }
            InboundUser::AnyTls { account_id, name } => {
                let _ = write!(
                    key,
                    "u=anytls:{}:{}:{}:{}",
                    account_id.len(),
                    account_id,
                    name.len(),
                    name
                );
            }
            InboundUser::Hysteria2 { account_id, name } => {
                let _ = write!(
                    key,
                    "u=hy2:{}:{}:{}:{}",
                    account_id.len(),
                    account_id,
                    name.len(),
                    name
                );
            }
            InboundUser::Trojan { account_id, name } => {
                let _ = write!(
                    key,
                    "u=trojan:{}:{}:{}:{}",
                    account_id.len(),
                    account_id,
                    name.len(),
                    name
                );
            }
            InboundUser::Shadowsocks { account_id, name } => {
                let _ = write!(
                    key,
                    "u=ss:{}:{}:{}:{}",
                    account_id.len(),
                    account_id,
                    name.len(),
                    name
                );
            }
            InboundUser::Wireguard { account_id, name } => {
                let _ = write!(
                    key,
                    "u=wg:{}:{}:{}:{}",
                    account_id.len(),
                    account_id,
                    name.len(),
                    name
                );
            }
        }
    }
    key.into_boxed_str()
}

/// Isolation view identity matching the active client request and winning leaf resolver.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct ReverseMappingView {
    pub capture_domain: Box<str>,
    pub client_ip: Option<IpAddr>,
    pub resolver_scope: Option<crate::ResolverScope>,
    pub leaf_tag: Option<Box<str>>,
    pub leaf_digest: Option<[u8; 32]>,
    pub leaf_gen: u64,
}

#[derive(Clone, Debug)]
struct ReverseEntry {
    id: u64,
    ip: IpAddr,
    domain: Box<str>,
    expires_at: Instant,
    view: ReverseMappingView,
}

#[derive(Default)]
struct ReverseMappingInner {
    by_ip: HashMap<IpAddr, Vec<ReverseEntry>>,
    expiry: BinaryHeap<Reverse<(Instant, u64, IpAddr)>>,
    fifo: VecDeque<(IpAddr, u64)>,
    next_id: u64,
    total_entries: usize,
}

impl ReverseMappingInner {
    fn prune_expired(&mut self, now: Instant) {
        while self
            .expiry
            .peek()
            .is_some_and(|Reverse((expires_at, _, _))| *expires_at <= now)
        {
            let Some(Reverse((_, id, ip))) = self.expiry.pop() else {
                break;
            };
            let _removed = self.remove_current(ip, id);
        }
    }

    fn next_entry_id(&mut self) -> u64 {
        if let Some(id) = self.next_id.checked_add(1) {
            self.next_id = id;
            return id;
        }
        // Do not let wrapped IDs alias stale queue entries. This exhaustion path
        // is unreachable in practice, but resetting is safer than mismatched eviction.
        self.by_ip.clear();
        self.expiry.clear();
        self.fifo.clear();
        self.total_entries = 0;
        self.next_id = 1;
        1
    }

    fn remove_current(&mut self, ip: IpAddr, id: u64) -> bool {
        let mut remove_ip = false;
        let removed = self.by_ip.get_mut(&ip).is_some_and(|list| {
            let Some(index) = list.iter().position(|entry| entry.id == id) else {
                return false;
            };
            list.remove(index);
            remove_ip = list.is_empty();
            true
        });
        if remove_ip {
            self.by_ip.remove(&ip);
        }
        if removed {
            self.total_entries = self.total_entries.saturating_sub(1);
        }
        removed
    }

    fn evict_oldest(&mut self) -> bool {
        while let Some((ip, id)) = self.fifo.pop_front() {
            if self.remove_current(ip, id) {
                return true;
            }
        }
        false
    }

    fn compact_queues_if_needed(&mut self) {
        let limit = DEFAULT_REVERSE_MAPPING_CAPACITY * 2;
        if self.fifo.len() <= limit && self.expiry.len() <= limit {
            return;
        }
        let live_ids = self
            .by_ip
            .values()
            .flat_map(|list| list.iter().map(|entry| entry.id))
            .collect::<HashSet<_>>();
        self.fifo.retain(|(_, id)| live_ids.contains(id));
        self.expiry
            .retain(|Reverse((_, id, _))| live_ids.contains(id));
    }

    fn insert(&mut self, entry: ReverseEntry, now: Instant) {
        self.prune_expired(now);
        let id = self.next_entry_id();
        let ip = entry.ip;
        let requested_expiry = entry.expires_at;
        if let Some(list) = self.by_ip.get_mut(&ip)
            && let Some(existing) = list
                .iter_mut()
                .find(|item| item.domain.eq_ignore_ascii_case(&entry.domain) && item.view == entry.view)
        {
            let effective_expiry = existing.expires_at.max(requested_expiry);
            existing.expires_at = effective_expiry;
            existing.id = id;
            self.fifo.push_back((ip, id));
            self.expiry.push(Reverse((effective_expiry, id, ip)));
            self.compact_queues_if_needed();
            return;
        }

        while self.total_entries >= DEFAULT_REVERSE_MAPPING_CAPACITY {
            if self.evict_oldest() {
                continue;
            }
            // Preserve the memory bound even if internal accounting was corrupted.
            self.by_ip.clear();
            self.expiry.clear();
            self.fifo.clear();
            self.total_entries = 0;
            break;
        }
        self.by_ip.entry(ip).or_default().push(ReverseEntry { id, ..entry });
        self.total_entries += 1;
        self.fifo.push_back((ip, id));
        self.expiry.push(Reverse((requested_expiry, id, ip)));
        self.compact_queues_if_needed();
    }

    fn lookup_unambiguous(
        &mut self,
        ip: IpAddr,
        query_view: &ReverseMappingView,
        now: Instant,
        mut is_leaf_active: impl FnMut(&str, Option<[u8; 32]>, u64) -> bool,
    ) -> Option<DomainName> {
        self.prune_expired(now);
        let canonical = ip.to_canonical();
        let list = self.by_ip.get(&canonical)?;
        let mut distinct = HashSet::new();
        let mut matched: Option<&str> = None;
        for entry in list {
            if entry.expires_at <= now {
                continue;
            }
            if !view_matches(query_view, &entry.view, &mut is_leaf_active) {
                continue;
            }
            let lower = entry.domain.to_ascii_lowercase();
            if distinct.insert(lower) {
                matched = Some(&entry.domain);
                if distinct.len() > 1 {
                    return None;
                }
            }
        }
        matched.and_then(|d| DomainName::new(d.to_string()).ok())
    }

    fn diagnose(&mut self, ip: IpAddr, now: Instant) -> Vec<Box<str>> {
        self.prune_expired(now);
        let canonical = ip.to_canonical();
        let Some(list) = self.by_ip.get(&canonical) else {
            return Vec::new();
        };
        let mut out: Vec<Box<str>> = Vec::new();
        for entry in list {
            if entry.expires_at > now
                && !out
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&entry.domain))
            {
                out.push(entry.domain.clone());
            }
        }
        out
    }
}

fn view_matches(
    query: &ReverseMappingView,
    stored: &ReverseMappingView,
    is_leaf_active: &mut impl FnMut(&str, Option<[u8; 32]>, u64) -> bool,
) -> bool {
    if query.capture_domain != stored.capture_domain {
        return false;
    }
    let Some(q_ip) = query.client_ip.map(|ip| ip.to_canonical()) else {
        return false;
    };
    let Some(s_ip) = stored.client_ip.map(|ip| ip.to_canonical()) else {
        return false;
    };
    if q_ip != s_ip {
        return false;
    }
    if let (Some(q_scope), Some(s_scope)) = (query.resolver_scope, stored.resolver_scope)
        && q_scope != s_scope
    {
        return false;
    }
    if let Some(ref s_tag) = stored.leaf_tag {
        if !is_leaf_active(s_tag.as_ref(), stored.leaf_digest, stored.leaf_gen) {
            return false;
        }
        if let Some(ref q_tag) = query.leaf_tag
            && (q_tag != s_tag
                || query.leaf_digest != stored.leaf_digest
                || query.leaf_gen != stored.leaf_gen)
        {
            return false;
        }
    }
    true
}

/// Process-lifetime (across clean config handoffs) non-destructive IP -> domain
/// reverse-mapping table bounded by raw upstream RR TTL.
#[derive(Default)]
pub struct ReverseMappingRegistry {
    inner: Mutex<ReverseMappingInner>,
}

impl std::fmt::Debug for ReverseMappingRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReverseMappingRegistry").finish_non_exhaustive()
    }
}

impl ReverseMappingRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record real external non-stale `A`/`AAAA` mappings only when raw TTL > 0.
    /// `raw_ttl` MUST already reflect any HTTP `Age` deduction and MUST NEVER be
    /// extended by `rewriteTtlSecs`.
    pub fn record(
        &self,
        domain: &str,
        ips: &[IpAddr],
        raw_ttl: Duration,
        view: ReverseMappingView,
    ) {
        if raw_ttl.is_zero() || ips.is_empty() || view.client_ip.is_none() {
            return;
        }
        let Ok(parsed_domain) = DomainName::new(domain.to_owned()) else {
            return;
        };
        let now = Instant::now();
        let expires_at = now + raw_ttl;
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let Some((last_ip, rest_ips)) = ips.split_last() else {
            return;
        };
        for ip in rest_ips {
            inner.insert(
                ReverseEntry {
                    id: 0,
                    ip: ip.to_canonical(),
                    domain: Box::from(parsed_domain.as_str()),
                    expires_at,
                    view: view.clone(),
                },
                now,
            );
        }
        inner.insert(
            ReverseEntry {
                id: 0,
                ip: last_ip.to_canonical(),
                domain: Box::from(parsed_domain.as_str()),
                expires_at,
                view,
            },
            now,
        );
    }

    /// Look up an unambiguous non-expired active domain matching `view`.
    /// Returns `None` on expiry, view mismatch, inactive leaf, or >=2 concurrent active domains.
    #[must_use]
    pub fn lookup_unambiguous(
        &self,
        ip: IpAddr,
        view: &ReverseMappingView,
        now: Instant,
        is_leaf_active: impl FnMut(&str, Option<[u8; 32]>, u64) -> bool,
    ) -> Option<DomainName> {
        self.inner
            .lock()
            .ok()
            .and_then(|mut inner| inner.lookup_unambiguous(ip, view, now, is_leaf_active))
    }

    /// Diagnostic helper returning all currently unexpired domains mapped to `ip`.
    #[must_use]
    pub fn diagnose_ip(&self, ip: IpAddr, now: Instant) -> Vec<Box<str>> {
        if let Ok(mut inner) = self.inner.lock() {
            inner.diagnose(ip, now)
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn ip(index: usize) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(
            u32::try_from(index).expect("test address index fits u32"),
        ))
    }

    fn entry(ip: IpAddr, domain: &str, expires_at: Instant) -> ReverseEntry {
        ReverseEntry {
            id: 0,
            ip,
            domain: Box::from(domain),
            expires_at,
            view: ReverseMappingView::default(),
        }
    }

    #[test]
    fn refreshing_an_entry_at_capacity_preserves_unrelated_mappings() {
        let now = Instant::now();
        let mut inner = ReverseMappingInner::default();
        for index in 0..DEFAULT_REVERSE_MAPPING_CAPACITY {
            inner.insert(entry(ip(index), "example.com", now + Duration::from_secs(60)), now);
        }

        inner.insert(
            entry(ip(42), "example.com", now + Duration::from_secs(120)),
            now,
        );

        assert_eq!(inner.total_entries, DEFAULT_REVERSE_MAPPING_CAPACITY);
        assert_eq!(inner.diagnose(ip(0), now), [Box::from("example.com")]);

        inner.insert(
            entry(
                ip(DEFAULT_REVERSE_MAPPING_CAPACITY),
                "new.example",
                now + Duration::from_secs(60),
            ),
            now,
        );
        assert_eq!(inner.total_entries, DEFAULT_REVERSE_MAPPING_CAPACITY);
        assert_eq!(inner.diagnose(ip(0), now), Vec::<Box<str>>::new());
        assert_eq!(inner.diagnose(ip(42), now), [Box::from("example.com")]);
        assert_eq!(
            inner.diagnose(ip(DEFAULT_REVERSE_MAPPING_CAPACITY), now),
            [Box::from("new.example")]
        );
    }

    #[test]
    fn stale_fifo_refreshes_cannot_evict_the_refreshed_mapping() {
        let now = Instant::now();
        let mut inner = ReverseMappingInner::default();
        inner.insert(entry(ip(0), "refresh.example", now + Duration::from_secs(60)), now);
        inner.insert(entry(ip(1), "next.example", now + Duration::from_secs(60)), now);
        inner.insert(
            entry(ip(0), "refresh.example", now + Duration::from_secs(120)),
            now,
        );
        for index in 2..DEFAULT_REVERSE_MAPPING_CAPACITY {
            inner.insert(entry(ip(index), "example.com", now + Duration::from_secs(60)), now);
        }

        inner.insert(
            entry(
                ip(DEFAULT_REVERSE_MAPPING_CAPACITY),
                "new.example",
                now + Duration::from_secs(60),
            ),
            now,
        );

        assert_eq!(inner.total_entries, DEFAULT_REVERSE_MAPPING_CAPACITY);
        assert_eq!(inner.diagnose(ip(0), now), [Box::from("refresh.example")]);
        assert_eq!(inner.diagnose(ip(1), now), Vec::<Box<str>>::new());
        assert_eq!(
            inner.diagnose(ip(DEFAULT_REVERSE_MAPPING_CAPACITY), now),
            [Box::from("new.example")]
        );
    }

    #[test]
    fn refreshing_one_mapping_bounds_stale_fifo_storage() {
        let now = Instant::now();
        let mut inner = ReverseMappingInner::default();
        for _ in 0..=DEFAULT_REVERSE_MAPPING_CAPACITY * 2 {
            inner.insert(
                entry(ip(0), "refresh.example", now + Duration::from_secs(60)),
                now,
            );
        }

        assert_eq!(inner.total_entries, 1);
        assert!(inner.fifo.len() <= DEFAULT_REVERSE_MAPPING_CAPACITY * 2);
        assert!(inner.expiry.len() <= DEFAULT_REVERSE_MAPPING_CAPACITY * 2);
    }

    #[test]
    fn refreshed_expiry_ignores_stale_deadlines() {
        let now = Instant::now();
        let mut inner = ReverseMappingInner::default();
        inner.insert(
            entry(ip(0), "refresh.example", now + Duration::from_secs(20)),
            now,
        );
        inner.insert(
            entry(ip(0), "refresh.example", now + Duration::from_secs(60)),
            now,
        );

        inner.prune_expired(now + Duration::from_secs(30));
        assert_eq!(inner.total_entries, 1);
        assert_eq!(
            inner.diagnose(ip(0), now + Duration::from_secs(30)),
            [Box::from("refresh.example")]
        );

        inner.prune_expired(now + Duration::from_secs(61));
        assert_eq!(inner.total_entries, 0);
        assert_eq!(
            inner.diagnose(ip(0), now + Duration::from_secs(61)),
            Vec::<Box<str>>::new()
        );
    }
}
