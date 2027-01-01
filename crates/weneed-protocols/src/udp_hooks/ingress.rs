// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Decide packet ownership before opening or enqueueing a full-cone association.
//! Only the ingress supervisor mutates the index. A queued packet keeps the
//! exact immutable decision used for its admission, including on a cache miss.

use super::{
    Destination, NativeTunUdpNatPolicy, ResolverScope, SocketAddr, UdpAssociationMode,
    UdpDispatchError, UdpDispatcher, UdpEgressBinding, UdpFullConeOpenRequest, UdpRouteBucket,
};
use super::{LogicalDestKey, LogicalHostKey};
use crate::policy_types::GroupCancellation;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::RouteOptions;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UdpIngressPath {
    Direct {
        remote: SocketAddr,
        binding: UdpEgressBinding,
    },
    Proxy {
        mode: UdpAssociationMode,
        multiple: bool,
    },
    Blackhole,
}

/// A selected route is shared by the opener and the subsequent packet writer.
/// The wire destination is independent of the address used by the client.
#[derive(Clone, Debug)]
pub struct UdpIngressRoute {
    pub bucket: UdpRouteBucket,
    pub target: Destination,
    pub path: UdpIngressPath,
    pub options: RouteOptions,
    pub scope: Option<ResolverScope>,
    pub group: Option<GroupCancellation>,
    pub alias: Option<Arc<super::UdpTargetLease>>,
}

impl UdpIngressRoute {
    #[must_use]
    pub fn cancelled(&self) -> bool {
        self.group
            .as_ref()
            .is_some_and(GroupCancellation::is_cancelled)
    }

    #[must_use]
    pub fn stale_alias(&self) -> bool {
        self.alias.as_ref().is_some_and(|lease| !lease.is_current())
    }

    fn wire(&self) -> LogicalDestKey {
        match &self.path {
            UdpIngressPath::Direct { remote, .. } => LogicalDestKey {
                host: LogicalHostKey::Ip(remote.ip().to_canonical()),
                port: remote.port(),
            },
            _ => LogicalDestKey::from_destination(&self.target),
        }
    }

    fn same_policy(&self, other: &Self) -> bool {
        if self.cancelled() || other.cancelled() || self.bucket != other.bucket {
            return false;
        }
        let same_group = match (&self.group, &other.group) {
            (None, None) => true,
            (Some(a), Some(b)) => a.same_generation(b),
            _ => false,
        };
        let same_transport = match (&self.path, &other.path) {
            (
                UdpIngressPath::Direct { remote: a, .. },
                UdpIngressPath::Direct { remote: b, .. },
            ) => {
                a.is_ipv6() == b.is_ipv6()
                    && self.options.network_selection == other.options.network_selection
                    && self.options.udp_noise == other.options.udp_noise
            }
            _ => self.path == other.path,
        };
        same_group
            && same_transport
            && self.options.udp_timeout_secs == other.options.udp_timeout_secs
            && self.options.udp_connect.unwrap_or_default()
                == other.options.udp_connect.unwrap_or_default()
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Query {
    source: SocketAddr,
    original: SocketAddr,
    identity: LogicalDestKey,
    scope: Option<ResolverScope>,
    dscp: Option<u8>,
    revision: u64,
}

impl Query {
    fn new(req: &UdpFullConeOpenRequest<'_>, revision: u64) -> Result<Self, UdpDispatchError> {
        let invalid = UdpDispatchError::Dispatch(crate::TcpDispatchError::InvalidDestination);
        let (Some(source), Some(original)) = (req.source, req.raw_target) else {
            return Err(invalid);
        };
        Ok(Self {
            source,
            original: SocketAddr::new(original.ip().to_canonical(), original.port()),
            identity: LogicalDestKey::from_destination(&req.logical),
            scope: req.scope,
            dscp: req.dscp,
            revision,
        })
    }
}

/// The candidate is not published until the owner accepts its upload.
/// A refusal, full queue or failed opener cannot consume an entry.
pub struct UdpIngressDecision {
    query: Query,
    selection_epoch: u64,
    wire: LogicalDestKey,
    pub owner: Option<u64>,
    pub route: Option<Arc<UdpIngressRoute>>,
    bucket: UdpRouteBucket,
}

impl UdpIngressDecision {
    #[must_use]
    pub const fn bucket(&self) -> UdpRouteBucket {
        self.bucket
    }

    fn group(&self) -> Group {
        (self.query.source, self.bucket, self.query.revision)
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) const fn original(&self) -> SocketAddr {
        self.query.original
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) fn destination_charge(&self) -> weneed_platform_net::connection_budget::UdpDestKey {
        self.wire.destination_charge()
    }
}

type Group = (SocketAddr, UdpRouteBucket, u64);

struct Owner {
    first: Query,
    route: Option<Arc<UdpIngressRoute>>,
    bucket: UdpRouteBucket,
    originals: HashMap<SocketAddr, AddressBinding>,
    reverse: HashMap<LogicalDestKey, SocketAddr>,
    queries: Vec<Query>,
}

struct AddressBinding {
    identity: LogicalDestKey,
    wire: LogicalDestKey,
    alias: Option<Arc<super::UdpTargetLease>>,
}

impl Owner {
    fn accepts(&self, next: &UdpIngressDecision, wire: &LogicalDestKey) -> bool {
        let query = &next.query;
        if let Some(bound) = self.originals.get(&query.original)
            && (bound.identity != query.identity
                || &bound.wire != wire
                || bound
                    .alias
                    .as_ref()
                    .is_some_and(|lease| !lease.is_current()))
        {
            return false;
        }
        if self
            .reverse
            .get(wire)
            .is_some_and(|old| *old != query.original)
        {
            return false;
        }
        let same_target = self.first.original == query.original;
        if self.first.original.is_ipv6() != query.original.is_ipv6() {
            return false;
        }
        match (&self.route, &next.route) {
            (Some(first), Some(plan)) => {
                if !first.same_policy(plan) {
                    return false;
                }
                if plan.options.udp_connect == Some(true) {
                    return same_target;
                }
                if let UdpIngressPath::Proxy { mode, multiple } = plan.path {
                    let domain =
                        |key: &LogicalDestKey| matches!(key.host, LogicalHostKey::Domain(_));
                    if !multiple
                        || mode == UdpAssociationMode::PerTarget
                        || (mode == UdpAssociationMode::PerDomain
                            && (plan.alias.is_some()
                                || first.alias.is_some()
                                || domain(wire)
                                || domain(&first.wire())
                                || domain(&self.first.identity)
                                || domain(&query.identity)))
                    {
                        return same_target;
                    }
                }
                if self.bucket.mapping == NativeTunUdpNatPolicy::AddressDependent
                    && first.wire().host != wire.host
                {
                    return false;
                }
            }
            (None, None) => {}
            _ => return false,
        }
        match self.bucket.mapping {
            NativeTunUdpNatPolicy::EndpointIndependent => true,
            NativeTunUdpNatPolicy::AddressDependent => {
                self.first.original.ip() == query.original.ip()
                    && self.first.identity.host == query.identity.host
            }
            NativeTunUdpNatPolicy::AddressAndPortDependent => same_target,
        }
    }
}

/// Active mappings are retired by owner id. New epochs never inherit the
/// reverse table of a still-draining worker from an earlier selection.
#[derive(Default)]
pub struct UdpIngressTable {
    owners: HashMap<u64, Owner>,
    groups: HashMap<Group, BTreeSet<u64>>,
    requests: HashMap<Query, Cached>,
}

struct Cached {
    owner: u64,
    selection_epoch: u64,
    route: Option<Arc<UdpIngressRoute>>,
}

impl UdpIngressTable {
    // A protocol adapter can implement just the original routing seam. Keep
    // its refusal, outbound and NAT policy even without a native prepared route.
    async fn adapter_route(
        dispatcher: &dyn UdpDispatcher,
        req: &UdpFullConeOpenRequest<'_>,
        identity: &LogicalDestKey,
        cancel: &CancellationToken,
    ) -> Result<(UdpRouteBucket, LogicalDestKey), UdpDispatchError> {
        let fallback = UdpRouteBucket {
            outbound_index: usize::MAX,
            mapping: req.mapping,
            filtering: req.filtering,
        };
        if req
            .inbound
            .as_deref()
            .is_some_and(|id| id.protocol() == weneed_routing_core::InboundProtocol::Wireguard)
        {
            let request = super::ServerUdpRouteRequest {
                logical: req.logical.clone(),
                base_mapping: req.mapping,
                base_filtering: req.filtering,
                deadline: req.deadline,
                scope: req.scope,
                source: req.source,
                local_addr: None,
                source_rewritten: false,
                inbound: req.inbound.clone(),
                principal: req.principal.clone(),
                initial_payload: req.initial_payload.map(<[u8]>::to_vec),
                capture_domain: None,
            };
            return Ok(
                match dispatcher.plan_server_udp_route(request, cancel).await? {
                    Some(plan) => (plan.bucket, plan.wire_target()),
                    None => (fallback, identity.clone()),
                },
            );
        }
        let bucket = dispatcher
            .resolve_udp_route_bucket(
                super::UdpRouteBucketRequest {
                    logical: req.logical.clone(),
                    base_mapping: req.mapping,
                    base_filtering: req.filtering,
                    deadline: req.deadline,
                    scope: req.scope,
                    source: req.source,
                    inbound: req.inbound.clone(),
                    principal: req.principal.clone(),
                    initial_payload: req.initial_payload,
                    dscp: req.dscp,
                },
                cancel,
            )
            .await?;
        Ok((bucket.unwrap_or(fallback), identity.clone()))
    }

    /// Resolve a new target without changing ownership or consuming a permit.
    ///
    /// # Errors
    /// Returns route refusal, cancellation or failure before any packet is admitted.
    pub async fn select(
        &self,
        dispatcher: &dyn UdpDispatcher,
        req: &UdpFullConeOpenRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<UdpIngressDecision, UdpDispatchError> {
        if cancel.is_cancelled() {
            return Err(UdpDispatchError::Dispatch(
                crate::TcpDispatchError::Cancelled,
            ));
        }
        let selection_epoch = dispatcher.group_selection_epoch();
        let query = Query::new(req, dispatcher.udp_policy_revision())?;
        if let Some(hit) = self.requests.get(&query)
            && hit.selection_epoch == selection_epoch
            && let Some(slot) = self.owners.get(&hit.owner)
            && let Some(binding) = slot.originals.get(&query.original)
            && !hit
                .route
                .as_ref()
                .is_some_and(|route| route.cancelled() || route.stale_alias())
        {
            return Ok(UdpIngressDecision {
                query,
                selection_epoch,
                wire: binding.wire.clone(),
                owner: Some(hit.owner),
                route: hit.route.clone(),
                bucket: slot.bucket,
            });
        }
        let route = dispatcher
            .prepare_udp_route(req, cancel)
            .await?
            .map(Arc::new);
        let (bucket, wire) = if let Some(plan) = route.as_ref() {
            (plan.bucket, plan.wire())
        } else {
            Self::adapter_route(dispatcher, req, &query.identity, cancel).await?
        };
        if cancel.is_cancelled()
            || selection_epoch != dispatcher.group_selection_epoch()
            || query.revision != dispatcher.udp_policy_revision()
            || route.as_ref().is_some_and(|plan| plan.cancelled())
        {
            return Err(UdpDispatchError::Dispatch(
                crate::TcpDispatchError::Cancelled,
            ));
        }
        let mut decision = UdpIngressDecision {
            query,
            selection_epoch,
            wire,
            owner: None,
            bucket,
            route,
        };
        self.reconsider(&mut decision);
        Ok(decision)
    }

    pub(crate) fn reconsider(&self, decision: &mut UdpIngressDecision) {
        decision.owner = None;
        if let Some(group) = self.groups.get(&decision.group()) {
            for id in group {
                if let Some(slot) = self.owners.get(id)
                    && slot.accepts(decision, &decision.wire)
                {
                    if slot.originals.contains_key(&decision.query.original) {
                        decision.owner = Some(*id);
                        break;
                    }
                    decision.owner.get_or_insert(*id);
                }
            }
        }
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) fn contains_binding(&self, id: u64, original: SocketAddr) -> bool {
        self.owners
            .get(&id)
            .is_some_and(|owner| owner.originals.contains_key(&original))
    }

    /// An independent worker may reject its last provisional upload after
    /// queue admission. Retire only this generation's unsubmitted endpoint.
    #[cfg(feature = "udp-relay")]
    pub(crate) fn withdraw_binding(&mut self, id: u64, original: SocketAddr) {
        let Some(slot) = self.owners.get_mut(&id) else {
            return;
        };
        let Some(binding) = slot.originals.remove(&original) else {
            return;
        };
        if slot.reverse.get(&binding.wire) == Some(&original) {
            slot.reverse.remove(&binding.wire);
        }
        slot.queries.retain(|query| {
            if query.original != original {
                return true;
            }
            if self
                .requests
                .get(query)
                .is_some_and(|cached| cached.owner == id)
            {
                self.requests.remove(query);
            }
            false
        });
    }

    /// Do not record extra routing state for a target the worker cannot admit.
    #[must_use]
    pub fn has_destination_room(&self, decision: &UdpIngressDecision, limit: u32) -> bool {
        limit == 0
            || decision
                .owner
                .and_then(|id| self.owners.get(&id))
                .is_none_or(|owner| {
                    owner.originals.contains_key(&decision.query.original)
                        || owner.originals.len() < limit as usize
                })
    }

    /// Install the assignment only after successful admission to the worker.
    pub fn accepted(&mut self, decision: UdpIngressDecision, id: u64) {
        if let Some(old) = self.requests.get_mut(&decision.query)
            && old.owner == id
        {
            old.selection_epoch = decision.selection_epoch;
            old.route = decision.route;
            return;
        }
        let slot = self.owners.entry(id).or_insert_with(|| {
            self.groups.entry(decision.group()).or_default().insert(id);
            Owner {
                first: decision.query.clone(),
                bucket: decision.bucket,
                route: decision.route.clone(),
                originals: HashMap::new(),
                reverse: HashMap::new(),
                queries: Vec::new(),
            }
        });
        let query = decision.query;
        let wire = decision.wire;
        slot.originals.insert(
            query.original,
            AddressBinding {
                identity: query.identity.clone(),
                wire: wire.clone(),
                alias: decision
                    .route
                    .as_ref()
                    .and_then(|route| route.alias.clone()),
            },
        );
        slot.reverse.insert(wire, query.original);
        slot.queries.push(query.clone());
        self.requests.insert(
            query,
            Cached {
                owner: id,
                selection_epoch: decision.selection_epoch,
                route: decision.route,
            },
        );
    }

    /// Suppress a delayed reply only if this specific address lost its name.
    #[must_use]
    pub fn stale_alias(&self, id: u64, source: SocketAddr) -> bool {
        self.owners
            .get(&id)
            .and_then(|owner| owner.originals.get(&source))
            .and_then(|binding| binding.alias.as_ref())
            .is_some_and(|lease| !lease.is_current())
    }

    pub fn retire(&mut self, id: u64) {
        let Some(owner) = self.owners.remove(&id) else {
            return;
        };
        let key = (owner.first.source, owner.bucket, owner.first.revision);
        if let Some(group) = self.groups.get_mut(&key) {
            group.remove(&id);
            if group.is_empty() {
                self.groups.remove(&key);
            }
        }
        for query in owner.queries {
            if self
                .requests
                .get(&query)
                .is_some_and(|entry| entry.owner == id)
            {
                self.requests.remove(&query);
            }
        }
    }
}
