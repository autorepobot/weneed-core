// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! In-flight routed echo work. Queue depth, stream and datagram limits are independent.
use super::lock_recover;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use weneed_config_adapter::IcmpEchoLimit;

mod limits;
pub use limits::{IcmpLimits, PeerScope};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exhausted {
    Instance,
    Endpoint,
    Peer,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Occupancy {
    /// Includes reservations during policy admission and canceled tasks still retiring.
    pub active: u32,
    pub peak: u32,
    pub instance_denied: u64,
    pub endpoint_denied: u64,
    pub peer_denied: u64,
}

/// Point-in-time counts across live and retiring generations of one Core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpEchoSnapshot {
    pub limit: u32,
    pub occupancy: Occupancy,
}

/// Counts for one configured endpoint without disclosing account identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpEndpointSnapshot {
    pub limit: u32,
    pub active: u32,
}

#[derive(Default)]
struct Endpoint {
    active: u32,
    peers: HashMap<Arc<str>, u32>,
}

#[derive(Default)]
struct State {
    limits: IcmpLimits,
    occupancy: Occupancy,
    endpoints: HashMap<Arc<str>, Endpoint>,
}

impl State {
    fn refusal(&self, peer: Option<PeerScope<'_>>) -> Option<Exhausted> {
        if self.occupancy.active >= self.limits.instance.get() {
            return Some(Exhausted::Instance);
        }
        let peer = peer?;
        let endpoint = self.endpoints.get(peer.endpoint)?;
        let limits = self.limits.applicable(peer);
        if endpoint.active >= limits.endpoint.get() {
            return Some(Exhausted::Endpoint);
        }
        let policy = limits.peer?;
        let used = endpoint.peers.get(peer.account)?;
        (*used >= policy.get()).then_some(Exhausted::Peer)
    }

    fn record_refusal(&mut self, reason: Exhausted) {
        let count = match reason {
            Exhausted::Instance => &mut self.occupancy.instance_denied,
            Exhausted::Endpoint => &mut self.occupancy.endpoint_denied,
            Exhausted::Peer => &mut self.occupancy.peer_denied,
        };
        *count = count.saturating_add(1);
    }

    fn attach(&mut self, peer: PeerScope<'_>) -> Owner {
        let endpoint = shared_key(&self.endpoints, peer.endpoint);
        let group = self.endpoints.entry(Arc::clone(&endpoint)).or_default();
        let account = shared_key(&group.peers, peer.account);
        group.active += 1;
        *group.peers.entry(Arc::clone(&account)).or_default() += 1;
        Owner { endpoint, account }
    }

    fn detach(&mut self, owner: &Owner) {
        if let Some(group) = self.endpoints.get_mut(&owner.endpoint) {
            if let Some(active) = group.peers.get_mut(&owner.account) {
                *active -= 1;
                if *active == 0 {
                    group.peers.remove(&owner.account);
                }
            }
            group.active -= 1;
            if group.active == 0 {
                self.endpoints.remove(&owner.endpoint);
            }
        }
    }
}

fn shared_key<T>(map: &HashMap<Arc<str>, T>, value: &str) -> Arc<str> {
    map.get_key_value(value)
        .map_or_else(|| Arc::from(value), |(id, _)| Arc::clone(id))
}

/// The same short critical section commits a new limit set or a whole admission.
/// No waiter notifications, callbacks or other locks run under this mutex.
#[derive(Default)]
pub struct IcmpBudget {
    state: Mutex<State>,
    queued: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
}

impl fmt::Debug for IcmpBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.occupancy().fmt(f)
    }
}

impl IcmpBudget {
    #[must_use]
    pub fn new(instance: IcmpEchoLimit) -> Self {
        Self {
            queued: std::sync::OnceLock::new(),
            state: Mutex::new(State {
                limits: IcmpLimits {
                    instance,
                    ..IcmpLimits::default()
                },
                ..State::default()
            }),
        }
    }

    /// Bound blocking-pool entries independently of active echo work. An
    /// aborted entry may stay queued after the request and its permits leave.
    /// Use the largest legal active budget, shared across all generations.
    ///
    /// # Errors
    /// Returns an error if the underlying queue has closed.
    pub async fn reserve_submission(&self) -> Result<impl Send + use<>, tokio::sync::AcquireError> {
        let slots = self
            .queued
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(IcmpEchoLimit::MAX as usize)));
        Arc::clone(slots).acquire_owned().await
    }

    pub(super) fn set_instance_limit(&self, value: IcmpEchoLimit) {
        lock_recover(&self.state).limits.instance = value;
    }

    /// Publish a validated generation without revoking any earlier leases.
    /// Drop the previous maps outside the admission lock.
    pub fn replace_limits(&self, limits: IcmpLimits) {
        let previous = std::mem::replace(&mut lock_recover(&self.state).limits, limits);
        drop(previous);
    }

    /// A caller without a peer shares only the instance cap. Count all admissions,
    /// even without an account limit, so a later reduction sees existing owners.
    ///
    /// # Errors
    /// Returns the first exhausted scope in instance, endpoint and peer order.
    /// A refusal consumes no permits and leaves existing reservations intact.
    pub fn reserve(self: &Arc<Self>, peer: Option<PeerScope<'_>>) -> Result<IcmpPermit, Exhausted> {
        let owner = {
            let mut state = lock_recover(&self.state);
            if let Some(reason) = state.refusal(peer) {
                state.record_refusal(reason);
                return Err(reason);
            }
            // Peer and endpoint usage cannot exceed the instance count, whose
            // checked ceiling also prevents representational overflow.
            state.occupancy.active += 1;
            state.occupancy.peak = state.occupancy.peak.max(state.occupancy.active);
            peer.map(|scope| state.attach(scope))
        };
        Ok(IcmpPermit {
            budget: Arc::clone(self),
            owner,
        })
    }

    #[must_use]
    pub fn occupancy(&self) -> Occupancy {
        lock_recover(&self.state).occupancy
    }

    #[must_use]
    pub fn snapshot(&self) -> IcmpEchoSnapshot {
        let state = lock_recover(&self.state);
        IcmpEchoSnapshot {
            limit: state.limits.instance.get(),
            occupancy: state.occupancy,
        }
    }

    #[must_use]
    pub fn endpoint_snapshot(&self, tag: &str) -> Option<IcmpEndpointSnapshot> {
        let state = lock_recover(&self.state);
        let limit = state.limits.endpoints.get(tag)?.endpoint.get();
        let active = state.endpoints.get(tag).map_or(0, |group| group.active);
        Some(IcmpEndpointSnapshot { limit, active })
    }
}

struct Owner {
    endpoint: Arc<str>,
    account: Arc<str>,
}

#[must_use]
pub struct IcmpPermit {
    budget: Arc<IcmpBudget>,
    owner: Option<Owner>,
}

impl Drop for IcmpPermit {
    fn drop(&mut self) {
        let mut state = lock_recover(&self.budget.state);
        if let Some(owner) = &self.owner {
            state.detach(owner);
        }
        state.occupancy.active -= 1;
    }
}

#[cfg(test)]
mod tests;
