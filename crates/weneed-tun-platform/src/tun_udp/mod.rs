// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-Core bounded UDP session owner. Packet and outbound owners never borrow
//! each other's buffers. A monotonic generation fences every asynchronous reply.
use weneed_protocols::udp_hooks::{UdpDispatcher, UdpDispatchError, UdpFullConePacket};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use weneed_config_adapter::NativeTunUdpNatPolicy;

const RECORD_LIMIT: usize = 4096;
use weneed_protocols::udp_hooks::MAX_BOUNDED_UDP_SESSIONS;

/// Runtime UDP NAT mapping and filtering policy pair wired from `tun.settings.udpNat`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunUdpNatRuntimeConfig {
    pub mapping: NativeTunUdpNatPolicy,
    pub filtering: NativeTunUdpNatPolicy,
}

/// Memory is bounded by the product of these limits and the packet MTU.
#[derive(Clone, Debug)]
pub struct TunUdpConfig {
    pub max_sessions: usize,
    pub session_queue_capacity: usize,
    pub response_queue_capacity: usize,
    pub idle_timeout: Duration,
}
impl Default for TunUdpConfig {
    fn default() -> Self {
        Self {
            max_sessions: 64,
            session_queue_capacity: 8,
            response_queue_capacity: 64,
            idle_timeout: Duration::from_secs(300),
        }
    }
}
impl TunUdpConfig {
    /// Validates UDP session capacity, queue depth, and idle timeout bounds.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if any limit is outside supported bounds.
    pub fn validate(&self) -> io::Result<()> {
        let max_ok = self.max_sessions == 0
            || (self.max_sessions <= MAX_BOUNDED_UDP_SESSIONS
                && self
                    .max_sessions
                    .saturating_mul(self.session_queue_capacity)
                    <= 8192);
        if !max_ok
            || !(1..=256).contains(&self.session_queue_capacity)
            || !(1..=4096).contains(&self.response_queue_capacity)
            || self.idle_timeout > Duration::from_hours(24)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid bounded UDP configuration",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunUdpSnapshot {
    pub active_sessions: usize,
    /// Joined UDP associations with a terminal record, independent of packet count.
    pub reports_completed: usize,
    pub active_sockets: usize,
    pub peak_sessions: usize,
    pub tasks_started: usize,
    pub tasks_finished: usize,
    pub tasks_joined: usize,
    pub task_panics: usize,
    pub admitted_datagrams: u64,
    pub sent_datagrams: u64,
    pub received_datagrams: u64,
    pub blocked_datagrams: u64,
    pub capacity_drops: u64,
    pub response_drops: u64,
    pub stale_replies: u64,
    pub oversized_responses: u64,
    pub idle_expirations: u64,
    pub failed_sessions: u64,
    pub queued_datagrams: usize,
    pub queued_bytes: usize,
    pub peak_queued_datagrams: usize,
    pub peak_queued_bytes: usize,
    pub records_dropped: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TunUdpEnd {
    Cancelled,
    Idle,
    #[cfg(feature = "transport-mkcp")]
    StreamClosed,
    Failed(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunUdpRecord {
    pub id: u64,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub logical_domain: Option<String>,
    pub outbound_index: Option<usize>,
    pub network_lease_id: Option<u64>,
    pub blocked: bool,
    pub sent_datagrams: u64,
    pub received_datagrams: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub end: TunUdpEnd,
}

#[derive(Debug)]
pub struct TunUdpReport {
    pub snapshot: TunUdpSnapshot,
    pub records: Vec<TunUdpRecord>,
    pub owner_panicked: bool,
    pub drain_timed_out: bool,
}
impl TunUdpReport {
    #[must_use]
    pub fn clean(&self) -> bool {
        let s = self.snapshot;
        !self.owner_panicked
            && !self.drain_timed_out
            && s.active_sessions == 0
            && s.active_sockets == 0
            && s.queued_bytes == 0
            && s.queued_datagrams == 0
            && s.task_panics == 0
            && s.tasks_started == s.tasks_finished
            && s.tasks_started == s.tasks_joined
    }
}

#[derive(Default)]
pub struct UdpState {
    pub(crate) snapshot: TunUdpSnapshot,
    records: VecDeque<TunUdpRecord>,
    drain_timed_out: bool,
    admission_closed: bool,
}
pub type SharedState = Arc<Mutex<UdpState>>;
fn update<T>(state: &SharedState, f: impl FnOnce(&mut UdpState) -> T) -> T {
    f(&mut state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner))
}
pub fn snapshot(state: &SharedState) -> TunUdpSnapshot {
    update(state, |s| s.snapshot)
}

pub(crate) fn stop_accepting(state: &SharedState) {
    update(state, |s| s.admission_closed = true);
}

pub fn report(state: &SharedState, owner_panicked: bool, drain_timed_out: bool) -> TunUdpReport {
    update(state, |s| TunUdpReport {
        snapshot: s.snapshot,
        records: s.records.drain(..).collect(),
        owner_panicked,
        drain_timed_out: drain_timed_out || s.drain_timed_out,
    })
}

/// Includes buffers retained by an in-flight send or a pending reply event.
/// Drop accounts for cancellation, queue refusal and task abortion alike.
struct Payload {
    bytes: Vec<u8>,
    state: SharedState,
}
impl Payload {
    fn new(bytes: Vec<u8>, state: &SharedState) -> Self {
        update(state, |s| {
            s.snapshot.queued_datagrams += 1;
            s.snapshot.queued_bytes += bytes.len();
            s.snapshot.peak_queued_datagrams = s
                .snapshot
                .peak_queued_datagrams
                .max(s.snapshot.queued_datagrams);
            s.snapshot.peak_queued_bytes =
                s.snapshot.peak_queued_bytes.max(s.snapshot.queued_bytes);
        });
        Self {
            bytes,
            state: state.clone(),
        }
    }
}
impl Drop for Payload {
    fn drop(&mut self) {
        update(&self.state, |s| {
            s.snapshot.queued_datagrams -= 1;
            s.snapshot.queued_bytes -= self.bytes.len();
        });
    }
}

struct SessionGuard {
    state: SharedState,
    _permit: Option<crate::connection_budget::ConnectionPermit>,
}

impl SessionGuard {
    // Only a new association calls this. Existing mappings can still
    // exchange datagrams while the previous generation drains.
    fn admit(
        state: &SharedState,
        budgets: Option<&crate::connection_budget::CoreResourceBudgets>,
    ) -> Option<Self> {
        update(state, |s| {
            if s.admission_closed {
                return None;
            }
            let permit = if let Some(budgets) = budgets {
                let Some(permit) = budgets.reserve_udp_session() else {
                    s.snapshot.capacity_drops += 1;
                    return None;
                };
                Some(permit)
            } else {
                None
            };
            s.snapshot.active_sessions += 1;
            s.snapshot.tasks_started += 1;
            s.snapshot.peak_sessions = s.snapshot.peak_sessions.max(s.snapshot.active_sessions);
            Some(Self {
                state: Arc::clone(state),
                _permit: permit,
            })
        })
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        update(&self.state, |s| {
            s.snapshot.active_sessions -= 1;
            s.snapshot.tasks_finished += 1;
        });
    }
}
struct SocketGuard(SharedState);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        update(&self.0, |s| s.snapshot.active_sockets -= 1);
    }
}

mod nat_engine;
#[cfg(test)]
use nat_engine::NatMapKey;
pub use nat_engine::{TunUdpSupervisorArgs, run_with_dns_inbound_and_nat};

#[cfg(test)]
mod nat_tests {
    use super::*;

    #[test]
    fn tun_udp_config_allows_zero_timeout_and_unlimited_sessions() {
        let cfg = TunUdpConfig {
            max_sessions: 0,
            idle_timeout: Duration::ZERO,
            ..Default::default()
        };
        cfg.validate()
            .expect("zero max_sessions and zero idle_timeout must be allowed");

        let over = TunUdpConfig {
            max_sessions: MAX_BOUNDED_UDP_SESSIONS + 1,
            ..Default::default()
        };
        assert!(over.validate().is_err());
    }

    #[test]
    fn nat_map_key_partitions_by_policy() {
        let src: SocketAddr = "172.19.0.2:40000".parse().unwrap();
        let d1: SocketAddr = "198.51.100.1:5001".parse().unwrap();
        let d2: SocketAddr = "198.51.100.1:5002".parse().unwrap();
        let d3: SocketAddr = "203.0.113.9:5001".parse().unwrap();

        assert_eq!(
            NatMapKey::from_policies(NativeTunUdpNatPolicy::EndpointIndependent, src, d1),
            NatMapKey::from_policies(NativeTunUdpNatPolicy::EndpointIndependent, src, d3),
        );
        assert_eq!(
            NatMapKey::from_policies(NativeTunUdpNatPolicy::AddressDependent, src, d1),
            NatMapKey::from_policies(NativeTunUdpNatPolicy::AddressDependent, src, d2),
        );
        assert_ne!(
            NatMapKey::from_policies(NativeTunUdpNatPolicy::AddressDependent, src, d1),
            NatMapKey::from_policies(NativeTunUdpNatPolicy::AddressDependent, src, d3),
        );
        assert_ne!(
            NatMapKey::from_policies(NativeTunUdpNatPolicy::AddressAndPortDependent, src, d1),
            NatMapKey::from_policies(NativeTunUdpNatPolicy::AddressAndPortDependent, src, d2),
        );
    }
}
