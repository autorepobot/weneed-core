// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-Core bounded UDP session owner. Packet and outbound owners never borrow
//! each other's buffers. A monotonic generation fences every asynchronous reply.
#[cfg(test)]
#[path = "../unit_tests/tun_udp_lifecycle_tests.rs"]
mod tests;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

use tokio::sync::mpsc;
use weneed_config_adapter::NativeTunUdpNatPolicy;
#[cfg(test)]
use weneed_reality_server_flight::CancellationToken;

use crate::tun_udp_outbound::{TunUdpDispatcher, TunUdpError, TunUdpFullConePacket};

const RECORD_LIMIT: usize = 4096;
pub const MAX_TUN_UDP_SESSIONS: usize = 1024;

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
            || (self.max_sessions <= MAX_TUN_UDP_SESSIONS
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
    pub(super) inbound_tag: Option<Box<str>>,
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
pub fn report(
    state: &SharedState,
    owner_panicked: bool,
    drain_timed_out: bool,
) -> TunUdpReport {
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

type Key = (SocketAddr, SocketAddr);
struct Entry {
    id: u64,
    sender: mpsc::Sender<Payload>,
}
struct Reply {
    key: Key,
    id: u64,
    payload: Payload,
    lease: Option<crate::PathLease>,
    delivered: tokio::sync::oneshot::Sender<()>,
}
struct SessionGuard {
    state: SharedState,
    _permit: Option<crate::connection_budget::ConnectionPermit>,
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

fn joined(
    result: Result<TunUdpRecord, tokio::task::JoinError>,
    sessions: &mut BTreeMap<Key, Entry>,
    state: &SharedState,
) {
    update(state, |s| {
        s.snapshot.tasks_joined += 1;
        match result {
            Ok(record) => {
                let key = (record.source, record.destination);
                if sessions
                    .get(&key)
                    .is_some_and(|entry| entry.id == record.id)
                {
                    sessions.remove(&key);
                }
                match record.end {
                    TunUdpEnd::Idle => s.snapshot.idle_expirations += 1,
                    TunUdpEnd::Failed(_) => s.snapshot.failed_sessions += 1,
                    TunUdpEnd::Cancelled => {}
                    #[cfg(feature = "transport-mkcp")]
                    TunUdpEnd::StreamClosed => {}
                }
                if s.records.len() == RECORD_LIMIT {
                    s.snapshot.records_dropped += 1;
                } else {
                    s.records.push_back(record);
                }
            }
            Err(error) => {
                s.snapshot.task_panics += usize::from(error.is_panic());
                s.snapshot.failed_sessions += 1;
                sessions.retain(|_, entry| !entry.sender.is_closed());
            }
        }
    });
}

mod legacy_session;
mod nat_engine;
pub use nat_engine::{TunUdpSupervisorArgs, run_with_dns_inbound_and_nat};
#[cfg(test)]
use legacy_session::{LegacySessionArgs, session};
#[cfg(test)]
use nat_engine::NatMapKey;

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
            max_sessions: MAX_TUN_UDP_SESSIONS + 1,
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
