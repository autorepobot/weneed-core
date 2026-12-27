// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use weneed_config_adapter::{NativeXmuxCapacity, NativeXmuxPlan};

use super::{Activity, Admission, Kind, Parent, Phase, VlessRawFailure, failure};
use weneed_platform_net::connection_budget::{ConnectionBudget, ConnectionPermit};
use weneed_xhttp::xhttp_client_request::sample_native_xmux;

pub(super) struct NativeXmux {
    pub(super) parents: Mutex<Vec<Weak<Parent>>>,
    config: NativeXmuxPlan,
    requests_per_flow: u32,
    topology: OnceLock<Result<Topology, weneed_xhttp::xhttp_packet_request::PacketRequestBuildError>>,
}

struct Topology {
    budget: Option<Arc<ConnectionBudget>>,
    scale_up: usize,
    max_requests_in_flight: usize,
}

pub(super) struct ParentLimits {
    pub(super) automatic_keep_alive: bool,
    max_requests_in_flight: usize,
    max_uses: u32,
    reusable_until: Option<Instant>,
    request_budget: H3RequestBudget,
    initial_requests: u32,
}

struct H3RequestBudget(AtomicU64);

impl H3RequestBudget {
    fn take(&self, count: u32) -> bool {
        let needed = u64::from(count);
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                if remaining == u64::MAX {
                    Some(remaining)
                } else {
                    remaining.checked_sub(needed)
                }
            })
            .is_ok()
    }

    fn give_back(&self, count: u32) {
        let _ = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                Some(remaining.saturating_add(u64::from(count)))
            });
    }
}

impl ParentLimits {
    fn requests_for(&self, admission: Admission) -> u32 {
        if admission == Admission::PacketContinuation {
            1
        } else {
            self.initial_requests
        }
    }

    pub(super) fn exhausted(&self) -> bool {
        self.request_budget.0.load(Ordering::Acquire) == 0
            || self
                .reusable_until
                .is_some_and(|deadline| Instant::now() >= deadline)
    }

    pub(super) fn permits_carrier_reuse(&self, state: &Activity) -> bool {
        (self.max_uses == 0 || state.admitted < u64::from(self.max_uses))
            && !self.exhausted()
            && self.request_budget.0.load(Ordering::Acquire) >= u64::from(self.initial_requests)
    }

    pub(super) fn allows(&self, state: &Activity, admission: Admission) -> bool {
        let packet = admission.has_packet();
        let requests = self.requests_for(admission);
        let spare = usize::from(state.h3_packet_writers != 0 && state.h3_posts == 0 && !packet);
        let requested = state.h3_requests.saturating_add(requests as usize + spare);
        requested <= self.max_requests_in_flight
            && (self.max_uses == 0 || state.admitted < u64::from(self.max_uses))
            && !self.exhausted()
            && self.request_budget.0.load(Ordering::Acquire) >= u64::from(requests)
    }

    pub(super) fn admit(&self, state: &mut Activity, admission: Admission) -> bool {
        let requests = self.requests_for(admission);
        if !self.allows(state, admission) || !self.request_budget.take(requests) {
            return false;
        }
        state.admitted = state.admitted.saturating_add(1);
        state.h3_requests += requests as usize;
        if admission.has_packet() {
            state.h3_packet_writers += 1;
            state.h3_posts += 1;
        }
        true
    }

    pub(super) fn stream_slots(&self, parent: &Arc<Parent>, admission: Admission) -> StreamSlots {
        let packet = admission.has_packet();
        let requests = self.requests_for(admission) - u32::from(packet);
        let submitted = Arc::new(AtomicBool::new(false));
        StreamSlots {
            fixed: requests,
            parked: OnceLock::new(),
            unsubmitted: requests,
            writer: packet.then(|| H3PacketWriter {
                parent: Arc::clone(parent),
                flow_submitted: Arc::clone(&submitted),
                held: true,
                submitted: false,
                registered: true,
            }),
            submitted,
        }
    }
}

pub(super) struct StreamSlots {
    fixed: u32,
    parked: OnceLock<Arc<AtomicBool>>,
    unsubmitted: u32,
    submitted: Arc<AtomicBool>,
    pub(super) writer: Option<H3PacketWriter>,
}

impl StreamSlots {
    pub(super) fn track_mux(&self, facts: &crate::vless_raw_state::RawSessionFacts, parent: &Arc<Parent>) {
        facts.observe_mux_load(|| {
            let parked = Arc::downgrade(self.parked.get_or_init(Arc::default));
            let fixed = self.fixed as usize;
            let owner = Arc::downgrade(parent);
            move |empty| {
                if let Some(parent) = owner.upgrade() {
                    // Upgrading the weak reference and releasing the reservation
                    // share the activity gate, including packet parent rotation.
                    parent.activity.send_if_modified(|activity| {
                        let Some(marker) = parked.upgrade() else { return false };
                        if marker.swap(empty, Ordering::Relaxed) == empty {
                            return false;
                        }
                        activity.parked.transition(empty, fixed);
                        true
                    });
                }
            }
        });
    }

    pub(super) fn submit(&mut self) {
        debug_assert!(self.unsubmitted != 0);
        self.unsubmitted -= 1;
        self.submitted.store(true, Ordering::Release);
    }

    pub(super) fn release(&mut self, limits: &ParentLimits, state: &mut Activity) {
        if self.parked.take().is_some_and(|marker| marker.load(Ordering::Relaxed)) {
            state.parked.release(self.fixed as usize);
        }
        limits.request_budget.give_back(self.unsubmitted);
        state.h3_requests -= self.fixed as usize;
        if !self.submitted.load(Ordering::Acquire) {
            state.admitted -= 1;
        }
    }
}

/// A packet writer keeps a shared progress slot, taking a request permit only while sending.
pub struct H3PacketWriter {
    parent: Arc<Parent>,
    flow_submitted: Arc<AtomicBool>,
    held: bool,
    submitted: bool,
    registered: bool,
}

impl H3PacketWriter {
    #[must_use]
    pub fn split_writer(&mut self) -> Self {
        debug_assert!(self.registered);
        self.registered = false;
        let mut writer = self.packet_request();
        writer.registered = true;
        writer
    }

    #[must_use]
    pub fn packet_request(&self) -> Self {
        Self {
            parent: Arc::clone(&self.parent),
            flow_submitted: Arc::clone(&self.flow_submitted),
            held: false,
            submitted: false,
            registered: false,
        }
    }

    /// Reserves an H3 packet request slot on the shared parent connection.
    ///
    /// # Errors
    /// Returns an I/O error if the parent connection closes, its lease is cancelled,
    /// or native H3 xmux limits are unavailable.
    pub async fn reserve(&mut self) -> io::Result<bool> {
        if self.held {
            return Ok(true);
        }
        let parent = &self.parent;
        let Some(limits) = parent.native_xmux.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing native H3 xmux limits on packet parent",
            ));
        };
        let mut changes = parent.activity.subscribe();
        loop {
            drop(changes.borrow_and_update());
            if parent.lease.is_revoked() {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            if limits.exhausted() {
                return Ok(false);
            }
            if parent.conn.close_reason().is_some() {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            if parent.activity.send_if_modified(|activity| {
                if activity.retired
                    || activity.h3_requests >= limits.max_requests_in_flight
                    || !limits.request_budget.take(1)
                {
                    return false;
                }
                activity.parked.busy();
                activity.h3_requests += 1;
                activity.h3_posts += 1;
                true
            }) {
                self.held = true;
                return Ok(true);
            }
            tokio::select! {
                () = parent.lease.cancelled_by(crate::NetworkOwnerKind::QuicParent) => return Err(io::ErrorKind::ConnectionAborted.into()),
                _ = parent.conn.closed() => return Err(io::ErrorKind::ConnectionAborted.into()),
                result = changes.changed() => result.map_err(|_| io::ErrorKind::ConnectionAborted)?,
            }
        }
    }

    pub fn submit(&mut self) {
        debug_assert!(self.held && !self.submitted);
        self.submitted = true;
        self.flow_submitted.store(true, Ordering::Release);
    }

}

impl Drop for H3PacketWriter {
    fn drop(&mut self) {
        let limits = self.parent.native_xmux.as_ref();
        self.parent.activity.send_modify(|state| {
            state.h3_packet_writers = state
                .h3_packet_writers
                .saturating_sub(usize::from(self.registered));
            if self.held {
                state.h3_requests = state.h3_requests.saturating_sub(1);
                state.h3_posts = state.h3_posts.saturating_sub(1);
                if !self.submitted
                    && let Some(limits) = limits
                {
                    limits.request_budget.give_back(1);
                }
                if state.streams == 0 && state.h3_requests == 0 {
                    state.idle_until = self.parent.idle_deadline();
                }
            }
        });
    }
}

impl NativeXmux {
    pub(super) fn new(config: NativeXmuxPlan, requests_per_flow: u32) -> Self {
        Self {
            parents: Mutex::new(Vec::new()),
            config,
            requests_per_flow,
            topology: OnceLock::new(),
        }
    }

    fn topology(&self) -> Result<&Topology, VlessRawFailure> {
        self.topology
            .get_or_init(|| {
                let NativeXmuxCapacity::Multiplexed {
                    max_connections,
                    max_streams_per_connection,
                } = self.config.capacity
                else {
                    return Err(weneed_xhttp::xhttp_packet_request::PacketRequestBuildError::InvalidRequestPlan);
                };
                let max_requests_in_flight = if max_streams_per_connection == 0 {
                    usize::MAX
                } else {
                    max_streams_per_connection as usize
                };
                Ok(Topology {
                    budget: ConnectionBudget::bounded(sample_native_xmux(max_connections)?),
                    scale_up: sample_native_xmux(self.config.scale_up_streams)? as usize,
                    max_requests_in_flight,
                })
            })
            .as_ref()
            .map_err(|_| failure(Phase::Connect, Kind::Internal))
    }

    pub(super) fn prefer_new(&self, least_loaded: Option<usize>) -> Result<bool, VlessRawFailure> {
        let topology = self.topology()?;
        let movable =
            least_loaded.is_none_or(|active| topology.scale_up > 0 && active >= topology.scale_up);
        Ok(movable
            && topology
                .budget
                .as_ref()
                .is_none_or(|budget| budget.has_room()))
    }

    pub(super) async fn new_parent(
        &self,
        wait: bool,
    ) -> Result<(Option<ConnectionPermit>, ParentLimits), VlessRawFailure> {
        let topology = self.topology()?;
        let permit = match &topology.budget {
            Some(budget) if wait => Some(budget.wait_reserve().await),
            Some(budget) => Some(
                budget
                    .reserve()
                    .ok_or_else(|| failure(Phase::Connect, Kind::Io(io::ErrorKind::WouldBlock)))?,
            ),
            None => None,
        };
        let sample =
            |range| sample_native_xmux(range).map_err(|_| failure(Phase::Connect, Kind::Internal));
        let max_uses = sample(self.config.max_reuse_times)?;
        let max_requests = sample(self.config.max_requests)?;
        let seconds = sample(self.config.max_reusable_secs)?;
        let reusable_until = if seconds == 0 {
            None
        } else {
            Some(
                Instant::now()
                    .checked_add(Duration::from_secs(u64::from(seconds)))
                    .ok_or_else(|| failure(Phase::Connect, Kind::Internal))?,
            )
        };
        Ok((
            permit,
            ParentLimits {
                automatic_keep_alive: self.config.configured_keep_alive_secs.is_none(),
                max_requests_in_flight: topology.max_requests_in_flight,
                max_uses,
                reusable_until,
                request_budget: H3RequestBudget(AtomicU64::new(if max_requests == 0 {
                    u64::MAX
                } else {
                    u64::from(max_requests)
                })),
                initial_requests: self.requests_per_flow,
            },
        ))
    }
}
