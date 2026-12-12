// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Numeric Reality outcomes and owners for the shared raw server driver.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::reality_server_async_buffer::{
    RealityHandshakeBufferSnapshot, RealityHandshakeBufferState,
};
use crate::reality_server_async_cpu::{RealityCpuSnapshot, RealityCpuState};

/// Reality-specific counters sampled alongside the raw executor snapshot.
/// Runtime snapshots are not transactions; terminal joins establish the
/// stable point at which the conservation identities must hold exactly.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RealityServerAsyncSnapshot {
    pub authenticated_started: usize,
    pub authenticated_completed: usize,
    pub authenticated_failed: usize,
    pub authenticated_cancelled: usize,
    pub fallback_started: usize,
    pub fallback_completed: usize,
    pub fallback_failed: usize,
    pub fallback_cancelled: usize,
    pub fallback_uplink_accepted_bytes: u64,
    pub fallback_downlink_accepted_bytes: u64,
    pub direct_read_committed: usize,
    pub direct_write_committed: usize,
    pub direct_raw_read_bytes: u64,
    pub direct_raw_write_accepted_bytes: u64,
    pub first_authenticated_failure: Option<Box<str>>,
    pub first_fallback_failure: Option<Box<str>>,
    pub cpu: Option<RealityCpuSnapshot>,
    pub buffers: RealityHandshakeBufferSnapshot,
}

#[derive(Default)]
struct RealityServerAsyncState {
    outcomes: Mutex<RealityServerAsyncSnapshot>,
    cpu: Mutex<Option<Arc<RealityCpuState>>>,
    buffers: Arc<RealityHandshakeBufferState>,
    fallback_uplink_accepted: AtomicU64,
    fallback_downlink_accepted: AtomicU64,
}

#[derive(Clone)]
pub struct RealityServerAsyncObserver(Arc<RealityServerAsyncState>);

impl Default for RealityServerAsyncObserver {
    fn default() -> Self {
        Self(Arc::new(RealityServerAsyncState {
            buffers: RealityHandshakeBufferState::new(),
            ..RealityServerAsyncState::default()
        }))
    }
}

impl RealityServerAsyncObserver {
    pub fn direct_finished(&self, direct: crate::reality_direct::RealityDirectSnapshot) {
        let mut outcomes = self.0.outcomes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        outcomes.direct_read_committed += usize::from(direct.read_committed);
        outcomes.direct_write_committed += usize::from(direct.write_committed);
        outcomes.direct_raw_read_bytes += direct.raw_read_bytes;
        outcomes.direct_raw_write_accepted_bytes += direct.raw_write_accepted_bytes;
    }

    #[must_use]
    pub fn buffers(&self) -> Arc<RealityHandshakeBufferState> {
        Arc::clone(&self.0.buffers)
    }

    pub fn install_cpu(&self, state: Arc<RealityCpuState>) {
        let mut slot = self
            .0
            .cpu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert!(slot.is_none());
        *slot = Some(state);
    }

    pub fn snapshot(&self) -> RealityServerAsyncSnapshot {
        let mut snapshot = self
            .0
            .outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        snapshot.cpu = self
            .0
            .cpu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|state| state.snapshot());
        snapshot.buffers = self.0.buffers.snapshot();
        snapshot.fallback_uplink_accepted_bytes =
            self.0.fallback_uplink_accepted.load(Ordering::Acquire);
        snapshot.fallback_downlink_accepted_bytes =
            self.0.fallback_downlink_accepted.load(Ordering::Acquire);
        snapshot
    }

    pub fn fallback_bytes_accepted(&self, downlink: bool, count: usize) {
        let counter = if downlink {
            &self.0.fallback_downlink_accepted
        } else {
            &self.0.fallback_uplink_accepted
        };
        counter.fetch_add(count as u64, Ordering::AcqRel);
    }

    pub fn started(&self, fallback: bool) {
        let mut counters = self
            .0
            .outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if fallback {
            counters.fallback_started += 1;
        } else {
            counters.authenticated_started += 1;
        }
    }

    pub fn completed(&self, fallback: bool) {
        let mut counters = self
            .0
            .outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if fallback {
            counters.fallback_completed += 1;
        } else {
            counters.authenticated_completed += 1;
        }
    }

    pub fn cancelled(&self, fallback: bool) {
        let mut counters = self
            .0
            .outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if fallback {
            counters.fallback_cancelled += 1;
        } else {
            counters.authenticated_cancelled += 1;
        }
    }

    pub fn failed(&self, fallback: bool, failure: &str) {
        let mut counters = self
            .0
            .outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = if fallback {
            counters.fallback_failed += 1;
            &mut counters.first_fallback_failure
        } else {
            counters.authenticated_failed += 1;
            &mut counters.first_authenticated_failure
        };
        if slot.is_none() {
            // Error descriptions can contain Unicode; truncate only at a
            // character boundary, keeping the single diagnostic bounded.
            let mut end = failure.len().min(4096);
            while !failure.is_char_boundary(end) {
                end -= 1;
            }
            *slot = Some(failure[..end].into());
        }
    }
}
