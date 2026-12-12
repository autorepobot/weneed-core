// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Global QUIC connection buffer memory budget tracker (`general.limits.quic.maxMemoryBytes`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Global QUIC connection buffer memory budget tracker (`general.limits.quic.maxMemoryBytes`).
#[derive(Debug)]
pub struct QuicMemoryBudget {
    limit_bytes: AtomicU64,
    used_bytes: AtomicU64,
}

/// RAII reservation held while a QUIC connection owns receive/send window budgets.
#[derive(Debug)]
pub struct QuicMemoryGuard {
    budget: Arc<QuicMemoryBudget>,
    reserved_bytes: u64,
}

impl QuicMemoryBudget {
    /// Creates a new memory budget (`limit_bytes == 0` disables capping while still tracking usage).
    #[must_use]
    pub fn new(limit_bytes: u64) -> Arc<Self> {
        Arc::new(Self {
            limit_bytes: AtomicU64::new(limit_bytes),
            used_bytes: AtomicU64::new(0),
        })
    }

    pub fn set_limit_bytes(&self, limit_bytes: u64) {
        self.limit_bytes.store(limit_bytes, Ordering::Release);
    }

    #[must_use]
    pub fn limit_bytes(&self) -> u64 {
        self.limit_bytes.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes.load(Ordering::Acquire)
    }

    #[must_use]
    pub const fn connection_cost(conn_receive_window: u64, send_window: u64) -> u64 {
        let sum = conn_receive_window.saturating_add(send_window);
        if sum == 0 { 1 } else { sum }
    }

    /// Attempts to reserve `cost_bytes` against `limit_bytes`; returns `None` when exhausted.
    #[must_use]
    pub fn try_reserve(self: &Arc<Self>, cost_bytes: u64) -> Option<QuicMemoryGuard> {
        let cost = cost_bytes.max(1);
        let mut current = self.used_bytes.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(cost)?;
            let limit = self.limit_bytes.load(Ordering::Acquire);
            if limit > 0 && next > limit {
                return None;
            }
            match self.used_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(QuicMemoryGuard {
                        budget: Arc::clone(self),
                        reserved_bytes: cost,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for QuicMemoryGuard {
    fn drop(&mut self) {
        if self.reserved_bytes > 0 {
            self.budget
                .used_bytes
                .fetch_sub(self.reserved_bytes, Ordering::AcqRel);
        }
    }
}
