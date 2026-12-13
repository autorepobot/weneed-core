// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Global QUIC connection buffer memory budget tracker (`general.limits.quic.maxMemoryBytes`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Lifetime counters on the shared budget, including previous reload generations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuicMemorySnapshot {
    pub limit_bytes: u64,
    pub used_bytes: u64,
    pub peak_used_bytes: u64,
    pub budget_waits_total: u64,
    pub rejected_total: u64,
}

/// Values observed by a failed reservation. Retries may still succeed.
#[derive(Clone, Copy, Debug)]
pub struct QuicMemoryDenial {
    cost: u64,
    used: u64,
    limit: u64,
}

/// Global QUIC connection buffer memory budget tracker (`general.limits.quic.maxMemoryBytes`).
#[derive(Debug)]
pub struct QuicMemoryBudget {
    limit_bytes: AtomicU64,
    used_bytes: AtomicU64,
    peak_used_bytes: AtomicU64,
    budget_waits_total: AtomicU64,
    rejected_total: AtomicU64,
    last_warning: Mutex<Option<Instant>>,
    logger: Mutex<std::sync::Weak<crate::LogRuntime>>,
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
            peak_used_bytes: AtomicU64::new(0),
            budget_waits_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
            last_warning: Mutex::new(None),
            logger: Mutex::default(),
            used_bytes: AtomicU64::new(0),
        })
    }

    pub fn set_logger(&self, logger: &Arc<crate::LogRuntime>) {
        *self
            .logger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::downgrade(logger);
    }

    fn warn(&self, message: &str) {
        let logger = self
            .logger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .upgrade();
        if let Some(logger) = logger {
            logger.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Warn,
                "quic.memory",
                message,
            );
        } else {
            eprintln!("WARN [quic.memory] {message}");
        }
    }

    pub fn set_limit_bytes(&self, limit_bytes: u64) {
        let previous = self.limit_bytes.swap(limit_bytes, Ordering::AcqRel);
        let used = self.used_bytes();
        if previous != limit_bytes && limit_bytes != 0 && used > limit_bytes {
            self.warn(&format!(
                "QUIC budget changed with used_bytes={used} above limit_bytes={limit_bytes}. Existing reservations remain charged and new reservations must fit."
            ));
        }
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
        weneed_config_adapter::quic_window_bytes(conn_receive_window, send_window)
    }

    #[must_use]
    pub fn snapshot(&self) -> QuicMemorySnapshot {
        let used_bytes = self.used_bytes();
        QuicMemorySnapshot {
            limit_bytes: self.limit_bytes(),
            used_bytes,
            // A successful CAS can be visible before its high-water update.
            peak_used_bytes: self.peak_used_bytes.load(Ordering::Relaxed).max(used_bytes),
            budget_waits_total: self.budget_waits_total.load(Ordering::Relaxed),
            rejected_total: self.rejected_total.load(Ordering::Relaxed),
        }
    }

    pub fn record_wait(&self) {
        self.budget_waits_total.fetch_add(1, Ordering::Relaxed);
    }

    fn warning_due(&self, now: Instant) -> bool {
        let Ok(mut last) = self.last_warning.try_lock() else {
            return false;
        };
        if last.is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(5)) {
            return false;
        }
        *last = Some(now);
        true
    }

    /// Only the owner of the final admission decision may report a rejection.
    pub fn record_rejection(
        &self,
        denied: QuicMemoryDenial,
        protocol: &str,
        role: &str,
        tag: &str,
    ) {
        let total = self
            .rejected_total
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if self.warning_due(Instant::now()) {
            let QuicMemoryDenial { cost, used, limit } = denied;
            self.warn(&format!(
                "QUIC memory limit reached protocol={protocol} role={role} tag={tag:?} cost_bytes={cost} used_bytes={used} limit_bytes={limit} rejected_total={total}"
            ));
        }
    }

    #[must_use]
    pub fn admit_inbound(
        self: &Arc<Self>,
        cost: u64,
        protocol: &str,
        listener: Option<&crate::connection_budget::ConnectionBudget>,
    ) -> Option<QuicMemoryGuard> {
        let tag = listener.map_or(
            "<unnamed>",
            crate::connection_budget::ConnectionBudget::listener_tag,
        );
        self.admit(cost, protocol, "server", tag)
    }

    /// For admissions without any remaining retry or reuse opportunity.
    #[must_use]
    pub fn admit(
        self: &Arc<Self>,
        cost: u64,
        protocol: &str,
        role: &str,
        tag: &str,
    ) -> Option<QuicMemoryGuard> {
        self.reserve(cost)
            .inspect_err(|&denied| self.record_rejection(denied, protocol, role, tag))
            .ok()
    }

    /// Attempts to reserve `cost_bytes` against `limit_bytes`; returns `None` when exhausted.
    #[must_use]
    pub fn try_reserve(self: &Arc<Self>, cost_bytes: u64) -> Option<QuicMemoryGuard> {
        self.reserve(cost_bytes).ok()
    }

    /// # Errors
    /// Returns the observed reservation values when the cap or byte counter would overflow.
    pub fn reserve(self: &Arc<Self>, cost_bytes: u64) -> Result<QuicMemoryGuard, QuicMemoryDenial> {
        let cost = cost_bytes.max(1);
        let mut current = self.used_bytes.load(Ordering::Acquire);
        loop {
            let limit = self.limit_bytes.load(Ordering::Acquire);
            let denied = QuicMemoryDenial {
                cost,
                used: current,
                limit,
            };
            let next = current.checked_add(cost).ok_or(denied)?;
            if limit > 0 && next > limit {
                return Err(denied);
            }
            match self.used_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.peak_used_bytes.fetch_max(next, Ordering::Relaxed);
                    return Ok(QuicMemoryGuard {
                        budget: Arc::clone(self),
                        reserved_bytes: cost,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

#[test]
fn quic_memory_reports_only_terminal_failures_and_preserves_high_water_on_reload() {
    let budget = QuicMemoryBudget::new(0);
    let guard = budget.try_reserve(80).unwrap();
    budget.set_limit_bytes(40);
    let denied = budget.reserve(20).unwrap_err();
    assert_eq!((denied.cost, denied.used, denied.limit), (20, 80, 40));
    assert_eq!(budget.snapshot().rejected_total, 0);
    drop(guard);
    let second = budget.admit(40, "quic", "server", "in").unwrap();
    let now = Instant::now();
    assert!(budget.warning_due(now));
    assert!(!budget.warning_due(now + Duration::from_millis(4999)));
    assert!(budget.warning_due(now + Duration::from_secs(5)));
    for _ in 0..3 {
        assert!(budget.admit(1, "quic", "server", "in").is_none());
    }
    budget.set_limit_bytes(0);
    drop(second);
    assert_eq!(
        budget.snapshot(),
        QuicMemorySnapshot {
            peak_used_bytes: 80,
            rejected_total: 3,
            ..QuicMemorySnapshot::default()
        }
    );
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
