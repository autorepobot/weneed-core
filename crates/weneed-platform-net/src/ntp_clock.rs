// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared atomic in-process NTP-adjusted clock primitives.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

/// Seconds between NTP epoch (1900-01-01) and Unix epoch (1970-01-01).
pub const NTP_UNIX_OFFSET_SECS: u64 = 2_208_988_800;

/// Current host wall clock in Unix milliseconds without NTP adjustment.
#[must_use]
pub fn system_now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Redacted read-only NTP state snapshot for CLI and control APIs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NtpSnapshot {
    pub enabled: bool,
    pub synced: bool,
    pub offset_ms: i64,
    pub last_sync_unix_ms: Option<i64>,
    pub last_rtt_ms: Option<u64>,
    pub sync_count: u64,
    pub failure_count: u64,
}

/// Shared atomic in-process clock offset updated by NTP synchronization.
pub struct NtpClock {
    enabled: AtomicBool,
    synced: AtomicBool,
    offset_ms: AtomicI64,
    has_sync_unix_ms: AtomicBool,
    last_sync_unix_ms: AtomicI64,
    has_rtt_ms: AtomicBool,
    last_rtt_ms: AtomicU64,
    sync_count: AtomicU64,
    failure_count: AtomicU64,
    notify: Notify,
}

impl Default for NtpClock {
    fn default() -> Self {
        Self::new(false)
    }
}

impl std::fmt::Debug for NtpClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NtpClock")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl NtpClock {
    #[must_use]
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            synced: AtomicBool::new(false),
            offset_ms: AtomicI64::new(0),
            has_sync_unix_ms: AtomicBool::new(false),
            last_sync_unix_ms: AtomicI64::new(0),
            has_rtt_ms: AtomicBool::new(false),
            last_rtt_ms: AtomicU64::new(0),
            sync_count: AtomicU64::new(0),
            failure_count: AtomicU64::new(0),
            notify: Notify::new(),
        }
    }

    /// Adjusted Unix timestamp in milliseconds (`host_wall_ms + offset_ms`).
    #[must_use]
    pub fn now_unix_ms(&self) -> i64 {
        let offset = if self.enabled.load(Ordering::Acquire) {
            self.offset_ms.load(Ordering::Acquire)
        } else {
            0
        };
        system_now_unix_ms().saturating_add(offset)
    }

    #[must_use]
    pub fn offset_ms(&self) -> i64 {
        self.offset_ms.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn now_unix_secs(&self) -> u64 {
        u64::try_from(self.now_unix_ms().div_euclid(1000)).unwrap_or(0)
    }

    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        if !enabled {
            self.offset_ms.store(0, Ordering::Release);
            self.synced.store(false, Ordering::Release);
            self.has_sync_unix_ms.store(false, Ordering::Release);
            self.has_rtt_ms.store(false, Ordering::Release);
        }
        self.notify.notify_waiters();
    }

    pub fn apply_sample(&self, offset_ms: i64, sync_unix_ms: i64, rtt_ms: u64) {
        self.enabled.store(true, Ordering::Release);
        self.offset_ms.store(offset_ms, Ordering::Release);
        self.last_sync_unix_ms
            .store(sync_unix_ms, Ordering::Release);
        self.has_sync_unix_ms.store(true, Ordering::Release);
        self.last_rtt_ms.store(rtt_ms, Ordering::Release);
        self.has_rtt_ms.store(true, Ordering::Release);
        self.synced.store(true, Ordering::Release);
        self.sync_count.fetch_add(1, Ordering::Relaxed);
        self.notify.notify_waiters();
    }

    pub fn record_failure(&self) {
        self.failure_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn copy_state_from(&self, prev: &Self) {
        if !self.enabled.load(Ordering::Acquire) || !prev.enabled.load(Ordering::Acquire) {
            return;
        }
        let snap = prev.snapshot();
        if snap.synced {
            self.offset_ms.store(snap.offset_ms, Ordering::Release);
            if let Some(ts) = snap.last_sync_unix_ms {
                self.last_sync_unix_ms.store(ts, Ordering::Release);
                self.has_sync_unix_ms.store(true, Ordering::Release);
            }
            if let Some(rtt) = snap.last_rtt_ms {
                self.last_rtt_ms.store(rtt, Ordering::Release);
                self.has_rtt_ms.store(true, Ordering::Release);
            }
            self.synced.store(true, Ordering::Release);
            self.notify.notify_waiters();
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> NtpSnapshot {
        NtpSnapshot {
            enabled: self.enabled.load(Ordering::Acquire),
            synced: self.synced.load(Ordering::Acquire),
            offset_ms: self.offset_ms.load(Ordering::Acquire),
            last_sync_unix_ms: self
                .has_sync_unix_ms
                .load(Ordering::Acquire)
                .then(|| self.last_sync_unix_ms.load(Ordering::Acquire)),
            last_rtt_ms: self
                .has_rtt_ms
                .load(Ordering::Acquire)
                .then(|| self.last_rtt_ms.load(Ordering::Acquire)),
            sync_count: self.sync_count.load(Ordering::Relaxed),
            failure_count: self.failure_count.load(Ordering::Relaxed),
        }
    }
}
