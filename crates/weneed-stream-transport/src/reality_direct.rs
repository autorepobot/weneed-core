// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Directional requests issued only after the Vision delivery/write barriers.
///
/// Creating a handle is the authenticated transport owner's responsibility.
/// The flags never move the socket or Rustls state to a second owner. In
/// particular, the write request is not permission to discard queued TLS:
/// the owner must flush that output before it commits the raw write mode.
#[derive(Clone, Debug, Default)]
pub struct RealityDirectControl(Arc<RealityDirectRequests>);

#[derive(Debug, Default)]
struct RealityDirectRequests {
    read: AtomicBool,
    write: AtomicBool,
    read_committed: AtomicBool,
    write_committed: AtomicBool,
    raw_read_bytes: AtomicU64,
    raw_write_accepted_bytes: AtomicU64,
}

/// Metadata only. Exact joint values are required after the IO owner stops.
#[cfg(feature = "experimental-vless-raw-async")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RealityDirectSnapshot {
    pub read_committed: bool,
    pub write_committed: bool,
    pub raw_read_bytes: u64,
    pub raw_write_accepted_bytes: u64,
}

impl RealityDirectControl {
    pub fn commit_read(&self) {
        self.0.read_committed.store(true, Ordering::Release);
    }

    pub fn commit_write(&self) {
        self.0.write_committed.store(true, Ordering::Release);
    }

    pub fn raw_read_add(&self, count: usize) {
        self.0
            .raw_read_bytes
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub fn raw_write_accepted_add(&self, count: usize) {
        self.0
            .raw_write_accepted_bytes
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn snapshot(&self) -> RealityDirectSnapshot {
        RealityDirectSnapshot {
            read_committed: self.0.read_committed.load(Ordering::Acquire),
            write_committed: self.0.write_committed.load(Ordering::Acquire),
            raw_read_bytes: self.0.raw_read_bytes.load(Ordering::Relaxed),
            raw_write_accepted_bytes: self.0.raw_write_accepted_bytes.load(Ordering::Relaxed),
        }
    }

    pub fn request_read(&self) {
        self.0.read.store(true, Ordering::Release);
    }

    pub fn request_write(&self) {
        self.0.write.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn read_requested(&self) -> bool {
        self.0.read.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn write_requested(&self) -> bool {
        self.0.write.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn write_committed(&self) -> bool {
        self.0.write_committed.load(Ordering::Acquire)
    }
}
