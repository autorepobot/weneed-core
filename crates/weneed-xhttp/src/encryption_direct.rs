// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Directional Direct requests for the inner VLESS Encryption record
/// layer (batch 2 Vision×Encryption). The flags mirror
/// `RealityDirectControl`, but the commit point is the Encryption record
/// codec owned by the async session halves: a completed transition ends only
/// that direction's record AEAD. The XOR mask offset, the underlying
/// transport and any outer Reality TLS stay with the original IO owner; a
/// request never propagates to `RealityDirectControl` or the physical
/// socket.
///
/// The write request is not permission to discard queued ciphertext: the
/// writer drains the facade and flushes the transport through the old stack
/// before it commits the direct write mode.
#[derive(Clone, Debug, Default)]
pub struct EncryptionDirectControl(Arc<EncryptionDirectRequests>);

#[derive(Debug, Default)]
struct EncryptionDirectRequests {
    read: AtomicBool,
    write: AtomicBool,
    read_committed: AtomicBool,
    write_committed: AtomicBool,
    raw_read_bytes: AtomicU64,
    raw_write_accepted_bytes: AtomicU64,
}

/// Metadata only. Exact joint values are required after the IO owner stops.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EncryptionDirectSnapshot {
    pub read_committed: bool,
    pub write_committed: bool,
    pub raw_read_bytes: u64,
    pub raw_write_accepted_bytes: u64,
}

impl EncryptionDirectControl {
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
    pub fn snapshot(&self) -> EncryptionDirectSnapshot {
        EncryptionDirectSnapshot {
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
}
