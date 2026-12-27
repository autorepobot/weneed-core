// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A standalone XHTTP request can finish before its datagram replies.
//! The idle timer samples the last successful transfer without waking
//! a separate task on every packet.

use crate::connection_policy::{EffectiveStreamTimeouts, sleep_until_optional};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;
use weneed_config_adapter::MergedSessionPolicy;
use weneed_xhttp::upload_boundary::UploadBoundary;

pub(super) struct Replies {
    boundary: UploadBoundary,
    idle: Option<Duration>,
    downlink: Option<Duration>,
    last: Mutex<Instant>,
}

impl Replies {
    pub(super) fn new(boundary: UploadBoundary, limits: MergedSessionPolicy) -> Self {
        let timeouts = EffectiveStreamTimeouts::from_merged(limits);
        Self {
            boundary,
            idle: timeouts.udp_idle,
            downlink: timeouts.downlink_only,
            last: Mutex::new(Instant::now()),
        }
    }

    pub(super) fn progress(&self) {
        *self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    async fn wait(&self, end: Option<Instant>) {
        loop {
            let last = *self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let idle = self.idle.and_then(|limit| last.checked_add(limit));
            let tail = end.and_then(|at| last.max(at).checked_add(self.downlink?));
            let deadline = match (idle, tail) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if deadline.is_some_and(|at| Instant::now() >= at) {
                return;
            }
            sleep_until_optional(deadline).await;
        }
    }

    pub(super) async fn idle(&self) {
        self.wait(None).await;
    }

    pub(super) async fn after_upload(&self) {
        self.boundary.transport_datagrams_drained();
        self.wait(Some(Instant::now())).await;
    }
}
