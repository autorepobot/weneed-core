// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One bounded subscription per management stream. Event retention belongs to
//! the instance event bus. A blocked transport cannot accumulate extra events.

use std::time::Duration;

use tokio::time::{Interval, MissedTickBehavior};
use weneed_reality_server_flight::CancellationToken;

use super::{ApiEndpointState, ApiPhysicalListener, ConnSessionMeta};
pub(crate) use crate::event_bus::EventRevocation as Revocation;
use crate::event_bus::{EventCheckpoint, EventDelivery, EventSubscription};

impl ApiEndpointState {
    pub(super) fn renew_revocation(&mut self) {
        self.auth_revoke = Revocation::for_bus(&self.bridge.event_bus);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamEnd {
    Stopped,
    Revoked,
    Unauthorized,
    Forbidden,
}

pub(super) type Resume = (Option<String>, u64);

pub(super) struct EventFeed<'a> {
    pub(super) access: StreamAccess<'a>,
    subscription: EventSubscription,
    progress: EventCheckpoint,
    peer_notifications: bool,
}

impl<'a> EventFeed<'a> {
    pub(super) fn new(access: StreamAccess<'a>, resume: Option<&Resume>) -> Self {
        let cursor = resume.map(|(boot, seq)| (boot.as_deref(), *seq));
        let subscription = access.owner.state.bridge.event_bus.subscribe(cursor);
        Self {
            access,
            progress: subscription.checkpoint(),
            subscription,
            peer_notifications: true,
        }
    }

    // Legacy log views have no operation receipt API. A peer change must
    // neither expose an identifier nor disconnect an unrelated subscriber.
    pub(super) fn for_logs(mut self) -> Self {
        self.peer_notifications = false;
        self
    }

    /// Call only after the complete local frame succeeded.
    pub(super) fn frame_written(&mut self) {
        self.progress.written(&self.subscription);
    }

    pub(super) fn changed_gap(&self) -> EventDelivery {
        let state = self.access.owner.state;
        self.progress
            .revoked_gap(state.auth_revoke.end_for(&state.bridge.event_bus))
    }

    pub(super) async fn next(&mut self) -> Result<EventDelivery, StreamEnd> {
        loop {
            let delivery = tokio::select! {
                biased;
                end = self.access.closed() => return Err(end),
                delivery = self.subscription.next() => delivery,
            };
            self.access.check_current()?;
            if matches!(&delivery, EventDelivery::Event(event) if event.kind == "operationChanged")
            {
                if !self.peer_notifications {
                    tokio::task::consume_budget().await;
                    continue;
                }
                if self.access.owner.state.operation_scope().is_none() {
                    return Err(StreamEnd::Forbidden);
                }
            }
            return Ok(delivery);
        }
    }
}

pub(super) struct StreamAccess<'a> {
    owner: StreamOwner<'a>,
    check: Option<Interval>,
}

#[derive(Clone, Copy)]
struct StreamOwner<'a> {
    state: &'a ApiEndpointState,
    listener: Option<&'a ApiPhysicalListener>,
    meta: &'a ConnSessionMeta,
    stop: &'a CancellationToken,
}

impl StreamOwner<'_> {
    fn check_current(self) -> Result<(), StreamEnd> {
        if self.stop.is_cancelled() {
            return Err(StreamEnd::Stopped);
        }
        if self.state.auth_revoke.is_cancelled() {
            return Err(StreamEnd::Revoked);
        }
        let live = self.listener.map(ApiPhysicalListener::current_state);
        let current = live.as_deref().unwrap_or(self.state);
        if self.meta.still_authorized(current) {
            return Ok(());
        }
        // Successful checks already verified the filesystem. On denial
        // record a changed Unix ACL for other sessions and reconnects.
        #[cfg(unix)]
        if let Some(listener) = self.listener
            && !super::listener_io::enforce_unix_acl_tick(listener)
        {
            return Err(StreamEnd::Forbidden);
        }
        if current.acl_revoked {
            Err(StreamEnd::Forbidden)
        } else if !self.meta.same_auth_epoch(current) {
            Err(StreamEnd::Revoked)
        } else {
            Err(StreamEnd::Unauthorized)
        }
    }
}

impl<'a> StreamAccess<'a> {
    pub(super) fn new(
        state: &'a ApiEndpointState,
        listener: Option<&'a ApiPhysicalListener>,
        meta: &'a ConnSessionMeta,
        stop: &'a CancellationToken,
    ) -> Self {
        let check = ConnSessionMeta::has_live_auth_checks(state).then(|| {
            let mut check = tokio::time::interval(Duration::from_millis(250));
            check.set_missed_tick_behavior(MissedTickBehavior::Delay);
            check
        });
        Self {
            owner: StreamOwner {
                state,
                listener,
                meta,
                stop,
            },
            check,
        }
    }

    pub(super) fn check_current(&self) -> Result<(), StreamEnd> {
        self.owner.check_current()
    }

    /// Poll the live owner on each write resumption. Flow control can unblock
    /// before the next periodic permission tick, including mid-frame.
    pub(super) async fn write(
        &mut self,
        output: impl Future<Output = std::io::Result<()>>,
    ) -> bool {
        let owner = self.owner;
        let mut output = std::pin::pin!(output);
        tokio::select! {
            biased;
            _ = self.closed() => false,
            sent = std::future::poll_fn(|cx| {
                if owner.check_current().is_err() {
                    return std::task::Poll::Ready(false);
                }
                output.as_mut().poll(cx).map(|result| result.is_ok())
            }) => sent,
        }
    }

    async fn changed(&mut self) -> StreamEnd {
        loop {
            let Some(check) = &mut self.check else {
                return std::future::pending().await;
            };
            check.tick().await;
            if let Err(end) = self.check_current() {
                return end;
            }
        }
    }

    pub(super) async fn closed(&mut self) -> StreamEnd {
        let stop = self.owner.stop;
        let revoke = &self.owner.state.auth_revoke;
        tokio::select! {
            biased;
            () = stop.cancelled() => StreamEnd::Stopped,
            () = revoke.cancelled() => StreamEnd::Revoked,
            ended = self.changed() => ended,
        }
    }
}
