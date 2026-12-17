// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One bounded subscription per management stream. Event retention belongs to
//! the instance event bus. A blocked transport cannot accumulate extra events.

use std::time::Duration;

use tokio::time::{Interval, MissedTickBehavior};
use weneed_reality_server_flight::CancellationToken;

use super::{ApiEndpointState, ApiPhysicalListener, ConnSessionMeta};
use crate::event_bus::{EventDelivery, EventSubscription};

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
    pub(super) subscription: EventSubscription,
}

impl<'a> EventFeed<'a> {
    pub(super) fn new(access: StreamAccess<'a>, resume: Option<&Resume>) -> Self {
        let cursor = resume.map(|(boot, seq)| (boot.as_deref(), *seq));
        let subscription = access.state.bridge.event_bus.subscribe(cursor);
        Self {
            access,
            subscription,
        }
    }

    pub(super) async fn next(&mut self) -> Result<EventDelivery, StreamEnd> {
        tokio::select! {
            biased;
            end = self.access.closed() => Err(end),
            delivery = self.subscription.next() => {
                if self.access.check.is_some() {
                    self.access.check_current()?;
                }
                Ok(delivery)
            },
        }
    }
}

pub(super) struct StreamAccess<'a> {
    state: &'a ApiEndpointState,
    listener: Option<&'a ApiPhysicalListener>,
    meta: &'a ConnSessionMeta,
    stop: &'a CancellationToken,
    check: Option<Interval>,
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
            state,
            listener,
            meta,
            stop,
            check,
        }
    }

    pub(super) fn changed_gap(&self) -> EventDelivery {
        let seq = self.state.bridge.event_bus.current_seq().saturating_add(1);
        EventDelivery::Gap {
            reason: "authChanged",
            dropped_count: 0,
            from_seq: seq,
            next_seq: seq,
        }
    }

    fn check_current(&self) -> Result<(), StreamEnd> {
        #[cfg(unix)]
        if let Some(listener) = self.listener
            && !super::listener_io::enforce_unix_acl_tick(listener)
        {
            return Err(StreamEnd::Forbidden);
        }
        let live = self.listener.map(ApiPhysicalListener::current_state);
        let current = live.as_deref().unwrap_or(self.state);
        if self.meta.still_authorized(current) {
            Ok(())
        } else if current.acl_revoked {
            Err(StreamEnd::Forbidden)
        } else {
            Err(StreamEnd::Unauthorized)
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
        let stop = self.stop;
        let revoke = &self.state.auth_revoke;
        tokio::select! {
            biased;
            () = stop.cancelled() => StreamEnd::Stopped,
            () = revoke.cancelled() => StreamEnd::Revoked,
            ended = self.changed() => ended,
        }
    }
}
