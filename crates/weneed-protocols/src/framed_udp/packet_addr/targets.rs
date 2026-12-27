// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-outbound admission, byte accounting and independent reply deadlines.

use std::collections::BTreeMap;
use tokio::time::Instant;
use super::{Addressed, Association, Delivery, control};
use crate::adaptive_udp_nat_pool::{AdaptiveUdpNatPool, AdaptiveUdpReply, AdaptiveUdpSendOutcome};
use crate::framed_udp::{AsyncRawSocksSessionReport, AsyncSocksSessionEvent, Downlink, Traffic, fixed};
use crate::udp_hooks::UdpDispatchError;
use crate::{SocksSessionError, TcpDispatchError};

pub(super) struct Target {
    pub(super) traffic: Traffic,
    tail: Downlink,
    last: Instant,
}

#[derive(Default)]
pub(super) struct Targets {
    pub(super) active: BTreeMap<usize, Target>,
    pub(super) ended: bool,
    rejection: Option<TcpDispatchError>,
}

impl Targets {
    pub(super) fn reject(&mut self, reason: TcpDispatchError) {
        if self.active.is_empty() {
            self.rejection.get_or_insert(reason);
        }
    }

    pub(super) fn record(
        &mut self,
        session: &Association<'_>,
        result: Result<AdaptiveUdpSendOutcome, UdpDispatchError>,
        bytes: u64,
        report: &mut AsyncRawSocksSessionReport,
    ) -> Result<(), SocksSessionError> {
        let index = match result {
            Ok(sent) if !sent.blocked && !sent.dropped => sent.outbound_index,
            Ok(_) => {
                self.reject(TcpDispatchError::RouteRejected);
                return Ok(());
            }
            Err(error) if error.is_packet_rejection() => {
                self.reject(TcpDispatchError::InvalidDestination);
                return Ok(());
            }
            Err(error) => {
                let failure = fixed::dispatch_error(error);
                if let SocksSessionError::Dispatch(cause @ (
                    TcpDispatchError::RouteDropped | TcpDispatchError::RouteRejected
                    | TcpDispatchError::InvalidDestination | TcpDispatchError::DnsNoAddress
                    | TcpDispatchError::DnsFailure | TcpDispatchError::RouteDns
                )) = failure {
                    self.reject(cause);
                    return Ok(());
                }
                return Err(failure);
            }
        };
        if self.active.is_empty() {
            session.ctx.observe(report, AsyncSocksSessionEvent::UploadReady);
        }
        let now = Instant::now();
        let target = self.active.entry(index).or_insert_with(|| Target {
            traffic: Traffic::default(),
            tail: session.downlink(Some(index)),
            last: now,
        });
        target.last = now;
        target.traffic.up = target.traffic.up.saturating_add(bytes);
        Ok(())
    }

    pub(super) fn outcome(&mut self) -> Result<(), SocksSessionError> {
        if self.active.is_empty() && let Some(cause) = self.rejection.take() {
            return Err(SocksSessionError::Dispatch(cause));
        }
        Ok(())
    }

    pub(super) fn end_upload(&mut self) {
        self.ended = true;
        let now = Instant::now();
        for target in self.active.values_mut() {
            target.tail.end_upload(now);
        }
    }

    pub(super) fn last_deadline(&self) -> Option<Instant> {
        if !self.ended {
            return None;
        }
        let mut latest = None;
        for entry in self.active.values() {
            // An unlimited outbound keeps only its own reply path open.
            let until = entry.tail.deadline(entry.last)?;
            latest = latest.max(Some(until));
        }
        latest
    }

    pub(super) fn prepare_reply(
        &self,
        reply: AdaptiveUdpReply,
        pool: &AdaptiveUdpNatPool,
    ) -> Option<PendingReply> {
        let entry = self.active.get(&reply.outbound_index)?;
        if entry.tail.deadline(entry.last).is_some_and(|at| Instant::now() >= at) {
            return None;
        }
        let now = Instant::now();
        let deadline = match (entry.tail.deadline(entry.last), pool.effective_session_idle().and_then(|d| now.checked_add(d))) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Some(PendingReply { reply, deadline })
    }

    pub(super) fn delivered(&mut self, sent: Option<Delivered>) {
        if let Some(Delivered { index, bytes }) = sent
            && let Some(entry) = self.active.get_mut(&index)
        {
            entry.last = Instant::now();
            entry.traffic.down = entry.traffic.down.saturating_add(bytes);
        }
    }
}

// No borrow of the traffic table may span a carrier write. Another
// destination can commit an upload while this reply still owns the wire.
pub(super) struct PendingReply {
    reply: AdaptiveUdpReply,
    deadline: Option<Instant>,
}

#[derive(Clone, Copy)]
pub(super) struct Delivered {
    index: usize,
    bytes: u64,
}

impl PendingReply {
    pub(super) async fn send(
        self,
        channel: &mut impl Addressed,
    ) -> Result<Option<Delivered>, SocksSessionError> {
        let send = channel.reply(&self.reply.source, &self.reply.payload);
        let delivered = control::transfer(self.deadline, send)
            .await?
            .map_err(|e| control::write_failure(&e))?;
        Ok((delivered == Delivery::Sent).then_some(Delivered {
            index: self.reply.outbound_index,
            bytes: self.reply.payload.len() as u64,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn an_active_route_cannot_renew_the_window_of_a_different_outbound() {
        let now = Instant::now();
        let mut targets = Targets::default();
        for (index, seconds) in [(1, 1), (2, 30)] {
            targets.active.insert(index, Target {
                traffic: Traffic::default(),
                tail: Downlink::new(Some(Duration::from_secs(seconds))),
                last: now,
            });
        }
        targets.end_upload();
        tokio::time::advance(Duration::from_secs(10)).await;
        targets.active.get_mut(&2).expect("second").last = Instant::now();
        let first = targets.active.get(&1).expect("first");
        assert_eq!(first.tail.deadline(first.last), Some(now + Duration::from_secs(1)));
        assert_eq!(targets.last_deadline(), Some(now + Duration::from_secs(40)));
    }

    #[test]
    fn a_stream_of_refusals_has_no_successful_upload_receipt() {
        let mut targets = Targets::default();
        targets.reject(TcpDispatchError::RouteRejected);
        targets.reject(TcpDispatchError::InvalidDestination);
        assert!(matches!(targets.outcome(), Err(SocksSessionError::Dispatch(TcpDispatchError::RouteRejected))));
    }
}
