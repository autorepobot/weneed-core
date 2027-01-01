// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An intercepted datagram has no upstream wire target. Charge the original
//! DNS endpoint once and keep the authenticated peer on each local query.
use super::super::super::stack::WgInboundUdpReply;
use super::super::udp_route::{Dedicated, DedicatedPacket};
use crate::connection_policy::PolicyRateLimiter;
use crate::udp_hooks::UdpTargetLease;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use weneed_dns::tun_dns::{DnsHijackContext, TunDns};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{OwnedInboundUser, SniffProtocol, SniffProtocolMask, sniff_udp_datagram};

#[cfg(test)]
mod tests;

pub(super) struct Exchange<'a> {
    pub(super) source: SocketAddr,
    pub(super) target: SocketAddr,
    pub(super) user: OwnedInboundUser,
    pub(super) alias: Option<&'a UdpTargetLease>,
    pub(super) replies: &'a WgInboundUdpReply,
    pub(super) limiter: Option<&'a PolicyRateLimiter>,
    pub(super) stop: &'a CancellationToken,
    pub(super) idle: Option<Duration>,
}

impl Exchange<'_> {
    fn current(&self) -> bool {
        self.alias.is_none_or(UdpTargetLease::is_current)
    }

    fn context(&self, packet: &[u8]) -> DnsHijackContext {
        let sniff_protocol = sniff_udp_datagram(packet, SniffProtocolMask::ALL)
            .filter(|matched| matched.protocol == SniffProtocol::Dns)
            .map(|matched| matched.protocol);
        DnsHijackContext {
            source: Some(self.source),
            target_port: Some(self.target.port()),
            inbound_user: Some(self.user.clone()),
            sniff_protocol,
            ..Default::default()
        }
    }

    pub(super) async fn transfer(
        self,
        resolver: &TunDns,
        mut destination: Dedicated,
        first: DedicatedPacket,
        incoming: &mut mpsc::Receiver<DedicatedPacket>,
        exhausted: impl Fn(),
    ) -> (u64, u64, bool) {
        let mut upload = 0u64;
        let mut download = 0u64;
        let mut next = Some(first);
        let mut last_active = Instant::now();
        loop {
            let packet = if let Some(packet) = next.take() {
                packet
            } else {
                let deadline = self
                    .idle
                    .and_then(|idle| last_active.checked_add(idle))
                    .unwrap_or_else(|| Instant::now() + Duration::from_hours(24));
                tokio::select! {
                    biased;
                    () = self.stop.cancelled() => break,
                    () = tokio::time::sleep_until(deadline), if self.idle.is_some() => return (upload, download, true),
                    item = incoming.recv() => match item {
                        Some(packet) => packet,
                        None => break,
                    }
                }
            };
            if !self.current() || self.stop.is_cancelled() {
                break;
            }
            let Some(grant) = destination.packet(&packet, self.limiter, &exhausted) else {
                continue;
            };
            grant.commit();
            let packet = packet.bytes();
            upload = upload.saturating_add(packet.len() as u64);
            last_active = Instant::now();
            let Some(reply) = resolver
                .query_datagram_with_context(self.context(packet), packet, self.stop)
                .await
            else {
                continue;
            };
            if !self.current() || self.stop.is_cancelled() {
                break;
            }
            let len = reply.len();
            if self
                .limiter
                .is_some_and(|limit| limit.try_consume_udp_download(len).is_err())
            {
                continue;
            }
            if self
                .replies
                .send_reply(self.target, self.source, reply)
                .await
                .is_err()
            {
                break;
            }
            download = download.saturating_add(len as u64);
            last_active = Instant::now();
        }
        (upload, download, false)
    }
}
