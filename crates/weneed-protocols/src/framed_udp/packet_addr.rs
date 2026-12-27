// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Packet-address associations admit a destination per datagram. Keep all
//! buckets alive for late replies while the stream still permits writes.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host, Network};
use weneed_vmess_wire::{decode_packet_addr, encode_packet_addr};

use super::{
    Association, AsyncRawSocksSessionReport, Channel, Delivery, RelayEnd,
    UploadEnd, control,
};
use crate::adaptive_udp_nat_pool::{AdaptiveUdpNatConfig, AdaptiveUdpNatPool};
use weneed_platform_net::connection_budget::InboundUdpSessionPermit;
use crate::connection_policy::sleep_until_optional;
use crate::udp_hooks::submission::credit::Unclaimed;

mod targets;
use targets::Targets;

/// Protocol adapters retain incomplete framing if another direction wins
/// the select. Only a clean boundary may return None.
pub(crate) trait Addressed: Send {
    fn shutdown(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    fn payload_limit(&self) -> Option<usize> {
        None
    }
    fn receive(&mut self, ended: bool)
        -> impl Future<Output = io::Result<Option<(Destination, Vec<u8>)>>> + Send;
    fn reply(&mut self, source: &Destination, data: &[u8])
        -> impl Future<Output = io::Result<Delivery>> + Send;
}

struct PacketAddress<'a, C>(&'a mut C);

impl<C: Channel> Addressed for PacketAddress<'_, C> {
    async fn shutdown(&mut self) -> io::Result<()> {
        self.0.shutdown().await
    }

    async fn receive(&mut self, ended: bool) -> io::Result<Option<(Destination, Vec<u8>)>> {
        let Some(data) = self.0.receive(ended).await? else { return Ok(None) };
        let (address, payload) = decode_packet_addr(&data).map_err(|_| io::ErrorKind::InvalidData)?;
        let target = Destination::new(Network::Udp, Host::Ip(address.ip().to_canonical()), address.port());
        Ok(Some((target, payload.to_vec())))
    }

    async fn reply(&mut self, source: &Destination, data: &[u8]) -> io::Result<Delivery> {
        let Host::Ip(ip) = source.host() else { return Ok(Delivery::Rejected) };
        let source = SocketAddr::new(ip.to_canonical(), source.port());
        let encoded = encode_packet_addr(source, data);
        self.0.reply(&encoded).await
    }
}

impl Association<'_> {
    fn pool_config(
        &self,
        cancel: CancellationToken,
        permit: Option<InboundUdpSessionPermit>,
    ) -> AdaptiveUdpNatConfig {
        let endpoint = self.ingress.endpoint;
        let local = endpoint.socket_local();
        let local_addr = (!local.ip().is_unspecified() || local.port() != 0).then_some(local);
        AdaptiveUdpNatConfig::new(
            Arc::clone(self.udp),
            Some(Arc::clone(&self.ctx.services.resource_budgets)),
            Some(Arc::clone(self.ingress.identity)),
            endpoint.verified_client(),
            None,
            self.ingress.principal.clone(),
            self.ingress.nat,
            cancel,
        )
        .with_dns_hijack(self.udp.dns_hijack())
        .with_local_addr(local_addr)
        .with_capture_domain(endpoint.netns_capture_domain())
        .with_establishment_timeout(self.ctx.services.establishment_timeout)
        .with_source_rewritten(endpoint.is_source_rewritten())
        .with_session_permit(permit)
        .with_rate_limiter(self.ctx.policy.and_then(|p| p.rate_limiter().cloned()))
        .with_udp_idle_policy(self.udp_idle(None, None), None)
    }

    pub(super) async fn packet_addr(
        &self,
        channel: &mut impl Channel,
        permit: Option<InboundUdpSessionPermit>,
        report: &mut AsyncRawSocksSessionReport,
    ) -> RelayEnd {
        self.addressed(&mut PacketAddress(channel), permit, report).await
    }

    async fn submit_addressed(
        &self,
        channel: &mut impl Addressed,
        targets: &mut Targets,
        pool: &AdaptiveUdpNatPool,
        replies: &mut tokio::sync::mpsc::Receiver<crate::adaptive_udp_nat_pool::AdaptiveUdpReply>,
        (destination, payload, unclaimed): (Destination, Vec<u8>, &mut Unclaimed),
        report: &mut AsyncRawSocksSessionReport,
    ) -> Result<(), crate::SocksSessionError> {
        let bytes = payload.len() as u64;
        let mut upload = std::pin::pin!(pool.send_metered(
            destination, payload, unclaimed, self.control.admission(),
        ));
        loop {
            let reply = tokio::select! {
                biased;
                written = &mut upload => return targets.record(self, written, bytes, report),
                item = replies.recv() => item.ok_or_else(|| {
                    control::write_failure(&io::ErrorKind::BrokenPipe.into())
                })?,
            };
            let Some(pending) = targets.prepare_reply(reply, pool) else {
                continue;
            };
            self.control.check_admission()?;
            // Poll the same upload through backpressure in the opposite
            // direction. Account a confirmed upload immediately while
            // preserving a partially written reply until it settles.
            let mut delivery = std::pin::pin!(pending.send(channel));
            tokio::select! {
                biased;
                written = &mut upload => {
                    targets.record(self, written, bytes, report)?;
                    targets.delivered(delivery.await?);
                    return Ok(());
                }
                sent = &mut delivery => targets.delivered(sent?),
            }
        }
    }

    pub(super) async fn addressed(
        &self,
        channel: &mut impl Addressed,
        permit: Option<InboundUdpSessionPermit>,
        report: &mut AsyncRawSocksSessionReport,
    ) -> RelayEnd {
        let cancel = CancellationToken::new();
        let mut config = self.pool_config(cancel.clone(), permit);
        if let Some(limit) = channel.payload_limit() {
            config = config.with_max_payload_bytes(limit);
        }
        let (pool, mut replies) = AdaptiveUdpNatPool::new_with_write_idle(
            config,
            CancellationToken::new(),
        );
        let mut targets = Targets::default();
        let mut unclaimed = Unclaimed::default();
        let monitor_close = self.upload_end == UploadEnd::MonitorClose;
        let relay = self.control.run(std::pin::pin!(async {
            loop {
                let idle = pool.next_policy_idle_deadline();
                tokio::select! {
                    () = sleep_until_optional(targets.last_deadline()) => break,
                    () = sleep_until_optional(idle) => {
                        pool.evict_idle_by_policy().await;
                        if pool.is_session_idle_expired() {
                            break;
                        }
                    }
                    packet = replies.recv() => {
                        let Some(reply) = packet else { break };
                        self.control.check_admission()?;
                        if let Some(pending) = targets.prepare_reply(reply, &pool) {
                            targets.delivered(pending.send(channel).await?);
                        }
                    }
                    packet = channel.receive(targets.ended), if !targets.ended || monitor_close => {
                        let packet = packet.map_err(|e| control::read_failure(&e))?;
                        self.control.check_admission()?;
                        let Some((destination, payload)) = packet else {
                            if targets.ended || targets.active.is_empty() || self.upload_end == UploadEnd::Close {
                                break;
                            }
                            #[cfg(feature = "transport-xhttp")]
                            self.ctx.observer.transport_datagrams_drained();
                            targets.end_upload();
                            continue;
                        };
                        if destination.port() == 0 {
                            targets.reject(crate::TcpDispatchError::InvalidDestination);
                            continue;
                        }
                        // The selected bucket watches real activity. Keep a separate
                        // ceiling for establishment and a stuck unlimited writer.
                        let budget = self.ctx.services.establishment_timeout
                            .saturating_add(std::time::Duration::from_secs(5));
                        let hard = Instant::now().checked_add(budget).ok_or(
                            crate::SocksSessionError::Dispatch(crate::TcpDispatchError::DeadlineExceeded),
                        )?;
                        let submit = self.submit_addressed(
                            channel, &mut targets, &pool, &mut replies,
                            (destination, payload, &mut unclaimed), report,
                        );
                        control::transfer(Some(hard), std::pin::pin!(submit)).await??;
                    }
                }
            }
            targets.outcome()
        })).await;
        cancel.cancel();
        pool.close().await;
        // A ready writer receipt can outlive the transfer that was awaiting
        // it. Merge only completed bytes, without reopening a reply window.
        for (index, target) in targets.active {
            let mut traffic = target.traffic;
            traffic.up = traffic.up.saturating_add(unclaimed.take(index));
            self.account(index, &traffic, report);
        }
        for (index, bytes) in unclaimed.into_totals() {
            self.account(index, &super::Traffic { up: bytes, down: 0 }, report);
        }
        relay
    }
}
