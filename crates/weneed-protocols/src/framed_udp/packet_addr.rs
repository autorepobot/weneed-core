// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Packet-address associations admit a destination per datagram. Keep all
//! buckets alive for late replies while the stream still permits writes.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host, Network};
use weneed_vmess_wire::{decode_packet_addr, encode_packet_addr};

use super::{
    Association, AsyncRawSocksSessionReport, Channel, RelayEnd, Traffic, UploadEnd, control,
};
use crate::adaptive_udp_nat_pool::{AdaptiveUdpNatConfig, AdaptiveUdpNatPool};
use weneed_platform_net::connection_budget::InboundUdpSessionPermit;
use crate::connection_policy::sleep_until_optional;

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
        let cancel = CancellationToken::new();
        let (pool, mut replies) = AdaptiveUdpNatPool::new(self.pool_config(cancel.clone(), permit));
        let mut totals = BTreeMap::<usize, Traffic>::new();
        let mut tail = self.downlink(None);
        let monitor_close = self.upload_end == UploadEnd::MonitorClose;
        let relay = self.control.run(async {
            let mut last_reply = Instant::now();
            loop {
                let idle = pool.next_policy_idle_deadline();
                let ended = tail.upload_ended();
                tokio::select! {
                    () = sleep_until_optional(tail.deadline(last_reply)) => break,
                    () = sleep_until_optional(idle) => {
                        pool.evict_idle_by_policy().await;
                        if pool.is_session_idle_expired() {
                            break;
                        }
                    }
                    packet = replies.recv() => {
                        let Some(reply) = packet else { break };
                        let Host::Ip(ip) = reply.source.host() else { continue };
                        let source = SocketAddr::new(ip.to_canonical(), reply.source.port());
                        let data = encode_packet_addr(source, &reply.payload);
                        channel.reply(&data).await.map_err(|e| control::write_failure(&e))?;
                        last_reply = Instant::now();
                        let entry = totals.entry(reply.outbound_index).or_default();
                        entry.down = entry.down.saturating_add(reply.payload.len() as u64);
                    }
                    packet = channel.receive(ended), if !ended || monitor_close => {
                        let Some(data) = packet.map_err(|e| control::read_failure(&e))? else {
                            if ended || totals.is_empty() || self.upload_end == UploadEnd::Close {
                                break;
                            }
                            tail.end_upload(Instant::now());
                            continue;
                        };
                        let Ok((address, payload)) = decode_packet_addr(&data) else {
                            return Err(control::read_failure(&std::io::ErrorKind::InvalidData.into()));
                        };
                        if address.port() == 0 {
                            continue;
                        }
                        let destination = Destination::new(
                            Network::Udp, Host::Ip(address.ip().to_canonical()), address.port(),
                        );
                        // A per-destination denial must not close unrelated buckets.
                        if let Ok(outcome) = pool.send_to(destination, payload.to_vec()).await
                            && !outcome.blocked
                        {
                            let entry = totals.entry(outcome.outbound_index).or_default();
                            entry.up = entry.up.saturating_add(payload.len() as u64);
                        }
                    }
                }
            }
            Ok(())
        }).await;
        cancel.cancel();
        pool.close().await;
        for (index, traffic) in totals {
            self.account(index, &traffic, report);
        }
        relay
    }
}
