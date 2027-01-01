// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An established association owns its writer until protocol termination.
//! Any in-flight packet may be interrupted, including a blocked reply enqueue.

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use weneed_config_adapter::NativeTunUdpNatPolicy;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host};

use super::{
    AdaptiveUdpReply, LogicalDestKey, PoolCounters, ProxyAssocDatagram, ProxyReplyReverseTable,
};
use crate::connection_policy::PolicyRateLimiter;
use super::upload::Upload;
use crate::udp_hooks::{
    ProtocolMultiTargetUdpReader, ProtocolMultiTargetUdpWriter, UdpDispatchError, UdpReader,
    UdpWriter,
};

pub(super) const CLOSE_LIMIT: Duration = Duration::from_secs(5);

pub(super) struct ReplyPath {
    pub lifetime: Option<super::ownership::Lifetime>,
    pub outbound_index: usize,
    pub aliases: super::super::aliases::ReplyScope,
    pub max_payload: usize,
    pub replies: mpsc::Sender<AdaptiveUdpReply>,
    pub counters: Arc<PoolCounters>,
    pub last_active: Arc<AtomicU64>,
    pub bucket_active: Option<Arc<AtomicU64>>,
    pub rate_limiter: Option<Arc<PolicyRateLimiter>>,
    pub created_at: Instant,
}

pub(super) enum FixedInput {
    Routed {
        target: LogicalDestKey,
        original: LogicalDestKey,
        packets: mpsc::Receiver<ProxyAssocDatagram>,
    },
    Fallback(mpsc::Receiver<Upload>),
}

impl FixedInput {
    async fn next(&mut self, counters: &PoolCounters) -> Option<Upload> {
        match self {
            Self::Routed { target, original, packets } => loop {
                let packet = packets.recv().await?;
                if LogicalDestKey::from_destination(&packet.effective_dest) == *target
                    && LogicalDestKey::from_destination(&packet.original_dest) == *original
                {
                    return Some(packet.payload);
                }
                // The dispatcher returned a fixed writer for a shared request.
                packet.payload.complete(&Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::InvalidDestination)));
                counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
            },
            Self::Fallback(packets) => packets.recv().await,
        }
    }
}

pub(super) struct AddressedInput {
    pub first: ProxyAssocDatagram,
    pub packets: mpsc::Receiver<ProxyAssocDatagram>,
    pub filtering: NativeTunUdpNatPolicy,
    pub domain_only: bool,
}

impl ReplyPath {
    pub(super) async fn unused(&self) {
        if let Some(lifetime) = &self.lifetime {
            lifetime.unused().await;
        } else {
            std::future::pending::<()>().await;
        }
    }

    // Only a pre-write refusal leaves the writer and all earlier replies usable.
    // A partially submitted frame, cancellation or I/O failure ends the association.
    fn sent(&self, result: Result<(), UdpDispatchError>) -> Result<bool, UdpDispatchError> {
        match result {
            Ok(()) => Ok(true),
            Err(error) if error.is_packet_rejection() => {
                self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    async fn deliver(&self, origin: Option<(Destination, bool)>, payload: Vec<u8>) -> bool {
        let Some((source, mapped)) = origin else {
            self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        };
        if !self.aliases.permits(&source) || payload.len() > self.max_payload
            || self
                .rate_limiter
                .as_ref()
                .is_some_and(|limiter| limiter.try_consume_udp_download(payload.len()).is_err())
        {
            self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let counter = if mapped {
            &self.counters.mapped_replies
        } else {
            &self.counters.unmapped_replies
        };
        counter.fetch_add(1, Ordering::Relaxed);
        let ns = super::super::duration_ns(self.created_at.elapsed());
        if let Some(active) = &self.bucket_active {
            active.fetch_max(ns, Ordering::Release);
        }
        self.last_active.fetch_max(ns, Ordering::Release);
        self.replies
            .send(AdaptiveUdpReply {
                source,
                payload,
                outbound_index: self.outbound_index,
            })
            .await
            .is_ok()
    }

    pub(super) async fn finish(&self, close: impl Future<Output = Result<(), UdpDispatchError>>) {
        match tokio::time::timeout(CLOSE_LIMIT, close).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                self.counters
                    .proxy_close_errors
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.counters
                    .proxy_close_timeouts
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(super) async fn fixed(
        self,
        cancel: &CancellationToken,
        mut input: FixedInput,
        first: Upload,
        source: Destination,
        mut reader: UdpReader,
        mut writer: UdpWriter,
    ) {
        let relay = async {
            let Ok(mut sent_any) = self.write_fixed(&mut writer, first).await else {
                return;
            };
            loop {
                tokio::task::consume_budget().await;
                tokio::select! {
                    packet = input.next(&self.counters) => {
                        let Some(data) = packet else { break };
                        let Ok(sent) = self.write_fixed(&mut writer, data).await else { break };
                        sent_any |= sent;
                    }
                    packet = reader.recv() => {
                        let Ok(data) = packet else { break };
                        let reply = sent_any.then(|| (source.clone(), true));
                        if !self.deliver(reply, data).await { break; }
                    }
                }
            }
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            () = self.unused() => {}
            () = relay => {}
        }
        drop(input);
        self.finish(writer.close()).await;
    }

    async fn write_fixed(
        &self,
        writer: &mut UdpWriter,
        packet: Upload,
    ) -> Result<bool, UdpDispatchError> {
        let Some(write) = packet.start() else {
            return Ok(false);
        };
        let result = packet.data.write(writer.send(&packet.data.bytes)).await;
        write.finish(&result);
        packet.complete(&result);
        self.sent(result)
    }

    pub(super) async fn addressed(
        self,
        cancel: &CancellationToken,
        mut input: AddressedInput,
        mut reader: Box<dyn ProtocolMultiTargetUdpReader>,
        mut writer: Box<dyn ProtocolMultiTargetUdpWriter>,
    ) {
        let relay = async {
            let mut table = ProxyReplyReverseTable::default();
            let mut next = Some(input.first);
            loop {
                tokio::task::consume_budget().await;
                if let Some(data) = next.take() {
                    if data.payload.data.abandoned() {
                        continue;
                    }
                    if !self.aliases.permits(&data.original_dest) {
                        data.payload.complete(&Err(UdpDispatchError::MappingWithdrawn));
                        self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if !table.permits(&data.original_dest, &data.effective_dest) {
                        data.payload.complete(&Err(UdpDispatchError::Unsupported));
                        self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Some(write) = data.payload.start() else { continue };
                    let send = writer.send_to(&data.effective_dest, &data.payload.data.bytes);
                    let result = data.payload.data.write(send).await;
                    write.finish(&result);
                    if result.is_ok() {
                        table.record_outbound(
                            &data.original_dest,
                            &data.effective_dest,
                            data.disable_domain_unmapping,
                        );
                    }
                    let outcome = self.sent(result.clone());
                    data.payload.complete(&result);
                    if outcome.is_err() {
                        break;
                    }
                }
                tokio::select! {
                    packet = input.packets.recv() => {
                        let Some(data) = packet else { break };
                        next = Some(data);
                    }
                    packet = reader.recv_with_addr() => {
                        let Ok((address, data)) = packet else { break };
                        let reply = table.resolve_reply(&address, input.filtering, input.domain_only);
                        if !self.deliver(reply, data).await { break; }
                    }
                }
            }
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            () = self.unused() => {}
            () = relay => {}
        }
        drop(input.packets);
        self.finish(writer.close()).await;
    }
}

pub(super) fn fixed_source(first: &ProxyAssocDatagram) -> Destination {
    if first.disable_domain_unmapping
        && matches!(first.original_dest.host(), Host::Domain(_))
        && matches!(first.effective_dest.host(), Host::Ip(_))
    {
        first.effective_dest.clone()
    } else {
        first.original_dest.clone()
    }
}
