// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The pending upload frame belongs to the request, including every turn
//! spent serving replies or evicting idle destinations.

use std::collections::HashMap;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use crate::adaptive_udp_nat_pool::{AdaptiveUdpNatPool, AdaptiveUdpReply};
use crate::connection_policy::{PolicyRateLimiter, sleep_until_optional};
use crate::tuic::uot::{encode_addr_parser_dest, read_uot_length_packet, read_uot_multi_packet};
use crate::udp_hooks::UdpReader;

pub(super) struct Connected<'a> {
    receiver: UdpReader,
    limiter: Option<&'a PolicyRateLimiter>,
    idle: Option<Duration>,
    last_active: Instant,
    downloaded: u64,
}

impl<'a> Connected<'a> {
    pub(super) fn new(
        receiver: UdpReader,
        limiter: Option<&'a PolicyRateLimiter>,
        idle: Option<Duration>,
    ) -> Self {
        Self {
            receiver,
            limiter,
            idle,
            last_active: Instant::now(),
            downloaded: 0,
        }
    }

    pub(super) fn sent(&mut self) {
        self.last_active = Instant::now();
    }

    pub(super) fn downloaded(&self) -> u64 {
        self.downloaded
    }

    pub(super) async fn request(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        output: &mut (impl AsyncWrite + Unpin),
        cancel: &CancellationToken,
        sub_cancel: &CancellationToken,
    ) -> io::Result<Option<Vec<u8>>> {
        let frame = read_uot_length_packet(input);
        tokio::pin!(frame);
        loop {
            let deadline = self.idle.map(|d| self.last_active + d);
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(None),
                () = sub_cancel.cancelled() => return Ok(None),
                () = sleep_until_optional(deadline) => return Ok(None),
                up = &mut frame => return up.map(Some),
                dn = self.receiver.recv() => {
                    let Ok(packet) = dn else { return Ok(None) };
                    let Ok(size) = u16::try_from(packet.len()) else { continue };
                    if self.limiter.is_some_and(|limit| limit.try_consume_udp_download(packet.len()).is_err()) {
                        continue;
                    }
                    let mut reply = Vec::with_capacity(2 + packet.len());
                    reply.extend_from_slice(&size.to_be_bytes());
                    reply.extend_from_slice(&packet);
                    output.write_all(&reply).await?;
                    output.flush().await?;
                    self.last_active = Instant::now();
                    self.downloaded += packet.len() as u64;
                }
            }
        }
    }
}

pub(super) struct Routed<'a> {
    pool: &'a AdaptiveUdpNatPool,
    receiver: mpsc::Receiver<AdaptiveUdpReply>,
    downloaded: HashMap<usize, u64>,
    frame: Vec<u8>,
}

impl<'a> Routed<'a> {
    pub(super) fn new(
        pool: &'a AdaptiveUdpNatPool,
        receiver: mpsc::Receiver<AdaptiveUdpReply>,
    ) -> Self {
        Self {
            pool,
            receiver,
            downloaded: HashMap::new(),
            frame: Vec::with_capacity(2048),
        }
    }

    pub(super) fn into_totals(self) -> HashMap<usize, u64> {
        self.downloaded
    }

    pub(super) async fn request(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        output: &mut (impl AsyncWrite + Unpin),
        cancel: &CancellationToken,
        sub_cancel: &CancellationToken,
    ) -> io::Result<Option<(Destination, Vec<u8>)>> {
        let frame = read_uot_multi_packet(input);
        tokio::pin!(frame);
        loop {
            let deadline = self.pool.next_policy_idle_deadline();
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(None),
                () = sub_cancel.cancelled() => return Ok(None),
                () = sleep_until_optional(deadline) => {
                    self.pool.evict_idle_by_policy().await;
                    if self.pool.is_session_idle_expired() {
                        return Ok(None);
                    }
                }
                next = self.receiver.recv() => {
                    let Some(reply) = next else { return Ok(None) };
                    let Ok(size) = u16::try_from(reply.payload.len()) else { continue };
                    self.frame.clear();
                    if encode_addr_parser_dest(&mut self.frame, &reply.source).is_err() {
                        continue;
                    }
                    self.frame.extend_from_slice(&size.to_be_bytes());
                    self.frame.extend_from_slice(&reply.payload);
                    output.write_all(&self.frame).await?;
                    output.flush().await?;
                    *self.downloaded.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
                }
                up = &mut frame => return up.map(Some),
            }
        }
    }
}

#[cfg(test)]
mod tests;
