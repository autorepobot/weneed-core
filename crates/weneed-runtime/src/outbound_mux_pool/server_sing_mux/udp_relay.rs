// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent framed reads and writes on one server substream. The owner
//! keeps polling request EOF while a proxy send or response is blocked.

use super::{
    Address, Destination, SingMuxUdpStream, is_forbidden_nested_mux_vless_dest,
    is_forbidden_trojan_mux_vless_dest, route_dest_to_vless, vless_dest_to_route_udp,
};
use crate::outbound_mux_pool::{MUX_CHANNEL_CAP, MUX_DRAIN_LIMIT, server_udp};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};
use weneed_protocols::adaptive_udp_nat_pool::{AdaptiveUdpNatPool, AdaptiveUdpReply};
use weneed_protocols::connection_policy::{
    AdmittedPolicyWatch, PolicyRateLimiter, sleep_until_optional,
};
use weneed_protocols::udp_hooks::{UdpReader, UdpWriter};
use weneed_reality_server_flight::CancellationToken;
use weneed_transport_core::diag_observe::note_lifecycle_event;

type Packet = (Destination, Vec<u8>);

pub(super) enum Route {
    Addressed {
        pool: Arc<AdaptiveUdpNatPool>,
        replies: mpsc::Receiver<AdaptiveUdpReply>,
        drain: CancellationToken,
        trojan: bool,
        setup: Duration,
    },
    Fixed {
        reader: UdpReader,
        writer: UdpWriter,
        limiter: Option<Arc<PolicyRateLimiter>>,
        idle: Option<Duration>,
    },
}

#[derive(Debug)]
enum Stop {
    Cancelled,
    Idle,
    Read,
    Write,
    Deadline,
}

pub(super) async fn revoked(token: &CancellationToken, policy: Option<&AdmittedPolicyWatch>) {
    if let Some(policy) = policy {
        tokio::select! {
            () = token.cancelled() => {}
            () = policy.wait_cancelled_or_expired() => {}
        }
    } else {
        token.cancelled().await;
    }
}

pub(super) async fn acknowledge(
    stream: &mut super::InboundMuxStream,
    deadline: std::time::Instant,
    token: &CancellationToken,
    policy: Option<&AdmittedPolicyWatch>,
) -> bool {
    tokio::select! {
        biased;
        () = revoked(token, policy) => false,
        result = timeout_at(deadline.into(), stream.stream.send_success()) => matches!(result, Ok(Ok(()))),
    }
}

pub(super) async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    wire: SingMuxUdpStream<S>,
    mut route: Route,
    token: &CancellationToken,
    policy: Option<&AdmittedPolicyWatch>,
) {
    // Keep both halves owned until the upstream terminal has settled.
    let (mut reader, mut writer) = wire.into_split();
    let (tx, rx) = mpsc::channel(MUX_CHANNEL_CAP);
    let drain = match &route {
        Route::Addressed { drain, .. } => drain.clone(),
        Route::Fixed { .. } => CancellationToken::new(),
    };
    let mut expiry = None;
    // Keep the two transport branches off the caller's stack. This is one
    // allocation per association, shared by all packets until retirement.
    let transfer = Box::pin(route.transfer(&mut writer, rx, &drain));
    let result = tokio::select! {
        biased;
        () = revoked(token, policy) => Err(Stop::Cancelled),
        result = exchange(&mut reader, tx, &drain, transfer, &mut expiry) => result,
    };
    let deadline = expiry.unwrap_or_else(|| Instant::now() + MUX_DRAIN_LIMIT);
    let end = match route {
        Route::Addressed { pool, .. } => match timeout_at(deadline, pool.close()).await {
            Ok(()) if Instant::now() < deadline => result,
            Ok(()) | Err(_) => Err(Stop::Deadline),
        },
        Route::Fixed {
            reader, mut writer, ..
        } => {
            drop(reader);
            match result {
                Ok(()) if Instant::now() < deadline => tokio::select! {
                    biased;
                    () = revoked(token, policy) => Err(Stop::Cancelled),
                    status = timeout_at(deadline, writer.finish_association()) => match status {
                        Ok(Ok(())) if Instant::now() < deadline => Ok(()),
                        Ok(Err(_)) => Err(Stop::Write),
                        Ok(Ok(())) | Err(_) => Err(Stop::Deadline),
                    }
                },
                Ok(()) => Err(Stop::Deadline),
                Err(error) => Err(error),
            }
        }
    };
    if let Err(reason @ (Stop::Deadline | Stop::Read | Stop::Write)) = end {
        note_lifecycle_event("sing_mux:udp_incomplete", || format!("{reason:?}"));
    }
}

async fn exchange<S: AsyncRead + Unpin>(
    reader: &mut SingMuxUdpStream<S>,
    tx: mpsc::Sender<Packet>,
    drain: &CancellationToken,
    transfer: impl Future<Output = Result<(), Stop>>,
    expiry: &mut Option<Instant>,
) -> Result<(), Stop> {
    let read = async {
        while let Some(packet) = reader.recv_packet().await.map_err(|_| Stop::Read)? {
            if let Err(error) = tx.try_send(packet) {
                let mpsc::error::TrySendError::Full(packet) = error else {
                    return Err(Stop::Write);
                };
                let deadline = Instant::now() + MUX_DRAIN_LIMIT;
                *expiry = Some(deadline);
                timeout_at(deadline, tx.send(packet))
                    .await
                    .map_err(|_| Stop::Deadline)?
                    .map_err(|_| Stop::Write)?;
                *expiry = None;
            }
            tokio::task::consume_budget().await;
        }
        Ok(())
    };
    tokio::pin!(transfer);
    tokio::select! {
        biased;
        outcome = &mut transfer => return Err(outcome.err().unwrap_or(Stop::Write)),
        result = read => result?,
    }
    // A clean EOF has one remaining budget. Do not restart an interrupted
    // upload, nor begin a second terminal after an uncertain write.
    let deadline = Instant::now() + MUX_DRAIN_LIMIT;
    *expiry = Some(deadline);
    drain.cancel();
    drop(tx);
    timeout_at(deadline, transfer)
        .await
        .map_err(|_| Stop::Deadline)??;
    Ok(())
}

impl Route {
    async fn transfer<S: AsyncWrite + Unpin>(
        &mut self,
        wire: &mut SingMuxUdpStream<S>,
        mut rx: mpsc::Receiver<Packet>,
        drain: &CancellationToken,
    ) -> Result<(), Stop> {
        match self {
            Self::Addressed {
                pool,
                replies,
                trojan,
                setup,
                ..
            } => tokio::select! {
                biased;
                end = send_addressed(pool, &mut rx, *trojan, *setup, drain) => end,
                result = async {
                    while let Some(reply) = replies.recv().await {
                        let destination = route_dest_to_vless(&reply.source);
                        deliver(wire, &destination, &reply.payload, drain).await?;
                    }
                    Err(Stop::Read)
                } => result,
            },
            Self::Fixed {
                reader,
                writer,
                limiter,
                idle,
            } => {
                let activity = Activity::new(*idle);
                let limiter = limiter.as_deref();
                tokio::select! {
                    biased;
                    () = activity.expired(drain) => Err(Stop::Idle),
                    end = async {
                        while let Some((_, data)) = rx.recv().await {
                            if limiter.is_some_and(|rate| rate.try_consume_udp_upload(data.len()).is_err()) {
                                continue;
                            }
                            server_udp::in_flight(None, Duration::ZERO, drain, writer.send(&data))
                                .await.map_err(|_| Stop::Deadline)?
                                .map_err(|_| Stop::Write)?;
                            activity.touch();
                        }
                        Ok(())
                    } => end,
                    result = async {
                        let fixed = Destination { address: Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED), port: 0 };
                        loop {
                            tokio::task::consume_budget().await;
                            let data = match reader.recv().await {
                                Ok(data) => data,
                                Err(_) if drain.is_cancelled() => return std::future::pending().await,
                                Err(_) => return Err(Stop::Read),
                            };
                            if limiter.is_some_and(|rate| rate.try_consume_udp_download(data.len()).is_err()) {
                                continue;
                            }
                            deliver(wire, &fixed, &data, drain).await?;
                            activity.touch();
                        }
                    } => result,
                }
            }
        }
    }
}

async fn send_addressed(
    pool: &AdaptiveUdpNatPool,
    packets: &mut mpsc::Receiver<Packet>,
    trojan: bool,
    setup: Duration,
    drain: &CancellationToken,
) -> Result<(), Stop> {
    loop {
        let idle = pool.next_policy_idle_deadline();
        let closing = drain.is_cancelled();
        let packet = tokio::select! {
            biased;
            () = drain.cancelled(), if !closing => continue,
            () = sleep_until_optional(idle), if !closing => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() { return Err(Stop::Idle); }
                continue;
            }
            next = packets.recv() => next,
        };
        let Some((destination, data)) = packet else {
            return Ok(());
        };
        if is_forbidden_nested_mux_vless_dest(&destination)
            || (trojan && is_forbidden_trojan_mux_vless_dest(&destination))
        {
            continue;
        }
        let Ok(route_dst) = vless_dest_to_route_udp(&destination) else {
            continue;
        };
        let result = server_udp::in_flight(Some(pool), setup, drain, pool.send_confirmed(route_dst, data))
            .await
            .map_err(|_| Stop::Deadline)?;
        if result.is_err() {
            // Isolate one failed destination and never repeat an uncertain send.
            note_lifecycle_event("sing_mux:udp_rejected", || {
                "destination send failed".to_owned()
            });
        }
    }
}

async fn deliver<S: AsyncWrite + Unpin>(
    wire: &mut SingMuxUdpStream<S>,
    destination: &Destination,
    data: &[u8],
    drain: &CancellationToken,
) -> Result<(), Stop> {
    // A NAT worker can be waiting for receive capacity before dequeuing
    // the last upload. Continue consuming but never resume a partial reply.
    tokio::select! {
        biased;
        () = drain.cancelled() => Ok(()),
        result = tokio::time::timeout(MUX_DRAIN_LIMIT, wire.send_packet(destination, data)) => {
            result.map_err(|_| Stop::Deadline)?.map_err(|_| Stop::Write)
        }
    }
}

struct Activity {
    last: Mutex<Instant>,
    idle: Option<Duration>,
}

impl Activity {
    fn new(idle: Option<Duration>) -> Self {
        Self {
            last: Mutex::new(Instant::now()),
            idle,
        }
    }
    fn touch(&self) {
        if self.idle.is_some() {
            *self
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        }
    }
    async fn expired(&self, drain: &CancellationToken) {
        let Some(idle) = self.idle else {
            return std::future::pending().await;
        };
        loop {
            if drain.is_cancelled() {
                return std::future::pending().await;
            }
            let elapsed = self
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .elapsed();
            let remaining = idle.saturating_sub(elapsed);
            if remaining.is_zero() {
                return;
            }
            tokio::time::sleep(remaining).await;
        }
    }
}

#[cfg(test)]
mod tests;
