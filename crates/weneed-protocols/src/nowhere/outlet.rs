// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Portal UDP association outlet backed by `AdaptiveUdpNatPool`, shared across
//! TLS `UoT` streams and QUIC `DATAGRAM` routes.

use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use weneed_nowhere_wire::uot::UOT_MAX_BODY_LEN;
use weneed_nowhere_wire::wire::SetupResult;
use weneed_routing_core::Destination;

use super::flow::{Flow, FlowResult};
use super::uot_io::{UotReader, UotWriter};
use crate::adaptive_udp_nat_pool::{
    AdaptiveUdpNatConfig, AdaptiveUdpNatPool, AdaptiveUdpReply, reserve_inbound_udp_nat_session,
};
use crate::connection_policy::{
    AdmittedPolicySession, DEFAULT_UDP_IDLE_TIMEOUT, sleep_until_optional,
};
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination as End;
use crate::socks_session::{
    SocksRelayDirection as Direction, SocksRelayOperation as Operation, SocksSessionError,
};

fn relay_error(
    direction: Direction,
    operation: Operation,
    kind: io::ErrorKind,
) -> AsyncSocksSessionError {
    SocksSessionError::RelayIo {
        direction,
        operation,
        kind,
    }
    .into()
}

pub(super) trait PacketRead {
    fn recv(&mut self) -> impl Future<Output = io::Result<Option<(Destination, Vec<u8>)>>> + Send;
}

pub(super) trait PacketWrite {
    fn send(
        &mut self,
        source: &Destination,
        payload: &[u8],
    ) -> impl Future<Output = io::Result<()>> + Send;
}

impl<R: AsyncRead + Unpin + Send> PacketRead for UotReader<R> {
    async fn recv(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        self.recv().await
    }
}

impl<W: AsyncWrite + Unpin + Send> PacketWrite for UotWriter<W> {
    async fn send(&mut self, source: &Destination, payload: &[u8]) -> io::Result<()> {
        self.send(source, payload).await
    }
}

pub(super) struct Outlet {
    pool: Arc<AdaptiveUdpNatPool>,
    replies: mpsc::Receiver<AdaptiveUdpReply>,
}

impl Outlet {
    pub(super) fn prepare(
        flow: &Flow<'_>,
        policy: Option<&AdmittedPolicySession>,
    ) -> Result<Self, SetupResult> {
        let services = flow.services;
        let portal = flow.portal;
        let dispatcher = services
            .udp_dispatcher
            .as_ref()
            .ok_or(SetupResult::InternalError)?;
        let session = reserve_inbound_udp_nat_session(
            Some(&services.resource_budgets),
            &portal.tag,
            portal.plan.udp_nat(),
        )
        .map_err(|_| SetupResult::FlowLimit)?;
        let idle = dispatcher
            .effective_udp_idle_timeout(Some(&portal.tag), None, None)
            .unwrap_or(Some(DEFAULT_UDP_IDLE_TIMEOUT));
        let config = AdaptiveUdpNatConfig::new(
            Arc::clone(dispatcher),
            Some(Arc::clone(&services.resource_budgets)),
            Some(Arc::clone(&portal.identity)),
            flow.endpoint.verified_client(),
            None,
            portal.principal(),
            portal.plan.udp_nat(),
            flow.cancel.clone(),
        )
        .with_dns_hijack(dispatcher.dns_hijack())
        .with_local_addr(Some(flow.endpoint.route_local()))
        .with_capture_domain(flow.endpoint.netns_capture_domain())
        .with_source_rewritten(flow.endpoint.is_source_rewritten())
        .with_establishment_timeout(services.establishment_timeout)
        .with_max_payload_bytes(UOT_MAX_BODY_LEN)
        .with_rate_limiter(policy.and_then(|p| p.rate_limiter().cloned()))
        .with_session_permit(session)
        .with_udp_idle_policy(idle, None);
        let (pool, replies) = AdaptiveUdpNatPool::new(config);
        Ok(Self { pool, replies })
    }

    pub(super) async fn close(self) {
        self.pool.close().await;
    }

    pub(super) async fn transfer(
        &mut self,
        flow: &Flow<'_>,
        mut read: impl PacketRead,
        write: &mut impl PacketWrite,
    ) -> FlowResult {
        loop {
            tokio::select! {
                () = sleep_until_optional(self.pool.next_policy_idle_deadline()) => {
                    self.pool.evict_idle_by_policy().await;
                    if self.pool.is_session_idle_expired() {
                        return Ok(End::DirectionsClosed);
                    }
                }
                packet = read.recv() => {
                    let Some((dest, data)) = packet.map_err(|e| relay_error(Direction::Uplink, Operation::Read, e.kind()))? else {
                        return Ok(End::DirectionsClosed);
                    };
                    let bytes = data.len() as u64;
                    if let Ok(outcome) = self.pool.send_to(dest, data).await
                        && !outcome.blocked
                    {
                        flow.record_counters(Some(outcome.outbound_index), bytes, 0);
                    }
                }
                reply = self.replies.recv() => {
                    let Some(reply) = reply else {
                        return Err(relay_error(Direction::Downlink, Operation::Read, io::ErrorKind::BrokenPipe));
                    };
                    match write.send(&reply.source, &reply.payload).await {
                        Ok(()) => {
                            flow.record_counters(
                                Some(reply.outbound_index),
                                0,
                                reply.payload.len() as u64,
                            );
                        }
                        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
                        Err(e) => {
                            return Err(relay_error(Direction::Downlink, Operation::Write, e.kind()));
                        }
                    }
                }
            }
        }
    }
}

pub(super) async fn serve<R, W>(
    flow: &Flow<'_>,
    read: R,
    mut write: W,
    policy: Option<&AdmittedPolicySession>,
) -> FlowResult
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut outlet = match Outlet::prepare(flow, policy) {
        Ok(outlet) => outlet,
        Err(status) => return flow.reject(&mut write, status).await,
    };
    if let Err(err) = flow.ready(&mut write).await {
        outlet.close().await;
        return Err(err);
    }
    let mut writer = UotWriter::new(write);
    let result = tokio::select! {
        biased;
        () = flow.cancel.cancelled() => Ok(End::Cancelled),
        () = async {
            match policy {
                Some(p) => p.wait_cancelled_or_expired().await,
                None => std::future::pending::<()>().await,
            }
        } => Ok(End::Cancelled),
        outcome = outlet.transfer(flow, UotReader::new(read), &mut writer) => outcome,
    };
    outlet.close().await;
    let termination = result?;
    if termination == End::DirectionsClosed {
        tokio::time::timeout(flow.services.establishment_timeout, writer.finish())
            .await
            .map_err(|_| {
                relay_error(
                    Direction::Downlink,
                    Operation::HalfClose,
                    io::ErrorKind::TimedOut,
                )
            })?
            .map_err(|e| relay_error(Direction::Downlink, Operation::HalfClose, e.kind()))?;
    }
    Ok(termination)
}
