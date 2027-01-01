// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Portal and Egress UDP association outlet backed by [`AdaptiveUdpNatPool`] (with optional
//! pre-opened unaddressed multi-target association seed from
//! [`UdpDispatcher::try_open_unaddressed_multi_target_udp`]), shared across TLS `UoT` streams
//! and QUIC `DATAGRAM` routes.

use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use weneed_nowhere_wire::uot::UOT_MAX_BODY_LEN;
use weneed_nowhere_wire::wire::SetupResult;
use weneed_routing_core::Destination;

use super::flow::{Flow, FlowResult, OpenFailure, setup_io_failure};
use super::uot_io::{UotReader, UotWriter};
use crate::PlatformNetworkError;
use crate::adaptive_udp_nat_pool::{
    AdaptiveUdpNatConfig, AdaptiveUdpNatPool, AdaptiveUdpReply, reserve_inbound_udp_nat_session,
};
use crate::connection_policy::{
    AdmittedPolicySession, DEFAULT_UDP_IDLE_TIMEOUT, sleep_until_optional,
};
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport as Report, AsyncRawSocksSessionTermination as End,
};
use crate::socks_session::{
    SocksRelayDirection as Direction, SocksRelayOperation as Operation, SocksSessionError,
};
use crate::udp_hooks::{
    PreopenedMultiTargetUdp, UdpDispatchError, UdpDispatcher, UnaddressedMultiTargetUdpRequest,
};

pub(in crate::nowhere) fn udp_relay_error(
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

pub(in crate::nowhere) trait PacketRead {
    fn recv(&mut self) -> impl Future<Output = io::Result<Option<(Destination, Vec<u8>)>>> + Send;
}

pub(in crate::nowhere) trait PacketWrite {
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

pub(in crate::nowhere) struct Outlet {
    pool: Arc<AdaptiveUdpNatPool>,
    replies: mpsc::Receiver<AdaptiveUdpReply>,
}

impl Outlet {
    pub(in crate::nowhere) async fn prepare(
        flow: &Flow<'_>,
        policy: Option<&AdmittedPolicySession>,
    ) -> Result<Self, OpenFailure> {
        let services = flow.services;
        let dispatcher = services
            .udp_dispatcher
            .as_ref()
            .ok_or(OpenFailure::Refused(SetupResult::InternalError))?;

        let preopen_req = UnaddressedMultiTargetUdpRequest {
            inbound: Arc::clone(flow.owner.identity()),
            inbound_tag: flow.owner.inbound_tag(),
            principal: flow.owner.principal(),
            udp_nat: flow.owner.udp_nat(),
            source: flow.endpoint.verified_client(),
            local_addr: Some(flow.endpoint.route_local()),
            source_rewritten: flow.endpoint.is_source_rewritten(),
            capture_domain: flow.endpoint.netns_capture_domain(),
            deadline: flow.deadline,
            scope: None,
        };
        let preopened = match dispatcher
            .try_open_unaddressed_multi_target_udp(preopen_req, flow.cancel)
            .await
        {
            Ok(preopened) => preopened,
            Err(error) if error.revoked() && flow.cancel.is_cancelled() => {
                return Err(OpenFailure::Cancelled);
            }
            Err(UdpDispatchError::Platform(PlatformNetworkError::OutboundSocketLimit)) => {
                return Err(OpenFailure::Refused(SetupResult::FlowLimit));
            }
            Err(_) => return Err(OpenFailure::Refused(SetupResult::DialFailed)),
        };
        Self::build_nat_pool(flow, dispatcher, policy, preopened).map_err(OpenFailure::Refused)
    }

    fn build_nat_pool(
        flow: &Flow<'_>,
        dispatcher: &Arc<dyn UdpDispatcher>,
        policy: Option<&AdmittedPolicySession>,
        mut preopened: Option<PreopenedMultiTargetUdp>,
    ) -> Result<Self, SetupResult> {
        let services = flow.services;
        let inbound_tag = flow.owner.inbound_tag();
        let nat_plan = flow.owner.udp_nat();
        let (session, selected_outbound) = match preopened.as_mut() {
            Some(pre) => (pre.session_permit.take(), Some(pre.outbound_index)),
            None => (
                reserve_inbound_udp_nat_session(
                    Some(&services.resource_budgets),
                    inbound_tag,
                    nat_plan,
                )
                .map_err(|_| SetupResult::FlowLimit)?,
                None,
            ),
        };
        let idle = dispatcher
            .effective_udp_idle_timeout(Some(inbound_tag), None, selected_outbound)
            .unwrap_or(Some(DEFAULT_UDP_IDLE_TIMEOUT));
        let config = AdaptiveUdpNatConfig::new(
            Arc::clone(dispatcher),
            Some(Arc::clone(&services.resource_budgets)),
            Some(Arc::clone(flow.owner.identity())),
            flow.endpoint.verified_client(),
            None,
            flow.owner.principal(),
            nat_plan,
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
        .with_udp_idle_policy(idle, None)
        .with_preopened(preopened);
        let (pool, replies) = AdaptiveUdpNatPool::new(config);
        Ok(Self { pool, replies })
    }

    pub(in crate::nowhere) async fn close(self) {
        self.pool.close().await;
    }

    pub(in crate::nowhere) async fn transfer(
        &mut self,
        flow: &Flow<'_>,
        mut read: impl PacketRead,
        write: &mut impl PacketWrite,
        report: &mut Report,
    ) -> FlowResult {
        loop {
            tokio::select! {
                biased;
                () = self.pool.cancelled() => {
                    return Ok(End::Cancelled);
                }
                () = sleep_until_optional(self.pool.next_policy_idle_deadline()) => {
                    self.pool.evict_idle_by_policy().await;
                    if self.pool.is_session_idle_expired() {
                        return Ok(End::DirectionsClosed);
                    }
                }
                packet = read.recv() => {
                    let Some((dest, data)) = packet.map_err(|e| udp_relay_error(Direction::Uplink, Operation::Read, e.kind()))? else {
                        return Ok(End::DirectionsClosed);
                    };
                    let bytes = data.len() as u64;
                    match self.pool.send_to(dest, data).await {
                        Ok(outcome) if !outcome.blocked => {
                            report.counters.uplink.committed_bytes =
                                report.counters.uplink.committed_bytes.saturating_add(bytes);
                            flow.record_counters(Some(outcome.outbound_index), bytes, 0);
                        }
                        Err(err)
                            if matches!(
                                err,
                                UdpDispatchError::Platform(PlatformNetworkError::Cancelled)
                                    | UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled)
                            ) || self.pool.is_cancelled() =>
                        {
                            return Ok(End::Cancelled);
                        }
                        Ok(_) | Err(_) => {}
                    }
                }
                reply = self.replies.recv() => {
                    let Some(reply) = reply else {
                        if self.pool.is_cancelled() {
                            return Ok(End::Cancelled);
                        }
                        return Err(udp_relay_error(Direction::Downlink, Operation::Read, io::ErrorKind::BrokenPipe));
                    };
                    match write.send(&reply.source, &reply.payload).await {
                        Ok(()) => {
                            let bytes = reply.payload.len() as u64;
                            report.counters.downlink.committed_bytes =
                                report.counters.downlink.committed_bytes.saturating_add(bytes);
                            flow.record_counters(
                                Some(reply.outbound_index),
                                0,
                                bytes,
                            );
                        }
                        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
                        Err(_) if self.pool.is_cancelled() => {
                            return Ok(End::Cancelled);
                        }
                        Err(e) => {
                            return Err(udp_relay_error(Direction::Downlink, Operation::Write, e.kind()));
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
    report: &mut Report,
) -> FlowResult
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut outlet = match Outlet::prepare(flow, policy).await {
        Ok(outlet) => outlet,
        Err(failure) => return failure.finish(flow, &mut write).await,
    };
    if let Err(err) = flow.ready(&mut write).await {
        outlet.close().await;
        return setup_io_failure(&err);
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
        outcome = outlet.transfer(flow, UotReader::new(read), &mut writer, report) => outcome,
    };
    outlet.close().await;
    let termination = result?;
    if termination == End::DirectionsClosed {
        tokio::time::timeout(flow.services.establishment_timeout, writer.finish())
            .await
            .map_err(|_| {
                udp_relay_error(
                    Direction::Downlink,
                    Operation::HalfClose,
                    io::ErrorKind::TimedOut,
                )
            })?
            .map_err(|e| udp_relay_error(Direction::Downlink, Operation::HalfClose, e.kind()))?;
    }
    Ok(termination)
}
