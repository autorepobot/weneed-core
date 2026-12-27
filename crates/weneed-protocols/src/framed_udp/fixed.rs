// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A fixed-target association owns exactly one admitted outbound and its lease.

use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use super::{
    Association, AsyncRawSocksSessionReport, Channel, RelayEnd, SocksSessionError,
    TcpDispatchError, Traffic, UploadEnd, control,
};
use crate::udp_hooks::{
    UdpConnection, UdpDispatchError, UdpOpen, UdpDestinationOpenRequest, UdpDestinationOrigin,
    UdpDnsHijackRequest,
};
use crate::{SocksRelayDirection as Direction, SocksRelayOperation as Operation};

impl Association<'_> {
    pub(super) async fn open(
        &self,
        logical: Destination,
    ) -> Result<Option<UdpOpen>, SocksSessionError> {
        let endpoint = self.ingress.endpoint;
        let source = endpoint.verified_client();
        let identity = self.ingress.identity;
        let target_port = logical.port();
        let cancel = CancellationToken::new();
        let request = UdpDestinationOpenRequest {
            logical,
            deadline: self.ctx.deadline,
            scope: None,
            source,
            inbound: Some(Arc::clone(identity)),
            origin: UdpDestinationOrigin::Inbound {
                unassigned_host: false,
            },
            principal: self.ingress.principal.clone(),
            initial_payload: None,
            dscp: None,
        };
        let mut open = std::pin::pin!(self.udp.open_destination(request, &cancel));
        let Some(result) = self.control.run(&mut open).await else {
            // Stop any work the dispatcher has already admitted. Do not let a
            // cancelled open outlive its original establishment deadline.
            cancel.cancel();
            return match tokio::time::timeout_at(self.ctx.deadline.into(), open).await {
                Ok(_) => Ok(None),
                Err(_) => Err(SocksSessionError::Dispatch(
                    TcpDispatchError::DeadlineExceeded,
                )),
            };
        };
        match result {
            Ok(opened) => Ok(Some(opened)),
            Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept))
                if self.udp.dns_hijack().is_some() =>
            {
                UdpConnection::open_dns_hijack(
                    self.udp.dns_hijack(),
                    UdpDnsHijackRequest {
                        identity: Arc::clone(identity),
                        source,
                        target_port,
                        source_rewritten: endpoint.is_source_rewritten(),
                        principal: &self.ingress.principal,
                        capture_domain: endpoint.netns_capture_domain(),
                    },
                    cancel.clone(),
                )
                .map(Some)
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept))
            }
            Err(error) => Err(dispatch_error(error)),
        }
    }

    pub(super) async fn fixed(
        &self,
        channel: &mut impl Channel,
        open: UdpOpen,
        report: &mut AsyncRawSocksSessionReport,
    ) -> RelayEnd {
        let Some(conn) = open.connection else {
            return Some(Err(SocksSessionError::Dispatch(TcpDispatchError::Internal)));
        };
        let _permit = open.stream;
        let index = open.outbound_index;
        let (mut reader, mut writer) = conn.split();
        let limiter = self.ctx.policy.and_then(|policy| policy.rate_limiter());
        let mut traffic = Traffic::default();
        let idle = self.udp_idle(Some(index), open.udp_timeout_secs_override);
        let mut tail = self.downlink(Some(index));
        let monitor_close = self.upload_end == UploadEnd::MonitorClose;
        let relay = self.control.run(async {
            let mut last = Instant::now();
            loop {
                let deadline = tail.next(last, idle);
                let ended = tail.upload_ended();
                tokio::select! {
                    () = crate::connection_policy::sleep_until_optional(deadline) => break,
                    packet = channel.receive(ended), if !ended || monitor_close => {
                        let packet = packet.map_err(|e| control::read_failure(&e))?;
                        self.control.check_admission()?;
                        match packet {
                            Some(data) => {
                                if limiter.is_some_and(|l| l.try_consume_udp_upload(data.len()).is_err()) {
                                    continue;
                                }
                                match control::transfer(deadline, writer.send(&data)).await? {
                                    Ok(()) => {}
                                    Err(error) if error.is_packet_rejection() => continue,
                                    Err(error) => return Err(relay_error(error, Direction::Uplink, Operation::Write)),
                                }
                                last = Instant::now();
                                traffic.up = traffic.up.saturating_add(data.len() as u64);
                            }
                            None if ended || self.upload_end == UploadEnd::Close => break,
                            None => {
                                #[cfg(feature = "transport-xhttp")]
                                self.ctx.observer.transport_datagrams_drained();
                                tail.end_upload(Instant::now());
                            }
                        }
                    }
                    packet = reader.recv() => {
                        let data = packet.map_err(|e| relay_error(e, Direction::Downlink, Operation::Read))?;
                        self.control.check_admission()?;
                        if limiter.is_some_and(|l| l.try_consume_udp_download(data.len()).is_err()) {
                            continue;
                        }
                        let sent = control::transfer(deadline, channel.reply(&data)).await?
                            .map_err(|e| control::write_failure(&e))?;
                        if sent == super::Delivery::Rejected {
                            continue;
                        }
                        last = Instant::now();
                        traffic.down = traffic.down.saturating_add(data.len() as u64);
                    }
                }
            }
            self.control.check_admission()?;
            let result = tokio::time::timeout(Duration::from_secs(5), writer.close()).await
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::DeadlineExceeded))?;
            result.map_err(|e| relay_error(e, Direction::Uplink, Operation::HalfClose))
        }).await;
        self.account(index, &traffic, report);
        relay
    }
}

pub(super) fn dispatch_error(error: UdpDispatchError) -> SocksSessionError {
    let cause = match error {
        UdpDispatchError::Dispatch(error) => error,
        UdpDispatchError::Platform(error) => TcpDispatchError::Platform(error),
        UdpDispatchError::Selected { error, .. } => return dispatch_error(*error),
        _ => TcpDispatchError::Internal,
    };
    SocksSessionError::Dispatch(cause)
}

fn relay_error(
    error: UdpDispatchError,
    direction: Direction,
    operation: Operation,
) -> SocksSessionError {
    match error {
        UdpDispatchError::Io(kind) => SocksSessionError::RelayIo {
            direction,
            operation,
            kind,
        },
        UdpDispatchError::Selected { error, .. } => relay_error(*error, direction, operation),
        other => dispatch_error(other),
    }
}
