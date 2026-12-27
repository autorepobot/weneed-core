// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ownership of one framed UDP flow, from admission to the last response.

use super::{
    Addressed, Association, AsyncRawSocksSessionReport, AsyncSocksSessionError, AsyncSocksSessionEvent,
    CancellationToken, Channel, Context, DatagramControl, Destination, Ingress, SocksSessionError,
    TcpDispatchError, Termination, UploadEnd,
};
use crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session;
use weneed_platform_net::connection_budget::{InboundUdpSessionPermit, StreamPermit};

pub(crate) struct Admission<'a> {
    association: Association<'a>,
    _stream: Option<StreamPermit>,
    permit: Option<InboundUdpSessionPermit>,
}

impl<'a> Admission<'a> {
    /// The protocol has already registered its statistics and cancellation
    /// token. Reserve both resource limits before reading any optional header.
    pub(crate) fn registered(
        ctx: &'a Context<'a>,
        ingress: &'a Ingress<'a>,
    ) -> Result<Self, SocksSessionError> {
        Self::new(ctx, ingress, ctx.cancellation, UploadEnd::for_transport(ctx.observer))
    }

    pub(crate) async fn header<T>(
        &self,
        read: impl Future<Output = std::io::Result<T>>,
    ) -> Result<Option<T>, SocksSessionError> {
        let header = async {
            read.await.map_err(|error| {
                SocksSessionError::Handshake(crate::SocksHandshakeIoError::Read { kind: error.kind() })
            })
        };
        self.association.control.establish(header, self.association.ctx.deadline).await
    }

    pub(super) fn new(
        ctx: &'a Context<'a>,
        ingress: &'a Ingress<'a>,
        kick: &'a CancellationToken,
        upload_end: UploadEnd,
    ) -> Result<Self, SocksSessionError> {
        let udp = ctx.services.udp_dispatcher.as_ref()
            .ok_or(SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        let denied = || SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit);
        let stream = ctx.streams.reserve().map_err(|_| denied())?;
        let permit = reserve_inbound_udp_nat_session(
            Some(&ctx.services.resource_budgets),
            ingress.identity.tag(),
            ingress.nat,
        ).map_err(|_| denied())?;
        let association = Association {
            ctx,
            ingress,
            udp,
            control: DatagramControl::new(ctx.cancellation, ctx.account_cancel, kick, ctx.policy),
            upload_end,
        };
        Ok(Self { association, _stream: stream, permit })
    }

    pub(crate) async fn serve<C: Channel>(
        self,
        destination: Option<Destination>,
        handshake: impl Future<Output = Result<C, SocksSessionError>> + Send,
        report: &mut AsyncRawSocksSessionReport,
    ) -> Result<Termination, AsyncSocksSessionError> {
        let association = &self.association;
        let ctx = association.ctx;
        // Never acknowledge a fixed target before its outbound is admitted.
        let fixed = if let Some(target) = destination {
            let Some(opened) = association.open(target).await? else {
                return Ok(ctx.cancelled(report));
            };
            if opened.connection.is_none() {
                return Ok(Termination::Blocked);
            }
            Some(opened)
        } else {
            None
        };
        let Some(mut channel) = association.control.establish(handshake, ctx.deadline).await? else {
            return Ok(ctx.cancelled(report));
        };
        let end = match fixed {
            Some(opened) => {
                ctx.observe(report, AsyncSocksSessionEvent::UploadReady);
                let _permit = self.permit;
                association.fixed(&mut channel, opened, report).await
            }
            None => association.packet_addr(&mut channel, self.permit, report).await,
        };
        if association.control.finish(channel.shutdown(), end).await? {
            Ok(Termination::DirectionsClosed)
        } else {
            Ok(ctx.cancelled(report))
        }
    }

    pub(crate) async fn addressed(
        self,
        mut channel: impl Addressed,
        report: &mut AsyncRawSocksSessionReport,
    ) -> Result<Termination, AsyncSocksSessionError> {
        let association = &self.association;
        let ctx = association.ctx;
        let result = association.addressed(&mut channel, self.permit, report).await;
        if association.control.finish(channel.shutdown(), result).await? {
            Ok(Termination::DirectionsClosed)
        } else {
            Ok(ctx.cancelled(report))
        }
    }
}
