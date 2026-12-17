// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Lifecycle of UDP datagrams carried by an authenticated byte stream.
//! Only the protocol adapter owns framing and the response handshake.

mod control;
mod downlink;
mod fixed;
mod packet_addr;

use std::borrow::Cow;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWrite;
use weneed_config_adapter::NativeTunUdpNatPlan;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, InboundIdentity, InboundPrincipal};
use weneed_vmess_wire::PACKET_ADDR_MAGIC_DOMAIN;

use crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session;
use weneed_platform_net::connection_budget::StreamBudget;
use crate::connection_policy::AdmittedPolicySession;
use crate::native_socks_transport::{NativeFrontendReport as _, NativeTcpDispatcher};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use crate::inbound::InboundServices;
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination as Termination, RawUploadReady,
};
use crate::stats_hooks::NewConnectionMetadata;
use crate::udp_hooks::UdpDispatcher;
use crate::{SocksSessionError, TcpDispatchError};
pub(crate) use control::DatagramControl;
use downlink::Downlink;

/// A transport EOF can end both directions. A protocol terminal can instead
/// allow a bounded reply tail, with a second carrier-close signal if supported.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadEnd {
    Close,
    Drain,
    MonitorClose,
}

pub(crate) trait Channel: Send {
    type Writer: AsyncWrite + Unpin + Send;

    fn output(&mut self) -> &mut Self::Writer;
    /// A cancelled receive retains all consumed prefix and payload bytes.
    fn receive(
        &mut self,
        ended: bool,
    ) -> impl Future<Output = io::Result<Option<Cow<'_, [u8]>>>> + Send;
    fn reply(&mut self, payload: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

pub(crate) struct Ingress<'a> {
    pub identity: &'a Arc<InboundIdentity>,
    pub endpoint: &'a InboundEndpointContext,
    pub principal: InboundPrincipal,
    pub account_id: &'a str,
    pub account_name: &'a str,
    pub user_policy: Option<&'a str>,
    pub nat: NativeTunUdpNatPlan,
}

pub(crate) struct Context<'a> {
    pub services: &'a InboundServices,
    pub dispatcher: &'a dyn NativeTcpDispatcher<Session = RawUploadReady>,
    pub streams: &'a StreamBudget,
    pub observer: &'a dyn AsyncSocksSessionObserver,
    pub admitted_at: Instant,
    pub deadline: Instant,
    pub cancellation: &'a CancellationToken,
    pub account_cancel: Option<&'a CancellationToken>,
    pub policy: Option<&'a AdmittedPolicySession>,
}

impl Context<'_> {
    fn observe(&self, report: &mut AsyncRawSocksSessionReport, event: AsyncSocksSessionEvent) {
        let now = Instant::now();
        self.observer.observe(event, now);
        report.observe(event, now, self.admitted_at);
    }

    fn cancelled(&self, report: &mut AsyncRawSocksSessionReport) -> Termination {
        self.observe(report, AsyncSocksSessionEvent::CancellationObserved);
        Termination::Cancelled
    }
}

type RelayEnd = Option<Result<(), SocksSessionError>>;

struct Association<'a> {
    ctx: &'a Context<'a>,
    ingress: &'a Ingress<'a>,
    udp: &'a Arc<dyn UdpDispatcher>,
    control: DatagramControl<'a>,
    upload_end: UploadEnd,
}

#[derive(Default)]
struct Traffic {
    up: u64,
    down: u64,
}

impl Association<'_> {
    fn udp_idle(&self, outbound: Option<usize>, override_secs: Option<u64>) -> Option<Duration> {
        match override_secs {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => self
                .udp
                .effective_udp_idle_timeout(
                    Some(self.ingress.identity.tag()),
                    self.ingress.user_policy,
                    outbound,
                )
                .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT)),
        }
    }

    fn downlink(&self, outbound: Option<usize>) -> Downlink {
        let limit = self
            .ctx
            .dispatcher
            .effective_stream_timeouts(
                Some(self.ingress.identity.tag()),
                self.ingress.user_policy,
                outbound,
            )
            .and_then(|timeouts| timeouts.downlink_only);
        Downlink::new(limit)
    }

    fn account(&self, index: usize, traffic: &Traffic, report: &mut AsyncRawSocksSessionReport) {
        let counters = report.counters_mut();
        counters.uplink.committed_bytes =
            counters.uplink.committed_bytes.saturating_add(traffic.up);
        counters.downlink.committed_bytes = counters
            .downlink
            .committed_bytes
            .saturating_add(traffic.down);
        let services = self.ctx.services;
        services.stats.record_bytes(
            Some(self.ingress.identity.tag()),
            services.outbound_tags.get(index).map(Box::as_ref),
            Some(self.ingress.account_id),
            traffic.up,
            traffic.down,
        );
    }
}

pub(crate) async fn serve<C: Channel>(
    ctx: Context<'_>,
    ingress: Ingress<'_>,
    destination: Option<Destination>,
    upload_end: UploadEnd,
    handshake: impl Future<Output = Result<C, SocksSessionError>> + Send,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<Termination, AsyncSocksSessionError> {
    let udp = ctx
        .services
        .udp_dispatcher
        .as_ref()
        .ok_or(SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
    let denied = || SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit);
    let _stream = ctx.streams.reserve().map_err(|_| denied())?;
    let permit = reserve_inbound_udp_nat_session(
        Some(&ctx.services.resource_budgets),
        ingress.identity.tag(),
        ingress.nat,
    )
    .map_err(|_| denied())?;
    let kick = CancellationToken::new();
    let association = Association {
        ctx: &ctx,
        ingress: &ingress,
        udp,
        control: DatagramControl::new(ctx.cancellation, ctx.account_cancel, &kick, ctx.policy),
        upload_end,
    };
    let _active = ctx.services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(ingress.identity.tag().into()),
            outbound_tag: None,
            network: if destination.is_some() {
                "udp"
            } else {
                "udp-packetaddr"
            },
            source: ingress.endpoint.verified_client(),
            target: destination.as_ref().map_or_else(
                || PACKET_ADDR_MAGIC_DOMAIN.into(),
                |dest| crate::stats_hooks::format_destination(dest).into_boxed_str(),
            ),
            account_id: Some(ingress.account_id.into()),
            account_name: (!ingress.account_name.is_empty()).then(|| ingress.account_name.into()),
            matched_asn: None,
        },
        Some(kick.clone()),
    );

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
    let Some(mut channel) = association
        .control
        .establish(handshake, ctx.deadline)
        .await?
    else {
        return Ok(ctx.cancelled(report));
    };
    ctx.observe(report, AsyncSocksSessionEvent::UploadReady);
    let end = match fixed {
        Some(opened) => {
            let _permit = permit;
            association.fixed(&mut channel, opened, report).await
        }
        None => association.packet_addr(&mut channel, permit, report).await,
    };
    if association.control.finish(channel.output(), end).await? {
        Ok(Termination::DirectionsClosed)
    } else {
        Ok(ctx.cancelled(report))
    }
}
