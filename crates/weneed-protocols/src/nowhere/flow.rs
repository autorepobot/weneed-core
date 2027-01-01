// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-flow NW3 request setup, policy admission, `SetupResult` signaling,
//! and TCP/UDP outbound relay handoff shared by Portal and Egress endpoints.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_config_adapter::NativeAccountControl;
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::NativeTunUdpNatPlan;
use weneed_nowhere_wire::wire::{Request, SetupResult};
use weneed_platform_net::connection_budget::StreamBudget;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host, InboundIdentity, InboundPrincipal, Network};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

use super::address::{nowhere_address_to_destination, read_request, send_setup_result};
use super::egress::EgressDispatchContext;
use super::portal::Portal;
use crate::connection_policy::AdmittedPolicySession;
use crate::inbound::{DynHandshakeDropGuard, InboundServices};
use crate::native_socks_transport::{NativeDispatch, NativeUploadReady, TcpDispatchRequest};
use crate::raw_server_async_session::{is_raw_async_cancellation, select_establishment};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionObserver};
use crate::socks_handshake::{
    PendingSocksConnect, SocksConnectHost, SocksHandshakeIoError, SocksReplyVersion,
};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport as Report, AsyncRawSocksSessionTermination as End,
};
use crate::socks_session::SocksSessionError;
use crate::{PlatformNetworkError, TcpDispatchError};

pub(super) type FlowResult = std::result::Result<End, AsyncSocksSessionError>;

/// A reply to an incomplete request can still be submitted after a read
/// failure. Its transport lifetime is independent of the reported result.
pub(super) struct Completion {
    pub(super) outcome: FlowResult,
    #[cfg(feature = "quic")]
    pub(super) submitted: bool,
}

impl From<FlowResult> for Completion {
    fn from(outcome: FlowResult) -> Self {
        Self {
            #[cfg(feature = "quic")]
            submitted: matches!(
                outcome,
                Ok(End::DirectionsClosed | End::Blocked | End::AddressRejected)
            ),
            outcome,
        }
    }
}

impl Completion {
    // A decoder error alone is not a transport failure. Keep cancellation and
    // write errors from the rejection unless the reader itself failed first.
    fn rejected_input(reply: FlowResult, read_failure: Option<io::ErrorKind>) -> Self {
        let mut completion = Self::from(reply);
        if let Some(kind) = read_failure {
            completion.outcome = Err(handshake_error(kind));
        }
        completion
    }
}

// A short frame ending in a clean EOF and an error returned by the reader
// can both produce UnexpectedEof. Observe the source only during setup.
struct SetupInput<'a, R> {
    reader: &'a mut R,
    failed: bool,
}

impl<R: AsyncRead + Unpin> AsyncRead for SetupInput<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut *this.reader).poll_read(cx, output);
        this.failed = matches!(result, Poll::Ready(Err(_)));
        result
    }
}

pub(super) fn handshake_error(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::Read { kind }).into()
}

// Inspect the cause before collapsing an I/O error to its redacted kind.
// A token that changed after the failing poll cannot change this result.
pub(super) fn setup_io_failure(error: &io::Error) -> FlowResult {
    if is_raw_async_cancellation(error) {
        Ok(End::Cancelled)
    } else {
        Err(handshake_error(error.kind()))
    }
}

pub(super) enum OpenFailure {
    Cancelled,
    Refused(SetupResult),
}

impl OpenFailure {
    fn tcp(error: TcpDispatchError, cancel: &CancellationToken) -> Self {
        match error {
            TcpDispatchError::Cancelled
            | TcpDispatchError::Platform(PlatformNetworkError::Cancelled)
                if cancel.is_cancelled() =>
            {
                Self::Cancelled
            }
            _ => Self::Refused(SetupResult::DialFailed),
        }
    }

    pub(super) async fn finish(
        self,
        flow: &Flow<'_>,
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> FlowResult {
        match self {
            Self::Cancelled => Ok(End::Cancelled),
            Self::Refused(status) => flow.reject(writer, status).await,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum FlowOwner<'a> {
    Portal(&'a Portal),
    Egress(&'a EgressDispatchContext),
}

impl<'a> FlowOwner<'a> {
    pub(super) fn inbound_tag(self) -> &'a str {
        match self {
            Self::Portal(portal) => &portal.tag,
            Self::Egress(ctx) => &ctx.inbound_tag,
        }
    }

    pub(super) fn identity(self) -> &'a Arc<InboundIdentity> {
        match self {
            Self::Portal(portal) => &portal.identity,
            Self::Egress(ctx) => &ctx.identity,
        }
    }

    pub(super) fn principal(self) -> InboundPrincipal {
        match self {
            Self::Portal(portal) => portal.principal(),
            Self::Egress(_) => InboundPrincipal::default(),
        }
    }

    pub(super) fn account_id(self) -> Option<&'a str> {
        match self {
            Self::Portal(portal) => Some(portal.plan.account_id()),
            Self::Egress(_) => None,
        }
    }

    pub(super) fn tcp_relay(self) -> bool {
        match self {
            Self::Portal(portal) => portal.plan.tcp_relay(),
            Self::Egress(ctx) => ctx.tcp_relay,
        }
    }

    pub(super) fn udp_relay(self) -> bool {
        match self {
            Self::Portal(portal) => portal.plan.udp_relay(),
            Self::Egress(ctx) => ctx.udp_relay,
        }
    }

    #[cfg(feature = "udp-relay")]
    pub(super) fn udp_nat(self) -> NativeTunUdpNatPlan {
        match self {
            Self::Portal(portal) => portal.plan.udp_nat(),
            Self::Egress(ctx) => ctx.udp_nat,
        }
    }
}

pub(super) struct Flow<'a> {
    pub owner: FlowOwner<'a>,
    pub services: &'a InboundServices,
    pub endpoint: InboundEndpointContext,
    pub streams: &'a StreamBudget,
    pub observer: &'a dyn AsyncSocksSessionObserver,
    pub cancel: &'a CancellationToken,
    pub admitted_at: Instant,
    pub deadline: Instant,
}

impl Flow<'_> {
    pub(super) async fn run<R, W>(
        &self,
        mut read: R,
        mut write: W,
        first_byte: Option<u8>,
        handshake_guard: Option<DynHandshakeDropGuard<'_>>,
        #[cfg(all(feature = "quic", feature = "udp-relay"))] quic_channel: Option<
            super::quic::Channel,
        >,
        report: &mut Report,
    ) -> Completion
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let mut input = SetupInput {
            reader: &mut read,
            failed: false,
        };
        let parsed = select_establishment(
            read_request(&mut input, first_byte),
            Some(self.deadline),
            self.cancel,
        )
        .await;
        drop(handshake_guard);

        let request = match parsed {
            Ok(req) => req,
            Err(err) if is_raw_async_cancellation(&err) => return Ok(End::Cancelled).into(),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                ) =>
            {
                return Err(handshake_error(err.kind())).into();
            }
            Err(err) => {
                let read_failure = input.failed.then_some(err.kind());
                let reply = self.reject(&mut write, SetupResult::InvalidRequest).await;
                return Completion::rejected_input(reply, read_failure);
            }
        };

        let relay_allowed = match &request {
            Request::Tcp(_) => self.owner.tcp_relay(),
            Request::Udp => self.owner.udp_relay(),
        };
        if !relay_allowed {
            return self
                .reject(&mut write, SetupResult::DialFailed)
                .await
                .into();
        }

        let Ok(_stream_permit) = self.streams.reserve() else {
            return self.reject(&mut write, SetupResult::FlowLimit).await.into();
        };

        let default_ctrl = NativeAccountControl::default();
        let account_pair = self.owner.account_id().map(|id| (id, &default_ctrl));
        let Ok(policy) = self.services.tcp_dispatcher.admit_socks_policy(
            Some(self.owner.inbound_tag()),
            account_pair,
            self.endpoint.verified_client_ip(),
        ) else {
            return self.reject(&mut write, SetupResult::FlowLimit).await.into();
        };

        match request {
            Request::Tcp(wire_target) => {
                let Ok(target) = nowhere_address_to_destination(&wire_target, Network::Tcp) else {
                    return self
                        .reject(&mut write, SetupResult::InvalidRequest)
                        .await
                        .into();
                };
                self.serve_tcp(&mut read, &mut write, &target, policy, report)
                    .await
            }
            Request::Udp => {
                #[cfg(all(feature = "quic", feature = "udp-relay"))]
                if let Some(channel) = quic_channel {
                    return channel
                        .serve(self, read, write, policy.as_ref(), report)
                        .await
                        .into();
                }
                #[cfg(feature = "udp-relay")]
                {
                    super::outlet::serve(self, read, write, policy.as_ref(), report).await
                }
                #[cfg(not(feature = "udp-relay"))]
                {
                    drop(policy);
                    self.reject(&mut write, SetupResult::InternalError).await
                }
            }
        }
        .into()
    }

    pub(super) async fn reject(
        &self,
        write: &mut (impl AsyncWrite + Unpin),
        status: SetupResult,
    ) -> FlowResult {
        match select_establishment(
            async {
                send_setup_result(write, status).await?;
                write.shutdown().await
            },
            Some(self.deadline),
            self.cancel,
        )
        .await
        {
            Ok(()) => Ok(End::Blocked),
            Err(error) => setup_io_failure(&error),
        }
    }

    pub(super) async fn ready(&self, write: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        select_establishment(
            send_setup_result(write, SetupResult::Ready),
            Some(self.deadline),
            self.cancel,
        )
        .await
    }

    pub(super) fn record_counters(&self, selected: Option<usize>, up: u64, down: u64) {
        let outbound_tag =
            selected.and_then(|i| self.services.outbound_tags.get(i).map(Box::as_ref));
        self.services.stats.record_bytes(
            Some(self.owner.inbound_tag()),
            outbound_tag,
            self.owner.account_id(),
            up,
            down,
        );
    }

    async fn serve_tcp(
        &self,
        reader: &mut (impl AsyncRead + Unpin + Send),
        writer: &mut (impl AsyncWrite + Unpin + Send),
        target: &Destination,
        policy: Option<AdmittedPolicySession>,
        report: &mut Report,
    ) -> FlowResult {
        let dispatcher = self.services.tcp_dispatcher.as_ref();
        let host = match target.host() {
            Host::Ip(ip) => SocksConnectHost::Ip(*ip),
            Host::Domain(domain) => SocksConnectHost::Domain(domain.as_str().as_bytes().into()),
        };
        let pending = PendingSocksConnect::for_inbound(
            host,
            target.port(),
            Vec::new(),
            Some(Arc::clone(self.owner.identity())),
            self.owner.principal(),
        )
        .with_endpoint_context(self.endpoint.clone());
        let source = self.endpoint.verified_client();
        if !dispatcher.accepts_target(pending.host()) {
            return self.reject(writer, SetupResult::DialFailed).await;
        }
        if let Err(error) = dispatcher
            .precheck_static_route(&pending, source, self.deadline, self.cancel)
            .await
        {
            return OpenFailure::tcp(error, self.cancel)
                .finish(self, writer)
                .await;
        }

        let existing = self.observer.core_session_id();
        let registration = existing
            .is_none()
            .then(|| self.services.registry.register());
        let session_id = existing.or_else(|| {
            registration
                .as_ref()
                .map(crate::vless_raw_state::SessionRegistration::id)
        });
        let outcome = dispatcher
            .dispatch_tcp(TcpDispatchRequest {
                pending: &pending,
                session_id,
                deadline: self.deadline,
                cancel: self.cancel,
                scope: None,
                source,
                sniff_source: None,
                report_route_drop: true,
            })
            .await;
        let ready = match outcome {
            Ok(NativeDispatch::UploadReady(ready)) => ready,
            Ok(NativeDispatch::Blocked) => {
                return self.reject(writer, SetupResult::DialFailed).await;
            }
            Err(error) => {
                return OpenFailure::tcp(error, self.cancel)
                    .finish(self, writer)
                    .await;
            }
        };
        let selected = ready.selected_outbound_index();
        let timeouts = dispatcher
            .effective_stream_timeouts(Some(self.owner.inbound_tag()), None, selected)
            .map(|t| t.with_live_counters(dispatcher.live_conn_counters(session_id)));
        let ready = ready.with_policy_guard(policy, timeouts);
        if let Err(error) = self.ready(writer).await {
            return setup_io_failure(&error);
        }
        let result = ready
            .serve_ready_split_io(
                reader,
                writer,
                self.endpoint.route_local(),
                Vec::new(),
                SocksReplyVersion::V5,
                true,
                self.deadline,
                self.admitted_at,
                self.cancel,
                self.observer,
                report,
            )
            .await;
        self.record_counters(
            selected,
            report.counters.uplink.committed_bytes,
            report.counters.downlink.committed_bytes,
        );
        result.map_err(Into::into)
    }
}
