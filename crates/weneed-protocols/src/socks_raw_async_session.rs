// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Raw-specific report semantics over the common SOCKS and streaming relay.
use weneed_reality_server_flight::CancellationToken;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use weneed_socks_wire::SocksReplyCode;

#[cfg(feature = "transport-anytls")]
use crate::anytls_stream::AnyTlsUploadReady;
#[cfg(feature = "transport-hysteria2")]
use crate::hysteria2::Hysteria2UploadReady;
#[cfg(feature = "transport-tuic")]
use crate::tuic::TuicUploadReady;
use crate::http_proxy_inbound::{
    HttpExchangeOutcome, InboundClientIo, PreparedForwardHttpRequest,
    execute_http_exchange_on_upstream,
};
use crate::native_socks_relay::{
    AsyncPolicyMonitor, SocksServeContext, SplitClientIo,
};
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeFrontendReport, NativeSocksRead,
    NativeSocksWrite, NativeStreamingWrite, NativeUploadReady, StreamingRelayReport,
};
use crate::socks_async_session::{
    AsyncSocksSessionCounters, AsyncSocksSessionError, AsyncSocksSessionEvent,
    AsyncSocksSessionObserver, AsyncSocksSessionTimings,
};
use crate::vless_raw_io::{RawReader, RawWriter, VlessRawUploadEnd};
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind, VlessRawIoSnapshot,
};
use crate::{SocksRelayDirection, SocksSessionError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawAcknowledgement {
    NotApplicable,
    /// Accepted inbound connection authenticated and detached into a background carrier pool.
    DetachedCarrier,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncRawSocksSessionTermination {
    Blocked,
    AddressRejected,
    DirectionsClosed,
    Cancelled,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawSessionFailure {
    Frontend(AsyncSocksSessionError),
    Transport(VlessRawFailure),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsyncRawSocksSessionReport {
    pub protocol_session_id: Option<String>,
    pub protocol_session_id_omitted: bool,
    pub result: Result<AsyncRawSocksSessionTermination, RawSessionFailure>,
    pub timings: AsyncSocksSessionTimings,
    pub counters: AsyncSocksSessionCounters,
    pub connect_reply: Option<SocksReplyCode>,
    pub close_error: Option<io::ErrorKind>,
    pub upload_eof: Option<Duration>,
    pub upload_end: Option<VlessRawUploadEnd>,
    pub acknowledgement: RawAcknowledgement,
    pub io: VlessRawIoSnapshot,
}
impl AsyncRawSocksSessionReport {
    fn record_xhttp_id(&mut self, id: Option<&str>) {
        if let Some(id) = id {
            if id.len() <= 256 {
                self.protocol_session_id = Some(id.to_owned());
            } else {
                self.protocol_session_id_omitted = true;
            }
        }
    }

    /// Observe first submission even when the host does not retain individual
    /// session reports. Avoid cloning route and transport strings in that case.
    pub fn capture_writer_facts(
        &mut self,
        facts: &RawSessionFacts,
        admitted_at: Instant,
    ) -> Option<Instant> {
        let submitted = if facts.report_details {
            self.io = facts.snapshot();
            self.io.first_payload_write_at
        } else {
            facts.inspect_io(|io| io.first_payload_write_at)
        };
        if let Some(at) = submitted {
            self.timings.first_upload_submitted = Some(at.saturating_duration_since(admitted_at));
        }
        submitted
    }

    /// Retain the business outcome even when the caller does not need an I/O snapshot.
    pub fn apply_first_failure(&mut self, failure: Option<VlessRawFailure>) {
        if let Some(failure) = failure
            && failure.kind != VlessRawFailureKind::Cancelled
        {
            self.result = Err(RawSessionFailure::Transport(failure));
        }
    }

    pub fn finalize_io(&mut self, io: VlessRawIoSnapshot) {
        self.apply_first_failure(io.first_failure);
        self.io = io;
    }

    pub fn mark_detached_carrier(&mut self) {
        self.acknowledgement = RawAcknowledgement::DetachedCarrier;
    }
}
impl NativeFrontendReport for AsyncRawSocksSessionReport {
    type End = AsyncRawSocksSessionTermination;
    fn new_report() -> Self {
        Self {
            protocol_session_id: None,
            protocol_session_id_omitted: false,
            result: Err(RawSessionFailure::Frontend(
                SocksSessionError::RelayAborted.into(),
            )),
            timings: AsyncSocksSessionTimings::default(),
            counters: AsyncSocksSessionCounters::default(),
            connect_reply: None,
            close_error: None,
            upload_eof: None,
            upload_end: None,
            acknowledgement: RawAcknowledgement::NotApplicable,
            io: VlessRawIoSnapshot::default(),
        }
    }
    fn counters_mut(&mut self) -> &mut AsyncSocksSessionCounters {
        &mut self.counters
    }
    fn is_detached_carrier(&self) -> bool {
        self.acknowledgement == RawAcknowledgement::DetachedCarrier
    }
    fn observe(
        &mut self,
        event: AsyncSocksSessionEvent,
        at: Instant,
        admitted_at: Instant,
    ) -> bool {
        let elapsed = Some(at.saturating_duration_since(admitted_at));
        match event {
            AsyncSocksSessionEvent::MethodReplyCommitted => self.timings.method_reply = elapsed,
            AsyncSocksSessionEvent::PasswordReplyCommitted => self.timings.password_reply = elapsed,
            AsyncSocksSessionEvent::HandshakeFinished => self.timings.handshake_finished = elapsed,
            AsyncSocksSessionEvent::UploadReady => self.timings.upload_ready = elapsed,
            AsyncSocksSessionEvent::ConnectReplyCommitted(code) => {
                self.connect_reply = Some(code);
                self.timings.connect_reply = elapsed;
            }
            AsyncSocksSessionEvent::FirstApplicationSubmitted => {
                self.timings.first_upload_submitted = elapsed;
            }
            AsyncSocksSessionEvent::FirstApplicationCommitted(SocksRelayDirection::Uplink) => {
                self.timings.first_upload = elapsed;
            }
            AsyncSocksSessionEvent::FirstApplicationCommitted(SocksRelayDirection::Downlink) => {
                self.timings.first_download = elapsed;
            }
            AsyncSocksSessionEvent::DownlinkEofObserved => self.timings.downlink_eof = elapsed,
            AsyncSocksSessionEvent::CancellationObserved => {
                if self.timings.cancellation_observed.is_some() {
                    return false;
                }
                self.timings.cancellation_observed = elapsed;
            }
            AsyncSocksSessionEvent::RelayFinished => self.timings.relay_finished = elapsed,
            AsyncSocksSessionEvent::CloseFinished => self.timings.close_finished = elapsed,
            AsyncSocksSessionEvent::RelaySocketReadPendingStarted
            | AsyncSocksSessionEvent::RelaySocketReadPendingFinished
            | AsyncSocksSessionEvent::RelaySocketWritePendingStarted
            | AsyncSocksSessionEvent::RelaySocketWritePendingFinished => {}
        }
        true
    }
    fn record_protocol_id(&mut self, _id: Option<&str>) {}
    fn blocked() -> Self::End {
        Self::End::Blocked
    }
    fn address_rejected() -> Self::End {
        Self::End::AddressRejected
    }
    fn cancelled() -> Self::End {
        Self::End::Cancelled
    }
    fn is_cancelled(end: &Self::End) -> bool {
        *end == Self::End::Cancelled
    }
    fn completed() -> Self::End {
        Self::End::DirectionsClosed
    }
    fn set_result(&mut self, value: Result<Self::End, AsyncSocksSessionError>) {
        self.result = value.map_err(RawSessionFailure::Frontend);
    }
    fn set_close_error(&mut self, kind: Option<io::ErrorKind>) {
        self.close_error = kind;
    }
    fn set_close_duration(&mut self, duration: Duration) {
        self.timings.close_duration = Some(duration);
    }
    fn finish_session_time(&mut self, duration: Duration) {
        self.timings.session_finished = duration;
    }
    fn finish_relay(&mut self, eof: Option<Instant>, at: Instant, admitted_at: Instant) {
        self.timings.downlink_eof = eof.map(|t| t.saturating_duration_since(admitted_at));
        self.timings.first_upload = self
            .counters
            .uplink
            .first_committed
            .map(|t| t.saturating_duration_since(admitted_at));
        self.timings.first_download = self
            .counters
            .downlink
            .first_committed
            .map(|t| t.saturating_duration_since(admitted_at));
        self.timings.relay_finished = Some(at.saturating_duration_since(admitted_at));
    }
}
impl CaptureNativeWrite<RawWriter> for AsyncRawSocksSessionReport {
    fn capture_write(&mut self, writer: &RawWriter, admitted_at: Instant) -> Option<Instant> {
        self.capture_writer_facts(writer.facts(), admitted_at)
    }
}
impl StreamingRelayReport<RawWriter> for AsyncRawSocksSessionReport {
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }
    fn upload_finished(&mut self, observation: VlessRawUploadEnd, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }
    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
    }
}
impl CaptureNativeWrite<crate::vless_reverse::ReverseStreamWriter>
    for AsyncRawSocksSessionReport
{
    fn capture_write(
        &mut self,
        _writer: &crate::vless_reverse::ReverseStreamWriter,
        _admitted_at: Instant,
    ) -> Option<Instant> {
        None
    }
}
impl StreamingRelayReport<crate::vless_reverse::ReverseStreamWriter>
    for AsyncRawSocksSessionReport
{
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }
    fn upload_finished(&mut self, observation: VlessRawUploadEnd, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }
    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
    }
}
impl CaptureNativeWrite<DetourStreamWriter> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        _writer: &DetourStreamWriter,
        _admitted_at: Instant,
    ) -> Option<Instant> {
        None
    }
}
impl StreamingRelayReport<DetourStreamWriter> for AsyncRawSocksSessionReport {
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }
    fn upload_finished(&mut self, observation: VlessRawUploadEnd, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }
    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
    }
}

pub struct VlessRawUploadReady {
    pub reader: RawReader,
    pub writer: RawWriter,
    #[cfg(feature = "transport-ws")]
    pub maintenance: Option<
        crate::ws_transport::WsMaintenance<
            crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
        >,
    >,
}

pub struct DetourStreamReader {
    inner: tokio::io::ReadHalf<tokio::io::DuplexStream>,
}

impl NativeSocksRead for DetourStreamReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        tokio::io::AsyncReadExt::read(&mut self.inner, output).await
    }
}

pub struct DetourStreamWriter {
    inner: Option<tokio::io::WriteHalf<tokio::io::DuplexStream>>,
    finished: Option<VlessRawUploadEnd>,
    cancel: CancellationToken,
}

impl NativeSocksWrite for DetourStreamWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let Some(ref mut writer) = self.inner else {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        };
        tokio::io::AsyncWriteExt::write(writer, input).await
    }


    async fn close_session(&mut self) -> io::Result<()> {
        if let Some(mut writer) = self.inner.take() {
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut writer).await;
        }
        Ok(())
    }

    fn abort_session(&self) {
        self.cancel.cancel();
    }
}

impl NativeStreamingWrite for DetourStreamWriter {
    type EndObservation = VlessRawUploadEnd;

    async fn finish_upload(&mut self) -> io::Result<Self::EndObservation> {
        if let Some(end) = self.finished {
            return Ok(end);
        }
        if let Some(mut writer) = self.inner.take() {
            tokio::io::AsyncWriteExt::shutdown(&mut writer).await?;
        }
        let end = VlessRawUploadEnd::TcpWriteShutdown { at: Instant::now() };
        self.finished = Some(end);
        Ok(end)
    }
}

pub struct DetourStreamReady {
    pub reader: DetourStreamReader,
    pub writer: DetourStreamWriter,
}

impl DetourStreamReady {
    #[must_use]
    pub fn new(stream: tokio::io::DuplexStream, cancel: CancellationToken) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            reader: DetourStreamReader { inner: rd },
            writer: DetourStreamWriter {
                inner: Some(wr),
                finished: None,
                cancel,
            },
        }
    }
}

mod leaf_stream;
pub use leaf_stream::{LeafStream, StreamOperation};

pub enum RawUploadReady {
    Vless(VlessRawUploadReady),
    Shadowsocks(crate::shadowsocks_outbound::ShadowsocksUploadReady),
    #[cfg(feature = "transport-anytls")]
    AnyTls(AnyTlsUploadReady),
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2(Hysteria2UploadReady),
    #[cfg(feature = "transport-tuic")]
    Tuic(TuicUploadReady),
    Reverse(crate::vless_reverse::ReverseUploadReady),
    DetourStream(DetourStreamReady),
    External(Box<dyn crate::hooks::ExternalUploadReady>),
    GroupCancelled {
        inner: Box<RawUploadReady>,
        group_cancel: crate::policy_types::GroupCancellation,
    },
    WithOutbound {
        inner: Box<RawUploadReady>,
        outbound_index: usize,
    },
    PolicyGuarded {
        inner: Box<RawUploadReady>,
        admitted: Option<crate::AdmittedPolicySession>,
        timeouts: Option<crate::connection_policy::EffectiveStreamTimeouts>,
    },
}

impl RawUploadReady {
    #[must_use]
    pub fn network_lease_id(&self) -> Option<u64> {
        match self {
            Self::Vless(ready) => ready.reader.network_lease_id(),
            Self::Shadowsocks(ready) => ready.network_lease_id(),
            #[cfg(feature = "transport-anytls")]
            Self::AnyTls(ready) => ready.network_lease_id(),
            #[cfg(feature = "transport-hysteria2")]
            Self::Hysteria2(ready) => ready.network_lease_id(),
            #[cfg(feature = "transport-tuic")]
            Self::Tuic(ready) => ready.network_lease_id(),
            Self::External(ready) => ready.network_lease_id(),
            Self::Reverse(_) | Self::DetourStream(_) => None,
            Self::GroupCancelled { inner, .. }
            | Self::WithOutbound { inner, .. }
            | Self::PolicyGuarded { inner, .. } => inner.network_lease_id(),
        }
    }
}

type UnwrappedUploadReady = (
    RawUploadReady,
    Vec<crate::policy_types::GroupCancellation>,
    Option<crate::AdmittedPolicySession>,
    Option<crate::connection_policy::EffectiveStreamTimeouts>,
);

impl RawUploadReady {
    /// Relays an unwrapped outbound stream over type-erased split client halves.
    ///
    /// # Errors
    ///
    /// Returns [`SocksSessionError`] if committing the reply, relaying either direction, or
    /// closing the outbound session fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "Dispatches type-erased split streaming relay across every concrete RawUploadReady protocol variant"
    )]
    pub async fn serve_leaf_split_dyn<'a>(
        self,
        client_reader: &'a mut (dyn tokio::io::AsyncRead + Unpin + Send),
        client_writer: &'a mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        local_addr: std::net::SocketAddr,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        cancellation: &'a CancellationToken,
        observer: &'a dyn AsyncSocksSessionObserver,
        report: &'a mut AsyncRawSocksSessionReport,
        policy: Option<&'a Arc<AsyncPolicyMonitor>>,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError> {
        self.serve_leaf_split_dyn_aligned(
            client_reader,
            client_writer,
            local_addr,
            initial_payload,
            reply_version,
            skip_connect_reply,
            deadline,
            admitted_at,
            cancellation,
            observer,
            report,
            policy,
            None,
        )
        .await
    }

    /// Relays an unwrapped outbound stream over type-erased split client halves with an optional
    /// aligned downlink read chunk size.
    ///
    /// # Errors
    ///
    /// Returns [`SocksSessionError`] if committing the reply, relaying either direction, or
    /// closing the outbound session fails.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Dispatches type-erased split streaming relay across every concrete RawUploadReady protocol variant"
    )]
    pub async fn serve_leaf_split_dyn_aligned<'a>(
        self,
        client_reader: &'a mut (dyn tokio::io::AsyncRead + Unpin + Send),
        client_writer: &'a mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        local_addr: std::net::SocketAddr,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        cancellation: &'a CancellationToken,
        observer: &'a dyn AsyncSocksSessionObserver,
        report: &'a mut AsyncRawSocksSessionReport,
        policy: Option<&'a Arc<AsyncPolicyMonitor>>,
        client_preferred_write_chunk: Option<usize>,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError> {
        let client = SplitClientIo {
            reader: client_reader,
            writer: client_writer,
            local_addr,
        };
        let serve_ctx = SocksServeContext {
            reply_version,
            skip_connect_reply,
            deadline,
            admitted_at,
            cancellation,
            observer,
            policy,
        };
        match self {
            Self::Vless(mut ready) => {
                // Packet-up can retire its GET as soon as the upload drains.
                // Its reader must observe that stop before each new read.
                if !ready.writer.upload_drain_ends_session() {
                    ready.reader.align_relay_reads(
                        client_preferred_write_chunk,
                        policy.and_then(|monitor| monitor.rate_limiter()),
                    );
                }
                if ready.writer.facts().report_details {
                    report.record_xhttp_id(ready.writer.session_id());
                }
                let serve = crate::native_socks_relay::serve_stream_ready_with_policy_dyn_aligned(
                    client,
                    ready.reader,
                    ready.writer,
                    initial_payload,
                    serve_ctx,
                    report,
                    client_preferred_write_chunk,
                );
                #[cfg(feature = "transport-ws")]
                if let Some(maintenance) = ready.maintenance {
                    tokio::pin!(serve, maintenance);
                    return tokio::select! {
                        biased;
                        result = &mut serve => result,
                        () = &mut maintenance => Err(SocksSessionError::RelayAborted),
                    };
                }
                serve.await
            }
            Self::Shadowsocks(ready) => {
                let serve = crate::native_socks_relay::serve_stream_ready_with_policy_dyn_aligned(
                    client,
                    ready.reader,
                    ready.writer,
                    initial_payload,
                    serve_ctx,
                    report,
                    client_preferred_write_chunk,
                );
                #[cfg(feature = "transport-ws")]
                if let Some(maintenance) = ready.maintenance {
                    tokio::pin!(serve, maintenance);
                    return tokio::select! {
                        biased;
                        result = &mut serve => result,
                        () = &mut maintenance => Err(SocksSessionError::RelayAborted),
                    };
                }
                serve.await
            }
            #[cfg(feature = "transport-anytls")]
            Self::AnyTls(ready) => {
                crate::native_socks_relay::serve_stream_ready_with_policy_dyn_aligned(
                    client,
                    ready.reader,
                    ready.writer,
                    initial_payload,
                    serve_ctx,
                    report,
                    client_preferred_write_chunk,
                )
                .await
            }
            #[cfg(feature = "transport-hysteria2")]
            Self::Hysteria2(ready) => {
                crate::native_socks_relay::serve_stream_ready_with_policy_dyn_aligned(
                    client,
                    ready.reader,
                    ready.writer,
                    initial_payload,
                    serve_ctx,
                    report,
                    client_preferred_write_chunk,
                )
                .await
            }
            #[cfg(feature = "transport-tuic")]
            Self::Tuic(ready) => {
                crate::native_socks_relay::serve_stream_ready_with_policy_dyn_aligned(
                    client,
                    ready.reader,
                    ready.writer,
                    initial_payload,
                    serve_ctx,
                    report,
                    client_preferred_write_chunk,
                )
                .await
            }
            Self::External(ready) => {
                let (reader, writer) = ready.into_split_boxed();
                crate::native_socks_relay::serve_stream_ready_with_policy_dyn_aligned(
                    client,
                    reader,
                    writer,
                    initial_payload,
                    serve_ctx,
                    report,
                    client_preferred_write_chunk,
                )
                .await
            }
            Self::Reverse(ready) => {
                crate::native_socks_relay::serve_stream_ready_with_policy_dyn_aligned(
                    client,
                    ready.reader,
                    ready.writer,
                    initial_payload,
                    serve_ctx,
                    report,
                    client_preferred_write_chunk,
                )
                .await
            }
            Self::DetourStream(ready) => {
                crate::native_socks_relay::serve_stream_ready_with_policy_dyn_aligned(
                    client,
                    ready.reader,
                    ready.writer,
                    initial_payload,
                    serve_ctx,
                    report,
                    client_preferred_write_chunk,
                )
                .await
            }
            Self::GroupCancelled { .. }
            | Self::WithOutbound { .. }
            | Self::PolicyGuarded { .. } => {
                unreachable!("nested wrapper unwrapped before serve_leaf_split_dyn")
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Unwrapped leaf relay over InboundClientIo keeps explicit deadline, observer, report, and policy"
    )]
    async fn serve_ready_leaf_io<'a>(
        self,
        client: InboundClientIo,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        cancellation: &'a CancellationToken,
        observer: &'a dyn AsyncSocksSessionObserver,
        report: &'a mut AsyncRawSocksSessionReport,
        policy: Option<&'a Arc<AsyncPolicyMonitor>>,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError> {
        let local_addr = client.local_addr();
        let (mut client_reader, mut client_writer) = tokio::io::split(client);
        self
            .serve_leaf_split_dyn(
                &mut client_reader,
                &mut client_writer,
                local_addr,
                initial_payload,
                reply_version,
                skip_connect_reply,
                deadline,
                admitted_at,
                cancellation,
                observer,
                report,
                policy,
            )
            .await
    }

    /// Unwraps policy/group wrappers and relays over type-erased split client I/O halves.
    ///
    /// # Errors
    ///
    /// Returns [`SocksSessionError`] if a group cancellation was already triggered or if relaying fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "Type-erased split relay entry point keeps explicit client halves, reply metadata, deadline, observer, and report"
    )]
    pub async fn serve_ready_split_dyn<'a>(
        self,
        client_reader: &'a mut (dyn tokio::io::AsyncRead + Unpin + Send),
        client_writer: &'a mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        local_addr: std::net::SocketAddr,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        cancellation: &'a CancellationToken,
        observer: &'a dyn AsyncSocksSessionObserver,
        report: &'a mut AsyncRawSocksSessionReport,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError> {
        self.serve_ready_split_dyn_aligned(
            client_reader,
            client_writer,
            local_addr,
            initial_payload,
            reply_version,
            skip_connect_reply,
            deadline,
            admitted_at,
            cancellation,
            observer,
            report,
            None,
        )
        .await
    }

    /// Unwraps policy/group wrappers and relays over type-erased split client I/O halves with
    /// an optional aligned downlink read chunk size.
    ///
    /// # Errors
    ///
    /// Returns [`SocksSessionError`] if a group cancellation was already triggered or if relaying fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "Type-erased split relay entry point keeps explicit client halves, reply metadata, deadline, observer, report, and alignment"
    )]
    pub async fn serve_ready_split_dyn_aligned<'a>(
        self,
        client_reader: &'a mut (dyn tokio::io::AsyncRead + Unpin + Send),
        client_writer: &'a mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        local_addr: std::net::SocketAddr,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        cancellation: &'a CancellationToken,
        observer: &'a dyn AsyncSocksSessionObserver,
        report: &'a mut AsyncRawSocksSessionReport,
        client_preferred_write_chunk: Option<usize>,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError> {
        let (leaf, group_cancels, admitted_policy, stream_timeouts) = self.unwrap_guards()?;
        let policy_monitor = (admitted_policy.is_some() || stream_timeouts.is_some())
            .then(|| Arc::new(AsyncPolicyMonitor::new(admitted_policy, stream_timeouts)));
        let fut = leaf.serve_leaf_split_dyn_aligned(
            client_reader,
            client_writer,
            local_addr,
            initial_payload,
            reply_version,
            skip_connect_reply,
            deadline,
            admitted_at,
            cancellation,
            observer,
            report,
            policy_monitor.as_ref(),
            client_preferred_write_chunk,
        );
        await_with_group_cancels(&group_cancels, Box::pin(fut)).await
    }

    /// Unwraps policy/group wrappers and relays over generic split client I/O halves.
    ///
    /// # Errors
    ///
    /// Returns [`SocksSessionError`] if a group cancellation was already triggered or if relaying fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "Generic split relay entry point forwards explicit client halves, reply metadata, deadline, observer, and report"
    )]
    pub async fn serve_ready_split_io<'a, I, J, O>(
        self,
        client_reader: &'a mut I,
        client_writer: &'a mut J,
        local_addr: std::net::SocketAddr,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        cancellation: &'a CancellationToken,
        observer: &'a O,
        report: &'a mut AsyncRawSocksSessionReport,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError>
    where
        I: tokio::io::AsyncRead + Unpin + Send,
        J: tokio::io::AsyncWrite + Unpin + Send,
        O: AsyncSocksSessionObserver + ?Sized,
    {
        self.serve_ready_split_io_aligned(
            client_reader,
            client_writer,
            local_addr,
            initial_payload,
            reply_version,
            skip_connect_reply,
            deadline,
            admitted_at,
            cancellation,
            observer,
            report,
            None,
        )
        .await
    }

    /// Unwraps policy/group wrappers and relays over generic split client I/O halves with an
    /// optional aligned downlink read chunk size.
    ///
    /// # Errors
    ///
    /// Returns [`SocksSessionError`] if a group cancellation was already triggered or if relaying fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "Generic split relay entry point forwards explicit client halves, reply metadata, deadline, observer, report, and alignment"
    )]
    pub async fn serve_ready_split_io_aligned<'a, I, J, O>(
        self,
        client_reader: &'a mut I,
        client_writer: &'a mut J,
        local_addr: std::net::SocketAddr,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        cancellation: &'a CancellationToken,
        observer: &'a O,
        report: &'a mut AsyncRawSocksSessionReport,
        client_preferred_write_chunk: Option<usize>,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError>
    where
        I: tokio::io::AsyncRead + Unpin + Send,
        J: tokio::io::AsyncWrite + Unpin + Send,
        O: AsyncSocksSessionObserver + ?Sized,
    {
        Box::pin(self.serve_ready_split_dyn_aligned(
            client_reader,
            client_writer,
            local_addr,
            initial_payload,
            reply_version,
            skip_connect_reply,
            deadline,
            admitted_at,
            cancellation,
            observer.as_dyn_observer(),
            report,
            client_preferred_write_chunk,
        ))
        .await
    }

    fn unwrap_guards(mut self) -> Result<UnwrappedUploadReady, SocksSessionError> {
        let mut group_cancels = Vec::new();
        let mut admitted_policy = None;
        let mut stream_timeouts = None;
        loop {
            match self {
                Self::GroupCancelled {
                    inner,
                    group_cancel,
                } => {
                    if group_cancel.is_cancelled() {
                        return Err(SocksSessionError::RelayAborted);
                    }
                    group_cancels.push(group_cancel);
                    self = *inner;
                }
                Self::WithOutbound { inner, .. } => {
                    self = *inner;
                }
                Self::PolicyGuarded {
                    inner,
                    admitted,
                    timeouts,
                } => {
                    if admitted.is_some() {
                        admitted_policy = admitted;
                    }
                    if timeouts.is_some() {
                        stream_timeouts = timeouts;
                    }
                    self = *inner;
                }
                other => return Ok((other, group_cancels, admitted_policy, stream_timeouts)),
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Unwrapped TCP leaf relay keeps explicit socket, reply metadata, deadline, observer, report, and policy"
    )]
    async fn serve_ready_leaf<'a>(
        self,
        mut client: TcpStream,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        deadline: Instant,
        admitted_at: Instant,
        cancellation: &'a CancellationToken,
        observer: &'a dyn AsyncSocksSessionObserver,
        report: &'a mut AsyncRawSocksSessionReport,
        policy: Option<&'a Arc<AsyncPolicyMonitor>>,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError> {
        let local_addr = client
            .local_addr()
            .map_err(|error| SocksSessionError::LocalAddress { kind: error.kind() })?;
        let (mut client_reader, mut client_writer) = client.split();
        self
            .serve_leaf_split_dyn(
                &mut client_reader,
                &mut client_writer,
                local_addr,
                initial_payload,
                reply_version,
                false,
                deadline,
                admitted_at,
                cancellation,
                observer,
                report,
                policy,
            )
            .await
    }
}

impl NativeUploadReady for RawUploadReady {
    type Report = AsyncRawSocksSessionReport;

    fn selected_outbound_index(&self) -> Option<usize> {
        match self {
            Self::WithOutbound { outbound_index, .. } => Some(*outbound_index),
            Self::GroupCancelled { inner, .. } | Self::PolicyGuarded { inner, .. } => {
                inner.selected_outbound_index()
            }
            _ => None,
        }
    }

    fn with_policy_guard(
        self,
        admitted: Option<crate::AdmittedPolicySession>,
        timeouts: Option<crate::connection_policy::EffectiveStreamTimeouts>,
    ) -> Self {
        if admitted.is_some() || timeouts.is_some() {
            Self::PolicyGuarded {
                inner: Box::new(self),
                admitted,
                timeouts,
            }
        } else {
            self
        }
    }

    async fn serve_ready<'a, O: AsyncSocksSessionObserver + ?Sized>(
        self,
        client: TcpStream,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        deadline: Instant,
        admitted_at: Instant,
        _relay_poll_interval: Duration,
        cancellation: &'a CancellationToken,
        observer: &'a O,
        report: &'a mut Self::Report,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError> {
        let (leaf, group_cancels, admitted_policy, stream_timeouts) = self.unwrap_guards()?;
        let policy_monitor = (admitted_policy.is_some() || stream_timeouts.is_some())
            .then(|| Arc::new(AsyncPolicyMonitor::new(admitted_policy, stream_timeouts)));
        let fut = leaf.serve_ready_leaf(
            client,
            initial_payload,
            reply_version,
            deadline,
            admitted_at,
            cancellation,
            observer.as_dyn_observer(),
            report,
            policy_monitor.as_ref(),
        );
        await_with_group_cancels(&group_cancels, Box::pin(fut)).await
    }

    async fn serve_ready_io<'a, O: AsyncSocksSessionObserver + ?Sized>(
        self,
        client: InboundClientIo,
        initial_payload: Vec<u8>,
        reply_version: crate::socks_handshake::SocksReplyVersion,
        skip_connect_reply: bool,
        deadline: Instant,
        admitted_at: Instant,
        _relay_poll_interval: Duration,
        cancellation: &'a CancellationToken,
        observer: &'a O,
        report: &'a mut Self::Report,
    ) -> Result<AsyncRawSocksSessionTermination, SocksSessionError> {
        let (leaf, group_cancels, admitted_policy, stream_timeouts) = self.unwrap_guards()?;
        let policy_monitor = (admitted_policy.is_some() || stream_timeouts.is_some())
            .then(|| Arc::new(AsyncPolicyMonitor::new(admitted_policy, stream_timeouts)));
        let fut = leaf.serve_ready_leaf_io(
            client,
            initial_payload,
            reply_version,
            skip_connect_reply,
            deadline,
            admitted_at,
            cancellation,
            observer.as_dyn_observer(),
            report,
            policy_monitor.as_ref(),
        );
        await_with_group_cancels(&group_cancels, Box::pin(fut)).await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Dispatches ordinary HTTP/1.1 proxy exchanges across every concrete RawUploadReady protocol variant"
    )]
    async fn serve_http_exchange<'a>(
        self,
        client: &'a mut InboundClientIo,
        client_prebuf: &'a mut Vec<u8>,
        request: PreparedForwardHttpRequest<'a>,
        client_keep_alive: bool,
        admitted_policy: Option<crate::AdmittedPolicySession>,
        stream_timeouts: Option<crate::connection_policy::EffectiveStreamTimeouts>,
        _handshake_deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> Result<HttpExchangeOutcome, io::Error> {
        let (leaf, group_cancels, wrapped_admitted, wrapped_timeouts) = self
            .unwrap_guards()
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?;
        let eff_admitted = admitted_policy.or(wrapped_admitted);
        let eff_timeouts = stream_timeouts.or(wrapped_timeouts);
        let policy_monitor = (eff_admitted.is_some() || eff_timeouts.is_some())
            .then(|| Arc::new(AsyncPolicyMonitor::new(eff_admitted, eff_timeouts)));
        match leaf {
            Self::Vless(mut ready) => {
                let work = execute_http_exchange_on_upstream(
                    client,
                    client_prebuf,
                    request,
                    client_keep_alive,
                    &mut ready.reader,
                    &mut ready.writer,
                    policy_monitor.as_ref(),
                    cancellation,
                    &group_cancels,
                );
                #[cfg(feature = "transport-ws")]
                if let Some(maintenance) = ready.maintenance {
                    tokio::pin!(work, maintenance);
                    return tokio::select! {
                        biased;
                        res = &mut work => res,
                        () = &mut maintenance => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
                    };
                }
                work.await
            }
            Self::Shadowsocks(mut ready) => {
                let work = execute_http_exchange_on_upstream(
                    client,
                    client_prebuf,
                    request,
                    client_keep_alive,
                    &mut ready.reader,
                    &mut ready.writer,
                    policy_monitor.as_ref(),
                    cancellation,
                    &group_cancels,
                );
                #[cfg(feature = "transport-ws")]
                if let Some(maintenance) = ready.maintenance {
                    tokio::pin!(work, maintenance);
                    return tokio::select! {
                        biased;
                        res = &mut work => res,
                        () = &mut maintenance => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
                    };
                }
                work.await
            }
            #[cfg(feature = "transport-anytls")]
            Self::AnyTls(mut ready) => {
                execute_http_exchange_on_upstream(
                    client,
                    client_prebuf,
                    request,
                    client_keep_alive,
                    &mut ready.reader,
                    &mut ready.writer,
                    policy_monitor.as_ref(),
                    cancellation,
                    &group_cancels,
                )
                .await
            }
            #[cfg(feature = "transport-hysteria2")]
            Self::Hysteria2(mut ready) => {
                execute_http_exchange_on_upstream(
                    client,
                    client_prebuf,
                    request,
                    client_keep_alive,
                    &mut ready.reader,
                    &mut ready.writer,
                    policy_monitor.as_ref(),
                    cancellation,
                    &group_cancels,
                )
                .await
            }
            #[cfg(feature = "transport-tuic")]
            Self::Tuic(mut ready) => {
                execute_http_exchange_on_upstream(
                    client,
                    client_prebuf,
                    request,
                    client_keep_alive,
                    &mut ready.reader,
                    &mut ready.writer,
                    policy_monitor.as_ref(),
                    cancellation,
                    &group_cancels,
                )
                .await
            }
            Self::External(ready) => {
                let (mut reader, mut writer) = ready.into_split_boxed();
                execute_http_exchange_on_upstream(
                    client,
                    client_prebuf,
                    request,
                    client_keep_alive,
                    &mut reader,
                    &mut writer,
                    policy_monitor.as_ref(),
                    cancellation,
                    &group_cancels,
                )
                .await
            }
            Self::Reverse(mut ready) => {
                execute_http_exchange_on_upstream(
                    client,
                    client_prebuf,
                    request,
                    client_keep_alive,
                    &mut ready.reader,
                    &mut ready.writer,
                    policy_monitor.as_ref(),
                    cancellation,
                    &group_cancels,
                )
                .await
            }
            Self::DetourStream(mut ready) => {
                execute_http_exchange_on_upstream(
                    client,
                    client_prebuf,
                    request,
                    client_keep_alive,
                    &mut ready.reader,
                    &mut ready.writer,
                    policy_monitor.as_ref(),
                    cancellation,
                    &group_cancels,
                )
                .await
            }
            Self::GroupCancelled { .. }
            | Self::WithOutbound { .. }
            | Self::PolicyGuarded { .. } => unreachable!(),
        }
    }
}

async fn await_with_group_cancels<F>(
    group_cancels: &[crate::policy_types::GroupCancellation],
    leaf: F,
) -> Result<AsyncRawSocksSessionTermination, SocksSessionError>
where
    F: std::future::Future<Output = Result<AsyncRawSocksSessionTermination, SocksSessionError>>,
{
    if group_cancels.is_empty() {
        return leaf.await;
    }
    let wait_cancels = async {
        if let [single] = group_cancels {
            single.cancelled().await;
        } else {
            let mut futs: Vec<_> = group_cancels
                .iter()
                .map(|g| Box::pin(g.cancelled()))
                .collect();
            std::future::poll_fn(|cx| {
                for fut in &mut futs {
                    if fut.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                }
                std::task::Poll::Pending
            })
            .await;
        }
    };
    tokio::select! {
        biased;
        () = wait_cancels => Err(SocksSessionError::RelayAborted),
        res = leaf => res,
    }
}
