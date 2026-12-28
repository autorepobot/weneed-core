// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Distinguish a submitted application terminal, a transport write shutdown,
//! and the final release of a duplex carrier.

use std::io;
use std::time::{Duration, Instant};

use super::{
    NativeStreamingWrite, RawBodyWriter, RawWriter, RealityDirectControl, VlessRawFailure,
    VlessRawFailureKind, VlessRawPhase, VlessRawSecurity, io_failure, observed,
};
use crate::native_socks_transport::{StreamEndPolicy, StreamUploadEnd};
#[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
use crate::native_socks_transport::ResponseRetirement;
use tokio::io::AsyncWriteExt as _;

/// Preserve the transport's submission or validation instant. Only a local
/// `END_STREAM` can populate the local shutdown observation.
pub(crate) fn grpc_upload_end(facts: &super::RawSessionFacts) -> io::Result<StreamUploadEnd> {
    match facts.inspect_io(|state| state.grpc_request_end) {
        Some(crate::GrpcRequestEnd::LocalEndSubmitted { at }) => {
            facts.update(|state| state.write_shutdown_at = Some(at));
            Ok(StreamUploadEnd::GrpcRequestEndStream { at })
        }
        Some(crate::GrpcRequestEnd::PeerStoppedAfterCompleteResponse { at }) => {
            Ok(StreamUploadEnd::GrpcPeerStopped { at })
        }
        None => {
            facts.fail(VlessRawFailure::new(
                VlessRawPhase::Shutdown,
                VlessRawFailureKind::Internal,
            ));
            Err(io::Error::other(
                "gRPC shutdown did not publish its request terminal",
            ))
        }
    }
}

#[cfg(feature = "transport-xhttp")]
pub(crate) const fn xhttp_upload_end(
    mode: weneed_xhttp::xhttp_client_request::XhttpClientMode,
    at: Instant,
) -> StreamUploadEnd {
    use weneed_xhttp::xhttp_client_request::XhttpClientMode;
    match mode {
        XhttpClientMode::PacketUp => StreamUploadEnd::XhttpPacketUploadsDrained { at },
        XhttpClientMode::StreamOne | XhttpClientMode::StreamUp => {
            StreamUploadEnd::XhttpRequestBodyFinished { at }
        }
    }
}

/// A framed protocol can signal EOF while its streaming HTTP response is
/// still open. The reader publishes EOF, but only the session owner can start
/// draining after the independent request has also been submitted.
#[cfg(any(feature = "transport-xhttp", feature = "transport-legacy-http"))]
#[derive(Default)]
pub struct FramedResponse {
    received: std::sync::atomic::AtomicBool,
    deadline: std::sync::OnceLock<Instant>,
    failure: std::sync::OnceLock<io::ErrorKind>,
    #[cfg(all(feature = "transport-legacy-http", feature = "udp-relay"))]
    withdrawal: std::sync::OnceLock<crate::CancellationToken>,
}

#[cfg(feature = "transport-xhttp")]
pub(super) fn poll_response_end(
    io: std::pin::Pin<&mut super::OwnedRawIo>,
    cx: &mut std::task::Context<'_>,
    deadline: Instant,
) -> std::task::Poll<io::Result<()>> {
    if tokio::time::Instant::now() >= deadline.into() {
        return std::task::Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
    }
    let mut byte = [0];
    let mut trailer = tokio::io::ReadBuf::new(&mut byte);
    std::task::ready!(tokio::io::AsyncRead::poll_read(io, cx, &mut trailer))?;
    if !trailer.filled().is_empty() {
        return std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP response data after protocol EOF",
        )));
    }
    std::task::Poll::Ready(Ok(()))
}

#[cfg(any(feature = "transport-xhttp", feature = "transport-legacy-http"))]
impl FramedResponse {
    /// Publish an authenticated protocol end after all preceding frames were decoded.
    pub fn received(&self) {
        self.received
            .store(true, std::sync::atomic::Ordering::Release);
    }

    #[must_use]
    pub fn has_terminal(&self) -> bool {
        self.received.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Only a full datagram close withdraws an unfinished download. TCP
    /// readers and directional UDP finishes never arm this signal.
    #[cfg(all(feature = "transport-legacy-http", feature = "udp-relay"))]
    pub fn datagram_withdrawal(&self) -> &crate::CancellationToken {
        self.withdrawal.get_or_init(crate::CancellationToken::new)
    }

    #[cfg(all(feature = "transport-legacy-http", feature = "udp-relay"))]
    pub(crate) fn withdrawn(&self) -> bool {
        self.withdrawal.get().is_some_and(crate::CancellationToken::is_cancelled)
            && !self.has_terminal()
    }

    /// Retain the first framing or carrier failure across both halves and retries.
    pub fn fail(&self, kind: io::ErrorKind) {
        self.failure.get_or_init(|| kind);
    }

    /// # Errors
    /// Returns the first failure seen after the last verified frame.
    pub fn check(&self) -> io::Result<()> {
        match self.failure.get() {
            Some(kind) => Err((*kind).into()),
            None => Ok(()),
        }
    }

    /// Start a nonrenewable drain only after the upload has been submitted.
    #[must_use]
    pub fn begin(&self) -> Option<Instant> {
        self.has_terminal().then(|| {
                *self.deadline.get_or_init(|| {
                    // Use the runtime's monotonic clock for the entire drain.
                    (tokio::time::Instant::now() + Duration::from_secs(5)).into_std()
                })
            })
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.deadline.get().copied()
    }
}

#[derive(Clone, Copy)]
pub(super) enum Upload {
    Open,
    Finishing(Instant),
    Finished(StreamUploadEnd),
}

impl Upload {
    pub(super) const fn open(self) -> bool {
        matches!(self, Self::Open)
    }
}

impl RawWriter {
    /// A datagram association ends both directions. No later stream
    /// consumer is available to surface an incomplete carrier close.
    #[cfg(all(feature = "transport-ws", feature = "udp-relay"))]
    pub fn require_datagram_retirement(&mut self) {
        self.datagram_owner = true;
    }

    #[cfg(feature = "transport-legacy-http")]
    pub(super) async fn retire_framed_h2(&mut self) -> io::Result<()> {
        let RawBodyWriter::Vmess(codec) = &self.body else {
            return Ok(());
        };
        if !codec
            .response_end
            .as_ref()
            .is_some_and(|end| end.has_terminal())
        {
            return Ok(());
        }
        let Some(io) = self.io.as_mut() else {
            return Ok(());
        };
        // The dedicated H2 owner keeps one deadline across the HTTP end,
        // GOAWAY and EOF, even when this shutdown future is dropped.
        tokio::select! {
            biased;
            () = self.facts.cancellation.cancelled() => Ok(()),
            result = observed(io.shutdown(), &self.counters.shutdowns) => result,
        }.inspect_err(|error| io_failure(&self.facts, VlessRawPhase::Shutdown, error))
    }

    fn directional_terminal(&self) -> bool {
        #[cfg(feature = "transport-mkcp")]
        let closes_session = self.whole_connection_close || self.mkcp_peer_close.is_some();
        #[cfg(not(feature = "transport-mkcp"))]
        let closes_session = self.whole_connection_close;
        closes_session
            && matches!(&self.body, RawBodyWriter::Vmess(codec) if codec.has_terminal_frame())
    }

    /// Only an actual protocol terminal can defer a whole-connection Close.
    fn finish_body(&mut self) -> io::Result<bool> {
        let directional = self.directional_terminal();
        let RawBodyWriter::Vmess(codec) = &mut self.body else {
            return Ok(false);
        };
        #[cfg(feature = "transport-mkcp")]
        if codec.front().is_empty()
            && self
                .mkcp_peer_close
                .as_ref()
                .is_some_and(weneed_reality_server_flight::CancellationToken::is_cancelled)
        {
            return Ok(false);
        }
        #[cfg(feature = "transport-ws")]
        if codec.front().is_empty()
            && self
                .ws_retirement
                .as_ref()
                .is_some_and(crate::ws_transport::WsMaintenance::peer_close_received)
        {
            // No new data after a peer Close. Pending bytes still have to flush or fail.
            return Ok(false);
        }
        #[cfg(feature = "transport-ws")]
        if codec.has_terminal_frame()
            && let Some(owner) = &self.ws_retirement
        {
            owner.deadlines().sending_terminal();
        }
        codec.finish()?;
        Ok(directional)
    }

    async fn submit_end(&mut self) -> io::Result<bool> {
        if self.pending_trojan_header.is_some() {
            self.write_trojan_pending(&[]).await?;
        }
        let framed = self.finish_body()?;
        self.flush_body().await?;
        let io = self.io.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        observed(io.flush(), &self.counters.writes).await?;
        if !framed {
            observed(io.shutdown(), &self.counters.shutdowns).await?;
        }
        Ok(framed)
    }

    fn retirement_deadline(&self) -> Option<Instant> {
        if self.facts.cancellation.is_cancelled() {
            return None;
        }
        match self.upload {
            Upload::Finished(StreamUploadEnd::RequestTerminalFlushed { .. }) => {
                #[cfg(feature = "transport-ws")]
                if let Some(budget) = self.ws_close_budget() {
                    return Some(budget.begin());
                }
                Some(Instant::now() + Duration::from_secs(5))
            }
            #[cfg(feature = "transport-xhttp")]
            Upload::Finished(StreamUploadEnd::XhttpRequestBodyFinished { .. }
                | StreamUploadEnd::XhttpPacketUploadsDrained { .. }) => {
                self.xhttp.as_ref()?.framed_response.as_ref()?.begin()
            }
            _ => None,
        }
    }

    pub(super) async fn finish_carrier(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        if let Some(deadline) = self.retirement_deadline() {
            let io = self.io.as_mut().ok_or(io::ErrorKind::NotConnected)?;
            let shutdown = tokio::select! {
                biased;
                () = self.facts.cancellation.cancelled() => None,
                result = tokio::time::timeout_at(
                    deadline.into(),
                    observed(io.shutdown(), &self.counters.shutdowns),
                ) => Some(result.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))),
            };
            if let Some(shutdown) = shutdown {
                result = shutdown;
                match &result {
                    Ok(()) => self.facts.update(|state| {
                        state.write_shutdown_at.get_or_insert_with(Instant::now);
                    }),
                    Err(error) => io_failure(&self.facts, VlessRawPhase::Shutdown, error),
                }
            }
        }

        // Retain the physical lease until the transport owner has published
        // the observed end. The first failure and retirement are distinct.
        #[cfg(feature = "transport-ws")]
        if let Some(retirement) = self.ws_retirement.as_mut() {
            let joined = retirement.join_retirement().await;
            #[cfg(feature = "udp-relay")]
            let snapshot = if self.datagram_owner {
                let (snapshot, receipt) = joined.checked();
                if result.is_ok() && let Err(error) = receipt {
                    io_failure(&self.facts, VlessRawPhase::Shutdown, &error);
                    result = Err(error);
                }
                snapshot
            } else {
                joined.into_snapshot()
            };
            #[cfg(not(feature = "udp-relay"))]
            let snapshot = joined.into_snapshot();
            self.facts.update(|state| {
                if self.security == VlessRawSecurity::Tls
                    && let Some(at) = snapshot.tls.and_then(|tls| tls.peer_close_notify_at)
                {
                    state.tls_peer_close_notify_at = Some(at);
                }
                state.ws_closure = Some(snapshot);
            });
        }
        result
    }

    fn observe_end(&self, at: Instant) -> io::Result<StreamUploadEnd> {
        if self.http2 == super::Http2Carrier::Grpc {
            return grpc_upload_end(&self.facts);
        }
        self.facts
            .update(|state| state.write_shutdown_at = Some(at));
        Ok(self.end_observation(at))
    }

    fn end_observation(&self, at: Instant) -> StreamUploadEnd {
        if self.http2 == super::Http2Carrier::Legacy {
            return StreamUploadEnd::Http2UploadClosed { at };
        }
        #[cfg(feature = "transport-xhttp")]
        if let Some(session) = &self.xhttp {
            return xhttp_upload_end(session.mode, at);
        }
        #[cfg(feature = "transport-mkcp")]
        if self.mkcp_peer_close.is_some() {
            return StreamUploadEnd::MkcpUploadClosed { at };
        }
        if self.whole_connection_close {
            return StreamUploadEnd::WebSocketConnectionClosed { at };
        }
        if self
            .direct
            .as_ref()
            .is_some_and(RealityDirectControl::write_requested)
        {
            return StreamUploadEnd::TcpWriteShutdown { at };
        }
        match self.security {
            VlessRawSecurity::Plain => StreamUploadEnd::TcpWriteShutdown { at },
            VlessRawSecurity::Reality | VlessRawSecurity::Tls => {
                StreamUploadEnd::TlsCloseNotifyFlushed { at }
            }
        }
    }

    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    fn response_retirement(&self) -> ResponseRetirement {
        match &self.body {
            RawBodyWriter::Vmess(codec) if codec.has_terminal_frame() && codec.response_end.is_some() => {
                ResponseRetirement::AfterResponseFraming
            }
            _ => ResponseRetirement::AfterUpload,
        }
    }

    #[cfg(feature = "transport-xhttp")]
    fn request_end_policy(
        &self,
        mode: weneed_xhttp::xhttp_client_request::XhttpClientMode,
    ) -> StreamEndPolicy {
        use crate::native_socks_transport::PacketEnd;
        use weneed_xhttp::xhttp_client_request::XhttpClientMode;

        let retirement = self.response_retirement();
        let fallback = Duration::from_secs(5);
        match mode {
            XhttpClientMode::StreamOne | XhttpClientMode::StreamUp => StreamEndPolicy::RequestBody {
                suffix_limit: weneed_xhttp::upload_boundary::UPLOAD_SUFFIX_LIMIT,
                unmonitored_idle: (mode == XhttpClientMode::StreamUp).then_some(fallback),
                retirement,
            },
            XhttpClientMode::PacketUp => StreamEndPolicy::Packets {
                idle_after_response: fallback,
                end: match &self.body {
                    RawBodyWriter::Vmess(codec) if codec.has_terminal_frame() => {
                        PacketEnd::Protocol(retirement)
                    }
                    _ => PacketEnd::NoMarker,
                },
            },
        }
    }

    #[cfg(feature = "transport-ws")]
    fn ws_close_budget(&self) -> Option<crate::ws_transport::WsCloseBudget> {
        self.ws_retirement.as_ref().and_then(
            crate::ws_transport::WsMaintenance::<
                crate::ws_transport::WsClientIo<super::RawIo>,
            >::close_budget,
        )
    }
}

impl NativeStreamingWrite for RawWriter {
    type EndObservation = StreamUploadEnd;

    fn end_policy(&self) -> StreamEndPolicy {
        #[cfg(feature = "transport-xhttp")]
        if let Some(session) = &self.xhttp {
            return self.request_end_policy(session.mode);
        }
        #[cfg(feature = "transport-legacy-http")]
        if self.response_retirement() == ResponseRetirement::AfterResponseFraming {
            return StreamEndPolicy::FramedResponse;
        }
        #[cfg(feature = "transport-mkcp")]
        if self.mkcp_peer_close.is_some() {
            return if self.directional_terminal() {
                StreamEndPolicy::Duplex
            } else {
                StreamEndPolicy::FinalResponse
            };
        }
        if self.whole_connection_close && !self.directional_terminal() {
            StreamEndPolicy::WholeSession
        } else if self.http2 == super::Http2Carrier::Grpc {
            StreamEndPolicy::FinalResponse
        } else {
            StreamEndPolicy::Duplex
        }
    }

    #[cfg(any(feature = "transport-grpc", feature = "transport-ws"))]
    fn end_watch(&self) -> crate::native_socks_transport::StreamEndWatch {
        use crate::native_socks_transport::StreamEndWatch;

        #[cfg(feature = "transport-grpc")]
        if let Some(budget) = &self.response_drain {
            return StreamEndWatch::GrpcResponse(budget.clone());
        }
        #[cfg(feature = "transport-ws")]
        if let Some(ws) = &self.ws_retirement {
            if self.directional_terminal() {
                return StreamEndWatch::CarrierClose(ws.upload_stop());
            }
            if let Some(budget) = self.ws_close_budget() {
                return StreamEndWatch::WebSocket(budget);
            }
        }
        StreamEndWatch::None
    }

    async fn finish_upload(&mut self) -> io::Result<StreamUploadEnd> {
        if let Upload::Finished(end) = self.upload {
            return Ok(end);
        }
        if let Some(at) = self.facts.snapshot().write_shutdown_at {
            return self.observe_end(at);
        }
        #[cfg(feature = "transport-xhttp")]
        if self.xhttp.as_ref().is_some_and(|session| {
            session.mode == weneed_xhttp::xhttp_client_request::XhttpClientMode::PacketUp
        }) && self.facts.cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let deadline = if let Upload::Finishing(at) = self.upload {
            at
        } else {
            Instant::now() + Duration::from_secs(5)
        };
        #[cfg(feature = "transport-ws")]
        let deadline = if self.end_policy() == StreamEndPolicy::WholeSession
            && let Some(budget) = self.ws_close_budget()
        {
            deadline.min(budget.begin())
        } else {
            deadline
        };
        self.upload = Upload::Finishing(deadline);
        if self.io.is_none() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let end = match tokio::time::timeout_at(deadline.into(), self.submit_end()).await {
            Ok(Ok(true)) => StreamUploadEnd::RequestTerminalFlushed { at: Instant::now() },
            Ok(Ok(false)) => self.observe_end(Instant::now())?,
            Ok(Err(error)) => {
                io_failure(&self.facts, VlessRawPhase::Shutdown, &error);
                return Err(error);
            }
            Err(_) => {
                self.facts.fail(VlessRawFailure::new(
                    VlessRawPhase::Shutdown,
                    VlessRawFailureKind::Deadline,
                ));
                return Err(io::ErrorKind::TimedOut.into());
            }
        };
        self.upload = Upload::Finished(end);
        Ok(end)
    }
}
