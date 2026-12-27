// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Distinguish a submitted application terminal, a transport write shutdown,
//! and the final release of a duplex carrier.

use std::io;
use std::time::{Duration, Instant};

use super::{
    NativeStreamingWrite, RawBodyWriter, RawWriter, RealityDirectControl, VlessRawFailure,
    VlessRawFailureKind, VlessRawPhase, VlessRawSecurity, VlessRawUploadEnd, io_failure, observed,
};
use tokio::io::AsyncWriteExt as _;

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
    Finished(VlessRawUploadEnd),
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
            Upload::Finished(VlessRawUploadEnd::RequestTerminalFlushed { .. }) => {
                #[cfg(feature = "transport-ws")]
                if let Some(budget) = self.whole_close_budget() {
                    return Some(budget.begin());
                }
                Some(Instant::now() + Duration::from_secs(5))
            }
            #[cfg(feature = "transport-xhttp")]
            Upload::Finished(VlessRawUploadEnd::XhttpRequestBodyFinished { .. }
                | VlessRawUploadEnd::XhttpPacketUploadsDrained { .. }) => {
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

    fn observe_end(&self, at: Instant) -> io::Result<VlessRawUploadEnd> {
        if self.http2 == super::Http2Carrier::Grpc {
            return match self.facts.snapshot().grpc_request_end {
                Some(crate::GrpcRequestEnd::LocalEndSubmitted { at }) => {
                    self.facts
                        .update(|state| state.write_shutdown_at = Some(at));
                    Ok(VlessRawUploadEnd::GrpcRequestEndStream { at })
                }
                Some(crate::GrpcRequestEnd::PeerStoppedAfterCompleteResponse { at }) => {
                    Ok(VlessRawUploadEnd::GrpcPeerStopped { at })
                }
                None => {
                    self.facts.fail(VlessRawFailure::new(
                        VlessRawPhase::Shutdown,
                        VlessRawFailureKind::Internal,
                    ));
                    Err(io::Error::other(
                        "gRPC shutdown did not publish its request terminal",
                    ))
                }
            };
        }
        self.facts
            .update(|state| state.write_shutdown_at = Some(at));
        Ok(self.end_observation(at))
    }

    fn end_observation(&self, at: Instant) -> VlessRawUploadEnd {
        if self.http2 == super::Http2Carrier::Legacy {
            return VlessRawUploadEnd::Http2UploadClosed { at };
        }
        #[cfg(feature = "transport-xhttp")]
        if let Some(session) = &self.xhttp {
            return match session.mode {
                weneed_xhttp::xhttp_client_request::XhttpClientMode::PacketUp => {
                    VlessRawUploadEnd::XhttpPacketUploadsDrained { at }
                }
                _ => VlessRawUploadEnd::XhttpRequestBodyFinished { at },
            };
        }
        #[cfg(feature = "transport-mkcp")]
        if self.mkcp_peer_close.is_some() {
            return VlessRawUploadEnd::MkcpUploadClosed { at };
        }
        if self.whole_connection_close {
            return VlessRawUploadEnd::WebSocketConnectionClosed { at };
        }
        if self
            .direct
            .as_ref()
            .is_some_and(RealityDirectControl::write_requested)
        {
            return VlessRawUploadEnd::TcpWriteShutdown { at };
        }
        match self.security {
            VlessRawSecurity::Plain => VlessRawUploadEnd::TcpWriteShutdown { at },
            VlessRawSecurity::Reality | VlessRawSecurity::Tls => {
                VlessRawUploadEnd::TlsCloseNotifyFlushed { at }
            }
        }
    }
}

impl NativeStreamingWrite for RawWriter {
    type EndObservation = VlessRawUploadEnd;

    fn whole_connection_close(&self) -> bool {
        self.whole_connection_close && !self.directional_terminal()
    }

    #[cfg(feature = "transport-ws")]
    fn carrier_upload_stop(&self) -> Option<weneed_reality_server_flight::CancellationToken> {
        if !self.directional_terminal() {
            return None;
        }
        self.ws_retirement
            .as_ref()
            .map(crate::ws_transport::WsMaintenance::upload_stop)
    }

    fn packet_upload_without_fin(&self) -> bool {
        #[cfg(feature = "transport-xhttp")]
        if let Some(session) = &self.xhttp {
            return session.mode == weneed_xhttp::xhttp_client_request::XhttpClientMode::PacketUp
                && !matches!(&self.body, RawBodyWriter::Vmess(codec) if codec.has_terminal_frame());
        }
        false
    }

    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    fn close_after_framed_response(&self) -> bool {
        matches!(&self.body, RawBodyWriter::Vmess(codec)
            if codec.has_terminal_frame() && codec.response_end.is_some())
    }

    #[cfg(feature = "transport-xhttp")]
    fn split_upload_idle_fallback(&self, explicit_unbounded: bool) -> Option<Duration> {
        use weneed_xhttp::xhttp_client_request::XhttpClientMode;
        match self.xhttp.as_ref()?.mode {
            XhttpClientMode::StreamOne => None,
            XhttpClientMode::StreamUp if explicit_unbounded => None,
            // Even an unbounded application must not orphan a packet
            // upload without an HTTP request end.
            XhttpClientMode::StreamUp | XhttpClientMode::PacketUp => Some(Duration::from_secs(5)),
        }
    }

    #[cfg(feature = "transport-xhttp")]
    fn idle_request_end_budget(&self) -> Option<Duration> {
        use weneed_xhttp::xhttp_client_request::XhttpClientMode;
        matches!(self.xhttp.as_ref()?.mode, XhttpClientMode::StreamOne | XhttpClientMode::StreamUp)
            .then_some(weneed_xhttp::upload_boundary::UPLOAD_SUFFIX_LIMIT)
    }

    fn response_end_stops_upload(&self) -> bool {
        #[cfg(feature = "transport-mkcp")]
        if self.mkcp_peer_close.is_some() {
            return !self.directional_terminal();
        }
        self.whole_connection_close() || self.http2 == super::Http2Carrier::Grpc
    }
    #[cfg(feature = "transport-grpc")]
    fn response_drain_budget(&self) -> Option<crate::grpc_response_drain::GrpcResponseDrainBudget> {
        self.response_drain.clone()
    }
    #[cfg(feature = "transport-ws")]
    fn whole_close_budget(&self) -> Option<crate::ws_transport::WsCloseBudget> {
        self.ws_retirement
            .as_ref()
            .and_then(
                crate::ws_transport::WsMaintenance::<
                    crate::ws_transport::WsClientIo<super::RawIo>,
                >::close_budget,
            )
    }
    async fn finish_upload(&mut self) -> io::Result<VlessRawUploadEnd> {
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
        let deadline = if self.whole_connection_close()
            && let Some(budget) = self.whole_close_budget()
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
            Ok(Ok(true)) => VlessRawUploadEnd::RequestTerminalFlushed { at: Instant::now() },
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
