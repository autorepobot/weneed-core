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

    #[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
    pub(super) async fn finish_carrier(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        if matches!(
            self.upload,
            Upload::Finished(VlessRawUploadEnd::RequestTerminalFlushed { .. })
        ) && !self.facts.cancellation.is_cancelled()
        {
            // Only retire a session-wide carrier after both protocol directions end.
            let default_deadline = Instant::now() + Duration::from_secs(5);
            #[cfg(feature = "transport-ws")]
            let deadline = self
                .whole_close_budget()
                .map_or(default_deadline, |budget| budget.begin());
            #[cfg(not(feature = "transport-ws"))]
            let deadline = default_deadline;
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
                    Ok(()) => self
                        .facts
                        .update(|state| state.write_shutdown_at = Some(Instant::now())),
                    Err(error) => io_failure(&self.facts, VlessRawPhase::Shutdown, error),
                }
            }
        }

        // Retain the physical lease until the transport owner has published
        // the observed end. The first failure and retirement are distinct.
        #[cfg(feature = "transport-ws")]
        if let Some(retirement) = self.ws_retirement.as_mut() {
            let snapshot = retirement.join_retirement().await.into_snapshot();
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
        if self.grpc {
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

    fn upload_drain_ends_session(&self) -> bool {
        #[cfg(feature = "transport-xhttp")]
        if let Some(session) = &self.xhttp {
            return session.mode == weneed_xhttp::xhttp_client_request::XhttpClientMode::PacketUp;
        }
        false
    }

    fn response_end_stops_upload(&self) -> bool {
        #[cfg(feature = "transport-mkcp")]
        if self.mkcp_peer_close.is_some() {
            return !self.directional_terminal();
        }
        self.whole_connection_close() || self.grpc || self.upload_drain_ends_session()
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
        if self.upload_drain_ends_session() && self.facts.cancellation.is_cancelled() {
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
