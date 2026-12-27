// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! XHTTP queue admission is separate from the lifetime of the HTTP connection.

use super::{StreamHandler, StreamRequest, XhttpInbound};
use crate::inbound::{HandshakeDropGuard, InboundServices, child_session::ChildSession};
use crate::native_socks_transport::NativeFrontendReport;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::raw_server_async_session::{ApplicationOutcome, select_establishment};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination as Termination,
};
use crate::xhttp_server::QueuedApplication;
use crate::xhttp_stream_io::XhttpStreamIo;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc::Receiver;
use tokio::task::JoinSet;
use weneed_platform_net::prefixed_io::PrefixedIo;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::proxy_protocol::{ClientProvenance, InboundEndpointContext};

pub(crate) struct Applications {
    pub handler: Arc<dyn StreamHandler<PrefixedIo<XhttpStreamIo>>>,
    pub transport: Arc<XhttpInbound>,
    pub services: Arc<InboundServices>,
    pub local_addr: SocketAddr,
    pub handshake: Duration,
    pub stop: CancellationToken,
    pub inbound_stop: Option<CancellationToken>,
    pub observer: RawServerAsyncObserver,
}

impl Applications {
    pub(crate) fn start(
        self,
        tag: &str,
        accept_stop: CancellationToken,
        sessions: CancellationToken,
    ) -> io::Result<impl Future<Output = io::Result<()>> + Send + 'static + use<>> {
        let packet_idle = self.services.tcp_dispatcher
            .effective_stream_timeouts(Some(tag), None, None)
            .and_then(|limits| limits.uplink_only);
        let queue = self.transport.install(
            tag,
            &self.services.log_runtime,
            &self.stop,
            packet_idle,
            #[cfg(feature = "transport-xhttp-h3")]
            self.observer.clone(),
        )?;
        Ok(Arc::new(self).run(queue, accept_stop, sessions))
    }

    async fn run(
        self: Arc<Self>,
        mut queue: Receiver<QueuedApplication>,
        accept_stop: CancellationToken,
        sessions: CancellationToken,
    ) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        let mut accepting = true;
        let mut queue_drained = false;
        let result = loop {
            tokio::select! {
                biased;
                () = sessions.cancelled() => break Ok(()),
                () = async {
                    match &self.inbound_stop {
                        Some(stop) => stop.cancelled().await,
                        None => std::future::pending().await,
                    }
                } => break Ok(()),
                () = self.stop.cancelled() => break Ok(()),
                () = accept_stop.cancelled(), if accepting => {
                    accepting = false;
                    queue.close();
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = joined {
                        break Err(io::Error::other(error));
                    }
                }
                received = queue.recv(), if !queue_drained => {
                    if let Some(application) = received {
                        tasks.spawn(Arc::clone(&self).dispatch(application));
                    } else if accepting {
                        break Err(io::Error::other("XHTTP application channel closed unexpectedly"));
                    } else {
                        queue_drained = true;
                    }
                }
            }
        };
        drop(queue);
        self.transport.close_legacy();
        // This token belongs to this application, not its generation.
        self.stop.cancel();
        let pending = async {
            while let Some(joined) = tasks.join_next().await {
                joined.map_err(io::Error::other)?;
            }
            Ok(())
        };
        let drain = tokio::time::timeout(self.transport.options.drain, pending)
            .await
            .map_err(|_| {
                self.observer.frontend_drain_timed_out();
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "XHTTP application drain exceeded its deadline",
                )
            })
            .and_then(std::convert::identity);
        if drain.is_err() {
            tasks.shutdown().await;
        }
        result.and(drain)
    }

    async fn dispatch(self: Arc<Self>, application: QueuedApplication) {
        application.supervise(&self.stop, async |application, cancel| {
            self.serve_application(application, &cancel).await
        }).await;
    }

    async fn serve_application(
        &self,
        application: QueuedApplication,
        cancel: &CancellationToken,
    ) -> ApplicationOutcome {
        if cancel.is_cancelled() || self.stop.is_cancelled() {
            return ApplicationOutcome::Failed;
        }
        let QueuedApplication {
            mut io,
            admitted_at,
            _permit: _active,
            handshake,
        } = application;
        let Some(deadline) = admitted_at.checked_add(self.handshake) else {
            self.observer
                .handshake_failure("XHTTP application deadline overflow".to_owned());
            return ApplicationOutcome::Failed;
        };
        let observer = ChildSession::with_handshake(&self.services.registry, handshake)
            .with_upload(io.upload_boundary());
        let guard = HandshakeDropGuard::new(&observer);
        // Legacy uploads can report their real peer only after the first read.
        let mut first = [0u8; 1];
        match select_establishment(io.read(&mut first), Some(deadline), cancel).await {
            Ok(0) => return ApplicationOutcome::Failed,
            Ok(_) => {}
            Err(error) => {
                if !self.stop.is_cancelled() {
                    self.observer
                        .handshake_failure(format!("XHTTP first byte: {:?}", error.kind()));
                }
                return ApplicationOutcome::Failed;
            }
        }
        let endpoint = if let Some(peer) = io.application_peer().address() {
            InboundEndpointContext::direct_tcp(self.local_addr, peer)
        } else {
            let mut local = InboundEndpointContext::unix_local(self.local_addr, false);
            if self.transport.options.trusted_proxies.is_some() {
                local.provenance = ClientProvenance::UnverifiedProxy;
            }
            local
        };
        let mut report = AsyncRawSocksSessionReport::new_report();
        let session = StreamRequest {
            upload_boundary: Some(io.upload_boundary()),
            negotiated: super::session::Negotiation::default(),
            io: PrefixedIo {
                io,
                prefix: bytes::Bytes::copy_from_slice(&first),
            },
            endpoint,
            local_addr: self.local_addr,
            deadline,
            services: &self.services,
            admitted_at,
            cancellation: cancel,
            observer: &observer,
            report: &mut report,
            guard,
        };
        match self.handler.serve(session).await {
            Ok(end) => application_outcome(end, &report),
            Err(error) if !self.stop.is_cancelled() => {
                self.services.log_runtime.emit_runtime(
                    weneed_config_adapter::NativeLogLevel::Debug,
                    "inbound.xhttp",
                    &format!("stream ended with {error}"),
                );
                ApplicationOutcome::Failed
            }
            Err(_) => ApplicationOutcome::Failed,
        }
    }
}

fn application_outcome(end: Termination, report: &AsyncRawSocksSessionReport) -> ApplicationOutcome {
    if report.close_error.is_some() {
        return ApplicationOutcome::Failed;
    }
    match end {
        Termination::DirectionsClosed => ApplicationOutcome::Complete,
        // A finished handshake does not imply that the target accepted a
        // connection. Require the relay's explicit UploadReady event.
        Termination::Cancelled if report.timings.upload_ready.is_some() => {
            ApplicationOutcome::Cancelled
        }
        Termination::Blocked | Termination::AddressRejected | Termination::Cancelled => {
            ApplicationOutcome::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handshake_is_not_a_positive_relay_verdict() {
        let mut report = AsyncRawSocksSessionReport::new_report();
        report.timings.handshake_finished = Some(Duration::ZERO);
        assert_eq!(application_outcome(Termination::Cancelled, &report), ApplicationOutcome::Failed);
        report.timings.upload_ready = Some(Duration::ZERO);
        for end in [Termination::Blocked, Termination::AddressRejected] {
            assert_eq!(application_outcome(end, &report), ApplicationOutcome::Failed);
        }
        assert_eq!(application_outcome(Termination::Cancelled, &report), ApplicationOutcome::Cancelled);
        assert_eq!(application_outcome(Termination::DirectionsClosed, &report), ApplicationOutcome::Complete);
        report.close_error = Some(io::ErrorKind::BrokenPipe);
        assert_eq!(application_outcome(Termination::DirectionsClosed, &report), ApplicationOutcome::Failed);
        assert_eq!(application_outcome(Termination::Cancelled, &report), ApplicationOutcome::Failed);
    }
}
