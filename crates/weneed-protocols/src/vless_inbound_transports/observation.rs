// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-inbound counters and cancellation shared by the native listeners.
//! No socket, task, runtime or dispatcher is retained by a report handle.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use weneed_reality_server_flight::CancellationToken;

use crate::SocksSessionError;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination;

pub struct VlessInboundState {
    pub raw: RawServerAsyncObserver,
    pub stop: CancellationToken,
    listeners: AtomicUsize,
    owners: AtomicUsize,
    #[cfg(feature = "transport-grpc")]
    pub grpc: crate::grpc_server::GrpcServerObserver,
    #[cfg(feature = "transport-grpc")]
    pub(crate) rpc_capacity: Option<crate::grpc_server::RpcCapacity>,
    #[cfg(feature = "transport-quic")]
    pub quic: std::sync::Mutex<crate::QuicTransportSnapshot>,
    #[cfg(feature = "transport-xhttp-h3")]
    pub h3: std::sync::OnceLock<(
        Option<weneed_xhttp::xhttp_h3_server::XhttpH3PacketEndpointReport>,
        Result<(), String>,
    )>,
}

impl VlessInboundState {
    pub(super) fn new(
        policy: crate::CoreHostPolicy,
        transport: &crate::inbound::transport::InboundTransport,
    ) -> Self {
        let _ = transport;
        let listener = policy.listener();
        Self {
            raw: RawServerAsyncObserver::new(
                listener.max_active_sessions(),
                listener.max_pending_handshakes(),
            ),
            stop: CancellationToken::new(),
            listeners: AtomicUsize::new(0),
            owners: AtomicUsize::new(0),
            #[cfg(feature = "transport-grpc")]
            grpc: crate::grpc_server::GrpcServerObserver::default(),
            #[cfg(feature = "transport-grpc")]
            rpc_capacity: if let crate::inbound::transport::InboundTransport::Grpc {
                limits,
                ..
            } = transport
            {
                Some(crate::grpc_server::RpcCapacity::new(*limits))
            } else {
                None
            },
            #[cfg(feature = "transport-quic")]
            quic: std::sync::Mutex::default(),
            #[cfg(feature = "transport-xhttp-h3")]
            h3: std::sync::OnceLock::new(),
        }
    }

    #[must_use]
    pub fn listener(self: &Arc<Self>) -> ListenerLease {
        self.listeners.fetch_add(1, Ordering::AcqRel);
        self.owners.fetch_add(1, Ordering::AcqRel);
        self.raw.runtime_alive(true);
        self.raw.owner_alive(true);
        self.raw.listener_alive(true);
        ListenerLease(self.clone())
    }

    fn owner_released(&self) {
        if self.owners.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.raw.owner_alive(false);
            self.raw.runtime_alive(false);
        }
    }

    pub(crate) fn frontend_admitted(&self) {
        self.owners.fetch_add(1, Ordering::AcqRel);
        #[cfg(feature = "transport-grpc")]
        if self.rpc_capacity.is_some() {
            return self.grpc.parent_started();
        }
        self.raw.frontend_admitted();
    }

    pub(crate) fn handshake_finished(&self) {
        #[cfg(feature = "transport-grpc")]
        if self.rpc_capacity.is_some() {
            return self.grpc.handshake_finished();
        }
        self.raw.handshake_permit_released();
    }

    pub(crate) fn frontend_finished(&self) {
        #[cfg(feature = "transport-grpc")]
        if self.rpc_capacity.is_some() {
            return self.grpc.parent_finished();
        }
        self.raw.active_permit_released();
        self.raw.task_finished();
    }

    pub(crate) fn frontend_joined(&self, error: Option<&tokio::task::JoinError>) {
        #[cfg(feature = "transport-grpc")]
        if self.rpc_capacity.is_some() {
            self.grpc.parent_joined(error);
        } else {
            self.raw.frontend_joined(error);
        }
        #[cfg(not(feature = "transport-grpc"))]
        self.raw.frontend_joined(error);
        self.owner_released();
    }

    #[cfg(feature = "transport-grpc")]
    pub async fn drain_aborted_rpcs(&self) {
        if let Some(capacity) = self.rpc_capacity.as_ref() {
            capacity.drain_aborted(&self.grpc, &self.raw).await;
        }
    }

    pub(crate) fn observe_result(
        &self,
        result: &Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>,
    ) {
        use AsyncRawSocksSessionTermination as End;
        match result {
            Ok(End::DirectionsClosed) => self.raw.sessions_completed(),
            Ok(End::Cancelled) => self.raw.sessions_cancelled(),
            Ok(End::Blocked | End::AddressRejected) => self.raw.sessions_blocked(),
            Err(AsyncSocksSessionError::Session(SocksSessionError::Handshake(error))) => {
                self.raw.handshake_failure(error.to_string());
            }
            Err(AsyncSocksSessionError::Session(SocksSessionError::Dispatch(error))) => {
                self.raw.dispatch_failure(error.to_string());
            }
            Err(error) => self.raw.relay_failure(format!("{error:?}")),
        }
    }
}

pub struct ListenerLease(Arc<VlessInboundState>);
impl Drop for ListenerLease {
    fn drop(&mut self) {
        if self.0.listeners.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.raw.listener_alive(false);
        }
        self.0.owner_released();
    }
}

/// Sample the negotiated TLS stream itself after the last split half drops.
/// A successful application copy does not prove either close notification.
pub(super) struct ServerTlsIo<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    pub stream: weneed_stream_transport::reality_async::RustlsAsyncStream<rustls::ServerConnection, IO>,
    pub observer: RawServerAsyncObserver,
}

impl<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Drop for ServerTlsIo<IO> {
    fn drop(&mut self) {
        let closure = self.stream.closure_snapshot();
        if closure.peer_close_notify_at.is_some() {
            self.observer.close_notify_received();
        }
        if closure.local_close_notify_flushed_at.is_some() {
            self.observer.close_notify_sent();
        }
        if closure.local_shutdown_at.is_some() {
            self.observer.tcp_write_shutdown();
        }
    }
}

impl<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncRead
    for ServerTlsIo<IO>
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>
    weneed_platform_net::RecordPlaintextBudget for ServerTlsIo<IO>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&self.stream)
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        weneed_platform_net::RecordPlaintextBudget::preferred_write_chunk(&self.stream)
    }
}

impl<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for ServerTlsIo<IO>
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
