// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-RPC VLESS dispatch. Request EOF permits the reverse response to finish;
//! final response completion drains owned upload work and terminates the RPC.

use std::io;
use std::net::TcpStream;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::grpc_transport::{GrpcDeadlineHandle, GrpcStream};
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_establish::read_and_accept;
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_session::{
    RawSessionContext, classify_accept_error, dispatch_respond_tail, record_relay_result,
    run_plain_encrypted_session,
};
use crate::vless_encryption_server_async::EncryptedServerReader;

/// The business stream has one reader/writer owner. Its independent controller
/// only observes RST and signals stream-local cancellation while routing/dial
/// or target IO is pending. The lock never spans an await or another RPC.
pub struct GrpcRpcIo(Arc<Mutex<GrpcStream>>);
pub struct GrpcRpcControl(Arc<Mutex<GrpcStream>>);

impl GrpcRpcIo {
    pub fn new(stream: GrpcStream) -> (Self, GrpcRpcControl) {
        let shared = Arc::new(Mutex::new(stream));
        (Self(Arc::clone(&shared)), GrpcRpcControl(shared))
    }

    fn read_stop_handle(&self) -> GrpcDeadlineHandle {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline_handle()
    }
}

impl GrpcRpcControl {
    pub fn poll_reset(&self, cx: &mut Context<'_>) -> Poll<Result<h2::Reason, h2::Error>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .poll_reset(cx)
    }
    pub fn response_finished(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .response_finished()
    }

    pub fn request_read_completion(&self) -> (bool, bool) {
        let stream = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            stream.request_end_received(),
            stream.read_admission_stopped(),
        )
    }
    pub fn cancel(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline_handle()
            .cancel();
    }
}

impl weneed_platform_net::RecordPlaintextBudget for GrpcRpcIo {
    fn preferred_write_chunk(&self) -> Option<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .preferred_write_chunk()
    }
}

impl AsyncRead for GrpcRpcIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut stream = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *stream).poll_read(cx, output)
    }
}

impl AsyncWrite for GrpcRpcIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut stream = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *stream).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut stream = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut stream = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *stream).poll_shutdown(cx)
    }
}

pub async fn run_grpc_rpc_session<R, D, S>(
    stream: GrpcRpcIo,
    service: Arc<VlessTcpService<R, D, S>>,
    deadline: Option<Instant>,
    completion_budget: Duration,
    context: RawSessionContext,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let RawSessionContext {
        mut permits,
        accepted_at: _,
        peer,
        cancellation,
        observer,
        bridge,
    } = context;
    let read_stop = stream.read_stop_handle();
    if let Some(encryption) = service.server_encryption() {
        run_plain_encrypted_session(
            stream,
            encryption,
            &service,
            peer.into(),
            deadline,
            || permits.release_handshake(),
            &cancellation,
            &observer,
            &bridge,
            #[cfg(feature = "transport-ws")]
            None,
            true,
            Some(completion_budget),
            Some(read_stop),
        )
        .await;
        return;
    }
    let parsed = match read_and_accept(stream, &service, deadline, &cancellation).await {
        Ok(parsed) => parsed,
        Err(error) => {
            classify_accept_error(&error, &observer);
            return;
        }
    };
    let Some((stream, target)) = dispatch_respond_tail(
        parsed.accepted,
        "gRPC without Encryption requires empty flow",
        &service,
        peer,
        deadline,
        deadline,
        &cancellation,
        &bridge,
        &observer,
    )
    .await
    else {
        return;
    };
    permits.release_handshake();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let target = ObservedAsyncIo::target(target, &observer);
    let client_preferred_write_chunk =
        weneed_platform_net::RecordPlaintextBudget::preferred_write_chunk(&stream);
    let (mut client_reader, mut client_writer) = tokio::io::split(stream);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    let result = crate::raw_server_async_relay::relay_with_revocation(
        revoke,
        relay_grpc_directions_aligned(
            &mut client_reader,
            &mut client_writer,
            &mut target_reader,
            &mut target_writer,
            &parsed.uplink_prefix,
            &cancellation,
            &observer,
            completion_budget,
            read_stop,
            client_preferred_write_chunk,
        ),
    )
    .await;
    record_relay_result(result, &observer);
}

/// Unlike RAW, final response trailers end a gRPC RPC. A request `END_STREAM`
/// remains a directional event and never stops reverse response data. When the
/// target ends first, stop new request reads, finish the upload chunk already
/// owned by the copier, and only then publish response trailers.
///
/// # Errors
/// Returns an error if relaying either direction, draining owned upload bytes,
/// computing the completion deadline, or publishing response trailers fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Two bounded directional owners remain in the one RPC task"
)]
pub async fn relay_grpc_directions<CR, CW, TR, TW>(
    client_reader: &mut CR,
    client_writer: &mut CW,
    target_reader: &mut TR,
    target_writer: &mut TW,
    uplink_prefix: &[u8],
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    completion_budget: Duration,
    read_stop: GrpcDeadlineHandle,
) -> io::Result<AuthenticatedRelayTermination>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    relay_grpc_directions_aligned(
        client_reader,
        client_writer,
        target_reader,
        target_writer,
        uplink_prefix,
        cancellation,
        observer,
        completion_budget,
        read_stop,
        None,
    )
    .await
}

/// Relays a gRPC RPC with an optional aligned downlink read chunk size.
///
/// # Errors
/// Returns an error if relaying either direction, draining owned upload bytes,
/// computing the completion deadline, or publishing response trailers fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Two bounded directional owners remain in the one RPC task"
)]
pub async fn relay_grpc_directions_aligned<CR, CW, TR, TW>(
    client_reader: &mut CR,
    client_writer: &mut CW,
    target_reader: &mut TR,
    target_writer: &mut TW,
    uplink_prefix: &[u8],
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    completion_budget: Duration,
    read_stop: GrpcDeadlineHandle,
    client_preferred_write_chunk: Option<usize>,
) -> io::Result<AuthenticatedRelayTermination>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    let transfer = async {
        let deadline = {
            let upload = crate::raw_server_async_relay::relay_uplink(
                client_reader, target_writer, uplink_prefix, None, observer,
            );
            let download = crate::raw_server_async_relay::relay_downlink_aligned(
                target_reader,
                client_writer,
                observer,
                client_preferred_write_chunk,
            );
            tokio::pin!(upload, download);
            tokio::select! {
                biased;
                result = &mut upload => {
                    result?;
                    download.await?;
                    Instant::now().checked_add(completion_budget)
                }
                result = &mut download => {
                    result?;
                    let deadline = Instant::now().checked_add(completion_budget)
                        .ok_or_else(|| io::Error::other("gRPC completion deadline overflow"))?;
                    read_stop.stop_read_admission();
                    tokio::time::timeout_at(deadline.into(), upload).await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "gRPC owned upload drain deadline"))??;
                    Some(deadline)
                }
            }
        }.ok_or_else(|| io::Error::other("gRPC completion deadline overflow"))?;
        tokio::time::timeout_at(deadline.into(), async {
            client_writer.flush().await?;
            client_writer.shutdown().await
        })
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "gRPC response trailers deadline")
        })??;
        Ok(AuthenticatedRelayTermination::EndOfStream)
    };
    tokio::select! {
        biased;
        result = transfer => result,
        () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
    }
}

/// The same RPC completion coordinator with an explicit Encryption reader
/// type at the shared encrypted-session call site. Admission stops in the
/// underlying `GrpcStream`, so existing codec/facade bytes drain normally.
///
/// # Errors
/// Returns an error if relaying either direction, draining owned upload bytes,
/// computing the completion deadline, or publishing response trailers fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Typed entry to the same bounded RPC direction coordinator"
)]
pub async fn relay_grpc_encrypted_directions<R, CW, TR, TW>(
    client_reader: &mut EncryptedServerReader<R>,
    client_writer: &mut CW,
    target_reader: &mut TR,
    target_writer: &mut TW,
    uplink_prefix: &[u8],
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    completion_budget: Duration,
    read_stop: GrpcDeadlineHandle,
) -> io::Result<AuthenticatedRelayTermination>
where
    R: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    relay_grpc_directions(
        client_reader,
        client_writer,
        target_reader,
        target_writer,
        uplink_prefix,
        cancellation,
        observer,
        completion_budget,
        read_stop,
    )
    .await
}
