// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Socket-backed mechanism controls. No reference peer or VLESS is substituted
//! here: these exercise the production gRPC byte adapter over one real H2/TCP.
use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use http::{HeaderMap, HeaderValue, Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::*;
use weneed_stream_transport::grpc_wire::encode_message;

const BOUND: Duration = Duration::from_secs(5);
const SMALL_WINDOW: u32 = 1_024;
const LOCAL_WAIT: Duration = Duration::from_millis(100);

mod establishment;
mod payload_budget;
mod request_terminal;

fn past_deadline() -> Instant {
    Instant::now()
        .checked_sub(Duration::from_millis(1))
        .expect("test monotonic instant has one millisecond of history")
}

struct TestLease;
impl StreamLease for TestLease {}

struct Accepted {
    request: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
}

impl Accepted {
    fn stream(mut self, mode: GrpcMode) -> GrpcStream {
        let send = self
            .respond
            .send_response(response_headers(), false)
            .unwrap();
        GrpcStream::server(self.request.into_body(), send, mode, None)
    }

    fn raw(mut self) -> (h2::RecvStream, h2::SendStream<Bytes>) {
        let send = self
            .respond
            .send_response(response_headers(), false)
            .unwrap();
        (self.request.into_body(), send)
    }
}

struct Connection {
    sender: h2::client::SendRequest<Bytes>,
    accepted: mpsc::Receiver<Accepted>,
    client_stop: Option<oneshot::Sender<()>>,
    server_stop: Option<oneshot::Sender<()>>,
    client_task: Option<JoinHandle<()>>,
    server_task: Option<JoinHandle<()>>,
    /// Counted by an actual TCP accept, independently of logical stream count.
    physical_accepts: Arc<AtomicUsize>,
    gate: Arc<WriteGate>,
}

#[derive(Default)]
struct WriteGate {
    held: AtomicBool,
    observed: AtomicBool,
    waker: Mutex<Option<Waker>>,
    failure: Mutex<Option<io::ErrorKind>>,
}

impl WriteGate {
    fn hold(&self) {
        self.held.store(true, Ordering::Release);
    }
    fn release(&self) {
        self.held.store(false, Ordering::Release);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }
    fn fail(&self, kind: io::ErrorKind) {
        *self.failure.lock().unwrap() = Some(kind);
        self.release();
    }
    fn blocked(&self, cx: &Context<'_>) -> bool {
        if !self.held.load(Ordering::Acquire) {
            return false;
        }
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        self.observed.store(true, Ordering::Release);
        self.held.load(Ordering::Acquire)
    }
}

struct GatedTcp {
    io: TcpStream,
    gate: Arc<WriteGate>,
}

impl AsyncRead for GatedTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, output)
    }
}

impl AsyncWrite for GatedTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(kind) = *this.gate.failure.lock().unwrap() {
            return Poll::Ready(Err(kind.into()));
        }
        if this.gate.blocked(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(kind) = *this.gate.failure.lock().unwrap() {
            return Poll::Ready(Err(kind.into()));
        }
        if this.gate.blocked(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

impl Connection {
    async fn new(window: u32) -> Self {
        let mut listener = None;
        for port in 28600..28640 {
            match TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await {
                Ok(bound) => {
                    listener = Some(bound);
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("loopback bind {port}: {error}"),
            }
        }
        let listener = listener.expect("bounded gRPC mechanism port range unavailable");
        let address = listener.local_addr().unwrap();
        let client_io = TcpStream::connect(address).await.unwrap();
        let (server_io, peer) = listener.accept().await.unwrap();
        client_io.set_nodelay(true).unwrap();
        server_io.set_nodelay(true).unwrap();
        assert_eq!(peer, client_io.local_addr().unwrap());
        assert_eq!(
            server_io.local_addr().unwrap(),
            client_io.peer_addr().unwrap()
        );
        let physical_accepts = Arc::new(AtomicUsize::new(1));
        drop(listener);

        let mut client_builder = h2::client::Builder::new();
        client_builder
            .initial_window_size(window)
            .initial_connection_window_size(65_535);
        let mut server_builder = h2::server::Builder::new();
        server_builder
            .initial_window_size(window)
            .initial_connection_window_size(65_535);
        let gate = Arc::new(WriteGate::default());
        let (client, server) = tokio::join!(
            client_builder.handshake::<_, Bytes>(GatedTcp {
                io: client_io,
                gate: Arc::clone(&gate)
            }),
            server_builder.handshake::<_, Bytes>(server_io),
        );
        let (sender, client) = client.unwrap();
        let mut server = server.unwrap();
        let (client_stop, client_stopped) = oneshot::channel();
        let (server_stop, mut server_stopped) = oneshot::channel();
        let (accepted_tx, accepted) = mpsc::channel(8);
        let client_task = tokio::spawn(async move {
            tokio::select! {
                _ = client_stopped => {},
                _ = client => {},
            }
        });
        let server_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut server_stopped => break,
                    accepted = server.accept() => {
                        let Some(Ok((request, respond))) = accepted else { break };
                        if accepted_tx.send(Accepted { request, respond }).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Self {
            sender,
            accepted,
            client_stop: Some(client_stop),
            server_stop: Some(server_stop),
            client_task: Some(client_task),
            server_task: Some(server_task),
            physical_accepts,
            gate,
        }
    }

    async fn open(
        &mut self,
        mode: GrpcMode,
        policy: StatusPolicy,
        rpc_deadline: Option<Instant>,
    ) -> (GrpcStream, Accepted) {
        let path = if mode == GrpcMode::Tun {
            "/test/Tun"
        } else {
            "/test/TunMulti"
        };
        let request = Request::builder()
            .method("POST")
            .uri(format!("http://loopback{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let mut sender = self.sender.clone().ready().await.unwrap();
        let (response, send) = sender.send_request(request, false).unwrap();
        let stream = GrpcStream::client(
            response,
            send,
            mode,
            policy,
            rpc_deadline,
            Box::new(TestLease),
        );
        let accepted = self.accepted.recv().await.unwrap();
        (stream, accepted)
    }

    async fn close(mut self) {
        assert_eq!(self.physical_accepts.load(Ordering::Acquire), 1);
        if let Some(stop) = self.client_stop.take() {
            let _ = stop.send(());
        }
        if let Some(stop) = self.server_stop.take() {
            let _ = stop.send(());
        }
        let client = self.client_task.take().unwrap();
        let server = self.server_task.take().unwrap();
        bounded(async {
            client.await.unwrap();
            server.await.unwrap();
        })
        .await;
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(stop) = self.client_stop.take() {
            let _ = stop.send(());
        }
        if let Some(stop) = self.server_stop.take() {
            let _ = stop.send(());
        }
    }
}

async fn bounded<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(BOUND, future)
        .await
        .expect("loopback gRPC mechanism exceeded bound")
}

fn response_headers() -> Response<()> {
    Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap()
}

fn trailers(code: &'static str) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(code));
    trailers
}

fn raw_message(body: &[u8]) -> Bytes {
    let mut output = BytesMut::with_capacity(body.len() + 5);
    output.put_u8(0);
    output.put_u32(u32::try_from(body.len()).unwrap());
    output.extend_from_slice(body);
    output.freeze()
}

async fn observed_pending<F: Future>(future: F, pending: oneshot::Sender<()>) -> F::Output {
    tokio::pin!(future);
    let mut pending = Some(pending);
    poll_fn(|cx| match future.as_mut().poll(cx) {
        Poll::Pending => {
            if let Some(pending) = pending.take() {
                let _ = pending.send(());
            }
            Poll::Pending
        }
        Poll::Ready(value) => Poll::Ready(value),
    })
    .await
}

async fn send_raw(
    send: &mut h2::SendStream<Bytes>,
    mut bytes: Bytes,
    end_stream: bool,
) -> Result<(), h2::Error> {
    if bytes.is_empty() {
        return send.send_data(bytes, end_stream);
    }
    while !bytes.is_empty() {
        send.reserve_capacity(bytes.len());
        // poll_capacity notifies increases; unused assigned capacity may be
        // present without any new notification after our 997-byte fragment.
        let capacity = if send.capacity() == 0 {
            poll_fn(|cx| send.poll_capacity(cx))
                .await
                .expect("H2 capacity closed before raw send completed")?
        } else {
            send.capacity()
        };
        if capacity == 0 {
            tokio::task::yield_now().await;
            continue;
        }
        let amount = capacity.min(bytes.len()).min(997);
        let chunk = bytes.split_to(amount);
        send.send_data(chunk, end_stream && bytes.is_empty())?;
    }
    Ok(())
}

struct BufferedYieldProbe<'a> {
    inner: &'a mut GrpcStream,
    first_yield: Option<oneshot::Sender<()>>,
    buffered_yields: usize,
}

impl AsyncRead for BufferedYieldProbe<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut *this.inner).poll_read(cx, output);
        if result.is_pending() && !this.inner.input.is_empty() {
            // This is a voluntary adapter yield with actual socket input
            // remaining, rather than merely waiting for response/network I/O.
            this.buffered_yields += 1;
            if let Some(first_yield) = this.first_yield.take() {
                let _ = first_yield.send(());
            }
        }
        result
    }
}

async fn read_after_payload_pending(
    stream: &mut GrpcStream,
    pending: oneshot::Sender<()>,
) -> io::Result<u8> {
    let mut pending = Some(pending);
    poll_fn(|cx| {
        let mut one = [0; 1];
        let mut buffer = ReadBuf::new(&mut one);
        match Pin::new(&mut *stream).poll_read(cx, &mut buffer) {
            Poll::Pending => {
                // Observe the real adapter's buffered prefix; do not signal
                // merely because response HEADERS have not arrived yet.
                if stream.decoder.buffered_data_bytes() != 0
                    && let Some(pending) = pending.take()
                {
                    let _ = pending.send(());
                }
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Poll::Ready(
                buffer
                    .filled()
                    .first()
                    .copied()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof)),
            ),
        }
    })
    .await
}

fn typed_error(error: &io::Error) -> &GrpcIoError {
    let source = error.get_ref().expect("typed gRPC error source");
    if let Some(error) = source.downcast_ref::<GrpcIoError>() {
        return error;
    }
    source
        .downcast_ref::<Arc<GrpcIoError>>()
        .expect("gRPC error Arc source")
        .as_ref()
}

#[tokio::test]
async fn client_can_send_first_data_before_response_headers_exist() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (pending_tx, pending_rx) = oneshot::channel();
        let client_task = tokio::spawn(async move {
            let mut read = [0; 5];
            // Splitting the adapter borrows it, preserving the RPC owner.
            let (mut reader, mut writer) = tokio::io::split(&mut client);
            let reading = observed_pending(reader.read_exact(&mut read), pending_tx);
            let writing = async {
                writer.write_all(b"hello").await.unwrap();
                writer.flush().await.unwrap();
            };
            let (result, ()) = tokio::join!(reading, writing);
            result.unwrap();
            drop((reader, writer));
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, [] as [u8; 0]);
            assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
            read
        });
        pending_rx.await.unwrap();
        let Accepted {
            request,
            mut respond,
        } = accepted;
        let mut recv = request.into_body();
        let data = recv.data().await.unwrap().unwrap();
        assert_eq!(
            data,
            Bytes::from_static(b"\x00\x00\x00\x00\x07\x0a\x05hello")
        );
        recv.flow_control().release_capacity(data.len()).unwrap();
        let mut send = respond.send_response(response_headers(), false).unwrap();
        send_raw(
            &mut send,
            encode_chunk(b"world", WireLimits::default()).unwrap(),
            false,
        )
        .await
        .unwrap();
        send.send_trailers(trailers("0")).unwrap();
        assert_eq!(client_task.await.unwrap(), *b"world");
        drop((recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn tun_and_multi_cross_window_then_finish_upload_and_receive_reverse_response() {
    bounded(async {
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection.open(mode, StatusPolicy::Strict, None).await;
            let mut server = accepted.stream(mode);
            let upload = vec![0x53; 196_613];
            let download = vec![0xa9; 131_079];
            let server_upload = upload.clone();
            let server_download = download.clone();
            let server_task = tokio::spawn(async move {
                let mut received = Vec::new();
                server.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, server_upload);
                // Response bytes begin only after actual request END_STREAM.
                server.write_all(&server_download).await.unwrap();
                server.shutdown().await.unwrap();
            });
            client.write_all(&upload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, download);
            assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
            server_task.await.unwrap();
            drop(client);
            connection.close().await;
        }
    })
    .await;
}

#[tokio::test]
async fn single_large_wire_message_crosses_window_and_multi_keeps_empty_blocks() {
    bounded(async {
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection.open(mode, StatusPolicy::Strict, None).await;
            let (recv, mut send) = accepted.raw();
            let fields = if mode == GrpcMode::Tun {
                vec![Bytes::from(vec![0x27; 140_003])]
            } else {
                vec![
                    Bytes::from(vec![0x27; 70_001]),
                    Bytes::new(),
                    Bytes::from(vec![0x91; 70_002]),
                ]
            };
            let expected = fields.concat();
            let message = encode_message(mode, &fields, WireLimits::default()).unwrap();
            let server_task = tokio::spawn(async move {
                send_raw(&mut send, message, false).await.unwrap();
                send.send_trailers(trailers("0")).unwrap();
                drop(recv);
            });
            let mut actual = Vec::new();
            client.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, expected);
            assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
            server_task.await.unwrap();
            drop(client);
            connection.close().await;
        }
    })
    .await;
}

#[tokio::test]
async fn empty_unknown_message_flood_does_not_signal_eof_or_starve_a_sibling() {
    bounded(async {
        let mut connection = Connection::new(65_535).await;
        let (mut flood, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (flood_recv, mut send) = accepted.raw();
        let (mut healthy, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let mut healthy_server = accepted.stream(GrpcMode::Tun);
        let mut messages = BytesMut::new();
        for _ in 0..2_000 {
            messages.extend_from_slice(&raw_message(b""));
            messages.extend_from_slice(&raw_message(b"\x12\x00"));
        }
        let (tail_release, tail_released) = oneshot::channel();
        let flood_task = tokio::spawn(async move {
            send_raw(&mut send, messages.freeze(), false).await.unwrap();
            // A complete nonempty tail is withheld until a healthy sibling
            // finishes after the parser has actually yielded buffered input.
            tail_released.await.unwrap();
            send_raw(
                &mut send,
                encode_chunk(b"tail", WireLimits::default()).unwrap(),
                false,
            )
            .await
            .unwrap();
            send.send_trailers(trailers("0")).unwrap();
        });
        let (first_yield, yielded) = oneshot::channel();
        let flood_reader = tokio::spawn(async move {
            let mut actual = Vec::new();
            let buffered_yields = {
                let mut probe = BufferedYieldProbe {
                    inner: &mut flood,
                    first_yield: Some(first_yield),
                    buffered_yields: 0,
                };
                probe.read_to_end(&mut actual).await.unwrap();
                probe.buffered_yields
            };
            (flood, actual, buffered_yields)
        });
        yielded.await.unwrap();
        healthy_server.write_all(b"healthy").await.unwrap();
        healthy_server.shutdown().await.unwrap();
        let mut healthy_bytes = Vec::new();
        healthy.read_to_end(&mut healthy_bytes).await.unwrap();
        assert!(
            !flood_reader.is_finished(),
            "empty messages signaled EOF before the nonempty tail"
        );
        tail_release.send(()).unwrap();
        let (flood, flood_bytes, buffered_yields) = flood_reader.await.unwrap();
        assert!(buffered_yields > 0);
        assert_eq!(flood_bytes, b"tail");
        assert_eq!(healthy_bytes, b"healthy");
        flood_task.await.unwrap();
        drop((flood, healthy, healthy_server, flood_recv));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn response_data_tail_is_delivered_before_nonzero_status_error() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        let expected = vec![0x87; 70_003];
        let message = encode_chunk(&expected, WireLimits::default()).unwrap();
        let server = tokio::spawn(async move {
            send_raw(&mut send, message, false).await.unwrap();
            send.send_trailers(trailers("13")).unwrap();
            drop(recv);
        });
        let mut actual = Vec::new();
        let error = client.read_to_end(&mut actual).await.unwrap_err();
        assert_eq!(actual, expected);
        assert!(matches!(
            typed_error(&error),
            GrpcIoError::Response(ResponseError::GrpcStatus { code: 13, .. })
        ));
        assert_eq!(client.completion(), None);
        server.await.unwrap();
        drop(client);
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn strict_missing_status_keeps_valid_data_and_errors() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        send_raw(
            &mut send,
            encode_chunk(b"complete", WireLimits::default()).unwrap(),
            true,
        )
        .await
        .unwrap();
        let mut actual = Vec::new();
        let error = client.read_to_end(&mut actual).await.unwrap_err();
        assert_eq!(actual, b"complete");
        assert!(matches!(
            typed_error(&error),
            GrpcIoError::Response(ResponseError::MissingGrpcStatus)
        ));
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn legacy_normal_complete_eof_is_tun_only_and_not_status_zero() {
    bounded(async {
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection
                .open(mode, StatusPolicy::TunLegacyMissingStatus, None)
                .await;
            let (recv, mut send) = accepted.raw();
            send_raw(
                &mut send,
                encode_chunk(b"legacy", WireLimits::default()).unwrap(),
                true,
            )
            .await
            .unwrap();
            let mut actual = Vec::new();
            let result = client.read_to_end(&mut actual).await;
            assert_eq!(actual, b"legacy");
            if mode == GrpcMode::Tun {
                result.unwrap();
                assert_eq!(
                    client.completion(),
                    Some(ResponseCompletion::LegacyMissingStatus)
                );
            } else {
                assert!(matches!(
                    typed_error(&result.unwrap_err()),
                    GrpcIoError::Response(ResponseError::MissingGrpcStatus)
                ));
                assert_eq!(client.completion(), None);
            }
            drop((client, recv, send));
            connection.close().await;
        }
    })
    .await;
}

#[tokio::test]
async fn legacy_cannot_exempt_truncation_after_a_valid_message_prefix() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::TunLegacyMissingStatus, None)
            .await;
        let (recv, mut send) = accepted.raw();
        let mut messages = BytesMut::new();
        messages.extend_from_slice(&encode_chunk(b"valid", WireLimits::default()).unwrap());
        messages.extend_from_slice(b"\x00\x00\x00\x00\x05\x0a\x03x");
        send_raw(&mut send, messages.freeze(), true).await.unwrap();
        let mut actual = Vec::new();
        let error = client.read_to_end(&mut actual).await.unwrap_err();
        assert_eq!(actual, b"valid");
        assert!(matches!(
            typed_error(&error),
            GrpcIoError::Wire(WireError::TruncatedMessage { remaining: 2 })
        ));
        assert_eq!(client.completion(), None);
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn legacy_reset_remains_a_typed_stream_error_even_after_complete_data() {
    bounded(async {
        for reason in [h2::Reason::CANCEL, h2::Reason::NO_ERROR] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection.open(GrpcMode::Tun, StatusPolicy::TunLegacyMissingStatus, None).await;
            let (recv, mut send) = accepted.raw();
            send_raw(&mut send, encode_chunk(b"prefix", WireLimits::default()).unwrap(), false).await.unwrap();
            let mut actual = [0; 6];
            client.read_exact(&mut actual).await.unwrap();
            assert_eq!(actual, *b"prefix");
            send.send_reset(reason);
            let error = client.read_u8().await.unwrap_err();
            assert!(matches!(typed_error(&error), GrpcIoError::H2(error) if error.reason() == Some(reason)));
            assert_eq!(client.completion(), None);
            drop((client, recv, send));
            connection.close().await;
        }
    }).await;
}

#[tokio::test]
async fn pending_headers_read_deadline_update_wakes_and_clear_resumes_same_rpc() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let handle = client.deadline_handle();
        let (pending_tx, pending_rx) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let error = observed_pending(client.read_u8(), pending_tx)
                .await
                .unwrap_err();
            (client, error)
        });
        pending_rx.await.unwrap();
        handle.set_read_deadline(Some(past_deadline()));
        let (mut client, error) = waiting.await.unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        handle.set_read_deadline(None);
        let mut server = accepted.stream(GrpcMode::Tun);
        server.write_all(b"R").await.unwrap();
        server.shutdown().await.unwrap();
        let mut actual = Vec::new();
        client.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, b"R");
        assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
        drop((client, server));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn clearing_pending_payload_deadline_retires_the_old_timer() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        let message = encode_chunk(b"ZA", WireLimits::default()).unwrap();
        let prefix_length = message.len() - 1;
        send_raw(&mut send, message.slice(..prefix_length), false)
            .await
            .unwrap();
        let handle = client.deadline_handle();
        handle.set_read_deadline(Some(Instant::now() + LOCAL_WAIT));
        let (pending_tx, pending_rx) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let result = read_after_payload_pending(&mut client, pending_tx).await;
            (client, result)
        });
        pending_rx.await.unwrap();
        handle.set_read_deadline(None);
        tokio::time::sleep(LOCAL_WAIT + Duration::from_millis(30)).await;
        assert!(
            !waiting.is_finished(),
            "cleared local deadline still completed the read"
        );
        send_raw(&mut send, message.slice(prefix_length..), false)
            .await
            .unwrap();
        send.send_trailers(trailers("0")).unwrap();
        let (mut client, result) = waiting.await.unwrap();
        assert_eq!(result.unwrap(), b'Z');
        let mut tail = Vec::new();
        client.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"A");
        assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn pending_window_flush_deadline_clear_preserves_exact_accepted_prefix() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (mut recv, mut send) = accepted.raw();
        let handle = client.deadline_handle();
        let payload = vec![0x3c; 40_017];
        let write_payload = payload.clone();
        let (pending_tx, pending_rx) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let accepted = client.write(&write_payload).await.unwrap();
            assert!(accepted > usize::try_from(SMALL_WINDOW).unwrap());
            let result = observed_pending(client.flush(), pending_tx).await;
            (client, accepted, result)
        });
        pending_rx.await.unwrap();
        // Retain this actual DATA's flow credit: the writer cannot finish its
        // accepted message until the raw receiver explicitly resumes.
        let first = recv.data().await.unwrap().unwrap();
        assert!(!first.is_empty());
        handle.set_read_deadline(Some(past_deadline()));
        handle.set_write_deadline(Some(past_deadline()));
        let (mut client, accepted, result) = waiting.await.unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        handle.set_write_deadline(None);
        let first_len = first.len();
        let server = tokio::spawn(async move {
            let mut raw = BytesMut::new();
            raw.extend_from_slice(&first);
            recv.flow_control().release_capacity(first_len).unwrap();
            while let Some(data) = recv.data().await {
                let data = data.unwrap();
                raw.extend_from_slice(&data);
                recv.flow_control().release_capacity(data.len()).unwrap();
            }
            send.send_trailers(trailers("0")).unwrap();
            let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).unwrap();
            let mut input = raw.freeze();
            let mut data = Vec::new();
            loop {
                match decoder.decode(&mut input).unwrap() {
                    DecodeStep::Message(message) => {
                        for field in message.data {
                            data.extend_from_slice(&field);
                        }
                    }
                    DecodeStep::Yield => tokio::task::yield_now().await,
                    DecodeStep::NeedInput => break,
                }
            }
            decoder.finish().unwrap();
            data
        });
        // A read deadline does not affect write resumption.
        client.flush().await.unwrap();
        client.write_all(&payload[accepted..]).await.unwrap();
        client.shutdown().await.unwrap();
        handle.set_read_deadline(None);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, [] as [u8; 0]);
        assert_eq!(server.await.unwrap(), payload);
        drop(client);
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn clearing_local_deadlines_cannot_revive_an_expired_rpc_total_deadline() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(
                GrpcMode::Tun,
                StatusPolicy::Strict,
                Some(Instant::now() + Duration::from_millis(250)),
            )
            .await;
        let (recv, send) = accepted.raw();
        let handle = client.deadline_handle();
        let (pending_tx, pending_rx) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let result = observed_pending(client.read_u8(), pending_tx).await;
            (client, result)
        });
        pending_rx.await.unwrap();
        handle.set_read_deadline(None);
        handle.set_write_deadline(None);
        let (mut client, result) = waiting.await.unwrap();
        assert!(matches!(
            typed_error(&result.unwrap_err()),
            GrpcIoError::RpcDeadline
        ));
        handle.set_read_deadline(None);
        let error = client.read_u8().await.unwrap_err();
        assert!(matches!(typed_error(&error), GrpcIoError::RpcDeadline));
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn stalled_stream_reset_preserves_healthy_and_new_siblings_on_one_tcp_parent() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut slow, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (slow_recv, mut slow_send) = accepted.raw();
        let slow_id = slow_send.stream_id();
        let (blocked_tx, blocked_rx) = oneshot::channel();
        let mut slow_server = tokio::spawn(async move {
            let mut bytes = encode_chunk(&vec![0x66; 256 * 1024], WireLimits::default()).unwrap();
            let mut sent = 0;
            let mut blocked = Some(blocked_tx);
            while !bytes.is_empty() {
                slow_send.reserve_capacity(bytes.len());
                let capacity = poll_fn(|cx| {
                    let capacity = slow_send.poll_capacity(cx);
                    if capacity.is_pending()
                        && sent >= usize::try_from(SMALL_WINDOW).unwrap()
                        && let Some(blocked) = blocked.take()
                    {
                        let _ = blocked.send(());
                    }
                    capacity
                })
                .await;
                let Some(Ok(capacity)) = capacity else {
                    return;
                };
                if capacity == 0 {
                    tokio::task::yield_now().await;
                    continue;
                }
                let amount = capacity.min(bytes.len());
                if slow_send.send_data(bytes.split_to(amount), false).is_err() {
                    return;
                }
                sent += amount;
            }
            panic!("slow reader unexpectedly drained the entire large response");
        });
        blocked_rx.await.unwrap();
        for expected in [b"healthy".as_slice(), b"after-reset".as_slice()] {
            let (mut client, accepted) = connection
                .open(GrpcMode::Tun, StatusPolicy::Strict, None)
                .await;
            let mut server = accepted.stream(GrpcMode::Tun);
            assert_ne!(slow_id, server.send.stream_id());
            server.write_all(expected).await.unwrap();
            server.shutdown().await.unwrap();
            let mut actual = Vec::new();
            client.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, expected);
            assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
            drop((client, server));
            if expected == b"healthy" {
                assert!(!slow_server.is_finished());
                // Cancel precisely this stream, retaining the shared driver.
                slow.deadline_handle().cancel();
                let error = slow.read_u8().await.unwrap_err();
                assert!(matches!(typed_error(&error), GrpcIoError::Cancelled));
                (&mut slow_server).await.unwrap();
            }
        }
        drop(slow);
        assert!(slow_server.is_finished());
        drop(slow_recv);
        assert_eq!(connection.physical_accepts.load(Ordering::Acquire), 1);
        connection.close().await;
    })
    .await;
}

fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

#[tokio::test]
async fn server_local_stop_drains_owned_message_and_leaves_later_h2_data_unadmitted() {
    bounded(async {
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection.open(mode, StatusPolicy::Strict, None).await;
            let mut server = accepted.stream(mode);
            let payload = (0u8..=255).cycle().take(96_013).collect::<Vec<_>>();
            let fields = if mode == GrpcMode::Tun {
                vec![Bytes::copy_from_slice(&payload)]
            } else {
                vec![
                    Bytes::copy_from_slice(&payload[..48_001]),
                    Bytes::new(),
                    Bytes::copy_from_slice(&payload[48_001..]),
                ]
            };
            let first_message = encode_message(mode, &fields, WireLimits::default()).unwrap();
            let mut first = [0; 1];
            let (sent, read) = tokio::join!(
                send_raw(&mut client.send, first_message, false),
                server.read_exact(&mut first),
            );
            sent.unwrap();
            read.unwrap();
            assert_eq!(first[0], payload[0]);
            assert_eq!(server.ready.iter().map(Bytes::len).sum::<usize>(), payload.len() - 1);
            assert!(!server.request_end_received());
            assert!(!server.read_admission_stopped());

            // This complete next DATA is sent after the first message is fully
            // owned. Local stop must not call recv.poll_data to admit it.
            let later = encode_chunk(b"unadmitted-next-message", WireLimits::default()).unwrap();
            send_raw(&mut client.send, later.clone(), false).await.unwrap();
            server.deadline_handle().stop_read_admission();
            let mut actual = vec![first[0]];
            server.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual.len(), payload.len());
            assert_eq!(sha256_hex(&actual), sha256_hex(&payload));
            assert!(server.read_admission_stopped());
            assert!(!server.request_end_received());

            // Inspect the original H2 receiver only after the adapter has
            // stopped. The complete later DATA is still waiting unconsumed.
            let recv = server.recv.as_mut().unwrap();
            let unadmitted = recv.data().await.unwrap().unwrap();
            assert_eq!(unadmitted, later);
            recv.flow_control().release_capacity(unadmitted.len()).unwrap();
            server.write_all(b"response-after-local-stop").await.unwrap();
            server.shutdown().await.unwrap();
            eprintln!(
                "GRPC_READ_STOP mode={mode:?} owned_len={} owned_sha256={} local_stop=true request_end_received=false next_data_unadmitted={}",
                actual.len(), sha256_hex(&actual), later.len(),
            );
            // Dropping a normally finished server response must not replace
            // its status with RST merely because the request stayed open.
            drop(server);
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response-after-local-stop");
            assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
            drop(client);
            connection.close().await;
        }
    }).await;
}

#[tokio::test]
async fn server_local_stop_on_pending_partial_message_is_typed_truncation() {
    bounded(async {
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection.open(mode, StatusPolicy::Strict, None).await;
            let mut server = accepted.stream(mode);
            let message = encode_chunk(b"unfinished-message", WireLimits::default()).unwrap();
            let prefix = message.slice(..message.len() - 3);
            send_raw(&mut client.send, prefix, false).await.unwrap();
            let stop = server.deadline_handle();
            let (pending_tx, pending_rx) = oneshot::channel();
            let waiting = tokio::spawn(async move {
                let result = read_after_payload_pending(&mut server, pending_tx).await;
                (server, result)
            });
            pending_rx.await.unwrap();
            stop.stop_read_admission();
            let (mut server, result) = waiting.await.unwrap();
            assert!(matches!(
                typed_error(&result.unwrap_err()),
                GrpcIoError::Wire(WireError::TruncatedMessage { remaining: 3 }),
            ));
            assert!(!server.request_end_received());
            assert!(!server.read_admission_stopped(), "truncation cannot be a completed local EOF");
            let error = server.read_u8().await.unwrap_err();
            assert!(matches!(
                typed_error(&error),
                GrpcIoError::Wire(WireError::TruncatedMessage { remaining: 3 }),
            ));
            drop(server);
            let error = client.read_u8().await.unwrap_err();
            assert!(matches!(
                typed_error(&error),
                GrpcIoError::H2(error) if error.reason() == Some(h2::Reason::CANCEL),
            ));
            assert_eq!(client.completion(), None);
            eprintln!("GRPC_READ_STOP_PARTIAL mode={mode:?} pending_payload=true remaining=3 typed_truncation=true local_eof=false request_end_received=false");
            drop(client);
            connection.close().await;
        }
    }).await;
}

#[tokio::test]
async fn server_real_request_end_keeps_distinct_fact_and_reverse_response() {
    bounded(async {
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection.open(mode, StatusPolicy::Strict, None).await;
            let mut server = accepted.stream(mode);
            let payload = vec![0x71; 4_019];
            let expected_digest = sha256_hex(&payload);
            let server_task = tokio::spawn(async move {
                let mut actual = Vec::new();
                server.read_to_end(&mut actual).await.unwrap();
                assert!(server.request_end_received());
                assert!(!server.read_admission_stopped());
                // A later stop request must not relabel a real received END.
                server.deadline_handle().stop_read_admission();
                assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
                assert!(server.request_end_received());
                assert!(!server.read_admission_stopped());
                server.write_all(b"response-after-real-end").await.unwrap();
                server.shutdown().await.unwrap();
                (actual.len(), sha256_hex(&actual))
            });
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            // This handle operation is server-only; the client must continue
            // reading response bytes and their explicit final status.
            client.deadline_handle().stop_read_admission();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response-after-real-end");
            assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
            assert!(!client.request_end_received());
            assert!(!client.read_admission_stopped());
            let (length, digest) = server_task.await.unwrap();
            assert_eq!(length, payload.len());
            assert_eq!(digest, expected_digest);
            eprintln!("GRPC_REQUEST_END mode={mode:?} upload_len={length} upload_sha256={digest} request_end_received=true local_stop=false reverse_response=true");
            drop(client);
            connection.close().await;
        }
    }).await;
}

#[tokio::test]
async fn owned_second_message_survives_rst_observed_by_write_before_terminal_error() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection.open(GrpcMode::Tun, StatusPolicy::Strict, None).await;
        let (recv, mut send) = accepted.raw();
        let first_payload = b"first";
        let second_payload = b"second-complete-owned-message";
        let first_message = encode_chunk(first_payload, WireLimits::default()).unwrap();
        let second_message = encode_chunk(second_payload, WireLimits::default()).unwrap();
        let mut frame = BytesMut::new();
        frame.extend_from_slice(&first_message);
        frame.extend_from_slice(&second_message);
        let frame = frame.freeze();
        assert!(frame.len() < usize::try_from(SMALL_WINDOW).unwrap());
        let (read_pending, read_observed) = oneshot::channel();
        let reading = tokio::spawn(async move {
            let mut first = [0; 5];
            observed_pending(client.read_exact(&mut first), read_pending).await.unwrap();
            (client, first)
        });
        read_observed.await.unwrap();
        // One send_data call admits both complete messages into the same H2
        // DATA Bytes owner. No mock or manually filled adapter input is used.
        send.reserve_capacity(frame.len());
        if send.capacity() < frame.len() {
            let capacity = poll_fn(|cx| send.poll_capacity(cx)).await.unwrap().unwrap();
            assert!(capacity >= frame.len());
        }
        send.send_data(frame, false).unwrap();
        let (mut client, first) = reading.await.unwrap();
        assert_eq!(first, *first_payload);
        assert!(client.ready.is_empty());
        assert_eq!(client.input, second_message, "the second complete message must already be owned");
        let (reset_pending, reset_observed) = oneshot::channel();
        let writing = tokio::spawn(async move {
            // Observe the real peer RST without reading the owned response.
            let reason = observed_pending(poll_fn(|cx| client.poll_reset(cx)), reset_pending).await.unwrap();
            assert_eq!(reason, h2::Reason::CANCEL);
            let written = client.write_all(b"write-after-reset").await;
            let flushed = client.flush().await;
            let ((_, Err(error)) | (Err(error), _)) = (written, flushed) else {
                panic!("remote reset did not fail write/flush");
            };
            assert!(matches!(typed_error(&error), GrpcIoError::H2(error) if error.reason() == Some(h2::Reason::CANCEL)));
            let saved = Arc::clone(client.error.as_ref().expect("write must save its actual first error"));
            (client, saved)
        });
        reset_observed.await.unwrap();
        send.send_reset(h2::Reason::CANCEL);
        let (mut client, saved) = writing.await.unwrap();
        assert_eq!(client.input, second_message, "write-side failure cannot discard owned input");
        let mut second = vec![0; second_payload.len()];
        client.read_exact(&mut second).await.unwrap();
        assert_eq!(second, second_payload);
        assert!(client.input.is_empty());
        assert!(client.decoder.at_message_boundary());
        assert!(Arc::ptr_eq(client.error.as_ref().unwrap(), &saved));
        let terminal = client.read_u8().await.unwrap_err();
        assert!(matches!(typed_error(&terminal), GrpcIoError::H2(error) if error.reason() == Some(h2::Reason::CANCEL)));
        assert!(Arc::ptr_eq(client.error.as_ref().unwrap(), &saved), "reading must retain the original write-side RST source");
        assert_eq!(client.completion(), None);
        eprintln!("GRPC_OWNED_AFTER_RST first_len={} second_len={} second_sha256={} same_h2_data=true actual_read_pending=true actual_reset_pending=true write_flush_saved_rst=true tail_before_first_error=true", first_payload.len(), second.len(), sha256_hex(&second));
        drop((client, recv, send));
        connection.close().await;
    }).await;
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_send_buffer_drain_prevents_tiny_data_fragments() {
    bounded(async {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let mut client_builder = h2::client::Builder::new();
        client_builder
            .max_send_buffer_size(32 * 1024)
            .max_send_frame_size(16_375);
        let (sender, client_conn) = client_builder
            .handshake::<_, Bytes>(client_io)
            .await
            .expect("client h2 handshake");
        let client_task = tokio::spawn(async move {
            let _ = client_conn.await;
        });

        let mut server_conn = h2::server::Builder::new()
            .handshake::<_, Bytes>(server_io)
            .await
            .expect("server h2 handshake");
        let (accepted_tx, accepted_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let (req, respond) = server_conn
                .accept()
                .await
                .expect("accept option")
                .expect("accept request");
            let _ = accepted_tx.send((req, respond));
            while let Some(next) = server_conn.accept().await {
                let _ = next;
            }
        });

        let mut ready = sender.ready().await.expect("sender ready");
        let request = Request::builder()
            .method("POST")
            .uri("http://loopback/test/Tun")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .expect("build request");
        let (response, send) = ready.send_request(request, false).expect("send request");
        let mut client = GrpcStream::client(
            response,
            send,
            GrpcMode::Tun,
            StatusPolicy::Strict,
            None,
            Box::new(TestLease),
        )
        .with_max_h2_frame_size(Some(16_375));
        assert_eq!(client.preferred_write_chunk(), Some(16_367));

        let (req, mut respond) = accepted_rx.await.expect("receive accepted request");
        let mut recv = req.into_body();
        let mut server_send = respond
            .send_response(response_headers(), false)
            .expect("send response headers");

        let chunk_payload = vec![0x5a_u8; 16_367];
        let total_chunks = 4_usize;
        let expected_total = chunk_payload.len() * total_chunks;
        let writer = tokio::spawn(async move {
            for _ in 0..total_chunks {
                client
                    .write_all(&chunk_payload)
                    .await
                    .expect("write aligned gRPC chunk");
            }
            client.flush().await.expect("flush gRPC stream");
            client.shutdown().await.expect("shutdown gRPC stream");
            client
        });

        let mut frame_sizes = Vec::new();
        let mut received_bytes = 0_usize;
        while let Some(frame) = recv.data().await {
            let data = frame.expect("recv data frame");
            if !data.is_empty() {
                frame_sizes.push(data.len());
                received_bytes += data.len();
            }
            recv.flow_control()
                .release_capacity(data.len())
                .expect("release capacity");
        }
        server_send
            .send_trailers(trailers("0"))
            .expect("send trailers");
        let client = writer.await.expect("writer task");
        drop((client, recv, server_send));
        client_task.abort();
        server_task.abort();

        // Each 16_367 B payload encodes to 16_375 B (5 B gRPC hdr + 1 B tag + 2 B varint).
        assert_eq!(received_bytes, total_chunks * 16_375);
        assert_eq!(
            frame_sizes,
            vec![16_375; total_chunks],
            "expected {total_chunks} unsplit 16375-byte H2 DATA frames, got {frame_sizes:?} (expected payload={expected_total})"
        );
    })
    .await;
}
