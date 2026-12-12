// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Finite public-h2 codec controls. No TLS/TCP claim is made by this Duplex IO.
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;

const FIXTURE_BOUND: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Tail {
    DefaultOff,
    GoAwayAndMatchedPong,
    ErrorGoAway,
    PartialHeaderEof,
    PartialPayloadEof,
    IncompleteHeaderBlockEof,
    NonzeroDataOnStreamZero,
    BadPingLength,
    PingRequestsAfterWriteClose,
    SettingsAfterWriteClose,
    ReadFailureAfterWriteClose,
}

#[derive(Default)]
struct IoFacts {
    shutdown: AtomicBool,
    reads_after_shutdown: AtomicUsize,
    writes_after_shutdown: AtomicUsize,
    returned_read_errors: AtomicUsize,
    drops: AtomicUsize,
    pending_after_shutdown: AtomicUsize,
    peer_observed_write_eof: AtomicBool,
    pong_completed_before_eof: AtomicBool,
    read_error_armed: AtomicBool,
    first_post_shutdown_write: Mutex<Vec<u8>>,
}

struct CloseIo {
    inner: DuplexStream,
    facts: Arc<IoFacts>,
}

impl AsyncRead for CloseIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.facts.shutdown.load(Ordering::Acquire) {
            self.facts
                .reads_after_shutdown
                .fetch_add(1, Ordering::Relaxed);
            if self.facts.read_error_armed.load(Ordering::Acquire) {
                self.facts
                    .returned_read_errors
                    .fetch_add(1, Ordering::Relaxed);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "close111 original read failure",
                )));
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, output)
    }
}

impl AsyncWrite for CloseIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.facts.shutdown.load(Ordering::Acquire) {
            self.facts
                .writes_after_shutdown
                .fetch_add(1, Ordering::Relaxed);
            let mut attempted = self.facts.first_post_shutdown_write.lock().unwrap();
            if attempted.is_empty() {
                attempted.extend_from_slice(bytes);
            }
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "close111 original write-after-shutdown failure",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.facts.shutdown.store(true, Ordering::Release);
        }
        result
    }
}

impl Drop for CloseIo {
    fn drop(&mut self) {
        self.facts.drops.fetch_add(1, Ordering::Release);
    }
}

fn failure(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 65_536, "bounded fixture frame payload");
    let length = u32::try_from(payload.len()).unwrap();
    let mut bytes = length.to_be_bytes()[1..].to_vec();
    bytes.extend([kind, flags]);
    bytes.extend(stream.to_be_bytes());
    bytes.extend(payload);
    bytes
}

async fn read_frame(io: &mut DuplexStream) -> io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut header = [0_u8; 9];
    io.read_exact(&mut header).await?;
    let length =
        usize::from(header[0]) * 65_536 + usize::from(header[1]) * 256 + usize::from(header[2]);
    if length > 65_536 {
        return Err(failure("fixture frame length bound"));
    }
    let stream = u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff;
    let mut payload = vec![0; length];
    io.read_exact(&mut payload).await?;
    Ok((header[3], header[4], stream, payload))
}

fn tail_bytes(tail: Tail, ping: &[u8]) -> Vec<u8> {
    match tail {
        Tail::DefaultOff | Tail::ReadFailureAfterWriteClose => Vec::new(),
        Tail::GoAwayAndMatchedPong => {
            let mut bytes = frame(6, 1, 0, ping);
            bytes.extend(frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]));
            bytes
        }
        Tail::ErrorGoAway => {
            // An ordinary late GOAWAY does not license swallowing the next error.
            let mut bytes = frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]);
            bytes.extend(frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 11]));
            bytes
        }
        Tail::PartialHeaderEof => frame(7, 0, 0, &[0; 8])[..4].to_vec(),
        Tail::PartialPayloadEof => frame(7, 0, 0, &[0; 8])[..12].to_vec(),
        // Complete HEADERS frame, incomplete HPACK header block: requires a
        // CONTINUATION with END_HEADERS. Distinct from truncated frame bytes.
        Tail::IncompleteHeaderBlockEof => frame(1, 1, 1, &[0x88]),
        // Stream zero DATA is already forbidden by original H2 L0 semantics.
        // This does not reinterpret ignorable DATA on old/reset streams.
        Tail::NonzeroDataOnStreamZero => frame(0, 0, 0, b"unexpected-payload"),
        Tail::BadPingLength => frame(6, 0, 0, b"seven!!"),
        Tail::PingRequestsAfterWriteClose => {
            let mut bytes = frame(6, 0, 0, b"tail0001");
            bytes.extend(frame(6, 0, 0, b"tail0002"));
            bytes
        }
        Tail::SettingsAfterWriteClose => {
            let mut bytes = frame(4, 0, 0, &[]);
            bytes.extend(frame(4, 0, 0, &[]));
            bytes
        }
    }
}

struct PeerControl {
    ping_seen: oneshot::Sender<()>,
    release_tail: oneshot::Receiver<()>,
    release_eof: oneshot::Receiver<()>,
    facts: Arc<IoFacts>,
}

async fn peer(mut io: DuplexStream, tail: Tail, control: PeerControl) -> io::Result<()> {
    let mut preface = [0; 24];
    io.read_exact(&mut preface).await?;
    if &preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        return Err(failure("actual h2 preface missing"));
    }
    io.write_all(&frame(4, 0, 0, &[])).await?;
    let mut request = None;
    let ping = loop {
        let (kind, flags, stream, payload) = read_frame(&mut io).await?;
        match kind {
            4 if stream == 0 && flags == 0 => io.write_all(&frame(4, 1, 0, &[])).await?,
            4 | 8 => {}
            1 if stream == 1 && flags & 5 == 5 && request.is_none() => {
                request = Some(stream);
                io.write_all(&frame(1, 4, stream, &[0x88])).await?;
                io.write_all(&frame(0, 1, stream, b"ok")).await?;
            }
            6 if stream == 0 && flags == 0 && payload.len() == 8 && request == Some(1) => {
                break payload;
            }
            _ => return Err(failure("unexpected pre-retirement frame")),
        }
    };
    control
        .ping_seen
        .send(())
        .map_err(|()| failure("controller dropped ping observation"))?;
    loop {
        let (kind, flags, stream, payload) = read_frame(&mut io).await?;
        if kind == 7 && stream == 0 {
            if payload != [0, 0, 0, 0, 0, 0, 0, 0] {
                return Err(failure("client GOAWAY reason or last-stream-id changed"));
            }
            break;
        }
        if !matches!((kind, flags, stream), (4, 1, 0) | (8, _, _)) {
            return Err(failure("unexpected frame before actual write EOF"));
        }
    }
    let mut byte = [0];
    if io.read(&mut byte).await? != 0 {
        return Err(failure("bytes after client GOAWAY before write EOF"));
    }
    control
        .facts
        .peer_observed_write_eof
        .store(true, Ordering::Release);
    control.release_tail.await.map_err(failure)?;
    let tail_bytes = tail_bytes(tail, &ping);
    if !tail_bytes.is_empty() {
        io.write_all(&tail_bytes).await?;
    }
    control.release_eof.await.map_err(failure)?;
    io.shutdown().await
}

async fn consume_response(sender: &mut h2::client::SendRequest<Bytes>) -> io::Result<()> {
    std::future::poll_fn(|cx| sender.poll_ready(cx))
        .await
        .map_err(failure)?;
    let request = http::Request::builder()
        .uri("https://localhost/close111")
        .body(())
        .unwrap();
    let (response, stream) = sender.send_request(request, true).map_err(failure)?;
    drop(stream);
    let response = response.await.map_err(failure)?;
    if response.status() != 200 {
        return Err(failure("wrong response status"));
    }
    let mut body = response.into_body();
    let bytes = body
        .data()
        .await
        .ok_or_else(|| failure("missing body"))?
        .map_err(failure)?;
    if bytes != b"ok"[..] {
        return Err(failure("body changed"));
    }
    body.flow_control()
        .release_capacity(bytes.len())
        .map_err(failure)?;
    if body.data().await.is_some() {
        return Err(failure("extra business body"));
    }
    Ok(())
}

fn release_gate(gate: &mut Option<oneshot::Sender<()>>, message: &str) -> io::Result<()> {
    gate.take().unwrap().send(()).map_err(|()| failure(message))
}

async fn join_task<T>(mut task: tokio::task::JoinHandle<T>) -> io::Result<T> {
    match tokio::time::timeout(FIXTURE_BOUND, &mut task).await {
        Ok(joined) => joined.map_err(failure),
        Err(error) => {
            task.abort();
            let _ = task.await;
            Err(failure(error))
        }
    }
}

async fn drive_connection(
    mut connection: h2::client::Connection<CloseIo, Bytes>,
    held_sender: h2::client::SendRequest<Bytes>,
    retired: oneshot::Receiver<()>,
    tail: Tail,
    facts: Arc<IoFacts>,
    pending: oneshot::Sender<()>,
) -> Result<(), h2::Error> {
    tokio::select! {
        result = &mut connection => return result,
        _ = retired => {}
    }
    if tail != Tail::DefaultOff {
        connection.enable_peer_close_wait();
    }
    drop(held_sender);
    let mut pending = Some(pending);
    let result = poll_fn(|cx| {
        let polled = Pin::new(&mut connection).poll(cx);
        if polled.is_pending() && facts.shutdown.load(Ordering::Acquire) {
            facts.pending_after_shutdown.fetch_add(1, Ordering::Relaxed);
            if let Some(pending) = pending.take() {
                let _ = pending.send(());
            }
        }
        polled
    })
    .await;
    drop(connection);
    result
}

async fn codec_case(tail: Tail) -> io::Result<()> {
    let (client, server) = tokio::io::duplex(65_536);
    let facts = Arc::new(IoFacts::default());
    facts
        .read_error_armed
        .store(tail == Tail::DefaultOff, Ordering::Release);
    let io = CloseIo {
        inner: client,
        facts: Arc::clone(&facts),
    };
    let (sender, mut connection) = h2::client::handshake(io).await.map_err(failure)?;
    let mut ping = connection
        .ping_pong()
        .ok_or_else(|| failure("missing original PingPong"))?;
    let (retire, retired) = oneshot::channel();
    let (pending, pending_seen) = oneshot::channel();
    let mut driver = Some(tokio::spawn(drive_connection(
        connection,
        sender.clone(),
        retired,
        tail,
        Arc::clone(&facts),
        pending,
    )));
    let (ping_seen, seen) = oneshot::channel();
    let (release_tail, tail_ready) = oneshot::channel();
    let (release_eof, eof_ready) = oneshot::channel();
    let peer = tokio::spawn(peer(
        server,
        tail,
        PeerControl {
            ping_seen,
            release_tail: tail_ready,
            release_eof: eof_ready,
            facts: Arc::clone(&facts),
        },
    ));
    let mut sender = Some(sender);
    let mut retire = Some(retire);
    let mut release_tail = Some(release_tail);
    let mut release_eof = Some(release_eof);
    let mut early_result = None;
    let exercised = tokio::time::timeout(FIXTURE_BOUND, async {
        consume_response(sender.as_mut().unwrap()).await?;
        ping.send_ping(h2::Ping::opaque()).map_err(failure)?;
        seen.await.map_err(failure)?;
        // The peer has read the exact payload from this real pre-close PING.
        drop(sender.take());
        release_gate(&mut retire, "driver ended before retire")?;
        if tail == Tail::DefaultOff {
            // EOF is still forbidden by the unreleased peer gate at this point.
            // Keep the JoinHandle owned outside this timeout's async block.
            // If it times out, final cleanup can still abort and join it.
            early_result = Some(driver.as_mut().unwrap().await.map_err(failure));
            drop(driver.take());
        } else {
            pending_seen.await.map_err(failure)?;
            if facts.pending_after_shutdown.load(Ordering::Relaxed) == 0
                || driver.as_ref().unwrap().is_finished()
            {
                return Err(failure(
                    "opt-in completed before peer tail/EOF was released",
                ));
            }
        }
        if tail == Tail::ReadFailureAfterWriteClose {
            facts.read_error_armed.store(true, Ordering::Release);
        }
        release_gate(&mut release_tail, "peer lost tail gate")?;
        if tail == Tail::GoAwayAndMatchedPong {
            // UserPingsRx::drop marks CLOSED: consume the actual matched PONG
            // while Connection is still alive, with peer EOF explicitly held.
            poll_fn(|cx| ping.poll_pong(cx)).await.map_err(failure)?;
            if driver.as_ref().unwrap().is_finished() {
                return Err(failure(
                    "late normal GOAWAY completed before actual peer EOF",
                ));
            }
            facts
                .pong_completed_before_eof
                .store(true, Ordering::Release);
        }
        release_gate(&mut release_eof, "peer lost EOF gate")?;
        Ok::<_, io::Error>(())
    })
    .await
    .map_err(failure)
    .and_then(|result| result);
    // Cleanup is executed even for timeout/assertion errors, before propagation.
    drop(sender);
    drop(retire);
    drop(release_tail);
    drop(release_eof);
    let driver_result = if let Some(result) = early_result {
        result
    } else {
        join_task(driver.take().unwrap()).await
    };
    let peer_result = join_task(peer).await;
    exercised?;
    let result = driver_result?; // A task panic is a failure, not a codec result.
    peer_result??;
    verify_tail(tail, &result, &facts)
}

fn original_io_error(error: &h2::Error, kind: io::ErrorKind, message: &str) -> bool {
    error
        .get_io()
        .is_some_and(|error| error.kind() == kind && error.to_string() == message)
}

fn verify_tail(tail: Tail, result: &Result<(), h2::Error>, facts: &IoFacts) -> io::Result<()> {
    let reads = facts.reads_after_shutdown.load(Ordering::Relaxed);
    let writes = facts.writes_after_shutdown.load(Ordering::Relaxed);
    let pending = facts.pending_after_shutdown.load(Ordering::Relaxed);
    let pong = facts.pong_completed_before_eof.load(Ordering::Acquire);
    let attempted = facts.first_post_shutdown_write.lock().unwrap();
    eprintln!(
        "H2_CLOSE111|case={tail:?}|result={result:?}|reads_after_shutdown={reads}|writes_after_shutdown={writes}|pending_after_shutdown={pending}|matched_pong_before_eof={pong}|drops={}",
        facts.drops.load(Ordering::Acquire)
    );
    if !facts.shutdown.load(Ordering::Acquire)
        || !facts.peer_observed_write_eof.load(Ordering::Acquire)
        || facts.drops.load(Ordering::Acquire) != 1
    {
        return Err(failure(
            "original IO shutdown/peer write EOF/drop population differs",
        ));
    }
    if tail != Tail::DefaultOff && (pending == 0 || reads == 0) {
        return Err(failure(
            "missing actual post-shutdown Pending/read observation",
        ));
    }
    match tail {
        Tail::DefaultOff if result.is_ok() && reads == 0 && writes == 0 && pending == 0 => Ok(()),
        Tail::GoAwayAndMatchedPong if result.is_ok() && pong && writes == 0 => Ok(()),
        Tail::ErrorGoAway
            if writes == 0
                && result.as_ref().is_err_and(|error| {
                    error.is_remote()
                        && error.is_go_away()
                        && error.reason() == Some(h2::Reason::ENHANCE_YOUR_CALM)
                }) =>
        {
            Ok(())
        }
        // The locked h2 decoder maps Ping::load BadFrameSize to PROTOCOL_ERROR,
        // as it does Data::load InvalidStreamId; retain that original mapping.
        Tail::NonzeroDataOnStreamZero | Tail::BadPingLength | Tail::IncompleteHeaderBlockEof
            if writes == 0
                && result.as_ref().is_err_and(|error| {
                    !error.is_remote()
                        && error.is_go_away()
                        && error.get_io().is_none()
                        && error.reason() == Some(h2::Reason::PROTOCOL_ERROR)
                }) =>
        {
            Ok(())
        }
        // tokio-util 0.7.18 Decoder::decode_eof emits this original IO error
        // for both a partial header and a complete header with partial payload.
        Tail::PartialHeaderEof | Tail::PartialPayloadEof
            if writes == 0
                && result.as_ref().is_err_and(|error| {
                    original_io_error(error, io::ErrorKind::Other, "bytes remaining on stream")
                }) =>
        {
            Ok(())
        }
        Tail::PingRequestsAfterWriteClose
            if writes != 0
                && attempted.starts_with(&frame(6, 1, 0, b"tail0001"))
                && result.as_ref().is_err_and(|error| {
                    original_io_error(
                        error,
                        io::ErrorKind::BrokenPipe,
                        "close111 original write-after-shutdown failure",
                    )
                }) =>
        {
            Ok(())
        }
        Tail::SettingsAfterWriteClose
            if writes != 0
                && attempted.starts_with(&frame(4, 1, 0, &[]))
                && result.as_ref().is_err_and(|error| {
                    original_io_error(
                        error,
                        io::ErrorKind::BrokenPipe,
                        "close111 original write-after-shutdown failure",
                    )
                }) =>
        {
            Ok(())
        }
        Tail::ReadFailureAfterWriteClose
            if writes == 0
                && facts.returned_read_errors.load(Ordering::Relaxed) != 0
                && result.as_ref().is_err_and(|error| {
                    original_io_error(
                        error,
                        io::ErrorKind::ConnectionReset,
                        "close111 original read failure",
                    )
                }) =>
        {
            Ok(())
        }
        _ => Err(failure(
            "close tail swallowed/changed original error or default behavior",
        )),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h2_peer_close_default_off_preserves_immediate_completion() -> io::Result<()> {
    std::pin::pin!(codec_case(Tail::DefaultOff)).await
}

#[tokio::test(flavor = "current_thread")]
async fn h2_peer_close_waits_for_eof_and_completes_actual_delayed_ping() -> io::Result<()> {
    std::pin::pin!(codec_case(Tail::GoAwayAndMatchedPong)).await
}

#[tokio::test(flavor = "current_thread")]
async fn h2_peer_close_late_remote_goaway_error_survives() -> io::Result<()> {
    std::pin::pin!(codec_case(Tail::ErrorGoAway)).await
}

#[tokio::test(flavor = "current_thread")]
async fn h2_peer_close_preserves_decoder_errors_and_partial_eof() -> io::Result<()> {
    for tail in [
        Tail::NonzeroDataOnStreamZero,
        Tail::BadPingLength,
        Tail::PartialHeaderEof,
        Tail::PartialPayloadEof,
        Tail::IncompleteHeaderBlockEof,
    ] {
        std::pin::pin!(codec_case(tail)).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn h2_peer_close_preserves_original_read_error() -> io::Result<()> {
    std::pin::pin!(codec_case(Tail::ReadFailureAfterWriteClose)).await
}

#[tokio::test(flavor = "current_thread")]
async fn h2_peer_close_control_replies_attempt_real_write_and_fail_without_panic() -> io::Result<()>
{
    for tail in [
        Tail::PingRequestsAfterWriteClose,
        Tail::SettingsAfterWriteClose,
    ] {
        std::pin::pin!(codec_case(tail)).await?;
    }
    Ok(())
}

#[path = "support/h2_peer_close_queue_tests.rs"]
mod queued_before_shutdown;
