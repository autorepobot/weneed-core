// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};

use super::*;

#[path = "binary_frames.rs"]
mod binary_frames;
#[path = "closure_observation_tests.rs"]
mod closure_observation_tests;
#[path = "extension_offers.rs"]
mod extension_offers;
#[path = "gathered_writes.rs"]
mod gathered_writes;
#[path = "shared_writes.rs"]
mod shared_writes;
#[path = "terminal_order_tests.rs"]
mod terminal_order_tests;

// The stream checks std::time::Instant as well as the Tokio timer. Leave room
// for preemption between arming a real deadline and polling the blocked IO.
const PENDING_WINDOW: Duration = Duration::from_millis(250);

enum Input {
    Bytes(Vec<u8>),
    DataError(Vec<u8>, io::ErrorKind),
    TypedDataError(Vec<u8>, io::Error),
    Barrier,
    Eof,
}

#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent scripted I/O facts and phase barriers are combined deliberately"
)]
struct Script {
    input: VecDeque<Input>,
    output: Vec<u8>,
    write_allowance: Option<usize>,
    max_write: Option<usize>,
    fail_after: Option<usize>,
    zero_after: Option<usize>,
    write_error: Option<io::Error>,
    flush_blocked: bool,
    flush_error: Option<io::Error>,
    eof_after_shutdown: bool,
    shutdown_blocked: bool,
    shutdown_error: Option<io::Error>,
    shutdowns: usize,
    shutdown_waiter: Option<Waker>,
    reader: Option<Waker>,
    writer: Option<Waker>,
    reads: usize,
    writes: usize,
    dropped: bool,
}

struct ScriptIo(Arc<Mutex<Script>>);
impl Drop for ScriptIo {
    fn drop(&mut self) {
        self.0.lock().unwrap().dropped = true;
    }
}

fn scripted(input: Vec<Input>) -> (ScriptIo, Arc<Mutex<Script>>) {
    let state = Arc::new(Mutex::new(Script {
        input: input.into(),
        eof_after_shutdown: true,
        ..Script::default()
    }));
    (ScriptIo(state.clone()), state)
}

fn release_input(state: &Arc<Mutex<Script>>) {
    let waker = {
        let mut state = state.lock().unwrap();
        assert!(matches!(state.input.pop_front(), Some(Input::Barrier)));
        state.reader.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn allow_writes(state: &Arc<Mutex<Script>>, allowance: Option<usize>) {
    let waker = {
        let mut state = state.lock().unwrap();
        state.write_allowance = allowance;
        state.writer.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

impl AsyncRead for ScriptIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.reads += 1;
        let Some(input) = state.input.pop_front() else {
            state.reader = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let (mut bytes, error) = match input {
            Input::Barrier => {
                state.input.push_front(Input::Barrier);
                state.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Input::Eof => return Poll::Ready(Ok(())),
            Input::Bytes(bytes) => (bytes, None),
            Input::DataError(bytes, error) => {
                (bytes, Some(io::Error::new(error, "scripted read error")))
            }
            Input::TypedDataError(bytes, error) => (bytes, Some(error)),
        };
        let count = bytes.len().min(output.remaining());
        output.put_slice(&bytes[..count]);
        if count < bytes.len() {
            bytes.drain(..count);
            state.input.push_front(if let Some(error) = error {
                Input::TypedDataError(bytes, error)
            } else {
                Input::Bytes(bytes)
            });
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(error.map_or(Ok(()), Err))
    }
}

impl AsyncWrite for ScriptIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        state.writes += 1;
        if state.fail_after.is_some_and(|at| state.output.len() >= at) {
            return Poll::Ready(Err(state.write_error.take().unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionReset, "scripted write failure")
            })));
        }
        if state.zero_after.is_some_and(|at| state.output.len() >= at) {
            return Poll::Ready(Ok(0));
        }
        if state.write_allowance == Some(0) {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = bytes
            .len()
            .min(state.max_write.unwrap_or(usize::MAX))
            .min(state.write_allowance.unwrap_or(usize::MAX))
            .min(
                state
                    .fail_after
                    .map_or(usize::MAX, |at| at.saturating_sub(state.output.len())),
            )
            .min(
                state
                    .zero_after
                    .map_or(usize::MAX, |at| at.saturating_sub(state.output.len())),
            );
        state.output.extend_from_slice(&bytes[..count]);
        if let Some(allowance) = &mut state.write_allowance {
            *allowance -= count;
        }
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if let Some(error) = state.flush_error.take() {
            return Poll::Ready(Err(error));
        }
        if state.flush_blocked {
            state.writer = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let waker = {
            let mut state = self.0.lock().unwrap();
            state.shutdowns += 1;
            if let Some(error) = state.shutdown_error.take() {
                return Poll::Ready(Err(error));
            }
            if state.shutdown_blocked {
                state.shutdown_waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if state.eof_after_shutdown {
                state.input.push_back(Input::Eof);
            }
            state.reader.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

fn options() -> WsOptions {
    WsOptions {
        host: "example.test".into(),
        max_early_data: 0,
        ..WsOptions::default()
    }
}
fn frame(role: WsRole, opcode: u8, payload: &[u8]) -> Vec<u8> {
    EncodedFrame::new(role, opcode, payload).unwrap().bytes
}
fn stream(io: ScriptIo, role: WsRole) -> WsStream<ScriptIo> {
    WsStream::from_upgraded(
        io,
        role,
        options(),
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap()
}

async fn assert_pending<F: Future>(future: Pin<&mut F>) {
    let mut future = future;
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

fn decode_frames(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut input = bytes;
    let mut frames = Vec::new();
    while !input.is_empty() {
        assert!(input.len() >= 2);
        let opcode = input[0] & 15;
        assert_ne!(input[0] & 128, 0);
        let masked = input[1] & 128 != 0;
        let length = input[1] & 127;
        let (length, mut position) = match length {
            126 => (usize::from(u16::from_be_bytes([input[2], input[3]])), 4),
            127 => (
                usize::try_from(u64::from_be_bytes(input[2..10].try_into().unwrap())).unwrap(),
                10,
            ),
            length => (usize::from(length), 2),
        };
        let mask: [u8; 4] = if masked {
            let mask = input[position..position + 4].try_into().unwrap();
            position += 4;
            mask
        } else {
            [0; 4]
        };
        let payload = input[position..position + length]
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ mask[i % 4])
            .collect();
        frames.push((opcode, payload));
        input = &input[position + length..];
    }
    frames
}

#[tokio::test]
async fn data_with_error_drains_every_byte_before_terminal() {
    let wire = frame(WsRole::Server, 2, b"abcdef");
    let (io, _) = scripted(vec![Input::DataError(wire, io::ErrorKind::ConnectionReset)]);
    let mut ws = stream(io, WsRole::Client);
    let mut pair = [0; 2];
    for expected in [b"ab", b"cd", b"ef"] {
        ws.read_exact(&mut pair).await.unwrap();
        assert_eq!(&pair, expected);
    }
    assert_eq!(
        ws.read(&mut pair).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    ws.deadline_handle().set_read_deadline(None);
    assert_eq!(
        ws.read(&mut pair).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
}

#[tokio::test]
async fn abnormal_eof_is_reported_after_valid_tail() {
    let (io, _) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 2, b"tail")),
        Input::Eof,
    ]);
    let mut ws = stream(io, WsRole::Client);
    let mut tail = [0; 4];
    ws.read_exact(&mut tail).await.unwrap();
    assert_eq!(&tail, b"tail");
    assert_eq!(
        ws.read(&mut tail).await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn empty_frames_fragmented_text_ping_and_close_keep_stream_semantics() {
    let mut wire = Vec::new();
    for _ in 0..130 {
        wire.extend(frame(WsRole::Server, 2, b""));
    }
    let mut first = frame(WsRole::Server, 1, &[0xe4, 0xbd]);
    first[0] &= 0x7f;
    wire.extend(first);
    wire.extend(frame(WsRole::Server, 9, b"probe"));
    wire.extend(frame(WsRole::Server, 0, &[0xa0]));
    wire.extend(frame(WsRole::Server, 8, &1000_u16.to_be_bytes()));
    let (io, state) = scripted(vec![Input::Bytes(wire)]);
    let mut ws = stream(io, WsRole::Client);
    let mut text = [0; 3];
    ws.read_exact(&mut text).await.unwrap();
    assert_eq!(text, [0xe4, 0xbd, 0xa0]);
    assert_eq!(ws.read(&mut text).await.unwrap(), 0);
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![
            (10, b"probe".to_vec()),
            (8, 1000_u16.to_be_bytes().to_vec())
        ]
    );
}

#[tokio::test]
async fn cancellation_of_read_future_preserves_each_header_and_mask_prefix() {
    let payload = vec![7_u8; 65_536];
    let mask = [1, 2, 3, 4];
    let mut wire = vec![0x82, 0xff];
    wire.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    wire.extend_from_slice(&mask);
    wire.extend(
        payload
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ mask[i % 4]),
    );
    for prefix in 1..=14 {
        let (io, state) = scripted(vec![
            Input::Bytes(wire[..prefix].to_vec()),
            Input::Barrier,
            Input::Bytes(wire[prefix..].to_vec()),
        ]);
        let mut ws = stream(io, WsRole::Server);
        let mut received = vec![0; payload.len()];
        {
            let mut read = std::pin::pin!(ws.read(&mut received));
            assert_pending(read.as_mut()).await;
        }
        release_input(&state);
        ws.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload, "header prefix {prefix}");
    }
}

#[tokio::test]
async fn payload_pending_and_local_read_timeout_resume_without_duplicate_bytes() {
    let wire = frame(WsRole::Server, 2, b"abcdef");
    let (io, state) = scripted(vec![
        Input::Bytes(wire[..5].to_vec()),
        Input::Barrier,
        Input::Bytes(wire[5..].to_vec()),
    ]);
    let mut ws = stream(io, WsRole::Client);
    let mut first = [0; 3];
    ws.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"abc");
    let handle = ws.deadline_handle();
    handle.set_read_deadline(Some(Instant::now()));
    assert_eq!(
        ws.read(&mut first).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    handle.set_read_deadline(None);
    {
        let mut read = std::pin::pin!(ws.read(&mut first));
        assert_pending(read.as_mut()).await;
    }
    release_input(&state);
    ws.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"def");
}

#[tokio::test]
async fn partial_data_frame_is_atomic_against_pong_and_flush() {
    let (io, state) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 9, b"P")),
        Input::Barrier,
    ]);
    state.lock().unwrap().write_allowance = Some(8); // client 16-bit header+mask, before payload
    let mut ws = stream(io, WsRole::Client);
    let data = vec![b'B'; 4096];
    assert_eq!(ws.write(&data).await.unwrap(), data.len());
    {
        let mut flush = std::pin::pin!(ws.flush());
        assert_pending(flush.as_mut()).await;
    }
    assert_eq!(state.lock().unwrap().output.len(), 8);
    assert_eq!(ws.controls.len(), 1);
    allow_writes(&state, None);
    ws.flush().await.unwrap();
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![(2, data), (10, b"P".to_vec())]
    );
}

#[tokio::test]
async fn write_zero_and_partial_error_poison_without_replay() {
    for zero in [false, true] {
        let (io, state) = scripted(vec![]);
        if zero {
            state.lock().unwrap().zero_after = Some(7);
        } else {
            state.lock().unwrap().fail_after = Some(7);
        }
        let mut ws = stream(io, WsRole::Client);
        assert_eq!(ws.write(b"abcdef").await.unwrap(), 6);
        let expected = if zero {
            io::ErrorKind::WriteZero
        } else {
            io::ErrorKind::ConnectionReset
        };
        assert_eq!(ws.flush().await.unwrap_err().kind(), expected);
        assert_eq!(state.lock().unwrap().output.len(), 7);
        assert!(state.lock().unwrap().dropped);
        assert_eq!(ws.write(b"abcdef").await.unwrap_err().kind(), expected);
        assert_eq!(state.lock().unwrap().output.len(), 7);
    }
}

#[tokio::test]
async fn control_queue_overload_is_bounded_and_terminal() {
    let mut wire = Vec::new();
    for _ in 0..20 {
        wire.extend(frame(WsRole::Server, 9, b"P"));
    }
    let (io, state) = scripted(vec![Input::Bytes(wire)]);
    state.lock().unwrap().write_allowance = Some(0);
    let mut ws = stream(io, WsRole::Client);
    let mut byte = [0];
    let error = ws.read(&mut byte).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
    assert!(ws.controls.len() <= CONTROL_CAPACITY);
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn malformed_frames_are_terminal_and_not_silently_skipped() {
    let mut cases = vec![
        vec![0xc2, 0],
        vec![0x83, 0],
        vec![0x82, 0x80, 1, 2, 3, 4],
        vec![0x09, 0],
        vec![0x89, 126, 0, 126],
        vec![0x80, 0],
        vec![0x82, 126, 0, 1],
        vec![0x88, 1, 0],
        vec![0x88, 2, 3, 237],
        vec![0x81, 1, 0xff],
    ];
    let mut fragmented = frame(WsRole::Server, 2, b"");
    fragmented[0] &= 0x7f;
    fragmented.extend(frame(WsRole::Server, 2, b"x"));
    cases.push(fragmented);
    for wire in cases {
        let (io, _) = scripted(vec![Input::Bytes(wire.clone())]);
        let mut ws = stream(io, WsRole::Client);
        let mut output = [0; 8];
        assert_eq!(
            ws.read(&mut output).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "wire {wire:?}"
        );
    }
}

#[tokio::test]
async fn pending_read_deadline_updates_shorten_extend_clear_and_wake() {
    let (io, state) = scripted(vec![
        Input::Barrier,
        Input::Bytes(frame(WsRole::Server, 2, b"x")),
    ]);
    let mut ws = stream(io, WsRole::Client);
    let handle = ws.deadline_handle();
    let mut output = [0];
    {
        let mut read = std::pin::pin!(ws.read(&mut output));
        assert_pending(read.as_mut()).await;
    }
    handle.set_read_deadline(Some(Instant::now() + Duration::from_secs(1)));
    {
        let mut read = std::pin::pin!(ws.read(&mut output));
        assert_pending(read.as_mut()).await;
    }
    handle.set_read_deadline(Some(Instant::now()));
    assert_eq!(
        ws.read(&mut output).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    let original = Instant::now() + PENDING_WINDOW;
    handle.set_read_deadline(Some(original));
    {
        let mut read = std::pin::pin!(ws.read(&mut output));
        assert_pending(read.as_mut()).await;
    }
    handle.set_read_deadline(Some(Instant::now() + Duration::from_secs(5)));
    // The old deadline must have passed when we check that the read still blocks.
    tokio::time::sleep_until(original.into()).await;
    assert!(Instant::now() >= original);
    {
        let mut read = std::pin::pin!(ws.read(&mut output));
        assert_pending(read.as_mut()).await;
    }
    handle.set_read_deadline(None);
    release_input(&state);
    assert_eq!(ws.read(&mut output).await.unwrap(), 1);
    assert_eq!(output, [b'x']);
}

#[tokio::test]
async fn partial_write_timeout_keeps_owned_frame_until_deadline_cleared() {
    let (io, state) = scripted(vec![]);
    state.lock().unwrap().write_allowance = Some(6);
    let mut ws = stream(io, WsRole::Client);
    ws.write_all(b"payload").await.unwrap();
    {
        let mut flush = std::pin::pin!(ws.flush());
        assert_pending(flush.as_mut()).await;
    }
    let handle = ws.deadline_handle();
    handle.set_write_deadline(Some(Instant::now()));
    assert_eq!(
        ws.flush().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(!state.lock().unwrap().dropped);
    handle.set_write_deadline(None);
    allow_writes(&state, None);
    ws.flush().await.unwrap();
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![(2, b"payload".to_vec())]
    );
}

#[tokio::test]
async fn parent_cancel_is_permanent_even_after_local_deadlines_clear() {
    let (io, state) = scripted(vec![]);
    let token = CancellationToken::new();
    let mut ws = WsStream::from_upgraded(
        io,
        WsRole::Client,
        options(),
        Vec::new(),
        Vec::new(),
        token.clone(),
    )
    .unwrap();
    let mut byte = [0];
    {
        let mut read = std::pin::pin!(ws.read(&mut byte));
        assert_pending(read.as_mut()).await;
    }
    token.cancel();
    ws.deadline_handle().set_read_deadline(None);
    let error = ws.read(&mut byte).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(error.get_ref().unwrap().is::<WsCancelled>());
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn lazy_empty_write_close_and_first_write_ownership() {
    let (io, state) = scripted(vec![]);
    let token = CancellationToken::new();
    let mut client = WsClientIo::new(
        io,
        options(),
        Instant::now() + Duration::from_secs(1),
        token.clone(),
    );
    assert_eq!(client.write(b"").await.unwrap(), 0);
    client.flush().await.unwrap();
    assert_eq!(state.lock().unwrap().output, [] as [u8; 0]);
    client.shutdown().await.unwrap();
    assert!(state.lock().unwrap().dropped);
    assert!(!token.is_cancelled());
    assert_eq!(
        client.write(b"x").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    let (io, state) = scripted(vec![Input::Bytes(
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec(),
    )]);
    let mut configured = options();
    configured.max_early_data = 16;
    let mut client = WsClientIo::new(
        io,
        configured,
        Instant::now() + Duration::from_secs(1),
        token,
    );
    assert_eq!(client.write(b"entire-first").await.unwrap(), 12);
    assert!(client.flush().await.is_err());
    let written = state.lock().unwrap().output.clone();
    assert!(
        String::from_utf8_lossy(&written).contains("Sec-WebSocket-Protocol: ZW50aXJlLWZpcnN0\r\n")
    );
    assert!(client.write(b"entire-first").await.is_err());
    assert_eq!(state.lock().unwrap().output, written);
}

#[tokio::test]
async fn real_duplex_upgrade_early_data_and_large_first_write_are_exact_once() {
    for early_limit in [0, 32] {
        let (client, server) = duplex(65536);
        let mut client_options = options();
        client_options.max_early_data = early_limit;
        let mut server_options = options();
        server_options.max_early_data = WS_MAX_EARLY_DATA;
        let peer = tokio::spawn(async move {
            let mut ws = server_upgrade(
                server,
                server_options,
                Instant::now() + Duration::from_secs(2),
                CancellationToken::new(),
            )
            .await
            .unwrap();
            let mut data = [0; 19];
            ws.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"first-dataNEXT-data");
            ws.write_all(&data).await.unwrap();
            ws.flush().await.unwrap();
        });
        let mut client = WsClientIo::new(
            client,
            client_options,
            Instant::now() + Duration::from_secs(2),
            CancellationToken::new(),
        );
        client.write_all(b"first-data").await.unwrap();
        client.write_all(b"NEXT-data").await.unwrap();
        client.flush().await.unwrap();
        let mut echo = [0; 19];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"first-dataNEXT-data");
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn server_preserves_early_data_then_upgrade_preread_frame() {
    let mut request = b"GET /ws/%E4%BD%A0?b=2&a=x+y HTTP/1.1\r\nHost: example.test:80\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: ZWFybHk\r\n\r\n".to_vec();
    request.extend(frame(WsRole::Client, 2, b"frame"));
    let (io, _) = scripted(vec![Input::Bytes(request)]);
    let mut configured = options();
    configured.max_early_data = 100;
    configured.path = "/ws/%e4%bd%a0?a=x%20y&b=2".into();
    let mut ws = server_upgrade(
        io,
        configured,
        Instant::now() + Duration::from_secs(1),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let mut data = [0; 10];
    ws.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"earlyframe");
}

#[tokio::test]
async fn shutdown_is_whole_close_and_preserves_data_received_before_ack() {
    let mut incoming = frame(WsRole::Server, 2, b"tail");
    incoming.extend(frame(WsRole::Server, 8, &1000_u16.to_be_bytes()));
    let (io, state) = scripted(vec![Input::Bytes(incoming)]);
    let mut ws = stream(io, WsRole::Client);
    assert!(!ws.supports_half_close());
    // The shutdown call stores business bytes while finding the peer Close.
    {
        let mut shutdown = std::pin::pin!(ws.shutdown());
        assert_pending(shutdown.as_mut()).await;
    }
    let mut tail = [0; 4];
    ws.read_exact(&mut tail).await.unwrap();
    assert_eq!(&tail, b"tail");
    ws.shutdown().await.unwrap();
    assert!(state.lock().unwrap().dropped);
    assert!(ws.write(b"late").await.is_err());
    assert_eq!(ws.read(&mut tail).await.unwrap(), 0);
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![(8, 1000_u16.to_be_bytes().to_vec())]
    );
}

#[tokio::test]
async fn close_without_ack_is_bounded_and_forces_socket_reclamation() {
    let (io, state) = scripted(vec![]);
    let mut configured = options();
    configured.close_timeout = Duration::from_millis(10);
    let mut ws = WsStream::from_upgraded(
        io,
        WsRole::Client,
        configured,
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(
        ws.shutdown().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(state.lock().unwrap().dropped);
}

#[derive(Default)]
struct CountWake(AtomicUsize);
impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn internal_writer_wake_reaches_reader_after_other_write_future_is_dropped() {
    let (io, state) = scripted(vec![]);
    state.lock().unwrap().write_allowance = Some(0);
    let mut ws = stream(io, WsRole::Client);
    ws.write_all(b"owned").await.unwrap();
    let reader = Arc::new(CountWake::default());
    let writer = Arc::new(CountWake::default());
    let reader_waker = Waker::from(reader.clone());
    let writer_waker = Waker::from(writer.clone());
    let mut reader_context = Context::from_waker(&reader_waker);
    let mut writer_context = Context::from_waker(&writer_waker);
    let mut bytes = [0];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(
        Pin::new(&mut ws)
            .poll_read(&mut reader_context, &mut output)
            .is_pending()
    );
    assert!(
        Pin::new(&mut ws)
            .poll_flush(&mut writer_context)
            .is_pending()
    );
    reader.0.store(0, Ordering::Relaxed);
    writer.0.store(0, Ordering::Relaxed);
    // Simulate cancellation of that flush future: only the reader will repoll.
    allow_writes(&state, None);
    assert!(reader.0.load(Ordering::Relaxed) > 0);
    assert!(
        Pin::new(&mut ws)
            .poll_read(&mut reader_context, &mut output)
            .is_pending()
    );
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![(2, b"owned".to_vec())]
    );
}

#[tokio::test]
async fn heartbeat_wakes_pending_reader_after_flush_has_completed() {
    let (io, state) = scripted(vec![]);
    let mut configured = options();
    configured.heartbeat = Some(PENDING_WINDOW);
    let mut ws = WsStream::from_upgraded(
        io,
        WsRole::Client,
        configured,
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap();
    let reader = Arc::new(CountWake::default());
    let writer = Arc::new(CountWake::default());
    let reader_waker = Waker::from(reader.clone());
    let writer_waker = Waker::from(writer);
    let mut reader_context = Context::from_waker(&reader_waker);
    let mut writer_context = Context::from_waker(&writer_waker);
    let mut bytes = [0];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(
        Pin::new(&mut ws)
            .poll_read(&mut reader_context, &mut output)
            .is_pending()
    );
    assert!(Pin::new(&mut ws).poll_flush(&mut writer_context).is_ready());
    reader.0.store(0, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(2), async {
        while reader.0.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("heartbeat should wake pending reader after flush completed");
    assert!(
        Pin::new(&mut ws)
            .poll_read(&mut reader_context, &mut output)
            .is_pending()
    );
    assert!(
        decode_frames(&state.lock().unwrap().output)
            .iter()
            .any(|(opcode, payload)| *opcode == 9 && payload.is_empty())
    );
}

#[tokio::test]
async fn lazy_pending_upgrade_wakes_both_distinct_callers_and_never_restarts() {
    let (io, state) = scripted(vec![Input::Barrier]);
    let mut client = WsClientIo::new(
        io,
        options(),
        Instant::now() + Duration::from_secs(1),
        CancellationToken::new(),
    );
    let reader = Arc::new(CountWake::default());
    let writer = Arc::new(CountWake::default());
    let reader_waker = Waker::from(reader.clone());
    let writer_waker = Waker::from(writer.clone());
    let mut reader_context = Context::from_waker(&reader_waker);
    let mut writer_context = Context::from_waker(&writer_waker);
    let mut bytes = [0];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(
        Pin::new(&mut client)
            .poll_read(&mut reader_context, &mut output)
            .is_pending()
    );
    assert!(
        Pin::new(&mut client)
            .poll_flush(&mut writer_context)
            .is_pending()
    );
    // start() already woke the first caller. Repoll it as the scheduler would,
    // establishing two current Pending registrations before releasing input.
    assert!(
        Pin::new(&mut client)
            .poll_read(&mut reader_context, &mut output)
            .is_pending()
    );
    let request = String::from_utf8(state.lock().unwrap().output.clone()).unwrap();
    let key = request
        .lines()
        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap();
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    );
    let accept = handshake::base64_encode(digest.as_ref(), false, true);
    let mut response = format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").into_bytes();
    response.extend(frame(WsRole::Server, 2, b"x"));
    state
        .lock()
        .unwrap()
        .input
        .push_back(Input::Bytes(response));
    reader.0.store(0, Ordering::Relaxed);
    writer.0.store(0, Ordering::Relaxed);
    release_input(&state);
    assert!(reader.0.load(Ordering::Relaxed) > 0);
    assert!(writer.0.load(Ordering::Relaxed) > 0);
    assert!(
        Pin::new(&mut client)
            .poll_flush(&mut writer_context)
            .is_ready()
    );
    assert!(
        Pin::new(&mut client)
            .poll_read(&mut reader_context, &mut output)
            .is_ready()
    );
    assert_eq!(output.filled(), b"x");
    assert_eq!(
        String::from_utf8_lossy(&state.lock().unwrap().output)
            .matches("GET /")
            .count(),
        1
    );
}

#[tokio::test]
async fn lazy_past_write_deadline_does_not_accept_or_start_early_upgrade() {
    let (io, state) = scripted(vec![]);
    let mut configured = options();
    configured.max_early_data = 16;
    let mut client = WsClientIo::new(
        io,
        configured,
        Instant::now() + Duration::from_secs(1),
        CancellationToken::new(),
    );
    let handle = client.deadline_handle();
    handle.set_write_deadline(Some(Instant::now()));
    assert_eq!(
        client.write(b"first").await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(state.lock().unwrap().output, [] as [u8; 0]);
    assert!(!state.lock().unwrap().dropped);
    handle.set_write_deadline(None);
    assert_eq!(client.write(b"first").await.unwrap(), 5);
    // These bytes were accepted as early data but Upgrade has not
    // completed. Abandoning it must not claim they reached the peer.
    let error = client.shutdown().await.expect_err("interrupted upgrade");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    let joined = poll_fn(|cx| client.poll_join_retirement(cx)).await;
    assert_eq!(joined.require_closed().expect_err("no receipt").kind(), error.kind());
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn valid_close_does_not_hide_a_non_eof_read_error() {
    let mut wire = frame(WsRole::Server, 2, b"tail");
    wire.extend(frame(WsRole::Server, 8, &1000_u16.to_be_bytes()));
    let (io, state) = scripted(vec![Input::DataError(wire, io::ErrorKind::ConnectionReset)]);
    let mut ws = stream(io, WsRole::Client);
    let mut bytes = [0; 4];
    ws.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"tail");
    assert_eq!(
        ws.read(&mut bytes).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![(8, 1000_u16.to_be_bytes().to_vec())]
    );
}

#[tokio::test]
async fn first_typed_tls_error_survives_read_driven_output_and_data_drain() {
    let (io, state) = scripted(vec![Input::Bytes(frame(WsRole::Server, 2, b"tail"))]);
    {
        let mut script = state.lock().unwrap();
        script.fail_after = Some(1);
        script.write_error = Some(io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::General("typed TLS write failure".into()),
        ));
    }
    let mut ws = stream(io, WsRole::Client);
    // Pre-read data is owned before the transport fails while completing a write.
    ws.wire = frame(WsRole::Server, 2, b"tail");
    ws.write_all(b"owned").await.unwrap();
    let mut bytes = [0; 4];
    ws.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"tail");
    let error = ws.read(&mut bytes).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.get_ref().unwrap().is::<rustls::Error>());
}

#[tokio::test]
async fn parent_cancel_precedes_lazy_local_timeout_and_read_exact_does_not_retry_it() {
    let (io, state) = scripted(vec![]);
    let token = CancellationToken::new();
    let mut configured = options();
    configured.max_early_data = 16;
    let mut client = WsClientIo::new(
        io,
        configured,
        Instant::now() + Duration::from_secs(1),
        token.clone(),
    );
    client
        .deadline_handle()
        .set_write_deadline(Some(Instant::now()));
    token.cancel();
    let error = client.write(b"first").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(error.get_ref().unwrap().is::<WsCancelled>());
    assert!(state.lock().unwrap().dropped);
    let (io, _) = scripted(vec![]);
    let token = CancellationToken::new();
    let mut ws = WsStream::from_upgraded(
        io,
        WsRole::Client,
        options(),
        Vec::new(),
        Vec::new(),
        token.clone(),
    )
    .unwrap();
    token.cancel();
    let mut byte = [0];
    let result = tokio::time::timeout(Duration::from_millis(100), ws.read_exact(&mut byte))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
}

fn upgrade_response(state: &Arc<Mutex<Script>>, payload: &[u8]) -> Vec<u8> {
    let request = String::from_utf8(state.lock().unwrap().output.clone()).unwrap();
    let key = request
        .lines()
        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap();
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    );
    let accept = handshake::base64_encode(digest.as_ref(), false, true);
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    if let Some(protocol) = request
        .lines()
        .find_map(|line| line.strip_prefix("Sec-WebSocket-Protocol: "))
    {
        writeln!(response, "Sec-WebSocket-Protocol: {protocol}\r")
            .expect("String formatting is infallible");
    }
    response.push_str("\r\n");
    let mut response = response.into_bytes();
    if !payload.is_empty() {
        response.extend(frame(WsRole::Server, 2, payload));
    }
    response
}

fn release_upgrade_response(state: &Arc<Mutex<Script>>, payload: &[u8]) {
    let response = upgrade_response(state, payload);
    state
        .lock()
        .unwrap()
        .input
        .push_back(Input::Bytes(response));
    release_input(state);
}

#[tokio::test]
async fn lazy_logical_read_timeout_resumes_partially_written_http_request() {
    let (io, state) = scripted(vec![Input::Barrier]);
    state.lock().unwrap().write_allowance = Some(5);
    let mut client = WsClientIo::new(
        io,
        options(),
        Instant::now() + Duration::from_secs(2),
        CancellationToken::new(),
    );
    let mut bytes = [0; 7];
    {
        let mut read = std::pin::pin!(client.read(&mut bytes));
        assert_pending(read.as_mut()).await;
    }
    assert_eq!(state.lock().unwrap().output.len(), 5);
    let handle = client.deadline_handle();
    handle.set_read_deadline(Some(Instant::now()));
    assert_eq!(
        client.read(&mut bytes).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(!state.lock().unwrap().dropped);
    handle.set_read_deadline(None);
    allow_writes(&state, None);
    {
        let mut read = std::pin::pin!(client.read(&mut bytes));
        assert_pending(read.as_mut()).await;
    }
    release_upgrade_response(&state, b"resumed");
    client.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"resumed");
    assert_eq!(
        String::from_utf8_lossy(&state.lock().unwrap().output)
            .matches("GET /")
            .count(),
        1
    );
}

#[tokio::test]
async fn lazy_logical_flush_timeout_preserves_accepted_early_data_and_http_response_state() {
    let (io, state) = scripted(vec![Input::Barrier]);
    let mut configured = options();
    configured.max_early_data = 16;
    let mut client = WsClientIo::new(
        io,
        configured,
        Instant::now() + Duration::from_secs(2),
        CancellationToken::new(),
    );
    assert_eq!(client.write(b"early").await.unwrap(), 5);
    {
        let mut flush = std::pin::pin!(client.flush());
        assert_pending(flush.as_mut()).await;
    }
    let response = upgrade_response(&state, b"");
    {
        let mut script = state.lock().unwrap();
        script
            .input
            .push_back(Input::Bytes(response[..20].to_vec()));
        script.input.push_back(Input::Barrier);
        script
            .input
            .push_back(Input::Bytes(response[20..].to_vec()));
    }
    release_input(&state);
    {
        let mut flush = std::pin::pin!(client.flush());
        assert_pending(flush.as_mut()).await;
    }
    let handle = client.deadline_handle();
    handle.set_write_deadline(Some(Instant::now()));
    assert_eq!(
        client.flush().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(!state.lock().unwrap().dropped);
    handle.set_write_deadline(None);
    release_input(&state);
    client.flush().await.unwrap();
    let written = String::from_utf8(state.lock().unwrap().output.clone()).unwrap();
    assert_eq!(written.matches("GET /").count(), 1);
    assert_eq!(
        written
            .matches("Sec-WebSocket-Protocol: ZWFybHk\r\n")
            .count(),
        1
    );
    assert!(written.ends_with("\r\n\r\n"));
}

#[tokio::test]
async fn expired_physical_read_budget_pauses_but_does_not_fail_an_accepted_write() {
    let (io, state) = scripted(vec![Input::Barrier]);
    let mut configured = options();
    configured.max_early_data = 16;
    let mut client = WsClientIo::new(
        io,
        configured,
        Instant::now() + Duration::from_secs(2),
        CancellationToken::new(),
    );
    assert_eq!(client.write(b"early").await.unwrap(), 5);
    let handle = client.deadline_handle();
    handle.set_read_deadline(Some(Instant::now()));
    {
        let mut flush = std::pin::pin!(client.flush());
        assert_pending(flush.as_mut()).await;
    }
    assert!(!state.lock().unwrap().dropped);
    assert_ne!(state.lock().unwrap().output, [] as [u8; 0]);
    handle.set_read_deadline(None);
    release_upgrade_response(&state, b"");
    client.flush().await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&state.lock().unwrap().output)
            .matches("GET /")
            .count(),
        1
    );
}

#[tokio::test]
async fn clearing_lazy_local_timeout_cannot_revoke_parent_or_absolute_budget() {
    for parent_cancel in [false, true] {
        let (io, state) = scripted(vec![]);
        state.lock().unwrap().write_allowance = Some(5);
        let token = CancellationToken::new();
        let budget = if parent_cancel {
            Duration::from_secs(5)
        } else {
            PENDING_WINDOW
        };
        let deadline = Instant::now() + budget;
        let mut client = WsClientIo::new(io, options(), deadline, token.clone());
        let mut byte = [0];
        {
            let mut read = std::pin::pin!(client.read(&mut byte));
            assert_pending(read.as_mut()).await;
        }
        let handle = client.deadline_handle();
        handle.set_read_deadline(Some(Instant::now()));
        assert_eq!(
            client.read(&mut byte).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        handle.set_read_deadline(None);
        if parent_cancel {
            token.cancel();
        } else {
            tokio::time::sleep_until(deadline.into()).await;
        }
        let error = client.read(&mut byte).await.unwrap_err();
        assert_eq!(
            error.kind(),
            if parent_cancel {
                io::ErrorKind::ConnectionAborted
            } else {
                io::ErrorKind::TimedOut
            }
        );
        if parent_cancel {
            assert!(error.get_ref().unwrap().is::<WsCancelled>());
        } else {
            assert!(error.to_string().contains("absolute Upgrade"));
        }
        assert!(state.lock().unwrap().dropped);
        assert_eq!(state.lock().unwrap().output.len(), 5);
    }
}

#[tokio::test]
async fn direct_options_reject_oversized_handshake_inputs_before_io() {
    let mut cases = Vec::new();
    let mut long_path = options();
    long_path.path = format!("/{}", "a".repeat(8192));
    cases.push(long_path);
    let mut long_host = options();
    long_host.host = "a".repeat(1025);
    cases.push(long_host);
    let mut long_header = options();
    long_header.headers = vec![("X".into(), "a".repeat(16 * 1024))];
    cases.push(long_header);
    for configured in cases {
        let (io, state) = scripted(vec![]);
        let mut client = WsClientIo::new(
            io,
            configured,
            Instant::now() + Duration::from_secs(1),
            CancellationToken::new(),
        );
        assert_eq!(
            client.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(state.lock().unwrap().output, [] as [u8; 0]);
        assert!(state.lock().unwrap().dropped);
    }
    let mut maximum_headers = options();
    maximum_headers.headers = (0..64).map(|i| (format!("X-{i}"), "x".into())).collect();
    assert!(maximum_headers.validate(WsRole::Client).is_ok());
}

#[tokio::test]
async fn server_host_authority_checks_dns_and_ipv6_explicit_ports() {
    for (expected, actual, accepted) in [
        ("EXAMPLE.test:8080", "example.TEST:8080", true),
        ("[::1]:8080", "[0:0:0:0:0:0:0:1]:8080", true),
        ("example.test", "EXAMPLE.test:1234", true),
        ("example.test:8080", "example.test:8081", false),
        ("[::1]:8080", "[::1]:8081", false),
        ("example.test:8080", "example.test", false),
    ] {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {actual}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        let (io, state) = scripted(vec![Input::Bytes(request.into_bytes())]);
        let mut configured = options();
        configured.host = expected.into();
        let result = server_upgrade(
            io,
            configured,
            Instant::now() + Duration::from_secs(1),
            CancellationToken::new(),
        )
        .await;
        assert_eq!(
            result.is_ok(),
            accepted,
            "expected {expected}, actual {actual}"
        );
        if !accepted {
            assert_eq!(state.lock().unwrap().output, [] as [u8; 0]);
        }
    }
}

#[tokio::test]
async fn draining_shutdown_business_stash_wakes_stably_pending_shutdown_owner() {
    let mut incoming = frame(WsRole::Server, 2, b"tail");
    incoming.extend(frame(WsRole::Server, 8, &1000_u16.to_be_bytes()));
    let (io, state) = scripted(vec![Input::Bytes(incoming)]);
    let mut ws = stream(io, WsRole::Client);
    let reader = Arc::new(CountWake::default());
    let writer = Arc::new(CountWake::default());
    let reader_waker = Waker::from(reader);
    let writer_waker = Waker::from(writer.clone());
    let mut reader_context = Context::from_waker(&reader_waker);
    let mut writer_context = Context::from_waker(&writer_waker);
    assert!(
        Pin::new(&mut ws)
            .poll_shutdown(&mut writer_context)
            .is_pending()
    );
    assert_eq!(ws.application.len(), 4);
    // Consume every wake produced by initial Close/data progress. This poll is
    // now stable Pending, with ACK already buffered and no future socket event.
    assert!(
        Pin::new(&mut ws)
            .poll_shutdown(&mut writer_context)
            .is_pending()
    );
    writer.0.store(0, Ordering::Relaxed);
    let mut bytes = [0; 4];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(
        Pin::new(&mut ws)
            .poll_read(&mut reader_context, &mut output)
            .is_ready()
    );
    assert_eq!(output.filled(), b"tail");
    assert!(writer.0.load(Ordering::Relaxed) > 0);
    // The reader stops after those exact bytes; only the notified writer runs.
    assert!(matches!(
        Pin::new(&mut ws).poll_shutdown(&mut writer_context),
        Poll::Ready(Ok(()))
    ));
    assert!(state.lock().unwrap().dropped);
}

/// A distinct, real Tokio duplex application IO. Its one-byte capacity makes
/// `AppWrite` Pending deterministic while the opposite `AppRead` remains pending.
struct ObservedApplication {
    io: tokio::io::DuplexStream,
    read_pending: Arc<AtomicBool>,
    write_pending: Arc<AtomicBool>,
}

impl AsyncRead for ObservedApplication {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_read(cx, output);
        if result.is_pending() {
            this.read_pending.store(true, Ordering::Relaxed);
        }
        result
    }
}
impl AsyncWrite for ObservedApplication {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.io).poll_write(cx, input);
        if result.is_pending() {
            this.write_pending.store(true, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

type TestSession = Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>;

fn maintenance_session<T: WsMaintenanceIo + Send + 'static>(
    ws: SharedWsIo<T>,
    maintenance: WsMaintenance<T>,
    application: ObservedApplication,
) -> TestSession {
    let (mut application_read, mut application_write) = tokio::io::split(application);
    let mut download_ws = ws.clone();
    let mut upload_ws = ws;
    Box::pin(async move {
        let download = async move {
            let mut total = 0;
            let mut bytes = [0; 8];
            loop {
                let count = download_ws.read(&mut bytes).await?;
                if count == 0 {
                    return Ok(total);
                }
                application_write.write_all(&bytes[..count]).await?;
                total += count;
            }
        };
        let upload = async move {
            let mut bytes = [0; 8];
            loop {
                let count = application_read.read(&mut bytes).await?;
                if count == 0 {
                    return Ok(0);
                }
                upload_ws.write_all(&bytes[..count]).await?;
            }
        };
        tokio::select! {
            result = download => result,
            result = upload => result,
            () = maintenance => unreachable!("maintenance never wins the session select"),
        }
    })
}

fn application_barrier() -> (
    ObservedApplication,
    tokio::io::DuplexStream,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    let (io, peer) = duplex(1);
    let read_pending = Arc::new(AtomicBool::new(false));
    let write_pending = Arc::new(AtomicBool::new(false));
    (
        ObservedApplication {
            io,
            read_pending: read_pending.clone(),
            write_pending: write_pending.clone(),
        },
        peer,
        read_pending,
        write_pending,
    )
}

async fn drive_session_until(session: &mut TestSession, ready: impl Fn() -> bool) {
    tokio::time::timeout(
        Duration::from_secs(1),
        poll_fn(|cx| {
            assert!(session.as_mut().poll(cx).is_pending());
            if ready() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("session maintenance did not make bounded progress");
}

fn enqueue_input(state: &Arc<Mutex<Script>>, input: Input) {
    let waker = {
        let mut state = state.lock().unwrap();
        state.input.push_back(input);
        state.reader.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

#[tokio::test]
async fn session_maintenance_progresses_two_heartbeats_pong_and_close_behind_real_app_write() {
    for role in [WsRole::Client, WsRole::Server] {
        let peer_role = if role == WsRole::Client {
            WsRole::Server
        } else {
            WsRole::Client
        };
        let (io, state) = scripted(vec![
            Input::Bytes(frame(peer_role, 2, b"first")),
            Input::Barrier,
        ]);
        let mut configured = options();
        configured.heartbeat = Some(Duration::from_millis(10));
        let owner = WsStream::from_upgraded(
            io,
            role,
            configured,
            Vec::new(),
            Vec::new(),
            CancellationToken::new(),
        )
        .unwrap();
        let (shared, maintenance) = shared_with_maintenance(owner);
        let weak = Arc::downgrade(&shared.inner);
        let (application, mut peer, read_pending, write_pending) = application_barrier();
        let mut session = maintenance_session(shared, maintenance, application);
        drive_session_until(&mut session, || {
            read_pending.load(Ordering::Relaxed) && write_pending.load(Ordering::Relaxed)
        })
        .await;
        // Both relay directions are now stable at application IO, not WS IO.
        drive_session_until(&mut session, || {
            decode_frames(&state.lock().unwrap().output)
                .iter()
                .filter(|(opcode, _)| *opcode == 9)
                .count()
                >= 2
        })
        .await;
        let mut extra = frame(peer_role, 9, b"probe");
        extra.extend(frame(peer_role, 2, b"tail"));
        state.lock().unwrap().input.push_back(Input::Bytes(extra));
        release_input(&state);
        drive_session_until(&mut session, || {
            decode_frames(&state.lock().unwrap().output)
                .iter()
                .any(|(opcode, bytes)| *opcode == 10 && bytes == b"probe")
        })
        .await;
        assert!(write_pending.load(Ordering::Relaxed));
        enqueue_input(
            &state,
            Input::Bytes(frame(peer_role, 8, &1000_u16.to_be_bytes())),
        );
        drive_session_until(&mut session, || state.lock().unwrap().dropped).await;
        assert!(
            decode_frames(&state.lock().unwrap().output)
                .iter()
                .any(|(opcode, _)| *opcode == 8)
        );
        // The Close did not win select or discard the still-pending "first".
        let drain = async move {
            let mut bytes = [0; 9];
            peer.read_exact(&mut bytes).await.unwrap();
            (peer, bytes)
        };
        let (result, (_peer, bytes)) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(session, drain)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap(), 9);
        assert_eq!(&bytes, b"firsttail");
        assert!(weak.upgrade().is_none());
    }
}

#[tokio::test]
async fn maintained_terminal_waits_for_real_pending_app_write_and_valid_data_to_drain() {
    let (io, state) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 2, b"first")),
        Input::Barrier,
    ]);
    let owner = stream(io, WsRole::Client);
    let (shared, maintenance) = shared_with_maintenance(owner);
    let weak = Arc::downgrade(&shared.inner);
    let (application, mut peer, read_pending, write_pending) = application_barrier();
    let mut session = maintenance_session(shared, maintenance, application);
    drive_session_until(&mut session, || {
        read_pending.load(Ordering::Relaxed) && write_pending.load(Ordering::Relaxed)
    })
    .await;
    state.lock().unwrap().input.push_back(Input::DataError(
        frame(WsRole::Server, 2, b"tail"),
        io::ErrorKind::ConnectionReset,
    ));
    release_input(&state);
    drive_session_until(&mut session, || state.lock().unwrap().dropped).await;
    let drain = async move {
        let mut bytes = [0; 9];
        peer.read_exact(&mut bytes).await.unwrap();
        (peer, bytes)
    };
    let (result, (_peer, bytes)) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(session, drain)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(&bytes, b"firsttail");
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn maintenance_buffer_bound_preserves_wire_order_while_outbound_heartbeats_continue() {
    let (io, state) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 2, b"first")),
        Input::Barrier,
    ]);
    let mut configured = options();
    configured.heartbeat = Some(Duration::from_millis(10));
    let owner = WsStream::from_upgraded(
        io,
        WsRole::Client,
        configured,
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap();
    let (shared, maintenance) = shared_with_maintenance(owner);
    let weak = Arc::downgrade(&shared.inner);
    let (application, peer, read_pending, write_pending) = application_barrier();
    let mut session = maintenance_session(shared, maintenance, application);
    drive_session_until(&mut session, || {
        read_pending.load(Ordering::Relaxed) && write_pending.load(Ordering::Relaxed)
    })
    .await;
    let mut large = frame(
        WsRole::Server,
        2,
        &vec![b'X'; WS_APPLICATION_BUFFER_BYTES + 1],
    );
    large.extend(frame(WsRole::Server, 9, b"behind-data"));
    state.lock().unwrap().input.push_back(Input::Bytes(large));
    release_input(&state);
    drive_session_until(&mut session, || {
        weak.upgrade().is_some_and(|owner| {
            owner.lock().unwrap().application.len() == WS_APPLICATION_BUFFER_BYTES
        })
    })
    .await;
    drive_session_until(&mut session, || {
        decode_frames(&state.lock().unwrap().output)
            .iter()
            .filter(|(opcode, _)| *opcode == 9)
            .count()
            >= 2
    })
    .await;
    assert!(
        !decode_frames(&state.lock().unwrap().output)
            .iter()
            .any(|(opcode, _)| *opcode == 10)
    );
    drop(session);
    drop(peer);
    assert!(weak.upgrade().is_none());
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn maintenance_preserves_first_typed_error_and_independent_deadline_pause() {
    let (io, state) = scripted(vec![Input::Bytes(frame(WsRole::Server, 9, b"P"))]);
    let owner = stream(io, WsRole::Client);
    let (mut shared, mut maintenance) = shared_with_maintenance(owner);
    let handle = shared.deadline_handle();
    handle.set_read_deadline(Some(Instant::now()));
    {
        let mut waiting = std::pin::pin!(&mut maintenance);
        assert_pending(waiting.as_mut()).await;
    }
    assert_eq!(state.lock().unwrap().output, [] as [u8; 0]);
    handle.set_read_deadline(None);
    handle.set_write_deadline(Some(Instant::now()));
    {
        let mut waiting = std::pin::pin!(&mut maintenance);
        assert_pending(waiting.as_mut()).await;
    }
    assert_eq!(state.lock().unwrap().output, [] as [u8; 0]);
    handle.set_write_deadline(None);
    {
        let mut waiting = std::pin::pin!(&mut maintenance);
        assert_pending(waiting.as_mut()).await;
    }
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![(10, b"P".to_vec())]
    );
    {
        let mut script = state.lock().unwrap();
        script.fail_after = Some(script.output.len() + 1);
        script.write_error = Some(io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::General("maintained typed TLS failure".into()),
        ));
    }
    shared.write_all(b"owned").await.unwrap();
    {
        let mut waiting = std::pin::pin!(&mut maintenance);
        assert_pending(waiting.as_mut()).await;
    }
    let mut byte = [0];
    let error = shared.read(&mut byte).await.unwrap_err();
    assert!(error.get_ref().unwrap().is::<rustls::Error>());
    let weak = Arc::downgrade(&shared.inner);
    drop(shared);
    drop(maintenance);
    assert!(weak.upgrade().is_none());
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn lazy_maintenance_does_not_start_new_upgrade_and_phase_clones_release_owner() {
    let (io, state) = scripted(vec![Input::Barrier]);
    let mut configured = options();
    configured.max_early_data = 16;
    let owner = WsClientIo::new(
        io,
        configured,
        Instant::now() + Duration::from_secs(1),
        CancellationToken::new(),
    );
    let (mut shared, mut maintenance) = shared_with_maintenance(owner);
    let phase = maintenance.clone();
    let extra_phase = shared.maintenance();
    drop(extra_phase);
    drop(phase);
    let weak = Arc::downgrade(&shared.inner);
    tokio::select! { () = &mut maintenance => unreachable!(), () = tokio::time::sleep(Duration::from_millis(10)) => {} }
    assert_eq!(state.lock().unwrap().reads, 0);
    assert_eq!(state.lock().unwrap().writes, 0);
    assert_eq!(shared.write(b"early").await.unwrap(), 5);
    poll_fn(|cx| {
        assert!(Pin::new(&mut maintenance).poll(cx).is_pending());
        if state.lock().unwrap().output.ends_with(b"\r\n\r\n") {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    release_upgrade_response(&state, b"cached");
    poll_fn(|cx| {
        assert!(Pin::new(&mut maintenance).poll(cx).is_pending());
        if state.lock().unwrap().input.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    let mut cached = [0; 6];
    shared.read_exact(&mut cached).await.unwrap();
    assert_eq!(&cached, b"cached");
    assert_eq!(
        String::from_utf8_lossy(&state.lock().unwrap().output)
            .matches("GET /")
            .count(),
        1
    );
    drop(shared);
    assert!(weak.upgrade().is_some());
    drop(maintenance);
    assert!(weak.upgrade().is_none());
    assert!(state.lock().unwrap().dropped);
}

async fn drive_real_heartbeat_ticks(
    session: &mut TestSession,
    owner: &std::sync::Weak<Mutex<WsStream<ScriptIo>>>,
    ticks: usize,
) {
    let mut previous = owner.upgrade().unwrap().lock().unwrap().heartbeat_next;
    let mut observed = 0;
    tokio::time::timeout(
        Duration::from_secs(3),
        poll_fn(|cx| {
            assert!(session.as_mut().poll(cx).is_pending());
            let next = owner.upgrade().unwrap().lock().unwrap().heartbeat_next;
            if next != previous {
                observed += 1;
                previous = next;
            }
            if observed >= ticks {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("real heartbeat timer did not advance the expected cycles");
}

#[tokio::test]
async fn maintained_self_ping_coalesces_across_twelve_expired_write_budget_ticks_and_recovers() {
    for pong_timeout in [None, Some(Duration::from_millis(20))] {
        let (io, state) = scripted(vec![
            Input::Bytes(frame(WsRole::Server, 2, b"first")),
            Input::Barrier,
        ]);
        let mut configured = options();
        configured.heartbeat = Some(Duration::from_millis(1));
        configured.heartbeat_timeout = pong_timeout;
        let owner = WsStream::from_upgraded(
            io,
            WsRole::Client,
            configured,
            Vec::new(),
            Vec::new(),
            CancellationToken::new(),
        )
        .unwrap();
        let (shared, maintenance) = shared_with_maintenance(owner);
        let weak = Arc::downgrade(&shared.inner);
        let deadlines = shared.deadline_handle();
        deadlines.set_write_deadline(Some(Instant::now()));
        let (application, peer, read_pending, write_pending) = application_barrier();
        let mut session = maintenance_session(shared, maintenance, application);
        drive_session_until(&mut session, || {
            read_pending.load(Ordering::Relaxed) && write_pending.load(Ordering::Relaxed)
        })
        .await;
        drive_real_heartbeat_ticks(&mut session, &weak, 12).await;
        {
            let owner = weak.upgrade().unwrap();
            let owner = owner.lock().unwrap();
            assert!(owner.fatal.is_none());
            assert!(owner.controls.len() <= 1);
            assert!(owner.pong_deadline.is_none());
            assert!(!owner.heartbeat_flags.awaiting_pong);
        }
        assert_eq!(state.lock().unwrap().output, [] as [u8; 0]);
        assert!(!state.lock().unwrap().dropped);
        state
            .lock()
            .unwrap()
            .input
            .push_back(Input::Bytes(frame(WsRole::Server, 10, b"")));
        release_input(&state);
        deadlines.set_write_deadline(None);
        drive_session_until(&mut session, || {
            decode_frames(&state.lock().unwrap().output)
                .iter()
                .any(|(opcode, _)| *opcode == 9)
        })
        .await;
        assert!(!state.lock().unwrap().dropped);
        drop(session);
        drop(peer);
        assert!(weak.upgrade().is_none());
        assert!(state.lock().unwrap().dropped);
    }
}

#[tokio::test]
async fn optional_pong_timeout_starts_after_ping_flush_and_keeps_pending_business_data() {
    let (io, state) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 2, b"first")),
        Input::Barrier,
    ]);
    state.lock().unwrap().flush_blocked = true;
    let mut configured = options();
    configured.heartbeat = Some(Duration::from_millis(1));
    configured.heartbeat_timeout = Some(Duration::from_millis(5));
    let owner = WsStream::from_upgraded(
        io,
        WsRole::Client,
        configured,
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap();
    let (shared, maintenance) = shared_with_maintenance(owner);
    let weak = Arc::downgrade(&shared.inner);
    let (application, mut peer, read_pending, write_pending) = application_barrier();
    let mut session = maintenance_session(shared, maintenance, application);
    drive_session_until(&mut session, || {
        read_pending.load(Ordering::Relaxed) && write_pending.load(Ordering::Relaxed)
    })
    .await;
    drive_real_heartbeat_ticks(&mut session, &weak, 12).await;
    {
        let owner = weak.upgrade().unwrap();
        let owner = owner.lock().unwrap();
        assert!(owner.fatal.is_none());
        assert!(owner.heartbeat_flags.ping_needs_flush);
        assert!(owner.pong_deadline.is_none());
    }
    assert_eq!(
        decode_frames(&state.lock().unwrap().output)
            .iter()
            .filter(|(opcode, _)| *opcode == 9)
            .count(),
        1
    );
    let waker = {
        let mut state = state.lock().unwrap();
        state.flush_blocked = false;
        state.writer.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
    drive_session_until(&mut session, || state.lock().unwrap().dropped).await;
    {
        let owner = weak.upgrade().unwrap();
        let owner = owner.lock().unwrap();
        assert!(
            owner
                .fatal
                .as_ref()
                .unwrap()
                .message
                .contains("Pong deadline")
        );
    }
    let drain = async move {
        let mut bytes = [0; 5];
        peer.read_exact(&mut bytes).await.unwrap();
        (peer, bytes)
    };
    let (result, (_peer, bytes)) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(session, drain)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(&bytes, b"first");
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn full_business_cache_still_parses_control_at_the_next_frame_boundary() {
    let (io, state) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 2, b"first")),
        Input::Barrier,
    ]);
    let (shared, maintenance) = shared_with_maintenance(stream(io, WsRole::Client));
    let weak = Arc::downgrade(&shared.inner);
    let (application, peer, read_pending, write_pending) = application_barrier();
    let mut session = maintenance_session(shared, maintenance, application);
    drive_session_until(&mut session, || {
        read_pending.load(Ordering::Relaxed) && write_pending.load(Ordering::Relaxed)
    })
    .await;
    let mut incoming = frame(WsRole::Server, 2, &vec![b'X'; WS_APPLICATION_BUFFER_BYTES]);
    incoming.extend(frame(WsRole::Server, 9, b"at-boundary"));
    state
        .lock()
        .unwrap()
        .input
        .push_back(Input::Bytes(incoming));
    release_input(&state);
    drive_session_until(&mut session, || {
        decode_frames(&state.lock().unwrap().output)
            .iter()
            .any(|(opcode, payload)| *opcode == 10 && payload == b"at-boundary")
    })
    .await;
    assert_eq!(
        weak.upgrade().unwrap().lock().unwrap().application.len(),
        WS_APPLICATION_BUFFER_BYTES
    );
    drop(session);
    drop(peer);
    assert!(weak.upgrade().is_none());
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn protocol_close_precedes_carrier_retirement_and_keeps_buffered_tail() {
    for role in [WsRole::Client, WsRole::Server] {
        let peer = match role {
            WsRole::Client => WsRole::Server,
            WsRole::Server => WsRole::Client,
        };
        let mut incoming = frame(peer, 2, b"tail");
        incoming.extend(frame(peer, 8, &1000_u16.to_be_bytes()));
        let (io, state) = scripted(vec![Input::Bytes(incoming), Input::Barrier]);
        state.lock().unwrap().eof_after_shutdown = false;
        let mut ws = stream(io, role);
        // The session-maintenance owner can receive Close while the application
        // has not yet consumed its preceding data. Retirement keeps that data.
        for _ in 0..2 {
            poll_fn(|cx| {
                ws.maintain(cx);
                Poll::Ready(())
            })
            .await;
        }
        assert!(ws.close_flags.received && ws.close_flags.sent && !ws.write_flags.needs_flush);
        assert!(ws.write_flags.transport_write_shutdown);
        assert!(ws.write_flags.shutdown_done);
        assert!(
            !ws.read_flags.io_eof,
            "a WS endpoint does not observe carrier EOF"
        );
        assert_eq!(ws.application.len(), 4);
        let original = ws.close_deadline.unwrap();
        assert!(ws.closure.protocol_closed_at.is_some());
        assert!(ws.closure.retired_at.is_none());
        assert_eq!(state.lock().unwrap().shutdowns, 1);
        assert!(matches!(
            state.lock().unwrap().input.front(),
            Some(Input::Barrier)
        ));
        assert!(!state.lock().unwrap().dropped);
        for _ in 0..3 {
            ws.shutdown().await.unwrap();
            assert_eq!(ws.close_deadline, Some(original));
        }
        release_input(&state);
        enqueue_input(&state, Input::Eof);
        let retirement = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
        assert_eq!(
            retirement.snapshot.outcome,
            Some(WsRetirementOutcome::PeerEof)
        );
        assert!(retirement.error.is_none());
        assert!(ws.read_flags.io_eof);
        assert!(ws.close_deadline.is_none());
        let reads = state.lock().unwrap().reads;
        let mut bytes = [0; 4];
        ws.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"tail");
        assert_eq!(ws.read(&mut bytes).await.unwrap(), 0);
        assert!(ws.write(b"late").await.is_err());
        assert_eq!(state.lock().unwrap().shutdowns, 1);
        assert_eq!(state.lock().unwrap().reads, reads);
        assert!(state.lock().unwrap().dropped);
        assert_eq!(
            decode_frames(&state.lock().unwrap().output),
            vec![(8, 1000_u16.to_be_bytes().to_vec())]
        );
    }
}

#[tokio::test]
async fn carrier_shutdown_pending_uses_the_original_bounded_close_deadline() {
    let (io, state) = scripted(vec![Input::Bytes(frame(
        WsRole::Server,
        8,
        &1000_u16.to_be_bytes(),
    ))]);
    {
        let mut state = state.lock().unwrap();
        state.eof_after_shutdown = false;
        state.shutdown_blocked = true;
        state.write_allowance = Some(0);
    }
    let mut ws = stream(io, WsRole::Client);
    // Capture the genuine budget while the first WS frame is still blocked.
    // A 10ms end-to-end clock could expire before the carrier phase under
    // parallel TLS scheduling and only prove the earlier handshake timeout.
    {
        let mut close = std::pin::pin!(ws.shutdown());
        assert_pending(close.as_mut()).await;
    }
    let original = ws.close_deadline.expect("Close starts one absolute budget");
    assert!(!ws.write_flags.transport_write_shutdown);
    assert_eq!(state.lock().unwrap().shutdowns, 0);
    allow_writes(&state, None);
    for _ in 0..3 {
        // Repeated polls of one future, then cancellation and a fresh future,
        // must keep the first deadline while the local carrier shutdown waits.
        {
            let mut close = std::pin::pin!(ws.shutdown());
            assert_pending(close.as_mut()).await;
            assert_pending(close.as_mut()).await;
        }
        assert!(ws.close_flags.received && ws.close_flags.sent && !ws.write_flags.needs_flush);
        assert!(!ws.write_flags.transport_write_shutdown);
        assert!(!ws.read_flags.io_eof);
        assert_eq!(ws.close_deadline, Some(original));
        assert!(state.lock().unwrap().shutdowns > 0);
        assert!(!state.lock().unwrap().dropped);
    }
    // Inject expiration of the connection-owned absolute budget only after
    // that barrier. Re-entering shutdown must neither refresh it nor retry IO.
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .expect("the test clock has at least one millisecond of history");
    let shutdown_polls = state.lock().unwrap().shutdowns;
    ws.close_deadline = Some(expired);
    let error = poll_fn(|cx| match Pin::new(&mut ws).poll_shutdown(cx) {
        Poll::Ready(result) => Poll::Ready(result),
        Poll::Pending => panic!("carrier retirement refreshed an expired absolute Close budget"),
    })
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(ws.close_deadline, Some(expired));
    assert_eq!(state.lock().unwrap().shutdowns, shutdown_polls);
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn carrier_shutdown_resumes_after_wait_cancellation_without_replaying_close() {
    let (io, state) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 8, &1000_u16.to_be_bytes())),
        Input::Barrier,
    ]);
    {
        let mut state = state.lock().unwrap();
        state.eof_after_shutdown = false;
        state.shutdown_blocked = true;
    }
    let mut ws = stream(io, WsRole::Client);
    let original = {
        let mut close = Box::pin(ws.shutdown());
        assert_pending(close.as_mut()).await;
        drop(close);
        ws.close_deadline.unwrap()
    };
    {
        let mut close = std::pin::pin!(ws.shutdown());
        assert_pending(close.as_mut()).await;
    }
    assert_eq!(ws.close_deadline, Some(original));
    assert!(!ws.write_flags.transport_write_shutdown && !ws.write_flags.shutdown_done);
    assert!(!state.lock().unwrap().dropped);
    let waiter = {
        let mut state = state.lock().unwrap();
        state.shutdown_blocked = false;
        state.shutdown_waiter.take().unwrap()
    };
    waiter.wake();
    ws.shutdown().await.unwrap();
    assert!(ws.write_flags.transport_write_shutdown && ws.write_flags.shutdown_done);
    assert!(!ws.read_flags.io_eof);
    assert!(!state.lock().unwrap().dropped);
    let shutdown_polls = state.lock().unwrap().shutdowns;
    ws.shutdown().await.unwrap();
    assert_eq!(state.lock().unwrap().shutdowns, shutdown_polls);
    release_input(&state);
    enqueue_input(&state, Input::Eof);
    let retirement = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
    assert_eq!(
        retirement.snapshot.outcome,
        Some(WsRetirementOutcome::PeerEof)
    );
    assert!(state.lock().unwrap().dropped);
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![(8, 1000_u16.to_be_bytes().to_vec())]
    );
}

#[tokio::test]
async fn saved_data_and_carrier_error_cannot_be_relabelled_as_successful_close() {
    for error in [
        io::Error::from_raw_os_error(10054),
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            rustls::Error::General("scripted typed TLS truncation".into()),
        ),
    ] {
        let kind = error.kind();
        let raw_code = error.raw_os_error();
        let typed_tls = error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>);
        let mut incoming = frame(WsRole::Server, 2, b"tail");
        incoming.extend(frame(WsRole::Server, 8, &1000_u16.to_be_bytes()));
        let (io, state) = scripted(vec![Input::TypedDataError(incoming, error)]);
        let mut ws = stream(io, WsRole::Client);
        let mut pair = [0; 2];
        for expected in [b"ta", b"il"] {
            ws.read_exact(&mut pair).await.unwrap();
            assert_eq!(&pair, expected);
        }
        assert!(ws.read_io_terminal.is_some());
        assert!(
            !ws.close_flags.received,
            "the saved error predates the WS endpoint"
        );
        let error = ws.shutdown().await.unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(error.raw_os_error(), raw_code);
        assert_eq!(
            error
                .get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>),
            typed_tls
        );
        assert!(!ws.write_flags.shutdown_done);
        assert_eq!(state.lock().unwrap().shutdowns, 0);
        assert!(state.lock().unwrap().dropped);
        ws.deadline_handle().set_read_deadline(None);
        assert_eq!(ws.read(&mut pair).await.unwrap_err().kind(), kind);
    }
}

#[tokio::test]
async fn saved_typed_read_error_precedes_secondary_close_write_or_flush_failure() {
    for maintenance in [false, true] {
        for flush_failure in [false, true] {
            let mut incoming = frame(WsRole::Server, 2, b"tail");
            incoming.extend(frame(WsRole::Server, 8, &1000_u16.to_be_bytes()));
            let (io, state) = scripted(vec![Input::TypedDataError(
                incoming,
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    rustls::Error::General("primary data-plus-error TLS source".into()),
                ),
            )]);
            let mut ws = stream(io, WsRole::Client);
            let mut pair = [0; 2];
            ws.read_exact(&mut pair).await.unwrap();
            assert_eq!(&pair, b"ta");
            assert!(ws.read_io_terminal.is_some());
            assert!(!ws.close_flags.requested);
            // The first physical read already observed the TLS error. Only
            // now enable a separate failure in the owner's Close output.
            {
                let mut state = state.lock().unwrap();
                if flush_failure {
                    state.flush_error = Some(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "secondary Close flush failure",
                    ));
                } else {
                    state.fail_after = Some(0);
                    state.write_error = Some(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "secondary Close write failure",
                    ));
                }
            }
            let shutdown_error = if maintenance {
                // Maintenance consumes the remaining valid payload into its
                // application stash, then encounters peer Close and writes.
                for _ in 0..2 {
                    poll_fn(|cx| {
                        ws.maintain(cx);
                        Poll::Ready(())
                    })
                    .await;
                }
                None
            } else {
                Some(ws.shutdown().await.unwrap_err())
            };
            // Neither failure may discard the valid tail or make a read report
            // its terminal before all previously received payload is delivered.
            ws.read_exact(&mut pair).await.unwrap();
            assert_eq!(&pair, b"il");
            let error = match shutdown_error {
                Some(error) => error,
                None => ws.read(&mut pair).await.unwrap_err(),
            };
            let source = error
                .get_ref()
                .and_then(|source| source.downcast_ref::<rustls::Error>())
                .unwrap_or_else(|| {
                    panic!(
                        "secondary output replaced original TLS error: maintenance={maintenance}, flush={flush_failure}, error={error:?}"
                    )
                });
            assert!(matches!(
                source,
                rustls::Error::General(message) if message == "primary data-plus-error TLS source"
            ));
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            let closure = ws.closure_snapshot();
            let earliest = closure.first_failure.as_ref().unwrap();
            assert_eq!(earliest.operation, WsFailureOperation::Read);
            assert_eq!(earliest.error.source, WsRetirementErrorSource::Tls);
            assert_eq!(earliest.error.message, error.to_string());
            assert_eq!(
                ws.read(&mut pair).await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert!(!ws.write_flags.shutdown_done);
            assert_eq!(state.lock().unwrap().shutdowns, 0);
            assert!(state.lock().unwrap().dropped);
        }
    }
}

#[tokio::test]
async fn local_carrier_shutdown_error_keeps_its_original_typed_source_after_ws_close() {
    let (io, state) = scripted(vec![Input::Bytes(frame(
        WsRole::Server,
        8,
        &1000_u16.to_be_bytes(),
    ))]);
    state.lock().unwrap().shutdown_error = Some(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        rustls::Error::General("scripted local TLS shutdown failure".into()),
    ));
    let mut ws = stream(io, WsRole::Client);
    let error = ws.shutdown().await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(error.get_ref().unwrap().is::<rustls::Error>());
    assert!(ws.close_flags.received && ws.close_flags.sent && !ws.write_flags.needs_flush);
    assert!(!ws.write_flags.transport_write_shutdown && !ws.write_flags.shutdown_done);
    assert!(!ws.read_flags.io_eof);
    assert_eq!(state.lock().unwrap().reads, 1);
    assert_eq!(state.lock().unwrap().shutdowns, 1);
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "The real TLS close, observed carrier EOF and complete owner reclamation share one test scope"
)]
async fn strict_real_tls13_ws_close_flushes_local_carrier_before_releasing_tcp() {
    use crate::raw_tls_async::RawTlsAsyncStream;
    use weneed_stream_transport::reality_async::RustlsAsyncStream;
    use crate::vless_raw_state::RawSessionFacts;
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    let certificate = rcgen::generate_simple_self_signed(vec!["ws-retire.test".into()]).unwrap();
    let der = certificate.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut client_config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Keep real TLS 1.3 post-handshake tickets enabled. Both sides keep their
    // strict carrier and must flush local TLS shutdown at the WS endpoint;
    // this does not claim that either side observed peer close_notify / TCP EOF.
    let client_config = Arc::new(client_config);
    let server_config = Arc::new(server_config);
    for _ in 0..3 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_config = server_config.clone();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let connection = rustls::ServerConnection::new(server_config).unwrap();
            let mut tls = RustlsAsyncStream::new(socket, connection);
            tls.complete_server_handshake().await.unwrap();
            let mut configured = options();
            configured.host = "ws-retire.test".into();
            let ws = server_upgrade(
                tls,
                configured,
                Instant::now() + Duration::from_secs(2),
                CancellationToken::new(),
            )
            .await
            .unwrap();
            let (mut shared, mut maintenance) = shared_with_maintenance(ws);
            let weak = Arc::downgrade(&shared.inner);
            let business = async move {
                let mut upload = vec![0; 70_003];
                shared.read_exact(&mut upload).await?;
                assert!(upload.iter().all(|byte| *byte == 0x51));
                shared.write_all(&vec![0x72; 79_111]).await?;
                shared.flush().await?;
                shared.shutdown().await
            };
            let result = tokio::select! { result = business => result, () = &mut maintenance => unreachable!() };
            result.unwrap();
            let retirement = maintenance.join_retirement().await;
            assert_eq!(
                retirement.snapshot.outcome,
                Some(WsRetirementOutcome::PeerEof)
            );
            assert!(retirement.error.is_none());
            drop(maintenance);
            assert!(weak.upgrade().is_none());
        });
        let socket = tokio::net::TcpStream::connect(address).await.unwrap();
        let connection = rustls::ClientConnection::new(
            client_config.clone(),
            ServerName::try_from("ws-retire.test").unwrap(),
        )
        .unwrap();
        let mut tls = RawTlsAsyncStream::new(socket, connection, Arc::new(RawSessionFacts::new()));
        tls.complete_handshake().await.unwrap();
        let mut configured = options();
        configured.host = "ws-retire.test".into();
        let ws = client_upgrade(
            tls,
            configured,
            Instant::now() + Duration::from_secs(2),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        let (mut shared, mut maintenance) = shared_with_maintenance(ws);
        let weak = Arc::downgrade(&shared.inner);
        let business = async move {
            shared.write_all(&vec![0x51; 70_003]).await?;
            shared.flush().await?;
            let mut download = vec![0; 79_111];
            shared.read_exact(&mut download).await?;
            assert!(download.iter().all(|byte| *byte == 0x72));
            shared.shutdown().await
        };
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! { result = business => result, () = &mut maintenance => unreachable!() }
        })
        .await
        .unwrap();
        result.unwrap();
        let retirement = maintenance.join_retirement().await;
        assert_eq!(
            retirement.snapshot.outcome,
            Some(WsRetirementOutcome::PeerEof)
        );
        assert!(retirement.error.is_none());
        drop(maintenance);
        peer.await.unwrap();
        assert!(weak.upgrade().is_none());
    }
}

/// Counts the actual TCP owner's destruction below the real TLS adapter.
struct PhysicalWsTcp {
    socket: Option<tokio::net::TcpStream>,
    drops: Arc<AtomicUsize>,
}

impl Drop for PhysicalWsTcp {
    fn drop(&mut self) {
        drop(self.socket.take());
        self.drops.fetch_add(1, Ordering::AcqRel);
    }
}

impl AsyncRead for PhysicalWsTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().socket.as_mut().unwrap()).poll_read(cx, output)
    }
}

impl AsyncWrite for PhysicalWsTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.get_mut().socket.as_mut().unwrap()).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().socket.as_mut().unwrap()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().socket.as_mut().unwrap()).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct WsTlsShutdownBarrier {
    entered: AtomicBool,
    released: AtomicBool,
    waiter: Mutex<Option<Waker>>,
}

struct WsTlsShutdownGate<IO> {
    io: IO,
    barrier: Arc<WsTlsShutdownBarrier>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for WsTlsShutdownGate<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, output)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for WsTlsShutdownGate<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.barrier.entered.store(true, Ordering::Release);
        if !this.barrier.released.load(Ordering::Acquire) {
            *this.barrier.waiter.lock().unwrap() = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "One real TLS scenario keeps the WS ACK, local notify and physical owner barriers explicit"
)]
async fn real_tls_close_keeps_physical_owner_while_peer_notify_is_gated() {
    use crate::raw_tls_async::RawTlsAsyncStream;
    use weneed_stream_transport::reality_async::RustlsAsyncStream;
    use crate::vless_raw_state::RawSessionFacts;
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};

    let certificate =
        rcgen::generate_simple_self_signed(vec!["ws-close-gate.test".into()]).unwrap();
    let der = certificate.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut client_config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
    let a_drops = Arc::new(AtomicUsize::new(0));
    let b_drops = Arc::new(AtomicUsize::new(0));
    let mut a_tls = RawTlsAsyncStream::new(
        PhysicalWsTcp {
            socket: Some(client.unwrap()),
            drops: a_drops.clone(),
        },
        rustls::ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("ws-close-gate.test").unwrap(),
        )
        .unwrap(),
        Arc::new(RawSessionFacts::new()),
    );
    let mut b_tls = RustlsAsyncStream::new(
        PhysicalWsTcp {
            socket: Some(server.unwrap().0),
            drops: b_drops.clone(),
        },
        rustls::ServerConnection::new(Arc::new(server_config)).unwrap(),
    );
    tokio::try_join!(
        a_tls.complete_handshake(),
        b_tls.complete_server_handshake()
    )
    .unwrap();
    let barrier = Arc::new(WsTlsShutdownBarrier::default());
    let mut configured = options();
    configured.host = "ws-close-gate.test".into();
    let deadline = Instant::now() + Duration::from_secs(2);
    let (a, b) = tokio::try_join!(
        client_upgrade(
            a_tls,
            configured.clone(),
            deadline,
            CancellationToken::new()
        ),
        server_upgrade(
            WsTlsShutdownGate {
                io: b_tls,
                barrier: barrier.clone(),
            },
            configured,
            deadline,
            CancellationToken::new()
        )
    )
    .unwrap();
    let (mut a, mut a_maintenance) = shared_with_maintenance(a);
    let (mut b, mut b_maintenance) = shared_with_maintenance(b);
    let a_weak = Arc::downgrade(&a.inner);
    let b_weak = Arc::downgrade(&b.inner);
    a.write_all(b"uplink").await.unwrap();
    a.flush().await.unwrap();
    let mut upload = [0; 6];
    b.read_exact(&mut upload).await.unwrap();
    assert_eq!(&upload, b"uplink");
    b.write_all(b"downlink").await.unwrap();
    b.flush().await.unwrap();
    let mut download = [0; 8];
    a.read_exact(&mut download).await.unwrap();
    assert_eq!(&download, b"downlink");

    let mut a_closed = false;
    tokio::time::timeout(
        Duration::from_secs(5),
        poll_fn(|cx| {
            if !a_closed {
                match Pin::new(&mut a).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => a_closed = true,
                    Poll::Ready(Err(error)) => panic!("A WS Close failed: {error:?}"),
                    Poll::Pending => {}
                }
            }
            assert!(Pin::new(&mut b_maintenance).poll(cx).is_pending());
            if a_closed && barrier.entered.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .unwrap();
    {
        let a = a.inner.lock().unwrap();
        let b = b.inner.lock().unwrap();
        assert!(a.close_flags.received && a.close_flags.sent && !a.write_flags.needs_flush);
        assert!(a.write_flags.transport_write_shutdown);
        assert!(b.close_flags.received && b.close_flags.sent && !b.write_flags.needs_flush);
        assert!(!b.write_flags.transport_write_shutdown);
        assert!(!a.read_flags.io_eof && !b.read_flags.io_eof);
    }
    assert!(!barrier.released.load(Ordering::Acquire));
    assert_eq!(
        a_drops.load(Ordering::Acquire),
        0,
        "A dropped its physical TCP owner while B's real TLS notify was still gated"
    );
    assert_eq!(b_drops.load(Ordering::Acquire), 0);

    barrier.released.store(true, Ordering::Release);
    barrier.waiter.lock().unwrap().take().unwrap().wake();
    tokio::time::timeout(
        Duration::from_secs(5),
        poll_fn(|cx| {
            assert!(Pin::new(&mut a_maintenance).poll(cx).is_pending());
            assert!(Pin::new(&mut b_maintenance).poll(cx).is_pending());
            let a = a.inner.lock().unwrap();
            let b = b.inner.lock().unwrap();
            if a.io.is_none() && b.io.is_none() {
                assert!(a.read_flags.io_eof && b.read_flags.io_eof);
                assert!(a.fatal.is_none() && b.fatal.is_none());
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(a_drops.load(Ordering::Acquire), 1);
    assert_eq!(b_drops.load(Ordering::Acquire), 1);
    let a_retirement = a_maintenance.join_retirement().await;
    let b_retirement = b_maintenance.join_retirement().await;
    for retirement in [a_retirement, b_retirement] {
        assert_eq!(
            retirement.snapshot.outcome,
            Some(WsRetirementOutcome::PeerEof)
        );
        assert!(retirement.snapshot.peer_eof_at.is_some());
        assert!(retirement.error.is_none());
    }
    drop((a, b, a_maintenance, b_maintenance));
    assert!(a_weak.upgrade().is_none());
    assert!(b_weak.upgrade().is_none());
}

#[tokio::test]
async fn post_protocol_carrier_error_keeps_typed_source_without_changing_ws_eof() {
    for (error, source) in [
        (
            io::Error::from_raw_os_error(10054),
            WsRetirementErrorSource::Io,
        ),
        (
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                rustls::Error::General("post-protocol typed TLS error".into()),
            ),
            WsRetirementErrorSource::Tls,
        ),
        (
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                crate::raw_tls_async::RawTlsEof::MissingCloseNotify,
            ),
            WsRetirementErrorSource::MissingCloseNotify,
        ),
    ] {
        let kind = error.kind();
        let raw_code = error.raw_os_error();
        let (io, state) = scripted(vec![
            Input::Bytes(frame(WsRole::Server, 8, &1000_u16.to_be_bytes())),
            Input::Barrier,
        ]);
        state.lock().unwrap().eof_after_shutdown = false;
        let mut ws = stream(io, WsRole::Client);
        ws.shutdown().await.unwrap();
        assert!(ws.closure.protocol_closed_at.is_some());
        assert!(ws.closure.outcome.is_none());
        assert!(!state.lock().unwrap().dropped);
        release_input(&state);
        enqueue_input(&state, Input::TypedDataError(Vec::new(), error));
        let retirement = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
        let original = retirement.error.unwrap();
        assert_eq!(original.kind(), kind);
        assert_eq!(original.raw_os_error(), raw_code);
        if source == WsRetirementErrorSource::Tls {
            assert!(original.get_ref().unwrap().is::<rustls::Error>());
        }
        if source == WsRetirementErrorSource::MissingCloseNotify {
            assert!(
                original
                    .get_ref()
                    .unwrap()
                    .is::<crate::raw_tls_async::RawTlsEof>()
            );
        }
        let failure = retirement.snapshot.retirement_error.unwrap();
        assert_eq!(failure.source, source);
        assert_eq!(failure.kind, kind);
        assert_eq!(failure.raw_os_error, raw_code);
        assert_eq!(
            retirement.snapshot.outcome,
            Some(WsRetirementOutcome::IoError)
        );
        assert!(retirement.snapshot.peer_eof_at.is_none());
        let repeated = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
        assert!(repeated.error.is_none());
        assert_eq!(
            repeated.snapshot.retirement_error.as_ref().unwrap(),
            &failure
        );
        assert!(!ws.read_flags.io_eof);
        assert!(ws.fatal.is_none());
        assert_eq!(ws.read(&mut [0; 1]).await.unwrap(), 0);
        ws.shutdown().await.unwrap();
        assert!(state.lock().unwrap().dropped);
    }
}

#[tokio::test]
async fn carrier_retirement_deadline_and_parent_cancel_are_independent_forced_facts() {
    for cancelled in [false, true] {
        let (io, state) = scripted(vec![
            Input::Bytes(frame(WsRole::Server, 8, &1000_u16.to_be_bytes())),
            Input::Barrier,
        ]);
        state.lock().unwrap().eof_after_shutdown = false;
        let mut ws = stream(io, WsRole::Client);
        ws.shutdown().await.unwrap();
        let original = ws.close_deadline.unwrap();
        for _ in 0..3 {
            poll_fn(|cx| {
                assert!(ws.poll_join_retirement(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(ws.close_deadline, Some(original));
        }
        let expected = if cancelled {
            ws.cancellation.cancel();
            WsRetirementOutcome::Cancelled
        } else {
            ws.close_deadline = Some(
                Instant::now()
                    .checked_sub(Duration::from_millis(1))
                    .unwrap(),
            );
            WsRetirementOutcome::Deadline
        };
        let retirement = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
        assert_eq!(retirement.snapshot.outcome, Some(expected));
        assert!(retirement.snapshot.protocol_closed_at.is_some());
        assert!(retirement.snapshot.retired_at.is_some());
        assert!(retirement.snapshot.peer_eof_at.is_none());
        assert!(retirement.error.is_some());
        assert!(!ws.read_flags.io_eof && ws.fatal.is_none());
        assert_eq!(ws.read(&mut [0; 1]).await.unwrap(), 0);
        ws.shutdown().await.unwrap();
        assert!(state.lock().unwrap().dropped);
    }
}

#[tokio::test]
async fn scoped_close_budget_does_not_request_close_or_refresh_at_shutdown() {
    let (io, state) = scripted(vec![Input::Bytes(frame(
        WsRole::Server,
        8,
        &1000_u16.to_be_bytes(),
    ))]);
    state.lock().unwrap().shutdown_blocked = true;
    let (mut shared, mut maintenance) = shared_with_maintenance(stream(io, WsRole::Client));
    let budget = maintenance.close_budget();
    let original = budget.begin();
    assert_eq!(budget.begin(), original);
    assert!(!shared.inner.lock().unwrap().close_flags.requested);
    shared
        .write_all(b"owned before close intent")
        .await
        .unwrap();
    shared.flush().await.unwrap();
    assert_eq!(
        decode_frames(&state.lock().unwrap().output),
        vec![(2, b"owned before close intent".to_vec())]
    );
    {
        let mut close = std::pin::pin!(shared.shutdown());
        assert_pending(close.as_mut()).await;
    }
    assert_eq!(shared.inner.lock().unwrap().close_deadline, Some(original));
    state.lock().unwrap().shutdown_blocked = false;
    shared.shutdown().await.unwrap();
    let retirement = maintenance.join_retirement().await;
    assert_eq!(
        retirement.snapshot.outcome,
        Some(WsRetirementOutcome::PeerEof)
    );
    assert!(retirement.error.is_none());
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn post_close_plaintext_is_reported_as_retirement_fault_without_faking_eof() {
    let (io, state) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 8, &1000_u16.to_be_bytes())),
        Input::Barrier,
        Input::Bytes(b"unexpected".to_vec()),
    ]);
    state.lock().unwrap().eof_after_shutdown = false;
    let mut ws = stream(io, WsRole::Client);
    ws.shutdown().await.unwrap();
    release_input(&state);
    let retirement = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
    assert_eq!(
        retirement.snapshot.outcome,
        Some(WsRetirementOutcome::PostCloseData)
    );
    assert_eq!(retirement.snapshot.post_close_bytes, 10);
    assert!(retirement.snapshot.peer_eof_at.is_none());
    assert_eq!(retirement.error.unwrap().kind(), io::ErrorKind::InvalidData);
    assert!(ws.fatal.is_none() && !ws.read_flags.io_eof);
    assert_eq!(ws.read(&mut [0; 1]).await.unwrap(), 0);
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn joining_never_started_lazy_stream_has_no_protocol_or_retirement_fact() {
    let (io, state) = scripted(Vec::new());
    let lazy = WsClientIo::new(
        io,
        options(),
        Instant::now() + Duration::from_secs(2),
        CancellationToken::new(),
    );
    let (shared, mut maintenance) = shared_with_maintenance(lazy);
    let retirement = maintenance.join_retirement().await;
    assert_eq!(retirement.snapshot, WsClosureSnapshot::default());
    assert!(retirement.error.is_none());
    assert!(shared.inner.lock().unwrap().closure_snapshot().is_none());
    let state = state.lock().unwrap();
    assert_eq!(state.reads, 0);
    assert_eq!(state.writes, 0);
    assert!(state.dropped);
}

#[tokio::test]
async fn native_ws_oversized_first_write_splits_and_empty_frame_heartbeat_sends_binary_zero() {
    let (client_io, server_io) = duplex(65536);
    let mut client_opts = options();
    client_opts.strict_native_wire_budget = true;
    client_opts.max_early_data = 5;
    let mut server_opts = options();
    server_opts.strict_native_wire_budget = true;
    server_opts.max_early_data = 128;
    server_opts.heartbeat = Some(Duration::from_millis(20));
    server_opts.heartbeat_empty_frame = true;

    let srv_task = tokio::spawn(async move {
        let mut ws = server_upgrade(
            server_io,
            server_opts,
            Instant::now() + Duration::from_secs(2),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        let mut recv = [0u8; 11];
        ws.read_exact(&mut recv).await.unwrap();
        assert_eq!(&recv, b"HELLO-WORLD");
        let tick = ws.heartbeat_next.expect("empty frame heartbeat armed");
        tokio::time::sleep_until(tick.into()).await;
        ws.write_all(b"OK").await.unwrap();
        ws.flush().await.unwrap();
        assert!(ws.heartbeat_next.is_some_and(|next| next > tick));
    });

    let mut client = WsClientIo::new(
        client_io,
        client_opts,
        Instant::now() + Duration::from_secs(2),
        CancellationToken::new(),
    );
    client.write_all(b"HELLO-WORLD").await.unwrap();
    client.flush().await.unwrap();
    let mut ack = [0u8; 2];
    client.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"OK");
    srv_task.await.unwrap();
}

#[path = "closing_ping_regression_tests.rs"]
mod closing_ping_regression;

#[path = "buffered_close_tests.rs"]
mod buffered_close;

#[test]
fn ws_frame_budget_aligns_client_masked_and_server_unmasked_frames() {
    assert_eq!(max_ws_data_frame_for_record(WsRole::Client, Some(16_384)), 16_376);
    assert_eq!(max_ws_data_frame_for_record(WsRole::Server, Some(16_384)), 16_380);
    assert_eq!(max_ws_data_frame_for_record(WsRole::Client, Some(16_383)), 16_375);
    assert_eq!(max_ws_data_frame_for_record(WsRole::Server, Some(16_383)), 16_379);
    assert_eq!(max_ws_data_frame_for_record(WsRole::Client, None), MAX_DATA_FRAME);
    assert_eq!(max_ws_data_frame_for_record(WsRole::Server, None), MAX_DATA_FRAME);
}
