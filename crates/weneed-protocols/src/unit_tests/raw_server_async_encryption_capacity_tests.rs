// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Capacity must describe buffers actually held at a suspended handshake,
//! including before padding arrives, under write/flush backpressure, and on
//! every terminal path. These controls poll the production driver directly.

use super::*;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

const READY: usize = 1;
const FAIL: usize = 2;

type HandshakeResult = Result<
    (
        weneed_vless_encryption::EstablishedCrypto,
        ServerEncryptionHandshakeMode,
    ),
    ServerEncryptionHandshakeError,
>;

#[derive(Default)]
struct Control {
    read_limit: AtomicUsize,
    write_mode: AtomicUsize,
    flush_mode: AtomicUsize,
    offered: AtomicUsize,
}

struct HeldHandshakeIo {
    input: io::Cursor<Vec<u8>>,
    control: Arc<Control>,
}

impl tokio::io::AsyncRead for HeldHandshakeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let position = usize::try_from(self.input.position()).unwrap();
        let available = self.control.read_limit.load(Ordering::SeqCst);
        let count = available.saturating_sub(position).min(output.remaining());
        if count == 0 {
            return Poll::Pending;
        }
        let read = Read::read(&mut self.input, &mut output.initialize_unfilled()[..count])?;
        output.advance(read);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for HeldHandshakeIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.control.offered.store(input.len(), Ordering::SeqCst);
        match self.control.write_mode.load(Ordering::SeqCst) {
            READY => Poll::Ready(Ok(input.len())),
            FAIL => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            _ => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.control.flush_mode.load(Ordering::SeqCst) {
            READY => Poll::Ready(Ok(())),
            FAIL => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            _ => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Copy, Debug)]
enum Ending {
    Success,
    Cancel,
    WriteError,
    FlushError,
    Drop,
}

fn finish_held(ending: Ending, control: &Control, cancel: &CancellationToken) {
    control.write_mode.store(READY, Ordering::SeqCst);
    control.flush_mode.store(READY, Ordering::SeqCst);
    match ending {
        Ending::Cancel => cancel.cancel(),
        Ending::WriteError => control.write_mode.store(FAIL, Ordering::SeqCst),
        Ending::FlushError => control.flush_mode.store(FAIL, Ordering::SeqCst),
        Ending::Success | Ending::Drop => {}
    }
}

fn assert_terminal(ending: Ending, result: Poll<HandshakeResult>, rejection: bool) {
    match (ending, result) {
        (Ending::Success, Poll::Ready(Ok((_, ServerEncryptionHandshakeMode::OneRtt)))) => {
            assert!(!rejection);
        }
        (
            Ending::Success,
            Poll::Ready(Err(ServerEncryptionHandshakeError::Handshake(
                EncryptionRuntimeError::Handshake(HandshakeError::ExpiredTicket),
            ))),
        ) => assert!(rejection),
        (Ending::Cancel, Poll::Ready(Err(ServerEncryptionHandshakeError::Io(error)))) => {
            assert!(is_raw_async_cancellation(&error));
        }
        (
            Ending::WriteError | Ending::FlushError,
            Poll::Ready(Err(ServerEncryptionHandshakeError::Io(error))),
        ) => {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
        (_, other) => panic!("unexpected terminal result for {ending:?}: {other:?}"),
    }
}

fn held_one_rtt(padding: usize, ending: Ending) -> (usize, usize, usize) {
    let decryption = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "privateKeys": [base64url(&ENC_SECRET)],
        "ticketSecs": 60,
        "padding": [{"probability": 100, "minBytes": padding, "maxBytes": padding}]
    });
    let plan = parse_native_config_json(&server_json(1, Some(decryption))).unwrap();
    let server =
        ServerEncryptionRuntime::from_plan(plan.inbounds()[0].vless().unwrap().decryption())
            .unwrap()
            .unwrap();
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "native");
    let ClientHandshakeStart::OneRtt { flight, .. } = client.start().unwrap() else {
        panic!("one RTT required")
    };
    let input = flight.bytes().to_vec();
    let relay_len = server.iv_and_relays_len().unwrap();
    let prelude_end = relay_len + ENCRYPTED_LENGTH_LEN;
    let prelude = server
        .open_prelude(&input[..relay_len], &input[relay_len..prelude_end])
        .unwrap();
    let control = Arc::new(Control::default());
    control.read_limit.store(
        prelude_end + prelude.next_ciphertext_len(),
        Ordering::SeqCst,
    );
    let input_len = input.len();
    let mut io = HeldHandshakeIo {
        input: io::Cursor::new(input),
        control: Arc::clone(&control),
    };
    let buffers = EncryptionServerBufferState::new();
    let cancel = CancellationToken::new();
    test_runtime().block_on(async {
        let mut handshake = Box::pin(encryption_server_handshake(&mut io, &server, None, &cancel, &buffers));
        // These gates are changed only by the test, which explicitly polls
        // again after each change; they need no autonomous wakeup.
        let mut cx = Context::from_waker(Waker::noop());
        assert!(handshake.as_mut().poll(&mut cx).is_pending());
        assert_eq!(control.offered.load(Ordering::SeqCst), 0);
        let before_padding = buffers.snapshot().handshake_capacity;
        assert!(before_padding > padding, "response must be registered before the padding read");
        control.read_limit.store(input_len, Ordering::SeqCst);
        assert!(handshake.as_mut().poll(&mut cx).is_pending());
        let held_wire = control.offered.load(Ordering::SeqCst);
        let held = buffers.snapshot().handshake_capacity;
        assert!(held_wire >= padding);
        assert!(held > held_wire + input_len, "response and input owners coexist: {held}");
        assert!(held > before_padding);
        if !matches!(ending, Ending::WriteError) {
            control.write_mode.store(READY, Ordering::SeqCst);
            assert!(handshake.as_mut().poll(&mut cx).is_pending());
            assert_eq!(buffers.snapshot().handshake_capacity, held, "flush still owns the response");
        }
        finish_held(ending, &control, &cancel);
        if !matches!(ending, Ending::Drop) {
            assert_terminal(ending, handshake.as_mut().poll(&mut cx), false);
        }
        drop(handshake);
        assert_eq!(buffers.snapshot().handshake_capacity, 0);
        assert_eq!(buffers.snapshot().handshake_capacity_peak, held);
        eprintln!("R2 response padding={padding} held_wire={held_wire} before_padding={before_padding} held_capacity={held} ending={ending:?} reclaimed=0");
        (before_padding, held, held_wire)
    })
}

#[test]
fn encrypted_async_handshake_response_capacity_tracks_held_owner() {
    let small = held_one_rtt(35, Ending::Success);
    let large = held_one_rtt(16_384, Ending::Success);
    // The same input/crypto shapes coexist in both runs. Growing the server
    // response must increase the gauge even before client padding arrives.
    assert_eq!(large.0 - small.0, large.2 - small.2);
    assert_eq!(large.1 - small.1, large.2 - small.2);
    for ending in [
        Ending::Cancel,
        Ending::WriteError,
        Ending::FlushError,
        Ending::Drop,
    ] {
        held_one_rtt(16_384, ending);
    }
}

#[test]
fn encrypted_async_rejection_capacity_survives_write_and_flush_pending() {
    let issuer = server_encryption("native");
    let server = server_encryption("native");
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "0rtt", "native");
    issue_and_prepare_zero_rtt(&issuer, &client, 0, &mut SystemRandom::new());
    for ending in [
        Ending::Success,
        Ending::Cancel,
        Ending::WriteError,
        Ending::FlushError,
        Ending::Drop,
    ] {
        let ClientHandshakeStart::ZeroRtt { flight, .. } = client.start().unwrap() else {
            panic!("cached ticket required")
        };
        let control = Arc::new(Control::default());
        control
            .read_limit
            .store(flight.bytes().len(), Ordering::SeqCst);
        let mut io = HeldHandshakeIo {
            input: io::Cursor::new(flight.bytes().to_vec()),
            control: Arc::clone(&control),
        };
        let buffers = EncryptionServerBufferState::new();
        let cancel = CancellationToken::new();
        test_runtime().block_on(async {
            let mut handshake = Box::pin(encryption_server_handshake(&mut io, &server, None, &cancel, &buffers));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(handshake.as_mut().poll(&mut cx).is_pending());
            let rejection_len = control.offered.load(Ordering::SeqCst);
            assert!((1279..2279).contains(&rejection_len));
            let held = buffers.snapshot().handshake_capacity;
            assert!(held > rejection_len, "rejection and inputs are live: {held}");
            if !matches!(ending, Ending::WriteError) {
                control.write_mode.store(READY, Ordering::SeqCst);
                assert!(handshake.as_mut().poll(&mut cx).is_pending());
                assert_eq!(buffers.snapshot().handshake_capacity, held);
            }
            finish_held(ending, &control, &cancel);
            if !matches!(ending, Ending::Drop) {
                assert_terminal(ending, handshake.as_mut().poll(&mut cx), true);
            }
            drop(handshake);
            assert_eq!(buffers.snapshot().handshake_capacity, 0);
            eprintln!("R2 rejection wire={rejection_len} held_capacity={held} ending={ending:?} reclaimed=0");
        });
    }
}
