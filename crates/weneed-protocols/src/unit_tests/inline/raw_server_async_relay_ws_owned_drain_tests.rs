// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{RawServerAsyncObserver, relay_ws_directions};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const DATA: &[u8] = b"owned-before-opposite-eof";
const PARTIAL: usize = 3;

struct LiveOwner(Arc<AtomicUsize>);

impl LiveOwner {
    fn new(live: &Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(live))
    }
}

impl Drop for LiveOwner {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct WriteState {
    accepted: Mutex<Vec<u8>>,
    blocked: AtomicBool,
    open: AtomicBool,
    closed: AtomicBool,
    shutdowns: AtomicUsize,
    writer_waker: Mutex<Option<Waker>>,
    eof_waker: Mutex<Option<Waker>>,
}

impl WriteState {
    fn release(&self) {
        self.open.store(true, Ordering::Release);
        if let Some(waker) = self.writer_waker.lock().unwrap().take() {
            waker.wake();
        }
    }
}

struct ProbeWriter {
    state: Arc<WriteState>,
    partial: bool,
    _owner: LiveOwner,
}

impl ProbeWriter {
    fn new(state: &Arc<WriteState>, partial: bool, live: &Arc<AtomicUsize>) -> Self {
        Self {
            state: Arc::clone(state),
            partial,
            _owner: LiveOwner::new(live),
        }
    }
}

impl AsyncWrite for ProbeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let accepted = self.state.accepted.lock().unwrap().len();
        if self.partial && accepted != 0 && !self.state.open.load(Ordering::Acquire) {
            self.state.blocked.store(true, Ordering::Release);
            *self.state.writer_waker.lock().unwrap() = Some(cx.waker().clone());
            if let Some(waker) = self.state.eof_waker.lock().unwrap().take() {
                waker.wake();
            }
            return Poll::Pending;
        }
        let count = if self.partial && accepted == 0 {
            bytes.len().min(PARTIAL)
        } else {
            bytes.len()
        };
        self.state
            .accepted
            .lock()
            .unwrap()
            .extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Writes are immediately committed by this fixture. The gate
        // blocks unaccepted writes, not already-accepted buffered bytes.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.state.closed.swap(true, Ordering::AcqRel) {
            self.state.shutdowns.fetch_add(1, Ordering::AcqRel);
            if let Some(waker) = self.state.eof_waker.lock().unwrap().take() {
                waker.wake();
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Copy)]
enum ReadMode {
    EofAfterWsShutdown,
    EofAfterPartialWrite,
    OneOwnedPayload,
}

#[derive(Default)]
struct ReadState {
    calls: AtomicUsize,
    eof_delivered: AtomicBool,
}

struct ProbeReader {
    mode: ReadMode,
    facts: Arc<ReadState>,
    writer: Arc<WriteState>,
    delivered: bool,
    _owner: LiveOwner,
}

impl ProbeReader {
    fn new(
        mode: ReadMode,
        facts: &Arc<ReadState>,
        writer: &Arc<WriteState>,
        live: &Arc<AtomicUsize>,
    ) -> Self {
        Self {
            mode,
            facts: Arc::clone(facts),
            writer: Arc::clone(writer),
            delivered: false,
            _owner: LiveOwner::new(live),
        }
    }
}

impl AsyncRead for ProbeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.facts.calls.fetch_add(1, Ordering::AcqRel);
        match self.mode {
            // No fresh business input arrives. The same WS writer's
            // shutdown drives its reader's actual logical EOF instead
            // of letting a read-stop fabricate that transport boundary.
            ReadMode::EofAfterWsShutdown => {
                if !self.writer.closed.load(Ordering::Acquire) {
                    *self.writer.eof_waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                self.facts.eof_delivered.store(true, Ordering::Release);
                Poll::Ready(Ok(()))
            }
            ReadMode::EofAfterPartialWrite => {
                if !self.writer.blocked.load(Ordering::Acquire) {
                    *self.writer.eof_waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                self.facts.eof_delivered.store(true, Ordering::Release);
                Poll::Ready(Ok(()))
            }
            ReadMode::OneOwnedPayload => {
                assert!(!self.delivered, "new target read after the opposite EOF");
                assert!(output.remaining() >= DATA.len());
                self.delivered = true;
                output.put_slice(DATA);
                Poll::Ready(Ok(()))
            }
        }
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

struct CountedCarrier<I> {
    inner: I,
    bytes_read: Arc<AtomicUsize>,
    _owner: LiveOwner,
}

impl<I: AsyncRead + Unpin> AsyncRead for CountedCarrier<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = output.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, output);
        this.bytes_read
            .fetch_add(output.filled().len() - before, Ordering::AcqRel);
        result
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for CountedCarrier<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug)]
enum Direction {
    OwnedPrefix,
    OwnedDownlink,
}

#[allow(
    clippy::too_many_lines,
    reason = "One explicit poll/barrier experiment retains its original future and all four owned IO probes"
)]
fn owned_bytes_case(direction: Direction) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let observer = RawServerAsyncObserver::new(1, 1);
        let live = Arc::new(AtomicUsize::new(0));
        let partial = Arc::new(WriteState::default());
        let other = Arc::new(WriteState::default());
        let client_reads = Arc::new(ReadState::default());
        let target_reads = Arc::new(ReadState::default());
        let prefix_owned = matches!(direction, Direction::OwnedPrefix);
        let prefix = if prefix_owned { DATA.to_vec() } else { Vec::new() };
        let gated_eof = if prefix_owned { &target_reads } else { &client_reads };
        // Obtain the production budget authority without a second relay
        // owner. This discarded apparatus never polls or transfers data.
        let close_budget = {
            let (io, peer) = tokio::io::duplex(1);
            let stream = crate::ws_transport::WsStream::from_upgraded(
                io, crate::ws_transport::WsRole::Server,
                crate::ws_transport::WsOptions::default(), Vec::new(), Vec::new(),
                CancellationToken::new(),
            ).unwrap();
            let (facade, maintenance) = crate::ws_transport::shared_with_maintenance(stream);
            let budget = maintenance.close_budget();
            drop((facade, maintenance, peer));
            budget
        };
        // A single absolute safety bound covers the first EOF, blocked
        // drain and final Close. Opening the gate never renews it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let retained;
        let early;
        {
            let mut client_reader = ProbeReader::new(
                if prefix_owned { ReadMode::EofAfterWsShutdown } else { ReadMode::EofAfterPartialWrite },
                &client_reads, if prefix_owned { &other } else { &partial }, &live,
            );
            let mut target_reader = ProbeReader::new(
                if prefix_owned { ReadMode::EofAfterPartialWrite } else { ReadMode::OneOwnedPayload },
                &target_reads, &partial, &live,
            );
            let mut client_writer = ProbeWriter::new(if prefix_owned { &other } else { &partial }, !prefix_owned, &live);
            let mut target_writer = ProbeWriter::new(if prefix_owned { &partial } else { &other }, prefix_owned, &live);
            assert_eq!(live.load(Ordering::Acquire), 4);
            let cancellation = CancellationToken::new();
            let mut relay = Box::pin(relay_ws_directions(
                &mut client_reader, &mut client_writer, &mut target_reader, &mut target_writer,
                &prefix, &cancellation, &observer, &close_budget,
            ));
            let wake = Arc::new(WakeCount::default());
            let waker = Waker::from(wake);
            let mut context = Context::from_waker(&waker);
            let mut checkpoint = None;
            for _ in 0..3 {
                let result = relay.as_mut().poll(&mut context);
                if gated_eof.eof_delivered.load(Ordering::Acquire) {
                    checkpoint = Some(result);
                    break;
                }
                assert!(result.is_pending(), "relay ended before the real EOF barrier");
            }
            let result = checkpoint.expect("partial-write and reverse EOF barriers must both be reached");
            assert!(partial.blocked.load(Ordering::Acquire));
            assert_eq!(*partial.accepted.lock().unwrap(), DATA[..PARTIAL]);
            retained = result.is_pending();
            early = format!("{result:?}");
            if retained {
                assert!(!partial.closed.load(Ordering::Acquire), "writer of the owned pending tail closed before accepting its remaining bytes");
                partial.release();
                let result = tokio::time::timeout_at(deadline, &mut relay).await
                    .expect("one original close budget must bound the retained tail").unwrap();
                assert!(matches!(result, AuthenticatedRelayTermination::EndOfStream));
            }
            // Drop the same original future before its borrowed IO owners;
            // the old helper's early Ready result is never polled twice.
            drop(relay);
        }
        assert_eq!(live.load(Ordering::Acquire), 0, "all controlled IO owners must be released");
        eprintln!("WS_OWNED_DRAIN direction={direction:?} first_after_eof={early} accepted={:?} observer={:?} fixture_io_owners=0 client_reads={} target_reads={}",partial.accepted.lock().unwrap(),observer.snapshot(),client_reads.calls.load(Ordering::Acquire),target_reads.calls.load(Ordering::Acquire));
        assert!(retained, "first EOF discarded an owned pending tail: {early}");
        assert_eq!(*partial.accepted.lock().unwrap(), DATA, "owned bytes must be submitted exactly once");
        let client_write_state = if prefix_owned { &other } else { &partial };
        assert_eq!(client_write_state.shutdowns.load(Ordering::Acquire), 1);
        if prefix_owned {
            assert_eq!(observer.snapshot().application_bytes_read, u64::try_from(DATA.len()).unwrap());
            assert_eq!(observer.snapshot().application_bytes_accepted, 0);
        } else {
            assert_eq!(target_reads.calls.load(Ordering::Acquire), 1, "do not ask for new target data during Close");
            assert_eq!(observer.snapshot().application_bytes_accepted, u64::try_from(DATA.len()).unwrap());
        }
    });
}

#[test]
fn ws_close_keeps_owned_prefix_until_partial_target_write_drains() {
    owned_bytes_case(Direction::OwnedPrefix);
}

#[test]
fn ws_close_keeps_owned_downlink_until_partial_client_write_drains() {
    owned_bytes_case(Direction::OwnedDownlink);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One real WS owner, cache admission barrier and retained relay future stay in the same cleanup scope"
)]
fn ws_close_preserves_same_owner_application_and_wire_cache_after_target_eof() {
    use crate::ws_transport::{
        WsMaintenanceIo, WsOptions, WsRole, WsStream, shared_with_maintenance,
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let live = Arc::new(AtomicUsize::new(0));
        let physical_read = Arc::new(AtomicUsize::new(0));
        let partial = Arc::new(WriteState::default());
        let target_reads = Arc::new(ReadState::default());
        let observer = RawServerAsyncObserver::new(1, 1);
        let head = vec![0x35; 3_001];
        let tail = vec![0x97; 2_017];
        let expected = [DATA, &head, &tail].concat();
        let ws_options = WsOptions { host: "ws-cache.test".into(), ..WsOptions::default() };
        let (server_io, peer_io) = tokio::io::duplex(64 * 1024);
        let mut server_carrier = CountedCarrier {
            inner: server_io,
            bytes_read: Arc::clone(&physical_read),
            _owner: LiveOwner::new(&live),
        };
        let mut peer = WsStream::from_upgraded(
            CountedCarrier { inner: peer_io, bytes_read: Arc::new(AtomicUsize::new(0)), _owner: LiveOwner::new(&live) },
            WsRole::Client, ws_options.clone(), Vec::new(), Vec::new(), CancellationToken::new(),
        ).unwrap();
        // Two actual masked WS Data frames are fully committed to the
        // paired carrier before maintenance reads either of them.
        // Preserve the actual already-read carrier bytes as the Upgrade
        // handoff would. No fake frame bytes or second WS parser is used.
        let mut pre_read = vec![0; head.len() + tail.len() + 16];
        tokio::time::timeout(Duration::from_secs(1), async {
            peer.write_all(&head).await?;
            peer.flush().await?;
            peer.write_all(&tail).await?;
            peer.flush().await?;
            server_carrier.read_exact(&mut pre_read).await
        }).await.expect("bounded cache apparatus setup").unwrap();
        let mut server = WsStream::from_upgraded(
            server_carrier, WsRole::Server, ws_options, pre_read,
            Vec::new(), CancellationToken::new(),
        ).unwrap();
        let waker = Waker::from(Arc::new(WakeCount::default()));
        let mut context = Context::from_waker(&waker);
        server.poll_ws_maintenance(&mut context);
        let cache_barrier = format!("{server:?}");
        // Existing read-only Debug metadata proves both distinct buffers
        // belong to this exact owner before the relay sees target EOF.
        assert!(cache_barrier.contains("application_buffered: 3001"), "{cache_barrier}");
        assert!(cache_barrier.contains("wire_buffered: 2025"), "{cache_barrier}");
        assert_eq!(physical_read.load(Ordering::Acquire), head.len() + tail.len() + 16);
        eprintln!("WS_SAME_OWNER_CACHE_BARRIER owner={cache_barrier} physical_read_bytes={} application_len={} second_frame_payload_len={} new_business_after_barrier=false", physical_read.load(Ordering::Acquire), head.len(), tail.len());

        let (stream, mut maintenance) = shared_with_maintenance(server);
        let close_budget = maintenance.close_budget();
        let (mut client_reader, mut client_writer) = tokio::io::split(stream);
        let mut target_reader = ProbeReader::new(ReadMode::EofAfterPartialWrite, &target_reads, &partial, &live);
        let mut target_writer = ProbeWriter::new(&partial, true, &live);
        let server_end = async {
            let cancellation = CancellationToken::new();
            let result = {
                let mut relay = Box::pin(relay_ws_directions(
                    &mut client_reader, &mut client_writer, &mut target_reader, &mut target_writer,
                    DATA, &cancellation, &observer, &close_budget,
                ));
                let checkpoint = relay.as_mut().poll(&mut context);
                assert!(checkpoint.is_pending(), "original partial-write gate must retain the relay");
                assert!(target_reads.eof_delivered.load(Ordering::Acquire));
                assert_eq!(*partial.accepted.lock().unwrap(), DATA[..PARTIAL]);
                partial.release();
                tokio::select! {
                    biased;
                    result = &mut relay => result,
                    () = &mut maintenance => unreachable!("same-owner maintenance has no independent terminal"),
                }
            };
            drop((client_reader, client_writer, target_reader, target_writer));
            let closure = maintenance.join_retirement().await.into_snapshot();
            drop(maintenance);
            (result, closure)
        };
        let peer_end = async {
            // No further business input is written. The actual peer WS
            // parser alone replies to the server's Close frame.
            let mut received = Vec::new();
            let result = peer.read_to_end(&mut received).await;
            let closure = peer.closure_snapshot();
            drop(peer);
            (result, received, closure)
        };
        // A test apparatus bound includes, but never refreshes, the
        // production owner's one original five-second Close deadline.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let outcome = tokio::time::timeout_at(deadline, async { tokio::join!(server_end, peer_end) }).await;
        assert_eq!(live.load(Ordering::Acquire), 0, "both physical owners and target IO must be released before the final verdict");
        let accepted = partial.accepted.lock().unwrap().clone();
        eprintln!("WS_SAME_OWNER_CACHE_RESULT expected_len={} accepted_len={} target_eof={} fixture_io_owners=0 outcome={outcome:?}", expected.len(), accepted.len(), target_reads.eof_delivered.load(Ordering::Acquire));
        let ((server_result, server_closure), (peer_result, peer_received, _peer_closure)) = outcome.unwrap();
        assert!(matches!(server_result.unwrap(), AuthenticatedRelayTermination::EndOfStream));
        peer_result.unwrap();
        assert_eq!(peer_received, [] as [u8; 0]);
        assert!(server_closure.protocol_closed_at.is_some());
        assert!(server_closure.local_shutdown_at.is_some());
        assert!(server_closure.retired_at.is_some());
        assert_eq!(server_closure.outcome, Some(crate::ws_transport::WsRetirementOutcome::PeerEof));
        assert!(accepted == expected, "successful Close discarded same-owner cached bytes: accepted_len={} expected_len={} first_missing_or_changed={:?}", accepted.len(), expected.len(), accepted.iter().zip(&expected).position(|(actual, expected)| actual != expected).or_else(|| (accepted.len() != expected.len()).then_some(accepted.len().min(expected.len()))));
        assert_eq!(observer.snapshot().application_bytes_read, u64::try_from(expected.len()).unwrap());
    });
}
