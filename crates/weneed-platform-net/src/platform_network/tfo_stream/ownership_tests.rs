// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Force exact native send counts and scheduling without relying on kernel
//! buffer sizes, delayed connections, sleeps or OS-specific TFO availability.
use super::*;
use std::future::poll_fn;
use std::task::Wake;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const BOUND: Duration = Duration::from_secs(20);

fn cancellation() -> DeferredTfoCancellation {
    DeferredTfoCancellation::from_platform_cancellation(&CancellationToken::new())
}

#[derive(Default)]
struct Signal(AtomicBool);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

fn parked(progress: &Arc<Progress>, kind: Interest, signal: &Arc<Signal>) -> Waker {
    let context = Waker::from(Arc::clone(signal));
    let outer = Context::from_waker(&context);
    let mut shared = None;
    let result = progress.poll(kind, &outer, |cx| {
        shared = Some(cx.waker().clone());
        Poll::<()>::Pending
    });
    assert!(result.is_pending());
    shared.expect("stable inner waker")
}

#[test]
fn connect_readiness_wakes_both_halves_if_the_last_wait_is_abandoned() {
    let progress = Arc::new(Progress::default());
    let signals: [Arc<Signal>; 3] = std::array::from_fn(|_| Arc::default());
    let read = parked(&progress, Interest::Read, &signals[0]);
    let write = parked(&progress, Interest::Write, &signals[1]);
    let flush = parked(&progress, Interest::Flush, &signals[2]);
    assert!(read.will_wake(&write) && write.will_wake(&flush));
    flush.wake();
    assert!(signals.iter().all(|state| state.0.load(Ordering::Acquire)));
}

#[test]
fn a_ready_branch_wakes_a_sibling_with_the_same_task_waker() {
    let progress = Arc::new(Progress::default());
    let signal = Arc::new(Signal::default());
    drop(parked(&progress, Interest::Read, &signal));
    let waker = Waker::from(Arc::clone(&signal));
    let cx = Context::from_waker(&waker);
    assert!(
        progress
            .poll(Interest::Flush, &cx, |_| Poll::Ready(()))
            .is_ready()
    );
    assert!(signal.0.load(Ordering::Acquire));
}

fn suffix(sent: usize) -> io::Result<Option<Box<Unsent>>> {
    Unsent::after_connect(
        &Bytes::from_static(b"abcdef"),
        sent,
        SocketAddr::from(([127, 0, 0, 1], 1024)),
        &cancellation(),
        DeferredPath::Unbound,
    )
}

#[tokio::test]
async fn ownership_regression_tcp_suffix_retries_only_interrupted_bytes() {
    let mut tail = suffix(2).expect("valid offset").expect("suffix");
    let mut writer = crate::test_support::WriteFault::after(1, io::ErrorKind::Interrupted);
    poll_fn(|cx| tail.poll_drain(&mut writer, Interest::Flush, cx))
        .await
        .expect("transient interruption");
    assert_eq!(writer.bytes, b"cdef");
}

#[tokio::test]
async fn unsent_prefix_survives_partial_writes_and_wakes_on_cancellation() {
    tokio::time::timeout(BOUND, async {
        assert!(matches!(suffix(7), Err(error) if error.kind() == io::ErrorKind::InvalidData));
        assert!(suffix(6).expect("complete native send").is_none());
        for sent in [0, 2, 5] {
            let mut tail = suffix(sent).expect("valid count").expect("unsent bytes");
            let (mut writer, mut reader) = tokio::io::duplex(1);
            let drain = async {
                poll_fn(|cx| tail.poll_drain(&mut writer, Interest::Flush, cx))
                    .await
                    .expect("drain prefix");
                writer.shutdown().await.expect("close");
            };
            let mut output = Vec::new();
            let ((), read) = tokio::join!(drain, reader.read_to_end(&mut output));
            read.expect("read prefix");
            assert_eq!(output, &b"abcdef"[sent..]);
        }
        let mut tail = suffix(2).expect("partial send").expect("suffix");
        let (mut writer, mut reader) = tokio::io::duplex(1);
        let activity = Arc::new(Signal::default());
        let waker = Waker::from(Arc::clone(&activity));
        assert!(
            tail.poll_drain(&mut writer, Interest::Read, &Context::from_waker(&waker))
                .is_pending()
        );
        tail.cancel();
        assert!(activity.0.load(Ordering::Acquire));
        let error = poll_fn(|cx| tail.poll_drain(&mut writer, Interest::Write, cx))
            .await
            .expect_err("cancel blocked suffix");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        drop(writer);
        let mut received = Vec::new();
        reader
            .read_to_end(&mut received)
            .await
            .expect("read delivered prefix");
        assert_eq!(received, b"c");
    })
    .await
    .expect("partial prefix must make progress or cancel");
}

async fn opening(
    first: &'static [u8],
    sent: usize,
) -> (DeferredTfoTcpStream, TokioTcpStream, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let target = listener.local_addr().expect("local address");
    let (mut stream, (peer, _)) =
        tokio::try_join!(TokioTcpStream::connect(target), listener.accept())
            .expect("connect loopback");
    if sent <= first.len() {
        stream
            .write_all(&first[..sent])
            .await
            .expect("native prefix");
    }
    let local_addr = stream.local_addr().ok();
    let (release, gate) = oneshot::channel();
    let fut = Box::pin(async move {
        gate.await.expect("release connect");
        Ok(ConnectOutcome {
            stream,
            bytes_sent: sent,
            used_tfo_syn_data: sent != 0,
            path: DeferredPath::Unbound,
            egress_meta: DeferredEgressMeta {
                enabled: false,
                bind_interface: None,
                netns_name: None,
                #[cfg(target_os = "linux")]
                netns_handle: None,
            },
        })
    });
    let stream = DeferredTfoTcpStream {
        receipt: None,
        state: DeferredTfoState::Connecting(Box::new(ConnectingTfoSocket {
            initial: Bytes::from_static(first),
            progress: Arc::default(),
            fut,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            cancellation: cancellation(),
            local_addr,
            target,
            platform: PlatformNetwork::default(),
        })),
        read_grace: Duration::ZERO,
        read_grace_fut: None,
        read_waker: None,
    };
    (stream, peer, release)
}

#[tokio::test]
async fn cleartext_h2_admission_receipt_drives_prefix_without_a_server_reply() {
    tokio::time::timeout(BOUND, async {
        for sent in [0, 2, 5] {
            let (mut stream, mut peer, release) = opening(b"hello", sent).await;
            let receipt = stream.opening_receipt().expect("pending socket");
            {
                // The protocol driver reads while the server waits for the
                // complete client preface. Completion cannot require a reply.
                let driver = async { stream.read_u8().await.map(|_| ()) };
                tokio::pin!(driver);
                let wait = receipt.confirm(&mut driver);
                tokio::pin!(wait);
                poll_fn(|cx| {
                    assert!(wait.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                release.send(()).expect("connect");
                wait.await.expect("drained preface");
            }
            assert!(stream.opening_receipt().is_none());
            let mut data = [0; 5];
            peer.read_exact(&mut data).await.expect("preface");
            assert_eq!(&data, b"hello");
        }
    })
    .await
    .expect("no extra round trip required");
}

#[tokio::test]
async fn cleartext_h2_admission_terminal_driver_or_cancelled_setup_cannot_publish() {
    tokio::time::timeout(BOUND, async {
        let (mut stream, _peer, _release) = opening(b"hello", 2).await;
        let receipt = stream.opening_receipt().expect("pending transport");
        let mut closed = std::future::ready(Ok::<(), io::Error>(()));
        let error = receipt
            .confirm(&mut closed)
            .await
            .expect_err("early driver EOF");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        let receipt = stream.opening_receipt().expect("still pending");
        let mut blocked = std::future::pending::<io::Result<()>>();
        assert!(
            tokio::time::timeout(Duration::ZERO, receipt.confirm(&mut blocked))
                .await
                .is_err()
        );
        assert!(!stream.is_connected());
        drop(stream);
    })
    .await
    .expect("bounded admission wait");
}

#[tokio::test]
async fn pending_writes_cannot_consume_or_replay_their_replacement() {
    tokio::time::timeout(BOUND, async {
        for sent in [0, 3, 9] {
            let (mut stream, mut peer, release) = opening(b"old-write", sent).await;
            poll_fn(|cx| {
                let mut io = Pin::new(&mut stream);
                assert!(io.as_mut().poll_write(cx, b"cancel-this").is_pending());
                assert!(io.as_mut().poll_flush(cx).is_pending());
                let slices = [io::IoSlice::new(b""), io::IoSlice::new(b"cancel-too")];
                assert!(io.as_mut().poll_write_vectored(cx, &slices).is_pending());
                assert!(matches!(
                    io.as_mut().poll_write(cx, b""),
                    Poll::Ready(Ok(0))
                ));
                assert!(matches!(
                    io.as_mut().poll_write_vectored(cx, &[]),
                    Poll::Ready(Ok(0))
                ));
                Poll::Ready(())
            })
            .await;
            release.send(()).expect("connected");
            let slices = [io::IoSlice::new(b""), io::IoSlice::new(b"new")];
            let count = stream.write_vectored(&slices).await.expect("replacement");
            assert!(count > 0 && count <= 3);
            stream
                .write_all(&b"new"[count..])
                .await
                .expect("remaining new bytes");
            stream.shutdown().await.expect("finish");
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.expect("read");
            assert_eq!(data, b"old-writenew");
        }
    })
    .await
    .expect("replacement write must complete");
}

#[tokio::test]
async fn a_read_flush_or_shutdown_can_finish_the_initial_prefix_without_a_write_retry() {
    tokio::time::timeout(BOUND, async {
        for via in [Interest::Read, Interest::Flush, Interest::Write] {
            let (mut stream, mut peer, release) = opening(b"hello", 2).await;
            release.send(()).expect("connected");
            let verify = async {
                let mut bytes = [0; 5];
                peer.read_exact(&mut bytes).await.expect("complete prefix");
                assert_eq!(&bytes, b"hello");
                peer.write_all(b"!").await.expect("reply");
                let mut trailing = Vec::new();
                peer.read_to_end(&mut trailing).await.expect("EOF");
                assert_eq!(trailing, [] as [u8; 0]);
            };
            let drive = async {
                match via {
                    Interest::Read => {}
                    Interest::Flush => stream.flush().await.expect("flush"),
                    _ => stream.shutdown().await.expect("shutdown"),
                }
                assert_eq!(stream.read_u8().await.expect("reply"), b'!');
                stream.shutdown().await.expect("end");
            };
            tokio::join!(verify, drive);
        }
    })
    .await
    .expect("each operation must make independent progress");
}

#[tokio::test]
async fn corrupt_native_byte_counts_are_terminal() {
    tokio::time::timeout(BOUND, async {
        let (mut stream, mut peer, ready) = opening(b"first", 6).await;
        ready.send(()).expect("connected");
        assert_eq!(
            stream.flush().await.expect_err("overcount").kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            stream
                .write(b"new")
                .await
                .expect_err("failed writer")
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            stream.shutdown().await.expect_err("failed shutdown").kind(),
            io::ErrorKind::InvalidData
        );
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.expect("peer EOF");
        assert_eq!(bytes, [] as [u8; 0]);
    })
    .await
    .expect("invalid native count must close transport");
}

#[cfg(windows)]
#[tokio::test]
async fn a_first_write_wakes_a_grace_reader_before_the_next_io() {
    use crate::platform_network::{OutboundDialConfig, PlatformNetworkPurpose};
    tokio::time::timeout(BOUND, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let target = listener.local_addr().expect("address");
        let net = PlatformNetwork::default().with_outbound_dial(OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..OutboundDialConfig::default()
        });
        let cancel = CancellationToken::new();
        let transport = net
            .connect_tcp_platform_event(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                Instant::now() + BOUND,
                &cancel,
                false,
            )
            .await
            .expect("prepare");
        let mut stream = transport
            .into_connected_or_deferred()
            .expect_err("deferred TFO");
        stream.set_read_grace(BOUND);
        let signal = Arc::new(Signal::default());
        let waker = Waker::from(Arc::clone(&signal));
        let mut one = [0];
        assert!(
            Pin::new(stream.as_mut())
                .poll_read(
                    &mut Context::from_waker(&waker),
                    &mut ReadBuf::new(&mut one)
                )
                .is_pending()
        );
        assert_eq!(net.report().connects_started(), 0);
        stream.write_all(b"ping").await.expect("admit first write");
        assert!(signal.0.load(Ordering::Acquire));
        let service = async {
            let (mut peer, _) = listener.accept().await.expect("accept");
            let mut bytes = [0; 4];
            peer.read_exact(&mut bytes)
                .await
                .expect("request reached peer");
            assert_eq!(&bytes, b"ping");
            peer.write_all(b"!").await.expect("reply");
        };
        let ((), reply) = tokio::join!(service, stream.read_u8());
        assert_eq!(reply.expect("read after preempted grace"), b'!');
    })
    .await
    .expect("writing first must wake an already parked reader");
}

#[cfg(windows)]
#[tokio::test]
async fn real_connect_ex_counts_only_the_owned_prefix_with_a_replacement_buffer() {
    use crate::platform_network::{OutboundDialConfig, PlatformNetworkPurpose};
    tokio::time::timeout(BOUND, async {
        for vectored in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
            let target = listener.local_addr().expect("address");
            let net = PlatformNetwork::default().with_outbound_dial(OutboundDialConfig {
                tcp_fast_open: Some(true),
                ..OutboundDialConfig::default()
            });
            let cancel = CancellationToken::new();
            let transport = net
                .connect_tcp_platform_event(
                    PlatformNetworkPurpose::FreedomTcp,
                    target,
                    None,
                    Instant::now() + BOUND,
                    &cancel,
                    false,
                )
                .await
                .expect("prepare");
            let mut stream = transport
                .into_connected_or_deferred()
                .expect_err("deferred TFO");
            let mut caller = b"old-write".to_vec();
            poll_fn(|cx| {
                let mut tx = Pin::new(stream.as_mut());
                let result = if vectored {
                    let slices = [
                        io::IoSlice::new(&[]),
                        io::IoSlice::new(&caller),
                        io::IoSlice::new(b"extra"),
                    ];
                    tx.as_mut().poll_write_vectored(cx, &slices)
                } else {
                    tx.as_mut().poll_write(cx, &caller)
                };
                assert!(
                    matches!(result, Poll::Ready(Ok(9))),
                    "first write must admit exactly the offered prefix: {result:?}"
                );
                Poll::Ready(())
            })
            .await;
            caller.fill(0);
            stream.write_all(b"new").await.expect("replacement");
            stream.shutdown().await.expect("finish");
            let (mut peer, _) = listener.accept().await.expect("accept");
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.expect("read");
            assert_eq!(received, b"old-writenew");
            assert!(stream.used_tfo_syn_data());
            assert_eq!(net.report().connects_completed(), 1);
        }
    })
    .await
    .expect("deferred loopback must complete");
}
