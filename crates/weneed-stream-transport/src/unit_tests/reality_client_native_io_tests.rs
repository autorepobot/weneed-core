// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real TLS I/O controls for the same post-TCP helper called by `connect_native`.
//! Duplex tests do not claim to exercise the separately qualified TCP transaction.

use std::pin::Pin;
use std::task::Poll;

use tokio::io::{DuplexStream, ReadBuf};
use tokio::task::JoinHandle as AsyncJoinHandle;

use super::*;
use weneed_platform_net::PlatformCancellation as _;
use crate::reality_async::RustlsAsyncStream;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IoSite {
    Read,
    Write,
    Flush,
}

#[derive(Default)]
struct IoObservation {
    writes: AtomicUsize,
    write_pending: AtomicUsize,
    interruptions: AtomicUsize,
    drops: AtomicUsize,
}

struct ProbeIo {
    inner: DuplexStream,
    observation: Arc<IoObservation>,
    interrupt: Option<IoSite>,
}

impl ProbeIo {
    fn inject(&mut self, site: IoSite) -> bool {
        if self.interrupt == Some(site) {
            self.interrupt = None;
            self.observation
                .interruptions
                .fetch_add(1, Ordering::Release);
            true
        } else {
            false
        }
    }
}

impl AsyncRead for ProbeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.inject(IoSite::Read) {
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for ProbeIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.observation.writes.fetch_add(1, Ordering::Release);
        if self.inject(IoSite::Write) {
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        let result = Pin::new(&mut self.inner).poll_write(context, input);
        if result.is_pending() {
            self.observation
                .write_pending
                .fetch_add(1, Ordering::Release);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.inject(IoSite::Flush) {
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

impl Drop for ProbeIo {
    fn drop(&mut self) {
        self.observation.drops.fetch_add(1, Ordering::Release);
    }
}

fn prepared_tls(
    connector: &RealityClientConnector,
    io: ProbeIo,
    cancellation: &PlatformCancellationSet,
    outer: Option<Instant>,
) -> (
    EstablishedRealityAsyncStream<PhysicalRealityClientConnection, ProbeIo>,
    ClientPhaseBudget,
) {
    let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
        Instant::now(),
        connector.deadlines,
        outer,
        cancellation.first().clone(),
    )
    .unwrap();
    let physical = connector
        .factory
        .lease()
        .unwrap()
        .into_connection(connector.server_name.clone())
        .unwrap();
    let phase = lifetime
        .phase_at(RealityClientPhase::TlsHandshake, Instant::now())
        .unwrap();
    (RustlsAsyncStream::new(io, physical), phase)
}

fn echo_peer(io: DuplexStream) -> AsyncJoinHandle<io::Result<()>> {
    tokio::spawn(async move {
        let connection = ServerConnection::new(ordinary_server(Some(b"h2"))).unwrap();
        let mut stream = RustlsAsyncStream::new(io, connection);
        stream.complete_server_handshake().await?;
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await?;
        if request != *b"ping" {
            return Err(io::Error::other("TLS application bytes changed"));
        }
        stream.write_all(b"pong").await?;
        stream.flush().await?;
        let mut tail = [0_u8; 1];
        if stream.read(&mut tail).await? != 0 {
            return Err(io::Error::other("TLS application bytes duplicated"));
        }
        Ok(())
    })
}

async fn joined_peer(mut peer: AsyncJoinHandle<io::Result<()>>) -> io::Result<()> {
    if let Ok(result) = tokio::time::timeout(OBSERVATION_BOUND, &mut peer).await {
        result.unwrap()
    } else {
        peer.abort();
        let _ = peer.await;
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "duplex peer exceeded its observation bound; aborted owner was joined",
        ))
    }
}

async fn duplex_roundtrip(interrupt: Option<IoSite>) {
    let connector = connector(
        public_key(),
        None,
        deadlines(),
        PlatformNetwork::default(),
        ORDINARY_ROOT,
    );
    let (client_io, peer_io) = tokio::io::duplex(64);
    let observation = Arc::new(IoObservation::default());
    let cancellation = PlatformCancellationSet::single(CancellationToken::new());
    let (stream, phase) = prepared_tls(
        &connector,
        ProbeIo {
            inner: client_io,
            observation: Arc::clone(&observation),
            interrupt,
        },
        &cancellation,
        None,
    );
    let original_deadline = phase.deadline();
    let mut handshake = Box::pin(connector.drive_native_tls(stream, phase, cancellation));
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    assert!(
        handshake
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let pending_before_peer = observation.write_pending.load(Ordering::Acquire);
    let wakes_before_peer = wake.0.load(Ordering::Acquire);
    let peer = echo_peer(peer_io);
    tokio::task::yield_now().await;
    let peer_woke_writer = wake.0.load(Ordering::Acquire) > wakes_before_peer;
    let wake_before_deadline = Instant::now() < original_deadline;
    let established = tokio::time::timeout(OBSERVATION_BOUND, &mut handshake).await;
    drop(handshake);
    let mut stream = match established {
        Ok(Ok(NativeRealityEstablished::WebPkiFallback(stream))) => stream,
        other => {
            let diagnostic = format!("{other:?}");
            drop(other);
            let cleanup = joined_peer(peer).await;
            panic!("original TLS helper did not finish: {diagnostic}; peer={cleanup:?}");
        }
    };
    let client_result: io::Result<()> = async {
        stream.write_all(b"ping").await?;
        stream.flush().await?;
        let mut response = [0_u8; 4];
        stream.read_exact(&mut response).await?;
        if response != *b"pong" {
            return Err(io::Error::other("TLS response changed"));
        }
        stream.shutdown().await
    }
    .await;
    drop(stream);
    let peer_result = joined_peer(peer).await;
    client_result.unwrap();
    peer_result.unwrap();
    assert_eq!(observation.drops.load(Ordering::Acquire), 1);
    assert_eq!(
        observation.interruptions.load(Ordering::Acquire),
        usize::from(interrupt.is_some())
    );
    if interrupt.is_none() {
        assert!(pending_before_peer > 0 && peer_woke_writer && wake_before_deadline);
    }
    eprintln!(
        "NATIVE_REALITY_IO interrupt={interrupt:?} actual_write_pending={} peer_woke_writer={peer_woke_writer} owner_drops=1 tls_and_application_exact=true",
        observation.write_pending.load(Ordering::Acquire)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_reality_write_pending_resumes_on_peer_readiness() {
    duplex_roundtrip(None).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_reality_interrupted_read_write_flush_resume_the_same_handshake() {
    for site in [IoSite::Read, IoSite::Write, IoSite::Flush] {
        duplex_roundtrip(Some(site)).await;
    }
}

async fn rejected_tls_owner(cause: &str, interrupted: bool) {
    let connector = connector(
        public_key(),
        None,
        deadlines(),
        PlatformNetwork::default(),
        ORDINARY_ROOT,
    );
    let (client_io, mut peer_io) = tokio::io::duplex(64);
    let observation = Arc::new(IoObservation::default());
    let tokens = [CancellationToken::new(), CancellationToken::new()];
    let cancellation = PlatformCancellationSet::from_tokens(tokens.clone());
    let outer = (cause == "deadline").then(|| Instant::now() + Duration::from_millis(120));
    let (stream, phase) = prepared_tls(
        &connector,
        ProbeIo {
            inner: client_io,
            observation: Arc::clone(&observation),
            interrupt: interrupted.then_some(IoSite::Write),
        },
        &cancellation,
        outer,
    );
    let original_deadline = phase.deadline();
    let mut handshake = Box::pin(connector.drive_native_tls(stream, phase, cancellation));
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    assert!(
        handshake
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let writes = observation.writes.load(Ordering::Acquire);
    let initial_wakes = wake.0.load(Ordering::Acquire);
    if interrupted {
        assert_eq!(observation.interruptions.load(Ordering::Acquire), 1);
        assert!(
            initial_wakes > 0,
            "Interrupted must arrange its own next poll"
        );
    } else {
        assert!(observation.write_pending.load(Ordering::Acquire) > 0);
    }
    match cause {
        "first" => tokens[0].cancel(),
        "second" => tokens[1].cancel(),
        "deadline" => {
            tokio::time::sleep_until(original_deadline.into()).await;
            tokio::task::yield_now().await;
        }
        "drop" => {}
        _ => unreachable!(),
    }
    let event_woke = wake.0.load(Ordering::Acquire) > initial_wakes;
    let result = if cause == "drop" {
        None
    } else {
        Some(tokio::time::timeout(OBSERVATION_BOUND, &mut handshake).await)
    };
    drop(handshake);
    // Release even an unexpected successfully returned stream before checking
    // peer EOF, so a failed control never retains the very owner it inspects.
    let verdict = match result {
        None => "dropped".to_owned(),
        Some(Ok(Err(RealityClientRuntimeError::Deadline(
            RealityClientDeadlineError::Cancelled {
                phase: RealityClientPhase::TlsHandshake,
            },
        )))) => "cancelled".to_owned(),
        Some(Ok(Err(RealityClientRuntimeError::Deadline(
            RealityClientDeadlineError::Expired {
                phase: RealityClientPhase::TlsHandshake,
            },
        )))) => "expired".to_owned(),
        other => format!("unexpected: {other:?}"),
    };
    let mut buffered_tls = Vec::new();
    let peer_closed =
        tokio::time::timeout(OBSERVATION_BOUND, peer_io.read_to_end(&mut buffered_tls)).await;
    assert!(matches!(peer_closed, Ok(Ok(_))), "{peer_closed:?}");
    assert_eq!(observation.drops.load(Ordering::Acquire), 1);
    assert_eq!(observation.writes.load(Ordering::Acquire), writes);
    if interrupted {
        assert_eq!(buffered_tls, [] as [u8; 0]);
    } else {
        assert_eq!(buffered_tls.first(), Some(&22));
        assert_eq!(buffered_tls.len(), 64);
    }
    assert_tls_rejection_verdict(cause, &verdict, event_woke, original_deadline);
    eprintln!(
        "NATIVE_REALITY_IO_REJECT cause={cause} interrupted={interrupted} original_helper=true no_retry_io=true owner_drops=1 peer_eof=true"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_reality_write_pending_cancel_deadline_and_drop_use_original_tls_owner() {
    for cause in ["first", "second", "deadline", "drop"] {
        rejected_tls_owner(cause, false).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_reality_interrupted_rechecks_cancel_and_original_deadline_before_retry() {
    for cause in ["first", "second", "deadline"] {
        rejected_tls_owner(cause, true).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_reality_ready_publication_rechecks_authorities_and_deadline() {
    for cause in ["normal", "first", "second", "deadline"] {
        let (listener, address) = listener();
        let (peer_ready, peer_handshake) = oneshot::channel();
        let peer = Peer::spawn(move |cancellation| -> io::Result<(bool, usize)> {
            let mut socket = accept(&listener, &cancellation)?;
            let mut tls = ServerConnection::new(ordinary_server(Some(b"h2"))).unwrap();
            while tls.is_handshaking() {
                tls.complete_io(&mut socket).map_err(|error| {
                    io::Error::new(error.kind(), format!("publication peer handshake: {error}"))
                })?;
            }
            let _ = peer_ready.send(());
            let mut stream = StreamOwned::new(tls, socket);
            let mut application = [0_u8; 1];
            let count = match stream.read(&mut application) {
                Ok(count) => count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    0
                }
                Err(error) => return Err(error),
            };
            Ok((!stream.conn.is_handshaking(), count))
        });
        let mut connector = connector(
            public_key(),
            None,
            deadlines(),
            PlatformNetwork::default(),
            ORDINARY_ROOT,
        );
        let (reached, mut publication) = oneshot::channel();
        let (release, released) = oneshot::channel();
        connector.native_publication_probe = Some(Arc::new(NativePublicationProbe {
            gate: Mutex::new(Some((reached, released))),
        }));
        let tokens = [CancellationToken::new(), CancellationToken::new()];
        let mut connecting = Box::pin(connector.connect_native(
            address,
            None,
            None,
            PlatformCancellationSet::from_tokens(tokens.clone()),
        ));
        let original_deadline = tokio::select! {
            deadline = &mut publication => deadline.expect("publication gate sender was dropped"),
            premature = &mut connecting => panic!("actual connect_native returned before publication gate: {premature:?}"),
            () = tokio::time::sleep(OBSERVATION_BOUND) => panic!("publication gate was not reached"),
        };
        let peer_completed = tokio::time::timeout(OBSERVATION_BOUND, peer_handshake).await;
        match cause {
            "normal" => {}
            "first" => tokens[0].cancel(),
            "second" => tokens[1].cancel(),
            "deadline" => tokio::time::sleep_until(original_deadline.into()).await,
            _ => unreachable!(),
        }
        release.send(()).unwrap();
        let result = tokio::time::timeout(OBSERVATION_BOUND, &mut connecting).await;
        drop(connecting);
        let verdict = match result {
            Ok(Ok(NativeRealityEstablished::WebPkiFallback(stream))) => {
                let intact = stream.negotiated_protocol_version() == Some(ProtocolVersion::TLSv1_3)
                    && stream.negotiated_alpn() == Some(&b"h2"[..]);
                drop(stream);
                if intact {
                    "published"
                } else {
                    "wrong-negotiation"
                }
            }
            Ok(Err(RealityClientRuntimeError::Deadline(
                RealityClientDeadlineError::Cancelled {
                    phase: RealityClientPhase::TlsHandshake,
                },
            ))) => "cancelled",
            Ok(Err(RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Expired {
                phase: RealityClientPhase::TlsHandshake,
            }))) => "expired",
            other => {
                drop(other);
                "unexpected"
            }
        };
        let closed = peer.join();
        assert!(
            matches!(peer_completed, Ok(Ok(()))),
            "peer handshake did not finish: {closed:?}"
        );
        assert_eq!(closed.unwrap(), (true, 0));
        assert_publication_verdict(verdict, cause);
        eprintln!(
            "NATIVE_REALITY_PUBLICATION cause={cause} actual_connect_native=true peer_handshake_complete=true verdict={verdict} application_bytes=0"
        );
    }
}

fn assert_tls_rejection_verdict(
    cause: &str,
    verdict: &str,
    event_woke: bool,
    original_deadline: Instant,
) {
    match cause {
        "drop" => assert_eq!(verdict, "dropped"),
        "first" | "second" => {
            assert_eq!(verdict, "cancelled");
            assert!(event_woke);
        }
        "deadline" => {
            assert_eq!(verdict, "expired");
            assert!(Instant::now() >= original_deadline);
            assert!(
                event_woke,
                "the original helper timer must wake its Pending future"
            );
        }
        _ => unreachable!(),
    }
}

fn assert_publication_verdict(verdict: &str, cause: &str) {
    assert_eq!(
        verdict,
        match cause {
            "normal" => "published",
            "deadline" => "expired",
            _ => "cancelled",
        }
    );
}
