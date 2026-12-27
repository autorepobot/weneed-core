// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Common SOCKS observations and unchanged H1 public reports and adapters.

use std::fmt;
use std::io;
#[cfg(feature = "experimental-vless-raw-async")]
use std::time::Duration;
use std::time::Instant;

use crate::{SocksHandshakeError, SocksHandshakeIoError, SocksRelayDirection, SocksSessionError};
use weneed_socks_wire::SocksReplyCode;

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
use crate::native_socks_relay::{HandshakeCompletion, drive_handshake};

/// Fixed-size milestone observations, not a per-read/per-packet trace.
/// Submission is recovered from the native owner during final cleanup; its
/// callback can arrive later than other milestones. Always order by `at`, not
/// callback arrival, and never infer an I/O phase from callback order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncSocksSessionEvent {
    MethodReplyCommitted,
    PasswordReplyCommitted,
    /// Emitted exactly once even when the task is dropped during handshake.
    HandshakeFinished,
    UploadReady,
    ConnectReplyCommitted(SocksReplyCode),
    FirstApplicationSubmitted,
    FirstApplicationCommitted(SocksRelayDirection),
    DownlinkEofObserved,
    CancellationObserved,
    RelayFinished,
    CloseFinished,
    RelaySocketReadPendingStarted,
    RelaySocketReadPendingFinished,
    RelaySocketWritePendingStarted,
    RelaySocketWritePendingFinished,
}

/// Zero-cost erasure from any `O: AsyncSocksSessionObserver + ?Sized` to
/// `&dyn AsyncSocksSessionObserver` without altering generic caller bounds.
pub trait AsDynSocksSessionObserver {
    fn as_dyn_observer(&self) -> &(dyn AsyncSocksSessionObserver + '_);
}

impl<T: AsyncSocksSessionObserver> AsDynSocksSessionObserver for T {
    #[inline]
    fn as_dyn_observer(&self) -> &(dyn AsyncSocksSessionObserver + '_) {
        self
    }
}

/// Implementations are bounded, synchronous owner bookkeeping. They must not
/// block, panic, retain credentials, or open an unbounded event queue.
pub trait AsyncSocksSessionObserver: AsDynSocksSessionObserver + Send + Sync {
    #[cfg(any(test, feature = "test-support"))]
    fn test_connect_reply_failure_after(&self) -> Option<usize> {
        None
    }
    fn core_session_id(&self) -> Option<usize> {
        None
    }
    fn socks_peer_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }
    /// An active inbound transport timer that can end the pending read
    /// with distinct clean and undelivered outcomes.
    fn pending_upload_idle(&self) -> Option<std::time::Duration> {
        None
    }
    /// A pending read of the final transport delimiter can finish without
    /// admitting another application byte.
    fn pending_request_end_budget(&self) -> Option<std::time::Duration> {
        None
    }
    /// No partial datagram remains at the end of the request body.
    #[cfg(all(feature = "transport-xhttp", feature = "udp-relay"))]
    fn transport_datagrams_drained(&self) {}
    /// The request and response can end independently at a datagram boundary.
    #[cfg(feature = "udp-relay")]
    fn independent_datagram_reply(&self) -> bool {
        false
    }
    #[cfg(feature = "transport-ws")]
    fn observe_inbound_ws(&self, _snapshot: &crate::ws_transport::WsClosureSnapshot) {}
    #[cfg(feature = "transport-anytls")]
    fn observe_anytls_retirement(&self, _event: crate::anytls_inbound::WireRetirement) {}
    fn observe(&self, event: AsyncSocksSessionEvent, at: Instant);
}

#[cfg(feature = "experimental-vless-raw-async")]
impl AsyncSocksSessionObserver for crate::vless_raw_state::SessionRegistration {
    fn core_session_id(&self) -> Option<usize> {
        Some(self.id())
    }

    fn observe(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
}

impl AsyncSocksSessionObserver for () {
    fn observe(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncSocksSessionError {
    Session(SocksSessionError),
    AuthenticationExecutor(io::ErrorKind),
}

impl From<SocksSessionError> for AsyncSocksSessionError {
    fn from(error: SocksSessionError) -> Self {
        Self::Session(error)
    }
}

impl From<SocksHandshakeIoError> for AsyncSocksSessionError {
    fn from(error: SocksHandshakeIoError) -> Self {
        SocksSessionError::Handshake(error).into()
    }
}

impl From<SocksHandshakeError> for AsyncSocksSessionError {
    fn from(error: SocksHandshakeError) -> Self {
        SocksHandshakeIoError::Machine(error).into()
    }
}

impl fmt::Display for AsyncSocksSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(error) => fmt::Display::fmt(error, formatter),
            Self::AuthenticationExecutor(kind) => {
                write!(formatter, "SOCKS authentication executor failed: {kind:?}")
            }
        }
    }
}

impl std::error::Error for AsyncSocksSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Session(error) => Some(error),
            Self::AuthenticationExecutor(_) => None,
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncSocksSessionTimings {
    // All milestones are elapsed from admission, never refreshed deadlines.
    pub method_reply: Option<Duration>,
    pub password_reply: Option<Duration>,
    pub handshake_finished: Option<Duration>,
    pub upload_ready: Option<Duration>,
    pub connect_reply: Option<Duration>,
    /// Actual first application packet submission at the native owner. A
    /// write call that is cancelled before submission leaves this absent.
    pub first_upload_submitted: Option<Duration>,
    /// First successful application write on this session.
    pub first_upload: Option<Duration>,
    pub first_download: Option<Duration>,
    /// Natural downlink EOF, before joining an already-started upload write.
    pub downlink_eof: Option<Duration>,
    pub cancellation_observed: Option<Duration>,
    pub relay_finished: Option<Duration>,
    pub close_finished: Option<Duration>,
    pub close_duration: Option<Duration>,
    pub session_finished: Duration,
}

/// Observations at the first failed write in one relay direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AsyncSocksWriteFailure {
    pub kind: std::io::ErrorKind,
    pub offered: usize,
    /// Bytes accepted by earlier successful writes in this direction.
    pub committed_before: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncSocksDirectionCounters {
    pub pending_reads: usize,
    pub pending_writes: usize,
    pub first_write_failure: Option<AsyncSocksWriteFailure>,
    /// Maximum bytes actually awaiting output after a read or pipeline handoff.
    pub buffered_bytes_peak: usize,
    /// Bytes removed from this direction's input, including the SOCKS prefix.
    pub read_bytes: u64,
    /// Bytes whose corresponding output write returned success.
    pub committed_bytes: u64,
    pub reads: u64,
    pub writes: u64,
    pub partial_reads: u64,
    pub partial_writes: u64,
    pub first_committed: Option<Instant>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncSocksSessionCounters {
    pub handshake_read_bytes: u64,
    pub handshake_write_bytes: u64,
    pub handshake_partial_reads: u64,
    pub handshake_partial_writes: u64,
    pub connect_reply_bytes: u64,
    pub connect_reply_partial_writes: u64,
    pub pipeline_bytes: usize,
    pub pipeline_committed: usize,
    pub uplink: AsyncSocksDirectionCounters,
    pub downlink: AsyncSocksDirectionCounters,
}

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};
    use crate::native_socks_relay::SocksReplyContext;
    use crate::native_socks_transport::NativeFrontendReport;
    use crate::socks_raw_async_session::AsyncRawSocksSessionReport;

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use weneed_config_adapter::{InboundHandlerPlan, parse_native_config_json};
    use weneed_reality_server_flight::CancellationToken;

    use super::{
        AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
        HandshakeCompletion, drive_handshake,
    };
    use crate::{SocksHandshakeIoError, SocksHandshakeResponsePhase, SocksSessionError};

    struct ScriptedIo {
        input: VecDeque<u8>,
        read_limit: usize,
        output: Vec<u8>,
        fail_write_after: Option<usize>,
    }

    impl ScriptedIo {
        fn new(input: &[u8], read_limit: usize) -> Self {
            Self {
                input: input.iter().copied().collect(),
                read_limit,
                output: Vec::new(),
                fail_write_after: None,
            }
        }
    }

    impl AsyncRead for ScriptedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let count = self
                .input
                .len()
                .min(self.read_limit)
                .min(output.remaining());
            for _ in 0..count {
                output.put_slice(&[self.input.pop_front().unwrap()]);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptedIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self
                .fail_write_after
                .is_some_and(|limit| self.output.len() >= limit)
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "private fixture failure",
                )));
            }
            let count = input.len().min(1);
            self.output.extend_from_slice(&input[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Default)]
    struct Observer(Mutex<Vec<AsyncSocksSessionEvent>>);

    impl AsyncSocksSessionObserver for Observer {
        fn observe(&self, event: AsyncSocksSessionEvent, _at: Instant) {
            self.0.lock().unwrap().push(event);
        }
    }

    struct OwnedInbound(weneed_config_adapter::CoreConfigPlan);

    impl std::ops::Deref for OwnedInbound {
        type Target = InboundHandlerPlan;

        fn deref(&self) -> &Self::Target {
            &self.0.inbounds()[0]
        }
    }

    fn plan() -> OwnedInbound {
        OwnedInbound(
            parse_native_config_json(
                r#"{
                    "general":{"schema":{"major":1,"minor":0}},
                    "inbound":[{
                        "tag":"socks-in",
                        "protocol":"socks",
                        "listen":{"address":"127.0.0.1","port":1080},
                        "settings":{"versions":["5"],"udpRelay":false}
                    }],
                    "outbound":[{"tag":"direct","protocol":"direct"}],
                    "route":{"final":"direct"}
                }"#,
            )
            .unwrap(),
        )
    }

    fn no_auth_request() -> Vec<u8> {
        [5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80].to_vec()
    }

    #[tokio::test]
    async fn async_handshake_commits_partial_method_before_exact_pipeline_handoff() {
        let plan = plan();
        let mut request = no_auth_request();
        request.extend_from_slice(b"exact-once");
        let mut io = ScriptedIo::new(&request, usize::MAX);
        let cancellation = CancellationToken::new();
        let observer = Observer::default();
        let admitted = Instant::now();
        let mut report = AsyncRawSocksSessionReport::new_report();
        let pending = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(1),
                admitted_at: admitted,
                cancellation: &cancellation,
                observer: &observer,
            },
            &mut report,
        )
        .await
        .unwrap();
        assert_eq!(io.output, [5, 0]);
        assert_eq!(pending.initial_payload(), b"exact-once");
        assert_eq!(report.counters.handshake_write_bytes, 2);
        assert_eq!(report.counters.handshake_partial_writes, 1);
        assert_eq!(
            *observer.0.lock().unwrap(),
            [AsyncSocksSessionEvent::MethodReplyCommitted]
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_native_method_reply_and_delayed_prefix_use_the_original_socket() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::{TcpListener, TcpStream};
        for _ in 0..3 {
            for zero_send_buffer in [false, true] {
                tokio::time::timeout(Duration::from_secs(5), async {
                    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
                    let address = listener.local_addr().unwrap();
                    let (peer, accepted) =
                        tokio::join!(TcpStream::connect(address), listener.accept());
                    let mut peer = peer.unwrap();
                    let (mut socket, _) = accepted.unwrap();
                    peer.set_nodelay(true).unwrap();
                    if zero_send_buffer {
                        let options = socket2::SockRef::from(&socket);
                        options.set_send_buffer_size(0).unwrap();
                        assert_eq!(options.send_buffer_size().unwrap(), 0);
                    }
                    let (handoff, released) = tokio::sync::oneshot::channel();
                    let server = async {
                        let plan = plan();
                        let observer = Observer::default();
                        let mut report = AsyncRawSocksSessionReport::new_report();
                        let admitted = Instant::now();
                        let pending = drive_handshake(
                            &mut socket,
                            plan.socks().unwrap(),
                            false,
                            None,
                            SocksReplyContext {
                                deadline: admitted + Duration::from_secs(3),
                                admitted_at: admitted,
                                cancellation: &CancellationToken::new(),
                                observer: &observer,
                            },
                            &mut report,
                        )
                        .await
                        .unwrap();
                        assert_eq!(pending.port(), 80);
                        let mut prefix = pending.initial_payload().to_vec();
                        assert!(b"pref".starts_with(&prefix));
                        let consumed = prefix.len();
                        prefix.resize(4, 0);
                        socket.read_exact(&mut prefix[consumed..]).await.unwrap();
                        assert_eq!(&prefix, b"pref");
                        handoff.send(()).unwrap();
                        let mut marker = [0; 4];
                        socket.read_exact(&mut marker).await.unwrap();
                        assert_eq!(&marker, b"late");
                        socket.write_all(&marker).await.unwrap();
                        assert_eq!(report.counters.handshake_write_bytes, 2);
                        assert_eq!(
                            *observer.0.lock().unwrap(),
                            [AsyncSocksSessionEvent::MethodReplyCommitted]
                        );
                    };
                    let client = async {
                        peer.write_all(&[5, 1]).await.unwrap();
                        peer.write_all(&[0]).await.unwrap();
                        let mut reply = [0; 2];
                        peer.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply, [5, 0]);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        peer.write_all(&[5, 1, 0, 1, 127]).await.unwrap();
                        peer.write_all(&[0, 0, 1, 0, 80, b'p', b'r', b'e', b'f'])
                            .await
                            .unwrap();
                        released.await.unwrap();
                        peer.write_all(b"late").await.unwrap();
                        let mut answer = [0; 4];
                        peer.read_exact(&mut answer).await.unwrap();
                        assert_eq!(&answer, b"late");
                    };
                    tokio::join!(server, client);
                })
                .await
                .expect("Windows method/prefix delivery stalled");
            }
        }
    }

    #[tokio::test]
    async fn stalled_socket_handshake_resumes_or_observes_caller_cancellation() {
        use tokio::io::AsyncWriteExt as _;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for cancel in [false, true] {
            let mut peer = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let plan = plan();
            let cancellation = CancellationToken::new();
            let admitted = Instant::now();
            let mut report = AsyncRawSocksSessionReport::new_report();
            let handshake = drive_handshake(
                &mut socket,
                plan.socks().unwrap(),
                false,
                None,
                SocksReplyContext {
                    deadline: admitted + Duration::from_secs(5),
                    admitted_at: admitted,
                    cancellation: &cancellation,
                    observer: &(),
                },
                &mut report,
            );
            tokio::pin!(handshake);
            tokio::select! {
                biased;
                result = &mut handshake => panic!("empty socket completed early: {result:?}"),
                () = tokio::task::yield_now() => {}
            }
            if cancel {
                cancellation.cancel();
                assert!(matches!(
                    handshake.await,
                    Err(AsyncSocksSessionError::Session(SocksSessionError::Handshake(
                        SocksHandshakeIoError::Cancelled
                    )))
                ));
            } else {
                peer.write_all(&no_auth_request()).await.unwrap();
                assert_eq!(handshake.await.unwrap().port(), 80);
            }
        }
    }

    #[tokio::test]
    async fn async_handshake_accepts_single_byte_fragmentation() {
        let plan = plan();
        let mut io = ScriptedIo::new(&no_auth_request(), 1);
        let admitted = Instant::now();
        let mut report = AsyncRawSocksSessionReport::new_report();
        let pending = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(1),
                admitted_at: admitted,
                cancellation: &CancellationToken::new(),
                observer: &(),
            },
            &mut report,
        )
        .await
        .unwrap();
        assert_eq!(pending.port(), 80);
        assert_eq!(pending.initial_payload(), [] as [u8; 0]);
        assert_eq!(report.counters.handshake_read_bytes, 13);
        assert_eq!(io.output, [5, 0]);
    }

    #[tokio::test]
    async fn async_handshake_partial_reply_failure_keeps_committed_prefix_and_redacts_io() {
        let plan = plan();
        let mut io = ScriptedIo::new(&no_auth_request(), usize::MAX);
        io.fail_write_after = Some(1);
        let admitted = Instant::now();
        let mut report = AsyncRawSocksSessionReport::new_report();
        let error = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(1),
                admitted_at: admitted,
                cancellation: &CancellationToken::new(),
                observer: &(),
            },
            &mut report,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AsyncSocksSessionError::Session(SocksSessionError::Handshake(
                SocksHandshakeIoError::Write {
                    phase: SocksHandshakeResponsePhase::Method,
                    committed: 1,
                    kind: io::ErrorKind::BrokenPipe
                }
            ))
        );
        assert_eq!(io.output, [5]);
        assert_eq!(report.counters.handshake_write_bytes, 1);
        assert!(!error.to_string().contains("private fixture"));
    }

    #[tokio::test]
    async fn async_handshake_cancellation_and_expired_admission_precede_input() {
        let plan = plan();
        let mut io = ScriptedIo::new(&no_auth_request(), usize::MAX);
        let admitted = Instant::now();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut report = AsyncRawSocksSessionReport::new_report();
        let result = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(1),
                admitted_at: admitted,
                cancellation: &cancellation,
                observer: &(),
            },
            &mut report,
        )
        .await;
        assert!(matches!(
            result,
            Err(AsyncSocksSessionError::Session(
                SocksSessionError::Handshake(SocksHandshakeIoError::Cancelled)
            ))
        ));
        let result = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted,
                admitted_at: admitted,
                cancellation: &CancellationToken::new(),
                observer: &(),
            },
            &mut report,
        )
        .await;
        assert!(matches!(
            result,
            Err(AsyncSocksSessionError::Session(
                SocksSessionError::Handshake(SocksHandshakeIoError::DeadlineExceeded)
            ))
        ));
        assert_eq!(io.input.len(), 13);
        assert_eq!(io.output, [] as [u8; 0]);
    }

    #[tokio::test]
    async fn dropping_a_pending_handshake_releases_its_phase_owner_once() {
        let plan = plan();
        let observer = Observer::default();
        let mut report = AsyncRawSocksSessionReport::new_report();
        let (mut client, _peer) = tokio::io::duplex(32);
        let admitted = Instant::now();
        let cancellation = CancellationToken::new();
        let mut job = Box::pin(async {
            let _completion = HandshakeCompletion(&observer);
            drive_handshake(
                &mut client,
                plan.socks().unwrap(),
                false,
                None,
                SocksReplyContext {
                    deadline: admitted + Duration::from_secs(1),
                    admitted_at: admitted,
                    cancellation: &cancellation,
                    observer: &observer,
                },
                &mut report,
            )
            .await
        });
        assert!(
            std::future::poll_fn(|context| Poll::Ready(job.as_mut().poll(context).is_pending()))
                .await
        );
        drop(job);
        assert_eq!(
            *observer.0.lock().unwrap(),
            [AsyncSocksSessionEvent::HandshakeFinished]
        );
    }
}
