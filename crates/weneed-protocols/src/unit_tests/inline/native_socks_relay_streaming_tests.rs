// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::directions::{
    UploadReadEnd, UploadRelayControl, UploadStopPolicy, relay_upload_with_policy_and_monitor,
};
#[cfg(feature = "transport-ws")]
use super::streaming::streaming_close_timeout;
use super::*;
use crate::native_socks_transport::UploadEndObservation;
use crate::socks_async_session::AsyncSocksDirectionCounters;
use crate::socks_handshake::SocksReplyVersion;
#[cfg(feature = "transport-ws")]
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use weneed_socks_wire::SocksReplyCode;

#[tokio::test(start_paused = true)]
async fn ordinary_activity_extends_idle_without_waking_the_relay_but_eof_wakes_it() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Wake, Waker};

    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let policy = AsyncPolicyMonitor::new(
        None,
        Some(crate::connection_policy::EffectiveStreamTimeouts {
            conn_idle: Some(Duration::from_secs(5)),
            uplink_only: Some(Duration::ZERO),
            downlink_only: None,
            udp_idle: None,
            buffer_bytes: ASYNC_SOCKS_RELAY_BUFFER_BYTES,
            live_counters: None,
        }),
    );
    // A fresh read must keep the relay alive past the original idle deadline.
    tokio::time::advance(Duration::from_secs(10)).await;
    policy.record_activity();
    let flag = Arc::new(WakeFlag::default());
    let waker = Waker::from(Arc::clone(&flag));
    let mut wait = std::pin::pin!(policy.wait_cancelled_or_timed_out());
    assert!(wait.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    for _ in 0..64 {
        policy.record_activity();
    }
    assert!(!flag.0.load(Ordering::Acquire));

    // EOF can shorten the deadline. A zero-duration half-close budget expires immediately.
    policy.record_eof(crate::SocksRelayDirection::Downlink);
    assert!(flag.0.load(Ordering::Acquire));
    policy.record_activity();
    tokio::time::timeout(Duration::from_secs(1), wait)
        .await
        .expect("zero uplink_only budget expires promptly");
}

#[tokio::test(start_paused = true)]
async fn half_close_idle_timeouts_refresh_on_activity_and_expire_when_silent() {
    for (eof_dir, uplink_only, downlink_only) in [
        (
            crate::SocksRelayDirection::Downlink,
            Some(Duration::from_millis(120)),
            None,
        ),
        (
            crate::SocksRelayDirection::Uplink,
            None,
            Some(Duration::from_millis(120)),
        ),
    ] {
        let policy = AsyncPolicyMonitor::new(
            None,
            Some(crate::connection_policy::EffectiveStreamTimeouts {
                conn_idle: Some(Duration::from_secs(10)),
                uplink_only,
                downlink_only,
                udp_idle: None,
                buffer_bytes: ASYNC_SOCKS_RELAY_BUFFER_BYTES,
                live_counters: None,
            }),
        );
        // Drive both directions on the timer's monotonic clock. A busy
        // runner must not consume the idle budget between two test polls.
        tokio::time::advance(Duration::from_secs(2)).await;
        let wait = policy.wait_cancelled_or_timed_out();
        tokio::pin!(wait);
        policy.record_eof(eof_dir);
        for tick in 0..=6 {
            if tick != 0 {
                tokio::time::advance(Duration::from_millis(40)).await;
            }
            std::future::poll_fn(|cx| {
                assert!(
                    wait.as_mut().poll(cx).is_pending(),
                    "active half closed early ({eof_dir:?}, tick {tick})",
                );
                std::task::Poll::Ready(())
            })
            .await;
            if tick != 0 {
                policy.record_activity();
            }
        }

        let silent_at = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_millis(119)).await;
        std::future::poll_fn(|cx| {
            assert!(
                wait.as_mut().poll(cx).is_pending(),
                "the full idle period must follow the last activity ({eof_dir:?})",
            );
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::timeout_at(silent_at + Duration::from_secs(2), &mut wait)
            .await
            .expect("the half-close timer must expire before the connection idle timer");
        assert!(silent_at.elapsed() >= Duration::from_millis(120));
    }
}

#[derive(Default)]
struct FixtureData {
    uploaded: Vec<u8>,
    upload_ends: usize,
    closes: usize,
    skipped_graceful_close: bool,
    close_error: Option<io::ErrorKind>,
}

#[derive(Default)]
struct Fixture {
    data: Mutex<FixtureData>,
    upload_finished: Notify,
    end_policy: crate::native_socks_transport::StreamEndPolicy,
}

struct TestWriter(Arc<Fixture>);

#[tokio::test(start_paused = true)]
async fn idle_request_end_requires_an_actual_empty_suffix_and_preserves_revocation() {
    use super::idle_end::IdleEnd;
    use crate::{SocksRelayDirection, SocksRelayOperation};
    let limit = Duration::from_secs(1);
    for case in ["eof", "data", "pending", "cancelled", "outbound"] {
        let fixture = Arc::new(Fixture::default());
        let mut writer = TestWriter(Arc::clone(&fixture));
        let cancellation = CancellationToken::new();
        let ctx = SocksRelayContext {
            admitted_at: Instant::now(),
            cancellation: &cancellation,
            observer: &(),
            policy: None,
        };
        let (mut source, mut reader) = tokio::io::duplex(32);
        if case == "data" {
            source.write_all(b"x").await.expect("one byte after deadline");
        }
        if matches!(case, "eof" | "cancelled") {
            source.shutdown().await.expect("actual upload EOF");
        }
        if case == "cancelled" {
            cancellation.cancel();
        }
        let end = IdleEnd::new((case != "outbound").then_some(limit), Some(limit))
            .expect("late boundary enabled");
        let result = tokio::time::timeout(
            Duration::from_secs(60), end.finish(ctx, &mut reader, &mut writer)
        ).await.expect("finite wire deadline");
        match case {
            "data" => assert!(matches!(result, Err(SocksSessionError::RelayIo {
                direction: SocksRelayDirection::Uplink,
                operation: SocksRelayOperation::Read,
                kind: io::ErrorKind::InvalidData,
            }))),
            "eof" => assert!(matches!(result, Ok(Some((_, Some(_)))))),
            "outbound" => assert!(matches!(result, Ok(Some((_, None))))),
            _ => assert!(matches!(result, Ok(None))),
        }
        let state = fixture.data.lock().expect("observations");
        assert_eq!(state.upload_ends, usize::from(matches!(case, "eof" | "outbound")));
        assert_eq!(state.uploaded, [] as [u8; 0]);
    }
}

impl NativeSocksWrite for TestWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }
    fn write<'a>(
        &'a mut self,
        input: &'a [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        let count = input.len().min(2);
        self.0
            .data
            .lock()
            .unwrap()
            .uploaded
            .extend_from_slice(&input[..count]);
        std::future::ready(Ok(count))
    }
    fn close_session(&mut self) -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
        let mut data = self.0.data.lock().unwrap();
        data.closes += 1;
        std::future::ready(data.close_error.map_or(Ok(()), |kind| Err(kind.into())))
    }
    fn skip_graceful_close(&self) {
        self.0.data.lock().expect("close fixture").skipped_graceful_close = true;
    }
    fn abort_session(&self) {}
}

impl NativeStreamingWrite for TestWriter {
    type EndObservation = UploadEndObservation;

    fn end_policy(&self) -> crate::native_socks_transport::StreamEndPolicy {
        self.0.end_policy
    }

    fn finish_upload(
        &mut self,
    ) -> impl std::future::Future<Output = io::Result<UploadEndObservation>> + Send + '_ {
        self.0.data.lock().unwrap().upload_ends += 1;
        let observation = UploadEndObservation::MarkerAccepted { at: Instant::now() };
        self.0.upload_finished.notify_one();
        std::future::ready(Ok(observation))
    }
}

enum ReadMode {
    AfterUploadEnd,
    Immediate,
}

struct TestReader {
    fixture: Arc<Fixture>,
    mode: ReadMode,
    body_returned: bool,
}

impl NativeSocksRead for TestReader {
    async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
        if self.body_returned {
            return Ok(0);
        }
        if matches!(self.mode, ReadMode::AfterUploadEnd) {
            while self.fixture.data.lock().unwrap().upload_ends == 0 {
                self.fixture.upload_finished.notified().await;
            }
        }
        output[..8].copy_from_slice(b"download");
        self.body_returned = true;
        Ok(8)
    }
}

#[derive(Debug, Eq, PartialEq)]
enum TestEnd {
    Blocked,
    AddressRejected,
    Cancelled,
    StreamingClosed,
}

#[cfg(feature = "transport-xhttp")]
#[path = "../xhttp_upload_idle.rs"]
mod xhttp_upload_idle;

#[path = "../relay_pending_limits.rs"]
mod relay_pending_limits;

#[derive(Default)]
struct TestReport {
    counters: AsyncSocksSessionCounters,
    upload_eof: Option<Instant>,
    upload_end: Option<UploadEndObservation>,
    downlink_eof: Option<Instant>,
    cancellation_observed: bool,
    close_error: Option<io::ErrorKind>,
}

impl NativeFrontendReport for TestReport {
    type End = TestEnd;
    fn new_report() -> Self {
        Self::default()
    }
    fn counters_mut(&mut self) -> &mut AsyncSocksSessionCounters {
        &mut self.counters
    }
    fn observe(
        &mut self,
        event: AsyncSocksSessionEvent,
        _at: Instant,
        _admitted_at: Instant,
    ) -> bool {
        if event == AsyncSocksSessionEvent::CancellationObserved {
            return !std::mem::replace(&mut self.cancellation_observed, true);
        }
        true
    }
    fn record_protocol_id(&mut self, _id: Option<&str>) {}
    fn blocked() -> Self::End {
        TestEnd::Blocked
    }
    fn address_rejected() -> Self::End {
        TestEnd::AddressRejected
    }
    fn cancelled() -> Self::End {
        TestEnd::Cancelled
    }
    fn is_cancelled(end: &Self::End) -> bool {
        *end == TestEnd::Cancelled
    }
    fn set_result(&mut self, _value: Result<Self::End, AsyncSocksSessionError>) {}
    fn set_close_error(&mut self, kind: Option<io::ErrorKind>) {
        self.close_error = kind;
    }
    fn set_close_duration(&mut self, _duration: Duration) {}
    fn finish_session_time(&mut self, _duration: Duration) {}
    fn finish_relay(
        &mut self,
        downlink_eof_at: Option<Instant>,
        _at: Instant,
        _admitted_at: Instant,
    ) {
        self.downlink_eof = downlink_eof_at;
    }
}

impl CaptureNativeWrite<TestWriter> for TestReport {
    fn capture_write(
        &mut self,
        _writer: &TestWriter,
        _admitted_at: Instant,
    ) -> Option<Instant> {
        None
    }
}

impl StreamingRelayReport<TestWriter> for TestReport {
    fn upload_eof(&mut self, at: Instant, _admitted_at: Instant) {
        self.upload_eof = Some(at);
    }
    fn upload_finished(&mut self, observation: UploadEndObservation, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }
    fn streaming_closed() -> Self::End {
        TestEnd::StreamingClosed
    }
}

// This is a real TCP commit_reply producer control, not a real Core or H2
// session. The per-Core observer is wired separately.
struct PartialReplyObserver {
    prefix: Option<usize>,
    committed: std::sync::atomic::AtomicUsize,
}
impl AsyncSocksSessionObserver for PartialReplyObserver {
    fn test_connect_reply_failure_after(&self) -> Option<usize> {
        self.prefix
    }
    fn observe(&self, event: AsyncSocksSessionEvent, _: Instant) {
        if matches!(event, AsyncSocksSessionEvent::ConnectReplyCommitted(_)) {
            self.committed
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "deterministic loopback reply-writer seam; not real Core qualification"]
async fn actual_tcp_reply_prefix_failure_preserves_committed_bytes_and_no_success_event() {
    for prefix in [Some(0), Some(3), None] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted, connected) =
            tokio::join!(listener.accept(), tokio::net::TcpStream::connect(address));
        let (mut server, _) = accepted.unwrap();
        let mut client = connected.unwrap();
        drop(listener);
        let observer = PartialReplyObserver {
            prefix,
            committed: std::sync::atomic::AtomicUsize::new(0),
        };
        let mut report = TestReport::default();
        let admitted = Instant::now();
        let cancel = CancellationToken::new();
        let result = commit_reply(
            &mut server,
            SocksReplyVersion::V5,
            SocksReplyCode::Succeeded,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(15),
                admitted_at: admitted,
                cancellation: &cancel,
                observer: &observer,
            },
            &mut report,
        )
        .await;
        drop(server);
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), client.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        let expected =
            weneed_socks_wire::encode_connect_reply(SocksReplyCode::Succeeded, address);
        let count = prefix.unwrap_or(expected.as_slice().len());
        assert_eq!(received, expected.as_slice()[..count]);
        assert_eq!(report.counters.connect_reply_bytes, count as u64);
        assert_eq!(
            observer
                .committed
                .load(std::sync::atomic::Ordering::Acquire),
            usize::from(prefix.is_none())
        );
        if let Some(committed) = prefix {
            assert_eq!(
                result,
                Err(SocksSessionError::ReplyWrite {
                    code: SocksReplyCode::Succeeded,
                    committed,
                    kind: io::ErrorKind::BrokenPipe
                })
            );
        } else {
            assert_eq!(result, Ok(true));
        }
    }
}

async fn exercise_eof_order(upload_first: bool) {
    let fixture = Arc::new(Fixture::default());
    let mut writer = TestWriter(Arc::clone(&fixture));
    let mut reader = TestReader {
        fixture: Arc::clone(&fixture),
        mode: if upload_first {
            ReadMode::AfterUploadEnd
        } else {
            ReadMode::Immediate
        },
        body_returned: false,
    };
    let (mut application, frontend) = tokio::io::duplex(64);
    // Generic split is confined to the in-memory fixture. Production keeps
    // TcpStream's borrowed split and its original socket ownership.
    let (mut client_reader, mut client_writer) = tokio::io::split(frontend);
    let cancellation = CancellationToken::new();
    let admitted_at = Instant::now();
    let mut report = TestReport::default();
    let application = async {
        let mut response = Vec::new();
        if upload_first {
            application.write_all(b"body").await.unwrap();
            application.shutdown().await.unwrap();
            application.read_to_end(&mut response).await.unwrap();
        } else {
            // Upload waits until the relay shuts down its local write
            // direction after natural remote downlink EOF.
            application.read_to_end(&mut response).await.unwrap();
            application.write_all(b"body").await.unwrap();
            application.shutdown().await.unwrap();
        }
        response
    };
    let relay = relay_streaming_directions_with_policy_dyn(
        &mut client_reader,
        &mut client_writer,
        &mut reader,
        &mut writer,
        b"prefix",
        SocksRelayContext {
            admitted_at,
            cancellation: &cancellation,
            observer: &(),
            policy: None,
        },
        &mut report,
    );
    let (response, result) =
        std::pin::pin!(tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(application, relay)
        }))
        .await
        .expect("both streaming directions must finish");
    assert_eq!(response, b"download");
    assert_eq!(result, Ok(TestEnd::StreamingClosed));
    assert_eq!(fixture.data.lock().unwrap().uploaded, b"prefixbody");
    assert_eq!(fixture.data.lock().unwrap().upload_ends, 1);
    assert_eq!(fixture.data.lock().unwrap().closes, 0);
    assert_eq!(report.counters.pipeline_committed, 6);
    assert_eq!(report.counters.uplink.committed_bytes, 10);
    assert_eq!(report.counters.downlink.committed_bytes, 8);
    let eof_at = report.upload_eof.expect("local upload EOF");
    let UploadEndObservation::MarkerAccepted { at: marker_at } =
        report.upload_end.expect("actual marker admission")
    else {
        panic!("fixture cannot prove END_STREAM submission");
    };
    let downlink_at = report.downlink_eof.expect("natural downlink EOF");
    assert!(eof_at <= marker_at);
    if upload_first {
        assert!(marker_at <= downlink_at);
    } else {
        assert!(downlink_at <= eof_at);
    }
    assert_eq!(
        close_ready(&mut writer, result, &(), &mut report, admitted_at).await,
        Ok(TestEnd::StreamingClosed)
    );
    assert_eq!(fixture.data.lock().unwrap().closes, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn interrupted_relay_skips_graceful_close_and_retains_primary_outcome() {
    let fixture = Arc::new(Fixture::default());
    fixture.data.lock().expect("close fixture").close_error = Some(io::ErrorKind::TimedOut);
    let mut writer = TestWriter(Arc::clone(&fixture));
    let mut report = TestReport::default();
    let outcome = close_ready(&mut writer, Ok(TestEnd::Cancelled), &(), &mut report, Instant::now()).await;
    assert_eq!(outcome, Ok(TestEnd::Cancelled));
    assert_eq!(report.close_error, None);
    assert!(fixture.data.lock().expect("close fixture").skipped_graceful_close);
    let error = SocksSessionError::RelayIo {
        direction: crate::SocksRelayDirection::Downlink,
        operation: crate::SocksRelayOperation::Read,
        kind: io::ErrorKind::ConnectionReset,
    };
    let outcome = close_ready(&mut writer, Err(error), &(), &mut report, Instant::now()).await;
    assert!(matches!(outcome, Err(SocksSessionError::RelayIo {
        direction: crate::SocksRelayDirection::Downlink,
        kind: io::ErrorKind::ConnectionReset, ..
    })));
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_upload_eof_finishes_upload_then_receives_downlink_and_pipeline_once() {
    std::pin::pin!(exercise_eof_order(true)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_downlink_eof_shuts_socket_write_and_retains_upload_and_pipeline_once() {
    std::pin::pin!(exercise_eof_order(false)).await;
}

struct FirstPayloadTestWriter {
    writes: Vec<Vec<u8>>,
    wait: Option<Duration>,
}

impl NativeSocksWrite for FirstPayloadTestWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }
    fn write<'a>(
        &'a mut self,
        input: &'a [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        self.writes.push(input.to_vec());
        std::future::ready(Ok(input.len()))
    }
    fn first_payload_wait(&self) -> Option<Duration> {
        self.wait
    }
    fn close_session(&mut self) -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
        std::future::ready(Ok(()))
    }
    fn abort_session(&self) {}
}

async fn exercise_first_payload_wait(delay: Duration) -> Vec<Vec<u8>> {
    let (mut application, mut frontend) = tokio::io::duplex(64);
    let mut writer = FirstPayloadTestWriter {
        writes: Vec::new(),
        wait: Some(Duration::from_millis(10)),
    };
    let stop = CancellationToken::new();
    let mut counters = AsyncSocksDirectionCounters::default();
    let mut pipeline = 0;
    let upload = relay_upload_with_policy_and_monitor(
        &mut frontend,
        &mut writer,
        b"",
        &mut counters,
        &mut pipeline,
        UploadRelayControl {
            observer: &(),
            stop_reads: Some(&stop),
            policy: UploadStopPolicy::StopAdmissions,
            monitor: None,
        },
    );
    let application = async move {
        tokio::time::sleep(delay).await;
        application.write_all(b"body").await.unwrap();
        application.shutdown().await.unwrap();
    };
    let (end, ()) = tokio::time::timeout(
        Duration::from_secs(2),
        Box::pin(async { tokio::join!(upload, application) }),
    )
    .await
    .unwrap();
    assert!(end.unwrap() == UploadReadEnd::FrontendEof);
    assert_eq!(counters.reads, 2);
    assert_eq!(counters.writes, 1);
    assert_eq!(counters.committed_bytes, 4);
    writer.writes
}

#[tokio::test(flavor = "current_thread")]
async fn first_payload_wait_is_one_shot_and_data_wins_before_timeout() {
    assert_eq!(
        Box::pin(exercise_first_payload_wait(Duration::from_millis(40))).await,
        vec![b"".to_vec(), b"body".to_vec()]
    );
    assert_eq!(
        Box::pin(exercise_first_payload_wait(Duration::ZERO)).await,
        vec![b"body".to_vec()]
    );
}

struct OwnedWriteGate {
    uploaded: Vec<u8>,
    calls: usize,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl NativeSocksWrite for OwnedWriteGate {
    fn session_id(&self) -> Option<&str> {
        None
    }
    async fn write<'a>(&'a mut self, input: &'a [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.calls == 2 {
            self.entered.notify_one();
            self.release.notified().await;
        }
        let count = input.len().min(2);
        self.uploaded.extend_from_slice(&input[..count]);
        Ok(count)
    }
    fn close_session(&mut self) -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
        std::future::ready(Ok(()))
    }
    fn abort_session(&self) {}
}

#[tokio::test]
#[allow(
    clippy::large_futures,
    reason = "Keep the owned read buffer and independently gated write in the same deterministic test future"
)]
async fn whole_close_stop_drains_owned_pipeline_and_read_buffer_without_fake_frontend_eof() {
    for initial in [false, true] {
        for policy in [
            UploadStopPolicy::StopAdmissions,
            UploadStopPolicy::DrainOwned,
        ] {
            let (mut application, mut frontend) = tokio::io::duplex(64);
            if !initial {
                application.write_all(b"abcdef").await.unwrap();
            }
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let mut writer = OwnedWriteGate {
                uploaded: Vec::new(),
                calls: 0,
                entered: entered.clone(),
                release: release.clone(),
            };
            let stop = CancellationToken::new();
            let mut counters = AsyncSocksDirectionCounters::default();
            let mut pipeline = 0;
            let upload = relay_upload_with_policy_and_monitor(
                &mut frontend,
                &mut writer,
                if initial { b"abcdef" } else { b"" },
                &mut counters,
                &mut pipeline,
                UploadRelayControl {
                    observer: &(),
                    stop_reads: Some(&stop),
                    policy,
                    monitor: None,
                },
            );
            let control = async {
                entered.notified().await;
                // The same upload future already owns the current write.
                stop.cancel();
                release.notify_one();
            };
            let (end, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(upload, control)
            })
            .await
            .unwrap();
            assert!(end.unwrap() == UploadReadEnd::Stopped);
            let expected: &[u8] = if policy == UploadStopPolicy::DrainOwned {
                b"abcdef"
            } else {
                b"abcd"
            };
            assert_eq!(writer.uploaded, expected);
            assert_eq!(
                counters.committed_bytes,
                u64::try_from(expected.len()).unwrap()
            );
            assert_eq!(pipeline, if initial { expected.len() } else { 0 });
            assert_eq!(counters.reads, u64::from(!initial));
            // Keep the source's write direction open throughout the test;
            // Stopped is not a zero-byte frontend read or its EOF event.
            application.write_all(b"still open").await.unwrap();
        }
    }
}

#[cfg(feature = "transport-ws")]
mod ws_budget_tests {
    use super::*;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    const BODY: &[u8] = b"abcdef";

    struct BudgetWriter {
        budget: crate::ws_transport::WsCloseBudget,
        accepted: Vec<u8>,
        entered: Arc<Notify>,
    }

    impl NativeSocksWrite for BudgetWriter {
        fn session_id(&self) -> Option<&str> {
            None
        }
        async fn write<'a>(&'a mut self, input: &'a [u8]) -> io::Result<usize> {
            if !self.accepted.is_empty() {
                self.entered.notify_one();
                return std::future::pending().await;
            }
            let count = input.len().min(2);
            self.accepted.extend_from_slice(&input[..count]);
            Ok(count)
        }
        fn close_session(
            &mut self,
        ) -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
            std::future::ready(Ok(()))
        }
        fn abort_session(&self) {}
    }

    impl NativeStreamingWrite for BudgetWriter {
        type EndObservation = UploadEndObservation;
        fn end_policy(&self) -> crate::native_socks_transport::StreamEndPolicy {
            crate::native_socks_transport::StreamEndPolicy::WholeSession
        }
        fn end_watch(&self) -> crate::native_socks_transport::StreamEndWatch {
            crate::native_socks_transport::StreamEndWatch::WebSocket(self.budget.clone())
        }
        fn finish_upload(
            &mut self,
        ) -> impl std::future::Future<Output = io::Result<UploadEndObservation>> + Send + '_ {
            std::future::poll_fn(|_| panic!("no frontend EOF or complete upload was observed"))
        }
    }

    struct BudgetReader(bool);

    impl NativeSocksRead for BudgetReader {
        async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.0) {
                output[..BODY.len()].copy_from_slice(BODY);
                Ok(BODY.len())
            } else {
                std::future::pending().await
            }
        }
    }

    struct PendingApplication {
        accepted: Vec<u8>,
        entered: Arc<Notify>,
    }

    impl AsyncWrite for PendingApplication {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if !this.accepted.is_empty() {
                this.entered.notify_one();
                return Poll::Pending;
            }
            let count = input.len().min(2);
            this.accepted.extend_from_slice(&input[..count]);
            Poll::Ready(Ok(count))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            panic!("the application has not received the complete downlink")
        }
    }

    impl CaptureNativeWrite<BudgetWriter> for TestReport {
        fn capture_write(&mut self, _: &BudgetWriter, _: Instant) -> Option<Instant> {
            None
        }
    }

    impl StreamingRelayReport<BudgetWriter> for TestReport {
        fn upload_eof(&mut self, at: Instant, _: Instant) {
            self.upload_eof = Some(at);
        }
        fn upload_finished(&mut self, observation: UploadEndObservation, _: Instant) {
            self.upload_end = Some(observation);
        }
        fn streaming_closed() -> Self::End {
            TestEnd::StreamingClosed
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::large_futures,
        reason = "Keep the actual generic streaming policy and both buffers in one task"
    )]
    async fn client_whole_close_budget_bounds_pending_upload_and_application_write() {
        for application_blocked in [false, true] {
            let (io, _peer) = tokio::io::duplex(1);
            let owner = crate::ws_transport::WsStream::from_upgraded(
                io,
                crate::ws_transport::WsRole::Client,
                crate::ws_transport::WsOptions {
                    host: "client-budget.test".into(),
                    close_timeout: Duration::from_millis(120),
                    ..crate::ws_transport::WsOptions::default()
                },
                Vec::new(),
                Vec::new(),
                CancellationToken::new(),
            )
            .unwrap();
            let (_facade, maintenance) = crate::ws_transport::shared_with_maintenance(owner);
            let budget = maintenance.close_budget();
            let entered = Arc::new(Notify::new());
            let mut writer = BudgetWriter {
                budget: budget.clone(),
                accepted: Vec::new(),
                entered: entered.clone(),
            };
            let mut reader = BudgetReader(application_blocked);
            let mut application = PendingApplication {
                accepted: Vec::new(),
                entered: entered.clone(),
            };
            let (_source, mut frontend) = tokio::io::duplex(1);
            let mut report = TestReport::default();
            let cancellation = CancellationToken::new();
            // Only the test controller is spawned. Production retains
            // its original borrowed futures and no per-session worker.
            let mut control = tokio::spawn(async move {
                entered.notified().await;
                budget.begin()
            });
            let result = tokio::time::timeout(
                Duration::from_millis(700),
                relay_streaming_directions_with_policy_dyn(
                    &mut frontend,
                    &mut application,
                    &mut reader,
                    &mut writer,
                    if application_blocked { b"" } else { BODY },
                    SocksRelayContext {
                        admitted_at: Instant::now(),
                        cancellation: &cancellation,
                        observer: &(),
                        policy: None,
                    },
                    &mut report,
                ),
            )
            .await;
            let returned_at = Instant::now();
            let first = if let Ok(result) =
                tokio::time::timeout(Duration::from_secs(1), &mut control).await
            {
                result.unwrap()
            } else {
                control.abort();
                let _ = control.await;
                panic!("the fixture never reached its pending-write barrier");
            };
            assert_eq!(result.unwrap().unwrap_err(), streaming_close_timeout());
            assert!(
                returned_at >= first && returned_at < first + Duration::from_millis(200),
                "production must wake on D independently of the apparatus watchdog"
            );
            assert_eq!(
                writer.accepted,
                if application_blocked { b"" } else { &BODY[..2] }
            );
            assert_eq!(
                application.accepted,
                if application_blocked { &BODY[..2] } else { b"" }
            );
            assert!(
                report.upload_eof.is_none()
                    && report.upload_end.is_none()
                    && report.downlink_eof.is_none()
            );
            assert!(!report.cancellation_observed);
        }
    }

    struct IdleWsWriter;

    impl NativeSocksWrite for IdleWsWriter {
        fn session_id(&self) -> Option<&str> {
            None
        }
        fn write<'a>(
            &'a mut self,
            input: &'a [u8],
        ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
            std::future::ready(Ok(input.len()))
        }
        fn close_session(
            &mut self,
        ) -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
            std::future::ready(Ok(()))
        }
        fn abort_session(&self) {}
    }

    impl NativeStreamingWrite for IdleWsWriter {
        type EndObservation = UploadEndObservation;
        fn end_policy(&self) -> crate::native_socks_transport::StreamEndPolicy {
            crate::native_socks_transport::StreamEndPolicy::WholeSession
        }
        fn finish_upload(
            &mut self,
        ) -> impl std::future::Future<Output = io::Result<UploadEndObservation>> + Send + '_ {
            std::future::ready(Ok(UploadEndObservation::MarkerAccepted {
                at: Instant::now(),
            }))
        }
    }

    impl CaptureNativeWrite<IdleWsWriter> for TestReport {
        fn capture_write(&mut self, _: &IdleWsWriter, _: Instant) -> Option<Instant> {
            None
        }
    }

    impl StreamingRelayReport<IdleWsWriter> for TestReport {
        fn upload_eof(&mut self, at: Instant, _: Instant) {
            self.upload_eof = Some(at);
        }
        fn upload_finished(&mut self, observation: UploadEndObservation, _: Instant) {
            self.upload_end = Some(observation);
        }
        fn streaming_closed() -> Self::End {
            TestEnd::StreamingClosed
        }
    }

    struct CancelDuringClientWsRead<R> {
        inner: R,
        cancellation: CancellationToken,
        prior_error: Option<io::Error>,
        triggered: bool,
    }

    impl<R: tokio::io::AsyncRead + Unpin + Send> NativeSocksRead for CancelDuringClientWsRead<R> {
        async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if !self.triggered {
                self.triggered = true;
                // The biased cancellation arm has already returned Pending in this poll.
                // Cancelling here exercises a real WS poll observing cancellation inline.
                let prior = self.prior_error.take();
                self.cancellation.cancel();
                if let Some(error) = prior {
                    return Err(error);
                }
            }
            self.inner.read(output).await
        }
    }

    async fn run_client_ws_cancel_race_case(
        prior_error: Option<io::Error>,
        expected_error_kind: Option<io::ErrorKind>,
    ) {
        let cancellation = CancellationToken::new();
        let (carrier, _peer) = tokio::io::duplex(64);
        let owner = crate::ws_transport::WsStream::from_upgraded(
            carrier,
            crate::ws_transport::WsRole::Client,
            crate::ws_transport::WsOptions {
                host: "client-cancel.test".into(),
                ..crate::ws_transport::WsOptions::default()
            },
            Vec::new(),
            Vec::new(),
            cancellation.clone(),
        )
        .unwrap();
        let (facade, mut maintenance) = crate::ws_transport::shared_with_maintenance(owner);
        let (ws_read, _ws_write) = tokio::io::split(facade);
        let mut reader = CancelDuringClientWsRead {
            inner: ws_read,
            cancellation: cancellation.clone(),
            prior_error,
            triggered: false,
        };
        let mut writer = IdleWsWriter;
        let (_app, mut frontend_read) = tokio::io::duplex(64);
        let mut frontend_write = tokio::io::sink();
        let mut report = TestReport::default();
        let result = relay_streaming_directions_with_policy_dyn(
            &mut frontend_read,
            &mut frontend_write,
            &mut reader,
            &mut writer,
            b"",
            SocksRelayContext {
                admitted_at: Instant::now(),
                cancellation: &cancellation,
                observer: &(),
                policy: None,
            },
            &mut report,
        )
        .await;
        assert!(cancellation.is_cancelled());
        if let Some(kind) = expected_error_kind {
            assert_eq!(
                result,
                Err(SocksSessionError::RelayIo {
                    direction: crate::SocksRelayDirection::Downlink,
                    operation: crate::SocksRelayOperation::Read,
                    kind,
                })
            );
            assert!(!report.cancellation_observed);
        } else {
            assert_eq!(result, Ok(TestEnd::Cancelled));
            assert!(report.cancellation_observed);
            let retirement = maintenance.join_retirement().await;
            let failure = retirement.snapshot.first_failure.as_ref().unwrap();
            assert_eq!(
                failure.operation,
                crate::ws_transport::WsFailureOperation::Cancelled
            );
            assert_eq!(
                failure.error.source,
                crate::ws_transport::WsRetirementErrorSource::Cancelled
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::large_futures,
        reason = "Keep the streaming relay future inline to test biased select poll ordering"
    )]
    async fn client_ws_cancel_inside_io_poll_preserves_cancelled_termination() {
        run_client_ws_cancel_race_case(None, None).await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::large_futures,
        reason = "Keep the streaming relay future inline to test biased select poll ordering"
    )]
    async fn client_ws_cancel_after_prior_error_or_untyped_text_keeps_relay_error() {
        run_client_ws_cancel_race_case(
            Some(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "original relay read failed before cancellation",
            )),
            Some(io::ErrorKind::ConnectionReset),
        )
        .await;
        run_client_ws_cancel_race_case(
            Some(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "WS connection cancelled",
            )),
            Some(io::ErrorKind::ConnectionAborted),
        )
        .await;
    }

    struct TerminalCloseBudgetWriter {
        budget: crate::ws_transport::WsCloseBudget,
    }

    impl NativeSocksWrite for TerminalCloseBudgetWriter {
        fn session_id(&self) -> Option<&str> {
            None
        }
        async fn write<'a>(&'a mut self, _: &'a [u8]) -> io::Result<usize> {
            std::future::pending().await
        }
        fn close_session(
            &mut self,
        ) -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
            std::future::ready(Ok(()))
        }
        fn abort_session(&self) {}
    }

    impl NativeStreamingWrite for TerminalCloseBudgetWriter {
        type EndObservation = UploadEndObservation;
        fn end_policy(&self) -> crate::native_socks_transport::StreamEndPolicy {
            crate::native_socks_transport::StreamEndPolicy::WholeSession
        }
        fn end_watch(&self) -> crate::native_socks_transport::StreamEndWatch {
            crate::native_socks_transport::StreamEndWatch::WebSocket(self.budget.clone())
        }
        fn finish_upload(
            &mut self,
        ) -> impl std::future::Future<Output = io::Result<UploadEndObservation>> + Send + '_ {
            std::future::poll_fn(|_| panic!("blocked upload must not finish"))
        }
    }

    impl CaptureNativeWrite<TerminalCloseBudgetWriter> for TestReport {
        fn capture_write(&mut self, _: &TerminalCloseBudgetWriter, _: Instant) -> Option<Instant> {
            None
        }
    }

    impl StreamingRelayReport<TerminalCloseBudgetWriter> for TestReport {
        fn upload_eof(&mut self, at: Instant, _: Instant) {
            self.upload_eof = Some(at);
        }
        fn upload_finished(&mut self, observation: UploadEndObservation, _: Instant) {
            self.upload_end = Some(observation);
        }
        fn streaming_closed() -> Self::End {
            TestEnd::StreamingClosed
        }
    }

    struct ImmediateEofReader;

    impl NativeSocksRead for ImmediateEofReader {
        fn read(
            &mut self,
            _: &mut [u8],
        ) -> impl std::future::Future<Output = io::Result<usize>> {
            std::future::ready(Ok(0))
        }
    }

    async fn run_terminal_close_vs_policy_case(
        close_timeout: Duration,
        uplink_only: Duration,
    ) -> (Result<TestEnd, SocksSessionError>, TestReport) {
        let (io, _peer) = tokio::io::duplex(16);
        let owner = crate::ws_transport::WsStream::from_upgraded(
            io,
            crate::ws_transport::WsRole::Client,
            crate::ws_transport::WsOptions {
                host: "close-vs-policy.test".into(),
                close_timeout,
                ..crate::ws_transport::WsOptions::default()
            },
            Vec::new(),
            Vec::new(),
            CancellationToken::new(),
        )
        .unwrap();
        let (_facade, maintenance) = crate::ws_transport::shared_with_maintenance(owner);
        let mut writer = TerminalCloseBudgetWriter {
            budget: maintenance.close_budget(),
        };
        let mut reader = ImmediateEofReader;
        let (_source, mut frontend_read) = tokio::io::duplex(16);
        let mut frontend_write = tokio::io::sink();
        let cancellation = CancellationToken::new();
        let policy = Arc::new(crate::native_socks_relay::AsyncPolicyMonitor::new(
            None,
            Some(crate::connection_policy::EffectiveStreamTimeouts {
                conn_idle: None,
                uplink_only: Some(uplink_only),
                downlink_only: None,
                udp_idle: None,
                buffer_bytes: crate::native_socks_relay::ASYNC_SOCKS_RELAY_BUFFER_BYTES,
                live_counters: None,
            }),
        ));
        let mut report = TestReport::default();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            relay_streaming_directions_with_policy_dyn(
                &mut frontend_read,
                &mut frontend_write,
                &mut reader,
                &mut writer,
                BODY,
                SocksRelayContext {
                    admitted_at: Instant::now(),
                    cancellation: &cancellation,
                    observer: &(),
                    policy: Some(&policy),
                },
                &mut report,
            ),
        )
        .await
        .expect("bounded close or policy timeout must settle promptly");
        (result, report)
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::large_futures,
        reason = "Keep the streaming relay future inline to exercise equal-budget precedence"
    )]
    async fn equal_transport_close_budget_takes_precedence_over_policy_uplink_only() {
        for _ in 0..4 {
            let (result, report) = run_terminal_close_vs_policy_case(
                Duration::from_millis(35),
                Duration::from_millis(35),
            )
            .await;
            assert_eq!(result, Err(streaming_close_timeout()));
            assert!(!report.cancellation_observed);
            assert!(report.downlink_eof.is_some());
        }
        let (result, report) = run_terminal_close_vs_policy_case(
            Duration::from_millis(200),
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(result, Ok(TestEnd::Cancelled));
        assert!(report.cancellation_observed);
        assert!(report.downlink_eof.is_some());
    }
}

#[tokio::test]
async fn terminal_download_stops_a_prefix_or_socket_buffer_before_the_next_upload() {
    use super::directions::{
        UploadReadEnd, UploadRelayControl, UploadStopPolicy, relay_upload_with_policy_and_monitor,
    };
    struct StopOnRead(CancellationToken);
    impl tokio::io::AsyncRead for StopOnRead {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            out: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            out.put_slice(b"held");
            self.0.cancel();
            std::task::Poll::Ready(Ok(()))
        }
    }
    for prefix in [b"held".as_slice(), b""] {
        let stop = CancellationToken::new();
        if !prefix.is_empty() {
            stop.cancel();
        }
        let mut source = StopOnRead(stop.clone());
        let fixture = Arc::new(Fixture::default());
        let mut writer = TestWriter(Arc::clone(&fixture));
        let mut counters = AsyncSocksDirectionCounters::default();
        let mut committed = 0;
        let end = relay_upload_with_policy_and_monitor(
            &mut source,
            &mut writer,
            prefix,
            &mut counters,
            &mut committed,
            UploadRelayControl {
                observer: &(),
                stop_reads: Some(&stop),
                policy: UploadStopPolicy::StopAdmissions,
                monitor: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(end, UploadReadEnd::Stopped));
        assert_eq!(counters.read_bytes, 4);
        assert_eq!(
            (committed, counters.writes, counters.committed_bytes),
            (0, 0, 0)
        );
        assert_eq!(fixture.data.lock().unwrap().uploaded, Vec::<u8>::new());
    }
}
