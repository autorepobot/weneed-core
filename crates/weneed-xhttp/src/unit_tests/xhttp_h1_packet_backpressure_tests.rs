// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use weneed_config_adapter::parse_native_config_json;
use weneed_transport_core::{PacketInboxError, PacketInboxLimits, PacketUpAccept};

use super::*;
use weneed_stream_transport::http1::{
    H1BodyFraming, H1CodecLimits, H1HeadDecode, H1ResponseHead, decode_h1_response_head,
};
use crate::xhttp_h1_server::{
    H1ServerConnectionEnd, H1ServerConnectionReport, H1ServerTimeouts, serve_h1_connection,
};
use crate::xhttp_packet_up_server::PacketUpServerError;
use crate::xhttp_session_registry::XhttpH2LegacyApplicationBinding;

const SESSION: &str = "bounded-h1-upload";
const PACKETS: u64 = 8;
const PACKET_BYTES: usize = 4_096;
const INBOX_BYTES: usize = 32_768;

#[derive(Default)]
struct CapacityWake(AtomicUsize);

impl Wake for CapacityWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn poll_once<F: Future + ?Sized>(future: Pin<&mut F>, wake: &Arc<CapacityWake>) -> Poll<F::Output> {
    let waker = Waker::from(Arc::clone(wake));
    future.poll(&mut Context::from_waker(&waker))
}

#[derive(Default)]
struct HandlerObservation {
    pending: AtomicUsize,
    ready: AtomicUsize,
    dropped: AtomicBool,
    deadline: Mutex<Option<Instant>>,
}

struct ObservedHandler {
    router: XhttpH1PacketApplicationRouter,
    observation: Arc<HandlerObservation>,
}

struct ObservedHandlerFuture {
    inner: <XhttpH1PacketApplicationRouter as H1ServerHandler>::Future,
    observation: Arc<HandlerObservation>,
}

impl Future for ObservedHandlerFuture {
    type Output = H1ServerResponse;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let result = this.inner.as_mut().poll(context);
        match &result {
            Poll::Pending => this.observation.pending.fetch_add(1, Ordering::SeqCst),
            Poll::Ready(_) => this.observation.ready.fetch_add(1, Ordering::SeqCst),
        };
        result
    }
}

impl Drop for ObservedHandlerFuture {
    fn drop(&mut self) {
        self.observation.dropped.store(true, Ordering::SeqCst);
    }
}

impl H1ServerHandler for ObservedHandler {
    type Future = ObservedHandlerFuture;

    fn handle(&self, request: H1ServerRequest) -> Self::Future {
        ObservedHandlerFuture {
            inner: self.router.handle(request),
            observation: Arc::clone(&self.observation),
        }
    }

    fn handle_with_lifetime(
        &self,
        request: H1ServerRequest,
        deadline: Instant,
        forced: CancellationToken,
    ) -> Self::Future {
        assert!(
            self.observation
                .deadline
                .lock()
                .unwrap()
                .replace(deadline)
                .is_none()
        );
        ObservedHandlerFuture {
            inner: self.router.handle_with_lifetime(request, deadline, forced),
            observation: Arc::clone(&self.observation),
        }
    }
}

type Serving = Pin<Box<dyn Future<Output = H1ServerConnectionReport> + Send>>;

struct Post {
    client: DuplexStream,
    serving: Serving,
    forced: CancellationToken,
    observation: Arc<HandlerObservation>,
    wake: Arc<CapacityWake>,
}

impl Post {
    async fn new(
        router: &XhttpH1PacketApplicationRouter,
        sequence: u64,
        bytes: &[u8],
        request_timeout: Duration,
    ) -> Self {
        let (mut client, server) = tokio::io::duplex(16 * 1_024);
        let mut request = format!(
            "POST /xhttp/{SESSION}/{sequence} HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        )
        .into_bytes();
        request.extend_from_slice(bytes);
        client.write_all(&request).await.unwrap();
        let forced = CancellationToken::new();
        let observation = Arc::new(HandlerObservation::default());
        let handler = Arc::new(ObservedHandler {
            router: router.clone(),
            observation: Arc::clone(&observation),
        });
        let policy = H1ServerPolicy::new(
            1,
            1,
            H1ServerTimeouts::new(
                Duration::from_secs(1),
                request_timeout,
                Duration::from_secs(5),
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap(),
            H1CodecLimits::default(),
        )
        .unwrap();
        Self {
            client,
            serving: Box::pin(serve_h1_connection(
                server,
                handler,
                CancellationToken::new(),
                forced.clone(),
                policy,
            )),
            forced,
            observation,
            wake: Arc::new(CapacityWake::default()),
        }
    }

    fn assert_waiting_without_ack(&mut self) {
        assert!(poll_once(self.serving.as_mut(), &self.wake).is_pending());
        // Socket-read Pending alone is insufficient: the real router future
        // must already have been entered and must not have produced a response.
        assert!(self.observation.pending.load(Ordering::SeqCst) > 0);
        assert_eq!(self.observation.ready.load(Ordering::SeqCst), 0);
        assert!(!self.observation.dropped.load(Ordering::SeqCst));
        assert!(self.observation.deadline.lock().unwrap().is_some());
        let mut byte = [0_u8; 1];
        let mut read = std::pin::pin!(self.client.read(&mut byte));
        let read_wake = Arc::new(CapacityWake::default());
        assert!(poll_once(read.as_mut(), &read_wake).is_pending());
        self.wake.0.store(0, Ordering::SeqCst);
    }

    fn assert_capacity_woke_request(&self) {
        assert!(self.wake.0.load(Ordering::SeqCst) > 0);
    }

    fn original_deadline(&self) -> Instant {
        (*self.observation.deadline.lock().unwrap())
            .expect("serve_h1_connection supplies its original request deadline")
    }

    async fn finish(mut self) -> (H1ServerConnectionReport, Vec<u8>) {
        let report = tokio::time::timeout(Duration::from_secs(2), &mut self.serving)
            .await
            .expect("the original H1 request owner must finish");
        assert!(self.observation.dropped.load(Ordering::SeqCst));
        let mut response = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(1),
            self.client.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        (report, response)
    }
}

struct Fixture {
    router: XhttpH1PacketApplicationRouter,
    cancellation: CancellationToken,
    binding: XhttpH2LegacyApplicationBinding,
}

impl Fixture {
    fn new() -> Self {
        let core = parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "server",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 8080},
                    "settings": {"users": [{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}]},
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "path": "/xhttp/",
                            "mode": "packet-up",
                            "placement": {"uplinkData": {"in": "body"}},
                            "limits": {"maxEachPostBytes": 4096, "maxBufferedPosts": 8, "maxSessionBufferedBytes": 32768}
                        }
                    },
                    "security": {"type": "none"}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            }"#,
        )
        .unwrap();
        let plan = core.inbounds()[0]
            .stream()
            .unwrap()
            .xhttp()
            .unwrap()
            .clone();
        let (_, limits) = XhttpApplicationRequestPlan::from_config(&plan).unwrap();
        assert_eq!(
            usize::try_from(PACKETS).unwrap() * PACKET_BYTES,
            INBOX_BYTES
        );
        assert_eq!(
            limits,
            PacketInboxLimits::from_bounds(usize::try_from(PACKETS).unwrap(), PACKET_BYTES)
                .unwrap()
        );
        let cancellation = CancellationToken::new();
        let router = XhttpH1PacketApplicationRouter::spawn_with_registry_policy(
            &plan,
            cancellation.clone(),
            XhttpSessionRegistryPolicy::default(),
        )
        .unwrap();
        let binding = router
            .application
            .registry()
            .claim_legacy_application(SESSION)
            .unwrap();
        Self {
            router,
            cancellation,
            binding,
        }
    }

    async fn fill(&self, first_sequence: u64) {
        for sequence in first_sequence..first_sequence + PACKETS {
            let post = Post::new(
                &self.router,
                sequence,
                &payload(sequence),
                Duration::from_secs(1),
            )
            .await;
            let (report, response) = post.finish().await;
            assert_eq!(report.end(), H1ServerConnectionEnd::RequestClose);
            assert_ok(&response);
        }
        let snapshot = self.router.packet_backpressure.snapshot();
        assert!(snapshot.is_drained());
        assert_eq!(snapshot.waits_started, 0);
        assert_eq!(snapshot.peak_waiters, 0);
        assert_eq!(snapshot.peak_payload_bytes, 0);
        assert_eq!(snapshot.peak_payload_capacity_bytes, 0);
    }

    fn assert_one_retained_wait(&self) -> usize {
        let snapshot = self.router.packet_backpressure.snapshot();
        assert!(!snapshot.is_drained());
        assert_eq!(snapshot.waits_started, 1);
        assert_eq!(snapshot.waits_admitted, 0);
        assert_eq!(snapshot.waits_failed_or_dropped, 0);
        assert_eq!(snapshot.live_waiters, 1);
        assert_eq!(snapshot.peak_waiters, 1);
        assert_eq!(snapshot.live_payload_bytes, PACKET_BYTES);
        assert_eq!(snapshot.peak_payload_bytes, PACKET_BYTES);
        assert!(snapshot.live_payload_capacity_bytes >= PACKET_BYTES);
        assert_eq!(
            snapshot.peak_payload_capacity_bytes,
            snapshot.live_payload_capacity_bytes
        );
        snapshot.live_payload_capacity_bytes
    }

    fn assert_wait_finished(&self, admitted: bool, retained_capacity: usize) {
        let snapshot = self.router.packet_backpressure.snapshot();
        assert!(snapshot.is_drained());
        assert_eq!(snapshot.waits_started, 1);
        assert_eq!(snapshot.waits_admitted, usize::from(admitted));
        assert_eq!(snapshot.waits_failed_or_dropped, usize::from(!admitted));
        assert_eq!(snapshot.live_waiters, 0);
        assert_eq!(snapshot.live_payload_bytes, 0);
        assert_eq!(snapshot.live_payload_capacity_bytes, 0);
        assert_eq!(snapshot.peak_waiters, 1);
        assert_eq!(snapshot.peak_payload_bytes, PACKET_BYTES);
        assert_eq!(snapshot.peak_payload_capacity_bytes, retained_capacity);
        assert_eq!(snapshot.total_wait_nanos, snapshot.max_wait_nanos);
    }

    fn read_bytes(&mut self, expected: &[u8]) {
        // These reads target packets whose exact admission was already proven.
        // A short read fails here instead of looping into the next empty slot.
        let mut actual = vec![0_u8; expected.len()];
        assert_eq!(
            self.binding.upload.read(&mut actual).unwrap(),
            expected.len()
        );
        assert_eq!(actual, expected);
    }

    async fn assert_retry_is_new_and_exact(&mut self, first_remaining: u64) {
        for sequence in first_remaining..PACKETS {
            self.read_bytes(&payload(sequence));
        }
        let accepted = self
            .router
            .application
            .registry()
            .admit_packet_up(SESSION, PACKETS, payload(PACKETS))
            .await
            .unwrap();
        assert_eq!(accepted, PacketUpAccept::New);
        self.read_bytes(&payload(PACKETS));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.binding.lease.cancel();
        self.router.close();
        self.cancellation.cancel();
        assert_eq!(self.router.session_count(), 0);
    }
}

fn payload(sequence: u64) -> Vec<u8> {
    let marker = u8::try_from(sequence).unwrap();
    (0..PACKET_BYTES)
        .map(|index| marker.wrapping_add(u8::try_from(index % 251).unwrap()))
        .collect()
}

fn decode_response(response: &[u8]) -> H1ResponseHead {
    let H1HeadDecode::Complete { head, consumed } =
        decode_h1_response_head(response, "POST", H1CodecLimits::default()).unwrap()
    else {
        panic!("a complete H1 response is required");
    };
    let body = match head.framing() {
        H1BodyFraming::None => 0,
        H1BodyFraming::ContentLength(length) => length,
        other => panic!("unexpected finite response framing: {other:?}"),
    };
    assert_eq!(consumed + body, response.len());
    head
}

fn assert_ok(response: &[u8]) {
    let head = decode_response(response);
    assert_eq!(head.status(), 200);
    assert!(head.headers().iter().any(|header| {
        header.name().eq_ignore_ascii_case("cache-control") && header.value() == b"no-store"
    }));
}

fn assert_status(response: &[u8], status: u16) {
    let head = decode_response(response);
    assert_eq!(head.status(), status);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_waits_for_a_whole_slot_and_delivers_exactly_once() {
    let mut fixture = Fixture::new();
    fixture.fill(0).await;
    let mut ninth = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_secs(1),
    )
    .await;
    ninth.assert_waiting_without_ack();
    let retained_capacity = fixture.assert_one_retained_wait();
    let first = payload(0);
    fixture.read_bytes(&first[..1]);
    // One byte of space is not an entire packet slot: the request still owns
    // its original 4096-byte payload and still cannot acknowledge admission.
    ninth.assert_waiting_without_ack();
    assert_eq!(fixture.assert_one_retained_wait(), retained_capacity);
    fixture.read_bytes(&first[1..]);
    ninth.assert_capacity_woke_request();
    let (report, response) = ninth.finish().await;
    assert_eq!(report.end(), H1ServerConnectionEnd::RequestClose);
    assert_eq!(report.requests(), 1);
    assert_ok(&response);
    fixture.assert_wait_finished(true, retained_capacity);
    for sequence in 1..=PACKETS {
        fixture.read_bytes(&payload(sequence));
    }

    // A duplicate retry on native config returns 409 and must not re-enter the consumer stream.
    let duplicate = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_secs(1),
    )
    .await;
    let (_, response) = duplicate.finish().await;
    assert_status(&response, 409);
    let marker = Post::new(
        &fixture.router,
        PACKETS + 1,
        &payload(PACKETS + 1),
        Duration::from_secs(1),
    )
    .await;
    let (_, response) = marker.finish().await;
    assert_ok(&response);
    fixture.read_bytes(&payload(PACKETS + 1));
    fixture.assert_wait_finished(true, retained_capacity);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_request_drop_does_not_leave_a_hidden_admission() {
    let mut fixture = Fixture::new();
    fixture.fill(0).await;
    let mut ninth = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_secs(1),
    )
    .await;
    ninth.assert_waiting_without_ack();
    let retained_capacity = fixture.assert_one_retained_wait();
    let observation = Arc::clone(&ninth.observation);
    drop(ninth);
    assert!(observation.dropped.load(Ordering::SeqCst));
    assert_eq!(observation.ready.load(Ordering::SeqCst), 0);
    fixture.assert_wait_finished(false, retained_capacity);
    fixture.assert_retry_is_new_and_exact(0).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_concurrent_waiters_recheck_capacity_and_duplicate_identity() {
    let mut fixture = Fixture::new();
    fixture.fill(0).await;
    let mut first = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_secs(1),
    )
    .await;
    let mut duplicate = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_secs(1),
    )
    .await;
    let mut next = Post::new(
        &fixture.router,
        PACKETS + 1,
        &payload(PACKETS + 1),
        Duration::from_secs(1),
    )
    .await;
    first.assert_waiting_without_ack();
    duplicate.assert_waiting_without_ack();
    next.assert_waiting_without_ack();
    let pending = fixture.router.packet_backpressure.snapshot();
    assert_eq!(pending.live_waiters, 3);
    assert_eq!(pending.peak_waiters, 3);
    assert_eq!(pending.live_payload_bytes, 3 * PACKET_BYTES);
    assert!(pending.live_payload_capacity_bytes >= pending.live_payload_bytes);

    fixture.read_bytes(&payload(0));
    first.assert_capacity_woke_request();
    duplicate.assert_capacity_woke_request();
    next.assert_capacity_woke_request();
    let (_, first_response) = first.finish().await;
    let (_, duplicate_response) = duplicate.finish().await;
    assert_ok(&first_response);
    assert_status(&duplicate_response, 409);
    // The duplicate consumes no second inbox slot. The distinct next packet
    // must still wait until a second actual packet is consumed.
    next.assert_waiting_without_ack();
    assert_eq!(
        fixture.router.packet_backpressure.snapshot().live_waiters,
        1
    );
    fixture.read_bytes(&payload(1));
    next.assert_capacity_woke_request();
    let (_, next_response) = next.finish().await;
    assert_ok(&next_response);
    for sequence in 2..=PACKETS + 1 {
        fixture.read_bytes(&payload(sequence));
    }
    let terminal = fixture.router.packet_backpressure.snapshot();
    assert!(terminal.is_drained());
    assert_eq!(terminal.waits_started, 3);
    assert_eq!(terminal.waits_admitted, 3);
    assert_eq!(terminal.waits_failed_or_dropped, 0);
    assert_eq!(terminal.peak_waiters, 3);
    assert_eq!(terminal.peak_payload_bytes, 3 * PACKET_BYTES);
    assert!(terminal.total_wait_nanos >= terminal.max_wait_nanos);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_forced_cancel_keeps_the_original_ack_barrier() {
    let mut fixture = Fixture::new();
    fixture.fill(0).await;
    let mut ninth = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_secs(1),
    )
    .await;
    ninth.assert_waiting_without_ack();
    let retained_capacity = fixture.assert_one_retained_wait();
    ninth.forced.cancel();
    let (report, response) = ninth.finish().await;
    assert_eq!(report.end(), H1ServerConnectionEnd::Cancelled);
    assert_eq!(report.requests(), 1);
    assert_eq!(report.bytes_written(), 0);
    assert_eq!(response, [] as [u8; 0]);
    fixture.assert_wait_finished(false, retained_capacity);
    fixture.assert_retry_is_new_and_exact(0).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_is_bounded_by_the_original_request_deadline() {
    let mut fixture = Fixture::new();
    fixture.fill(0).await;
    let mut ninth = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_millis(80),
    )
    .await;
    ninth.assert_waiting_without_ack();
    let retained_capacity = fixture.assert_one_retained_wait();
    // The real serve_h1_connection request timer expires; no sleeping or
    // guessed elapsed interval is used to establish that the queue is full.
    let (report, response) = ninth.finish().await;
    assert_eq!(report.end(), H1ServerConnectionEnd::RequestTimeout);
    assert_eq!(report.requests(), 1);
    assert_eq!(report.bytes_written(), 0);
    assert_eq!(response, [] as [u8; 0]);
    fixture.assert_wait_finished(false, retained_capacity);
    assert!(
        fixture
            .router
            .packet_backpressure
            .snapshot()
            .total_wait_nanos
            > 0
    );
    fixture.assert_retry_is_new_and_exact(0).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_capacity_and_forced_cancel_ready_cannot_late_admit() {
    let mut fixture = Fixture::new();
    fixture.fill(0).await;
    let mut ninth = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_secs(1),
    )
    .await;
    ninth.assert_waiting_without_ack();
    let retained_capacity = fixture.assert_one_retained_wait();
    // Do not poll the request between these two events. Both capacity and its
    // original forced token are ready when the real connection owner resumes.
    fixture.read_bytes(&payload(0));
    ninth.assert_capacity_woke_request();
    ninth.forced.cancel();
    let observation = Arc::clone(&ninth.observation);
    let (report, response) = ninth.finish().await;
    assert_eq!(report.end(), H1ServerConnectionEnd::Cancelled);
    assert_eq!(report.bytes_written(), 0);
    assert_eq!(response, [] as [u8; 0]);
    assert_eq!(observation.ready.load(Ordering::SeqCst), 0);
    fixture.assert_wait_finished(false, retained_capacity);
    fixture.assert_retry_is_new_and_exact(1).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_capacity_and_original_deadline_ready_cannot_late_admit() {
    let mut fixture = Fixture::new();
    fixture.fill(0).await;
    let mut ninth = Post::new(
        &fixture.router,
        PACKETS,
        &payload(PACKETS),
        Duration::from_millis(80),
    )
    .await;
    ninth.assert_waiting_without_ack();
    let retained_capacity = fixture.assert_one_retained_wait();
    let deadline = ninth.original_deadline();
    // Queue saturation is already proven by actual Pending and observer state.
    // Await the exact original deadline, not a guessed delay for a queue race.
    // The serving future is not polled while this independent timer advances.
    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
    assert!(Instant::now() >= deadline);
    ninth.wake.0.store(0, Ordering::SeqCst);
    fixture.read_bytes(&payload(0));
    ninth.assert_capacity_woke_request();
    let observation = Arc::clone(&ninth.observation);
    let (report, response) = ninth.finish().await;
    assert_eq!(report.end(), H1ServerConnectionEnd::RequestTimeout);
    assert_eq!(report.bytes_written(), 0);
    assert_eq!(response, [] as [u8; 0]);
    assert_eq!(observation.ready.load(Ordering::SeqCst), 0);
    fixture.assert_wait_finished(false, retained_capacity);
    fixture.assert_retry_is_new_and_exact(1).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_wakes_on_application_close_and_registry_cancel() {
    for cancel_registry in [false, true] {
        let fixture = Fixture::new();
        fixture.fill(0).await;
        let mut ninth = Post::new(
            &fixture.router,
            PACKETS,
            &payload(PACKETS),
            Duration::from_secs(1),
        )
        .await;
        ninth.assert_waiting_without_ack();
        let retained_capacity = fixture.assert_one_retained_wait();
        if cancel_registry {
            fixture.cancellation.cancel();
        } else {
            fixture.binding.lease.cancel();
        }
        ninth.assert_capacity_woke_request();
        let (report, response) = ninth.finish().await;
        assert_eq!(report.end(), H1ServerConnectionEnd::ResponseClose);
        assert_status(&response, 500);
        fixture.assert_wait_finished(false, retained_capacity);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_keeps_duplicate_conflict_and_invalid_packet_precedence() {
    let fixture = Fixture::new();
    fixture.fill(0).await;
    for (sequence, bytes, status) in [
        (0, payload(0), 409),
        (0, payload(100), 409),
        (u64::MAX, payload(0), 409),
        (PACKETS, vec![0; PACKET_BYTES + 1], 413),
    ] {
        let mut post = Post::new(&fixture.router, sequence, &bytes, Duration::from_secs(1)).await;
        assert!(poll_once(post.serving.as_mut(), &post.wake).is_ready());
        assert_eq!(post.observation.pending.load(Ordering::SeqCst), 0);
        assert_eq!(post.observation.ready.load(Ordering::SeqCst), 1);
        let mut response = Vec::new();
        post.client.read_to_end(&mut response).await.unwrap();
        assert_status(&response, status);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_does_not_evict_out_of_order_packets_to_fill_a_gap() {
    let fixture = Fixture::new();
    fixture.fill(1).await;
    let mut missing_first =
        Post::new(&fixture.router, 0, &payload(0), Duration::from_secs(1)).await;
    missing_first.assert_waiting_without_ack();
    let retained_capacity = fixture.assert_one_retained_wait();
    let registry = fixture.router.application.registry();
    let mut original_entry = std::pin::pin!(registry.admit_packet_up(SESSION, 0, payload(0)));
    assert!(matches!(
        poll_once(original_entry.as_mut(), &Arc::new(CapacityWake::default())),
        Poll::Ready(Err(crate::xhttp_session_registry::XhttpSessionRegistryError::PacketUp(
            PacketUpServerError::Inbox(PacketInboxError::PacketBudgetExceeded)
        )))
    ));
    missing_first.forced.cancel();
    let (report, response) = missing_first.finish().await;
    assert_eq!(report.end(), H1ServerConnectionEnd::Cancelled);
    assert_eq!(response, [] as [u8; 0]);
    fixture.assert_wait_finished(false, retained_capacity);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_backpressure_preserves_the_original_h2_h3_registry_admission_entry() {
    let fixture = Fixture::new();
    fixture.fill(0).await;
    let registry = fixture.router.application.registry();
    for sequence in [PACKETS, PACKETS + 1] {
        let mut admission =
            std::pin::pin!(registry.admit_packet_up(SESSION, sequence, payload(sequence)));
        assert!(matches!(
            poll_once(admission.as_mut(), &Arc::new(CapacityWake::default())),
            Poll::Ready(Err(crate::xhttp_session_registry::XhttpSessionRegistryError::PacketUp(
                PacketUpServerError::Inbox(PacketInboxError::PacketBudgetExceeded)
            )))
        ));
    }
    let mut duplicate = std::pin::pin!(registry.admit_packet_up(SESSION, 0, payload(0)));
    let Poll::Ready(Ok(accepted)) =
        poll_once(duplicate.as_mut(), &Arc::new(CapacityWake::default()))
    else {
        panic!("the unchanged registry entry must resolve duplicate admission immediately");
    };
    assert_eq!(accepted, PacketUpAccept::Duplicate);
    let mut conflict = std::pin::pin!(registry.admit_packet_up(SESSION, 0, payload(100)));
    assert!(matches!(
        poll_once(conflict.as_mut(), &Arc::new(CapacityWake::default())),
        Poll::Ready(Err(crate::xhttp_session_registry::XhttpSessionRegistryError::PacketUp(
            PacketUpServerError::Inbox(PacketInboxError::DuplicatePayloadConflict)
        )))
    ));
    let snapshot = fixture.router.packet_backpressure.snapshot();
    assert_eq!(snapshot.waits_started, 0);
    assert!(snapshot.is_drained());
}
