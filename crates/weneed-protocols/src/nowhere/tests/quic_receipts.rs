// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real stream receipts. The collector checks the lifetime of the registration
//! without retaining the registry or holding a transport open.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_quic_transport::runtime::SessionOwners;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, Host, Network};

use super::super::{QuicFlowReports, Vector};
use super::fixture::{
    MorphSpec, POST_FIN_TRAILER, build_portal_and_services, generate_test_cert,
    prepare_vector_from_plan, read_exact_boxed, read_to_end_boxed, split_external_ready,
    write_all_boxed,
};
use super::quic_loopback::{
    bind_nonblocking_udp, quic_test_config, snapshot_owners, spawn_with_reports,
};
use crate::inbound::InboundServices;
use crate::native_socks_transport::StreamUploadEnd;
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport as Report, AsyncRawSocksSessionTermination as End,
};
use crate::vless_raw_state::{
    RawRegistry, RawSessionFacts, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

const BOUND: Duration = Duration::from_secs(45);

#[path = "setup_termination.rs"]
mod setup_termination;

#[path = "udp_control_end.rs"]
mod udp_control_end;

pub(super) struct Receipt {
    registration: usize,
    report: Box<Report>,
}

pub(super) struct Observer {
    registry: Weak<RawRegistry>,
    calls: AtomicUsize,
    active: AtomicUsize,
    abandoned: AtomicUsize,
    events: mpsc::Sender<Receipt>,
}

impl QuicFlowReports for Observer {
    fn started(&self) -> bool {
        self.active.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn abandoned(&self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
        self.abandoned.fetch_add(1, Ordering::Relaxed);
    }

    fn completed(&self, id: usize, at: Instant, peer: SocketAddr, mut report: Report) {
        let registry = self.registry.upgrade().expect("live registry");
        let facts = registry
            .get(id)
            .expect("flow registered until terminal publication");
        assert!(peer.ip().is_loopback());
        assert!(at <= Instant::now());
        report.io = facts.snapshot();
        self.active.fetch_sub(1, Ordering::Relaxed);
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events
            .try_send(Receipt {
                registration: id,
                report: Box::new(report),
            })
            .expect("bounded receipt sink");
    }
}

impl Observer {
    pub(super) fn assert_joined(&self, expected: usize) {
        assert_eq!(self.calls.load(Ordering::Relaxed), expected);
        assert_eq!(self.active.load(Ordering::Relaxed), 0);
        assert_eq!(self.abandoned.load(Ordering::Relaxed), 0);
    }
}

pub(super) fn observe(services: &InboundServices) -> (Arc<Observer>, mpsc::Receiver<Receipt>) {
    let (events, rx) = mpsc::channel(4);
    let observer = Observer {
        registry: Arc::downgrade(&services.registry),
        calls: AtomicUsize::default(),
        active: AtomicUsize::default(),
        abandoned: AtomicUsize::default(),
        events,
    };
    (Arc::new(observer), rx)
}

async fn next(rx: &mut mpsc::Receiver<Receipt>) -> Receipt {
    let value = tokio::time::timeout(BOUND, rx.recv())
        .await
        .expect("receipt deadline")
        .expect("flow completed");
    assert_ne!(value.registration, 0);
    let report = &value.report;
    println!(
        "portal registration={} outcome={:?} payload={}/{}",
        value.registration,
        report.result,
        report.counters.uplink.committed_bytes,
        report.counters.downlink.committed_bytes,
    );
    value
}

async fn receive(rx: &mut mpsc::Receiver<Receipt>, outcome: End) -> Receipt {
    let value = next(rx).await;
    assert_eq!(value.report.result, Ok(outcome));
    assert!(value.report.io.first_failure.is_none());
    assert!(value.report.close_error.is_none());
    value
}

fn check_stream(value: &Receipt, payload: usize, header: usize) {
    let report = &value.report;
    assert!(matches!(
        report.upload_end,
        Some(StreamUploadEnd::RequestTerminalFlushed { .. })
    ));
    assert!(report.upload_eof.is_some());
    assert!(report.timings.downlink_eof.is_some());
    assert_eq!(
        report.counters.uplink.committed_bytes,
        u64::try_from(payload).expect("upload")
    );
    assert_eq!(
        report.counters.downlink.committed_bytes,
        u64::try_from(payload + header + POST_FIN_TRAILER.len()).expect("reply")
    );
}

pub(super) async fn pipelined(rx: &mut mpsc::Receiver<Receipt>, header: usize) {
    let completed = receive(rx, End::DirectionsClosed).await;
    check_stream(&completed, b"stream-zero-payload".len(), header);
    assert!(
        rx.is_empty(),
        "more than one business report on stream zero"
    );
}

pub(super) async fn reset_sibling(
    conn: &quinn::Connection,
    request: &[u8],
    header: &[u8],
    reports: &mut mpsc::Receiver<Receipt>,
) {
    let (mut send, mut recv) = conn.open_bi().await.expect("another stream");
    send.write_all(request).await.expect("normal TCP request");
    super::super::address::expect_setup_ready(&mut recv)
        .await
        .expect("request admitted");
    let mut seen = vec![0; header.len()];
    recv.read_exact(&mut seen).await.expect("destination echo");
    assert_eq!(seen, header);
    send.reset(0u32.into()).expect("reset an active upload");
    let value = next(reports).await;
    assert!(matches!(
        value.report.result,
        Err(crate::socks_raw_async_session::RawSessionFailure::Frontend(
            crate::socks_async_session::AsyncSocksSessionError::Session(
                crate::SocksSessionError::RelayIo {
                    kind: ErrorKind::ConnectionReset,
                    ..
                }
            )
        ))
    ));
    assert!(value.report.upload_end.is_none());
}

fn destination(network: Network) -> Destination {
    Destination::new(
        network,
        Host::Domain(DomainName::new("receipt.test").expect("host")),
        7001,
    )
}

async fn delayed_first_request() {
    use super::super::address::{encode_tcp_request, expect_setup_ready};
    use super::quic_loopback::raw_client;

    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let address = bound.local_addr;
    let config = quic_test_config(&[address.port()], &cert, MorphSpec::OFF, None);
    let (portal, services, _) = build_portal_and_services(&config, BOUND, &clock);
    let (observer, mut events) = observe(&services);
    let (accept, stop, joined) = spawn_with_reports(
        portal,
        vec![bound],
        Arc::clone(&services),
        Some(observer.clone()),
    );
    let (endpoint, conn, frame) = raw_client(&cert, address).await;
    let request = encode_tcp_request(&destination(Network::Tcp)).expect("request bytes");
    let (mut initial, mut reply) = conn.open_bi().await.expect("stream zero");
    initial
        .write_all(frame.as_bytes())
        .await
        .expect("auth only");
    // A ready sibling proves authentication without putting a business
    // byte on stream zero or relying on the order in which tasks wake.
    let (mut old, mut incoming) = conn.open_bi().await.expect("sibling");
    old.write_all(&request).await.expect("request");
    expect_setup_ready(&mut incoming)
        .await
        .expect("sibling ready");
    assert_eq!(services.registry.draining_ingress(), 1);
    accept.cancel();
    initial.write_all(&request).await.expect("late request");
    initial.finish().expect("late request EOF");
    let late = reply.read_to_end(256).await.expect("declined request");
    assert!(late.is_empty(), "unexpected setup response: {late:?}");
    old.write_all(b"prior").await.expect("prior upload");
    old.finish().expect("prior FIN");
    let expected = b"receipt.test:7001\n";
    let returned = incoming.read_to_end(256).await.expect("prior response");
    assert_eq!(
        returned,
        [expected.as_slice(), b"prior", POST_FIN_TRAILER].concat()
    );
    let ended = receive(&mut events, End::DirectionsClosed).await;
    check_stream(&ended, 5, expected.len());
    conn.close(0u32.into(), b"");
    endpoint.wait_idle().await;
    stop.cancel();
    joined.await.expect("Portal joined");
    observer.assert_joined(1);
    assert!(events.is_empty());
    assert!(services.registry.is_empty());
    assert_eq!(services.registry.draining_ingress(), 0);
    assert_eq!(services.resource_budgets.streams.occupied(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authentication_does_not_admit_a_later_stream_zero_request() {
    tokio::time::timeout(BOUND, Box::pin(delayed_first_request()))
        .await
        .expect("stream zero admission deadline");
}

async fn rejected_sibling(vector: &Vector, rx: &mut mpsc::Receiver<Receipt>) -> Receipt {
    let facts = Arc::new(RawSessionFacts::new());
    let outcome = vector
        .connect(
            &destination(Network::Tcp),
            Instant::now() + BOUND,
            &CancellationToken::new(),
            Arc::clone(&facts),
            None,
        )
        .await;
    let failure = outcome.err().expect("one occupied portal stream");
    assert_eq!(failure.phase, Phase::ResponseHeader);
    assert_eq!(failure.kind, Kind::Io(ErrorKind::WouldBlock));
    assert_eq!(facts.snapshot().first_failure, Some(failure));
    let receipt = receive(rx, End::Blocked).await;
    assert!(receipt.report.upload_end.is_none());
    assert_eq!(receipt.report.counters.uplink.committed_bytes, 0);
    assert_eq!(receipt.report.counters.downlink.committed_bytes, 0);
    receipt
}

async fn streams(vector: &Vector, rx: &mut mpsc::Receiver<Receipt>) -> [usize; 2] {
    let ready = vector
        .connect(
            &destination(Network::Tcp),
            Instant::now() + BOUND,
            &CancellationToken::new(),
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("admit stream");
    let (mut reader, mut writer) = split_external_ready(ready);
    let header = b"receipt.test:7001\n";
    let mut actual = [0; 18];
    read_exact_boxed(&mut reader, &mut actual)
        .await
        .expect("destination header");
    assert_eq!(&actual, header);
    assert!(
        rx.is_empty(),
        "no business completion for authentication alone"
    );
    let sibling = rejected_sibling(vector, rx).await;
    write_all_boxed(&mut writer, b"continues")
        .await
        .expect("sibling survives");
    let mut reply = [0; 9];
    read_exact_boxed(&mut reader, &mut reply)
        .await
        .expect("delivered");
    assert_eq!(&reply, b"continues");
    let write_end = writer.0.finish_upload_boxed().await.expect("request end");
    assert!(matches!(
        write_end,
        StreamUploadEnd::RequestTerminalFlushed { .. }
    ));
    let tail = read_to_end_boxed(&mut reader)
        .await
        .expect("receive after local EOF");
    assert_eq!(tail, POST_FIN_TRAILER);
    let delivered = receive(rx, End::DirectionsClosed).await;
    assert_ne!(delivered.registration, sibling.registration);
    check_stream(&delivered, reply.len(), header.len());
    [delivered.registration, sibling.registration]
}

async fn datagrams(
    vector: &Vector,
    rx: &mut mpsc::Receiver<Receipt>,
    stop: &CancellationToken,
) -> usize {
    let target = destination(Network::Udp);
    let association = vector
        .associate(
            &target,
            true,
            Instant::now() + BOUND,
            &CancellationToken::new(),
            None,
        )
        .await
        .expect("datagram after TCP");
    let Ok((mut incoming, mut outgoing)) = association.try_into_multi_target() else {
        panic!("expected multi-target association");
    };
    for payload in [b"".as_slice(), b"datagram"] {
        outgoing
            .send_to(&target, payload)
            .await
            .expect("send datagram");
        let (source, response) = incoming.recv_with_addr().await.expect("datagram response");
        assert_eq!(source, target);
        assert_eq!(response, payload);
    }
    assert!(rx.is_empty(), "no per-packet completion");
    stop.cancel();
    let ended = receive(rx, End::Cancelled).await;
    assert_eq!(ended.report.counters.uplink.committed_bytes, 8);
    assert_eq!(ended.report.counters.downlink.committed_bytes, 8);
    assert!(ended.report.upload_end.is_none(), "no stream upload FIN");
    drop((outgoing, incoming));
    ended.registration
}

async fn exercise() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let mut config = quic_test_config(&[bound.local_addr.port()], &cert, MorphSpec::OFF, None);
    config["general"]["limits"] = serde_json::json!({"maxStreams": 1});
    let (portal, services, plan) = build_portal_and_services(&config, BOUND, &clock);
    let (observer, mut observations) = observe(&services);
    let (accept, stop, task) = spawn_with_reports(
        portal,
        vec![bound],
        Arc::clone(&services),
        Some(observer.clone()),
    );
    let (vector, _counts) = prepare_vector_from_plan(&plan, Some(&clock));
    let mut owners = SessionOwners::default();
    vector.register_pool(&mut owners).expect("one generation");
    let ids = Box::pin(streams(&vector, &mut observations)).await;
    assert_ne!(ids[0], ids[1]);
    assert_eq!(services.resource_budgets.streams.occupied(), 0);
    let active = snapshot_owners(&owners);
    assert_eq!((active.connections_established, active.streams), (1, 0));
    let association = Box::pin(datagrams(&vector, &mut observations, &stop)).await;
    assert!(!ids.contains(&association));
    accept.cancel();
    task.await.expect("joined portal");
    owners.shutdown(Duration::from_secs(5)).await;
    let complete = snapshot_owners(&owners);
    assert_eq!(complete.connections_established, 1);
    assert_eq!((complete.connections, complete.streams), (0, 0));
    assert_eq!(complete.tasks_started, complete.tasks_joined);
    assert_eq!(complete.sockets_opened, complete.sockets_closed);
    assert!(complete.clean(), "{complete:?}");
    assert!(services.registry.is_empty());
    assert_eq!(services.resource_budgets.streams.occupied(), 0);
    observer.assert_joined(3);
    assert!(observations.is_empty(), "a parent produced another receipt");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_parent_has_independent_rejection_completion_and_datagram_cancellation() {
    tokio::time::timeout(Duration::from_secs(120), Box::pin(exercise()))
        .await
        .expect("portal receipt check deadline");
}
