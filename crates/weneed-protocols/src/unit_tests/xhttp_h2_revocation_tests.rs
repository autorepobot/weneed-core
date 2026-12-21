// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold the authority between selection and signal while driving a real H2 parent.
use super::*;

const BOUND: Duration = Duration::from_secs(25);

fn leased_path() -> (crate::NetworkAuthority, PathLease) {
    let authority = crate::NetworkAuthority::default();
    let lease = authority
        .commit_candidate(authority.begin_candidate().expect("initial selection"))
        .expect("register path");
    (authority, lease)
}

fn stop_before_signal(
    authority: crate::NetworkAuthority,
    lease: &PathLease,
) -> (std::sync::mpsc::SyncSender<()>, std::thread::JoinHandle<()>) {
    let (entered, release) = lease.arm_cancellation_probe_for_test();
    let worker = std::thread::spawn(move || authority.stop());
    entered.recv_timeout(BOUND).expect("revocation decision");
    assert!(lease.is_revoked() && !lease.is_cancelled());
    (release, worker)
}

async fn failed_handshake() -> h2::Error {
    let (connection, peer) = tokio::io::duplex(128);
    drop(peer);
    let Err(error) = h2::client::handshake(connection).await else {
        panic!("writing the H2 preface to a dropped peer must fail");
    };
    assert!(error.is_io());
    error
}

fn assert_path_error(error: &io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    let failure = VlessRawFailure::io(Phase::Read, error);
    assert_eq!(failure.kind, Kind::Cancelled);
}

#[tokio::test]
async fn revoked_path_refines_h2_io_without_relabeling_protocol_errors() {
    let (authority, lease) = leased_path();
    assert_eq!(
        map_h2_send_closed(Some(&lease)).kind(),
        io::ErrorKind::BrokenPipe
    );
    let io_error = failed_handshake().await;
    let admission_error = failed_handshake().await;
    let (release, worker) = stop_before_signal(authority, &lease);
    let mapped = map_h2_io_error(Some(&lease), io_error);
    let remote = driver_result(Some(&lease), Err(h2::Reason::PROTOCOL_ERROR.into()));
    let closed = map_h2_send_closed(Some(&lease));
    let failure = h2_failure_with_path(Some(&lease), admission_error);
    let protocol = map_h2_io_error(Some(&lease), h2::Reason::PROTOCOL_ERROR.into());
    release.send(()).expect("unblock signal");
    worker.join().expect("stop");
    assert_path_error(&mapped);
    assert_path_error(&closed);
    assert_eq!(failure.kind, Kind::Cancelled);
    assert_ne!(protocol.kind(), io::ErrorKind::ConnectionAborted);
    assert!(remote.is_err(), "revocation hid a peer protocol failure");
}

#[tokio::test]
async fn revoked_parent_cannot_offer_a_new_slot_before_notification() {
    tokio::time::timeout(BOUND, async {
        let (authority, lease) = leased_path();
        let (listener, mut peers) = Listener::bind().await;
        let plan = plan(1, 4);
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let dial = listener.dial(&cancel);
        let slot = plan
            .pool
            .reserve(&tasks, &dial, SlotKind::Fixed, async {
                Ok(RawIo::with_network_lease(
                    listener.connect().await?,
                    lease.clone(),
                ))
            })
            .await
            .expect("registered parent");
        let peer = peers.recv().await.expect("H2 peer");
        assert!(slot.parent().can_submit());
        let (release, worker) = stop_before_signal(authority, &lease);
        let offered = slot.parent().can_submit();
        let reused = plan.pool.reuse_slots(&dial, [SlotKind::Fixed]);
        release.send(()).expect("unblock signal");
        worker.join().expect("stop");
        drop(slot);
        stopped(&tasks, [peer]).await;
        assert!(!offered && reused.is_none(), "reserved a revoked parent");
    })
    .await
    .expect("parent selection deadline");
}

#[tokio::test]
async fn revoked_driver_exits_cleanly_before_cancellation_notification() {
    tokio::time::timeout(BOUND, async {
        let (authority, lease) = leased_path();
        let (listener, mut peers) = Listener::bind().await;
        let plan = plan(1, 4);
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let slot = plan
            .pool
            .reserve(&tasks, &listener.dial(&cancel), SlotKind::Fixed, async {
                Ok(RawIo::with_network_lease(
                    listener.connect().await?,
                    lease.clone(),
                ))
            })
            .await
            .expect("registered parent");
        let parent = Arc::clone(&slot.flow.parent);
        let mut peer = peers.recv().await.expect("H2 peer");
        let mut stream = open(&plan, slot, &cancel).await;
        let (_request, mut responder) = peer.requests.recv().await.expect("admitted request");
        let mut activity = parent.active.subscribe();
        let (release, worker) = stop_before_signal(authority, &lease);
        // A response wakes the driver's socket read while the token is held.
        let _send = responder
            .send_response(http::Response::new(()), false)
            .expect("response");
        while parent.alive.load(Ordering::Acquire) {
            activity.changed().await.expect("parent retirement");
        }
        assert!(!lease.is_cancelled());
        let first = stream.read(&mut [0; 1]).await.expect_err("revoked read");
        let next = stream.read(&mut [0; 1]).await;
        release.send(()).expect("unblock signal");
        worker.join().expect("stop");
        drop((stream, parent));
        stopped(&tasks, [peer]).await;
        assert_eq!(
            tasks.snapshot().h2_driver_failures,
            0,
            "revocation counted as IO failure"
        );
        assert_path_error(&first);
        assert_path_error(&next.expect_err("revocation became EOF"));
    })
    .await
    .expect("pre-signal driver deadline");
}

#[tokio::test]
async fn response_error_remains_terminal_after_bad_status_or_reset() {
    tokio::time::timeout(BOUND, async {
        for status in [true, false] {
            let (listener, mut peers) = Listener::bind().await;
            let plan = plan(1, 4);
            let tasks = DriverRegistry::new();
            let cancel = CancellationToken::new();
            let slot = reserve(&plan, &tasks, &listener, &cancel)
                .await
                .expect("reserve");
            let mut stream = open(&plan, slot, &cancel).await;
            let mut peer = peers.recv().await.expect("peer");
            let (_request, mut response) = peer.requests.recv().await.expect("request");
            if status {
                let bad = http::Response::builder()
                    .status(503)
                    .body(())
                    .expect("bad status");
                response.send_response(bad, true).expect("send refusal");
            } else {
                let mut sender = response
                    .send_response(http::Response::new(()), false)
                    .expect("headers");
                sender
                    .send_data(Bytes::from_static(b"prefix"), false)
                    .expect("data");
                let mut bytes = [0; 6];
                stream.read_exact(&mut bytes).await.expect("valid prefix");
                assert_eq!(&bytes, b"prefix");
                sender.send_reset(h2::Reason::CANCEL);
            }
            let first = stream
                .read(&mut [0; 1])
                .await
                .expect_err("response failure");
            assert_eq!(stream.read(&mut []).await.expect("empty read"), 0);
            let second = stream
                .read(&mut [0; 1])
                .await
                .expect_err("error became EOF");
            assert_eq!(first.kind(), second.kind());
            drop((stream, response));
            stopped(&tasks, [peer]).await;
        }
    })
    .await
    .expect("response failure deadline");
}
