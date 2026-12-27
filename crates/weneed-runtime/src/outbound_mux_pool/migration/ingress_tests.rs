// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_routing_core::{Host, Network};

fn packet(data: u8) -> Packet {
    (
        Destination::new(
            Network::Udp,
            Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
            5353,
        ),
        vec![data],
    )
}

fn setup(capacity: usize) -> (Arc<Session>, mpsc::Receiver<Packet>, Reply) {
    let (tx, rx) = mpsc::channel(capacity);
    let (writer, _sink) = mpsc::channel(1);
    let route = (7, writer, EndQueue::default());
    (
        Session::new(tx, route.clone(), CancellationToken::new(), None),
        rx,
        route,
    )
}

#[test]
fn a_stale_binding_cannot_write_or_end_after_an_identical_route_returns() {
    let (session, mut rx, route) = setup(4);
    let old = session.bind(None, Some(packet(1))).expect("first");
    let (writer, _other) = mpsc::channel(1);
    let middle = session
        .bind(Some((8, writer, EndQueue::default())), Some(packet(2)))
        .expect("second");
    let current = session
        .bind(Some(route), Some(packet(3)))
        .expect("reused SID");
    assert!(!old.active() && !middle.active() && current.active());
    old.submit(packet(4));
    middle.submit(packet(5));
    assert!(!old.finish(&session, Some(packet(8))));
    current.submit(packet(6));
    for expected in [1, 2, 3, 6] {
        assert_eq!(rx.try_recv().expect("admitted packet").1, [expected]);
    }
    assert!(rx.try_recv().is_err());
    assert!(current.finish(&session, None));
    current.submit(packet(7));
    assert!(rx.try_recv().is_err());
}

#[test]
fn a_saturated_upload_neither_moves_replies_nor_leaves_a_waiting_old_sender() {
    let (session, mut rx, route) = setup(1);
    let old = session.bind(None, Some(packet(1))).expect("first");
    let (writer, _other) = mpsc::channel(1);
    let next = (8, writer, EndQueue::default());
    assert!(session.bind(Some(next.clone()), Some(packet(2))).is_none());
    assert!(old.active());
    assert!(session.current().1.same_channel(&route.1));
    // No stalled KEEP remains in mpsc's capacity wait list when a new
    // carrier takes over the route while the first packet is still queued.
    old.submit(packet(3));
    let current = session
        .bind(Some(next), None)
        .expect("metadata-only handoff");
    assert_eq!(rx.try_recv().expect("original prefix").1, [1]);
    old.submit(packet(4));
    current.submit(packet(5));
    assert_eq!(rx.try_recv().expect("new upload").1, [5]);
    assert!(rx.try_recv().is_err());
    drop(session);
    assert!(!current.active());
}

#[tokio::test]
async fn a_blocked_return_path_wakes_on_end_even_if_the_writer_stays_full() {
    let (writer, mut output) = mpsc::channel(1);
    writer
        .try_send(super::super::mux_end_msg(2))
        .expect("hold DATA capacity");
    let (tx, _rx) = mpsc::channel(1);
    let session = Session::new(
        tx,
        (3, writer, EndQueue::default()),
        CancellationToken::new(),
        None,
    );
    let binding = session.bind_local(None).expect("local session");
    let reply = session.deliver(super::super::mux_end_msg);
    tokio::pin!(reply);
    tokio::select! {
        biased;
        ()=&mut reply=>panic!("full reply channel"),
        ()=std::future::ready(())=>{}
    }
    binding.finish_local(None);
    tokio::time::timeout(Duration::from_secs(30), reply)
        .await
        .expect("END must interrupt the pending reply");
    assert_eq!(output.try_recv().expect("prior frame").frame.session_id, 2);
    assert!(output.try_recv().is_err());
}

#[test]
fn saturated_input_preserves_the_admitted_prefix_and_records_a_refusal() {
    let (session, mut rx, _route) = setup(1);
    let binding = session.bind_local(Some(packet(1))).expect("local session");
    binding.submit(packet(2));
    binding.finish_local(Some(packet(3)));
    assert_eq!(rx.try_recv().expect("first").1, [1]);
    assert!(rx.try_recv().is_err());
    assert_eq!(
        session
            .take_terminal()
            .expect("terminal bypasses capacity")
            .1,
        [3]
    );
    assert!(
        !session.stop_upload(),
        "overflow cannot be reported as a clean close"
    );
}
