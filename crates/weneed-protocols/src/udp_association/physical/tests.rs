// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Poll the actual reader at each handoff, without waiting for a scheduling interval.
use super::*;
use crate::{NetworkPath, NetworkSourceSnapshot, PathId};
use std::net::Ipv4Addr;
use std::time::Duration;

async fn endpoints() -> (
    NetworkAuthority,
    Arc<Mutex<AdaptiveDirectTable>>,
    ReplyReader,
    UdpSocket,
) {
    let ip = Ipv4Addr::LOCALHOST;
    let peer = UdpSocket::bind((ip, 0)).await.expect("loopback peer");
    let origin = peer.local_addr().expect("peer address");
    let receive = UdpSocket::bind((ip, 0)).await.expect("bound path");
    let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(1)),
        paths: vec![NetworkPath::new(PathId(1), Some(ip.into()))],
        resolver_view: 0,
    })
    .expect("one physical source");
    let lease = authority
        .commit_candidate(authority.begin_candidate().expect("selected"))
        .expect("live binding");
    authority
        .publish_candidate(&lease)
        .expect("published binding");
    let socket = Arc::new(DirectSocket::new(receive, Some(lease), None));
    let id = 1;
    let mut state = AdaptiveDirectTable::initial(
        NativeTunUdpNatPolicy::AddressAndPortDependent,
        id,
        origin,
        Some(origin),
    );
    state.senders.insert(
        id,
        Arc::new(DirectSender {
            binding: UdpEgressBinding::default(),
            socket: Arc::clone(&socket),
        }),
    );
    let table = Arc::new(Mutex::new(state));
    let reader = ReplyReader {
        id,
        socket,
        table: Arc::downgrade(&table),
    };
    (authority, table, reader, peer)
}

fn released(
    authority: &NetworkAuthority,
    table: &Mutex<AdaptiveDirectTable>,
    socket: &Weak<DirectSocket>,
) {
    assert_eq!(authority.snapshot().active_leases, 0, "physical lease");
    assert!(socket.upgrade().is_none(), "physical socket");
    let after = table.lock().expect("mapping table");
    assert!(after.senders.is_empty());
    assert!(after.allowed.is_empty());
    assert!(after.reverse.is_empty());
    assert_eq!(
        after.flows.len(),
        1,
        "retirement cannot silently move a known flow"
    );
}

#[tokio::test]
async fn abandoning_a_reader_before_first_poll_returns_its_physical_lease() {
    let (authority, table, reader, _peer) = endpoints().await;
    let socket = Arc::downgrade(&reader.socket);
    let (tx, _rx) = mpsc::channel(1);
    drop(reader.run(authority.clone(), tx, CancellationToken::new()));
    released(&authority, &table, &socket);
}

async fn revoke_at_handoff(whole_scope: bool) {
    let (authority, table, reader, peer) = endpoints().await;
    let address = reader.socket.io.local_addr().expect("local address");
    let socket = Arc::downgrade(&reader.socket);
    let (tx, mut rx) = mpsc::channel(1);
    let held = tx.reserve().await.expect("occupy the only queue slot");
    let message = b"received before withdrawal";
    assert_eq!(
        peer.send_to(message, address).await.expect("local send"),
        message.len()
    );
    let mut data = [0; 48];
    let (n, src) = reader
        .socket
        .io
        .peek_from(&mut data)
        .await
        .expect("ready packet");
    assert_eq!(src, peer.local_addr().expect("sender"));
    assert_eq!(&data[..n], message);
    let cancellation = CancellationToken::new();
    let mut pump = Box::pin(tokio::task::unconstrained(reader.run(
        authority.clone(),
        tx.clone(),
        cancellation.clone(),
    )));
    std::future::poll_fn(|cx| {
        assert!(
            pump.as_mut().poll(cx).is_pending(),
            "reply cannot enter the full channel"
        );
        std::task::Poll::Ready(())
    })
    .await;
    let state = socket.upgrade().expect("retained blocked receive");
    let error = state
        .io
        .try_recv_from(&mut data)
        .expect_err("reader consumed the datagram");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    drop(state);
    if whole_scope {
        cancellation.cancel();
    } else {
        authority
            .apply_snapshot(NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: 2,
                default_ipv4: None,
                paths: Vec::new(),
                resolver_view: 0,
            })
            .expect("withdraw secondary");
        assert!(!cancellation.is_cancelled());
    }
    pump.await;
    released(&authority, &table, &socket);
    drop(held);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn withdrawing_a_path_interrupts_a_blocked_reply_without_stopping_the_parent() {
    tokio::time::timeout(Duration::from_secs(30), revoke_at_handoff(false))
        .await
        .expect("withdrawal wakes the reader");
}

#[tokio::test]
async fn stopping_the_parent_interrupts_a_blocked_reply_without_capacity() {
    tokio::time::timeout(Duration::from_secs(30), revoke_at_handoff(true))
        .await
        .expect("cancellation wakes the reader");
}
