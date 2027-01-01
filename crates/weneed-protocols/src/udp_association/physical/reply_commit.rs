// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Control the queue capacity directly and poll the actual reply task.
use super::*;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;
use weneed_platform_net::connection_budget::ConnectionBudget;

async fn poll_once<F: Future>(mut f: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(f.as_mut().poll(cx))).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handoff {
    Queued,
    Blocked,
    RevokedBeforeSignal,
}

async fn handoff(order: Handoff) {
    let authority = NetworkAuthority::default();
    let lease = authority
        .commit_candidate(authority.begin_candidate().expect("path"))
        .expect("lease");
    let budget = ConnectionBudget::new(1);
    let permit = budget.reserve().expect("only socket permit");
    let io = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("socket");
    let source = io.local_addr().expect("source");
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("peer");
    let raw = peer.local_addr().expect("remote");
    let original = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("original address holder");
    let virtual_address = original.local_addr().expect("virtual endpoint");
    let socket = Arc::new(DirectSocket::new(io, Some(lease.clone()), Some(permit)));
    let mut entries = AdaptiveDirectTable::initial(
        NativeTunUdpNatPolicy::AddressAndPortDependent,
        8,
        raw,
        Some(virtual_address),
    );
    entries.senders.insert(
        8,
        Arc::new(DirectSender {
            binding: UdpEgressBinding::default(),
            socket: Arc::clone(&socket),
        }),
    );
    let table = Arc::new(Mutex::new(entries));
    let reader = ReplyReader {
        id: 8,
        socket: Arc::clone(&socket),
        table: Arc::downgrade(&table),
    };
    let stop = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel(1);
    let blocker = if order == Handoff::Queued {
        None
    } else {
        Some(tx.try_reserve().expect("fill queue"))
    };
    let mut task = Box::pin(reader.run(authority.clone(), tx.clone(), stop));
    assert_eq!(peer.send_to(b"one", source).await.expect("response"), 3);
    socket.io.readable().await.expect("ready datagram");
    assert!(
        poll_once(task.as_mut()).await.is_pending(),
        "reader should still be active"
    );
    assert_eq!(
        socket
            .io
            .try_recv(&mut [0; 8])
            .expect_err("response consumed")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(rx.len(), usize::from(order == Handoff::Queued));
    drop(socket);
    let (entered, signal) = lease.arm_cancellation_probe_for_test();
    let owner = authority.clone();
    let worker = std::thread::spawn(move || owner.stop());
    entered
        .recv_timeout(Duration::from_secs(15))
        .expect("revocation selected");
    assert!(lease.is_revoked() && !lease.is_cancelled());
    let mut done = false;
    if order == Handoff::RevokedBeforeSignal {
        drop(blocker);
        done = poll_once(task.as_mut()).await.is_ready();
    }
    let early = rx.len();
    signal.send(()).expect("release signalling");
    worker.join().expect("owner exited");
    if !done {
        task.await;
    }
    let remaining = table.lock().expect("table").registered_sockets();
    println!(
        "queue order={order:?} queued_before_signal={early} queued_after_signal={} remaining={remaining} permits={}",
        rx.len(),
        budget.occupied()
    );
    assert_eq!(remaining, 0);
    assert_eq!(budget.occupied(), 0);
    if order == Handoff::Queued {
        let result = rx.try_recv().expect("committed response").expect("payload");
        assert_eq!(result.payload, b"one");
        assert_eq!(result.source, raw);
        assert_eq!(result.restored_source, virtual_address);
    } else {
        assert_eq!(
            early, 0,
            "capacity arriving after revocation admitted a pending reply"
        );
    }
    assert!(rx.is_empty());
}

#[tokio::test]
async fn a_queued_response_keeps_its_original_address() {
    tokio::time::timeout(Duration::from_secs(45), handoff(Handoff::Queued))
        .await
        .expect("queued reply");
}

#[tokio::test]
async fn revocation_drains_a_reader_waiting_for_queue_capacity() {
    tokio::time::timeout(Duration::from_secs(45), handoff(Handoff::Blocked))
        .await
        .expect("full queue");
}

#[tokio::test]
async fn late_capacity_cannot_publish_a_response_after_revocation_was_selected() {
    tokio::time::timeout(
        Duration::from_secs(45),
        handoff(Handoff::RevokedBeforeSignal),
    )
    .await
    .expect("delayed signal");
}

#[tokio::test]
async fn only_registered_peers_can_use_their_association_filter() {
    let socket = Arc::new(DirectSocket::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("direct"),
        None,
        None,
    ));
    let raw = SocketAddr::from((Ipv4Addr::LOCALHOST, 5001));
    let translated = SocketAddr::from((Ipv4Addr::LOCALHOST, 5002));
    let other = SocketAddr::from((Ipv4Addr::LOCALHOST, 5003));
    let foreign = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 5004));
    for policy in [
        NativeTunUdpNatPolicy::EndpointIndependent,
        NativeTunUdpNatPolicy::AddressDependent,
        NativeTunUdpNatPolicy::AddressAndPortDependent,
    ] {
        let mut table = AdaptiveDirectTable::initial(policy, 5, raw, Some(translated));
        assert_eq!(table.reply_source(5, raw), None);
        for id in [5, 6] {
            table.senders.insert(
                id,
                Arc::new(DirectSender {
                    binding: UdpEgressBinding::default(),
                    socket: Arc::clone(&socket),
                }),
            );
        }
        assert_eq!(table.reply_source(5, raw), Some(translated));
        let non_exact = policy != NativeTunUdpNatPolicy::AddressAndPortDependent;
        assert_eq!(table.reply_source(5, other), non_exact.then_some(other));
        assert_eq!(table.reply_source(6, raw), non_exact.then_some(raw));
        assert_eq!(
            table.reply_source(5, foreign),
            (policy == NativeTunUdpNatPolicy::EndpointIndependent).then_some(foreign)
        );
        drop(table.withdraw(5).expect("remove entry"));
        assert_eq!(table.reply_source(5, raw), None);
        assert_eq!(table.reply_source(6, raw), None);
    }
}
