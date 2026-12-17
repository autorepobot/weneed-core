// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise actual leased TCP IO before checking the cancelled write-side poll.
use super::*;
use weneed_platform_net::network_causal::{NetworkCancellationCause, NetworkCausalEventKind};
use crate::{NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId};
use std::net::{IpAddr, Ipv4Addr};
use tokio::net::TcpListener;

#[derive(Default)]
struct ReviewWake(std::sync::atomic::AtomicUsize);

impl std::task::Wake for ReviewWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn review_split_order(write_last: bool) {
    let path = |n: u8| {
        NetworkPath::new(
            PathId(u64::from(n)),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, n))),
        )
    };
    let auth = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(1)),
        paths: vec![path(1), path(2)],
        resolver_view: 1,
    })
    .unwrap();
    let lease = auth
        .commit_candidate(auth.begin_candidate().unwrap())
        .unwrap();
    auth.publish_candidate(&lease).unwrap();
    let lease_id = lease.id();
    let (memory, _quiet_peer) = tokio::io::duplex(128);
    let io = RawIo::with_network_lease(RawIo::TestStream(memory), lease);
    let (mut reader, mut writer) = tokio::io::split(io);
    let read_wake = Arc::new(ReviewWake::default());
    let write_wake = Arc::new(ReviewWake::default());
    let r = std::task::Waker::from(Arc::clone(&read_wake));
    let w = std::task::Waker::from(Arc::clone(&write_wake));
    let mut scratch = [0; 1];
    let mut buffer = ReadBuf::new(&mut scratch);
    if !write_last {
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut Context::from_waker(&w), b"x"),
            Poll::Ready(Ok(1))
        ));
    }
    assert!(
        Pin::new(&mut reader)
            .poll_read(&mut Context::from_waker(&r), &mut buffer)
            .is_pending()
    );
    if write_last {
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut Context::from_waker(&w), b"x"),
            Poll::Ready(Ok(1))
        ));
    }
    read_wake.0.store(0, Ordering::SeqCst);
    write_wake.0.store(0, Ordering::SeqCst);
    auth.apply_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 2,
        default_ipv4: Some(PathId(2)),
        paths: vec![path(2)],
        resolver_view: 1,
    })
    .unwrap();
    let read_wakes = read_wake.0.load(Ordering::SeqCst);
    let write_wakes = write_wake.0.load(Ordering::SeqCst);
    let before = auth.network_causal_events(0, 256);
    assert!(before.events.iter().any(|e| e.lease_id == Some(lease_id)
        && e.kind == NetworkCausalEventKind::CancellationSignalled
        && e.first_effective == Some(true)));
    let forced = Pin::new(&mut reader).poll_read(&mut Context::from_waker(&r), &mut buffer);
    assert!(
        matches!(forced, Poll::Ready(Err(ref e)) if e.kind()==io::ErrorKind::ConnectionAborted)
    );
    eprintln!(
        "REVIEW split write_last={write_last} read_task_wakes={read_wakes} writer_task_wakes={write_wakes} explicit_repoll=ConnectionAborted"
    );
    assert!(
        read_wakes > 0,
        "a still-pending reader must be woken when its path is revoked"
    );
}

#[test]
fn split_read_polled_last_control() {
    review_split_order(false);
}

#[test]
fn completed_write_after_pending_read() {
    review_split_order(true);
}

#[tokio::test]
async fn pending_write_keeps_its_cancellation_waker_after_a_read() {
    let a = NetworkPath::new(PathId(1), Some(Ipv4Addr::LOCALHOST.into()));
    let b = NetworkPath::new(PathId(2), Some(Ipv4Addr::new(127, 0, 0, 2).into()));
    let auth = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(1)),
        paths: vec![a, b.clone()],
        resolver_view: 1,
    })
    .unwrap();
    let lease = auth
        .commit_candidate(auth.begin_candidate().unwrap())
        .unwrap();
    auth.publish_candidate(&lease).unwrap();
    let (memory, mut peer) = tokio::io::duplex(1);
    let (mut rx, mut tx) =
        tokio::io::split(RawIo::with_network_lease(RawIo::TestStream(memory), lease));
    tx.write_all(b"x").await.unwrap();
    let counter = Arc::new(ReviewWake::default());
    let w = std::task::Waker::from(Arc::clone(&counter));
    assert!(
        Pin::new(&mut tx)
            .poll_write(&mut Context::from_waker(&w), b"y")
            .is_pending()
    );
    peer.write_all(b"z").await.unwrap();
    let mut data = [0; 1];
    rx.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"z");
    counter.0.store(0, Ordering::SeqCst);
    auth.apply_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 2,
        default_ipv4: Some(PathId(2)),
        paths: vec![b],
        resolver_view: 1,
    })
    .unwrap();
    assert!(counter.0.load(Ordering::SeqCst) > 0);
    let result = Pin::new(&mut tx).poll_write(&mut Context::from_waker(&w), b"y");
    assert!(matches!(result,Poll::Ready(Err(ref e)) if e.kind()==io::ErrorKind::ConnectionAborted));
}

fn assert_cancelled_write_owner(
    authority: &NetworkAuthority,
    lease_id: u64,
    operation: NetworkTransportOperation,
) {
    let causal = authority.network_causal_events(0, 256);
    assert!(causal.complete && !causal.gap && !causal.truncated);
    let events = &causal.events;
    let selected = events
        .iter()
        .find(|event| {
            event.kind == NetworkCausalEventKind::LeaseSelectedForCancellation
                && event.lease_id == Some(lease_id)
                && event.source_sequence == Some(2)
        })
        .unwrap();
    let signal = events
        .iter()
        .find(|event| {
            event.kind == NetworkCausalEventKind::CancellationSignalled
                && event.lease_id == Some(lease_id)
        })
        .unwrap();
    assert_eq!(signal.first_effective, Some(true));
    assert_eq!(signal.cause, Some(NetworkCancellationCause::SourceSnapshot));
    assert_eq!(signal.related_event, Some(selected.event_sequence));
    let owners: Vec<_> = events
        .iter()
        .filter(|event| {
            event.kind == NetworkCausalEventKind::OwnerCancellationObserved
                && event.lease_id == Some(lease_id)
        })
        .collect();
    assert_eq!(owners.len(), 1);
    assert_eq!(
        owners[0].owner,
        Some(NetworkOwnerKind::DirectTcpWrite),
        "{operation:?}"
    );
    assert_eq!(owners[0].related_event, Some(signal.event_sequence));
    assert!(!events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::OwnerCancellationObserved
            && event.lease_id == Some(lease_id)
            && event.owner == Some(NetworkOwnerKind::DirectTcpRead)
    }));
    assert!(events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::LeaseDropped && event.lease_id == Some(lease_id)
    }));
}

async fn cancelled_write_side_observes_write_owner(operation: NetworkTransportOperation) {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let path = |id, address| NetworkPath::new(PathId(id), Some(IpAddr::V4(address)));
        let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![
                path(1, Ipv4Addr::LOCALHOST),
                path(2, Ipv4Addr::new(127, 0, 0, 2)),
            ],
            resolver_view: 1,
        })
        .unwrap();
        let lease = authority
            .commit_candidate(authority.begin_candidate().unwrap())
            .unwrap();
        let lease_id = lease.id();
        authority.publish_candidate(&lease).unwrap();
        let mut socket = RawIo::with_direct_tcp_lease(RawIo::Plain(socket), lease, None);

        // The socket and its production NetworkRawIo owner both do real IO.
        socket.write_all(b"request").await.unwrap();
        let mut request = [0; 7];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");
        peer.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        assert_eq!(authority.snapshot().active_leases, 1);

        // This deterministic fact uses the production invalidation and IO paths.
        authority
            .apply_snapshot(NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: 2,
                default_ipv4: Some(PathId(2)),
                paths: vec![path(2, Ipv4Addr::new(127, 0, 0, 2))],
                resolver_view: 1,
            })
            .unwrap();
        let error = match operation {
            NetworkTransportOperation::Write => {
                socket.write(b"must-not-be-written").await.map(|_| ())
            }
            NetworkTransportOperation::Flush => socket.flush().await,
            NetworkTransportOperation::Shutdown => socket.shutdown().await,
            NetworkTransportOperation::Read => unreachable!("write-side operation"),
        }
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        drop(socket);
        let mut late = Vec::new();
        peer.read_to_end(&mut late).await.unwrap();
        assert!(late.is_empty(), "cancelled write must not reach the socket");
        drop(peer);
        assert_eq!(authority.snapshot().active_leases, 0);

        assert_cancelled_write_owner(&authority, lease_id, operation);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_tcp_cancelled_write_observes_write_owner() {
    cancelled_write_side_observes_write_owner(NetworkTransportOperation::Write).await;
}

#[tokio::test]
async fn direct_tcp_cancelled_flush_observes_write_owner() {
    cancelled_write_side_observes_write_owner(NetworkTransportOperation::Flush).await;
}

#[tokio::test]
async fn direct_tcp_cancelled_shutdown_observes_write_owner() {
    cancelled_write_side_observes_write_owner(NetworkTransportOperation::Shutdown).await;
}

async fn peer_eof_observes_owner(direct_tcp: bool, expected_owner: NetworkOwnerKind) {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let authority = NetworkAuthority::default();
        let lease = authority
            .commit_candidate(authority.begin_candidate().unwrap())
            .unwrap();
        let lease_id = lease.id();
        let mut socket = if direct_tcp {
            RawIo::with_direct_tcp_lease(RawIo::Plain(socket), lease, None)
        } else {
            RawIo::with_network_lease(RawIo::Plain(socket), lease)
        };
        socket.write_all(b"request").await.unwrap();
        let mut request = [0; 7];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");
        peer.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        peer.shutdown().await.unwrap();
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        drop((socket, peer));
        assert_eq!(authority.snapshot().active_leases, 0);
        let causal = authority.network_causal_events(0, 256);
        assert!(causal.complete && !causal.gap && !causal.truncated);
        let eof: Vec<_> = causal
            .events
            .iter()
            .filter(|event| {
                event.kind == NetworkCausalEventKind::TransportEof
                    && event.lease_id == Some(lease_id)
            })
            .collect();
        assert_eq!(eof.len(), 1);
        assert_eq!(eof[0].owner, Some(expected_owner));
        assert_eq!(
            eof[0].transport_operation,
            Some(NetworkTransportOperation::Read)
        );
        assert!(!causal.events.iter().any(|event| {
            matches!(
                event.kind,
                NetworkCausalEventKind::OwnerCancellationObserved
                    | NetworkCausalEventKind::CancellationSignalled
            ) && event.lease_id == Some(lease_id)
        }));
        assert!(causal.events.iter().any(|event| {
            event.kind == NetworkCausalEventKind::LeaseDropped && event.lease_id == Some(lease_id)
        }));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_tcp_peer_eof_observes_read_owner() {
    peer_eof_observes_owner(true, NetworkOwnerKind::DirectTcpRead).await;
}

#[tokio::test]
async fn raw_peer_eof_retains_raw_io_owner() {
    peer_eof_observes_owner(false, NetworkOwnerKind::RawIo).await;
}
