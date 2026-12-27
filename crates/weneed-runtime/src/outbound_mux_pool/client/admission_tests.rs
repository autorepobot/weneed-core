// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::read_forward_mux_frame;
use super::*;
use std::time::Duration;
use weneed_routing_core::{Host, Network};

const LIMIT: Duration = Duration::from_secs(12);

fn start(size: usize) -> (MuxCoolClientSession, tokio::io::DuplexStream) {
    let (io, peer) = tokio::io::duplex(size);
    let session = MuxCoolClientSession::start(
        io,
        #[cfg(feature = "udp-relay")]
        None,
        CancellationToken::new(),
    );
    (session, peer)
}

fn target(network: Network) -> RouteDest {
    RouteDest::new(
        network,
        Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
        1234,
    )
}

async fn abandon<T>(future: impl Future<Output = T>) {
    tokio::select! {
        biased;
        _ = future => panic!("held capacity must prevent publication"),
        () = std::future::ready(()) => {}
    }
}

async fn check_empty(session: &MuxCoolClientSession) {
    assert_eq!(session.active_streams(), 0);
    assert!(session.substreams.lock().await.is_empty());
    assert_eq!(session.next_sid.load(Ordering::Acquire), 1);
    assert_eq!(session.writer_tx.capacity(), MUX_WRITER_CAP);
}

#[tokio::test]
async fn abandoned_tcp_and_udp_opens_leave_no_reservations_or_ids() {
    let (session, _peer) = start(1024);
    for hold_writer in [true, false] {
        let permits = hold_writer.then(|| {
            session
                .writer_tx
                .try_reserve_many(MUX_WRITER_CAP)
                .expect("fill queue")
        });
        let map = if hold_writer {
            None
        } else {
            Some(session.substreams.lock().await)
        };
        abandon(session.open_tcp(&target(Network::Tcp))).await;
        #[cfg(feature = "udp-relay")]
        for multi in [false, true] {
            abandon(session.open_udp_with_mode(&target(Network::Udp), multi)).await;
        }
        drop(map);
        drop(permits);
        check_empty(&session).await;
    }
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
}

#[tokio::test]
async fn cancelled_carrier_fences_a_reserved_but_unpublished_stream() {
    let (session, _peer) = start(1024);
    let dest = target(Network::Tcp);
    let map = session.substreams.lock().await;
    let open = session.open_tcp(&dest);
    tokio::pin!(open);
    abandon(open.as_mut()).await;
    assert_eq!(session.writer_tx.capacity(), MUX_WRITER_CAP - 1);
    session.cancel.cancel();
    let failure = tokio::time::timeout(LIMIT, open)
        .await
        .expect("wake cancelled open")
        .err()
        .expect("cancelled");
    assert_eq!(failure.kind(), io::ErrorKind::BrokenPipe);
    drop(map);
    check_empty(&session).await;
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
}

#[path = "reply_drain_tests.rs"]
mod reply_drain_tests;

async fn next_frame(peer: &mut tokio::io::DuplexStream) -> MuxFrame {
    tokio::time::timeout(LIMIT, read_forward_mux_frame(peer))
        .await
        .expect("receive a complete frame")
        .expect("valid frame")
        .0
}

#[tokio::test]
async fn writer_outlives_reader_and_a_cancelled_end_can_still_be_sent() {
    let (session, mut peer) = start(4096);
    let (reader, mut writer) = session
        .open_tcp(&target(Network::Tcp))
        .await
        .expect("open TCP");
    drop(reader);
    assert_eq!(session.active_streams(), 1);
    assert_eq!(next_frame(&mut peer).await.status, MuxStatus::New);
    assert_eq!(
        writer
            .write(b"kept")
            .await
            .expect("write after reader drop"),
        4
    );
    assert_eq!(
        next_frame(&mut peer).await.payload.as_deref(),
        Some(b"kept".as_slice())
    );
    let permits = session
        .writer_tx
        .try_reserve_many(MUX_WRITER_CAP)
        .expect("hold END capacity");
    abandon(writer.close_session()).await;
    let entries = session.substreams.lock().await;
    drop(writer);
    drop(entries);
    assert_eq!(next_frame(&mut peer).await.status, MuxStatus::End);
    drop(permits);
    tokio::time::timeout(LIMIT, session.wait_until_idle())
        .await
        .expect("release last half");
    tokio::time::timeout(LIMIT, session.drain_writer())
        .await
        .expect("process deferred removal");
    assert!(session.substreams.lock().await.is_empty());
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn udp_lifetime_counts_both_halves_and_ends_only_once() {
    let (session, mut peer) = start(4096);
    let (reader, mut writer) = session
        .open_udp_with_mode(&target(Network::Udp), true)
        .await
        .expect("UDP");
    writer.close().await.expect("first close");
    writer.close().await.expect("repeated close");
    assert!(writer.send(b"after close").await.is_err());
    drop(writer);
    assert_eq!(session.active_streams(), 1);
    drop(reader);
    assert_eq!(session.active_streams(), 0);
    assert!(session.substreams.lock().await.is_empty());
    tokio::time::timeout(LIMIT, session.drain_writer())
        .await
        .expect("drain UDP");
    assert_eq!(next_frame(&mut peer).await.status, MuxStatus::New);
    assert_eq!(next_frame(&mut peer).await.status, MuxStatus::End);
    assert_eq!(
        tokio::time::timeout(LIMIT, peer.read(&mut [0]))
            .await
            .expect("writer closed")
            .expect("EOF"),
        0
    );
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
}

#[tokio::test]
async fn exhausted_id_space_never_wraps_or_allocates_another_mapping() {
    let (session, mut peer) = start(4096);
    session
        .next_sid
        .store(MUX_COOL_HARD_SESSION_CAP, Ordering::Release);
    let halves = session
        .open_tcp(&target(Network::Tcp))
        .await
        .expect("last allowed SID");
    assert_eq!(
        u32::from(next_frame(&mut peer).await.session_id),
        MUX_COOL_HARD_SESSION_CAP
    );
    for _ in 0..2 {
        let error = session
            .open_tcp(&target(Network::Tcp))
            .await
            .err()
            .expect("session exhausted");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        #[cfg(feature = "udp-relay")]
        assert!(
            session
                .open_udp_with_mode(&target(Network::Udp), false)
                .await
                .is_err()
        );
    }
    assert_eq!(
        session.next_sid.load(Ordering::Acquire),
        MUX_COOL_HARD_SESSION_CAP + 1
    );
    assert_eq!(session.active_streams(), 1);
    assert_eq!(session.substreams.lock().await.len(), 1);
    drop(halves);
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
}

#[tokio::test]
async fn carrier_cancel_stops_an_in_progress_write_without_forced_abort() {
    let (session, mut peer) = start(1);
    let _halves = session
        .open_tcp(&target(Network::Tcp))
        .await
        .expect("queue a frame");
    tokio::time::timeout(LIMIT, peer.read_u8())
        .await
        .expect("partial write")
        .expect("frame prefix");
    session.cancel.cancel();
    let workers = session
        .tasks
        .lock()
        .await
        .iter()
        .map(tokio::task::JoinHandle::abort_handle)
        .collect::<Vec<_>>();
    tokio::time::timeout(LIMIT, async {
        while workers.iter().any(|worker| !worker.is_finished()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancellation must interrupt write_all");
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
}
