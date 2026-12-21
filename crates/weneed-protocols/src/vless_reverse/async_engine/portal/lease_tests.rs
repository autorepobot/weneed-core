// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::tests::test_portal_pool;
use super::*;
use crate::native_socks_transport::NativeSocksRead;
use std::task::Poll;

const LIMIT: Duration = Duration::from_secs(30);

struct Pair {
    pool: PortalPool,
    endpoint: PortalOutboundEndpoint,
    worker: Arc<PortalWorkerHandle>,
    peer: WorkerWriteHalf,
    reader: WorkerReadHalf,
}

impl Pair {
    async fn new() -> Self {
        let pool = test_portal_pool(30);
        let (local, remote) = tokio::io::duplex(65_536);
        let (reader, writer) = tokio::io::split(local);
        let (peer_read, peer_write) = tokio::io::split(remote);
        pool.accept_worker(
            [0x42; 16],
            WorkerReadHalf::Plain {
                prefix: Vec::new(),
                prefix_off: 0,
                io: Box::pin(reader),
            },
            WorkerWriteHalf::Plain {
                io: Box::pin(writer),
                carrier_write_budget: None,
            },
            None,
            CancellationToken::new(),
        );
        let worker = pool
            .0
            .workers
            .lock()
            .expect("worker table")
            .values()
            .next()
            .cloned()
            .expect("one live worker");
        let endpoint = PortalOutboundEndpoint {
            outbound_tag: "reverse".into(),
            tcp_relay: true,
            #[cfg(feature = "udp-relay")]
            udp_relay: true,
            pool_slot: Arc::new(OnceLock::new()),
        };
        endpoint.bind_pool(pool.clone());
        let mut reader = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(peer_read),
        };
        let frame = tokio::time::timeout(LIMIT, reader.read_mux_frame())
            .await
            .expect("initial frame")
            .expect("valid mux");
        assert_eq!(frame.session_id, CONTROL_SESSION_ID);
        Self {
            pool,
            endpoint,
            worker,
            peer: WorkerWriteHalf::Plain {
                io: Box::pin(peer_write),
                carrier_write_budget: None,
            },
            reader,
        }
    }

    async fn open(&self) -> ReverseUploadReady {
        let target = Destination::new(
            weneed_routing_core::Network::Tcp,
            weneed_routing_core::Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            80,
        );
        let ready = self
            .endpoint
            .begin_scoped(
                &target,
                Instant::now() + LIMIT,
                &CancellationToken::new(),
                Arc::new(RawSessionFacts::new()),
                None,
                None,
            )
            .await
            .expect("open reverse stream");
        let RawUploadReady::Reverse(stream) = ready else {
            panic!("wrong carrier")
        };
        stream
    }

    fn active(&self) -> usize {
        let ledger = self.pool.0.ledger.lock().expect("ledger");
        assert_eq!(ledger.workers.len(), 1);
        ledger.workers[0].active_substreams
    }

    fn reserve_remaining(&self) -> Vec<mpsc::OwnedPermit<MuxFrame>> {
        let mut permits = Vec::new();
        while let Ok(permit) = self.worker.writer_tx.clone().try_reserve_owned() {
            permits.push(permit);
        }
        assert!(!permits.is_empty());
        permits
    }

    fn finish(self) {
        self.pool.begin_shutdown();
        let result = self.pool.finish_shutdown(CloseBudget {
            start: Instant::now(),
            limit: LIMIT,
            trigger: DrainTrigger::Shutdown {
                shutdown_drain_secs: 0,
            },
        });
        assert!(result.clean(), "{result:?}");
    }
}

#[tokio::test]
async fn peer_end_followed_by_local_release_leaves_the_sibling_registered() {
    let mut pair = Pair::new().await;
    let mut first = pair.open().await;
    let other = pair.open().await;
    assert_eq!(pair.active(), 2);
    pair.peer
        .send_mux_frame(MuxFrame {
            session_id: first.writer.session_id,
            status: MuxStatus::End,
            opt: 0,
            target: None,
            endpoints: None,
            payload: None,
        })
        .await
        .expect("remote end");
    let count = tokio::time::timeout(LIMIT, first.reader.read(&mut [0; 1]))
        .await
        .expect("remote close observed")
        .expect("clean end");
    assert_eq!(count, 0);
    assert_eq!(pair.active(), 1);
    drop(first);
    assert_eq!(
        pair.active(),
        1,
        "the first stream released the sibling's slot"
    );
    drop(other);
    assert_eq!(pair.active(), 0);
    pair.finish();
}

#[tokio::test]
async fn cancelling_an_open_while_the_writer_is_full_leaves_no_session() {
    let pair = Pair::new().await;
    let permits = pair.reserve_remaining();
    {
        let mut open = Box::pin(pair.open());
        std::future::poll_fn(|cx| {
            assert!(open.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    assert_eq!(pair.active(), 0);
    drop(permits);
    let next = pair.open().await;
    assert_eq!(pair.active(), 1);
    drop(next);
    pair.finish();
}

#[tokio::test]
async fn shutdown_interrupts_an_open_already_waiting_on_a_full_worker() {
    let mut pair = Pair::new().await;
    let stream = pair.open().await;
    let opened = pair.reader.read_mux_frame().await.expect("initial stream");
    assert_eq!(opened.status, MuxStatus::New);
    let permits = pair.reserve_remaining();
    {
        let cancel = CancellationToken::new();
        let target = Destination::new(
            weneed_routing_core::Network::Tcp,
            weneed_routing_core::Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            80,
        );
        let open = pair
            .pool
            .open_substream(&target, None, None, Instant::now() + LIMIT, &cancel);
        tokio::pin!(open);
        std::future::poll_fn(|cx| {
            assert!(open.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        pair.pool.begin_shutdown();
        let outcome = tokio::time::timeout(LIMIT, open)
            .await
            .expect("shutdown wake");
        assert!(matches!(outcome, Err(TcpDispatchError::Cancelled)));
        assert_eq!(pair.active(), 1);
    }
    drop(permits);
    drop(stream);
    pair.finish();
}

#[tokio::test]
async fn data_pressure_cannot_drop_the_terminal_or_worker_drain_frames() {
    let mut pair = Pair::new().await;
    let session = pair.open().await;
    let id = session.writer.session_id;
    let initial = tokio::time::timeout(LIMIT, pair.reader.read_mux_frame())
        .await
        .expect("initial stream")
        .expect("valid frame");
    assert_eq!((initial.session_id, initial.status), (id, MuxStatus::New));
    let saturated = pair.reserve_remaining();
    pair.pool.transition_worker_to_drain(&pair.worker);
    pair.pool.transition_worker_to_drain(&pair.worker);
    drop(session);
    for (expected_id, expected_status) in [
        (CONTROL_SESSION_ID, MuxStatus::Keep),
        (CONTROL_SESSION_ID, MuxStatus::End),
        (id, MuxStatus::End),
    ] {
        let got = tokio::time::timeout(LIMIT, pair.reader.read_mux_frame())
            .await
            .expect("terminal frame")
            .expect("valid frame");
        assert_eq!((got.session_id, got.status), (expected_id, expected_status));
        if got.status == MuxStatus::Keep {
            let control = crate::vless_reverse::decode_control_message(
                got.payload.as_deref().expect("drain payload"),
            )
            .expect("control");
            assert_eq!(control.state, ControlState::Drain);
        }
    }
    drop(saturated);
    pair.finish();
}
