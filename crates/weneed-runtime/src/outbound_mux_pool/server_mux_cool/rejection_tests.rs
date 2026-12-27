// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::empty_flow_vision_xudp_tests::{mux_context, tcp_target};
use super::*;
use crate::outbound_mux_pool::read_forward_mux_frame;
use crate::vless_reverse::MuxAddr;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const LIMIT: Duration = Duration::from_secs(20);

#[test]
fn terminal_tcp_bytes_precede_eof_and_a_full_delivery_queue_reports_failure() {
    let ctx = mux_context(false, false);
    let (writer, _out) = mpsc::channel(2);
    for contents in [None, Some(Vec::new()), Some(b"tail".to_vec())] {
        let (tx, mut rx) = mpsc::channel(1);
        let mut entries = BTreeMap::from([(9, InboundSubEntry::Tcp(tx))]);
        finish_substream(&ctx, &writer, &mut entries, 9, contents.clone()).expect("END");
        if contents.as_ref().is_some_and(|bytes| !bytes.is_empty()) {
            assert_eq!(rx.try_recv().expect("last bytes"), b"tail");
        }
        assert_eq!(
            rx.try_recv().expect_err("end"),
            mpsc::error::TryRecvError::Disconnected
        );
    }
    let (tx, mut rx) = mpsc::channel(1);
    tx.try_send(b"queued".to_vec()).expect("fill queue");
    let mut entries = BTreeMap::from([(9, InboundSubEntry::Tcp(tx))]);
    assert!(matches!(
        finish_substream(&ctx, &writer, &mut entries, 9, Some(b"tail".to_vec())),
        Err(AsyncSocksSessionError::Session(
            crate::SocksSessionError::RelayIo {
                kind: io::ErrorKind::WouldBlock,
                ..
            }
        ))
    ));
    assert_eq!(rx.try_recv().expect("unaltered earlier bytes"), b"queued");
}

#[tokio::test]
async fn overflowing_the_end_reserve_is_a_visible_carrier_failure() {
    struct Saturated(std::io::Cursor<Vec<u8>>);
    impl AsyncRead for Saturated {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            dst: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, dst)
        }
    }
    impl AsyncWrite for Saturated {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    let mut ctx = mux_context(false, false);
    ctx.tcp_relay = true;
    ctx.streams = crate::connection_budget::StreamBudget::bounded(1);
    let _occupied = ctx.streams.reserve().expect("deny further opens");
    let mut input = Vec::new();
    for number in 1..=MUX_WRITER_CAP + 1 {
        let id = u16::try_from(number).expect("bounded stream ID");
        input.extend_from_slice(
            &crate::outbound_mux_pool::encode_forward_mux_frame(&request(id, MuxNet::Tcp), None)
                .expect("NEW"),
        );
    }
    let failure = tokio::time::timeout(
        LIMIT,
        serve_inbound_forward_mux_cool_io(
            Saturated(std::io::Cursor::new(input)),
            ctx,
            &CancellationToken::new(),
        ),
    )
    .await
    .expect("carrier terminates on overflow")
    .expect_err("reject pressure cannot look successful");
    assert!(matches!(
        failure,
        AsyncSocksSessionError::Session(crate::SocksSessionError::RelayIo {
            direction: crate::SocksRelayDirection::Downlink,
            kind: io::ErrorKind::WouldBlock,
            ..
        })
    ));
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn udp_and_migratable_xudp_release_capacity_before_their_end_under_pressure() {
    tokio::time::timeout(LIMIT, async {
        for gid in [None, Some([0x59; 8])] {
            let mut ctx = mux_context(false, false);
            ctx.udp_dispatcher = Some(Arc::new(Unused));
            let mut owner = migration::MigrationOwner::default();
            ctx.xudp_global = owner.handle();
            ctx.streams = crate::connection_budget::StreamBudget::bounded(1);
            ctx.udp_nat.max_sessions = Some(1);
            ctx.resource_budgets =
                Some(crate::connection_budget::CoreResourceBudgets::from_limits(
                    weneed_config_adapter::GeneralLimits::default(),
                ));
            let mut subs = BTreeMap::new();
            let mut tasks = JoinSet::new();
            let token = CancellationToken::new();
            let (tx, rx) = mpsc::channel(1);
            tx.try_send(mux_end_msg(8)).expect("writer saturated");
            let ends = EndQueue::default();
            let mut state = MuxCoolLoopState {
                ctx: &ctx,
                per_conn_limit: 2,
                writer_tx: &tx,
                ends: &ends,
                cancellation: &token,
                subs: &mut subs,
                sub_tasks: &mut tasks,
            };
            let result = handle_mux_cool_new_frame(&mut state, request(9, MuxNet::Udp), gid).await;
            assert!(matches!(result, NewFrameAction::Continue));
            assert!(subs.contains_key(&9));
            assert_eq!(ctx.streams.occupied(), 1);
            finish_substream(&ctx, &tx, &mut subs, 9, None).expect("UDP END");
            assert_eq!(ends.next().await.expect("UDP terminal"), 9);
            assert_eq!(ctx.streams.occupied(), 0);
            let _next = reserve_inbound_udp_nat_session(
                ctx.resource_budgets.as_ref(),
                &ctx.inbound_tag,
                ctx.udp_nat,
            )
            .expect("session already available")
            .expect("limited NAT");
            while let Some(result) = tasks.join_next().await {
                result.expect("local UDP driver");
            }
            assert!(owner.shutdown(LIMIT).await);
            let (wire, mut peer) = tokio::io::duplex(128);
            let done = CancellationToken::new();
            done.cancel();
            writer::run(wire, rx, token, done, ends.clone())
                .await
                .expect("writer drained");
            for required in [8, 9] {
                let frame = read_forward_mux_frame(&mut peer).await.expect("END").0;
                assert_eq!((frame.session_id, frame.status), (required, MuxStatus::End));
            }
            assert!(!ends.contains(9));
        }
    })
    .await
    .expect("old writer pressure cannot retain UDP resources");
}

fn request(id: u16, net: MuxNet) -> MuxFrame {
    MuxFrame {
        session_id: id,
        status: MuxStatus::New,
        opt: 0,
        target: Some(MuxTarget {
            net,
            ..tcp_target()
        }),
        endpoints: None,
        payload: None,
    }
}

#[cfg(feature = "udp-relay")]
struct Unused;
#[cfg(feature = "udp-relay")]
impl UdpDispatcher for Unused {
    fn open_destination<'a>(
        &'a self,
        _: weneed_protocols::udp_hooks::UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> weneed_protocols::native_socks_transport::NativeFuture<
        'a,
        Result<weneed_protocols::udp_hooks::UdpOpen, weneed_protocols::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async { Err(weneed_protocols::udp_hooks::UdpDispatchError::Unsupported) })
    }
}

async fn reject(ctx: &InboundMuxDispatchContext, frame: MuxFrame, gid: Option<[u8; 8]>) {
    let id = frame.session_id;
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(mux_end_msg(1))
        .expect("saturate ordinary frames");
    let ends = EndQueue::default();
    let cancel = CancellationToken::new();
    let (live, mut receive) = mpsc::channel(1);
    let mut subs = BTreeMap::from([(1, InboundSubEntry::Tcp(live))]);
    let mut tasks = JoinSet::new();
    let mut state = MuxCoolLoopState {
        ctx,
        per_conn_limit: 64,
        writer_tx: &tx,
        ends: &ends,
        cancellation: &cancel,
        subs: &mut subs,
        sub_tasks: &mut tasks,
    };
    let result = handle_mux_cool_new_frame(&mut state, frame, gid).await;
    assert!(matches!(result, NewFrameAction::Continue));
    assert!(tasks.is_empty() && !subs.contains_key(&id));
    // The reader can still process an existing stream's END before the
    // writer makes any progress at all.
    finish_substream(ctx, &tx, &mut subs, 1, None).expect("end existing connection");
    assert!(receive.recv().await.is_none());
    assert!(ends.contains(id));
    let (wire, mut peer) = tokio::io::duplex(128);
    let drain = CancellationToken::new();
    drain.cancel();
    writer::run(wire, rx, cancel, drain, ends.clone())
        .await
        .expect("write both frames");
    for sid in [1, id] {
        let frame = read_forward_mux_frame(&mut peer)
            .await
            .expect("wire frame")
            .0;
        assert_eq!((frame.session_id, frame.status), (sid, MuxStatus::End));
    }
    assert_eq!(peer.read(&mut [0]).await.expect("wire EOF"), 0);
    assert!(!ends.contains(id));
}

#[tokio::test]
async fn malformed_or_over_budget_tcp_new_preserves_an_end_behind_full_data() {
    tokio::time::timeout(LIMIT, async {
        let mut ctx = mux_context(false, false);
        reject(&ctx, request(2, MuxNet::Tcp), None).await;
        ctx.tcp_relay = true;
        let mut invalid = request(3, MuxNet::Tcp);
        invalid.target.as_mut().expect("TCP target").addr = MuxAddr::Domain(String::new());
        reject(&ctx, invalid, None).await;
        ctx.streams = crate::connection_budget::StreamBudget::bounded(1);
        let _full = ctx.streams.reserve().expect("hold only stream");
        reject(&ctx, request(4, MuxNet::Tcp), None).await;
    })
    .await
    .expect("TCP admission cannot wait on saturated output");
}

#[tokio::test]
async fn unsupported_or_over_budget_udp_and_xudp_are_confirmed() {
    tokio::time::timeout(LIMIT, async {
        let mut ctx = mux_context(false, false);
        ctx.allow_udp = false;
        reject(&ctx, request(2, MuxNet::Udp), None).await;
        #[cfg(feature = "udp-relay")]
        {
            ctx.allow_udp = true;
            reject(&ctx, request(3, MuxNet::Udp), None).await;
            ctx.udp_dispatcher = Some(Arc::new(Unused));
            let mut invalid = request(4, MuxNet::Udp);
            invalid.target.as_mut().expect("UDP target").addr = MuxAddr::Domain(String::new());
            reject(&ctx, invalid, None).await;
            reject(&ctx, request(5, MuxNet::Udp), Some([1; 8])).await;
            let owner = migration::MigrationOwner::default();
            ctx.xudp_global = owner.handle();
            ctx.streams = crate::connection_budget::StreamBudget::bounded(1);
            let held = ctx.streams.reserve().expect("hold only stream");
            for gid in [None, Some([7; 8])] {
                reject(&ctx, request(6, MuxNet::Udp), gid).await;
            }
            drop(held);
            ctx.udp_nat.max_sessions = Some(1);
            ctx.resource_budgets =
                Some(crate::connection_budget::CoreResourceBudgets::from_limits(
                    weneed_config_adapter::GeneralLimits::default(),
                ));
            let _session = reserve_inbound_udp_nat_session(
                ctx.resource_budgets.as_ref(),
                &ctx.inbound_tag,
                ctx.udp_nat,
            )
            .expect("hold NAT session")
            .expect("bounded NAT");
            for gid in [None, Some([8; 8])] {
                reject(&ctx, request(7, MuxNet::Udp), gid).await;
                assert_eq!(ctx.streams.occupied(), 0);
            }
        }
    })
    .await
    .expect("UDP rejection cannot wait on saturated output");
}

#[tokio::test]
async fn blocked_physical_writer_fails_or_cancels_with_a_pending_end() {
    tokio::time::timeout(LIMIT, async {
        for interrupted in [true, false] {
            let (tx, rx) = mpsc::channel(1);
            tx.try_send(mux_end_msg(7)).expect("earlier accepted frame");
            let (wire, mut peer) = tokio::io::duplex(1);
            let cancel = CancellationToken::new();
            let ends = EndQueue::default();
            let work = writer::run(
                wire,
                rx,
                cancel.clone(),
                CancellationToken::new(),
                ends.clone(),
            );
            tokio::pin!(work);
            tokio::select! {
                result=&mut work=>panic!("writer must be blocked: {result:?}"),
                first=peer.read_u8()=>{first.expect("consume one byte");}
            }
            ends.enqueue(9);
            if interrupted {
                cancel.cancel();
                work.await.expect("explicit shutdown");
            } else {
                let error = work.await.expect_err("unconfirmed END");
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            }
            assert!(ends.contains(9));
            assert!(tx.is_closed());
        }
    })
    .await
    .expect("END must outlive transient pressure but never wait forever");
}
