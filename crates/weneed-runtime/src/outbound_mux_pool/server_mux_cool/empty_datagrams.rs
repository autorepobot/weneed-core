// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::empty_flow_vision_xudp_tests::mux_context;
use super::*;
use crate::vless_reverse::MuxAddr;
use std::time::Duration;
use weneed_protocols::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{
    ServerUdpRoutePlan, ServerUdpRouteRequest, UdpDestinationOpenRequest, UdpDispatchError, UdpOpen,
};

struct Observed(mpsc::UnboundedSender<(u16, Vec<u8>)>);
impl UdpDispatcher for Observed {
    fn plan_server_udp_route<'a>(
        &'a self,
        request: ServerUdpRouteRequest,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
        self.0
            .send((
                request.logical.port(),
                request.initial_payload.expect("packet present"),
            ))
            .expect("capture request");
        // Do not cache an association: record each packet at the routing boundary.
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }
}

fn frame(status: MuxStatus, port: u16, payload: Option<Vec<u8>>) -> MuxFrame {
    MuxFrame {
        session_id: 3,
        status,
        opt: if payload.is_some() { MUX_OPT_DATA } else { 0 },
        target: Some(MuxTarget {
            net: MuxNet::Udp,
            port,
            addr: MuxAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST.octets()),
        }),
        endpoints: None,
        payload,
    }
}

async fn check(gid: Option<[u8; 8]>, with_data: bool) {
    let mut ctx = mux_context(false, false);
    let (observe, mut seen) = mpsc::unbounded_channel();
    ctx.udp_dispatcher = Some(Arc::new(Observed(observe)));
    let mut owner = migration::MigrationOwner::default();
    ctx.xudp_global = owner.handle();
    let (writer, _rx) = mpsc::channel(4);
    let cancel = CancellationToken::new();
    let ends = EndQueue::default();
    let mut tasks = JoinSet::new();
    let mut subs = BTreeMap::new();
    let mut state = MuxCoolLoopState {
        ctx: &ctx,
        per_conn_limit: 4,
        writer_tx: &writer,
        ends: &ends,
        cancellation: &cancel,
        subs: &mut subs,
        sub_tasks: &mut tasks,
    };
    let first = frame(MuxStatus::New, 1234, with_data.then(Vec::new));
    assert!(matches!(
        handle_mux_cool_new_frame(&mut state, first, gid).await,
        NewFrameAction::Continue
    ));
    if with_data {
        assert_eq!(seen.recv().await.expect("NEW"), (1234, Vec::new()));
    }
    for packet in [None, Some(Vec::new()), Some(b"marker".to_vec())] {
        handle_mux_cool_keep_frame(&ctx, &subs, frame(MuxStatus::Keep, 5353, packet)).await;
    }
    assert_eq!(seen.recv().await.expect("empty KEEP"), (5353, Vec::new()));
    assert_eq!(
        seen.recv().await.expect("marker"),
        (5353, b"marker".to_vec())
    );
    finish_substream(&ctx, &writer, &mut subs, 3, Some(Vec::new())).expect("END with data");
    assert_eq!(seen.recv().await.expect("empty END"), (1234, Vec::new()));
    assert_eq!(ends.next().await.expect("END"), 3);
    while let Some(result) = tasks.join_next().await {
        result.expect("UDP closed");
    }
    assert!(owner.shutdown(Duration::from_secs(10)).await);
    assert!(seen.try_recv().is_err());
}

#[tokio::test]
async fn new_and_keep_distinguish_zero_byte_datagrams_from_no_data() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for gid in [None, Some([0; 8]), Some([0x72; 8])] {
            for data in [false, true] {
                check(gid, data).await;
            }
        }
    })
    .await
    .expect("route all data-bearing UDP and XUDP frames");
}
