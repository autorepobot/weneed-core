// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The real peer command cancels the route while a synthetic native call is running.
use super::super::{AdmissionFailure, FlowKind, NoDns};
use super::*;
use crate::udp_hooks::{
    IcmpEchoRequest, UdpDestinationOpenRequest, UdpDispatchError, UdpDispatcher, UdpOpen,
    icmp_work::blocking_echo,
};
use std::io;
use std::time::{Duration, Instant};
use weneed_platform_net::connection_budget::icmp::Exhausted;

struct Direct;

impl WgIcmpRouter for Direct {
    fn route_icmp<'a>(
        &'a self,
        _: WgIcmpRouteRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = WgIcmpRouteTarget> + Send + 'a>> {
        Box::pin(async {
            WgIcmpRouteTarget::Direct {
                target_ip: [192, 0, 2, 42].into(),
                network_selection: None,
            }
        })
    }
}

struct Boundary {
    entered: mpsc::UnboundedSender<std::sync::mpsc::Sender<()>>,
    returned: mpsc::UnboundedSender<io::ErrorKind>,
}

impl UdpDispatcher for Boundary {
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    fn forward_icmp_echo<'a>(
        &'a self,
        request: IcmpEchoRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, io::Result<Option<Vec<u8>>>> {
        let entered = self.entered.clone();
        Box::pin(async move {
            let result = blocking_echo(cancel, Instant::now() + request.timeout, move |window| {
                assert!(window.expect("routed owner").remaining()?.is_some());
                let (release, wait) = std::sync::mpsc::channel();
                entered.send(release).expect("physical entry");
                wait.recv_timeout(Duration::from_secs(60))
                    .expect("physical release");
                Ok(Some(request.payload.clone()))
            })
            .await;
            let failure = result.expect_err("cancellation suppresses a late reply");
            self.returned.send(failure.kind()).expect("caller returned");
            Err(failure)
        })
    }
}

async fn device_exit(kind: NativeTunStack) {
    let plan = capacity::configured(Some(1), Some(1), 1);
    let shared = capacity::shared(&plan);
    let budget = shared.icmp_budget();
    let mut fixture = Fixture::from_config(
        &plan,
        capacity::TAGS[0],
        true,
        1,
        Arc::new(NoDns),
        Arc::clone(&shared),
    );
    let config = WgStackConfig {
        stack: kind,
        addresses: vec![([10, 99, 0, 1].into(), 24)],
        accept_inbound: true,
        route_local_icmp: true,
        ..WgStackConfig::default()
    };
    let (out, mut packets) = mpsc::channel(4);
    let (stack, accepted) = WgVirtualStack::spawn(config, out).expect("memory device");
    let handle = stack.handle.clone();
    fixture.device.replace_stack(stack).await;
    *fixture.endpoint.stack_handle.lock().expect("stack") = Some(handle.clone());
    *fixture.endpoint.device_handle.lock().expect("device") = Some(fixture.device.handle.clone());
    let (entered, mut native) = mpsc::unbounded_channel();
    let (returned, mut results) = mpsc::unbounded_channel();
    let services = WireguardStartServices {
        tcp_dispatcher: Arc::new(NoStreams),
        udp_dispatcher: Some(Arc::new(Boundary { entered, returned })),
        dns_hijack: None,
        icmp_router: Arc::new(Direct),
        outbound_tags: Arc::from([Box::from("direct")]),
    };
    let stop = CancellationToken::new();
    let mut acceptors = JoinSet::new();
    fixture
        .endpoint
        .spawn_inbound_acceptors(accepted, services, &mut acceptors, &stop, &stop);
    assert!(handle.try_push_inbound_packet(fixture.device.peer_id, echo_packet(71, 2)));
    let release = native.recv().await.expect("started");
    let kick = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("edit")
            .kick(&fixture.peer.account_id),
    );
    fixture.device.execute().await;
    assert_eq!(kick.wait(BOUND).await, Ok(1));
    assert_eq!(results.recv().await, Some(io::ErrorKind::Interrupted));
    stop.cancel();
    while let Some(done) = acceptors.join_next().await {
        assert!(done.expect("joined acceptor"));
    }
    assert_eq!(fixture.registrations(), 0);
    assert_eq!(budget.occupancy().active, 1);
    assert_eq!(
        fixture
            .admit_kind(CancellationToken::new(), FlowKind::Icmp)
            .err(),
        Some(AdmissionFailure::Echo(Exhausted::Instance))
    );
    release.send(()).expect("native exit");
    wait_active(budget, 0).await;
    assert!(matches!(
        packets.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let fresh = fixture
        .admit_kind(CancellationToken::new(), FlowKind::Icmp)
        .expect("reusable");
    drop(fresh);
    fixture.shutdown().await;
    assert_eq!(budget.occupancy().active, 0);
    eprintln!("native backend={kind:?} kicked=1 registered=0 held_after_join=1 reuse=true final=0");
}

#[tokio::test]
async fn a_peer_kick_preserves_native_ownership_through_async_shutdown() {
    for kind in [NativeTunStack::Weneed, NativeTunStack::Smoltcp] {
        tokio::time::timeout(Duration::from_secs(90), Box::pin(device_exit(kind)))
            .await
            .expect("bounded device retirement");
    }
}
