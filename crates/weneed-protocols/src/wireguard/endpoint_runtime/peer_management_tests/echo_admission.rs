// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold real routed echo workers on both memory stacks, independently of queue occupancy.
use super::{Arc, BOUND, CancellationToken, Fixture};
use crate::native_socks_transport::{
    NativeDispatch, NativeFuture, NativeTcpDispatcher, TcpDispatchRequest,
};
use crate::socks_raw_async_session::RawUploadReady;
use crate::wireguard::{
    WgIcmpRouteRequest, WgIcmpRouteTarget, WgIcmpRouter, WgStackConfig, WireguardStartServices,
    stack::{WgVirtualStack, WgVirtualStackHandle},
};
use std::sync::atomic::Ordering;
use std::{future::Future, pin::Pin};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use weneed_config_adapter::NativeTunStack;
use weneed_netstack_proto::wire::{IpAddress, IpHeader, transport::write_icmp_ip_packet};
use weneed_platform_net::connection_budget::icmp::{IcmpBudget, IcmpLimits};

mod capacity;
#[cfg(feature = "udp-relay")]
mod device_work;
mod generation;
#[cfg(all(feature = "udp-relay", feature = "transport-xhttp"))]
mod rollback;

fn limits(instance: u32, endpoint: u32, peer: u32) -> IcmpLimits {
    IcmpLimits::from_config(&capacity::configured(Some(instance), Some(endpoint), peer))
}

async fn wait_active(budget: &IcmpBudget, count: u32) {
    while budget.occupancy().active != count {
        tokio::task::yield_now().await;
    }
}

struct NoStreams;

impl NativeTcpDispatcher for NoStreams {
    type Session = RawUploadReady;

    fn dispatch_tcp<'a>(
        &'a self,
        _: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, crate::TcpDispatchError>> {
        Box::pin(async { Err(crate::TcpDispatchError::RouteRejected) })
    }
}

struct HeldEcho {
    cancel: CancellationToken,
    release: oneshot::Sender<()>,
    retired: oneshot::Receiver<()>,
}

struct EchoRoute(mpsc::Sender<HeldEcho>);

impl WgIcmpRouter for EchoRoute {
    fn route_icmp<'a>(
        &'a self,
        request: WgIcmpRouteRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = WgIcmpRouteTarget> + Send + 'a>> {
        Box::pin(async move {
            let (release, finish) = oneshot::channel();
            let (retire, retired) = oneshot::channel();
            self.0
                .send(HeldEcho {
                    cancel: request.cancel.clone(),
                    release,
                    retired,
                })
                .await
                .expect("observe route entry");
            // Hold the route through cancellation to distinguish removal of
            // its policy record from recovery of the active worker slot.
            finish.await.expect("explicit release");
            retire.send(()).expect("observe route return");
            WgIcmpRouteTarget::Blocked
        })
    }
}

fn echo_packet(sequence: u16, source: u8) -> Vec<u8> {
    let header = IpHeader {
        source: IpAddress::V4([10, 99, 0, source]),
        destination: IpAddress::V4([10, 99, 0, 1]),
        protocol: 1,
        hop_limit: 64,
        traffic_class: 0,
        identification: u32::from(sequence),
        dont_fragment: false,
        flow_label: 0,
    };
    let [high, low] = sequence.to_be_bytes();
    write_icmp_ip_packet(&header, 8, 0, [0, 1, high, low], b"echo capacity")
        .expect("synthetic echo")
        .to_vec()
}

struct EchoService {
    fixture: Fixture,
    source: u8,
    handle: WgVirtualStackHandle,
    queue: usize,
    observed: mpsc::Receiver<HeldEcho>,
    _packets: mpsc::Receiver<Vec<u8>>,
    stop: CancellationToken,
    acceptors: JoinSet<bool>,
}

impl EchoService {
    async fn new(backend: NativeTunStack, user_limit: usize) -> Self {
        let fixture = Fixture::with_policy(
            true,
            1,
            &serde_json::json!({"maxUserConnections": user_limit, "profiles": {"small": {}}}),
            Arc::new(super::NoDns),
        );
        fixture
            .endpoint
            .echo_budget()
            .replace_limits(limits(9, 7, 1));
        Self::attach(backend, fixture, 2).await
    }

    async fn attach(backend: NativeTunStack, mut fixture: Fixture, source: u8) -> Self {
        let config = WgStackConfig {
            stack: backend,
            max_flows: 1,
            max_udp_sessions: 1,
            addresses: vec![([10, 99, 0, 1].into(), 24)],
            accept_inbound: true,
            route_local_icmp: true,
            ..WgStackConfig::default()
        };
        let (out, packets) = mpsc::channel(4);
        let (stack, incoming) = WgVirtualStack::spawn(config, out).expect("local virtual stack");
        let queue = incoming.icmp.max_capacity();
        let handle = stack.handle.clone();
        fixture.device.replace_stack(stack).await;
        *fixture.endpoint.stack_handle.lock().expect("stack") = Some(handle.clone());
        *fixture.endpoint.device_handle.lock().expect("device") =
            Some(fixture.device.handle.clone());
        let (routes, observed) = mpsc::channel(1);
        let services = WireguardStartServices {
            tcp_dispatcher: Arc::new(NoStreams),
            #[cfg(feature = "udp-relay")]
            udp_dispatcher: None,
            dns_hijack: None,
            icmp_router: Arc::new(EchoRoute(routes)),
            outbound_tags: Arc::from([Box::from("direct")]),
        };
        let stop = CancellationToken::new();
        let mut acceptors = JoinSet::new();
        fixture
            .endpoint
            .spawn_inbound_acceptors(incoming, services, &mut acceptors, &stop, &stop);
        Self {
            fixture,
            source,
            handle,
            queue,
            observed,
            _packets: packets,
            stop,
            acceptors,
        }
    }

    async fn offer(&mut self, seq: usize) -> Option<HeldEcho> {
        self.offer_from(seq, self.fixture.device.peer_id, self.source)
            .await
    }

    async fn offer_from(&mut self, seq: usize, peer: u32, source: u8) -> Option<HeldEcho> {
        let rejections = &self.fixture.endpoint.capacity_rejections;
        let before = rejections.load(Ordering::Relaxed);
        let packet = echo_packet(u16::try_from(seq).expect("fixture sequence"), source);
        assert!(self.handle.try_push_inbound_packet(peer, packet));
        // Each result has a positive observation. Silence cannot pass this test.
        tokio::select! {
            worker = self.observed.recv() => Some(worker.expect("route notification")),
            () = async {
                while rejections.load(Ordering::Relaxed) == before {
                    tokio::task::yield_now().await;
                }
            } => None,
        }
    }

    async fn kick(&mut self) -> usize {
        let kick = Fixture::submit(
            self.fixture
                .endpoint
                .reserve_edit()
                .expect("edit")
                .kick(&self.fixture.peer.account_id),
        );
        self.fixture.device.execute().await;
        kick.wait(BOUND).await.expect("local cancellation")
    }

    fn verify_independent_budgets(&self) {
        let endpoint = &self.fixture.endpoint;
        assert_eq!(endpoint.streams.occupied(), 0);
        #[cfg(feature = "udp-relay")]
        {
            assert_eq!(
                endpoint
                    .udp_sessions
                    .as_ref()
                    .expect("endpoint quota")
                    .occupied(),
                0
            );
            assert_eq!(
                endpoint
                    .resource_budgets
                    .as_ref()
                    .expect("global quota")
                    .udp_sessions
                    .occupied(),
                0
            );
        }
    }

    async fn shutdown(mut self) {
        self.stop.cancel();
        while let Some(result) = self.acceptors.join_next().await {
            assert!(result.expect("join acceptor"));
        }
        assert_eq!(self.fixture.registrations(), 0);
        self.verify_independent_budgets();
        self.fixture.shutdown().await;
    }
}

async fn release_all(workers: Vec<HeldEcho>) {
    let mut returned = Vec::new();
    for worker in workers {
        worker.release.send(()).expect("release active echo");
        returned.push(worker.retired);
    }
    for completed in returned {
        completed.await.expect("route returned");
    }
}

async fn exercise(backend: NativeTunStack) {
    let mut service = EchoService::new(backend, 0).await;
    let limit = 7;
    assert!(service.queue > limit);
    let budget = Arc::clone(service.fixture.endpoint.echo_budget());
    let mut held = Vec::new();
    for seq in 0..limit {
        held.push(service.offer(seq).await.expect("within echo capacity"));
    }
    let extra = service.offer(limit).await;
    let rejected = extra.is_none();
    held.extend(extra);
    let registered = service.fixture.registrations();
    service.verify_independent_budgets();
    assert!(held.iter().all(|worker| !worker.cancel.is_cancelled()));
    let count = service.kick().await;
    assert_eq!(count, registered);
    assert!(held.iter().all(|worker| worker.cancel.is_cancelled()));
    assert_eq!(service.fixture.registrations(), 0);
    assert_eq!(service.kick().await, 0);
    let retiring = service.offer(limit + 1).await;
    let retiring_rejected = retiring.is_none();
    held.extend(retiring);
    assert_eq!(budget.occupancy().endpoint_denied, 2);
    assert_eq!(budget.occupancy().active, 7);
    release_all(held).await;
    wait_active(&budget, 0).await;
    let resumed = service
        .offer(limit + 2)
        .await
        .expect("capacity reclaimed after worker exit");
    assert!(!resumed.cancel.is_cancelled());
    let after_release = service.fixture.registrations();
    assert_eq!(service.kick().await, 1);
    assert!(resumed.cancel.is_cancelled());
    release_all(vec![resumed]).await;
    service.shutdown().await;
    eprintln!(
        "echo backend={backend:?} limit={limit} registered={registered} streams=0 kicked={count} rejected={rejected} blocked_during_exit={retiring_rejected} reused={after_release} final=0"
    );
    assert_eq!(budget.occupancy().active, 0);
    assert_eq!(after_release, 1);
    assert!(
        rejected && retiring_rejected,
        "excess ICMP work reached the route"
    );
    assert_eq!(registered, limit);
}

#[tokio::test]
async fn weneed_echo_workers_remain_bounded_after_dequeue_and_through_cancellation() {
    tokio::time::timeout(BOUND, exercise(NativeTunStack::Weneed))
        .await
        .expect("bounded Weneed echo test");
}

#[tokio::test]
async fn smoltcp_echo_workers_remain_bounded_after_dequeue_and_through_cancellation() {
    tokio::time::timeout(BOUND, exercise(NativeTunStack::Smoltcp))
        .await
        .expect("bounded smoltcp echo test");
}

#[tokio::test]
async fn echoes_obey_user_policy_independently_of_tcp_and_udp_exhaustion() {
    tokio::time::timeout(BOUND, async {
        let mut service = EchoService::new(NativeTunStack::Weneed, 1).await;
        let token = CancellationToken::new();
        let session = service
            .fixture
            .admit(token.clone())
            .expect("user policy slot");
        assert!(service.offer(1).await.is_none());
        assert_eq!(service.fixture.endpoint.echo_budget().occupancy().active, 0);
        assert!(!token.is_cancelled());
        assert_eq!(service.fixture.registrations(), 1);
        drop(session);
        let endpoint = Arc::clone(&service.fixture.endpoint);
        let held_stream = endpoint
            .streams
            .reserve()
            .expect("stream slot")
            .expect("limited");
        #[cfg(feature = "udp-relay")]
        let held_udp = {
            let global = &endpoint
                .resource_budgets
                .as_ref()
                .expect("global quota")
                .udp_sessions;
            let local = endpoint.udp_sessions.as_ref().expect("endpoint quota");
            let permits = (
                global.reserve().expect("first global slot"),
                global.reserve().expect("second global slot"),
                local.reserve().expect("endpoint slot"),
            );
            assert!(global.reserve().is_none() && local.reserve().is_none());
            permits
        };
        assert!(endpoint.streams.reserve().is_err());
        let echo = service.offer(2).await.expect("independent echo admission");
        assert_eq!(endpoint.streams.occupied(), 1);
        assert_eq!(service.fixture.registrations(), 1);
        assert_eq!(service.kick().await, 1);
        assert!(echo.cancel.is_cancelled());
        release_all(vec![echo]).await;
        drop(held_stream);
        #[cfg(feature = "udp-relay")]
        drop(held_udp);
        drop(endpoint);
        service.shutdown().await;
    })
    .await
    .expect("bounded policy and capacity test");
}
