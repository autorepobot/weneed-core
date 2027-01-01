// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep three independently registered setup operations alive on one QUIC
//! connection. A fourth request succeeds alongside a rejected stream.
use super::super::fixture::EchoTcpDispatcher;
use super::*;
use crate::native_socks_transport::{
    NativeDispatch, NativeFuture, NativeTcpDispatcher, StaticRouteCheck, TcpDispatchRequest,
};
use crate::socks_raw_async_session::RawUploadReady;
use crate::udp_hooks::{
    PreopenedMultiTargetUdp, UdpDestinationOpenRequest, UdpDispatchError, UdpDispatcher, UdpOpen,
    UnaddressedMultiTargetUdpRequest,
};
use crate::{PendingSocksConnect, PlatformNetworkError, SocksConnectHost, TcpDispatchError};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum At {
    Route,
    Dial,
    Associate,
}

struct Held {
    entered: mpsc::Sender<At>,
    stopped: AtomicUsize,
    echo: EchoTcpDispatcher,
}

impl Held {
    async fn wait(&self, stage: At, cancel: &CancellationToken) {
        self.entered
            .try_send(stage)
            .expect("one setup notification");
        cancel.cancelled().await;
        self.stopped.fetch_add(1, Ordering::Release);
    }
}

impl NativeTcpDispatcher for Held {
    type Session = RawUploadReady;

    fn accepts_target(&self, _: &SocksConnectHost) -> bool {
        true
    }

    fn precheck_static_route<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        _: Option<SocketAddr>,
        _: Instant,
        cancel: &'a CancellationToken,
    ) -> StaticRouteCheck<'a> {
        if pending.port() != 7101 {
            return StaticRouteCheck::ready(Ok(()));
        }
        StaticRouteCheck::Waiting(Box::pin(async move {
            self.wait(At::Route, cancel).await;
            Err(TcpDispatchError::Cancelled)
        }))
    }

    fn dispatch_tcp<'a>(
        &'a self,
        request: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        match request.pending.port() {
            7102 => Box::pin(async move {
                self.wait(At::Dial, request.cancel).await;
                Err(TcpDispatchError::Cancelled)
            }),
            7001 => self.echo.dispatch_tcp(request),
            _ => panic!("unexpected dispatch after route selection"),
        }
    }
}

impl UdpDispatcher for Held {
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        panic!("no packet is admitted during setup")
    }

    fn try_open_unaddressed_multi_target_udp<'a>(
        &'a self,
        _: UnaddressedMultiTargetUdpRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<PreopenedMultiTargetUdp>, UdpDispatchError>> {
        Box::pin(async move {
            self.wait(At::Associate, cancel).await;
            Err(UdpDispatchError::Selected {
                index: 0,
                error: Box::new(UdpDispatchError::Platform(PlatformNetworkError::Cancelled)),
            })
        })
    }
}

async fn enter(phase: At, expected: &mut mpsc::Receiver<At>, work: impl Future) {
    tokio::select! {
        step = expected.recv() => assert_eq!(step, Some(phase)),
        _ = work => panic!("premature setup completion at {phase:?}"),
    }
}

async fn exercise_setup() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let mut config = quic_test_config(&[bound.local_addr.port()], &cert, MorphSpec::OFF, None);
    config["general"]["limits"] = serde_json::json!({"maxStreams": 4});
    let (portal, mut services, plan) = build_portal_and_services(&config, BOUND, &clock);
    let (entered, mut stages) = mpsc::channel(3);
    let dispatch = Arc::new(Held {
        entered,
        stopped: AtomicUsize::default(),
        echo: EchoTcpDispatcher,
    });
    let target = Arc::get_mut(&mut services).expect("unpublished services");
    target.tcp_dispatcher = dispatch.clone();
    target.udp_dispatcher = Some(dispatch.clone());
    let (observer, mut events) = observe(&services);
    let (accept, stop, joined) = spawn_with_reports(
        portal,
        vec![bound],
        Arc::clone(&services),
        Some(observer.clone()),
    );
    let (vector, _counts) = prepare_vector_from_plan(&plan, Some(&clock));
    let mut owners = SessionOwners::default();
    vector.register_pool(&mut owners).expect("client owner");
    let client = CancellationToken::new();
    let destination_at = |p| {
        Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new("receipt.test").expect("test name")),
            p,
        )
    };
    let route_target = destination_at(7101);
    let dial_target = destination_at(7102);
    let udp_target = destination(Network::Udp);
    let deadline = Instant::now() + BOUND;
    let mut route = Box::pin(vector.connect(
        &route_target,
        deadline,
        &client,
        Arc::new(RawSessionFacts::new()),
        None,
    ));
    enter(At::Route, &mut stages, &mut route).await;
    let mut dial = Box::pin(vector.connect(
        &dial_target,
        deadline,
        &client,
        Arc::new(RawSessionFacts::new()),
        None,
    ));
    enter(At::Dial, &mut stages, &mut dial).await;
    let mut udp = Box::pin(vector.associate(&udp_target, true, deadline, &client, None));
    enter(At::Associate, &mut stages, &mut udp).await;
    assert_eq!(services.resource_budgets.streams.occupied(), 3);
    let siblings = Box::pin(streams(&vector, &mut events)).await;
    assert_eq!(snapshot_owners(&owners).connections_established, 1);
    assert_eq!(dispatch.stopped.load(Ordering::Acquire), 0);
    assert!(events.is_empty());
    stop.cancel();
    let mut ids = BTreeSet::from(siblings);
    let mut outcomes = Vec::new();
    for _ in 0..3 {
        let receipt = next(&mut events).await;
        assert!(ids.insert(receipt.registration));
        outcomes.push(receipt.report.result);
    }
    assert!(!client.is_cancelled());
    drop((route, dial, udp));
    accept.cancel();
    joined.await.expect("server joined");
    owners.shutdown(Duration::from_secs(5)).await;
    assert!(snapshot_owners(&owners).clean());
    observer.assert_joined(5);
    assert!(events.is_empty());
    assert_eq!(ids.len(), 5);
    assert_eq!(dispatch.stopped.load(Ordering::Acquire), 3);
    assert!(services.registry.is_empty());
    assert_eq!(services.resource_budgets.streams.occupied(), 0);
    println!(
        "SETUP parent=1 held=3 rejected=1 delivered=1 registrations=0 stream_slots=0 outcomes={outcomes:?}"
    );
    assert_eq!(outcomes, [Ok(End::Cancelled); 3]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_a_portal_cancels_tcp_route_dial_and_udp_setup_once() {
    tokio::time::timeout(BOUND, Box::pin(exercise_setup()))
        .await
        .expect("bounded setup checks");
}
