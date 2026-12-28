// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic async server lifecycle tests. The only production
//! seam is a test-only accept wrapper; normal builds call listener.accept
//! directly. Socket traffic stays on IPv4 loopback, and blocked dial work has
//! an independent fixture deadline so the old implementation fails cleanly.

use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};
use weneed_routing_core::{DialError, Dialer, DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_vless_wire::{Address, Destination};

use super::{RawAsyncServeFatal, RawServerEngine, ReservedPermit, drain_all, serve_plain_async, spawn_session};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::inbound_listener::TcpInboundListener;
use crate::raw_server_async_bridge::RawServerEstablishBridge;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::raw_server_async_session::{RawSessionContext, RawSessionPermits};
use crate::{TlsVlessServerPolicy, VlessOutboundRuntime};

const FIXTURE_BOUND: Duration = Duration::from_secs(5);
const DIAL_FALLBACK: Duration = Duration::from_secs(2);
const DRAIN_BUDGET: Duration = Duration::from_millis(100);
const USER_ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[path = "reality_server_async_lifecycle_tests.rs"]
mod reality;

#[path = "raw_listener_nodelay.rs"]
mod listener_nodelay;

#[derive(Clone, Copy)]
enum InjectedAccept {
    Failure,
    Panic,
}

#[derive(Clone)]
struct AcceptFault {
    trigger: CancellationToken,
    kind: InjectedAccept,
}

thread_local! {
    // Runtime::block_on polls its root accept future on the owner thread.
    // Thread-local scope prevents interference with concurrently running tests.
    static ACCEPT_FAULT: RefCell<Option<AcceptFault>> = const { RefCell::new(None) };
}

struct AcceptFaultScope;

impl AcceptFaultScope {
    fn install(trigger: CancellationToken, kind: InjectedAccept) -> Self {
        ACCEPT_FAULT.with(|slot| {
            assert!(slot.borrow().is_none(), "one accept injection per owner");
            *slot.borrow_mut() = Some(AcceptFault { trigger, kind });
        });
        Self
    }
}

impl Drop for AcceptFaultScope {
    fn drop(&mut self) {
        ACCEPT_FAULT.with(|slot| *slot.borrow_mut() = None);
    }
}

#[derive(Debug)]
struct InjectedListenerFailure;

impl std::fmt::Display for InjectedListenerFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("injected raw listener accept failure")
    }
}

impl std::error::Error for InjectedListenerFailure {}

pub(super) async fn accept_or_injected(
    listener: &tokio::net::TcpListener,
) -> io::Result<(tokio::net::TcpStream, SocketAddr)> {
    let fault = ACCEPT_FAULT.with(|slot| slot.borrow().clone());
    let Some(fault) = fault else {
        return listener.accept().await;
    };
    tokio::select! {
        biased;
        () = fault.trigger.cancelled() => match fault.kind {
            InjectedAccept::Failure => Err(io::Error::other(InjectedListenerFailure)),
            InjectedAccept::Panic => panic!("injected raw accept owner panic"),
        },
        accepted = listener.accept() => accepted,
    }
}

struct NoDns;

impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("lifecycle controls use only literal loopback addresses")
    }
}

#[derive(Default)]
struct DialObservations {
    cancelled: AtomicBool,
    fallback_expired: AtomicBool,
}

struct CancelledDialer {
    cancellation: CancellationToken,
    entered: mpsc::Sender<()>,
    observations: Arc<DialObservations>,
}

impl Dialer for CancelledDialer {
    type Connection = TcpStream;

    fn dial(&self, _: &weneed_routing_core::Destination) -> Result<TcpStream, DialError> {
        let _notified = self.entered.send(());
        let deadline = Instant::now() + DIAL_FALLBACK;
        loop {
            if self.cancellation.is_cancelled() {
                self.observations.cancelled.store(true, Ordering::Release);
                return Err(DialError::cancelled());
            }
            if Instant::now() >= deadline {
                self.observations.fallback_expired.store(true, Ordering::Release);
                return Err(DialError::new("lifecycle fixture dial fallback expired"));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

type Service = VlessTcpService<NoDns, CancelledDialer, FirstAddress>;

fn service(
    cancellation: &CancellationToken,
    observations: &Arc<DialObservations>,
) -> (Arc<Service>, mpsc::Receiver<()>) {
    let (service, entered, _) = service_with_listener(cancellation, observations, None, r#"{"type":"tcp"}"#);
    (service, entered)
}

fn service_with_listener(
    cancellation: &CancellationToken,
    observations: &Arc<DialObservations>,
    configured: Option<bool>,
    transport: &str,
) -> (Arc<Service>, mpsc::Receiver<()>, weneed_config_adapter::CoreConfigPlan) {
    let option = configured.map_or_else(String::new, |value| format!(r#","tcpNoDelay":{value}"#));
    let plan = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"server",
                "protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":1{option}}},
                "settings":{{"users":[{{"uuid":"{USER_ID}"}}]}},
                "transport":{transport},
                "security":{{"type":"none"}}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#
    ))
    .unwrap();
    let (entered, receive_entered) = mpsc::channel();
    let service = VlessTcpService::from_plans(
        &plan.inbounds()[0],
        plan.outbounds(),
        plan.routing(),
        NoDns,
        CancelledDialer {
            cancellation: cancellation.clone(),
            entered,
            observations: Arc::clone(observations),
        },
        FirstAddress,
    )
    .unwrap();
    (Arc::new(service), receive_entered, plan)
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn rejected_raw_xhttp_request_does_not_acknowledge_its_body() {
    use crate::vless_stream_server::StreamOwner;
    use crate::xhttp_server::{application_queue, run_applications};
    use weneed_xhttp::xhttp_h2_legacy::XhttpH2LegacyApplication;

    let stop = CancellationToken::new();
    let bound = Duration::from_secs(30);
    let policy = PlainVlessServerPolicy::new(1, 1, Duration::from_millis(20)).expect("policy");
    let (dispatch, receiver) = application_queue(policy, stop.clone());
    let (application, control) =
        XhttpH2LegacyApplication::for_test(bytes::Bytes::from_static(b"\xffinvalid"));
    dispatch.legacy.try_dispatch(application).expect("queue");
    let observer = RawServerAsyncObserver::new(1, 1);
    let mut bridge = RawServerEstablishBridge::start(1).expect("bridge");
    let owner = StreamOwner {
        cancel: stop.clone(),
        observer,
        bridge: bridge.handle(),
        peer: None.into(),
    };
    let (service, _entered) = service(&stop, &Arc::new(DialObservations::default()));
    let (status, rejected) = tokio::time::timeout(bound, async {
        tokio::join!(run_applications(receiver, service, owner, bound, bound), async {
            control.cancelled().await;
            let rejected = control.error_termination();
            stop.cancel();
            rejected
        })
    }).await.expect("raw XHTTP dispatch did not settle");
    tokio::task::spawn_blocking(move || bridge.shutdown()).await.expect("join bridge");
    status.expect("dispatch");
    assert!(rejected, "a failed handshake cannot acknowledge the upload");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn admit_permits(
    active: &Arc<Semaphore>,
    handshakes: &Arc<Semaphore>,
    observer: &RawServerAsyncObserver,
) -> RawSessionPermits {
    let active = ReservedPermit::new(Arc::clone(active).try_acquire_owned().unwrap(), observer, false);
    let handshake = ReservedPermit::new(
        Arc::clone(handshakes).try_acquire_owned().unwrap(),
        observer,
        true,
    );
    RawSessionPermits::new(active.admit(), handshake.admit(), observer)
}

fn abort_unpolled_session(tls: bool) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer = TcpStream::connect_timeout(&listener.local_addr().unwrap(), FIXTURE_BOUND).unwrap();
    let socket = listener.accept().unwrap().0;
    socket.set_nonblocking(true).unwrap();
    let cancellation = CancellationToken::new();
    let observations = Arc::new(DialObservations::default());
    let (service, _entered) = service(&cancellation, &observations);
    let policy = PlainVlessServerPolicy::new(1, 1, Duration::from_millis(5)).unwrap();
    let observer = RawServerAsyncObserver::new(1, 1);
    let mut bridge = RawServerEstablishBridge::start(1).unwrap();
    let bridge_handle = bridge.handle();
    observer.install_bridge(bridge.state());
    let runtime = runtime();
    runtime.block_on(async {
        let socket = tokio::net::TcpStream::from_std(socket).unwrap();
        let engine = if tls {
            // No certificate is requested: abort happens before the real TLS
            // session future receives its first poll, not during a handshake.
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
            RawServerEngine::Tls {
                service,
                tls: Arc::new(config),
                policy: TlsVlessServerPolicy::new(
                    1, 1, Duration::from_millis(5), FIXTURE_BOUND, FIXTURE_BOUND,
                )
                .unwrap(),
                panic_on_session: None,
            }
        } else {
            RawServerEngine::Plain { service, policy, panic_on_session: None }
        };
        let active = Arc::new(Semaphore::new(1));
        let handshakes = Arc::new(Semaphore::new(1));
        let context = RawSessionContext {
            permits: admit_permits(&active, &handshakes, &observer),
            accepted_at: Instant::now(),
            peer: None,
            cancellation,
            observer: observer.clone(),
            bridge: bridge_handle,
        };
        observer.task_started();
        let future = spawn_session(socket, &engine, context);
        let mut tasks = JoinSet::new();
        let abort = tasks.spawn(future);
        observer.session_task_count(tasks.len());
        // This is a current-thread runtime, and no yield/await has happened
        // since spawn: the production session future has never been polled.
        abort.abort();
        drain_all(&mut tasks, &observer).await;
    });
    bridge.shutdown();
    drop(peer);
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.tasks_started, 1);
    assert_eq!(snapshot.tasks_joined, 1);
    assert_eq!(snapshot.tasks_aborted, 1);
    assert_eq!(snapshot.active, 0);
    assert_eq!(snapshot.handshakes, 0);
    assert_eq!(snapshot.raw_io, 0);
    assert_eq!(snapshot.bridge_submitted, 0);
    assert_eq!(snapshot.tasks_finished, 1, "unpolled task destruction must finish its lease");
}

#[test]
fn async_lifecycle_plain_unpolled_abort_counts_finished() {
    abort_unpolled_session(false);
}

#[test]
fn async_lifecycle_tls_unpolled_abort_counts_finished() {
    abort_unpolled_session(true);
}

struct ObservePermitWake {
    observer: RawServerAsyncObserver,
    handshake: bool,
    observed: AtomicUsize,
    calls: AtomicUsize,
}

impl ObservePermitWake {
    fn record(&self) {
        let snapshot = self.observer.snapshot();
        self.observed.store(
            if self.handshake { snapshot.handshakes } else { snapshot.active },
            Ordering::Release,
        );
        self.calls.fetch_add(1, Ordering::AcqRel);
    }
}

impl Wake for ObservePermitWake {
    fn wake(self: Arc<Self>) {
        self.record();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.record();
    }
}

fn permit_release_order(handshake: bool, drop_session: bool) {
    let observer = RawServerAsyncObserver::new(1, 1);
    let active = Arc::new(Semaphore::new(1));
    let handshakes = Arc::new(Semaphore::new(1));
    let mut permits = admit_permits(&active, &handshakes, &observer);
    let wake = Arc::new(ObservePermitWake {
        observer: observer.clone(),
        handshake,
        observed: AtomicUsize::new(usize::MAX),
        calls: AtomicUsize::new(0),
    });
    let waker = Waker::from(Arc::clone(&wake));
    let mut context = Context::from_waker(&waker);
    let mut acquire = std::pin::pin!(Arc::clone(if handshake { &handshakes } else { &active }).acquire_owned());
    assert!(acquire.as_mut().poll(&mut context).is_pending());
    if drop_session {
        drop(permits);
    } else {
        permits.release_handshake();
        drop(permits);
    }
    let Poll::Ready(Ok(next_permit)) = acquire.as_mut().poll(&mut context) else {
        panic!("the original semaphore waiter must own the released permit");
    };
    drop(next_permit);
    assert_eq!(observer.snapshot().active, 0);
    assert_eq!(observer.snapshot().handshakes, 0);
    assert_eq!(wake.calls.load(Ordering::Acquire), 1);
    assert_eq!(
        wake.observed.load(Ordering::Acquire), 0,
        "permit reuse became runnable before the old gauge was retired"
    );
}

#[test]
fn async_lifecycle_handshake_release_retires_gauge_before_wake() {
    permit_release_order(true, false);
}

#[test]
fn async_lifecycle_drop_retires_handshake_before_wake() {
    permit_release_order(true, true);
}

#[test]
fn async_lifecycle_drop_retires_active_before_wake() {
    permit_release_order(false, true);
}

struct TestOwner {
    cancellation: CancellationToken,
    trigger: CancellationToken,
    worker: Option<JoinHandle<Result<(), RawAsyncServeFatal>>>,
}

impl TestOwner {
    fn join(mut self) -> thread::Result<Result<(), RawAsyncServeFatal>> {
        self.worker.take().unwrap().join()
    }
}

impl Drop for TestOwner {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            // Early assertion/setup failure must not strand the real bridge.
            self.cancellation.cancel();
            self.trigger.cancel();
            let _joined = worker.join();
        }
    }
}

fn accept_failure_cancels_bridge(kind: InjectedAccept) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let trigger = CancellationToken::new();
    let observer = RawServerAsyncObserver::new(2, 2);
    let observations = Arc::new(DialObservations::default());
    let (service, entered) = service(&cancellation, &observations);
    let policy = PlainVlessServerPolicy::new(2, 2, Duration::from_millis(5)).unwrap();
    let owner_cancel = cancellation.clone();
    let owner_trigger = trigger.clone();
    let owner_observer = observer.clone();
    let worker = thread::spawn(move || {
        let _injection = AcceptFaultScope::install(owner_trigger, kind);
        serve_plain_async(TcpInboundListener::unfiltered(listener), service, policy, DRAIN_BUDGET, &owner_cancel, &owner_observer)
    });
    let owner = TestOwner {
        cancellation: cancellation.clone(),
        trigger: trigger.clone(),
        worker: Some(worker),
    };
    let config = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"tag":"socks-in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}}}}],
            "outbound":[{{
                "tag":"vless-out",
                "protocol":"vless",
                "server":{{"address":"127.0.0.1","port":{}}},
                "settings":{{"uuid":"{USER_ID}"}},
                "transport":{{"type":"tcp"}},
                "security":{{"type":"none"}}
            }}],
            "route":{{"final":"vless-out"}}
        }}"#,
        address.port(),
    ))
    .unwrap();
    let OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol() else {
        panic!("VLESS outbound plan required")
    };
    let outbound = VlessOutboundRuntime::from_plan(plan).unwrap();
    let socket = TcpStream::connect_timeout(&address, FIXTURE_BOUND).unwrap();
    socket.set_write_timeout(Some(FIXTURE_BOUND)).unwrap();
    let pending = outbound.send_request(
        socket,
        Destination { port: 80, address: Address::Ipv4(Ipv4Addr::LOCALHOST) },
    )
    .unwrap();
    let reached_bridge = entered.recv_timeout(FIXTURE_BOUND).is_ok();
    let started = Instant::now();
    trigger.cancel();
    let result = owner.join();
    let elapsed = started.elapsed();
    drop(pending);
    assert!(reached_bridge, "a real VLESS request must reach the production bridge before injection");
    match kind {
        InjectedAccept::Failure => {
            let Err(RawAsyncServeFatal::Listener(source)) = result.expect("listener errors must not panic") else {
                panic!("the first listener failure must survive bridge cleanup");
            };
            assert!(source.get_ref().is_some_and(
                <dyn std::error::Error + Send + Sync>::is::<InjectedListenerFailure>,
            ));
            let snapshot = observer.snapshot();
            assert_eq!(snapshot.accept_failures, 1);
            assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
            assert_eq!(snapshot.tasks_finished, snapshot.tasks_joined);
            assert_eq!(snapshot.handshakes_cancelled, 1);
            assert_eq!(snapshot.tasks_aborted, 0, "fatal cleanup should cancel before drain expires");
        }
        InjectedAccept::Panic => assert!(result.is_err(), "the original owner panic must not be swallowed"),
    }
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.active, 0);
    assert_eq!(snapshot.handshakes, 0);
    assert_eq!(snapshot.bridge_active, 0);
    assert_eq!(snapshot.bridge_queued, 0);
    assert_eq!(snapshot.bridge_worker_alive, 0);
    assert_eq!(snapshot.bridge_submitted, snapshot.bridge_finished);
    assert!(cancellation.is_cancelled(), "internal owner termination must stop the local service");
    assert!(observations.cancelled.load(Ordering::Acquire), "bridge work never received its owning stop");
    assert!(!observations.fallback_expired.load(Ordering::Acquire), "the fixture fallback is cleanup only, not a successful shutdown");
    assert!(elapsed < DIAL_FALLBACK, "owner cleanup reached the unrelated dial fallback: {elapsed:?}");
}

#[test]
fn async_lifecycle_accept_fatal_cancels_bridge_preserving_source() {
    accept_failure_cancels_bridge(InjectedAccept::Failure);
}

#[test]
fn async_lifecycle_owner_unwind_cancels_bridge_before_join() {
    accept_failure_cancels_bridge(InjectedAccept::Panic);
}
