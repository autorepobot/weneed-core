// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synchronous token wakeups make the original stop-before-lease race exact.
//! These tests use memory packet I/O and do not create devices or connect sockets.
use super::*;
use crate::network_causal::{NetworkCancellationCause, NetworkCausalEventKind};
use crate::{NetworkPath, NetworkSourceSnapshot, PathId, PathLease};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll, Wake, Waker};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery};
use weneed_tun_tcp::MemoryPacketIo;

fn authority() -> NetworkAuthority {
    NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(1)),
        paths: vec![NetworkPath::new(
            PathId(1),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )],
        resolver_view: 1,
    })
    .unwrap()
}

fn lease(authority: &NetworkAuthority) -> PathLease {
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority.publish_candidate(&lease).unwrap();
    lease
}

struct GenericWake {
    authority: NetworkAuthority,
    lease: Mutex<Option<PathLease>>,
    results: Mutex<Vec<bool>>,
}

impl Wake for GenericWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        let mut lease = self.lease.lock().unwrap();
        let Some(active) = lease.take() else {
            return;
        };
        let events = self.authority.network_causal_events(0, 512);
        let stopped = events
            .events
            .iter()
            .find(|event| event.kind == NetworkCausalEventKind::AuthorityStopped);
        let selected = events.events.iter().find(|event| {
            event.kind == NetworkCausalEventKind::LeaseSelectedForCancellation
                && event.lease_id == Some(active.id())
        });
        let signal = events.events.iter().find(|event| {
            event.kind == NetworkCausalEventKind::CancellationSignalled
                && event.lease_id == Some(active.id())
        });
        let ordered = match (stopped, selected, signal) {
            (Some(stopped), Some(selected), Some(signal)) => {
                active.is_cancelled()
                    && stopped.cause == Some(NetworkCancellationCause::ScopeStop)
                    && selected.related_event == Some(stopped.event_sequence)
                    && selected.cause == Some(NetworkCancellationCause::ScopeStop)
                    && signal.related_event == Some(selected.event_sequence)
                    && signal.cause == Some(NetworkCancellationCause::ScopeStop)
                    && signal.first_effective == Some(true)
                    && stopped.event_sequence < selected.event_sequence
                    && selected.event_sequence < signal.event_sequence
            }
            _ => false,
        };
        // Model an immediately runnable flow owner: the last business lease can
        // disappear in this wakeup, before the stop caller resumes execution.
        drop(active);
        self.results.lock().unwrap().push(ordered);
    }
}

fn watch_generic(stop: &CoreStop) -> Arc<GenericWake> {
    Arc::new(GenericWake {
        authority: stop.authority.clone(),
        lease: Mutex::new(Some(lease(&stop.authority))),
        results: Mutex::new(Vec::new()),
    })
}

fn assert_wake(wake: &GenericWake) {
    assert_eq!(
        *wake.results.lock().unwrap(),
        [true],
        "scope-stop must signal the active lease before generic cancellation wakes its owner"
    );
    let events = wake.authority.network_causal_events(0, 512);
    let signal = events
        .events
        .iter()
        .find(|event| event.kind == NetworkCausalEventKind::CancellationSignalled)
        .unwrap();
    let dropped = events
        .events
        .iter()
        .find(|event| {
            event.kind == NetworkCausalEventKind::LeaseDropped && event.lease_id == signal.lease_id
        })
        .unwrap();
    assert!(signal.event_sequence < dropped.event_sequence);
}

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("memory-only stop ordering must not resolve a name")
    }
}

async fn core() -> (TunCore, MemoryPacketIo) {
    let config = weneed_config_adapter::parse_native_config_json(
        r#"{"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"tun-in","protocol":"tun","settings":{"address":["198.18.0.1/16"],"mtu":1500,"stack":"weneed","route":{"autoRoute":false},"dns":{"mode":"disabled"},"icmp":{"forwarding":false}}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[],"final":"direct"}}"#,
    )
    .unwrap();
    let poll = Duration::from_millis(5);
    let handshake = crate::SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap();
    let session = crate::SocksSessionPolicy::new(handshake, Duration::from_secs(10), poll).unwrap();
    let listener =
        crate::SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(3), session).unwrap();
    let policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5)).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::none().with(crate::PlatformNetworkPurpose::FreedomTcp),
    )
    .with_network_authority(authority());
    let prepared =
        PreparedTunCore::prepare(&config, NoDns, FirstAddress, platform, policy, None).unwrap();
    let (io, peer) = MemoryPacketIo::pair(1500, 2).unwrap();
    (
        prepared.start(io, TunTcpConfig::default()).await.unwrap(),
        peer,
    )
}

#[tokio::test]
async fn request_stop_signals_active_lease_before_generic_owner_wakeup() {
    let (core, _peer) = core().await;
    let wake = watch_generic(&core.stop);
    let token = core.stop.cancellation.clone();
    let mut pending = std::pin::pin!(token.cancelled());
    let waker = Waker::from(wake.clone());
    assert!(matches!(
        pending.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
    core.request_stop();
    assert_wake(&wake);
    assert!(core.stop().await.unwrap().cleanup_clean);
}

#[tokio::test]
async fn stop_signals_active_lease_before_generic_owner_wakeup() {
    let (core, _peer) = core().await;
    let wake = watch_generic(&core.stop);
    let token = core.stop.cancellation.clone();
    let mut pending = std::pin::pin!(token.cancelled());
    let waker = Waker::from(wake.clone());
    assert!(matches!(
        pending.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
    assert!(core.stop().await.unwrap().cleanup_clean);
    assert_wake(&wake);
}

#[tokio::test]
async fn drop_signals_active_lease_before_generic_owner_wakeup() {
    let (mut core, _peer) = core().await;
    let owner = core.owner.take().unwrap();
    let wake = watch_generic(&core.stop);
    let token = core.stop.cancellation.clone();
    let mut pending = std::pin::pin!(token.cancelled());
    let waker = Waker::from(wake.clone());
    assert!(matches!(
        pending.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
    drop(core);
    assert_wake(&wake);
    assert!(owner.await.unwrap().cleanup_clean);
}

#[test]
fn packet_backend_close_signals_active_lease_before_generic_owner_wakeup() {
    let stop = CoreStop::new(authority());
    let (io, _peer) = MemoryPacketIo::pair(1500, 2).unwrap();
    let mut backend = CorePacketIo {
        inner: OwnedPacketIo::new(io),
        stop: stop.clone(),
    };
    let wake = watch_generic(&stop);
    let mut pending = std::pin::pin!(stop.cancellation.cancelled());
    let waker = Waker::from(wake.clone());
    assert!(matches!(
        pending.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
    backend.close();
    assert_wake(&wake);
}

struct ReentrantWake {
    stop: CoreStop,
    called: AtomicUsize,
    premature: AtomicBool,
}
impl Wake for ReentrantWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.called.fetch_add(1, Ordering::AcqRel);
        self.premature
            .fetch_or(self.stop.cancellation.is_cancelled(), Ordering::AcqRel);
        self.stop.request();
        self.premature
            .fetch_or(self.stop.cancellation.is_cancelled(), Ordering::AcqRel);
    }
}

#[test]
fn synchronous_lease_wakeup_cannot_reenter_and_broadcast_generic_stop_early() {
    let stop = CoreStop::new(authority());
    let first = lease(&stop.authority);
    let second = lease(&stop.authority);
    let wake = Arc::new(ReentrantWake {
        stop: stop.clone(),
        called: AtomicUsize::new(0),
        premature: AtomicBool::new(false),
    });
    let token = first.cancellation_token();
    let mut pending = std::pin::pin!(token.cancelled());
    let waker = Waker::from(wake.clone());
    assert!(matches!(
        pending.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
    stop.request();
    assert_eq!(wake.called.load(Ordering::Acquire), 1);
    assert!(!wake.premature.load(Ordering::Acquire));
    assert!(first.is_cancelled() && second.is_cancelled() && stop.cancellation.is_cancelled());
}

#[test]
fn concurrent_request_cannot_broadcast_while_the_winner_is_signalling_leases() {
    let stop = CoreStop::new(authority());
    let active = lease(&stop.authority);
    let (entered, release) = active.arm_cancellation_probe_for_test();
    let winner = stop.clone();
    let worker = std::thread::spawn(move || winner.request());
    assert_eq!(
        entered.recv_timeout(Duration::from_secs(5)).unwrap(),
        NetworkCancellationCause::ScopeStop
    );
    let premature_before = stop.cancellation.is_cancelled();
    stop.request();
    let premature_after = stop.cancellation.is_cancelled();
    release.send(()).unwrap();
    worker.join().unwrap();
    assert!(!premature_before && !premature_after);
    assert!(active.is_cancelled() && stop.cancellation.is_cancelled());
}
