// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Device backpressure and stale asynchronous completion cannot alter an accepted peer.
use super::{
    Arc, BOUND, CancellationToken, DomainName, Fixture, IpAddr, PeerCommandError, ResolveError,
    ResolveQuery, Resolver,
};
use crate::wireguard::stack::StackCmd;
use std::sync::{Mutex, mpsc};
use tokio::sync::oneshot;
use weneed_config_adapter::WireguardPeerEndpointPlan;
use weneed_routing_core::Host;

#[tokio::test]
async fn full_or_closed_stack_queue_preserves_peer_and_cancellation_state() {
    let mut fixture = Fixture::new(true, 4);
    let flow = CancellationToken::new();
    let held = fixture.admit(flow.clone()).expect("first flow");
    let (_stop, mut queued) = fixture.device.hold_stack_queue();
    let update = Fixture::submit(fixture.patch(true));
    fixture.device.execute().await;
    assert_eq!(update.wait(BOUND).await, Err(PeerCommandError::Busy));
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert_eq!(
        fixture.device.installed().await[0].name.as_ref(),
        "original"
    );
    assert_eq!(fixture.registrations(), 1);
    assert!(!flow.is_cancelled());
    assert!(matches!(
        queued.try_recv(),
        Ok(StackCmd::RevokePeer { peer_id: 0 })
    ));

    let kick = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("kick slot")
            .kick(&fixture.peer.account_id),
    );
    fixture.device.execute().await;
    assert_eq!(kick.wait(BOUND).await, Ok(1));
    assert!(flow.is_cancelled());
    assert!(
        matches!(queued.try_recv(), Ok(StackCmd::RevokePeer { peer_id }) if peer_id == fixture.device.peer_id)
    );
    drop(held);

    queued.close();
    let remove = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("delete slot")
            .remove(&fixture.peer.account_id),
    );
    fixture.device.execute().await;
    assert_eq!(remove.wait(BOUND).await, Err(PeerCommandError::Unavailable));
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert_eq!(
        fixture.device.installed().await[0].name.as_ref(),
        "original"
    );
    fixture.shutdown().await;
}

struct DeferredAnswer {
    entered: Mutex<Option<oneshot::Sender<()>>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Resolver for DeferredAnswer {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        let notify = self
            .entered
            .lock()
            .expect("signal")
            .take()
            .expect("single query");
        notify.send(()).expect("lookup observer");
        self.release
            .lock()
            .expect("gate")
            .recv_timeout(BOUND)
            .expect("response release");
        Ok(vec![IpAddr::from([127, 0, 0, 2])])
    }
}

#[tokio::test]
async fn a_lookup_started_before_a_patch_cannot_replace_the_new_endpoint() {
    check_obsolete_lookup(DuringLookup::ReplaceAddress).await;
}

#[tokio::test]
async fn an_old_lookup_cannot_reattach_to_a_new_device_id_with_the_same_name() {
    check_obsolete_lookup(DuringLookup::Reinstall).await;
}

#[tokio::test]
async fn restoring_the_previous_domain_cannot_resurrect_an_old_lookup() {
    check_obsolete_lookup(DuringLookup::RestoreDomain).await;
}

#[derive(Clone, Copy)]
enum DuringLookup {
    ReplaceAddress,
    Reinstall,
    RestoreDomain,
}

async fn start_domain_peer() -> (
    Fixture,
    super::WireguardPeerPlan,
    oneshot::Receiver<()>,
    mpsc::Sender<()>,
) {
    let (signal, started) = oneshot::channel();
    let (release, wait) = mpsc::channel();
    let resolver = Arc::new(DeferredAnswer {
        entered: Mutex::new(Some(signal)),
        release: Mutex::new(wait),
    });
    let mut fixture = Fixture::with_resolver(true, 4, 0, resolver);
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .expect("local port")
        .local_addr()
        .expect("port")
        .port();
    let mut peer = fixture.peer.clone();
    peer.endpoint = Some(WireguardPeerEndpointPlan {
        address: Host::Domain(DomainName::new("old.example.test").expect("synthetic name")),
        port,
    });
    let patch = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("domain slot")
            .patch(&fixture.peer.account_id, peer.clone(), false)
            .expect("domain edit"),
    );
    fixture.device.execute().await;
    assert_eq!(patch.wait(BOUND).await, Ok(0));
    (fixture, peer, started, release)
}

async fn check_obsolete_lookup(change: DuringLookup) {
    let (mut fixture, mut peer, started, release) = start_domain_peer().await;
    let original = peer.clone();
    let port = peer.endpoint.as_ref().expect("installed endpoint").port;
    let replace_identity = matches!(change, DuringLookup::Reinstall);
    let endpoint = Arc::clone(&fixture.endpoint);
    let handle = fixture.device.handle.clone();
    let lookup = tokio::spawn(async move {
        endpoint
            .resolve_and_update_peer_endpoints(&handle, &CancellationToken::new())
            .await;
    });
    tokio::time::timeout(BOUND, started)
        .await
        .expect("DNS started")
        .expect("gate");
    let mut expected = if replace_identity {
        let remove = Fixture::submit(
            fixture
                .endpoint
                .reserve_edit()
                .expect("remove")
                .remove(&fixture.peer.account_id),
        );
        fixture.device.execute().await;
        assert_eq!(remove.wait(BOUND).await, Ok(0));
        None
    } else {
        let next = IpAddr::from([127, 0, 0, 1]);
        peer.endpoint = Some(WireguardPeerEndpointPlan {
            address: Host::Ip(next),
            port,
        });
        Some((next, port).into())
    };
    let slot = fixture.endpoint.reserve_edit().expect("replacement slot");
    let patch = Fixture::submit(if replace_identity {
        slot.add(peer).expect("fresh installation")
    } else {
        slot.patch(&fixture.peer.account_id, peer, false)
            .expect("static edit")
    });
    fixture.device.execute().await;
    assert_eq!(patch.wait(BOUND).await, Ok(0));
    if matches!(change, DuringLookup::RestoreDomain) {
        let restore = Fixture::submit(
            fixture
                .endpoint
                .reserve_edit()
                .expect("restore")
                .patch(&fixture.peer.account_id, original, false)
                .expect("same domain"),
        );
        fixture.device.execute().await;
        assert_eq!(restore.wait(BOUND).await, Ok(0));
        expected = None;
    }
    release.send(()).expect("release stale DNS response");
    tokio::time::timeout(BOUND, lookup)
        .await
        .expect("query completed")
        .expect("lookup joined");
    assert_eq!(fixture.device.queued(), 0, "stale endpoint command escaped");
    assert_eq!(fixture.device.installed().await[0].endpoint, expected);
    fixture.shutdown().await;
}

struct LookupWake(mpsc::Sender<()>);

impl std::task::Wake for LookupWake {
    fn wake(self: Arc<Self>) {
        self.0.send(()).expect("report async progress");
    }
}

#[tokio::test]
async fn dns_backpressure_does_not_own_the_peer_edit_slot() {
    use std::task::{Context, Waker};

    let (fixture, _, started, release) = start_domain_peer().await;
    fixture.device.fill();
    let handle = fixture.device.handle.clone();
    let stop = CancellationToken::new();
    let endpoint = Arc::clone(&fixture.endpoint);
    let mut update = Box::pin(endpoint.resolve_and_update_peer_endpoints(&handle, &stop));
    let (signal, ready) = mpsc::channel();
    let waker = Waker::from(Arc::new(LookupWake(signal)));
    let mut task = Context::from_waker(&waker);
    assert!(update.as_mut().poll(&mut task).is_pending());
    tokio::time::timeout(BOUND, started)
        .await
        .expect("lookup started")
        .expect("resolver signal");
    release.send(()).expect("release resolver");
    // The only registered wakeup so far is the blocking DNS job. After the next
    // poll the join has completed and the device queue is the sole pending I/O.
    ready.recv_timeout(BOUND).expect("resolution finished");
    assert!(update.as_mut().poll(&mut task).is_pending());
    let slot_available = fixture.endpoint.reserve_edit().is_ok();
    stop.cancel();
    tokio::time::timeout(BOUND, update)
        .await
        .expect("cancelled queue wait");
    assert_eq!(fixture.device.queued(), 4);
    drop((handle, endpoint));
    fixture.shutdown().await;
    assert!(slot_available, "a pending DNS update held the edit lock");
}

#[tokio::test]
async fn an_answer_queued_behind_a_peer_edit_checks_its_owner_when_executed() {
    let (mut fixture, mut peer, started, release) = start_domain_peer().await;
    let endpoint = Arc::clone(&fixture.endpoint);
    let handle = fixture.device.handle.clone();
    let query = tokio::spawn(async move {
        endpoint
            .resolve_and_update_peer_endpoints(&handle, &CancellationToken::new())
            .await;
    });
    tokio::time::timeout(BOUND, started)
        .await
        .expect("DNS started")
        .expect("gate");
    let target = IpAddr::from([127, 0, 0, 1]);
    let port = peer.endpoint.as_ref().expect("domain endpoint").port;
    peer.endpoint = Some(WireguardPeerEndpointPlan {
        address: Host::Ip(target),
        port,
    });
    let patch = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("edit")
            .patch(&fixture.peer.account_id, peer, false)
            .expect("new address"),
    );
    release.send(()).expect("late answer");
    tokio::time::timeout(BOUND, query)
        .await
        .expect("queued response")
        .expect("lookup task");
    assert_eq!(fixture.device.queued(), 2, "edit then endpoint refresh");
    fixture.device.execute().await;
    assert_eq!(patch.wait(BOUND).await, Ok(0));
    fixture.device.execute().await;
    assert_eq!(
        fixture.device.installed().await[0].endpoint,
        Some((target, port).into())
    );
    fixture.shutdown().await;
}
