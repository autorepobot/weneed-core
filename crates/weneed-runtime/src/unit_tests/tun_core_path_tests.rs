// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Injected OS fact transactions exercise the production monitor and leases.
use super::*;
use crate::{
    NetworkChangeNotifier, NetworkChangeSource, NetworkFactReducer, NetworkPath, NetworkSource,
    NetworkSourceError, NetworkSourceSnapshot, PathId,
};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use crate::network_causal::{NetworkCancellationCause, NetworkCausalEventKind, NetworkOwnerKind};

#[path = "tun_udp_path_tests.rs"]
mod udp;

#[path = "tun_core_fault_tests.rs"]
mod faults;

#[path = "tun_core_multi_stack_tests.rs"]
mod multi_stack;

struct Facts {
    current: Mutex<NetworkSourceSnapshot>,
    notifier: Mutex<Option<NetworkChangeNotifier>>,
    reducer: Mutex<NetworkFactReducer>,
    stops: AtomicUsize,
}
impl Facts {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            current: Mutex::new(view(1, false, false)),
            notifier: Mutex::new(None),
            reducer: Mutex::new(NetworkFactReducer::default()),
            stops: AtomicUsize::new(0),
        })
    }
    async fn publish(&self, core: &TunCore, snapshot: NetworkSourceSnapshot) {
        let sequence = snapshot.accepted_sequence;
        *self.current.lock().expect("publish injected network facts") = snapshot;
        self.notifier.lock().expect("network source notifier")
            .as_ref().expect("registered monitor").notify();
        tokio::time::timeout(BOUND, async {
            // Authority acceptance precedes cancellation and temporary lease release.
            while core
                .network_monitor_snapshot()
                .expect("observed TUN core must have a network monitor")
                .last_sequence
                < sequence
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|error| panic!(
            "monitor did not publish {sequence}: {error:?}, monitor={:?}, authority={:?}",
            core.network_monitor_snapshot(), core.network_authority().snapshot()
        ));
        let accepted = core.network_authority().snapshot().accepted_sequence;
        assert!(accepted >= sequence, "monitor published {sequence}, authority at {accepted}");
    }
}
impl NetworkSource for Facts {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        self.reconcile(true)
    }
    fn stop(&self) {
        self.notifier.lock().unwrap().take();
        self.stops.fetch_add(1, Ordering::AcqRel);
    }
}
impl NetworkChangeSource for Facts {
    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
        *self.notifier.lock().unwrap() = Some(notifier);
        Ok(())
    }
    fn reconcile(
        &self,
        require_complete: bool,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        let observation =
            crate::network_notification_test_source::observation(&self.current.lock().unwrap());
        self.reducer
            .lock()
            .unwrap()
            .apply(observation, require_complete)
    }
    fn pending_registrations(&self) -> usize {
        usize::from(self.notifier.lock().unwrap().is_some())
    }
}

fn view(sequence: u64, switch: bool, remove_old: bool) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(if switch { 8 } else { 7 })),
        paths: vec![
            NetworkPath::new(
                PathId(7),
                Some(IpAddr::V4(Ipv4Addr::new(
                    127,
                    0,
                    0,
                    if remove_old { 3 } else { 2 },
                ))),
            ),
            NetworkPath::new(PathId(8), Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
        ],
        resolver_view: 1,
    }
}

fn observed(value: &Value, network: PlatformNetwork, source: Arc<Facts>) -> PreparedTunCore {
    PreparedTunCore::prepare_observed(
        &parse_native_config_json(&value.to_string()).unwrap(),
        NoDns,
        FirstAddress,
        network,
        policy(),
        None,
        source,
    )
    .unwrap()
}

async fn observed_echo_target() -> (
    SocketAddrV4,
    tokio::sync::oneshot::Receiver<IpAddr>,
    JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = ipv4(listener.local_addr().unwrap());
    let (send, peer) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut socket, address) = listener.accept().await.unwrap();
        send.send(address.ip()).unwrap();
        let mut buffer = [0; 4096];
        loop {
            match socket.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    if socket.write_all(&buffer[..count]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (address, peer, task)
}

#[tokio::test]
async fn tun_network_default_change_retains_old_lease_removes_only_invalid_address_and_isolates_instances()
 {
    tokio::time::timeout(BOUND, Box::pin(async {
        let facts = Facts::new();
        let prepared = observed(&direct_config(), platform(), facts.clone());
        let authority = prepared.network_authority();
        let (hub, mut peers) = PacketHub::new(2);
        let main = prepared.start(hub, TunTcpConfig::default()).await.unwrap();
        let (old_target, old_peer, old_task) = observed_echo_target().await;
        let (old_source, old_link) = peers.pop().unwrap();
        let (old_owner, mut old, _) = client(old_source, old_link, old_target);
        echo(&mut old, b"old-bound-to-loopback-two").await;
        assert_eq!(
            old_peer.await.unwrap(),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
        );

        let (other_io, other_link) = MemoryPacketIo::pair(MTU, 2).unwrap();
        let other_prepared = prepare(&direct_config(), platform());
        let other_authority = other_prepared.network_authority();
        let other = other_prepared
            .start(other_io, TunTcpConfig::default())
            .await
            .unwrap();
        let (other_target, other_task) = echo_target().await;
        let (other_owner, mut other_stream, _) = client(
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 2, 9), 22009),
            other_link,
            other_target,
        );
        echo(&mut other_stream, b"independent-core-before-change").await;

        facts.publish(&main, view(2, true, false)).await;
        echo(&mut old, b"old-path-still-valid-after-default-switch").await;
        let (new_target, new_peer, new_task) = observed_echo_target().await;
        let (new_source, new_link) = peers.pop().unwrap();
        let (new_owner, mut new, _) = client(new_source, new_link, new_target);
        echo(&mut new, b"new-selected-path-one").await;
        assert_eq!(new_peer.await.unwrap(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        facts.publish(&main, view(3, true, true)).await;
        old_task.await.unwrap();
        wait_finished(&main, 1).await;
        let causal = authority.network_causal_events(0, 512);
        assert!(causal.complete && !causal.gap);
        let selected: Vec<_> = causal.events.iter().filter(|event| {
            event.kind == NetworkCausalEventKind::LeaseSelectedForCancellation
                && event.source_sequence == Some(3)
        }).collect();
        assert_eq!(selected.len(), 1);
        let old_lease = selected[0].lease_id.unwrap();
        let signal = causal.events.iter().find(|event| {
            event.kind == NetworkCausalEventKind::CancellationSignalled
                && event.lease_id == Some(old_lease)
        }).unwrap();
        assert_eq!(signal.cause, Some(NetworkCancellationCause::SourceSnapshot));
        assert_eq!(signal.first_effective, Some(true));
        assert_eq!(signal.related_event, Some(selected[0].event_sequence));
        assert!(causal.events.iter().any(|event| {
            event.kind == NetworkCausalEventKind::OwnerCancellationObserved
                && event.lease_id == Some(old_lease)
                && matches!(event.owner, Some(NetworkOwnerKind::DirectTcpRead | NetworkOwnerKind::DirectTcpWrite))
                && event.related_event == Some(signal.event_sequence)
        }));
        assert!(causal.events.iter().any(|event| event.kind == NetworkCausalEventKind::LeaseDropped && event.lease_id == Some(old_lease)));
        assert_eq!(authority.snapshot().active_leases, 1);
        assert_eq!(
            main.snapshot().active,
            1,
            "only invalid old address is retired"
        );
        echo(&mut new, b"new-path-survives-old-address-removal").await;
        echo(&mut other_stream, b"independent-core-after-address-removal").await;
        let report = main.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        let monitor = report.network_monitor.as_ref().unwrap();
        assert!(monitor.worker_joined && monitor.stopped);
        assert_eq!(monitor.pending_registrations, 0);
        assert_eq!(facts.stops.load(Ordering::Acquire), 1);
        assert!(authority.snapshot().stopped);
        assert!(!other_authority.snapshot().stopped);
        echo(&mut other_stream, b"independent-core-after-main-stop").await;
        let other_report = other.stop().await.unwrap();
        assert!(other_report.cleanup_clean, "{other_report:?}");
        new_task.await.unwrap();
        other_task.await.unwrap();
        old_owner.stop().await.unwrap();
        new_owner.stop().await.unwrap();
        other_owner.stop().await.unwrap();
        eprintln!("TUN_NETWORK_LEASES main={report:?} other={other_report:?}");
    }))
    .await
    .unwrap();
}

struct InvalidMtu;
impl PacketIo for InvalidMtu {
    fn mtu(&self) -> usize {
        128
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        panic!("invalid startup must not read packets");
    }
    fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
        panic!("invalid startup must not write packets");
    }
    fn close(&mut self) {}
}

#[tokio::test]
async fn tun_invalid_config_rejects_before_source_registration_or_dialing() {
    let facts = Facts::new();
    let network = platform();
    let prepared = observed(&direct_config(), network.clone(), facts.clone());
    let authority = prepared.network_authority();
    let result = prepared.start(InvalidMtu, TunTcpConfig::default()).await;
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
    assert!(authority.snapshot().stopped);
    assert_eq!(facts.stops.load(Ordering::Acquire), 0);
    assert_eq!(facts.pending_registrations(), 0);
    assert_eq!(network.report().connects_started(), 0);
    eprintln!("TUN_INVALID_CONFIG source_stops=0 registrations=0 outbound_connects=0");
}
