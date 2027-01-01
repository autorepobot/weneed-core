// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stop and rollback controls using in-memory queues and a private loopback listener.
use super::{Incomplete, Service, StartError};
use crate::core_host::plan_prepare::NativeNoDnsResolver;
use crate::core_host::plan_raw_and_dispatch::EmptyCoreDispatcherReportSource;
use crate::core_host::shared::CoreShared;
use crate::core_host::supervisor::fail_start;
use crate::core_host::{CoreControl, CoreOwned};
use crate::tun_runtime_bridge::{PreparedTunCore, StartupFault};
use crate::{
    AllowAllSocketPolicy, NetworkChangeNotifier, NetworkChangeSource, NetworkPath, NetworkSource,
    NetworkSourceError, NetworkSourceSnapshot, PathId, PlatformNetwork, PlatformNetworkCoverage,
};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use weneed_routing_core::FirstAddress;
use weneed_tun_platform::tun_core::{TunDeviceRuntimeSpec, TunDnsConfig, TunUdpConfig};
use weneed_tun_platform::tun_hooks::{PreparedSystemTunCore, SystemTunStartFailure};
use weneed_tun_tcp::{PacketIo, TunTcpConfig};

const LIMIT: Duration = Duration::from_secs(45);

#[path = "tun_host_factory.rs"]
mod factory;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    Registration,
    RegisterFailed,
    Worker,
}

struct Facts {
    fault: Fault,
    calls: AtomicUsize,
    stops: AtomicUsize,
    notifier: Mutex<Option<NetworkChangeNotifier>>,
}

impl Facts {
    fn notify(&self) {
        self.notifier
            .lock()
            .expect("source")
            .as_ref()
            .expect("registered notifier")
            .notify();
    }
}

impl NetworkSource for Facts {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        let number = self.calls.fetch_add(1, Ordering::AcqRel);
        assert!(
            number == 0 || self.fault != Fault::Worker,
            "injected monitor failure"
        );
        Ok(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(
                PathId(1),
                Some(Ipv4Addr::LOCALHOST.into()),
            )],
            resolver_view: 1,
        })
    }

    fn stop(&self) {
        self.stops.fetch_add(1, Ordering::AcqRel);
        self.notifier.lock().expect("source").take();
    }
}

impl NetworkChangeSource for Facts {
    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
        *self.notifier.lock().expect("source") = Some(notifier);
        if self.fault == Fault::RegisterFailed {
            return Err(NetworkSourceError::Unknown);
        }
        Ok(())
    }

    fn pending_registrations(&self) -> usize {
        usize::from(
            matches!(self.fault, Fault::Registration | Fault::RegisterFailed)
                || self.notifier.lock().expect("source").is_some(),
        )
    }
}

#[derive(Default)]
struct Counts {
    packets: AtomicUsize,
    closes: AtomicUsize,
    entered: tokio::sync::Notify,
}

struct Device(Arc<Counts>);
impl PacketIo for Device {
    fn mtu(&self) -> usize {
        1500
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.0.packets.fetch_add(1, Ordering::AcqRel);
        self.0.entered.notify_one();
        Ok(None)
    }
    fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
        self.0.packets.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn close(&mut self) {
        self.0.closes.fetch_add(1, Ordering::AcqRel);
    }
}

fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

struct Host {
    prepared: PreparedTunCore,
    control: CoreControl,
    device: TunDeviceRuntimeSpec,
    counts: Arc<Counts>,
    facts: Arc<Facts>,
    address: SocketAddr,
}

fn config(address: SocketAddr) -> Arc<weneed_config_adapter::CoreConfigPlan> {
    let document = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"tun","protocol":"tun","settings":{
            "address":["198.18.0.1/16"],"mtu":1500,"stack":"weneed","route":{"autoRoute":false},
            "dns":{"mode":"disabled"},"icmp":{"forwarding":false}
        }},{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":address.port()},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    Arc::new(
        weneed_config_adapter::parse_native_config_json(&document.to_string())
            .expect("private host plan"),
    )
}

fn fixture(fault: Fault) -> Host {
    let listener = crate::test_ports::reserve_v4_tcp().expect("reserve co-hosted address");
    let address = listener.local_addr().expect("address");
    let config = config(address);
    let facts = Arc::new(Facts {
        fault,
        calls: AtomicUsize::default(),
        stops: AtomicUsize::default(),
        notifier: Mutex::new(None),
    });
    let prepared = PreparedTunCore::prepare_shared_observed(
        &config,
        NativeNoDnsResolver,
        FirstAddress,
        platform(),
        crate::loopback::core_policy().with_config_limits(&config),
        None,
        facts.clone(),
    )
    .expect("prepare in-memory host");
    let meta = prepared.planned_meta().host_meta;
    let shared = Arc::new(
        CoreShared::new()
            .with_tun_startup(meta.startup)
            .with_stats(meta.stats),
    );
    shared.transition_starting();
    let counts = Arc::new(Counts::default());
    let device = TunDeviceRuntimeSpec {
        io: Box::new(Device(Arc::clone(&counts))),
        tun: config.tuns()[0].clone(),
        tcp_config: TunTcpConfig::default(),
        udp_config: TunUdpConfig::default(),
        dns_config: TunDnsConfig::default(),
    };
    drop(listener);
    Host {
        prepared,
        control: CoreControl { shared },
        device,
        counts,
        facts,
        address,
    }
}

#[tokio::test]
async fn outer_shutdown_before_publication_never_activates_packets() {
    let Host {
        prepared,
        control,
        device,
        counts,
        facts,
        address,
    } = fixture(Fault::None);
    let pause = prepared
        .planned_meta()
        .host_meta
        .startup
        .pause_at(StartupFault::BeforePublication);
    let authority = prepared.network_authority();
    let result = tokio::time::timeout(LIMIT, async {
        let task = tokio::spawn(prepared.start_multi_tun(vec![device]));
        pause.reached.notified().await;
        control.request_shutdown();
        assert!(control.shared.cancellation.is_cancelled());
        pause.resume.notify_one();
        task.await.expect("startup task")
    })
    .await
    .expect("publication did not settle");
    let error = match result {
        Ok(core) => {
            let report = core
                .stop()
                .await
                .expect("stop unexpectedly published owner");
            panic!("published after outer stop: {report:?}")
        }
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(authority.snapshot().stopped);
    assert_eq!(counts.packets.load(Ordering::Acquire), 0);
    assert_eq!(counts.closes.load(Ordering::Acquire), 1);
    assert_eq!(facts.stops.load(Ordering::Acquire), 1);
    assert_eq!(facts.pending_registrations(), 0);
    drop(TcpListener::bind(address).expect("released listener"));
}

#[tokio::test]
async fn published_owner_retains_its_normal_shutdown_path() {
    let Host {
        prepared,
        control,
        device,
        counts,
        facts,
        address,
    } = fixture(Fault::None);
    let core = tokio::time::timeout(LIMIT, prepared.start_multi_tun(vec![device]))
        .await
        .expect("startup bound")
        .expect("published owner");
    tokio::time::timeout(LIMIT, counts.entered.notified())
        .await
        .expect("packet gate open");
    control.request_shutdown();
    assert!(!core.network_authority().snapshot().stopped);
    let report = core.stop().await.expect("normal stop");
    assert!(report.cleanup_clean, "{report:?}");
    assert_eq!(counts.closes.load(Ordering::Acquire), 1);
    assert_eq!(facts.stops.load(Ordering::Acquire), 1);
    drop(TcpListener::bind(address).expect("released listener"));
}

async fn rollback(fault: Fault, point: StartupFault) -> (CoreControl, io::Error, Instant) {
    let Host {
        mut prepared,
        control,
        device,
        counts,
        facts,
        address,
    } = fixture(fault);
    prepared.fail_at_for_test(point);
    let pause = prepared
        .planned_meta()
        .host_meta
        .startup
        .pause_at(StartupFault::Monitor);
    let authority = prepared.network_authority();
    let result = tokio::time::timeout(LIMIT, async {
        let task = tokio::spawn(prepared.start_multi_tun(vec![device]));
        pause.reached.notified().await;
        if fault == Fault::Worker {
            facts.notify();
            while !authority.snapshot().stopped {
                tokio::task::yield_now().await;
            }
        }
        pause.resume.notify_one();
        task.await.expect("startup task")
    })
    .await
    .expect("rollback bound");
    let returned = Instant::now();
    let error = match result {
        Ok(core) => {
            let report = core.stop().await.expect("stop unexpected owner");
            panic!("startup skipped {point:?}: {report:?}")
        }
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(facts.stops.load(Ordering::Acquire), 1);
    assert!(facts.notifier.lock().expect("source").is_none());
    assert_eq!(counts.packets.load(Ordering::Acquire), 0);
    assert_eq!(counts.closes.load(Ordering::Acquire), 1);
    assert_eq!(Arc::strong_count(&counts), 1);
    drop(TcpListener::bind(address).expect("released listener"));
    (control, error, returned)
}

fn original(error: &io::Error) -> Option<&io::Error> {
    error.get_ref()?.source()?.downcast_ref()
}

#[tokio::test]
async fn early_monitor_registration_residue_is_not_a_clean_rollback() {
    let (_, error, _) = rollback(Fault::Registration, StartupFault::Monitor).await;
    let cause = original(&error).expect("registration residue needs a secondary error");
    assert_eq!(cause.to_string(), StartupFault::Monitor.message());
    assert!(error.to_string().contains("pending_registrations"));
}

#[tokio::test]
async fn early_monitor_worker_failure_survives_a_successful_join() {
    let (_, error, _) = rollback(Fault::Worker, StartupFault::Monitor).await;
    let adapter = SystemTunStartFailure::roll_back_io(&error, false, || Ok(()));
    assert_eq!(
        adapter.rollback.expect("worker outcome").outcome,
        weneed_tun_platform::tun_hooks::SystemTunRollbackOutcome::Panicked,
    );
    let cause = original(&error).expect("worker panic needs a secondary error");
    assert_eq!(cause.to_string(), StartupFault::Monitor.message());
    assert!(error.to_string().contains("worker_panicked"));
}

#[tokio::test]
async fn late_registration_residue_identifies_the_monitor() {
    let (_, error, _) = rollback(Fault::Registration, StartupFault::BeforePublication).await;
    assert_eq!(
        original(&error).expect("primary").to_string(),
        StartupFault::BeforePublication.message()
    );
    assert!(
        error.to_string().contains("pending_registrations"),
        "{error}"
    );
}

#[tokio::test]
async fn failed_inner_cleanup_blocks_recovery_even_when_adapter_shutdown_succeeds() {
    let (control, error, _) = rollback(Fault::Registration, StartupFault::BeforePublication).await;
    let kind = error.kind();
    let adapter = SystemTunStartFailure::roll_back_io(&error, false, || Ok(()));
    let mut owner = CoreOwned::new(
        Arc::new(EmptyCoreDispatcherReportSource),
        platform(),
        LIMIT,
        Duration::from_millis(10),
    );
    let cause = owner.system_tun.record_start_failure(adapter);
    let failure = fail_start(&control.shared, &mut owner, cause);
    assert_eq!(failure.failure(), StartError { kind });
    assert_eq!(failure.report().cleanup_failures(), &[Incomplete]);
    assert!(!failure.report().cleanup_confirmed());
    assert!(owner.system_tun.finish().is_none());
}

#[tokio::test]
async fn clean_inner_rollback_retains_its_original_start() {
    let (_, error, returned) = rollback(Fault::None, StartupFault::Monitor).await;
    let adapter = SystemTunStartFailure::roll_back_io(&error, false, || Ok(()));
    let mut service = Service::default();
    let cause = service.record_start_failure(adapter);
    assert_eq!(cause, StartError { kind: error.kind() });
    assert!(
        service.shutdown_start(Instant::now()) <= returned,
        "renewed rollback budget"
    );
    assert!(service.finish().is_none());
}
