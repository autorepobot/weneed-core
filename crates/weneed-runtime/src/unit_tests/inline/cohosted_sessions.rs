// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Use the real dry/live handoff, proxy listener and packet actor. The test
//! owns both ends of an in-memory device instead of opening a system adapter.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use weneed_routing_core::FirstAddress;
use weneed_tun_platform::tun_core::{TunDeviceRuntimeSpec, TunDnsConfig, TunUdpConfig};
use weneed_tun_platform::tun_hooks::{StartedSystemTunCore, SystemTunCoreHost};
use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig};

use super::{
    CoreOwned, CoreShared, EmptyCoreDispatcherReportSource, NativeNoDnsResolver, PreparedCorePlan,
    RuntimeSystemTunHost, platform, policy,
};
use crate::core_host::{CoreControl, CoreLifecycleState};
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination;

const BOUND: Duration = Duration::from_secs(45);

#[path = "cohosted_admission.rs"]
mod admission;
#[path = "cohosted_devices.rs"]
mod devices;
#[path = "cohosted_reload.rs"]
mod reload;

struct Host {
    control: CoreControl,
    address: SocketAddr,
    packets: Box<dyn StartedSystemTunCore>,
    peer: Option<MemoryPacketIo>,
    owner: Box<CoreOwned>,
}

fn settings(address: SocketAddr, proxy: bool) -> Arc<weneed_config_adapter::CoreConfigPlan> {
    let mut document = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"tun","protocol":"tun","settings":{
            "address":["198.18.0.1/16"],"mtu":1500,"stack":"weneed","route":{"autoRoute":false},
            "dns":{"mode":"disabled"},"icmp":{"forwarding":false}
        }},{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":address.port()},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    if !proxy {
        document["inbound"]
            .as_array_mut()
            .expect("device plan")
            .truncate(1);
    }
    Arc::new(
        weneed_config_adapter::parse_native_config_json(&document.to_string()).expect("local plan"),
    )
}

async fn prepare(capacity: usize, proxy: bool) -> (PreparedCorePlan, Host) {
    let reserved = crate::test_ports::reserve_v4_tcp().expect("loopback listener reservation");
    let address = reserved.local_addr().expect("loopback address");
    let config = settings(address, proxy);
    let policy = policy()
        .with_config_limits(&config)
        .with_session_record_capacity(capacity)
        .expect("session limit");
    let factory = RuntimeSystemTunHost::new(NativeNoDnsResolver, FirstAddress, policy, None);
    let dry = factory
        .prepare_dry_run(&config, platform())
        .expect("prepare host")
        .planned_meta();
    let shared = Arc::new(
        CoreShared::new()
            .with_tun_startup(dry.host_meta.startup.clone())
            .with_stats(Arc::clone(&dry.host_meta.stats))
            .with_event_bus(Arc::clone(&dry.event_bus))
            .with_resource_budgets(Arc::clone(&dry.resource_budgets), config.limits()),
    );
    shared.set_live_reload(Arc::clone(&dry.live_reload));
    let mut plan = PreparedCorePlan::new_empty(platform(), policy, Arc::clone(&shared));
    plan.bind_inventory.has_tun = true;
    let prepared = factory
        .prepare_live(
            &config,
            platform(),
            None,
            &dry.event_bus,
            &dry.resource_budgets,
            &dry.host_meta,
        )
        .expect("live dispatch");
    let live = prepared.planned_meta();
    let (device, peer) = MemoryPacketIo::pair(1500, 64).expect("packet buffers");
    let spec = TunDeviceRuntimeSpec {
        io: Box::new(device),
        tun: config.tuns()[0].clone(),
        tcp_config: TunTcpConfig::default(),
        udp_config: TunUdpConfig::default(),
        dns_config: TunDnsConfig::default(),
    };
    drop(reserved);
    let packets = timeout(BOUND, prepared.start_multi_tun(vec![spec]))
        .await
        .expect("packet host startup deadline")
        .expect("start packet owner");
    if proxy {
        assert_eq!(packets.listener_addrs(), &[address]);
    } else {
        assert_eq!(packets.listener_addrs(), &[] as &[SocketAddr]);
    }
    let mut owner = CoreOwned::new(
        Arc::new(EmptyCoreDispatcherReportSource),
        platform(),
        policy.shutdown_timeout(),
        policy.listener().accept_poll_interval(),
    );
    plan.adopt_tun_services(&mut owner, live.host_meta, live.log_runtime);
    assert!(plan.control().native_raw_socks_snapshot().is_none());
    assert!(plan.control().native_raw_socks_memory_snapshot().is_none());
    assert!(plan.control().tun_session_snapshot().is_none());
    let host = Host {
        control: plan.control(),
        address,
        packets,
        peer: Some(peer),
        owner: Box::new(owner),
    };
    (plan, host)
}

async fn start(capacity: usize) -> Host {
    let (plan, host) = Box::pin(prepare(capacity, true)).await;
    host.control.shared.transition_starting();
    host.control.shared.publish_running();
    drop(plan);
    host
}

struct InFlight {
    origin: SocketAddr,
    client: TcpStream,
    target: TcpStream,
    sent: u8,
}

async fn upload(address: SocketAddr, sent: u8) -> InFlight {
    let listen = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("echo");
    let [high, low] = listen.local_addr().expect("endpoint").port().to_be_bytes();
    let mut client = TcpStream::connect(address).await.expect("connect");
    let origin = client.local_addr().expect("SOCKS source");
    client.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0; 2];
    client.read_exact(&mut method).await.expect("accept method");
    assert_eq!(method, [5, 0]);
    client
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, high, low])
        .await
        .expect("request");
    let (mut target, _) = listen.accept().await.expect("target connection");
    let mut response = [0; 10];
    client
        .read_exact(&mut response)
        .await
        .expect("connect reply");
    assert_eq!(&response[..4], &[5, 0, 0, 1]);
    let upload = vec![sent; usize::from(sent)];
    client.write_all(&upload).await.expect("upload");
    client.shutdown().await.expect("finish upload");
    let mut bytes = Vec::new();
    target.read_to_end(&mut bytes).await.expect("upload EOF");
    assert_eq!(bytes, upload);
    InFlight {
        origin,
        client,
        target,
        sent,
    }
}

async fn reply(pending: InFlight) -> SocketAddr {
    let InFlight {
        origin,
        mut client,
        mut target,
        sent,
    } = pending;
    target
        .write_all(&[sent; 11])
        .await
        .expect("reply after EOF");
    target.shutdown().await.expect("reply EOF");
    let mut bytes = Vec::new();
    client.read_to_end(&mut bytes).await.expect("reply");
    assert_eq!(bytes, [sent; 11]);
    origin
}

async fn exchange(host: &Host, sent: u8, completed: usize) -> SocketAddr {
    let pending = upload(host.address, sent).await;
    let busy = host
        .control
        .native_raw_socks_snapshot()
        .expect("live listener");
    assert_eq!(busy.reports_completed, completed, "{busy:?}");
    assert_eq!(busy.active, 1, "{busy:?}");
    assert!(host.control.native_session_totals().is_some());
    assert!(!host.control.cancel_native_raw_session(1));
    let address = reply(pending).await;
    wait_counts(&host.control, (completed + 1, 0), (0, 0)).await;
    address
}

async fn wait_counts(control: &CoreControl, proxy: (usize, usize), tcp: (usize, usize)) {
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    timeout(BOUND, async {
        loop {
            let front = control.native_raw_socks_snapshot().expect("proxy snapshot");
            let device = control.tun_session_snapshot().expect("packet snapshot");
            assert!(front.reports_completed <= proxy.0 && device.tcp_reports_completed <= tcp.0);
            if (front.reports_completed, front.active_sessions()) == proxy
                && (device.tcp_reports_completed, device.tcp_active) == tcp
            {
                return;
            }
            tick.tick().await;
        }
    })
    .await
    .unwrap_or_else(|error| {
        panic!(
            "missing completions {error}, proxy={:?}, device={:?}",
            control.native_raw_socks_snapshot(),
            control.tun_session_snapshot()
        )
    });
}

impl Host {
    async fn finish(self) -> CoreControl {
        self.finish_inspecting(|_| {}).await
    }

    async fn finish_inspecting(
        mut self,
        inspect: impl FnOnce(&weneed_tun_platform::tun_core::TunCoreReport),
    ) -> CoreControl {
        let shared = &self.control.shared;
        let started = shared.begin_stopping();
        let packets = timeout(BOUND, self.packets.stop())
            .await
            .expect("packet owner stop deadline")
            .expect("packet owner joined");
        assert!(packets.cleanup_clean, "{packets:?}");
        assert_eq!(
            (packets.registry_entries, packets.network_active_leases),
            (0, 0)
        );
        inspect(&packets);
        let report = self.owner.finish_with_shared(
            Some(shared),
            CoreLifecycleState::Stopped,
            None,
            None,
            started,
        );
        assert!(report.is_clean(), "{report:?}");
        let tun = report
            .tun_session_snapshot()
            .expect("final packet sessions");
        assert_eq!(tun.tcp_reports_completed, packets.records.len());
        assert_eq!(tun.udp_reports_completed, packets.udp.records.len());
        assert_eq!((tun.tcp_active, tun.udp_active), (0, 0));
        let counts = report.native_raw_socks().map(|raw| raw.snapshot);
        shared.publish_stopped(Arc::new(report));
        assert_eq!(self.control.native_raw_socks_snapshot(), counts);
        assert_eq!(self.control.tun_session_snapshot(), Some(tun));
        self.control
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_only_generation_never_materializes_a_proxy_queue() {
    let (plan, host) = Box::pin(prepare(16, false)).await;
    host.control.shared.transition_starting();
    host.control.shared.publish_running();
    drop(plan);
    let published = host.control.clone();
    assert!(published.native_raw_socks_snapshot().is_none());
    assert!(published.native_raw_socks_memory_snapshot().is_none());
    assert_eq!(
        published.tun_session_snapshot(),
        Some(crate::TunSessionSnapshot::default())
    );
    let stopped = Box::pin(host.finish()).await;
    assert!(stopped.native_raw_socks_snapshot().is_none());
    assert!(stopped.native_raw_socks_memory_snapshot().is_none());
    assert!(stopped.native_session_totals().is_none());
    assert!(stopped.take_native_raw_socks_session().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_history_survives_device_shutdown_without_granting_cancellation() {
    let host = Box::pin(start(16)).await;
    let address = timeout(BOUND, exchange(&host, 7, 0))
        .await
        .expect("round trip with a response after EOF");
    let control = Box::pin(host.finish()).await;
    let snapshot = control
        .native_raw_socks_snapshot()
        .expect("co-hosted session source");
    assert_eq!(
        (snapshot.reports_completed, snapshot.directions_closed),
        (1, 1)
    );
    let entry = control
        .take_native_raw_socks_session()
        .expect("retained proxy record");
    assert_eq!(entry.peer_addr, address);
    assert_eq!(
        entry.report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(entry.report.counters.uplink.committed_bytes, 7);
    assert_eq!(entry.report.counters.downlink.committed_bytes, 11);
    assert!(!control.cancel_native_raw_session(entry.id));
    let repeated = control.drain_native_raw_socks_sessions();
    assert!(repeated.is_empty(), "repeated records: {repeated:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_readers_share_one_queue_across_stop() {
    let host = Box::pin(start(16)).await;
    let mut expected = Vec::new();
    for sent in 1..=6u8 {
        let peer = timeout(BOUND, exchange(&host, sent, usize::from(sent - 1)))
            .await
            .expect("fully delivered exchange");
        expected.push((u64::from(sent), peer));
    }
    let start = Arc::new(tokio::sync::Barrier::new(3));
    let single = {
        let gate = Arc::clone(&start);
        let control = host.control.clone();
        tokio::spawn(async move {
            gate.wait().await;
            control.take_native_raw_socks_session()
        })
    };
    let batch = {
        let gate = Arc::clone(&start);
        let control = host.control.clone();
        tokio::spawn(async move {
            gate.wait().await;
            control.drain_native_raw_socks_sessions()
        })
    };
    let (control, records) = timeout(BOUND, async move {
        start.wait().await;
        let control = Box::pin(host.finish()).await;
        let mut records = batch.await.expect("batch reader");
        records.extend(single.await.expect("single reader"));
        (control, records)
    })
    .await
    .expect("concurrent consumption");
    let mut observed: Vec<_> = records
        .iter()
        .map(|r| (r.report.counters.uplink.committed_bytes, r.peer_addr))
        .collect();
    observed.sort_unstable();
    assert_eq!(observed, expected);
    let queue = control.native_raw_socks_memory_snapshot().expect("history");
    assert_eq!(queue.queue_len, 0);
    assert_eq!(queue.single_records_taken + queue.drained_records, 6);
    assert_eq!(
        control
            .native_raw_socks_snapshot()
            .expect("final proxy")
            .reports_completed,
        6
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_history_preserves_totals_under_disabled_overflow_and_consumed_details() {
    for capacity in [0, 1, 16] {
        let host = Box::pin(start(capacity)).await;
        let control = host.control.clone();
        let empty = control
            .native_raw_socks_snapshot()
            .expect("available empty listener");
        assert_eq!(empty.reports_completed, 0);
        assert_eq!(
            control.tun_session_snapshot(),
            Some(crate::TunSessionSnapshot::default())
        );
        let first = timeout(BOUND, exchange(&host, 1, 0))
            .await
            .expect("first delivery");
        let next = timeout(BOUND, exchange(&host, 2, 1))
            .await
            .expect("second delivery");
        let memory = control
            .native_raw_socks_memory_snapshot()
            .expect("queue statistics");
        let current = control
            .native_raw_socks_snapshot()
            .expect("completed listener");
        assert_eq!(
            (memory.queue_limit, memory.queue_len),
            (capacity, capacity.min(2))
        );
        assert_eq!(
            (current.reports_completed, current.directions_closed),
            (2, 2)
        );
        assert_eq!(current.records_dropped, usize::from(capacity == 1));
        let taken = control.take_native_raw_socks_session().map(|v| v.peer_addr);
        assert_eq!(taken, (capacity > 0).then_some(first));
        let stopped = Box::pin(host.finish()).await;
        let remaining = stopped.drain_native_raw_socks_sessions();
        assert_eq!(remaining.len(), usize::from(capacity > 1));
        if let Some(last) = remaining.first() {
            assert_eq!(last.peer_addr, next);
        }
        assert!(control.take_native_raw_socks_session().is_none());
        let totals = control
            .native_raw_socks_snapshot()
            .expect("retained totals");
        let empty = stopped
            .native_raw_socks_memory_snapshot()
            .expect("empty queue");
        assert_eq!(
            (
                empty.queue_len,
                empty.single_records_taken + empty.drained_records
            ),
            (0, capacity.min(2))
        );
        assert_eq!(
            (totals.reports_completed, totals.records_dropped),
            (2, current.records_dropped)
        );
        println!(
            "cohost capacity={capacity} completed=2 retained={} dropped={}",
            memory.queue_len, totals.records_dropped
        );
    }
}
