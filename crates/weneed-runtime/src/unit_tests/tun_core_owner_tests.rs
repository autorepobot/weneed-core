// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A native dispatch panic must reset its packet flow, rather than manufacturing
//! a successful directional FIN. No operating-system network state is changed.
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Waker};
use std::time::Duration;

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_tun_tcp::test_support::spawn_client;
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig};

use super::PreparedTunCore;
use crate::native_socks_transport::{NativeDispatch, NativeFuture, NativeTcpDispatcher};
use crate::socks_raw_async_session::RawUploadReady;
use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy, TcpDispatchError,
};

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("literal packet fixture cannot perform DNS");
    }
}

struct PanicDispatcher(Arc<AtomicUsize>);
impl NativeTcpDispatcher for PanicDispatcher {
    type Session = RawUploadReady;

    fn dispatch_tcp<'a>(
        &'a self,
        _request: crate::native_socks_transport::TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("controlled native TUN dispatch future panic");
        })
    }
}

struct ObserveResetIo {
    inner: MemoryPacketIo,
    resets: Arc<AtomicUsize>,
    fins: Arc<AtomicUsize>,
}
impl PacketIo for ObserveResetIo {
    fn mtu(&self) -> usize {
        self.inner.mtu()
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.inner.try_recv()
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.inner.try_send(packet)?;
        // Count only packets committed to the memory link, after successful send.
        let tcp_flags = packet
            .first()
            .filter(|version| **version >> 4 == 4)
            .and_then(|version| packet.get(usize::from(version & 15) * 4 + 13))
            .copied()
            .unwrap_or(0);
        if tcp_flags & 4 != 0 {
            self.resets.fetch_add(1, Ordering::SeqCst);
        }
        if tcp_flags & 1 != 0 {
            self.fins.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
    fn close(&mut self) {
        self.inner.close();
    }
}

fn prepare_direct() -> PreparedTunCore {
    prepare_input(
        r#"{"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"tun-in","protocol":"tun","settings":{"address":["198.18.0.1/16"],"mtu":1500,"stack":"weneed","route":{"autoRoute":false},"dns":{"mode":"disabled"},"icmp":{"forwarding":false}}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[],"final":"direct"}}"#,
    )
}

fn prepare_dns() -> PreparedTunCore {
    prepare_input(
        r#"{"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"tun-in","protocol":"tun","settings":{"address":["198.18.0.1/16"],"mtu":1500,"stack":"weneed","route":{"autoRoute":false},"dns":{"mode":"hijackOnly"},"icmp":{"forwarding":false}}}],"dns":{"ipStrategy":"ipv4Only","reverseMapping":true,"resolvers":[{"tag":"hosts","type":"hosts","settings":{"entries":{"start.test":"127.0.0.1"}}}],"final":"hosts"},"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[],"final":"direct"}}"#,
    )
}

fn test_host_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(10), poll).unwrap();
    let listener = SocksListenerPolicy::new(4, 4, poll, Duration::from_secs(3), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5)).expect("test host policy")
}

fn prepare_input(input: &str) -> PreparedTunCore {
    let policy = test_host_policy();
    let config = parse_native_config_json(input).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    PreparedTunCore::prepare(&config, NoDns, FirstAddress, platform, policy, None).unwrap()
}

#[tokio::test]
async fn native_dispatch_panic_sends_rst_and_balances_owned_resources() {
    let mut prepared = prepare_direct();
    let attempts = Arc::new(AtomicUsize::new(0));
    prepared.bundle.dispatcher = Arc::new(PanicDispatcher(attempts.clone()));
    let (server_link, client_link) = MemoryPacketIo::pair(1500, 64).unwrap();
    let resets = Arc::new(AtomicUsize::new(0));
    let fins = Arc::new(AtomicUsize::new(0));
    let core = prepared
        .start(
            ObserveResetIo {
                inner: server_link,
                resets: resets.clone(),
                fins: fins.clone(),
            },
            TunTcpConfig::default(),
        )
        .await
        .unwrap();
    let source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 21345);
    let destination = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 443);
    let (client, _stream, abort) =
        spawn_client(client_link, TunTcpConfig::default(), source, destination).unwrap();

    // Observe reset while the server packet backend is still open. Stopping a
    // memory endpoint also wakes peers, which must not substitute for this RST.
    tokio::time::timeout(Duration::from_secs(3), abort.aborted())
        .await
        .unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(resets.load(Ordering::SeqCst), 1, "committed TCP RST");
    assert_eq!(fins.load(Ordering::SeqCst), 0, "panic must not become FIN");
    tokio::time::timeout(Duration::from_secs(3), async {
        while core.snapshot().tasks_joined != 1 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    let report = core.stop().await.unwrap();
    assert_eq!(report.snapshot.task_panics, 1);
    assert_eq!(report.snapshot.tasks_started, 1);
    assert_eq!(report.snapshot.tasks_finished, 1);
    assert_eq!(report.snapshot.tasks_joined, 1);
    assert_eq!(report.snapshot.active, 0);
    assert_eq!(report.registry_entries, 0);
    assert_eq!(report.raw_io, 0);
    assert_eq!(
        report.native_resources,
        super::TunNativeResources::default()
    );
    assert!(!report.cleanup_clean, "panic remains an explicit failure");
    client.stop().await.unwrap();
}

#[path = "tun_live_handoff.rs"]
mod live_handoff;

#[path = "tun_start_ownership.rs"]
mod start_ownership;

struct EmptyPacketIo(Arc<AtomicUsize>);
impl PacketIo for EmptyPacketIo {
    fn mtu(&self) -> usize {
        1500
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn close(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn dropping_unpolled_start_future_closes_backend_and_fences_authority() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let starting = prepared.start(EmptyPacketIo(closed.clone()), TunTcpConfig::default());
    assert_eq!(closed.load(Ordering::SeqCst), 0);
    assert!(!authority.snapshot().stopped);
    drop(starting);
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert!(authority.snapshot().stopped);
}

#[test]
fn startup_drop_still_closes_backend_when_authority_abort_callback_panics() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    lease.register_abort(|| panic!("controlled authority abort callback panic"));
    let closed = Arc::new(AtomicUsize::new(0));
    let starting = prepared.start(EmptyPacketIo(closed.clone()), TunTcpConfig::default());
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(starting)));
    assert!(caught.is_err());
    assert!(authority.snapshot().stopped);
    assert!(lease.is_cancelled());
    assert_eq!(closed.load(Ordering::SeqCst), 1);
}

#[test]
fn missing_runtime_start_closes_backend_once() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let mut starting =
        Box::pin(prepared.start(EmptyPacketIo(closed.clone()), TunTcpConfig::default()));
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(
        starting.as_mut().poll(&mut context),
        std::task::Poll::Ready(Err(_))
    ));
    drop(starting);
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert!(authority.snapshot().stopped);
}

#[tokio::test]
async fn invalid_config_start_closes_backend_once() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let config = TunTcpConfig {
        max_flows: 0,
        ..TunTcpConfig::default()
    };
    assert!(
        prepared
            .start(EmptyPacketIo(closed.clone()), config)
            .await
            .is_err()
    );
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert!(authority.snapshot().stopped);
}

struct PanicMtuPacketIo(Arc<AtomicUsize>);
impl PacketIo for PanicMtuPacketIo {
    fn mtu(&self) -> usize {
        panic!("controlled packet MTU callback panic")
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn close(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn startup_callback_panic_closes_backend_and_fences_authority() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let mut starting =
        Box::pin(prepared.start(PanicMtuPacketIo(closed.clone()), TunTcpConfig::default()));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut context = Context::from_waker(Waker::noop());
        let _ = starting.as_mut().poll(&mut context);
    }));
    assert!(caught.is_err());
    drop(starting);
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert!(authority.snapshot().stopped);
}

#[tokio::test]
async fn ordinary_start_stop_closes_backend_once() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let core = prepared
        .start(EmptyPacketIo(closed.clone()), TunTcpConfig::default())
        .await
        .unwrap();
    assert_eq!(closed.load(Ordering::SeqCst), 0);
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:?}");
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert!(authority.snapshot().stopped);
}

async fn assert_single_close(authority: &crate::NetworkAuthority, closed: Arc<AtomicUsize>) {
    // The device holds the sole other strong reference. Observe its release
    // before consuming the counter, so a second close cannot occur later.
    tokio::time::timeout(Duration::from_secs(30), async {
        while !authority.snapshot().stopped || Arc::strong_count(&closed) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!(
        "TUN owner still active: stopped={}, handles={}, closes={}",
        authority.snapshot().stopped, Arc::strong_count(&closed), closed.load(Ordering::Acquire),
    ));
    let retired = Arc::try_unwrap(closed).expect("backend no longer owns a handle");
    assert_eq!(retired.into_inner(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_pending_start_future_cancels_owner_and_closes_backend_once() {
    let prepared = prepare_direct();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let mut starting =
        Box::pin(prepared.start(EmptyPacketIo(closed.clone()), TunTcpConfig::default()));
    {
        let mut context = Context::from_waker(Waker::noop());
        // On this current-thread runtime the two spawned owners cannot run
        // before the manually polled start reaches its readiness await.
        assert!(starting.as_mut().poll(&mut context).is_pending());
    }
    assert!(!authority.snapshot().stopped);
    assert_eq!(closed.load(Ordering::SeqCst), 0);
    drop(starting);
    assert_single_close(&authority, closed).await;
}

#[cfg(any(windows, unix))]
#[test]
fn tun_rules_without_explicit_dns_reuse_handed_off_profile() -> io::Result<()> {
    use crate::config_driven_dns::state_store::enter_handoff;
    use std::fs;

    let dir = std::env::temp_dir().join(format!("weneed-tun-profile-{}", std::process::id()));
    fs::create_dir(&dir).expect("create isolated TUN profile");
    let rules = dir.join("local.txt");
    fs::write(&rules, "198.51.100.0/24\n").expect("write local rules");
    let input = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0},
            "state": {"enabled": true, "dir": dir, "profileId": "tun-handoff"}},
        "ruleSets": [{"tag": "local", "type": "local", "settings": {
            "path": rules, "format": "textIp", "autoReload": true
        }}],
        "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {
            "address": ["198.18.0.1/16"], "mtu": 1500, "stack": "weneed",
            "route": {"autoRoute": false}, "dns": {"mode": "disabled"},
            "icmp": {"forwarding": false}
        }}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"modes": ["Rule", "Global"], "defaultMode": "Rule", "final": "direct",
            "rules": [{"when": {"ruleSet": ["local"]}, "action": {"type": "route", "outbound": "direct"}}]}
    }).to_string();
    let plan = parse_native_config_json(&input).expect("TUN with implicit DNS");
    assert!(!plan.dns().expect("implicit native DNS plan").is_explicit_config());
    assert!(plan.rule_sets().is_some());
    let mut native_config: serde_json::Value = serde_json::from_str(&input).expect("native fixture");
    native_config["inbound"] = serde_json::json!([{
        "tag": "socks", "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": crate::test_ports::free_v4_tcp_port()},
        "settings": {"versions": ["5"], "udpRelay": false}
    }]);
    let config = parse_native_config_json(&native_config.to_string()).expect("native profile");
    let native = crate::ConfiguredCoreInstanceBuilder::new(
        config, FirstAddress, PlatformNetwork::default(), test_host_policy(),
    ).prepare().expect("prepare native predecessor").start().expect("start native predecessor");
    let mut previous = native.control().state_store().expect("active native store");
    native.control().select_route_mode("Global").expect("persist native selection");
    let mut predecessor = Some(native);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let closed = Arc::new(AtomicUsize::new(0));
    for (generation, expected, next) in [(1, "Global", "Rule"), (2, "Rule", "Global")] {
        let mut prepared = prepare_input(&input);
        if generation == 2 {
            prepared.omit_dns_plan_for_test();
        }
        let modes = prepared.route_mode_arc();
        let mut handoff = enter_handoff(Some(Arc::clone(&previous)));
        if let Some(instance) = predecessor.take() {
            let report = instance.shutdown().expect("stop native predecessor");
            assert!(report.is_clean(), "{report:?}");
        }
        let started = runtime.block_on(async {
            prepared.start(EmptyPacketIo(Arc::clone(&closed)), TunTcpConfig::default()).await
        });
        let core = match started {
            Ok(core) => core,
            Err(error) => {
                drop((handoff, previous, modes));
                fs::remove_dir_all(&dir).expect("remove failed TUN fixture");
                return Err(error);
            }
        };
        let candidate = modes.attached_store().expect("TUN profile attached");
        assert_eq!(candidate.directory(), previous.directory());
        assert!(candidate.begin_selection().is_err());
        handoff.commit().expect("publish TUN state writer");
        assert!(previous.begin_selection().is_err());
        assert_eq!(core.route_mode_snapshot().active_mode.as_deref(), Some(expected));
        assert_eq!(core.select_route_mode(next), Ok((next.to_owned(), true)));
        let report = runtime.block_on(core.stop()).expect("stop in-memory TUN");
        assert!(report.cleanup_clean, "{report:?}");
        assert_eq!(closed.load(Ordering::SeqCst), generation);
        previous = candidate;
    }
    drop(previous);
    fs::remove_dir_all(dir).expect("remove TUN fixture");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn tun_shutdown_joins_dns_ingress_and_releases_udp_listener() {
    let reservation = crate::test_ports::reserve_v4_udp();
    let address = reservation.local_addr().expect("reserved DNS address");
    let input = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "tun-in", "protocol": "tun", "settings": {
                "address": ["198.18.0.1/16"], "mtu": 1500, "stack": "weneed",
                "route": {"autoRoute": false}, "dns": {"mode": "hijackOnly"},
                "icmp": {"forwarding": false}
            }},
            {"tag": "dns-in", "protocol": "dns", "listen": {
                "address": "127.0.0.1", "port": address.port(), "networks": ["udp"]
            }}
        ],
        "dns": {
            "ipStrategy": "ipv4Only", "reverseMapping": true,
            "resolvers": [{"tag": "hosts", "type": "hosts",
                "settings": {"entries": {"start.test": "127.0.0.1"}}}],
            "final": "hosts"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"rules": [], "final": "direct"}
    });
    let prepared = prepare_input(&input.to_string());
    let closed = Arc::new(AtomicUsize::new(0));
    drop(reservation);
    let core = prepared
        .start(EmptyPacketIo(closed.clone()), TunTcpConfig::default())
        .await
        .expect("start TUN with DNS ingress");
    assert!(core.listener_addrs().contains(&address));
    let report = tokio::time::timeout(Duration::from_secs(30), core.stop())
        .await
        .expect("TUN shutdown deadline")
        .expect("join TUN owner");
    assert!(report.dns_ingress_clean && report.cleanup_clean, "{report:#?}");
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    let rebound = std::net::UdpSocket::bind(address).expect("DNS socket released before stop returns");
    drop(rebound);
}

#[tokio::test(flavor = "current_thread")]
async fn tun_dns_configured_owner_start_failure_unpolled_polled_cancel_and_stop() {
    let prepared = prepare_dns();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let starting = prepared.start(EmptyPacketIo(closed.clone()), TunTcpConfig::default());
    drop(starting);
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert!(authority.snapshot().stopped);

    let prepared = prepare_dns();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let invalid = TunTcpConfig {
        max_flows: 0,
        ..Default::default()
    };
    assert!(
        prepared
            .start(EmptyPacketIo(closed.clone()), invalid)
            .await
            .is_err()
    );
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert!(authority.snapshot().stopped);

    let prepared = prepare_dns();
    let authority = prepared.network_authority();
    let closed = Arc::new(AtomicUsize::new(0));
    let mut starting =
        Box::pin(prepared.start(EmptyPacketIo(closed.clone()), TunTcpConfig::default()));
    {
        let mut context = Context::from_waker(Waker::noop());
        assert!(starting.as_mut().poll(&mut context).is_pending());
    }
    drop(starting);
    assert_single_close(&authority, closed).await;

    let closed = Arc::new(AtomicUsize::new(0));
    let core = prepare_dns()
        .start(EmptyPacketIo(closed.clone()), TunTcpConfig::default())
        .await
        .unwrap();
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert!(report.configured_dns_joined);
    assert!(report.configured_dns.is_some());
    assert_eq!(report.dns.unwrap().active_requests, 0);
    assert_eq!(closed.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn live_core_observers_report_dns_and_resources_without_retaining_owners() {
    let closed = Arc::new(AtomicUsize::new(0));
    let core = prepare_dns()
        .start(EmptyPacketIo(closed.clone()), TunTcpConfig::default())
        .await
        .unwrap();
    assert_eq!(core.snapshot(), super::TunCoreSnapshot::default());
    assert_eq!(
        core.native_resources_snapshot(),
        super::TunNativeResources::default()
    );
    assert_eq!(core.raw_io_count(), 0);
    assert_eq!(
        core.dispatcher_snapshot(),
        crate::TcpDispatcherReport::default()
    );
    assert!(core.network_monitor_snapshot().is_none());
    #[cfg(feature = "transport-grpc")]
    assert!(core.grpc_snapshot().is_none());
    let observed = core.configured_dns_owner_snapshot().unwrap();
    assert_eq!(observed.worker_running, Some(true));
    assert!(!observed.worker_joined);
    assert_eq!(observed.queued_commands, 0);
    let retained = core.configured_dns_observer.clone().unwrap();
    let native_counters = Arc::clone(&core.native_counters);
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    let terminal = report.configured_dns_owner.unwrap();
    assert!(terminal.worker_joined && terminal.cancelled && !terminal.worker_panicked);
    assert_eq!(terminal.worker_running, Some(false));
    assert_eq!(terminal.queued_commands, 0);
    assert_eq!(
        report.native_resources,
        super::TunNativeResources::default()
    );
    assert_eq!(native_counters.io.values().0, 0);
    assert!(retained.snapshot().is_none());
    assert_eq!(closed.load(Ordering::SeqCst), 1);
}
