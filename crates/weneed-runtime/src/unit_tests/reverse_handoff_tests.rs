// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The candidate fails after native listeners start, while the original
//! reverse transport is carrying traffic in both directions.

use super::{default_platform, socks5_open_tcp};
use crate::loopback::{BOUND, core_policy};
use crate::{
    ConfiguredCoreInstanceBuilder, CoreReloadError, CoreReloadHost, CoreReloadOptions,
    CoreReloadRecovery, PreparedCorePlan,
};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};
use weneed_config_adapter::NativeLifecyclePlan;
use weneed_routing_core::FirstAddress;

fn prepare(
    doc: &Value,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan), crate::CorePrepareError> {
    let plan = weneed_config_adapter::parse_native_config_json(&doc.to_string())
        .expect("reverse configuration");
    let lifecycle = plan.lifecycle();
    let base = core_policy();
    let policy = crate::CoreHostPolicy::new(
        4,
        base.listener(),
        base.connect_poll_interval(),
        base.resolver_cancellation_bound(),
        base.shutdown_timeout(),
    )
    .expect("reverse, proxy and optional SNI router")
    .with_config_limits(&plan);
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, default_platform(), policy)
        .prepare()
        .map(|prepared| (prepared, lifecycle))
}

fn host(doc: &Value) -> CoreReloadHost {
    let (prepared, lifecycle) = prepare(doc).expect("reverse owner");
    // A Unix listener can release its name but cannot pause and resume.
    let original = doc.clone();
    let prepared = prepared.with_recovery_source(move || prepare(&original).ok().map(|(plan, _)| plan));
    CoreReloadHost::new(prepared.start().expect("reverse service"), lifecycle)
}

fn open(port: u16, target: &TcpListener) -> (TcpStream, TcpStream) {
    let destination = target.local_addr().expect("target address").port();
    let mut client = socks5_open_tcp(port, destination).expect("SOCKS to reverse portal");
    client
        .set_read_timeout(Some(BOUND))
        .expect("proxy read bound");
    client
        .set_write_timeout(Some(BOUND))
        .expect("proxy write bound");
    client.write_all(b"open").expect("open logical stream");
    let deadline = Instant::now() + BOUND;
    let mut peer = loop {
        match target.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::park_timeout(Duration::from_millis(5));
            }
            Err(error) => panic!("target did not accept reverse stream: {error}"),
        }
    };
    peer.set_nonblocking(false).expect("blocking target");
    peer.set_read_timeout(Some(BOUND))
        .expect("target read bound");
    peer.set_write_timeout(Some(BOUND))
        .expect("target write bound");
    let mut first = [0; 4];
    peer.read_exact(&mut first).expect("target received open");
    assert_eq!(&first, b"open");
    (client, peer)
}

fn exchange((client, target): &mut (TcpStream, TcpStream), token: u8) {
    client.write_all(&[token; 19]).expect("reverse upload");
    let mut received = [0; 19];
    target
        .read_exact(&mut received)
        .unwrap_or_else(|error| panic!("reverse target read at exchange {token}: {error:?}"));
    assert_eq!(received, [token; 19]);
    target.write_all(&[!token; 19]).expect("reverse reply");
    client
        .read_exact(&mut received)
        .unwrap_or_else(|error| panic!("reverse client read at exchange {token}: {error:?}"));
    assert_eq!(received, [!token; 19]);
}

fn failed_candidate(host: &mut CoreReloadHost, mut doc: Value, expected: CoreReloadRecovery) {
    let busy = crate::test_ports::reserve_v4_tcp().expect("management conflict");
    doc["general"]["api"] = json!({
        "enabled":true,"secret":"reverse-recovery-test","protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":busy.local_addr().expect("occupied address").port()}
    });
    let result = host.reload_controlled(CoreReloadOptions::default(), false, || prepare(&doc));
    let Err(CoreReloadError::Start(error)) = result else {
        panic!("expected late bind failure, got {result:?}")
    };
    assert!(
        matches!(
            error.failure(),
            crate::CoreStartFailure::Api {
                source: crate::api_runtime::ApiStartError::BindFailed(_)
            }
        ),
        "{error:?}"
    );
    assert!(error.report().cleanup_failures().is_empty(), "{error:?}");
    let rollback = error
        .report()
        .native_raw_socks()
        .expect("rolled back native owner")
        .listener_tasks
        .reverse;
    assert_eq!(
        rollback.pools, 0,
        "borrowed pools were closed: {rollback:?}"
    );
    assert!(rollback.clean() && !rollback.deferred, "{rollback:?}");
    let state = host.snapshot();
    assert_eq!(state.config_gen, 1);
    assert_eq!(state.last_recovery, Some(expected), "{state:?}");
}

#[derive(Clone, Copy)]
enum Scenario {
    FailedPortal,
    FailedBridge,
    ScaleUp,
    Adopt { portal: bool, bridge: bool },
}

fn pair(scenario: Scenario) {
    run(scenario, |_, _| {});
}

fn documents(port: u16, client: u16) -> (Value, Value) {
    let uuid = "80808080-8080-4080-8080-808080808080";
    let general = json!({"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0,"reloadDrainSecs":2}});
    let portal = json!({
        "general":general,
        "inbound":[
            {"tag":"v","protocol":"vless","listen":{"address":"127.0.0.1","port":port,"networks":["tcp"]},
                "settings":{"udpRelay":false,"users":[{"uuid":uuid,"name":"test"}]}},
            {"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":client},
                "settings":{"versions":["5"],"udpRelay":false}}
        ],
        "outbound":[{"tag":"rev","protocol":"vlessReverse","settings":{
            "inbound":"v","users":[uuid],"maxWorkers":3,"maxDrainingWorkers":2,"drainTimeoutSecs":1
        }}],
        "route":{"final":"rev"}
    });
    let bridge = json!({
        "general":general,
        "inbound":[{"tag":"bridge","protocol":"vlessReverse","settings":{
            "outbound":"tunnel","minWorkers":1,"maxWorkers":3,"maxDrainingWorkers":2,
            "drainTimeoutSecs":1,"reconnectIntervalSecs":1
        }}],
        "outbound":[
            {"tag":"tunnel","protocol":"vless","server":{"address":"127.0.0.1","port":port},"settings":{"uuid":uuid}},
            {"tag":"local","protocol":"direct"}
        ],
        "route":{"final":"local"}
    });
    (portal, bridge)
}

#[cfg(feature = "tun-tcp")]
#[test]
fn cohosted_tun_bridge_drains_old_streams_and_keeps_the_worker() {
    transfer_to_packet_bridge(StopOrder::Drain);
}

#[cfg(feature = "tun-tcp")]
#[test]
fn cohosted_tun_bridge_immediate_stop_only_ends_retiring_streams() {
    transfer_to_packet_bridge(StopOrder::AfterAdoption);
}

#[cfg(feature = "tun-tcp")]
#[test]
fn cohosted_tun_bridge_can_start_after_the_predecessor_has_exited() {
    transfer_to_packet_bridge(StopOrder::BeforePreparation);
}

#[cfg(feature = "tun-tcp")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum StopOrder {
    BeforePreparation,
    AfterAdoption,
    Drain,
}

#[cfg(feature = "tun-tcp")]
fn transfer_to_packet_bridge(order: StopOrder) {
    use std::sync::Arc;
    use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};
    use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig};

    struct LiteralOnly;
    impl Resolver for LiteralOnly {
        fn lookup(
            &self,
            _: &DomainName,
            _: ResolveQuery,
        ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
            Err(ResolveError::EmptyResponse)
        }
    }

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("local target");
    target.set_nonblocking(true).expect("bounded accept");
    let endpoint = crate::test_ports::reserve_v4_tcp().expect("reverse address");
    let port = endpoint.local_addr().expect("endpoint address").port();
    let ingress = crate::test_ports::reserve_v4_tcp().expect("proxy address");
    let socks = ingress.local_addr().expect("proxy address").port();
    let (portal, mut bridge) = documents(port, socks);
    drop((endpoint, ingress));
    let portal = host(&portal);
    let original = prepare(&bridge)
        .expect("bridge plan")
        .0
        .start()
        .expect("original bridge");
    let mut established = open(socks, &target);
    exchange(&mut established, 1);
    let handle = original
        .control()
        .reverse_handoff_handle()
        .expect("original pools");
    let mut handoff = crate::vless_reverse::enter_reverse_reload_handoff(Some(&handle));
    handoff.configure_candidate(2);
    let control = original.control();
    if order == StopOrder::BeforePreparation {
        assert!(control.has_active_sessions());
        control.skip_shutdown_drain();
        let report = control.shutdown_and_wait().expect("full device handoff");
        let reverse = report
            .native_raw_socks()
            .expect("bridge owner")
            .listener_tasks
            .reverse;
        assert!(reverse.deferred, "{reverse:?}");
        assert!(handle.pools.is_retired());
    }
    bridge["inbound"]
        .as_array_mut()
        .expect("inbounds")
        .push(json!({
            "tag": "tun", "protocol": "tun", "settings": {
                "address":["198.18.0.1/16"], "mtu":1500, "stack":"weneed",
                "route":{"autoRoute":false}, "dns":{"mode":"disabled"}, "icmp":{"forwarding":false}
            }
        }));
    let config = Arc::new(
        weneed_config_adapter::parse_native_config_json(&bridge.to_string())
            .expect("joint packet and bridge plan"),
    );
    let prepared = crate::tun_core::PreparedTunCore::prepare_shared(
        &config,
        LiteralOnly,
        FirstAddress,
        default_platform(),
        core_policy(),
        None,
    )
    .expect("prepare co-hosted bridge");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("packet runtime");
    let (device, _peer) = MemoryPacketIo::pair(1500, 64).expect("packet device");
    let active = runtime
        .block_on(prepared.start(device, TunTcpConfig::default()))
        .expect("start packet and bridge");
    handoff.mark_adopted();
    drop(handoff);
    if order != StopOrder::BeforePreparation {
        assert!(
            control.has_active_sessions(),
            "old reverse stream is absent from drain accounting"
        );
        control.stop_accepting_listeners();
    }
    let mut fresh = open(socks, &target);
    exchange(&mut fresh, 2);
    if order != StopOrder::BeforePreparation {
        exchange(&mut established, 3);
    }

    let retired = if order == StopOrder::Drain {
        control.retire_after_drain(Some(BOUND));
        exchange(&mut established, 4);
        exchange(&mut fresh, 5);
        drop(established);
        original
            .wait()
            .expect("retire the old dispatcher after its streams drain")
    } else {
        let report = original
            .shutdown()
            .expect("stop the old dispatcher immediately");
        let mut byte = [0; 1];
        let count = established.1.read(&mut byte).expect("retiring target EOF");
        assert_eq!(count, 0);
        drop(established);
        report
    };
    exchange(&mut fresh, 6);
    drop(fresh);
    let mut later = open(socks, &target);
    exchange(&mut later, 7);
    drop(later);
    let accepted = portal
        .active_control()
        .expect("portal")
        .native_vless_server_snapshot()
        .expect("VLESS counters")
        .accepted;
    let report = runtime.block_on(active.stop()).expect("stop packet host");
    let final_report = portal
        .shutdown_and_take_control()
        .1
        .expect("stop portal")
        .expect("report");
    let reverse = retired
        .native_raw_socks()
        .expect("retired")
        .listener_tasks
        .reverse;
    assert_eq!(
        accepted, 1,
        "the portal must still be using its original physical tunnel"
    );
    assert_eq!(
        reverse.pools, 0,
        "old host still owns the worker: {reverse:?}"
    );
    assert!(retired.cleanup_failures().is_empty(), "{retired:?}");
    assert!(report.cleanup_clean, "{report:?}");
    assert!(
        final_report.cleanup_failures().is_empty(),
        "{final_report:?}"
    );
}

fn run(scenario: Scenario, configure: impl FnOnce(&mut Value, &mut Value)) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("target");
    target.set_nonblocking(true).expect("bounded target");
    let reverse = crate::test_ports::reserve_v4_tcp().expect("portal address");
    let port = reverse.local_addr().expect("portal address").port();
    let ingress = crate::test_ports::reserve_v4_tcp().expect("proxy address");
    let client = ingress.local_addr().expect("proxy address").port();
    let (mut portal, mut bridge) = documents(port, client);
    if matches!(scenario, Scenario::ScaleUp) {
        bridge["inbound"][0]["settings"]["maxWorkers"] = json!(2);
        bridge["inbound"][0]["settings"]["scaleUpStreams"] = json!(1);
    }
    configure(&mut portal, &mut bridge);
    drop((reverse, ingress));
    let mut left = host(&portal);
    let mut right = host(&bridge);
    let mut original = open(client, &target);
    exchange(&mut original, 1);
    match scenario {
        Scenario::FailedPortal => {
            failed_candidate(&mut left, portal, CoreReloadRecovery::ListenersResumed);
        }
        Scenario::FailedBridge => {
            failed_candidate(&mut right, bridge, CoreReloadRecovery::Unchanged);
        }
        Scenario::Adopt {
            portal: switch_left,
            bridge: switch_right,
        } => {
            if switch_right {
                let right_state = right
                    .reload_controlled(CoreReloadOptions::default(), false, || prepare(&bridge))
                    .expect("transfer unchanged bridge");
                assert_eq!(right_state.config_gen, 2);
                exchange(&mut original, 11);
            }
            if switch_left {
                let left_state = left
                    .reload_controlled(CoreReloadOptions::default(), false, || prepare(&portal))
                    .expect("transfer unchanged portal");
                assert_eq!(left_state.config_gen, 2);
                exchange(&mut original, 12);
            }
        }
        Scenario::ScaleUp => {
            let control = left.active_control().expect("portal generation");
            let snapshot = || {
                control
                    .native_vless_server_snapshot()
                    .expect("VLESS worker counters")
            };
            let deadline = Instant::now() + BOUND;
            while snapshot().accepted < 2 {
                assert!(
                    Instant::now() < deadline,
                    "the busy worker must not consume a dial slot: {:?}",
                    snapshot()
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
            assert_eq!(snapshot().accepted, 2);
        }
    }
    exchange(&mut original, 2);
    let mut added = open(client, &target);
    exchange(&mut added, 3);
    exchange(&mut original, 4);
    drop(original);
    if let Scenario::Adopt { portal, bridge } = scenario {
        if portal {
            expect_retired(&mut left);
            exchange(&mut added, 13);
        }
        if bridge {
            expect_retired(&mut right);
        }
        exchange(&mut added, 5);
    }
    drop(added);
    for host in [left, right] {
        let report = host
            .shutdown_and_take_control()
            .1
            .expect("shutdown")
            .expect("active owner");
        assert!(report.cleanup_failures().is_empty(), "{report:?}");
        let reverse = report
            .native_raw_socks()
            .expect("active native owner")
            .listener_tasks
            .reverse;
        assert_eq!(reverse.pools, 1, "{reverse:?}");
        assert!(
            reverse.started > 0 && reverse.clean() && !reverse.deferred,
            "{reverse:?}"
        );
    }
}

fn expect_retired(owner: &mut CoreReloadHost) {
    let deadline = Instant::now() + BOUND;
    while owner.snapshot().draining_generations > 0 {
        assert!(
            Instant::now() < deadline,
            "old reverse generation still active: {:?}",
            owner.snapshot()
        );
        std::thread::park_timeout(Duration::from_millis(5));
    }
    let state = owner.snapshot();
    assert_eq!(
        (state.retired_generations, state.retired_failed_generations),
        (1, 0),
        "{state:?}"
    );
}

#[test]
fn adopted_connections_keep_working_after_both_original_owners_retire() {
    pair(Scenario::Adopt {
        portal: true,
        bridge: true,
    });
}

#[test]
fn adopted_connections_outlive_the_original_portal() {
    pair(Scenario::Adopt {
        portal: true,
        bridge: false,
    });
}

#[test]
fn adopted_connections_outlive_the_original_bridge() {
    pair(Scenario::Adopt {
        portal: false,
        bridge: true,
    });
}

#[test]
fn failed_bridge_candidate_preserves_the_active_pool_and_its_old_dispatcher() {
    pair(Scenario::FailedBridge);
}

#[test]
fn failed_portal_candidate_preserves_the_active_pool_and_its_streams() {
    pair(Scenario::FailedPortal);
}

#[test]
fn reverse_can_scale_up_while_the_first_connection_is_still_serving() {
    pair(Scenario::ScaleUp);
}

#[cfg(feature = "transport-ws")]
#[test]
fn adopted_websocket_connections_outlive_both_original_owners() {
    transfer_carrier(|portal, bridge| {
        let ws = json!({"type":"ws","settings":{"path":"/reverse"}});
        portal["inbound"][0]["transport"] = ws.clone();
        bridge["outbound"][0]["transport"] = ws;
    });
}

#[cfg(feature = "transport-grpc")]
#[test]
fn adopted_grpc_connections_outlive_both_original_owners() {
    transfer_carrier(|portal, bridge| {
        let grpc = json!({"type":"grpc","settings":{"serviceName":"ReverseChannel"}});
        portal["inbound"][0]["transport"] = grpc.clone();
        bridge["outbound"][0]["transport"] = grpc;
    });
}

#[cfg(unix)]
#[test]
fn adopted_unix_connections_outlive_both_original_owners() {
    let directory =
        weneed_platform_net::listener_socket::create_socket_test_dir().expect("private sockets");
    let path = directory.join("v");
    transfer_carrier(|portal, bridge| {
        portal["inbound"][0]["listen"] = json!({"unixPath":path});
        bridge["outbound"][0]["server"] = json!({"unixPath":path});
    });
    std::fs::remove_dir(directory).expect("Unix portal released");
}

#[test]
fn adopted_tls_connection_selected_by_sni_survives_both_original_owners() {
    transfer_carrier(|portal, bridge| {
        let name = "reverse.vision.test";
        let (_, ca, cert, key) = super::build_local_ca_and_leaf(name);
        let address = portal["inbound"][0]
            .as_object_mut()
            .expect("VLESS")
            .remove("listen")
            .expect("address");
        portal["inbound"][0]["security"] =
            json!({"type":"tls","settings":{"certificates":[{"cert":cert,"key":key}]}});
        portal["inbound"]
            .as_array_mut()
            .expect("listener list")
            .push(json!({
                "tag":"front","protocol":"sniRouter","listen":address,
                "settings":{"rules":[{"sni":[name],"inbound":"v"}]}
            }));
        bridge["general"]["trust"] = json!({"caCerts":[ca]});
        bridge["outbound"][0]["security"] = json!({"type":"tls","settings":{"serverName":name}});
    });
}

fn transfer_carrier(configure: impl FnOnce(&mut Value, &mut Value)) {
    run(
        Scenario::Adopt {
            portal: true,
            bridge: true,
        },
        configure,
    );
}

#[cfg(feature = "transport-grpc")]
#[test]
fn adopted_multi_message_grpc_worker_remains_available_after_reload() {
    transfer_carrier(|portal, bridge| {
        portal["inbound"][0]["transport"] =
            json!({"type":"grpc","settings":{"serviceName":"ReverseChannel"}});
        bridge["outbound"][0]["transport"] =
            json!({"type":"grpc","settings":{"serviceName":"ReverseChannel","multiMode":true}});
    });
}

#[cfg(feature = "transport-legacy-http")]
#[test]
fn adopted_http2_worker_remains_available_after_reload() {
    transfer_carrier(|portal, bridge| {
        portal["inbound"][0]["transport"] = json!({"type":"http","settings":{"path":"/reverse","host":["portal.test"],"httpVersions":["h2"]}});
        bridge["outbound"][0]["transport"] = json!({"type":"http","settings":{"path":"/reverse","host":["portal.test"],"httpVersion":"h2"}});
    });
}

#[cfg(feature = "transport-httpupgrade")]
#[test]
fn adopted_upgrade_worker_remains_available_after_reload() {
    transfer_carrier(|portal, bridge| {
        let transport = json!({"type":"httpupgrade","settings":{"path":"/reverse"}});
        portal["inbound"][0]["transport"] = transport.clone();
        bridge["outbound"][0]["transport"] = transport;
    });
}
