// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Use real Core instances for both ends and only loopback application traffic.

use super::{
    AllowAllSocketPolicy, Arc, ConfiguredCoreInstanceBuilder, CoreInstance, FirstAddress, HttpPeer,
    PlatformNetwork, PlatformNetworkCoverage, SocketAddr, Value, application, clean_shutdown,
    core_policy, json, parse_native_config_json, reserve_tcp, secure, socks_inbound, start,
};

struct Pair {
    server: CoreInstance,
    client: CoreInstance,
    listener: SocketAddr,
}

#[cfg(feature = "udp-relay")]
#[path = "portal_accounting.rs"]
mod accounting;

fn pair(capacity: usize) -> Pair {
    let reservation = crate::test_ports::reserve_v4_udp();
    let port = reservation.local_addr().expect("portal port").port();
    let (app_port, frontend) = reserve_tcp();
    let listener = frontend.local_addr().expect("SOCKS port");
    let (server, client) = documents(port, app_port, false);
    let server = portal(&server, capacity, reservation);
    let client = start(&client, frontend);
    Pair {
        server,
        client,
        listener,
    }
}

fn documents(port: u16, app_port: u16, datagrams: bool) -> (Value, Value) {
    let test_key = "00112233445566778899aabbccddeeff";
    let mut server = json!({
        "general": {"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"portal","protocol":"nowhere",
            "listen":[{"address":"127.0.0.1","port":port,"networks":["udp"]}],
            "settings":{"carriers":["quic"],"key":test_key,"udpRelay":datagrams,"morph":{"enabled":false}}}],
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    let mut client = json!({
        "general": {"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":3}},
        "inbound":[socks_inbound("app", app_port, None)],
        "outbound":[{"tag":"remote","protocol":"nowhere",
            "server":{"address":"127.0.0.1","port":port},
            "settings":{"carrier":"quic","key":test_key,"udpRelay":datagrams,"morph":{"enabled":false}}}],
        "route":{"final":"remote"}
    });
    secure(&mut server, &mut client, false);
    (server, client)
}

fn portal(document: &Value, capacity: usize, reservation: std::net::UdpSocket) -> CoreInstance {
    let plan = parse_native_config_json(&document.to_string()).expect("QUIC portal");
    let policy = core_policy()
        .with_session_record_capacity(capacity)
        .expect("history capacity");
    let network = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, network, policy)
        .prepare()
        .expect("prepare QUIC listener");
    drop(reservation);
    prepared.start().expect("start QUIC listener")
}

#[test]
fn actual_portal_records_business_once_and_does_not_count_its_parent() {
    let Pair {
        server,
        client,
        listener,
    } = pair(16);
    let control = server.control();
    let peer = HttpPeer::start();
    application(listener, peer.port).expect("application over QUIC");
    let observed = peer
        .worker
        .finish()
        .expect("joined target")
        .expect("HTTP exchange");
    assert_eq!(observed, ["/application"]);
    clean_shutdown(client);
    let report = server.shutdown().expect("joined portal");
    assert!(report.is_clean(), "{report:?}");
    let snapshot = report
        .native_raw_socks()
        .expect("terminal proxy observation")
        .snapshot;
    assert_eq!(snapshot.reports_completed, 1, "{snapshot:?}");
    assert_eq!(snapshot.directions_closed, 1, "{snapshot:?}");
    assert_eq!((snapshot.active, snapshot.registry_entries), (0, 0));
    assert_eq!(control.native_raw_socks_snapshot(), Some(snapshot));
    assert_eq!(control.drain_native_raw_socks_sessions().len(), 1);
}
