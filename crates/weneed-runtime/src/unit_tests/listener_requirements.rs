// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn unix_streams_do_not_disable_explicit_shadowsocks_udp_sockets() {
    use serde_json::json;
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

    let unix = json!({"unixPath":"/tmp/ss-listener-fixture.sock","unixMode":"0600"});
    let socket = crate::test_ports::reserve_v4_udp();
    let udp = json!({"address":"127.0.0.1","port":socket.local_addr().expect("UDP address").port(),
        "networks":["udp"]});
    let ntp = Arc::new(crate::ntp_sync::NtpClock::new(false));
    let poll = Duration::from_millis(10);
    let bound = Duration::from_secs(30);
    let handshake = crate::SocksHandshakePolicy::new(bound, poll).expect("handshake limits");
    let session = crate::SocksSessionPolicy::new(handshake, bound, poll).expect("session policy");
    let limits = crate::SocksListenerPolicy::new(2, 3, poll, bound, session).expect("listener");
    let policy = CoreHostPolicy::new(1, limits, poll, poll, bound).expect("host");
    for (listen, native_udp) in [
        (json!([unix]), false),
        (json!([udp]), true),
        (json!([udp, unix]), true),
        (json!([unix, udp]), true),
    ] {
        let value = json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"ss","protocol":"shadowsocks","listen":listen,
                "settings":{"method":"aes-128-gcm","password":"fixture","udpRelay":true}}],
            "outbound":[{"tag":"local","protocol":"direct"}],
            "route":{"final":"local"}
        });
        let config =
            parse_native_config_json_for_platform(&value.to_string(), None, TunHostPlatform::Linux)
                .expect("Linux socket collection");
        let handler = &config.inbounds()[0];
        assert_eq!(handler.has_udp_listener(), native_udp, "{listen}");
        let slot = crate::shadowsocks_inbound::PreparedShadowsocksInbound::prepare(
            handler,
            policy,
            config.quic(),
            config.quic_limits(),
            &ntp,
        )
        .expect("prepare protocol only");
        assert_eq!(slot.accepts_native_datagrams(), native_udp, "{listen}");
    }
}

fn bare_listener(udp: bool) -> Result<PreparedCorePlan, CorePrepareError> {
    let reservation = crate::test_ports::reserve_v4_tcp().expect("allocate test address");
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"ss","protocol":"shadowsocks","listen":{
            "address":"127.0.0.1","port":reservation.local_addr().expect("address").port(),
            "networks":[if udp { "udp" } else { "tcp" }]
        },"settings":{"method":"aes-128-gcm","password":"fixture","udpRelay":udp}}],
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    let poll = Duration::from_millis(10);
    let bound = Duration::from_secs(30);
    let handshake = crate::SocksHandshakePolicy::new(bound, poll).expect("handshake limits");
    let session = crate::SocksSessionPolicy::new(handshake, bound, poll).expect("session policy");
    let listener = crate::SocksListenerPolicy::new(1, 2, poll, bound, session).expect("listener");
    ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&config.to_string()).expect("bare Shadowsocks"),
        FirstAddress,
        PlatformNetwork::default(),
        CoreHostPolicy::new(1, listener, poll, poll, bound).expect("host"),
    )
    .prepare()
}

#[test]
fn bare_shadowsocks_requires_the_datagram_dispatcher_only_for_a_udp_socket() {
    drop(bare_listener(false).expect("TCP must stay independent"));
    let result = bare_listener(true);
    if cfg!(feature = "udp-relay") {
        drop(result.expect("UDP enabled"));
    } else {
        let error = result.expect_err("UDP-only plan was accepted without a datagram dispatcher");
        assert_eq!(
            error,
            CorePrepareError::NativeRawSocks(crate::CoreNativeRawSocksPrepareError::Unsupported(
                "Shadowsocks UDP inbound requires udp-relay feature",
            ))
        );
    }
}

#[cfg(feature = "udp-relay")]
#[test]
fn published_and_reload_addresses_include_every_datagram_socket_in_order() {
    use std::net::UdpSocket;

    let sockets = [(); 3].map(|()| crate::test_ports::reserve_v4_udp());
    let [ss_a, ss_b, direct] = sockets
        .each_ref()
        .map(|s| s.local_addr().expect("UDP address"));
    let stream = crate::test_ports::reserve_v4_tcp().expect("reserve stream port");
    let tcp = stream.local_addr().expect("TCP address");
    let listen = |addr: SocketAddr| {
        serde_json::json!({
            "address": "127.0.0.1", "port": addr.port(), "networks":["udp"]
        })
    };
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[
            {"tag":"ss", "protocol":"shadowsocks","listen":[listen(ss_a),listen(ss_b)],
             "settings":{"method":"aes-128-gcm","password":"fixture","udpRelay":true}},
            {"tag":"proxy","protocol":"socks","listen":{"address":"127.0.0.1","port":tcp.port()},
             "settings":{"udpRelay":false}},
            {"tag":"forward","protocol":"direct","listen":listen(direct),
             "settings":{"overrideTargets":["127.0.0.1:5353"]}}
        ],
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    let poll = Duration::from_millis(10);
    let bound = Duration::from_secs(30);
    let handshake = crate::SocksHandshakePolicy::new(bound, poll).expect("handshake policy");
    let session = crate::SocksSessionPolicy::new(handshake, bound, poll).expect("session policy");
    let listener = crate::SocksListenerPolicy::new(2, 3, poll, bound, session).expect("listener");
    let plan = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&config.to_string()).expect("multi-socket config"),
        FirstAddress,
        PlatformNetwork::default(),
        CoreHostPolicy::new(3, listener, poll, poll, bound).expect("host"),
    )
    .prepare()
    .expect("prepare mixed sockets");
    let expected = [tcp, direct, ss_a, ss_b];
    assert_eq!(plan.listener_addrs(), expected);
    let planned = plan.bind_inventory().clone();
    assert_eq!(planned.tcp_stoppable, [tcp]);
    assert_eq!(planned.udp_shared_fd, [direct, ss_a, ss_b]);
    drop((sockets, stream));
    let core = plan.start().expect("start mixed sockets");
    assert_eq!(core.listener_addrs(), expected);
    assert_eq!(core.bind_inventory(), &planned);
    let result = core.shutdown().expect("join all listeners");
    assert!(result.is_clean(), "{result:?}");
    let tasks = result
        .native_raw_socks()
        .expect("listener report")
        .listener_tasks;
    assert!(tasks.clean() && tasks.started >= 3, "{tasks:?}");
    let rebound =
        [direct, ss_a, ss_b].map(|addr| UdpSocket::bind(addr).expect("released UDP socket"));
    drop((
        TcpListener::bind(tcp).expect("released TCP socket"),
        rebound,
    ));
}
