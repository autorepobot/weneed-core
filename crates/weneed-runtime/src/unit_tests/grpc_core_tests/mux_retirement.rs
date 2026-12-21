// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The physical mux stream must retire before its gRPC pool is inspected.
use super::*;
use std::net::UdpSocket;

fn start_datagram_owner<T>(value: &Value, reservation: T) -> CoreInstance {
    let plan = parse_native_config_json(&value.to_string()).expect("datagram transport plan");
    let prepared = ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        PlatformNetwork::default(),
        crate::loopback::core_policy().with_grpc(GrpcCorePolicy::strict()),
    )
    .prepare()
    .expect("prepare datagram core");
    drop(reservation);
    prepared.start().expect("start datagram core")
}

fn exercise(protocol: &str) {
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo target");
    let application = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind application");
    for socket in [&target, &application] {
        socket
            .set_read_timeout(Some(crate::loopback::BOUND))
            .expect("read deadline");
    }
    let server_socket = reservation();
    let server_port = server_socket.local_addr().expect("server address").port();
    let front_socket = crate::test_ports::reserve_v4_udp();
    let front_port = front_socket.local_addr().expect("client address").port();
    let general = json!({"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}});
    let transport = json!({"type":"grpc","settings":{"serviceName":"Datagrams"}});
    let server = start_datagram_owner(
        &json!({
            "general":general,
            "inbound":[{"tag":"receive","protocol":protocol,
                "listen":{"address":"127.0.0.1","port":server_port},
                "settings":{"users":[{"uuid":UUID}]},"transport":transport}],
            "outbound":[{"protocol":"direct","tag":"local"}],"route":{"final":"local"}
        }),
        server_socket,
    );
    let client = start_datagram_owner(
        &json!({
            "general":general,
            "inbound":[{"tag":"app","protocol":"direct",
                "listen":{"address":"127.0.0.1","port":front_port,"networks":["udp"]},
                "settings":{"overrideAddress":"127.0.0.1",
                    "overridePort":target.local_addr().expect("target address").port()}}],
            "outbound":[{"tag":"tunnel","protocol":protocol,
                "server":{"address":"127.0.0.1","port":server_port},
                "settings":{"uuid":UUID,"udpRelay":true,"udpEncoding":"xudp"},
                "transport":transport}],
            "route":{"final":"tunnel"}
        }),
        front_socket,
    );

    application
        .connect((Ipv4Addr::LOCALHOST, front_port))
        .expect("connect UDP frontend");
    assert_eq!(
        application.send(b"xudp").expect("send application bytes"),
        4
    );
    let mut buffer = [0; 32];
    let (read, remote) = target.recv_from(&mut buffer).expect("receive through XUDP");
    assert_eq!(&buffer[..read], b"xudp");
    assert_eq!(
        target.send_to(b"reply", remote).expect("return datagram"),
        5
    );
    let received = application.recv(&mut buffer).expect("application response");
    assert_eq!(&buffer[..received], b"reply");
    let live = client
        .control()
        .native_raw_socks_snapshot()
        .expect("live client");
    assert_eq!(live.grpc.expect("live gRPC stream").active_streams, 1);
    drop((target, application));
    let result = client.shutdown().expect("join client");
    let peer = server.shutdown().expect("join server");
    let owner = result.native_raw_socks().expect("transport owner");
    let grpc = owner.snapshot.grpc.expect("gRPC retirement");
    assert_eq!(grpc.streams_opened, 1, "{grpc:?}");
    assert_eq!(grpc.active_streams, 0, "{grpc:?}");
    assert_eq!(grpc.physical_connections, 0, "{grpc:?}");
    assert_eq!(
        grpc.parent_tasks_started, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    assert!(owner.resource_cleanup_clean, "{owner:?}");
    assert!(result.is_clean(), "{:?}", result.cleanup_failures());
    assert!(peer.is_clean(), "{:?}", peer.cleanup_failures());
}

#[test]
fn vless_xudp_releases_its_grpc_stream_before_parent_shutdown() {
    exercise("vless");
}

#[test]
fn vmess_xudp_releases_its_grpc_stream_before_parent_shutdown() {
    exercise("vmess");
}
