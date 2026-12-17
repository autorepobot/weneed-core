// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

async fn socks(address: SocketAddr, target: SocketAddrV4) -> tokio::net::TcpStream {
    let mut socket = tokio::net::TcpStream::connect(address)
        .await
        .expect("co-hosted SOCKS");
    socket.write_all(&[5, 1, 0]).await.expect("send method");
    let mut method = [0; 2];
    socket
        .read_exact(&mut method)
        .await
        .expect("first co-hosted SOCKS handshake");
    assert_eq!(method, [5, 0]);
    let mut open = vec![5, 1, 0, 1];
    open.extend_from_slice(&target.ip().octets());
    open.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&open).await.expect("CONNECT");
    let mut reply = [0; 10];
    socket
        .read_exact(&mut reply)
        .await
        .expect("SOCKS target reply");
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
}

async fn round_trip(socket: &mut tokio::net::TcpStream, message: &[u8]) {
    socket.write_all(message).await.expect("send SOCKS payload");
    let mut actual = vec![0; message.len()];
    socket.read_exact(&mut actual).await.expect("SOCKS echo");
    assert_eq!(actual, message);
}

async fn cohost() -> (TunCore, MemoryPacketIo, SocketAddr) {
    let reservation = crate::test_ports::reserve_v4_tcp().expect("SOCKS reservation");
    let listener = reservation.local_addr().expect("SOCKS address");
    let mut doc = direct_config();
    doc["inbound"][0]["settings"]["udpEnabled"] = json!(false);
    doc["inbound"][0]["settings"]
        .as_object_mut()
        .expect("TUN settings")
        .remove("udpNat");
    doc["inbound"].as_array_mut().expect("inbounds").push(json!({
            "tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":listener.port()},
            "settings":{"versions":["5"],"udpRelay":false}
        }));
    let config = Arc::new(
        weneed_config_adapter::load_core_config_json(&doc.to_string())
            .expect("shared configuration"),
    );
    let prepared = PreparedTunCore::prepare_shared(
        &config,
        NoDns,
        FirstAddress,
        PlatformNetwork::default(),
        crate::loopback::core_policy().with_config_limits(&config),
        None,
    )
    .expect("shared dispatcher");
    let (core_io, device) = MemoryPacketIo::pair(MTU, 4).expect("packet link");
    drop(reservation);
    let core = prepared
        .start(core_io, TunTcpConfig::default())
        .await
        .expect("start co-host");
    (core, device, listener)
}

async fn wait_entries(core: &TunCore, expected: usize) {
    let deadline = tokio::time::Instant::now() + BOUND;
    while core.live_registry_entries() != Some(expected) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected {expected} registry entries, observed {:?}, TUN {:?}",
            core.live_registry_entries(),
            core.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn socket_outlives_tun() {
    let (core, device, listener) = cohost().await;
    let (physical, peer) = echo_target().await;
    let (owner, mut tun, abort) = client(
        SocketAddrV4::new(Ipv4Addr::new(198, 18, 1, 9), 22001),
        device,
        physical,
    );
    echo(&mut tun, b"tun-before-socks").await;
    assert_eq!(core.live_registry_entries(), Some(1));
    let (other, second) = echo_target().await;
    let mut socket = socks(listener, other).await;
    round_trip(&mut socket, b"socket-through-shared-dispatch").await;
    assert_eq!(core.live_registry_entries(), Some(2));
    echo(&mut tun, b"tun-while-socks").await;
    abort.abort();
    peer.await.expect("TUN target");
    wait_finished(&core, 1).await;
    assert_eq!(core.live_registry_entries(), Some(1));
    round_trip(&mut socket, b"socket-outlives-tun").await;
    socket.shutdown().await.expect("SOCKS upload");
    second.await.expect("SOCKS target");
    let report = core.stop().await.expect("co-host shutdown");
    assert!(report.cleanup_clean, "{report:?}");
    assert_eq!((report.registry_entries, report.raw_io), (0, 0));
    owner.stop().await.expect("close TUN peer");
}

async fn tun_outlives_socket() {
    let (core, device, listener) = cohost().await;
    let (first, socket_target) = echo_target().await;
    let mut socket = socks(listener, first).await;
    round_trip(&mut socket, b"socket-before-tun").await;
    assert_eq!(core.live_registry_entries(), Some(1));
    let (other, tun_target) = echo_target().await;
    let (owner, mut tun, _) = client(
        SocketAddrV4::new(Ipv4Addr::new(198, 18, 1, 10), 22002),
        device,
        other,
    );
    echo(&mut tun, b"tun-while-socket").await;
    assert_eq!(core.live_registry_entries(), Some(2));
    round_trip(&mut socket, b"socket-while-tun").await;
    socket.shutdown().await.expect("close socket upload");
    socket_target.await.expect("socket target exited");
    let mut eof = [0; 1];
    assert_eq!(socket.read(&mut eof).await.expect("clean SOCKS EOF"), 0);
    wait_entries(&core, 1).await;
    echo(&mut tun, b"tun-outlives-socket").await;
    tun.shutdown().await.expect("close TUN upload");
    tun_target.await.expect("TUN target exited");
    wait_finished(&core, 1).await;
    assert_eq!(core.live_registry_entries(), Some(0));
    let report = core.stop().await.expect("stop after both sessions finish");
    assert!(report.cleanup_clean, "{report:?}");
    assert_eq!((report.registry_entries, report.raw_io), (0, 0));
    owner.stop().await.expect("stop TUN peer");
}

#[tokio::test]
async fn tun_and_socket_owners_keep_distinct_sessions_in_one_registry() {
    tokio::time::timeout(BOUND, socket_outlives_tun())
        .await
        .expect("TUN reset while a co-hosted socket is active");
}

#[tokio::test]
async fn tun_started_after_a_socket_keeps_its_registration_when_the_socket_finishes() {
    tokio::time::timeout(BOUND, tun_outlives_socket())
        .await
        .expect("socket close while a co-hosted TUN flow is active");
}
