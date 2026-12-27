// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, PlatformNetworkCoverage, PlatformNetworkPurpose,
};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery};
use weneed_protocols::udp_association::UdpFullConeWriterRuntimeExt;
use weneed_vless_session::{AccountRegistry, InboundSession};
use weneed_vmess_wire::SessionMaterial;

#[path = "wireguard_relay_tests.rs"]
mod wireguard_relay_tests;
#[cfg(feature = "transport-legacy-http")]
#[path = "vmess_h2_retirement.rs"]
mod vmess_h2_retirement;
#[cfg(feature = "transport-xhttp")]
#[path = "udp_association_end.rs"]
mod association_end;

const BOUND: Duration = Duration::from_secs(5);
struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("literal UDP must not resolve")
    }
}
fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}
fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = crate::SocksHandshakePolicy::new(BOUND, poll).unwrap();
    let session = crate::SocksSessionPolicy::new(handshake, BOUND, poll).unwrap();
    let listener = crate::SocksListenerPolicy::new(16, 16, poll, BOUND, session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, BOUND).unwrap()
}
fn bundle(
    outbounds: Value,
    rules: Value,
    platform: PlatformNetwork,
) -> crate::tcp_outbound::raw::RawDispatchBundle {
    let final_tag = outbounds
        .as_array()
        .and_then(|list| list.first())
        .and_then(|entry| entry.get("tag"))
        .and_then(Value::as_str)
        .unwrap_or("direct")
        .to_owned();
    let mut value = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10899},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "route": {"final": final_tag}
    });
    value["route"]["rules"] = rules;
    value["outbound"] = outbounds;
    let config = parse_native_config_json(&value.to_string()).unwrap();
    crate::tcp_outbound::raw::prepare_packet_frontend(
        &config,
        NoDns,
        FirstAddress,
        platform,
        policy(),
        None,
        None,
    )
    .unwrap()
}
fn raw_outbound(server: SocketAddr) -> Value {
    json!({
        "tag": "proxy",
        "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": server.port()},
        "settings": {"uuid": "00000000-0000-0000-0000-000000000001", "udpEncoding": "native"},
        "transport": {"type": "tcp"},
        "security": {"type": "none"}
    })
}
fn target() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 7), 12345)
}
async fn open_result(
    bundle: &crate::tcp_outbound::raw::RawDispatchBundle,
    target: SocketAddrV4,
) -> Result<UdpConnection, UdpDispatchError> {
    bundle
        .udp
        .as_ref()
        .unwrap()
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                target.into(),
                Instant::now() + BOUND,
            ),
            &CancellationToken::new(),
        )
        .await?
        .connection
        .ok_or(UdpDispatchError::Unsupported)
}
async fn open(
    bundle: &crate::tcp_outbound::raw::RawDispatchBundle,
    target: SocketAddrV4,
) -> UdpConnection {
    open_result(bundle, target).await.unwrap()
}
fn registry(id: u8) -> AccountRegistry {
    let registry = AccountRegistry::new();
    let mut uuid = [0; 16];
    uuid[15] = id;
    registry
        .add(Account::new(uuid, String::new(), 0, String::new()))
        .unwrap();
    registry
}
fn peer<F: FnOnce(std::net::TcpStream) + Send + 'static>(
    body: F,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(BOUND)).unwrap();
        socket.set_write_timeout(Some(BOUND)).unwrap();
        body(socket);
    });
    (address, thread)
}

#[cfg(any(feature = "transport-anytls", feature = "transport-tuic"))]
#[tokio::test]
async fn tcp_only_outbound_refuses_datagrams_before_network_io() {
    let cases = [
        #[cfg(feature = "transport-anytls")]
        ("anytls", json!({"password":"fixture","udpRelay":false})),
        #[cfg(feature = "transport-tuic")]
        (
            "tuic",
            json!({"uuid":"12345678-aaaa-4000-8000-000000000001","udpRelay":false}),
        ),
    ];
    for (protocol, settings) in cases {
        let network = platform();
        let audit = network.clone();
        let node = json!({
            "tag":"tcp-only","protocol":protocol,
            "server":{"address":"127.0.0.1","port":crate::test_ports::free_v4_tcp_port()},
            "security":{"type":"tls","settings":{"serverName":"relay.example"}},
            "settings":settings
        });
        let prepared = bundle(json!([node]), json!([]), network);
        let before = audit.report().sockets_created();
        let result = open_result(&prepared, target()).await;
        let err = result.err().expect("disabled UDP must be refused");
        let cause = match &err {
            UdpDispatchError::Selected { error, .. } => error.as_ref(),
            other => other,
        };
        assert_eq!(cause, &UdpDispatchError::Unsupported, "{protocol}: {err:?}");
        assert_eq!(audit.report().sockets_created(), before, "{protocol}");
    }
}

#[tokio::test]
async fn udp_protocol_port_ip_routes_and_blackhole_create_zero_sockets() {
    let network = platform();
    let audit = network.clone();
    let bundle = bundle(
        json!([{"tag":"direct","protocol":"direct"}]),
        json!([
            {"when":{"network":["tcp"]},"action":{"type":"route","outbound":"direct"}},
            {"when":{"all":[{"network":["udp"]},{"dstIp":["198.18.0.7/32"]},{"dstPort":[12345]}]},"action":{"type":"reject"}}
        ]),
        network,
    );
    let selected = bundle
        .udp
        .as_ref()
        .unwrap()
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                target().into(),
                Instant::now() + BOUND,
            ),
            &CancellationToken::new(),
        )
        .await;
    assert!(matches!(
        selected,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
    ));
    assert_eq!(audit.report().sockets_created(), 0);
}

#[tokio::test]
async fn direct_datagrams_empty_large_and_source_filter() {
    let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let SocketAddr::V4(address) = server.local_addr().unwrap() else {
        panic!()
    };
    let network = platform();
    let audit = network.clone();
    let bundle = bundle(
        json!([{"tag":"direct","protocol":"direct"}]),
        json!([]),
        network,
    );
    let (mut reader, mut writer) = open(&bundle, address).await.split();
    // macOS/FreeBSD default `net.inet.udp.maxdgram` is 9216 bytes.
    let large_len = if cfg!(any(target_os = "macos", target_os = "freebsd")) {
        9_000
    } else {
        65_507
    };
    for payload in [vec![], b"one datagram".to_vec(), vec![0x3a; large_len]] {
        writer.send(&payload).await.unwrap();
        let mut buffer = vec![0; 65_536];
        let (length, from) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], payload);
        // A connected socket only accepts the selected remote tuple.
        let stranger = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        stranger.send_to(b"wrong-source", from).await.unwrap();
        server.send_to(&payload, from).await.unwrap();
        assert_eq!(
            tokio::time::timeout(BOUND, reader.recv())
                .await
                .unwrap()
                .unwrap(),
            payload
        );
    }
    assert_eq!(audit.report().sockets_created(), 1);
    assert_eq!(audit.report().policy_calls(), 1);
    assert_eq!(audit.report().sockets_bound(), 1);
}

#[tokio::test]
async fn business_udp_requires_its_own_policy_coverage() {
    let network = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp),
    );
    let audit = network.clone();
    let bundle = bundle(
        json!([{"tag":"direct","protocol":"direct"}]),
        json!([]),
        network,
    );
    let result = bundle
        .udp
        .as_ref()
        .unwrap()
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9).into(),
                Instant::now() + BOUND,
            ),
            &CancellationToken::new(),
        )
        .await;
    assert!(
        matches!(result, Err(UdpDispatchError::Selected { index: 0, error }) if *error == UdpDispatchError::Platform(PlatformNetworkError::UnsupportedPurpose { purpose: PlatformNetworkPurpose::FreedomUdp }))
    );
    assert_eq!(audit.report().sockets_created(), 0);
}

#[tokio::test]
async fn raw_authenticated_udp_command_fragmented_frames_and_boundaries() {
    let payloads = vec![
        vec![],
        b"first".to_vec(),
        b"second-datagram".to_vec(),
        vec![0x4d; 65_535],
    ];
    let expected = payloads.clone();
    let (server, peer) = peer(move |mut socket| {
        let session = InboundSession::new()
            .read_request(&mut socket, &registry(1))
            .unwrap();
        assert_eq!(session.request().command(), Command::Udp);
        assert_eq!(session.request().destination().unwrap().port, 12345);
        let mut response = Vec::new();
        session
            .send_response(&mut response, HeaderAddons::default())
            .unwrap();
        for byte in response {
            socket.write_all(&[byte]).unwrap();
        }
        for payload in expected {
            let received = weneed_vless_wire::decode_datagram(&mut socket).unwrap();
            assert_eq!(received, payload);
            let mut wire = Vec::new();
            weneed_vless_wire::encode_datagram(&mut wire, &received).unwrap();
            for chunk in wire.chunks(17) {
                socket.write_all(chunk).unwrap();
            }
        }
    });
    let network = platform();
    let authority = network.network_authority().clone();
    let bundle = bundle(json!([raw_outbound(server)]), json!([]), network);
    let connection = open(&bundle, target()).await;
    let lease = connection.lease().unwrap();
    let (mut reader, mut writer) = connection.split();
    for payload in payloads {
        writer.send(&payload).await.unwrap();
        assert_eq!(
            tokio::time::timeout(BOUND, reader.recv())
                .await
                .unwrap()
                .unwrap(),
            payload
        );
    }
    assert!(matches!(
        writer.send(&vec![0; 65_536]).await,
        Err(UdpDispatchError::Wire)
    ));
    drop(reader);
    drop(writer);
    drop(lease);
    peer.join().unwrap();
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[tokio::test]
async fn raw_wrong_authentication_and_truncated_frames_are_terminal() {
    for wrong_auth in [true, false] {
        let (server, peer) = peer(move |mut socket| {
            let request = InboundSession::new()
                .read_request(&mut socket, &registry(if wrong_auth { 2 } else { 1 }));
            if wrong_auth {
                assert!(request.is_err());
                return;
            }
            request
                .unwrap()
                .send_response(&mut socket, HeaderAddons::default())
                .unwrap();
            socket.write_all(b"\0\x04x").unwrap();
        });
        let bundle = bundle(json!([raw_outbound(server)]), json!([]), platform());
        let (mut reader, _writer) = open(&bundle, target()).await.split();
        assert!(
            tokio::time::timeout(BOUND, reader.recv())
                .await
                .unwrap()
                .is_err()
        );
        drop(reader);
        peer.join().unwrap();
    }
}

#[tokio::test]
async fn raw_partial_receive_survives_future_cancellation() {
    let (gate, wait) = std::sync::mpsc::channel();
    let (ready, received) = tokio::sync::oneshot::channel();
    let (server, peer) = peer(move |mut socket| {
        InboundSession::new()
            .read_request(&mut socket, &registry(1))
            .unwrap()
            .send_response(&mut socket, HeaderAddons::default())
            .unwrap();
        socket.write_all(b"\0\x05ab").unwrap();
        ready.send(()).unwrap();
        wait.recv_timeout(BOUND).unwrap();
        socket.write_all(b"cde").unwrap();
    });
    let bundle = bundle(json!([raw_outbound(server)]), json!([]), platform());
    let (mut reader, _writer) = open(&bundle, target()).await.split();
    received.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), reader.recv())
            .await
            .is_err()
    );
    gate.send(()).unwrap();
    assert_eq!(reader.recv().await.unwrap(), b"abcde");
    drop(reader);
    peer.join().unwrap();
}

#[tokio::test]
async fn authority_stop_wakes_waiting_direct_receive() {
    let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let SocketAddr::V4(address) = server.local_addr().unwrap() else {
        panic!()
    };
    let network = platform();
    let authority = network.network_authority().clone();
    let bundle = bundle(
        json!([{"tag":"direct","protocol":"direct"}]),
        json!([]),
        network,
    );
    let (mut reader, writer) = open(&bundle, address).await.split();
    let task = tokio::spawn(async move { reader.recv().await });
    tokio::task::yield_now().await;
    authority.stop();
    assert!(
        tokio::time::timeout(BOUND, task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    drop(writer);
}

fn assert_peer_closed(socket: &mut std::net::TcpStream) {
    let mut byte = [0];
    match socket.read(&mut byte) {
        Ok(0) => {}
        Ok(n) => panic!("expected peer socket close, got {n} payload byte(s)"),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ) => {}
        Err(err) => panic!("unexpected peer socket close error: {err:?}"),
    }
}

#[tokio::test]
async fn authority_stop_wakes_waiting_raw_receive() {
    let (ready, received) = tokio::sync::oneshot::channel();
    let (server, peer) = peer(move |mut socket| {
        InboundSession::new()
            .read_request(&mut socket, &registry(1))
            .unwrap()
            .send_response(&mut socket, HeaderAddons::default())
            .unwrap();
        ready.send(()).unwrap();
        assert_peer_closed(&mut socket);
    });
    let network = platform();
    let authority = network.network_authority().clone();
    let bundle = bundle(json!([raw_outbound(server)]), json!([]), network);
    let (mut reader, writer) = open(&bundle, target()).await.split();
    received.await.unwrap();
    let task = tokio::spawn(async move { reader.recv().await });
    tokio::task::yield_now().await;
    authority.stop();
    assert!(
        tokio::time::timeout(BOUND, task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    drop(writer);
    peer.join().unwrap();
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[tokio::test]
async fn raw_proxy_failure_and_pre_cancel_create_no_retained_lease() {
    // Keep the port bound without listening so another test cannot accept this dial.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let server = socket.local_addr().unwrap();
    let network = platform();
    let authority = network.network_authority().clone();
    let audit = network.clone();
    let bundle = bundle(json!([raw_outbound(server)]), json!([]), network);
    assert!(
        bundle
            .udp
            .as_ref()
            .unwrap()
            .open_destination(
                weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                    target().into(),
                    Instant::now() + BOUND
                ),
                &CancellationToken::new(),
            )
            .await
            .is_err()
    );
    assert_eq!(authority.snapshot().active_leases, 0);
    let before = audit.report().sockets_created();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert!(matches!(
        bundle
            .udp
            .as_ref()
            .unwrap()
            .open_destination(
                weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                    target().into(),
                    Instant::now() + BOUND
                ),
                &cancellation,
            )
            .await,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    ));
    assert_eq!(audit.report().sockets_created(), before);
}

fn raw_datagram_peer(
    rounds: usize,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Receiver<()>,
    std::thread::JoinHandle<()>,
) {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (address, peer) = peer(move |mut socket| {
        InboundSession::new()
            .read_request(&mut socket, &registry(1))
            .unwrap()
            .send_response(&mut socket, HeaderAddons::default())
            .unwrap();
        ready_tx.send(()).unwrap();
        for _ in 0..rounds {
            let mut length = [0; 2];
            socket.read_exact(&mut length).unwrap();
            let mut payload = vec![0; usize::from(u16::from_be_bytes(length))];
            socket.read_exact(&mut payload).unwrap();
            let mut framed = Vec::new();
            weneed_vless_wire::encode_datagram(&mut framed, &payload).unwrap();
            socket.write_all(&framed).unwrap();
        }
        assert_peer_closed(&mut socket);
    });
    (address, ready_rx, peer)
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered physical RAW A/B cancellation and recovery contract"
)]
async fn source_binding_loss_wakes_active_raw_owner_and_preserves_unrelated_raw() {
    use crate::network_causal::{
        NetworkCancellationCause, NetworkCausalEventKind, NetworkOwnerKind,
    };

    let path_a = crate::NetworkPath::new(
        crate::PathId(7),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
    );
    let path_b = crate::NetworkPath::new(crate::PathId(8), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let snapshot = |sequence, default, paths| crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(crate::PathId(default)),
        paths,
        resolver_view: 1,
    };
    let authority = crate::NetworkAuthority::from_snapshot(snapshot(
        1,
        7,
        vec![path_a.clone(), path_b.clone()],
    ))
    .unwrap();
    let network = platform().with_network_authority(authority.clone());
    let (server_a, ready_a, peer_a) = raw_datagram_peer(1);
    let (server_b, ready_b, peer_b) = raw_datagram_peer(2);
    let bundle_a = bundle(json!([raw_outbound(server_a)]), json!([]), network.clone());
    let bundle_b = bundle(json!([raw_outbound(server_b)]), json!([]), network);

    let connection_a = open(&bundle_a, target()).await;
    let lease_a = connection_a.lease().unwrap();
    let cancelled_lease_id = lease_a.id();
    let (mut reader_a, mut writer_a) = connection_a.split();
    ready_a.await.unwrap();
    writer_a.send(b"raw-a-before").await.unwrap();
    assert_eq!(reader_a.recv().await.unwrap(), b"raw-a-before");
    let waiting_a = tokio::spawn(async move { reader_a.recv().await });
    tokio::task::yield_now().await;
    assert!(!waiting_a.is_finished());

    authority
        .apply_snapshot(snapshot(2, 8, vec![path_a.clone(), path_b.clone()]))
        .unwrap();
    assert!(
        !lease_a.is_cancelled(),
        "default selection alone retains old A"
    );
    let connection_b = open(&bundle_b, target()).await;
    let lease_b = connection_b.lease().unwrap();
    let surviving_lease_id = lease_b.id();
    let (mut reader_b, mut writer_b) = connection_b.split();
    ready_b.await.unwrap();
    writer_b.send(b"raw-b-before").await.unwrap();
    assert_eq!(reader_b.recv().await.unwrap(), b"raw-b-before");

    authority
        .apply_snapshot(snapshot(3, 8, vec![path_b.clone()]))
        .unwrap();
    assert!(lease_a.is_cancelled());
    assert!(!lease_b.is_cancelled());
    assert!(
        tokio::time::timeout(BOUND, waiting_a)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    writer_b.send(b"raw-b-after").await.unwrap();
    assert_eq!(reader_b.recv().await.unwrap(), b"raw-b-after");
    drop((writer_a, lease_a));
    assert_eq!(authority.snapshot().active_leases, 1);

    let causal = authority.network_causal_events(0, 512);
    assert!(causal.complete && !causal.gap);
    let selected: Vec<_> = causal
        .events
        .iter()
        .filter(|event| {
            event.kind == NetworkCausalEventKind::LeaseSelectedForCancellation
                && event.source_sequence == Some(3)
        })
        .collect();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].lease_id, Some(cancelled_lease_id));
    let signal = causal
        .events
        .iter()
        .find(|event| {
            event.kind == NetworkCausalEventKind::CancellationSignalled
                && event.lease_id == Some(cancelled_lease_id)
        })
        .unwrap();
    assert_eq!(signal.cause, Some(NetworkCancellationCause::SourceSnapshot));
    assert_eq!(signal.first_effective, Some(true));
    assert_eq!(signal.related_event, Some(selected[0].event_sequence));
    assert!(causal.events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::OwnerCancellationObserved
            && event.lease_id == Some(cancelled_lease_id)
            && event.owner == Some(NetworkOwnerKind::RawIo)
            && event.related_event == Some(signal.event_sequence)
    }));
    assert!(causal.events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::LeaseDropped
            && event.lease_id == Some(cancelled_lease_id)
    }));
    assert!(!causal.events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::CancellationSignalled
            && event.lease_id == Some(surviving_lease_id)
    }));
    drop((reader_b, writer_b, lease_b));
    assert_eq!(authority.snapshot().active_leases, 0);
    peer_a.join().unwrap();
    peer_b.join().unwrap();
}

fn trojan_udp_connection(
    client: tokio::io::DuplexStream,
    lease: crate::PathLease,
    authentication: crate::trojan_protocol::PasswordHash,
    association: crate::trojan_protocol::Destination,
) -> RuntimeUdpConnection {
    let io = crate::vless_raw_io::OwnedRawIo::new(
        RawIo::with_network_lease(RawIo::TestStream(client), lease),
        Arc::new(crate::vless_raw_state::RawSessionFacts::new()),
        &Arc::new(crate::vless_raw_state::RawCounters::default()),
    )
    .expect("construct a leased Trojan stream");
    RuntimeUdpConnection::NativeTrojan {
        io: Box::new(io),
        authentication,
        association,
        #[cfg(feature = "transport-ws")]
        ws_maintenance: None,
        outbound_tag: "test-trojan".into(),
        log_runtime: crate::LogRuntime::disabled(),
    }
}

#[tokio::test]
async fn trojan_tun_fixed_domain_target_admits_resolved_ip_and_rejects_wrong_port() {
    use crate::trojan_protocol::{
        Address, Command, DecodeStatus, Destination, PasswordHash, UdpDecoder,
        decode_request_header, encode_udp_packet, password_hash_hex,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client, mut server) = tokio::io::duplex(16 * 1024);
    let authority = crate::NetworkAuthority::default();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let association = Destination::new(Address::domain(b"Fixed.Target.Test").unwrap(), 53);
    let authentication =
        PasswordHash::from_wire_bytes_ref(password_hash_hex(b"trojan-tun-fixed-target").as_bytes())
            .unwrap();
    let connection =
        trojan_udp_connection(client, lease.clone(), authentication, association.clone());
    assert_eq!(connection.lease().map(|bound| bound.id()), Some(lease.id()));
    let (mut reader, mut writer) = connection.split();
    let server_task = tokio::spawn(async move {
        let mut buffered = Vec::new();
        let header_len = loop {
            match decode_request_header(&buffered).unwrap() {
                DecodeStatus::Complete { value, consumed } => {
                    assert_eq!(value.command, Command::UdpAssociate);
                    assert_eq!(value.password_hash, authentication);
                    assert_eq!(value.destination, association);
                    break consumed;
                }
                DecodeStatus::NeedMore { .. } => {
                    let mut chunk = [0_u8; 1024];
                    let count = server.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0);
                    buffered.extend_from_slice(&chunk[..count]);
                }
            }
        };
        let mut decoder = UdpDecoder::new();
        let mut packets = decoder.push(&buffered[header_len..]).unwrap();
        while packets.is_empty() {
            let mut chunk = [0_u8; 1024];
            let count = server.read(&mut chunk).await.unwrap();
            assert_ne!(count, 0);
            packets = decoder.push(&chunk[..count]).unwrap();
        }
        assert_eq!(packets[0].destination.address, association.address);
        assert_eq!(packets[0].payload, b"query");
        let resolved = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 53);
        let remote_overseas = Destination::new(Address::Ipv4(Ipv4Addr::new(198, 51, 100, 9)), 53);
        let wrong_domain = Destination::new(Address::domain(b"other.target.test").unwrap(), 53);
        let wrong_port = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 54);
        let mut replies = encode_udp_packet(&resolved, b"answer").unwrap();
        replies.extend(encode_udp_packet(&remote_overseas, b"overseas-answer").unwrap());
        replies.extend(encode_udp_packet(&wrong_domain, b"wrong-domain").unwrap());
        replies.extend(encode_udp_packet(&wrong_port, b"wrong-port").unwrap());
        server.write_all(&replies).await.unwrap();
    });

    writer.send(b"query").await.unwrap();
    assert_eq!(reader.recv().await.unwrap(), b"answer");
    assert_eq!(reader.recv().await.unwrap(), b"overseas-answer");
    for _ in 0..2 {
        assert!(matches!(
            reader.recv().await,
            Err(UdpDispatchError::Trojan(
                crate::trojan_udp::TrojanUdpError::UnexpectedReplyAddress
            ))
        ));
    }
    server_task.await.unwrap();
    drop((reader, writer, lease));
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[tokio::test]
async fn trojan_tun_writer_close_submits_transport_write_shutdown() {
    use crate::trojan_protocol::{
        Address, Command, DecodeStatus, Destination, PasswordHash, decode_request_header,
        decode_udp_packet, password_hash_hex,
    };
    use tokio::io::AsyncReadExt;

    let (client, mut server) = tokio::io::duplex(16 * 1024);
    let authority = crate::NetworkAuthority::default();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let association = Destination::new(Address::Ipv4(Ipv4Addr::LOCALHOST), 53);
    let authentication =
        PasswordHash::from_wire_bytes_ref(password_hash_hex(b"trojan-tun-normal-close").as_bytes())
            .unwrap();
    let connection =
        trojan_udp_connection(client, lease.clone(), authentication, association.clone());
    assert_eq!(connection.lease().map(|bound| bound.id()), Some(lease.id()));
    let (reader, mut writer) = connection.split();
    writer.send(b"query").await.unwrap();
    writer.close().await.unwrap();
    drop(writer);

    let mut bytes = Vec::new();
    server.read_to_end(&mut bytes).await.unwrap();
    let DecodeStatus::Complete {
        value: request,
        consumed,
    } = decode_request_header(&bytes).unwrap()
    else {
        panic!("complete association request")
    };
    assert_eq!(request.command, Command::UdpAssociate);
    assert_eq!(request.destination, association);
    let DecodeStatus::Complete { value: packet, .. } =
        decode_udp_packet(&bytes[consumed..]).unwrap()
    else {
        panic!("complete UDP packet")
    };
    assert_eq!(packet.destination, association);
    assert_eq!(packet.payload, b"query");
    drop((reader, lease));
    assert_eq!(authority.snapshot().active_leases, 0);
}
fn vmess_material() -> SessionMaterial {
    SessionMaterial {
        request_key: [0x11; 16],
        request_iv: [0x22; 16],
        response_header: 0x33,
        timestamp: 1_700_000_000,
        auth_id_random: [0x44; 4],
        connection_nonce: [0x55; 8],
        instruction_padding_length: 5,
        instruction_padding: [0x66; 15],
    }
}

fn vmess_session(material: SessionMaterial) -> ClientSession {
    ClientSession::from_material(
        [0x77; 16],
        VmessWireSecurity::Aes128Gcm,
        VmessCommand::Udp,
        &VmessDestination::new(VmessAddress::Ipv4(Ipv4Addr::LOCALHOST), 12345),
        material,
    )
    .unwrap()
}

fn vmess_response_seal(
    response_key: &[u8; 16],
    response_iv: &[u8; 16],
    key_label: &[u8],
    nonce_label: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

    let key = weneed_vmess_wire::kdf(response_key, &[key_label]);
    let nonce = weneed_vmess_wire::kdf(response_iv, &[nonce_label]);
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key[..16]).unwrap());
    let mut output = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce[..12].try_into().unwrap()),
        Aad::empty(),
        &mut output,
    )
    .unwrap();
    output
}

fn vmess_response_fixture(payloads: &[&[u8]], terminate: bool) -> (ClientResponse, Vec<u8>) {
    let material = vmess_material();
    let (_, _, response) = vmess_session(material).into_parts();
    let response_digest =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &material.request_key);
    let mut response_key = [0; 16];
    response_key.copy_from_slice(&response_digest.as_ref()[..16]);
    let mut response_iv = [0; 16];
    response_iv.copy_from_slice(
        &aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &material.request_iv).as_ref()[..16],
    );
    let mut wire = vmess_response_seal(
        &response_key,
        &response_iv,
        b"AEAD Resp Header Len Key",
        b"AEAD Resp Header Len IV",
        &4u16.to_be_bytes(),
    );
    wire.extend_from_slice(&vmess_response_seal(
        &response_key,
        &response_iv,
        b"AEAD Resp Header Key",
        b"AEAD Resp Header IV",
        &[material.response_header, 0, 0, 0],
    ));
    let body_material = SessionMaterial {
        request_key: response_key,
        request_iv: response_iv,
        ..material
    };
    let (_, mut encoder, _) = vmess_session(body_material).into_parts();
    for payload in payloads {
        wire.extend_from_slice(&encoder.encode_packet(payload).unwrap());
    }
    if terminate {
        wire.extend_from_slice(&encoder.finish().unwrap());
    }
    (response, wire)
}

#[tokio::test]
async fn vmess_dispatch_uses_native_purpose_and_writes_request_header() {
    let (gate, wait) = std::sync::mpsc::channel();
    let (server, peer) = peer(move |mut socket| {
        let mut header = [0; 512];
        assert!(socket.read(&mut header).unwrap() > 0);
        wait.recv_timeout(BOUND).unwrap();
    });
    let network = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VmessRawTcp),
    );
    let outbound = json!({
        "tag": "proxy",
        "protocol": "vmess",
        "server": {"address": "127.0.0.1", "port": server.port()},
        "settings": {"uuid": "00000000-0000-0000-0000-000000000001", "cipher": "aes-128-gcm"},
        "transport": {"type": "tcp"},
        "security": {"type": "none"}
    });
    let bundle = bundle(json!([outbound]), json!([]), network);
    let connection = open(&bundle, target()).await;
    assert!(matches!(
        connection.as_any().downcast_ref::<RuntimeUdpConnection>(),
        Some(RuntimeUdpConnection::NativeVmess { .. })
    ));
    drop(connection);
    gate.send(()).unwrap();
    peer.join().unwrap();
}

// DuplexStream exposes buffered bytes synchronously. Poll exactly once
// before dropping the incomplete operation, without a scheduler race.
fn assert_pending_once(future: impl Future) {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(std::pin::pin!(future).poll(&mut cx).is_pending());
}

#[tokio::test]
async fn vmess_cancelled_packet_never_appends_a_terminal_to_partial_data() {
    let (io, mut peer) = tokio::io::duplex(1);
    let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
    let mut writer = VmessWriter::new(io, encoder);
    assert_pending_once(writer.send(b"not fully submitted"));
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        assert!(matches!(writer.finish().await, Err(UdpDispatchError::Wire)));
        assert!(matches!(writer.send(b"late").await, Err(UdpDispatchError::Wire)));
        drop(writer);
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes)
            .await
            .expect("released carrier");
        bytes
    })
    .await
    .expect("an interrupted frame must not wait for a new write");
    assert_eq!(result.len(), 1, "only the accepted prefix reaches the peer");
}

#[cfg(feature = "transport-ws")]
#[tokio::test]
async fn vmess_cancelled_packet_joins_the_ws_driver_while_the_reader_is_alive() {
    use crate::ws_transport::{WsClientIo, WsOptions, shared_with_maintenance};

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind WS");
    let addr = listener.local_addr().expect("listener address");
    let (socket, peer) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
    let _peer = peer.expect("accept WS");
    let limit = Duration::from_secs(30);
    let lazy = WsClientIo::new(
        RawIo::Plain(socket.expect("dial WS")),
        WsOptions { host: "loopback.test".into(), ..WsOptions::default() },
        Instant::now() + limit,
        CancellationToken::new(),
    );
    let (_reader, owner) = shared_with_maintenance(lazy);
    let carrier = super::vmess_ws::VmessWebSocket::start(owner);
    let (io, mut peer) = tokio::io::duplex(1);
    let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
    let mut writer = VmessWriter::new(io, encoder).with_websocket(Some(Arc::clone(&carrier)));
    assert_pending_once(writer.send(b"partial"));
    tokio::time::timeout(limit, async {
        assert!(!carrier.driver_joined().await);
        assert!(matches!(writer.finish().await, Err(UdpDispatchError::Wire)));
        assert!(carrier.driver_joined().await);
        drop(writer);
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.expect("writer closed");
        assert_eq!(bytes.len(), 1);
    }).await.expect("bounded WS driver shutdown");
}

#[tokio::test]
async fn a_rejected_addressed_datagram_cannot_redirect_an_earlier_reply() {
    use super::connections::{MultiTargetProxyWriter, PacketAddrResolver};
    use crate::vless_raw_io::OwnedRawIo;
    use crate::vless_raw_state::{RawCounters, RawSessionFacts};
    use weneed_protocols::adaptive_udp_nat_pool::ProxyReplyReverseTable;
    use weneed_config_adapter::NativeTunUdpNatPolicy;
    tokio::time::timeout(Duration::from_secs(20), async {
        let first_addr: SocketAddr = "[2001:db8::1]:53".parse().expect("first address");
        let second_addr: SocketAddr = "[2001:db8::2]:53".parse().expect("second address");
        let first_name = DomainName::new("first.invalid".to_owned()).expect("first host");
        let second_name = DomainName::new("second.invalid".to_owned()).expect("second host");
        let first = Destination::new(Network::Udp, Host::Domain(first_name), 53);
        let second = Destination::new(Network::Udp, Host::Domain(second_name.clone()), 53);
        let alias = Destination::new(Network::Udp, Host::Ip(first_addr.ip()), 53);
        let resolver = PacketAddrResolver::new(None, None, CancellationToken::new(), &first, first_addr);
        let nat = resolver.nat();
        assert_eq!(nat.lock().expect("NAT").resolve_reply(first_addr), alias);
        nat.lock().expect("NAT").cache_domain(&second_name, 53, second_addr);
        let (tx, _rx) = tokio::io::duplex(4096);
        let io = OwnedRawIo::new(
            RawIo::TestStream(tx),
            Arc::new(RawSessionFacts::new()),
            &Arc::new(RawCounters::default()),
        ).expect("transport");
        let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
        let mut writer = MultiTargetProxyWriter::NativeVmessPacketAddr {
            writer: Box::new(VmessWriter::new(tokio::io::split(io).1, encoder)),
            resolver,
        };
        let mut outer = ProxyReplyReverseTable::default();
        for target in [&first, &second] {
            writer.send_to(target, b"query").await.expect("accepted datagram");
            outer.record_outbound(target, target, false);
        }
        let result = writer.send_to(&alias, &vec![0; 65_507]).await;
        assert!(matches!(result, Err(UdpDispatchError::DatagramTooLarge { .. })), "expected size refusal: {result:?}");
        let late = nat.lock().expect("NAT").resolve_reply(first_addr);
        let delivered = outer.resolve_reply(&late, NativeTunUdpNatPolicy::EndpointIndependent, false);
        assert_eq!(delivered, Some((first, true)), "rejected packet changed prior reply address to {late:?}");
    }).await.expect("bounded packet routing");
}

#[tokio::test]
async fn vmess_empty_and_oversized_datagrams_produce_no_transport_bytes() {
    let (writer_io, mut peer_io) = tokio::io::duplex(128);
    let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
    let mut writer = VmessWriter::new(writer_io, encoder);
    assert_eq!(writer.send(&[]).await, Err(UdpDispatchError::EmptyDatagramUnsupported));
    let mut byte = [0];
    assert_pending_once(peer_io.read(&mut byte));
    assert_eq!(
        writer
            .send(&vec![0; weneed_vmess_wire::MAX_PACKET_PLAINTEXT + 1])
            .await,
        Err(UdpDispatchError::DatagramTooLarge {
            actual: weneed_vmess_wire::MAX_PACKET_PLAINTEXT + 1,
            maximum: weneed_vmess_wire::MAX_PACKET_PLAINTEXT,
        })
    );
    assert_pending_once(peer_io.read(&mut byte));
    writer.send(b"next").await.expect("valid datagram on the same writer");
    peer_io.read_exact(&mut byte).await.expect("valid frame started");
}

#[tokio::test]
async fn vmess_coalesced_response_queues_all_packets_before_terminal_eof() {
    let (response, wire) = vmess_response_fixture(&[b"a", b"b"], true);
    assert!(wire.len() <= MAX_VMESS_RESPONSE_HEADER);
    let (reader_io, mut peer_io) = tokio::io::duplex(1024);
    peer_io.write_all(&wire).await.unwrap();
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let mut reader = VmessReader::new(reader_io, response, Arc::clone(&facts));
    assert_eq!(reader.recv().await.unwrap(), b"a");
    let validated = facts.snapshot();
    assert!(validated.response_validated_at.is_some());
    assert!((1..wire.len()).contains(&validated.response_header_bytes));
    assert_eq!(reader.packets.len(), 1);
    assert!(reader.end.is_some());
    assert_eq!(reader.recv().await.unwrap(), b"b");
    assert!(matches!(
        reader.recv().await,
        Err(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
    ));
}

#[tokio::test]
async fn vmess_fragmented_response_survives_recv_future_cancellation() {
    let (response, wire) = vmess_response_fixture(&[b"cancel-safe"], false);
    let (reader_io, mut peer_io) = tokio::io::duplex(1024);
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let mut reader = VmessReader::new(reader_io, response, Arc::clone(&facts));
    peer_io.write_all(&wire[..11]).await.unwrap();
    assert_pending_once(reader.recv());
    assert!(facts.snapshot().response_validated_at.is_none());
    peer_io.write_all(&wire[11..45]).await.unwrap();
    assert_pending_once(reader.recv());
    peer_io.write_all(&wire[45..]).await.unwrap();
    assert_eq!(reader.recv().await.unwrap(), b"cancel-safe");
    assert!(facts.snapshot().response_validated_at.is_some());
    drop(peer_io);
    assert!(matches!(
        reader.recv().await,
        Err(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
    ));
}

#[tokio::test]
async fn vmess_finish_resumes_the_same_terminal_frame_after_cancellation() {
    let (writer_io, mut peer_io) = tokio::io::duplex(1);
    let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
    let mut writer = VmessWriter::new(writer_io, encoder);
    assert_pending_once(writer.finish());
    let expected = writer.finish_frame.clone().unwrap();
    assert!(writer.finish_offset > 0 && writer.finish_offset < expected.len());
    let expected_length = expected.len();
    let drain = tokio::spawn(async move {
        let mut received = vec![0; expected_length];
        peer_io.read_exact(&mut received).await.unwrap();
        (received, peer_io)
    });
    writer.finish().await.unwrap();
    let (received, mut peer_io) = drain.await.unwrap();
    assert_eq!(received, expected);
    writer.finish().await.unwrap();
    let mut byte = [0];
    assert_pending_once(peer_io.read(&mut byte));
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn vmess_udp_over_xhttp_finishes_the_request_once_after_its_inner_terminal() {
    let (outbound, mut inbound) = tokio::io::duplex(1);
    let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
    let mut writer = VmessWriter::new(outbound, encoder)
        .with_request_shutdown(Some(weneed_reality_server_flight::CancellationToken::new()));
    assert_pending_once(writer.finish());
    let expected = writer.finish_frame.clone().expect("pending terminal");
    assert!(writer.finish_offset > 0 && writer.finish_offset < expected.len());
    let read = async {
        let mut received = Vec::new();
        inbound.read_to_end(&mut received).await.expect("request EOF");
        received
    };
    let (received, result) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::join!(read, writer.finish())
    })
    .await
    .expect("terminal and outer request end");
    result.expect("end the HTTP request");
    assert_eq!(received, expected);
    writer.finish().await.expect("idempotent request end");
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn vmess_udp_over_xhttp_does_not_confirm_a_cancelled_partial_datagram() {
    let (outbound, mut inbound) = tokio::io::duplex(1);
    let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
    let mut writer = VmessWriter::new(outbound, encoder)
        .with_request_shutdown(Some(weneed_reality_server_flight::CancellationToken::new()));
    assert_pending_once(writer.send(b"packet"));
    let mut byte = [0];
    inbound.read_exact(&mut byte).await.expect("partial packet");
    assert!(matches!(writer.finish().await, Err(UdpDispatchError::Wire)));
    assert_pending_once(inbound.read(&mut byte));
}

#[tokio::test]
async fn vmess_only_tcp_multiplex_falls_back_to_xudp_and_native_udp() {
    for encoding in ["xudp", "native", "packetAddr"] {
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let (server, accept_join) = peer(move |mut socket| {
            let mut buf = [0u8; 256];
            let _ = socket.read(&mut buf);
            let _ = done_rx.recv_timeout(Duration::from_secs(2));
        });
        let cfg_json = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "sk",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10899},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vm",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": server.port()},
                "multiplex": {"enabled": true, "protocol": "smux", "onlyTcp": true},
                "settings": {
                    "uuid": "00000000-0000-0000-0000-000000000001",
                    "cipher": "aes-128-gcm",
                    "udpRelay": true,
                    "udpEncoding": encoding
                }
            }],
            "route": {"final": "vm"}
        });
        let config = weneed_config_adapter::parse_native_config_json(&cfg_json.to_string()).unwrap();
        let mut dispatch = crate::tcp_outbound::raw::prepare_packet_frontend(
            &config,
            NoDns,
            FirstAddress,
            platform(),
            policy(),
            None,
            Some(crate::server_resolution::ServerResolutionBackend::configured(
                Arc::new(std::sync::OnceLock::new()),
            )),
        )
        .unwrap();
        let conn = open_result(&dispatch, target()).await.unwrap();
        match encoding {
            "xudp" => assert!(matches!(conn.as_any().downcast_ref::<RuntimeUdpConnection>(), Some(RuntimeUdpConnection::Mux { .. }))),
            "native" => assert!(matches!(
                conn.as_any().downcast_ref::<RuntimeUdpConnection>(),
                Some(RuntimeUdpConnection::NativeVmess {
                    packet_addr_target: None,
                    ..
                })
            )),
            "packetAddr" => assert!(matches!(
                conn.as_any().downcast_ref::<RuntimeUdpConnection>(),
                Some(RuntimeUdpConnection::NativeVmess {
                    packet_addr_target: Some(_),
                    ..
                })
            )),
            _ => unreachable!(),
        }
        drop(conn);
        let _ = done_tx.send(());
        let mut borrower = dispatch.clone_for_cohosted_inbounds();
        assert!(borrower.take_transports().is_none());
        let owner = dispatch.take_transports().expect("one transport owner");
        assert!(dispatch.take_transports().is_none());
        let closed = owner.shutdown(std::time::Instant::now(), Duration::from_secs(20)).await;
        assert!(closed.tasks_clean());
        accept_join.join().unwrap();
    }
}

#[test]
fn udp_outcome_reporting_degrades_only_udp_health_on_node_fault() {
    let cfg_json = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10914},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "d0", "protocol": "direct"},
            {"tag": "d1", "protocol": "direct"},
            {
                "tag": "fb",
                "group": "fallback",
                "settings": {"members": ["d0", "d1"], "healthCheck": {"maxFailedTimes": 1}}
            }
        ],
        "route": {"final": "fb"}
    });
    let config = weneed_config_adapter::parse_native_config_json(&cfg_json.to_string()).unwrap();
    let reg = Arc::new(crate::OutboundGroupRegistry::from_config(&config));
    let (tcp_routes, _) = crate::TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        NoDns,
        FirstAddress,
        &platform(),
    )
    .unwrap();
    let routes = NativeRoutePlanner::new(
        tcp_routes.with_groups(Some(Arc::clone(&reg))),
        crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(NoDns)),
        NetworkAuthority::default(),
        false,
    );
    let dispatcher = Dispatcher::new(routes, &config, platform(), &BTreeMap::new(), None);

    // Caller cancellation must NOT penalize UDP health.
    dispatcher.record_outbound_udp_outcome(
        0,
        &Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
    );
    let udp_dst = Destination::new(Network::Udp, Host::Ip("8.8.8.8".parse().unwrap()), 53);
    assert_eq!(
        reg.resolve_outbound(2, &udp_dst, &weneed_routing_core::IngressContext::default())
            .unwrap()
            .0,
        0
    );

    // Proxy/wire failure degrades `d0` UDP health while keeping TCP healthy on `d0`.
    dispatcher.record_outbound_udp_outcome(0, &Err(UdpDispatchError::Wire));
    let tcp_dst = Destination::new(Network::Tcp, Host::Ip("8.8.8.8".parse().unwrap()), 443);
    assert_eq!(
        reg.resolve_outbound(2, &tcp_dst, &weneed_routing_core::IngressContext::default())
            .unwrap()
            .0,
        0
    );
    assert_eq!(
        reg.resolve_outbound(2, &udp_dst, &weneed_routing_core::IngressContext::default())
            .unwrap()
            .0,
        1
    );
}

#[path = "udp_outbound_interop_tests.rs"]
mod interop;

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end full-cone NAT filtering and secondary egress return guard test"
)]
async fn full_cone_filtering_and_secondary_egress_return_guard() {
    use std::sync::{Arc as StdArc, Mutex as StdMutex};

    let observed_ports = StdArc::new(StdMutex::new(Vec::<u16>::new()));
    let ports1 = StdArc::clone(&observed_ports);
    let srv1 = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let srv1_addr = srv1.local_addr().unwrap();
    let srv2 = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let srv2_addr = srv2.local_addr().unwrap();
    let stranger = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

    // Common NAT dispatch helper with optional egressFilter on direct outbound.
    let build_disp = |egress_filter: Option<Value>| -> Arc<dyn UdpDispatcher> {
        let mut direct_obj = json!({"tag": "direct", "protocol": "direct"});
        if let Some(ef) = egress_filter {
            direct_obj["settings"] = json!({"egressFilter": ef});
        }
        let cfg_json = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "sk",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10918},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [direct_obj],
            "route": {"final": "direct"}
        });
        let config = weneed_config_adapter::parse_native_config_json(&cfg_json.to_string()).unwrap();
        let dispatch = crate::tcp_outbound::raw::prepare_packet_frontend(
            &config,
            NoDns,
            FirstAddress,
            platform(),
            policy(),
            None,
            Some(crate::server_resolution::ServerResolutionBackend::configured(
                Arc::new(std::sync::OnceLock::new()),
            )),
        )
        .unwrap();
        Arc::clone(dispatch.udp.as_ref().unwrap())
    };

    // 1. EndpointIndependent mapping & filtering shares one local NAT port across srv1 & srv2
    //    and admits packets from `stranger` back through the mapped port.
    let disp_eim = build_disp(None);
    let cancel1 = CancellationToken::new();
    let mut fc_eim = disp_eim
        .open_full_cone_udp(
            Arc::clone(&disp_eim),
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: Destination::new(Network::Udp, Host::Ip(srv1_addr.ip()), srv1_addr.port()),
                raw_target: None,
                mapping: weneed_config_adapter::NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: weneed_config_adapter::NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + BOUND,
                scope: None,
                source: Some("198.18.0.50:40001".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: None,
                dscp: None,
            },
            &cancel1,
        )
        .await
        .unwrap();

    fc_eim.writer.send_to(b"one", srv1_addr).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, client_ep1) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"one");
    ports1.lock().unwrap().push(client_ep1.port());
    srv1.send_to(b"reply-1", client_ep1).await.unwrap();
    let p1 = tokio::time::timeout(BOUND, fc_eim.reader.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p1.source, srv1_addr);
    assert_eq!(p1.payload, b"reply-1");

    fc_eim.writer.send_to(b"two", srv2_addr).await.unwrap();
    let (n2, client_ep2) = tokio::time::timeout(BOUND, srv2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n2], b"two");
    assert_eq!(
        client_ep1.port(),
        client_ep2.port(),
        "EndpointIndependent Full-Cone must preserve the same mapped NAT port across destinations"
    );

    // Uncontacted `stranger` can send into EndpointIndependent NAT port.
    stranger.send_to(b"stranger-eim", client_ep1).await.unwrap();
    let ps = tokio::time::timeout(BOUND, fc_eim.reader.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ps.source, stranger.local_addr().unwrap());
    assert_eq!(ps.payload, b"stranger-eim");
    cancel1.cancel();

    // 2. Secondary egressFilter blocks return datagrams from denied port even under EndpointIndependent!
    let stranger_port = stranger.local_addr().unwrap().port();
    let disp_guarded = build_disp(Some(json!({
        "defaultAction": "allow",
        "rules": [{
            "action": "deny",
            "networks": ["udp"],
            "ports": [stranger_port]
        }]
    })));
    let cancel2 = CancellationToken::new();
    let mut fc_guarded = disp_guarded
        .open_full_cone_udp(
            Arc::clone(&disp_guarded),
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: Destination::new(Network::Udp, Host::Ip(srv1_addr.ip()), srv1_addr.port()),
                raw_target: None,
                mapping: weneed_config_adapter::NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: weneed_config_adapter::NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + BOUND,
                scope: None,
                source: Some("198.18.0.50:40002".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: None,
                dscp: None,
            },
            &cancel2,
        )
        .await
        .unwrap();
    fc_guarded.writer.send_to(b"probe", srv1_addr).await.unwrap();
    let (_, mapped2) = tokio::time::timeout(BOUND, srv1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    // Stranger's packet sent first must be silently dropped by secondary return egressFilter;
    // srv1's reply sent right after must still arrive!
    stranger.send_to(b"blocked-stranger", mapped2).await.unwrap();
    srv1.send_to(b"allowed-srv1", mapped2).await.unwrap();
    let allowed = tokio::time::timeout(BOUND, fc_guarded.reader.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(allowed.source, srv1_addr);
    assert_eq!(allowed.payload, b"allowed-srv1");
    cancel2.cancel();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end direct ICMP echo forwarding and reject delay contract test"
)]
async fn direct_icmp_echo_forwarding_and_reject_delay_contract() {
    let build_disp = |egress_filter: Value| -> Arc<dyn UdpDispatcher> {
        let cfg_json = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "sk",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10919},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "direct",
                "protocol": "direct",
                "settings": {"egressFilter": egress_filter}
            }],
            "route": {"final": "direct"}
        });
        let config = weneed_config_adapter::parse_native_config_json(&cfg_json.to_string()).unwrap();
        let dispatch = crate::tcp_outbound::raw::prepare_packet_frontend(
            &config,
            NoDns,
            FirstAddress,
            platform(),
            policy(),
            None,
            Some(crate::server_resolution::ServerResolutionBackend::configured(
                Arc::new(std::sync::OnceLock::new()),
            )),
        )
        .unwrap();
        Arc::clone(dispatch.udp.as_ref().unwrap())
    };

    // 1. Default deny on UDP, explicit allow on `networks: ["icmp"]` -> ICMP Echo succeeds over 127.0.0.1!
    let disp_icmp_ok = build_disp(json!({
        "defaultAction": "deny",
        "rules": [
            { "action": "allow", "networks": ["icmp"], "ips": ["127.0.0.1"] }
        ]
    }));
    let cancel = CancellationToken::new();
    let reply = disp_icmp_ok
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: Some("198.18.0.2:0".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                identifier: 0x3344,
                sequence: 7,
                payload: b"direct-icmp-ok".to_vec(),
                timeout: Duration::from_secs(3),
                explicit_outbound: Some(0),
                dscp: None,
            },
            &cancel,
        )
        .await;
    match reply {
        Ok(Some(data)) => assert_eq!(data, b"direct-icmp-ok"),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            // Unprivileged sandboxed kernels without SOCK_DGRAM ICMP permission are allowed to skip raw echo check.
        }
        other => panic!("unexpected direct ICMP Echo outcome: {other:?}"),
    }

    // 2. Deny with rejectDelaySecs: 1 stalls for ~1s cleanly and returns None, and cancels immediately when aborted.
    let disp_delay = build_disp(json!({
        "defaultAction": "deny",
        "rejectDelaySecs": 1
    }));
    let started = Instant::now();
    let denied = disp_delay
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: Some("198.18.0.2:0".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                identifier: 1,
                sequence: 1,
                payload: b"blocked".to_vec(),
                timeout: Duration::from_secs(5),
                explicit_outbound: Some(0),
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(denied, None);
    assert!(
        started.elapsed() >= Duration::from_millis(750),
        "rejectDelaySecs: 1 must delay before dropping; elapsed={:?}",
        started.elapsed()
    );

    let early_cancel = CancellationToken::new();
    let cancel_trigger = early_cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_trigger.cancel();
    });
    let cancel_started = Instant::now();
    let _ = disp_delay
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: Some("198.18.0.2:0".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                identifier: 2,
                sequence: 2,
                payload: b"cancel".to_vec(),
                timeout: Duration::from_secs(5),
                explicit_outbound: Some(0),
                dscp: None,
            },
            &early_cancel,
        )
        .await;
    assert!(
        cancel_started.elapsed() < Duration::from_millis(500),
        "rejectDelaySecs sleep must release immediately upon cancellation"
    );
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "concurrent 8-flow full-cone FakeIP collision isolation and cleanup test"
)]
async fn direct_full_cone_isolates_eight_concurrent_collisions_and_reclaims_mappings() {
    use std::collections::{HashMap, HashSet};
    use serde_json::json;

    // Single real CDN UDP echo server on 127.0.0.1 that echoes back its payload
    // AND records which client ephemeral port sent each payload.
    let cdn = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cdn_addr = cdn.local_addr().unwrap();
    let observed_ports = Arc::new(std::sync::Mutex::new(HashMap::<String, u16>::new()));
    let observed_ports_bg = Arc::clone(&observed_ports);
    let server_stop = CancellationToken::new();
    let server_stop_bg = server_stop.clone();
    let cdn_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        loop {
            tokio::select! {
                biased;
                () = server_stop_bg.cancelled() => break,
                res = cdn.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { break };
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    observed_ports_bg.lock().unwrap().insert(text, peer.port());
                    let _ = cdn.send_to(&buf[..n], peer).await;
                }
            }
        }
    });

    // Build native config with FakeIP pool (198.18.10.0/24) + hosts resolver mapping
    // 8 distinct domains d0.cdn.test .. d7.cdn.test to the exact same 127.0.0.1 CDN IP!
    let mut entries = serde_json::Map::new();
    for i in 0..8 {
        entries.insert(format!("d{i}.cdn.test"), json!(["127.0.0.1"]));
    }
    let cfg_json = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {"tag": "hosts-cdn", "type": "hosts", "settings": {"entries": entries}},
                {"tag": "fake-cdn", "type": "fakeIp", "settings": {"ipv4Range": "198.18.10.0/24", "maxEntries": 64, "ttlSecs": 60}}
            ],
            "final": "hosts-cdn"
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {"address": ["10.250.0.1/24"], "dns": {"mode": "disabled"}}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let config = weneed_config_adapter::parse_native_config_json(&cfg_json.to_string()).unwrap();
    let plat = platform();
    let dns_plan = crate::config_driven_dns::prepare_dns_plan_with_remote_and_quic_limits(
        config.dns(),
        config.quic(),
        config.quic_limits(),
    )
    .unwrap();
    let dns_parts = crate::config_driven_dns::spawn_configured_network_with_platform(
        &dns_plan,
        plat.clone(),
    )
    .unwrap();
    let configured_dns = dns_parts.resolver.clone();
    let cell = Arc::new(std::sync::OnceLock::new());
    let _ = cell.set(configured_dns.clone());
    let dispatch = crate::tcp_outbound::raw::prepare_packet_frontend(
        &config,
        NoDns,
        FirstAddress,
        plat.clone(),
        policy(),
        None,
        Some(crate::server_resolution::ServerResolutionBackend::configured(
            cell,
        )),
    )
    .unwrap();
    let disp = Arc::clone(dispatch.udp.as_ref().unwrap());
    let fake_reg = configured_dns
        .fake_ip_registry()
        .expect("configured fakeIp registry");

    // Pre-allocate 8 distinct FakeIPs for d0.cdn.test .. d7.cdn.test in resolver_index = 1 ("fake-cdn").
    let mut fake_targets = Vec::with_capacity(8);
    let now = Instant::now();
    for i in 0..8 {
        let dom = DomainName::new(format!("d{i}.cdn.test")).unwrap();
        let (ips, _) = fake_reg
            .allocate(1, &dom, ResolveQuery::IPV4, 60, now)
            .expect("allocate fake ip");
        fake_targets.push(SocketAddr::new(ips[0], cdn_addr.port()));
    }
    assert_eq!(
        fake_targets.iter().copied().collect::<HashSet<_>>().len(),
        8,
        "all 8 FakeIPs must be distinct"
    );

    // Open ONE DirectFullCone session using a distinct unrelated initial target so all 8 colliding
    // FakeIPs race on their very first send_to concurrently behind Barrier(8)!
    let dummy_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dummy_addr = dummy_srv.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let mut fc = disp
        .open_full_cone_udp(
            Arc::clone(&disp),
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: Destination::new(Network::Udp, Host::Ip(dummy_addr.ip()), dummy_addr.port()),
                raw_target: Some(dummy_addr),
                mapping: weneed_config_adapter::NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: weneed_config_adapter::NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + BOUND,
                scope: None,
                source: Some("10.250.0.2:41000".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();

    let writer_handle = fc
        .writer
        .direct_writer_handle()
        .expect("DirectFullCone writer handle");
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut senders = Vec::with_capacity(8);
    for (i, &fake_dst) in fake_targets.iter().enumerate() {
        let w = Arc::clone(&writer_handle);
        let b = Arc::clone(&barrier);
        senders.push(tokio::spawn(async move {
            b.wait().await;
            let msg = format!("t15-flow-{i}");
            w.send_to(msg.as_bytes(), fake_dst).await.unwrap();
        }));
    }
    for task in senders {
        task.await.unwrap();
    }

    // Collect all 8 replies and verify exact 1-to-1 reverse restoration with zero cross-talk!
    let mut received = HashMap::new();
    for _ in 0..8 {
        let pkt = tokio::time::timeout(BOUND, fc.reader.recv_from())
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8(pkt.payload).unwrap();
        assert!(
            received.insert(text.clone(), pkt.source).is_none(),
            "duplicate reply for {text}"
        );
    }
    for (i, &expected_fake_dst) in fake_targets.iter().enumerate() {
        let key = format!("t15-flow-{i}");
        assert_eq!(
            received.get(&key).copied(),
            Some(expected_fake_dst),
            "concurrent collision flow {i} must restore its exact FakeIP {expected_fake_dst}"
        );
    }

    // All 8 flows collided on the exact same real CDN IP:port -> must have 8 distinct mapped source ports!
    let ports: HashSet<u16> = observed_ports.lock().unwrap().values().copied().collect();
    assert_eq!(
        ports.len(),
        8,
        "8 concurrent colliding flows on identical real IP:port must isolate onto 8 distinct sockets"
    );

    // Close and verify complete cleanup (cancel + socket release).
    fc.writer.close().await.unwrap();
    cancel.cancel();
    server_stop.cancel();
    let _ = cdn_task.await;
    drop(dns_parts.owner);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Trojan and Shadowsocks fixed-target UDP reply guard contract matrix"
)]
fn route_a_trojan_and_shadowsocks_fixed_target_reply_guards_contract() {
    use crate::shadowsocks_outbound::ShadowsocksUdpReplyGuard;
    use crate::shadowsocks_stream::DecodedWireTarget;
    use crate::trojan_protocol::{Address as TAddr, Destination as TDest, Packet as TPkt};
    use crate::trojan_udp::FixedTargetReplyOwner;

    // 1. Trojan Domain target admits Domain (case-insensitive) and legacy remote IP on same port,
    //    rejects wrong port.
    let dom_owner = FixedTargetReplyOwner::new(TDest::new(
        TAddr::domain(b"api.overseas.test").unwrap(),
        443,
    ));
    assert!(dom_owner
        .admit(&TPkt {
            destination: TDest::new(TAddr::domain(b"API.OVERSEAS.TEST").unwrap(), 443),
            payload: vec![1],
        })
        .is_ok());
    assert!(dom_owner
        .admit(&TPkt {
            destination: TDest::new(TAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            payload: vec![2],
        })
        .is_ok());
    assert!(dom_owner
        .admit(&TPkt {
            destination: TDest::new(TAddr::Ipv4(Ipv4Addr::new(93, 184, 216, 34)), 8443),
            payload: vec![3],
        })
        .is_err());

    // 2. Trojan IP target strictly requires exact IP + port (rejects wrong IP, wrong port, or domain).
    let ip_owner = FixedTargetReplyOwner::new(TDest::new(
        TAddr::Ipv4(Ipv4Addr::new(203, 0, 113, 10)),
        3478,
    ));
    assert!(ip_owner
        .admit(&TPkt {
            destination: TDest::new(TAddr::Ipv4(Ipv4Addr::new(203, 0, 113, 10)), 3478),
            payload: vec![1],
        })
        .is_ok());
    assert!(ip_owner
        .admit(&TPkt {
            destination: TDest::new(TAddr::Ipv4(Ipv4Addr::new(203, 0, 113, 11)), 3478),
            payload: vec![2],
        })
        .is_err());
    assert!(ip_owner
        .admit(&TPkt {
            destination: TDest::new(TAddr::Ipv4(Ipv4Addr::new(203, 0, 113, 10)), 3479),
            payload: vec![3],
        })
        .is_err());
    assert!(ip_owner
        .admit(&TPkt {
            destination: TDest::new(TAddr::domain(b"api.overseas.test").unwrap(), 3478),
            payload: vec![4],
        })
        .is_err());

    // 3. Shadowsocks Domain target admits same-port IP & domain, rejects wrong port;
    //    Shadowsocks IP target strictly requires exact IP + port.
    let ss_dom = ShadowsocksUdpReplyGuard::new(Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new("api.overseas.test").unwrap()),
        443,
    ));
    assert!(ss_dom
        .admit(&DecodedWireTarget {
            destination: Destination::new(
                Network::Udp,
                Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                443,
            ),
            is_domain_atyp: false,
        })
        .is_ok());
    assert!(ss_dom
        .admit(&DecodedWireTarget {
            destination: Destination::new(
                Network::Udp,
                Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                8443,
            ),
            is_domain_atyp: false,
        })
        .is_err());

    let ss_ip = ShadowsocksUdpReplyGuard::new(Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        3478,
    ));
    assert!(ss_ip
        .admit(&DecodedWireTarget {
            destination: Destination::new(
                Network::Udp,
                Host::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                3478,
            ),
            is_domain_atyp: false,
        })
        .is_ok());
    assert!(ss_ip
        .admit(&DecodedWireTarget {
            destination: Destination::new(
                Network::Udp,
                Host::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11))),
                3478,
            ),
            is_domain_atyp: false,
        })
        .is_err());
    assert!(ss_ip
        .admit(&DecodedWireTarget {
            destination: Destination::new(
                Network::Udp,
                Host::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                3479,
            ),
            is_domain_atyp: false,
        })
        .is_err());
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "ICMP route network matching and reject reply synthesis integration test"
)]
async fn icmp_route_network_does_not_match_udp_and_reject_reply_synthesizes_echo_reply() {
    let cfg_json = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "sk",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10921},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"network": ["udp"]},
                    "action": {"type": "reject", "method": "drop"}
                },
                {
                    "when": {"all": [{"network": ["icmp"]}, {"dstIp": ["198.51.100.7/32", "2001:db8::7/128"]}]},
                    "action": {"type": "reject", "method": "reply"}
                },
                {
                    "when": {"all": [{"network": ["icmp"]}, {"dstIp": ["198.51.100.8/32"]}]},
                    "action": {"type": "reject", "method": "drop"}
                },
                {
                    "when": {"all": [{"network": ["icmp"]}, {"dstIp": ["198.51.100.9/32"]}]},
                    "action": {"type": "route", "outbound": "direct"}
                }
            ],
            "final": "direct"
        }
    });
    let config = weneed_config_adapter::parse_native_config_json(&cfg_json.to_string()).unwrap();
    let dispatch = crate::tcp_outbound::raw::prepare_packet_frontend(
        &config,
        NoDns,
        FirstAddress,
        platform(),
        policy(),
        None,
        Some(crate::server_resolution::ServerResolutionBackend::configured(
            Arc::new(std::sync::OnceLock::new()),
        )),
    )
    .unwrap();
    let udp = Arc::clone(dispatch.udp.as_ref().unwrap());
    let cancel = CancellationToken::new();

    // 1. IPv4 ICMP Echo hitting `reject(method: "reply")` synthesizes an Echo Reply payload
    // without touching the OS network and without mis-matching the earlier `network: ["udp"]` rule.
    let v4_reply = udp
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: Some("198.18.0.2:0".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "198.51.100.7".parse().unwrap(),
                identifier: 0x1234,
                sequence: 9,
                payload: b"icmp-v4-reply".to_vec(),
                timeout: Duration::from_secs(2),
                explicit_outbound: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(v4_reply, Some(b"icmp-v4-reply".to_vec()));

    // 2. IPv6 ICMPv6 Echo hitting `reject(method: "reply")` synthesizes an Echo Reply payload.
    let v6_reply = udp
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: Some("[fd00::2]:0".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "2001:db8::7".parse().unwrap(),
                identifier: 0xabcd,
                sequence: 3,
                payload: b"icmp-v6-reply".to_vec(),
                timeout: Duration::from_secs(2),
                explicit_outbound: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(v6_reply, Some(b"icmp-v6-reply".to_vec()));

    // 3. ICMP Echo hitting `reject(method: "drop")` silently drops.
    let dropped = udp
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: Some("198.18.0.2:0".parse().unwrap()),
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "198.51.100.8".parse().unwrap(),
                identifier: 1,
                sequence: 1,
                payload: b"drop".to_vec(),
                timeout: Duration::from_secs(2),
                explicit_outbound: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(dropped, None);

    // 4. WireGuard inbound ICMP router (`WgIcmpRouter::route_icmp`) also tags `RouteNetwork::Icmp`,
    // matching `network: ["icmp"]` without hitting `network: ["udp"]`, and surfaces `Reply`.
    let wg_id = Arc::new(weneed_routing_core::InboundIdentity::new(
        "wg-in",
        weneed_routing_core::InboundProtocol::Wireguard,
    ));
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(matches!(
        dispatch
            .icmp_router
            .route_icmp(crate::wireguard::WgIcmpRouteRequest {
                inbound: &wg_id,
                source: Some("10.0.0.2:0".parse().expect("synthetic ICMP source")),
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "198.51.100.7".parse().expect("test ICMP destination"),
                dscp: None,
                deadline,
                cancel: &cancel,
            })
            .await,
        crate::wireguard::WgIcmpRouteTarget::Reply
    ));
    assert!(matches!(
        dispatch
            .icmp_router
            .route_icmp(crate::wireguard::WgIcmpRouteRequest {
                inbound: &wg_id,
                source: Some("10.0.0.2:0".parse().expect("synthetic ICMP source")),
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "198.51.100.8".parse().expect("test ICMP destination"),
                dscp: None,
                deadline,
                cancel: &cancel,
            })
            .await,
        crate::wireguard::WgIcmpRouteTarget::Blocked
    ));
    assert!(matches!(
        dispatch
            .icmp_router
            .route_icmp(crate::wireguard::WgIcmpRouteRequest {
                inbound: &wg_id,
                source: Some("10.0.0.2:0".parse().expect("synthetic ICMP source")),
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "198.51.100.9".parse().expect("test ICMP destination"),
                dscp: None,
                deadline,
                cancel: &cancel,
            })
            .await,
        crate::wireguard::WgIcmpRouteTarget::Direct { .. }
    ));
}

async fn observe_tcp_rejection(
    bundle: &crate::tcp_outbound::raw::RawDispatchBundle,
    ip: &str,
    cancel_on_delay: bool,
) -> (Result<bool, TcpDispatchError>, Vec<Duration>) {
    use crate::native_socks_transport::{NativeDispatch, TcpDispatchRequest};
    use crate::tcp_outbound::raw::REJECT_DELAYS;

    let pending = crate::PendingSocksConnect::new(
        crate::SocksConnectHost::Ip(ip.parse().expect("test address")),
        80,
        Vec::new(),
    );
    let cancel = CancellationToken::new();
    let (observer, mut events) = tokio::sync::mpsc::unbounded_channel();
    let open = async {
        REJECT_DELAYS
            .scope(
                observer,
                bundle.dispatcher.dispatch_tcp(TcpDispatchRequest {
                    pending: &pending,
                    session_id: None,
                    deadline: Instant::now() + Duration::from_secs(20),
                    cancel: &cancel,
                    scope: None,
                    source: None,
                    sniff_source: None,
                    report_route_drop: false,
                }),
            )
            .await
            .map(|result| matches!(result, NativeDispatch::Blocked))
    };
    let watch = async {
        let mut seen = Vec::new();
        while let Some(delay) = events.recv().await {
            seen.push(delay);
            if cancel_on_delay {
                cancel.cancel();
            }
        }
        seen
    };
    tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(open, watch) })
        .await
        .expect("TCP dispatch and its delay observer must complete")
}

#[tokio::test]
async fn direct_tcp_egress_filter_reject_delay_timing_and_cancellation() {
    use crate::{PendingSocksConnect, SocksConnectHost};

    let cfg_json = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "sk",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10945},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "direct",
            "protocol": "direct",
            "settings": {
                "egressFilter": {
                    "defaultAction": "allow",
                    "nat64Prefixes": ["64:ff9b:1::/48"],
                    "rules": [
                        {
                            "action": "deny",
                            "ips": ["203.0.113.55/32"],
                            "networks": ["tcp"],
                            "rejectDelaySecs": 1
                        },
                        {
                            "action": "deny",
                            "ips": ["203.0.113.56/32"],
                            "networks": ["tcp"],
                            "rejectDelaySecs": 5
                        }
                    ]
                }
            }
        }],
        "route": {
            "rules": [{
                "when": {"dstIp": ["198.51.100.77/32"]},
                "action": {"type": "reject"}
            }],
            "final": "direct"
        }
    });
    let config = weneed_config_adapter::parse_native_config_json(&cfg_json.to_string()).unwrap();
    let dispatch = crate::tcp_outbound::raw::prepare_packet_frontend(
        &config,
        NoDns,
        FirstAddress,
        platform(),
        policy(),
        None,
        Some(crate::server_resolution::ServerResolutionBackend::configured(
            Arc::new(std::sync::OnceLock::new()),
        )),
    )
    .unwrap();
    let started = Instant::now();
    let (delayed, delays) = observe_tcp_rejection(&dispatch, "203.0.113.55", false).await;
    assert_eq!(delayed, Ok(true));
    assert_eq!(delays, [Duration::from_secs(1)]);
    assert!(started.elapsed() >= Duration::from_millis(850));

    // Cancellation follows the actual scheduling of the five-second rejection.
    let (cancelled, delays) = observe_tcp_rejection(&dispatch, "203.0.113.56", true).await;
    assert_eq!(delays, [Duration::from_secs(5)]);
    assert_eq!(cancelled, Err(TcpDispatchError::Cancelled));

    // A routing rejection schedules no egress penalty. Invalid NAT64 fails before that step.
    let (blocked, delays) = observe_tcp_rejection(&dispatch, "198.51.100.77", false).await;
    assert_eq!(blocked, Ok(true));
    assert_eq!(delays, [Duration::ZERO]);
    let (invalid, delays) = observe_tcp_rejection(&dispatch, "64:ff9b:1::100:0:0:1", false).await;
    assert_eq!(invalid, Err(TcpDispatchError::EgressNat64Format));
    assert_eq!(delays, Vec::<Duration>::new());

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let pending = PendingSocksConnect::new(
        SocksConnectHost::Ip("203.0.113.56".parse().expect("denied test address")),
        80,
        Vec::new(),
    );
    let result = dispatch
        .dispatcher
        .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancelled,
            scope: None,
            source: None,
            sniff_source: None,
            report_route_drop: false,
        })
        .await;
    assert!(matches!(result, Err(TcpDispatchError::Cancelled)));
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "G-23 tests TUN UDP allow/reject access logs (legacy + full-cone + bucket reject) and matchedAsn across text & json"
)]
async fn tun_udp_access_log_allow_reject_and_matched_asn() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use weneed_config_adapter::{NativeTunUdpNatPolicy, load_core_config_json_at};
    use weneed_routing_core::{InboundIdentity, InboundProtocol};

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_root = std::env::temp_dir().join(format!("weneed-g23-udp-{uniq}"));
    std::fs::create_dir_all(&temp_root).unwrap();
    let mmdb_path = temp_root.join("asn.mmdb");
    std::fs::write(
        &mmdb_path,
        crate::mmdb_fixture::ipv4_asn(std::net::Ipv4Addr::new(203, 0, 113, 10), 13335, "Cloudflare, Inc."),
    )
    .unwrap();
    let text_log = temp_root.join("access.log");
    let json_log = temp_root.join("access.jsonl");

    let cfg_json = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "log": {
                "runtime": {"level": "off"},
                "access": {
                    "enabled": true,
                    "ipMask": "none",
                    "outputs": [
                        {"type": "file", "path": "./access.log", "format": "text", "timestamp": false},
                        {"type": "file", "path": "./access.jsonl", "format": "json", "timestamp": false}
                    ]
                }
            }
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["198.18.0.1/30"],
                "dns": {"mode": "disabled"}
            }
        }],
        "outbound": [{
            "tag": "direct",
            "protocol": "direct",
            "settings": {
                "egressFilter": {
                    "defaultAction": "allow",
                    "rules": [{
                        "action": "deny",
                        "ips": ["203.0.113.10/32"],
                        "networks": ["tcp"]
                    }]
                }
            }
        }],
        "ruleSets": [{
            "tag": "asn-cf",
            "type": "local",
            "settings": {
                "path": "./asn.mmdb",
                "format": "mmdb",
                "select": "AS13335"
            }
        }],
        "route": {
            "rules": [
                {
                    "when": {"dstIp": ["198.51.100.99/32"]},
                    "action": {"type": "reject"},
                    "auditTag": "udp-reject-audit"
                },
                {
                    "when": {"all": [{"network": ["tcp"]}, {"ruleSet": ["asn-cf"]}]},
                    "action": {"type": "route", "outbound": "direct"},
                    "auditTag": "tcp-asn-cf-audit"
                },
                {
                    "when": {"ruleSet": ["asn-cf"]},
                    "action": {"type": "route", "outbound": "direct"},
                    "auditTag": "asn-cf-audit"
                }
            ],
            "final": "direct"
        }
    });
    let config = load_core_config_json_at(&cfg_json.to_string(), &temp_root).unwrap();
    let dispatch = crate::tcp_outbound::raw::prepare_packet_frontend(
        &config,
        NoDns,
        FirstAddress,
        platform(),
        policy(),
        None,
        Some(crate::server_resolution::ServerResolutionBackend::configured(
            Arc::new(std::sync::OnceLock::new()),
        )),
    )
    .unwrap();
    dispatch.log_runtime.activate().unwrap();
    let udp = dispatch.udp.clone().expect("TUN UDP dispatcher enabled");
    let tun_id = Arc::new(InboundIdentity::new("tun-in", InboundProtocol::Tun));
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(5);

    // 1. Legacy TUN UDP allow with ASN match.
    let asn_target: SocketAddr = "203.0.113.10:5353".parse().unwrap();
    let asn_dest = Destination::new(Network::Udp, Host::Ip(asn_target.ip()), asn_target.port());
    let opened = udp
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                origin: weneed_protocols::udp_hooks::UdpDestinationOrigin::Packet(asn_target),
                principal: weneed_routing_core::InboundPrincipal::default(),
                logical: asn_dest.clone(),
                deadline,
                scope: None,
                source: Some("198.18.0.2:40001".parse().unwrap()),
                inbound: Some(Arc::clone(&tun_id)),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    drop(opened);

    // 2. Adaptive full-cone TUN UDP allow with ASN match (first bucket resolve must not double-log).
    let bucket = udp
        .resolve_udp_route_bucket(
            weneed_protocols::udp_hooks::UdpRouteBucketRequest {
                logical: asn_dest.clone(),
                base_mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                base_filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline,
                scope: None,
                source: Some(
                    "198.18.0.2:40002"
                        .parse()
                        .expect("valid test source address"),
                ),
                inbound: Some(Arc::clone(&tun_id)),
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert!(bucket.is_some());
    let fc = udp
        .open_full_cone_udp(
            Arc::clone(&udp),
            weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                logical: asn_dest.clone(),
                raw_target: None,
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline,
                scope: None,
                source: Some("198.18.0.2:40002".parse().unwrap()),
                inbound: Some(Arc::clone(&tun_id)),
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    drop(fc);

    // 3. Adaptive TUN UDP reject exit (resolve_udp_route_bucket rejects immediately).
    let blocked_target: SocketAddr = "198.51.100.99:9999".parse().unwrap();
    let blocked_dest =
        Destination::new(Network::Udp, Host::Ip(blocked_target.ip()), blocked_target.port());
    let rej_bucket = udp
        .resolve_udp_route_bucket(
            weneed_protocols::udp_hooks::UdpRouteBucketRequest {
                logical: blocked_dest.clone(),
                base_mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                base_filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline,
                scope: None,
                source: Some(
                    "198.18.0.2:40003"
                        .parse()
                        .expect("valid test source address"),
                ),
                inbound: Some(Arc::clone(&tun_id)),
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await;
    assert!(matches!(
        rej_bucket,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
    ));

    // 4. Legacy TUN UDP reject exit.
    let rej_legacy = udp
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                origin: weneed_protocols::udp_hooks::UdpDestinationOrigin::Packet(blocked_target),
                principal: weneed_routing_core::InboundPrincipal::default(),
                logical: blocked_dest,
                deadline,
                scope: None,
                source: Some("198.18.0.2:40004".parse().unwrap()),
                inbound: Some(Arc::clone(&tun_id)),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await;
    assert!(matches!(
        rej_legacy,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
    ));

    // 5. TCP route allow via `tcp_dispatcher.rs` with ASN match (routed to blackhole so zero network I/O).
    let tcp_pending = crate::PendingSocksConnect::new(
        crate::SocksConnectHost::Ip(asn_target.ip()),
        443,
        Vec::new(),
    );
    let tcp_res = dispatch
        .dispatcher
        .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &tcp_pending,
            session_id: None,
            deadline,
            cancel: &cancel,
            scope: None,
            source: None,
            sniff_source: None,
            report_route_drop: false,
        })
        .await
        .unwrap();
    assert!(matches!(tcp_res, crate::native_socks_transport::NativeDispatch::Blocked));

    drop(udp);
    drop(dispatch);

    let text_lines: Vec<String> = std::fs::read_to_string(&text_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let json_lines: Vec<serde_json::Value> = std::fs::read_to_string(&json_log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON line"))
        .collect();
    // Exactly 5 records (4 UDP + 1 TCP; no double-logging from resolve_udp_route_bucket on allow):
    assert_eq!(json_lines.len(), 5, "json lines: {json_lines:?}");
    assert_eq!(text_lines.len(), 5, "text lines: {text_lines:?}");

    // Records 0 and 1: allow (legacy + full-cone), both carry ASN and auditTag.
    for idx in [0usize, 1] {
        assert_eq!(json_lines[idx]["network"], "udp");
        assert_eq!(json_lines[idx]["inbound"], "tun-in");
        assert_eq!(json_lines[idx]["outbound"], "direct");
        assert_eq!(json_lines[idx]["action"], "route");
        assert_eq!(json_lines[idx]["result"], "accepted");
        assert_eq!(json_lines[idx]["auditTags"], json!(["asn-cf-audit"]));
        let asn_str = json_lines[idx]["matchedAsn"].as_str().unwrap_or("");
        assert!(
            asn_str.contains("AS13335") && asn_str.contains("Cloudflare"),
            "unexpected matchedAsn in record {idx}: {asn_str}"
        );
        assert!(
            text_lines[idx].contains("matchedAsn=AS13335")
                && text_lines[idx].contains("auditTags=asn-cf-audit"),
            "unexpected text line {idx}: {}",
            text_lines[idx]
        );
    }

    // Records 2 and 3: reject (adaptive bucket + legacy), with auditTag and null matchedAsn.
    for idx in [2usize, 3] {
        assert_eq!(json_lines[idx]["network"], "udp");
        assert_eq!(json_lines[idx]["inbound"], "tun-in");
        assert_eq!(json_lines[idx]["outbound"], "");
        assert_eq!(json_lines[idx]["action"], "reject");
        assert_eq!(json_lines[idx]["result"], "rejected");
        assert_eq!(json_lines[idx]["auditTags"], json!(["udp-reject-audit"]));
        assert!(json_lines[idx]["matchedAsn"].is_null());
        assert!(
            text_lines[idx].contains("action=reject")
                && text_lines[idx].contains("result=rejected")
                && !text_lines[idx].contains("matchedAsn="),
            "unexpected reject text line {idx}: {}",
            text_lines[idx]
        );
    }

    // Record 4: TCP allow via tcp_dispatcher carries ASN and auditTag.
    assert_eq!(json_lines[4]["network"], "tcp");
    assert_eq!(json_lines[4]["outbound"], "direct");
    assert_eq!(json_lines[4]["action"], "route");
    assert_eq!(json_lines[4]["result"], "accepted");
    assert_eq!(json_lines[4]["auditTags"], json!(["tcp-asn-cf-audit"]));
    let tcp_asn = json_lines[4]["matchedAsn"].as_str().unwrap_or("");
    assert!(
        tcp_asn.contains("AS13335") && tcp_asn.contains("Cloudflare"),
        "unexpected TCP matchedAsn: {tcp_asn}"
    );
    assert!(
        text_lines[4].contains("network=tcp")
            && text_lines[4].contains("matchedAsn=AS13335"),
        "unexpected TCP text line: {}",
        text_lines[4]
    );

    // Negative: access.enabled = false emits nothing for TUN UDP allow/reject.
    let disabled_log = temp_root.join("disabled.jsonl");
    let disabled_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "log": {
                "runtime": {"level": "off"},
                "access": {
                    "enabled": false,
                    "outputs": [{"type": "file", "path": "./disabled.jsonl", "format": "json"}]
                }
            }
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["198.18.0.1/30"],
                "dns": {"mode": "disabled"}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let cfg_off = load_core_config_json_at(&disabled_cfg.to_string(), &temp_root).unwrap();
    let disp_off = crate::tcp_outbound::raw::prepare_packet_frontend(
        &cfg_off,
        NoDns,
        FirstAddress,
        platform(),
        policy(),
        None,
        Some(crate::server_resolution::ServerResolutionBackend::configured(
            Arc::new(std::sync::OnceLock::new()),
        )),
    )
    .unwrap();
    disp_off.log_runtime.activate().unwrap();
    let _ = disp_off
        .udp
        .as_ref()
        .unwrap()
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                origin: weneed_protocols::udp_hooks::UdpDestinationOrigin::Packet(asn_target),
                principal: weneed_routing_core::InboundPrincipal::default(),
                logical: asn_dest,
                deadline,
                scope: None,
                source: Some("198.18.0.2:40005".parse().unwrap()),
                inbound: Some(tun_id),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    drop(disp_off);
    assert!(!disabled_log.exists());

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "G-17 integration test covers route udpTimeoutSecs, when.localIp/localPort on direct/tproxy UDP, and TUN/WG ICMP dscp/overrideAddress/networkSelection"
)]
async fn udp_timeout_local_addr_and_icmp_dscp_override_network_selection() {
    use weneed_config_adapter::{NativeTunUdpNatPolicy, parse_native_config_json};
    use weneed_protocols::udp_hooks::{IcmpEchoRequest, with_udp_inbound_local_addr};
    use weneed_routing_core::{InboundIdentity, InboundProtocol, NetworkSelectionStrategy};

    let cfg_json = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {"address": ["198.18.0.1/30"], "dns": {"mode": "disabled"}}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"localIp": ["127.0.0.1/32"]}, {"localPort": [28443]}]},
                    "action": {"type": "route", "outbound": "direct", "udpTimeoutSecs": 17}
                },
                {
                    "when": {"localPort": [28444]},
                    "action": {"type": "route", "outbound": "direct", "udpTimeoutSecs": 0}
                },
                {
                    "when": {"localPort": [28445]},
                    "action": {"type": "reject"}
                },
                {
                    "when": {"all": [{"network": ["icmp"]}, {"dscp": [46]}]},
                    "action": {
                        "type": "route",
                        "outbound": "direct",
                        "overrideAddress": "198.51.100.200",
                        "networkSelection": {
                            "strategy": "fallback",
                            "types": ["wifi"],
                            "fallbackTypes": ["cellular"],
                            "fallbackDelayMs": 250
                        }
                    }
                },
                {
                    "when": {"all": [{"network": ["icmp"]}, {"dscp": [10]}]},
                    "action": {"type": "reject", "method": "reply"}
                },
                {
                    "when": {"all": [{"network": ["icmp"]}, {"dscp": [20]}]},
                    "action": {"type": "reject"}
                }
            ],
            "final": "direct"
        }
    });
    let config = parse_native_config_json(&cfg_json.to_string()).unwrap();
    let dispatch = crate::tcp_outbound::raw::prepare_packet_frontend(
        &config,
        NoDns,
        FirstAddress,
        platform(),
        policy(),
        None,
        Some(crate::server_resolution::ServerResolutionBackend::configured(
            Arc::new(std::sync::OnceLock::new()),
        )),
    )
    .unwrap();
    let udp = dispatch.udp.clone().expect("UDP dispatcher enabled");
    let direct_id = Arc::new(InboundIdentity::new("direct-in", InboundProtocol::Direct));
    let tproxy_id = Arc::new(InboundIdentity::new("tproxy-in", InboundProtocol::Tproxy));
    let tun_id = Arc::new(InboundIdentity::new("tun-in", InboundProtocol::Tun));
    let wg_id = Arc::new(InboundIdentity::new("wg-in", InboundProtocol::Wireguard));
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let target_dest = Destination::new(Network::Udp, Host::Ip("203.0.113.5".parse().unwrap()), 5353);

    // 1. Positive: `when.{localIp, localPort}` matches and propagates `udpTimeoutSecs: 17` on UdpOpen.
    let open_17 = with_udp_inbound_local_addr(
        Some("127.0.0.1:28443".parse().unwrap()),
        udp.open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                logical: target_dest.clone(),
                deadline,
                scope: None,
                source: Some(
                    "198.18.0.2:41001"
                        .parse()
                        .expect("valid test source address"),
                ),
                inbound: Some(Arc::clone(&direct_id)),
                origin: weneed_protocols::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        ),
    )
    .await
    .unwrap();
    assert_eq!(open_17.udp_timeout_secs_override, Some(17));
    drop(open_17);

    // 2. Positive: `udpTimeoutSecs: 0` (unlimited) propagates verbatim on UdpOpen.
    let open_0 = with_udp_inbound_local_addr(
        Some("127.0.0.1:28444".parse().unwrap()),
        udp.open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                logical: target_dest.clone(),
                deadline,
                scope: None,
                source: Some(
                    "198.18.0.2:41002"
                        .parse()
                        .expect("valid test source address"),
                ),
                inbound: Some(Arc::clone(&tproxy_id)),
                origin: weneed_protocols::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        ),
    )
    .await
    .unwrap();
    assert_eq!(open_0.udp_timeout_secs_override, Some(0));
    drop(open_0);

    // 3. Negative: `when.localPort: [28445]` rejects in both `open_destination` and `resolve_udp_route_bucket*`.
    let rej_open = with_udp_inbound_local_addr(
        Some("127.0.0.1:28445".parse().unwrap()),
        udp.open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                logical: target_dest.clone(),
                deadline,
                scope: None,
                source: Some(
                    "198.18.0.2:41003"
                        .parse()
                        .expect("valid test source address"),
                ),
                inbound: Some(Arc::clone(&direct_id)),
                origin: weneed_protocols::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        ),
    )
    .await;
    assert!(matches!(
        rej_open,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
    ));
    let rej_bucket = with_udp_inbound_local_addr(
        Some("127.0.0.1:28445".parse().unwrap()),
        udp.resolve_udp_route_bucket(
            weneed_protocols::udp_hooks::UdpRouteBucketRequest {
                logical: target_dest.clone(),
                base_mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                base_filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline,
                scope: None,
                source: Some(
                    "198.18.0.2:41003"
                        .parse()
                        .expect("valid test source address"),
                ),
                inbound: Some(Arc::clone(&tproxy_id)),
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        ),
    )
    .await;
    assert!(matches!(
        rej_bucket,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
    ));

    // 4. Negative: without scoped `local_addr`, `when.localPort` rules do not match -> `udp_timeout_secs_override == None`.
    let open_unscoped = udp
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                logical: target_dest,
                deadline,
                scope: None,
                source: Some(
                    "198.18.0.2:41004"
                        .parse()
                        .expect("valid test source address"),
                ),
                inbound: Some(direct_id),
                origin: weneed_protocols::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                dscp: None,
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(open_unscoped.udp_timeout_secs_override, None);
    drop(open_unscoped);

    // 5. Positive (WireGuard `WgIcmpRouter`): `dscp: Some(46)` matches and surfaces both `overrideAddress` and `networkSelection`.
    let wg_routed = dispatch
        .icmp_router
        .route_icmp(crate::wireguard::WgIcmpRouteRequest {
            inbound: &wg_id,
            source: Some("10.0.0.2:0".parse().expect("synthetic ICMP source")),
            principal: weneed_routing_core::InboundPrincipal::default(),
            dst_ip: "203.0.113.9".parse().expect("test ICMP destination"),
            dscp: Some(46),
            deadline,
            cancel: &cancel,
        })
        .await;
    match wg_routed {
        crate::wireguard::WgIcmpRouteTarget::Direct {
            target_ip,
            network_selection,
        } => {
            assert_eq!(target_ip, "198.51.100.200".parse::<IpAddr>().unwrap());
            let ns = network_selection.expect("networkSelection must propagate on WG ICMP");
            assert_eq!(ns.strategy, NetworkSelectionStrategy::Fallback);
            assert_eq!(ns.fallback_delay_ms, 250);
        }
        _ => panic!("expected Direct target with overrideAddress and networkSelection"),
    }

    // 6. Positive & Negative (`WgIcmpRouter` DSCP): dscp=10 -> Reply, dscp=20 -> Blocked, dscp=None -> Direct without override/networkSelection.
    assert!(matches!(
        dispatch
            .icmp_router
            .route_icmp(crate::wireguard::WgIcmpRouteRequest {
                inbound: &wg_id,
                source: Some("10.0.0.2:0".parse().expect("synthetic ICMP source")),
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "203.0.113.9".parse().expect("test ICMP destination"),
                dscp: Some(10),
                deadline,
                cancel: &cancel,
            })
            .await,
        crate::wireguard::WgIcmpRouteTarget::Reply
    ));
    assert!(matches!(
        dispatch
            .icmp_router
            .route_icmp(crate::wireguard::WgIcmpRouteRequest {
                inbound: &wg_id,
                source: Some("10.0.0.2:0".parse().expect("synthetic ICMP source")),
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "203.0.113.9".parse().expect("test ICMP destination"),
                dscp: Some(20),
                deadline,
                cancel: &cancel,
            })
            .await,
        crate::wireguard::WgIcmpRouteTarget::Blocked
    ));
    match dispatch
        .icmp_router
        .route_icmp(crate::wireguard::WgIcmpRouteRequest {
            inbound: &wg_id,
            source: Some("10.0.0.2:0".parse().expect("synthetic ICMP source")),
            principal: weneed_routing_core::InboundPrincipal::default(),
            dst_ip: "203.0.113.9".parse().expect("test ICMP destination"),
            dscp: None,
            deadline,
            cancel: &cancel,
        })
        .await
    {
        crate::wireguard::WgIcmpRouteTarget::Direct {
            target_ip,
            network_selection,
        } => {
            assert_eq!(target_ip, "203.0.113.9".parse::<IpAddr>().unwrap());
            assert!(network_selection.is_none());
        }
        _ => panic!("expected default Direct target without override when dscp=None"),
    }

    // 7. Positive & Negative (TUN `forward_icmp_echo`): `dscp: Some(10)` synthesizes Reply, `dscp: Some(20)` drops.
    let tun_reply = udp
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: Some("198.18.0.2:0".parse().unwrap()),
                inbound: Some(Arc::clone(&tun_id)),
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "203.0.113.9".parse().unwrap(),
                identifier: 7,
                sequence: 1,
                payload: b"g17-dscp-reply".to_vec(),
                timeout: Duration::from_secs(2),
                explicit_outbound: None,
                dscp: Some(10),
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(tun_reply.as_deref(), Some(b"g17-dscp-reply".as_slice()));

    let tun_drop = udp
        .forward_icmp_echo(
            IcmpEchoRequest {
                source: Some("198.18.0.2:0".parse().unwrap()),
                inbound: Some(tun_id),
                principal: weneed_routing_core::InboundPrincipal::default(),
                dst_ip: "203.0.113.9".parse().unwrap(),
                identifier: 7,
                sequence: 2,
                payload: b"g17-dscp-drop".to_vec(),
                timeout: Duration::from_secs(2),
                explicit_outbound: None,
                dscp: Some(20),
            },
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(tun_drop, None);
}



