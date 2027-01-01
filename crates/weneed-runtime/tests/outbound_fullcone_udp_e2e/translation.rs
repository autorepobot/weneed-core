// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise real multiplexed proxy sessions with translated UDP targets.
//! Only explicitly allowed loopback destinations can leave the local server.
use super::*;

#[derive(Clone, Copy, Debug)]
enum Rewrite {
    Unchanged,
    Address,
    Port,
    Collision,
    Mixed,
    Alias,
}

struct Targets {
    raw: [SocketAddrV4; 2],
    selected: [SocketAddrV4; 2],
}

const HOST_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const HOST_B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

impl Rewrite {
    fn endpoints(self, ports: [u16; 3]) -> Targets {
        let [a, b, spare] = ports;
        let local = [
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, a),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, b),
        ];
        let other = SocketAddrV4::new(HOST_B, spare);
        let (raw, selected) = match self {
            Self::Unchanged => (local, local),
            Self::Address => (
                [SocketAddrV4::new(HOST_A, a), SocketAddrV4::new(HOST_A, b)],
                local,
            ),
            Self::Port => (
                [SocketAddrV4::new(Ipv4Addr::LOCALHOST, spare), other],
                [local[0], SocketAddrV4::new(HOST_B, a)],
            ),
            Self::Collision => ([SocketAddrV4::new(HOST_A, spare), other], [local[0]; 2]),
            Self::Mixed => ([local[0], other], local),
            Self::Alias => ([local[0], other], [local[0]; 2]),
        };
        Targets { raw, selected }
    }
}

fn route(raw: SocketAddrV4, selected: SocketAddrV4, outbound: &str) -> Value {
    let mut action = json!({"type":"route","outbound":outbound});
    if raw.ip() != selected.ip() {
        action["overrideAddress"] = selected.ip().to_string().into();
    }
    if raw.port() != selected.port() {
        action["overridePort"] = selected.port().into();
    }
    json!({"when":{"all":[{"network":["udp"]},{"dstIp":[format!("{}/32",raw.ip())]},{"dstPort":[raw.port()]}]},"action":action})
}

fn listener_settings(protocol: &str, shared: &str) -> (Value, Value) {
    match protocol {
        "tuic" => (
            json!({"users":[{"name":"local","uuid":TEST_UUID_TUIC,"password":shared}]}),
            json!({"uuid":TEST_UUID_TUIC,"password":shared,"udpRelay":true,"udpEncoding":"native"}),
        ),
        "hysteria2" => (
            json!({"users":[{"name":"local","password":shared}]}),
            json!({"password":shared,"udpRelay":true}),
        ),
        "nowhere" => (
            json!({"carriers":["quic"],"key":shared,"udpRelay":true}),
            json!({"carrier":"quic","key":shared,"udpRelay":true}),
        ),
        _ => panic!("unexpected fixture protocol"),
    }
}

fn configs(protocol: &str, pki: &LoopbackPki, listener: u16, ports: [u16; 3]) -> (Value, Value) {
    let selected = Rewrite::Unchanged.endpoints(ports).selected;
    let virtual_service = SocketAddrV4::new(HOST_B, ports[0]);
    let (inbound, outbound) = listener_settings(protocol, "0123456789abcdef0123456789abcdef");
    let server = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":protocol,
            "listen":{"address":"127.0.0.1","port":listener,"networks":["udp"]},
            "security":pki.server_security_json(),"settings":inbound}],
        "outbound":[{"tag":"echo","protocol":"direct"}],
        "route":{"rules":[
            route(selected[0],selected[0],"echo"),
            route(selected[1],selected[1],"echo"),
            route(virtual_service,selected[1],"echo"),
            {"action":{"type":"reject","method":"drop"}}
        ]}
    });
    let client = json!({"tag":"proxy","protocol":protocol,"server":{"address":"127.0.0.1","port":listener},
        "security":pki.client_tls13_security_json("mapping.test"),"settings":outbound});
    (server, client)
}

async fn target_packet(sockets: &[tokio::net::UdpSocket; 2]) -> (usize, SocketAddr, Vec<u8>) {
    let mut left = [0; 32];
    let mut right = [0; 32];
    tokio::select! {
        result=sockets[0].recv_from(&mut left)=>{
            let (n,from)=result.expect("first target");
            (0,from,left[..n].to_vec())
        }
        result=sockets[1].recv_from(&mut right)=>{
            let (n,from)=result.expect("second target");
            (1,from,right[..n].to_vec())
        }
    }
}

async fn exercise(client: &Value, targets: Targets, sockets: &[tokio::net::UdpSocket; 2]) {
    let collide = targets.selected[0] == targets.selected[1];
    let limit = if collide { 4usize } else { 2 };
    let cfg = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"memory","protocol":"tun","settings":{
            "stack":"weneed","address":["10.250.0.1/24"],"dns":{"mode":"disabled"},
            "udpNat":{"maxSessions":limit}
        }}],
        "outbound":[client],
        "route":{"rules":[
            route(targets.raw[0],targets.selected[0],"proxy"),
            route(targets.raw[1],targets.selected[1],"proxy"),
            {"action":{"type":"reject","method":"drop"}}
        ]}
    });
    let plan = Arc::new(parse_native_config_json(&cfg.to_string()).expect("local mapping config"));
    let transport = CoreVlessClientConfig::standard(None).expect("test client");
    let prepared = PreparedTunCore::prepare_shared(
        &plan,
        LiteralOnlyDns,
        FirstAddress,
        test_platform(),
        test_policy(),
        Some(&transport),
    )
    .expect("prepare memory TUN");
    let (device, mut app) = MemoryPacketIo::pair(1500, 32).expect("memory link");
    let core = prepared
        .start(device, TunTcpConfig::default())
        .await
        .expect("memory TUN");
    for (source_port, order) in [(45200, [0usize, 1]), (45201, [1, 0])] {
        let source = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), source_port);
        let mut observed = [None, None];
        for sequence in 0..3u8 {
            let mut responses = Vec::new();
            for i in order {
                let ordinal = u8::try_from(i).expect("two targets");
                let request = [sequence, ordinal, 0xff, 0, 0x5a];
                app.try_send(&build_ipv4_udp(source, targets.raw[i], &request))
                    .expect("inject");
                let (index, sender, data) = target_packet(sockets).await;
                assert!(sender.ip().is_loopback());
                assert_eq!(index, if collide { 0 } else { i });
                assert_eq!(data, request);
                assert_eq!(
                    *observed[i].get_or_insert(sender),
                    sender,
                    "source port changed"
                );
                responses.push((index, sender, data, targets.raw[i]));
            }
            assert_eq!(observed[0] == observed[1], !collide);
            for (index, sender, data, raw) in responses.into_iter().rev() {
                assert_eq!(
                    sockets[index]
                        .send_to(&data, sender)
                        .await
                        .expect("respond"),
                    data.len()
                );
                let packet = loop {
                    if let Some(frame) = app.try_recv().expect("application reply") {
                        break parse_ipv4_udp(&frame).expect("UDP reply");
                    }
                    tokio::task::yield_now().await;
                };
                assert_eq!(packet, (raw, source, data));
            }
        }
    }
    let stats = core.udp_snapshot();
    assert_eq!((stats.sent_datagrams, stats.received_datagrams), (12, 12));
    assert_eq!(
        (
            stats.capacity_drops,
            stats.failed_sessions,
            stats.tasks_started
        ),
        (0, 0, limit)
    );
    let report = core.stop().await.expect("join client");
    assert!(report.cleanup_clean, "{report:?}");
}

fn run(protocol: &str) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .build()
        .expect("test runtime");
    let fixture = TempDirGuard::new(protocol);
    let pki = LoopbackPki::build(&fixture, &["mapping.test", "127.0.0.1"]);
    // Keep the unmodified source port reserved; it must never receive traffic.
    let [a, b, spare] =
        [(); 3].map(|()| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("local socket"));
    let ports = [&a, &b, &spare].map(|sock| sock.local_addr().expect("address").port());
    let (config, client) = configs(protocol, &pki, free_udp_port(), ports);
    let server = start_core_instance(&config, &fixture);
    runtime.block_on(async {
        let sockets = [a, b].map(|sock| {
            sock.set_nonblocking(true).expect("async target");
            tokio::net::UdpSocket::from_std(sock).expect("reactor")
        });
        for kind in [
            Rewrite::Unchanged,
            Rewrite::Address,
            Rewrite::Port,
            Rewrite::Collision,
            Rewrite::Mixed,
            Rewrite::Alias,
        ] {
            tokio::time::timeout(
                Duration::from_secs(90),
                exercise(&client, kind.endpoints(ports), &sockets),
            )
            .await
            .unwrap_or_else(|_| panic!("incomplete {protocol} {kind:?}"));
            println!("translated protocol={protocol} kind={kind:?} orders=2 sent=12 restored=12");
        }
    });
    server.shutdown().expect("join proxy");
}

#[test]
fn tuic_preserves_translated_udp_owners() {
    run("tuic");
}

#[test]
fn hysteria2_preserves_translated_udp_owners() {
    run("hysteria2");
}

#[cfg(feature = "transport-nowhere")]
#[test]
fn nowhere_quic_preserves_translated_udp_owners() {
    run("nowhere");
}
