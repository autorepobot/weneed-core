// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the same routing decisions against local datagram sockets.
use super::*;

#[derive(Clone, Copy, Debug)]
enum Traffic {
    OneHost,
    PinnedPort,
    Independent,
    Connected,
}

struct Fixture {
    services: [UdpSocket; 2],
    original: [SocketAddr; 2],
    route: serde_json::Value,
}

async fn fixture(kind: Traffic) -> Fixture {
    let local = Ipv4Addr::LOCALHOST;
    let a = UdpSocket::bind((local, 0))
        .await
        .expect("first retained target");
    let b = UdpSocket::bind((local, 0))
        .await
        .expect("second retained target");
    let service = [
        a.local_addr().expect("left"),
        b.local_addr().expect("right"),
    ];
    let mut raw = service;
    let mut action = serde_json::json!({"type":"route","outbound":"direct"});
    match kind {
        Traffic::OneHost => {
            action["overrideAddress"] = local.to_string().into();
            for origin in &mut raw {
                origin.set_ip(Ipv4Addr::new(127, 0, 0, 2).into());
            }
        }
        Traffic::PinnedPort => {
            action["overridePort"] = service[0].port().into();
        }
        Traffic::Connected => {
            action["udpConnect"] = true.into();
        }
        Traffic::Independent => {}
    }
    let route = serde_json::json!({
        "rules":[{"when":{"network":["udp"]},"action":action}], "final":"direct"
    });
    Fixture {
        services: [a, b],
        original: raw,
        route,
    }
}

async fn verify(kind: Traffic, reversed: bool, deny_second: bool) {
    let Fixture {
        services,
        original,
        route,
    } = fixture(kind).await;
    let shared = matches!(kind, Traffic::OneHost | Traffic::Independent);
    let limit = if shared || deny_second { 1usize } else { 2 };
    let source = SocketAddr::from(([172, 19, 0, 2], 41001));
    let settings = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"packet","protocol":"tun","settings":{
            "interfaceName":"mem-ports","stack":"weneed","mtu":1500,"address":["172.19.0.1/30"],
            "udpNat":{"mapping":"endpointIndependent","filtering":"endpointIndependent","maxSessions":limit}
        }}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":route
    });
    let platform = if cfg!(windows) {
        TunHostPlatform::Windows
    } else {
        TunHostPlatform::Linux
    };
    let plan = parse_native_config_json_for_platform(&settings.to_string(), None, platform)
        .expect("direct map");
    let service = PreparedTunCore::prepare(
        &plan,
        NoDns,
        FirstAddress,
        direct_platform(),
        test_policy(),
        None,
    )
    .expect("prepare");
    let (io, mut app) = MemoryPacketIo::pair(1500, 16).expect("test channel");
    let core = service
        .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .expect("activate");
    let mut origins = [None, None];
    let order = if reversed { [1, 0] } else { [0, 1] };
    for pass in 0..2u8 {
        let mut responses = Vec::new();
        for (position, &index) in order.iter().enumerate() {
            let byte = pass * 2 + u8::try_from(index).expect("target index");
            let packet = encode_udp_packet(
                &UdpDatagram {
                    source,
                    destination: original[index],
                    payload: vec![byte],
                },
                1500,
            )
            .expect("IP datagram");
            app.try_send(&packet).expect("admit");
            if position == 1 && deny_second {
                let required = u64::from(pass) + 1;
                loop {
                    let status = core.udp_snapshot();
                    assert_eq!(status.failed_sessions, 0, "{status:?}");
                    assert!(
                        status.sent_datagrams <= required,
                        "unexpected submission {status:?}"
                    );
                    if status.capacity_drops >= required {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                continue;
            }
            let receiver = if matches!(kind, Traffic::PinnedPort) {
                &services[0]
            } else {
                &services[index]
            };
            let mut buf = [0; 32];
            let (n, origin) = receiver.recv_from(&mut buf).await.expect("actual service");
            assert_eq!(&buf[..n], &[byte]);
            assert_eq!(*origins[index].get_or_insert(origin), origin);
            responses.push((receiver, origin, index, byte));
        }
        for (receiver, origin, index, byte) in responses.into_iter().rev() {
            assert_eq!(receiver.send_to(&[byte], origin).await.expect("reply"), 1);
            let reply = loop {
                if let Some(p) = app.try_recv().expect("TUN packet")
                    && let Ok(decoded) = decode_udp_packet(&p, 1500)
                {
                    break decoded;
                }
                tokio::task::yield_now().await;
            };
            assert_eq!((reply.source, reply.destination), (original[index], source));
            assert_eq!(reply.payload, vec![byte]);
        }
    }
    let status = core.udp_snapshot();
    let stopped = core.stop().await.expect("orderly shutdown");
    assert!(stopped.cleanup_clean, "{stopped:?}");
    assert_eq!(status.tasks_started, limit);
    assert_eq!(status.peak_sessions, limit);
    assert_eq!(status.capacity_drops, if deny_second { 2 } else { 0 });
    assert_eq!(status.failed_sessions, 0);
    if !deny_second {
        assert_eq!(origins[0] == origins[1], shared);
    }
}

#[tokio::test]
async fn direct_mappings_share_compatible_targets_and_isolate_collisions() {
    for kind in [
        Traffic::Independent,
        Traffic::OneHost,
        Traffic::PinnedPort,
        Traffic::Connected,
    ] {
        for reverse in [false, true] {
            tokio::time::timeout(Duration::from_secs(45), verify(kind, reverse, false))
                .await
                .unwrap_or_else(|_| panic!("no completion for {kind:?} reverse={reverse}"));
        }
    }
}

#[tokio::test]
async fn a_second_target_cannot_borrow_a_reserved_mapping_when_the_session_limit_is_full() {
    for kind in [Traffic::PinnedPort, Traffic::Connected] {
        for reverse in [false, true] {
            tokio::time::timeout(Duration::from_secs(45), verify(kind, reverse, true))
                .await
                .unwrap_or_else(|_| panic!("reservation for {kind:?} reverse={reverse}"));
        }
    }
}
