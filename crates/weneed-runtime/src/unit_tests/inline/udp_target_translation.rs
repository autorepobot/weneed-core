// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end mapping through a memory TUN and a local SOCKS UDP peer.
//! The peer echoes headers without forwarding any synthetic destination.
use super::*;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[path = "udp_target_translation/destination_accounting.rs"]
mod destination_accounting;
#[path = "udp_target_translation/direct.rs"]
mod direct;
#[path = "udp_target_translation/domains.rs"]
mod domains;
#[path = "udp_target_translation/generations.rs"]
mod generations;
#[path = "udp_target_translation/options.rs"]
mod options;
#[path = "udp_target_translation/server.rs"]
mod server;
#[path = "udp_target_translation/wireguard.rs"]
mod wireguard;

struct Receiver {
    listener: TcpListener,
    replies: UdpSocket,
    holders: Vec<TcpStream>,
}

impl Receiver {
    async fn new() -> Self {
        Self {
            listener: TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("control"),
            replies: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("datagrams"),
            holders: Vec::new(),
        }
    }

    async fn accept(&mut self, mut stream: TcpStream) {
        let mut head = [0; 2];
        stream.read_exact(&mut head).await.expect("SOCKS greeting");
        assert_eq!(head[0], 5);
        let mut methods = vec![0; usize::from(head[1])];
        stream.read_exact(&mut methods).await.expect("methods");
        assert!(methods.contains(&0));
        stream.write_all(&[5, 0]).await.expect("no authentication");
        let mut request = [0; 4];
        stream.read_exact(&mut request).await.expect("UDP command");
        assert_eq!(&request[..3], &[5, 3, 0]);
        let n = match request[3] {
            1 => 6,
            4 => 18,
            _ => panic!("unexpected endpoint family"),
        };
        stream
            .read_exact(&mut [0; 18][..n])
            .await
            .expect("association address");
        let mut result = vec![5, 0, 0, 1, 127, 0, 0, 1];
        result.extend_from_slice(
            &self
                .replies
                .local_addr()
                .expect("peer")
                .port()
                .to_be_bytes(),
        );
        stream.write_all(&result).await.expect("local association");
        self.holders.push(stream);
    }

    async fn packet(&mut self) -> (Vec<u8>, SocketAddr) {
        let (wire, peer) = self.wire_packet().await;
        assert_eq!(wire.len(), 11);
        assert_eq!(&wire[..4], &[0, 0, 0, 1]);
        (wire, peer)
    }

    async fn wire_packet(&mut self) -> (Vec<u8>, SocketAddr) {
        let mut wire = [0; 512];
        loop {
            tokio::select! {
                packet=self.replies.recv_from(&mut wire)=>{
                    let(n,peer)=packet.expect("SOCKS request");
                    assert!(n >= 4);
                    assert_eq!(&wire[..3],&[0;3]);
                    return (wire[..n].to_vec(),peer);
                }
                next=self.listener.accept()=>{
                    self.accept(next.expect("listener").0).await;
                }
            }
        }
    }
}

fn ip_header(wire: &[u8]) -> SocketAddr {
    assert_eq!(&wire[..4], &[0, 0, 0, 1]);
    SocketAddr::from((
        [wire[4], wire[5], wire[6], wire[7]],
        u16::from_be_bytes([wire[8], wire[9]]),
    ))
}

fn upload(app: &mut MemoryPacketIo, source: SocketAddr, destination: SocketAddr, data: &[u8]) {
    let packet = encode_udp_packet(
        &UdpDatagram {
            source,
            destination,
            payload: data.to_vec(),
        },
        1500,
    )
    .expect("inner frame");
    app.try_send(&packet).expect("inject datagram");
}

async fn download(app: &mut MemoryPacketIo) -> UdpDatagram {
    loop {
        if let Some(packet) = app.try_recv().expect("receive inner frame") {
            return decode_udp_packet(&packet, 1500).expect("inner UDP packet");
        }
        tokio::task::yield_now().await;
    }
}

#[derive(Debug, Clone, Copy)]
enum Translation {
    Original,
    Port,
    Address,
    Colliding,
    Mixed,
    Alias,
}

impl Translation {
    fn endpoints(self) -> ([SocketAddr; 2], [SocketAddr; 2]) {
        let first = SocketAddr::from(([192, 0, 2, 81], 10181));
        let second = SocketAddr::from(([192, 0, 2, 82], 10182));
        let shared = SocketAddr::from(([198, 51, 100, 71], 11107));
        let mut virtuals = [first, second];
        let mut effective = virtuals;
        match self {
            Self::Original => {}
            Self::Port => {
                virtuals[1].set_port(first.port());
                for address in &mut effective {
                    address.set_port(shared.port());
                }
            }
            Self::Address => {
                virtuals[1].set_ip(first.ip());
                for address in &mut effective {
                    address.set_ip(shared.ip());
                }
            }
            Self::Colliding => effective = [shared, shared],
            Self::Mixed => effective[1] = shared,
            Self::Alias => effective[1] = first,
        }
        (virtuals, effective)
    }
}

fn configuration(peer: &Receiver, kind: Translation, limit: usize) -> serde_json::Value {
    let (raw, expected) = kind.endpoints();
    let rules = (0..2).map(|i| {
        let mut action = serde_json::json!({"type":"route","outbound":"echo"});
        if raw[i].ip() != expected[i].ip() {
            action["overrideAddress"] = expected[i].ip().to_string().into();
        }
        if raw[i].port() != expected[i].port() {
            action["overridePort"] = expected[i].port().into();
        }
        serde_json::json!({
            "when":{"all":[{"dstIp":[format!("{}/32",raw[i].ip())]},{"dstPort":[raw[i].port()]}]},
            "action":action
        })
    }).collect::<Vec<_>>();
    serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"inside","protocol":"tun","settings":{
            "address":["172.19.0.1/30"],"stack":"weneed","interfaceName":"mem-map","mtu":1500,
            "udpNat":{"mapping":"endpointIndependent","filtering":"endpointIndependent","maxSessions":limit}
        }}],
        "outbound":[{"tag":"echo","protocol":"socks","server":{"address":"127.0.0.1","port":peer.listener.local_addr().expect("listener").port()},
            "settings":{"version":"5","udpEncoding":"native","udpRelay":true}}],
        "route":{"rules":rules,"final":"echo"}
    })
}

fn prepare(cfg: &serde_json::Value) -> PreparedTunCore {
    let host = if cfg!(windows) {
        TunHostPlatform::Windows
    } else {
        TunHostPlatform::Linux
    };
    let doc =
        parse_native_config_json_for_platform(&cfg.to_string(), None, host).expect("mapped tunnel");
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    );
    PreparedTunCore::prepare(&doc, NoDns, FirstAddress, platform, test_policy(), None)
        .expect("prepare")
}

async fn exchange(kind: Translation, reversed: bool) {
    let mut peer = Receiver::new().await;
    let (raw, expected) = kind.endpoints();
    let limit = if expected[0] == expected[1] {
        2usize
    } else {
        1
    };
    let prepared = prepare(&configuration(&peer, kind, limit));
    let (io, mut app) = MemoryPacketIo::pair(1500, 16).expect("memory device");
    let core = prepared
        .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .expect("start service");
    let source = SocketAddr::from(([172, 19, 0, 2], 41000));
    let order = if reversed { [1, 0] } else { [0, 1] };
    let mut mapped = [None, None];
    let mut origins = [None, None];
    for sequence in [0u8, 2] {
        let mut sent = Vec::new();
        for i in order {
            let byte = sequence + u8::try_from(i).expect("small ordinal");
            let request = encode_udp_packet(
                &UdpDatagram {
                    source,
                    destination: raw[i],
                    payload: vec![byte],
                },
                1500,
            )
            .expect("UDP packet");
            app.try_send(&request).expect("inject datagram");
            let (wire, origin) = peer.packet().await;
            assert_eq!(wire[10], byte);
            let key = SocketAddr::from((
                [wire[4], wire[5], wire[6], wire[7]],
                u16::from_be_bytes([wire[8], wire[9]]),
            ));
            assert_eq!(*origins[i].get_or_insert(origin), origin);
            assert_eq!(*mapped[i].get_or_insert(key), key);
            sent.push((i, wire, origin));
        }
        for (i, wire, origin) in sent.into_iter().rev() {
            assert_eq!(
                peer.replies.send_to(&wire, origin).await.expect("echo"),
                wire.len()
            );
            let reply = loop {
                if let Some(packet) = app.try_recv().expect("read inner packet")
                    && let Ok(reply) = decode_udp_packet(&packet, 1500)
                {
                    break reply;
                }
                tokio::task::yield_now().await;
            };
            assert_eq!(
                (reply.source, reply.destination),
                (raw[i], source),
                "restore the original sender"
            );
            assert_eq!(reply.payload, vec![wire[10]]);
        }
    }
    let totals = core.udp_snapshot();
    let report = core.stop().await.expect("join core");
    assert!(report.cleanup_clean, "{report:?}");
    println!(
        "MAPPING kind={kind:?} reverse={reversed} streams={} same={} received={mapped:?} expected={expected:?}",
        peer.holders.len(),
        origins[0] == origins[1]
    );
    assert_eq!(mapped, expected.map(Some));
    assert_eq!(totals.tasks_started, limit);
    assert_eq!(totals.peak_sessions, limit);
    assert_eq!(totals.capacity_drops, 0);
    assert_eq!(totals.failed_sessions, 0);
    assert_eq!(peer.holders.len(), limit);
    assert_eq!(origins[0] == origins[1], limit == 1);
}

async fn both(kind: Translation) {
    for reversed in [false, true] {
        tokio::time::timeout(Duration::from_secs(40), exchange(kind, reversed))
            .await
            .expect("bounded mapped request and response");
    }
}

#[tokio::test]
async fn unchanged_destinations_keep_their_addresses() {
    both(Translation::Original).await;
}
#[tokio::test]
async fn port_override_reaches_each_selected_target() {
    both(Translation::Port).await;
}
#[tokio::test]
async fn address_override_retains_distinct_ports() {
    both(Translation::Address).await;
}
#[tokio::test]
async fn colliding_translations_restore_their_original_destinations() {
    both(Translation::Colliding).await;
}
#[tokio::test]
async fn an_untranslated_target_does_not_absorb_a_later_override() {
    both(Translation::Mixed).await;
}

#[tokio::test]
async fn an_override_onto_an_untranslated_target_keeps_two_owners() {
    both(Translation::Alias).await;
}

#[path = "effective_limits.rs"]
mod effective_limits;

#[path = "dedicated_budget.rs"]
mod dedicated_budget;
