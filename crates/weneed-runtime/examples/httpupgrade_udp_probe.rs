// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drives a UDP association through Core's packet frontend and a loopback VLESS peer.
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use tokio::sync::mpsc;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PacketIo, PreparedTunCore, TunTcpConfig};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_tun_tcp::UdpDatagram;
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet};

const MTU: usize = 1500;
const SIZES: [usize; 5] = [1, 37, 1133, 2, 719];

struct LiteralOnly;
impl Resolver for LiteralOnly {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("the probe uses IPv4 literals"))
    }
}

struct HarnessPackets {
    requests: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

impl PacketIo for HarnessPackets {
    fn mtu(&self) -> usize {
        MTU
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.requests.try_recv().ok())
    }

    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.replies
            .try_send(packet.to_vec())
            .map_err(io::Error::other)
    }

    fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

fn parse_packet_probe_config(raw: &str) -> Result<CoreConfigPlan, Box<dyn std::error::Error>> {
    let plan = parse_native_config_json(raw)?;
    if !plan.tuns().is_empty() && plan.inbounds().is_empty() {
        return Ok(plan);
    }
    let mut document: serde_json::Value = serde_json::from_str(raw)?;
    let object = document
        .as_object_mut()
        .ok_or("expected JSON object configuration")?;
    object.insert(
        "inbound".to_owned(),
        serde_json::json!([{
            "tag": "probe-tun",
            "protocol": "tun",
            "settings": {
                "address": ["172.30.26.1/24"],
                "mtu": MTU,
                "stack": "weneed",
                "route": { "autoRoute": false },
                "dns": { "mode": "disabled" },
                "icmp": { "forwarding": false }
            }
        }]),
    );
    Ok(parse_native_config_json(&document.to_string())?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let config = std::fs::read_to_string(args.next().ok_or("expected client config path")?)?;
    let port = args
        .next()
        .ok_or("expected loopback UDP target port")?
        .parse()?;
    // The source is a virtual packet endpoint, with no bound socket.
    let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40201);
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let plan = parse_packet_probe_config(&config)?;
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(3), poll)?;
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(4), poll)?;
    let listener = SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(3), session)?;
    let policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(3))?;
    let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp);
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage);
    let core = PreparedTunCore::prepare(&plan, LiteralOnly, FirstAddress, platform, policy, None)?;
    let (requests, request_port) = mpsc::channel(16);
    let (reply_port, mut replies) = mpsc::channel(16);
    let closed = Arc::new(AtomicBool::new(false));
    let backend = HarnessPackets {
        requests: request_port,
        replies: reply_port,
        closed: Arc::clone(&closed),
    };
    let core = core.start(backend, TunTcpConfig::default()).await?;
    let result = tokio::time::timeout(Duration::from_secs(6), async {
        let payloads = SIZES
            .iter()
            .enumerate()
            .map(|(index, size)| {
                (0..*size)
                    .map(|offset| ((index * 17 + offset * 39) % 256).to_le_bytes()[0])
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        for payload in &payloads {
            let packet = encode_udp_packet(
                &UdpDatagram {
                    source: source.into(),
                    destination: target.into(),
                    payload: payload.clone(),
                },
                MTU,
            )?;
            requests.send(packet).await.map_err(io::Error::other)?;
        }
        for payload in &payloads {
            let packet = replies
                .recv()
                .await
                .ok_or_else(|| io::Error::other("packet backend closed"))?;
            let reply = decode_udp_packet(&packet, MTU)?;
            let expected: Vec<_> = std::iter::once(0xa5)
                .chain(payload.iter().copied().rev())
                .collect();
            if reply.source != std::net::SocketAddr::V4(target)
                || reply.destination != std::net::SocketAddr::V4(source)
                || reply.payload != expected
            {
                return Err(io::Error::other(
                    "unexpected UDP response or packet boundary",
                ));
            }
            println!("reply_len={}", reply.payload.len());
        }
        Ok::<(), io::Error>(())
    })
    .await;
    let report = core.stop().await?;
    let owners = report.udp.snapshot;
    println!("udp={owners:?}");
    println!("records={:?}", report.udp.records);
    println!(
        "leases={} packet_backend_closed={}",
        report.network_active_leases,
        closed.load(Ordering::Acquire)
    );
    result??;
    if !closed.load(Ordering::Acquire)
        || report.network_active_leases != 0
        || owners.active_sessions != 0
        || owners.active_sockets != 0
        || owners.queued_datagrams != 0
        || owners.tasks_started != owners.tasks_joined
        || owners.tasks_started != owners.tasks_finished
        || report.udp.drain_timed_out
    {
        return Err("UDP frontend did not fully retire".into());
    }
    Ok(())
}
