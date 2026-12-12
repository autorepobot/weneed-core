// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Loopback UDP application probe using the regular TUN packet entry point.

use std::error::Error;
use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use serde_json::json;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PreparedTunCore, TunUdpConfig};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, PlatformNetwork, PlatformNetworkCoverage,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};

const MTU: usize = 1500;
const PAYLOADS: [usize; 6] = [1, 29, 589, 1024, 1267, 7];

struct NoDns;
impl Resolver for NoDns {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("probe uses only IPv4 literals");
    }
}

fn payload(length: usize, ordinal: usize, direction: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 37 + ordinal * 19 + direction) ^ (index >> 4)).to_le_bytes()[0])
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in digest(&SHA256, bytes).as_ref() {
        write!(&mut hex, "{byte:02x}").expect("String write");
    }
    hex
}

async fn exchange(
    app: &mut MemoryPacketIo,
    source: SocketAddrV4,
    target: SocketAddrV4,
) -> io::Result<()> {
    for (ordinal, length) in PAYLOADS.iter().copied().enumerate() {
        let sent = payload(length, ordinal, 61);
        let expected = payload(length + 3, ordinal, 97);
        app.try_send(&encode_udp_packet(
            &UdpDatagram {
                source: source.into(),
                destination: target.into(),
                payload: sent.clone(),
            },
            MTU,
        )?)?;
        let reply = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                if let Some(packet) = app.try_recv()? {
                    return decode_udp_packet(&packet, MTU);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await??;
        if reply.source != std::net::SocketAddr::V4(target)
            || reply.destination != std::net::SocketAddr::V4(source)
            || reply.payload != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP reply bytes or endpoints differ",
            ));
        }
        println!(
            "{}",
            json!({
                "event":"datagram","ordinal":ordinal,"sent":sent.len(),"sent_hash":sha256(&sent),
                "received":reply.payload.len(),"received_hash":sha256(&reply.payload)
            })
        );
    }
    Ok(())
}

fn parse_packet_probe_config(raw: &str) -> Result<CoreConfigPlan, Box<dyn Error>> {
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
        json!([{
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let config = args.next().ok_or("expected configuration path")?;
    let target = args
        .next()
        .ok_or("expected loopback target port")?
        .parse()?;
    let source = args.next().ok_or("expected virtual source port")?.parse()?;
    if args.next().is_some() {
        return Err("expected exactly three arguments".into());
    }
    let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, source);
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, target);
    let config = parse_packet_probe_config(&std::fs::read_to_string(config)?)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(1), poll)?;
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(5), poll)?;
    let listener = SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(3), session)?;
    let policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5))?;
    let core = PreparedTunCore::prepare(&config, NoDns, FirstAddress, platform, policy, None)?;
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64)?;
    let udp = TunUdpConfig {
        idle_timeout: Duration::from_secs(2),
        ..TunUdpConfig::default()
    };
    let core = core
        .start_with_udp(device, TunTcpConfig::default(), udp)
        .await?;
    println!(
        "{}",
        json!({"event":"started","pid":std::process::id(),"source":source.to_string(),"target":target.to_string()})
    );
    let result = exchange(&mut app, source, target).await;
    let report = core.stop().await?;
    let udp = report.udp.snapshot;
    #[cfg(feature = "transport-quic")]
    if let Some(quic) = report.quic {
        println!(
            "{}",
            json!({
                "event":"quic","connections_established":quic.connections_established,
                "streams_opened":quic.streams_opened,"clean":quic.clean(),"last_local_port":quic.last_local_port,
                "workers_started":quic.workers_started,"workers_joined":quic.workers_joined,
                "worker_budget_exceeded":quic.worker_budget_exceeded,
                "connections":quic.connections,"streams":quic.streams,"tasks_started":quic.tasks_started,
                "tasks_joined":quic.tasks_joined,"task_failures":quic.task_failures,"drain_timeouts":quic.drain_timeouts
            })
        );
    }
    println!(
        "{}",
        json!({
            "event":"stopped","clean":report.cleanup_clean,"shutdown_ms":report.shutdown_duration.as_millis(),
            "network_active_leases":report.network_active_leases,"tasks_started":udp.tasks_started,
            "tasks_finished":udp.tasks_finished,"tasks_joined":udp.tasks_joined,"panics":udp.task_panics,
            "active":udp.active_sessions,"sockets":udp.active_sockets,"sent":udp.sent_datagrams,
            "received":udp.received_datagrams,"failed":udp.failed_sessions,"records":format!("{:?}",report.udp.records)
        })
    );
    result?;
    if !report.cleanup_clean
        || udp.sent_datagrams != PAYLOADS.len() as u64
        || udp.received_datagrams != PAYLOADS.len() as u64
    {
        return Err("UDP probe counters or shutdown differ".into());
    }
    Ok(())
}
