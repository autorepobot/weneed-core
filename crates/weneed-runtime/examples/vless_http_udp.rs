// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Sends IPv4 UDP app traffic through Core's in-memory packet ingress.
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
#[cfg(feature = "transport-xhttp-h3")]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PreparedTunCore, TunTcpConfig};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, UdpDatagram};

const MTU: usize = 1500;

struct NoDns;

impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "fixture requires loopback IPv4 literals",
        ))
    }
}

fn build_policy(poll: Duration) -> Result<CoreHostPolicy, Box<dyn Error>> {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), poll)?;
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(12), poll)?;
    let listener = SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(4), session)?;
    Ok(CoreHostPolicy::new(
        4,
        listener,
        poll,
        poll,
        Duration::from_secs(5),
    )?)
}

fn expected_payloads() -> Vec<Vec<u8>> {
    [1, 2, 29, 257, 1024, 1400]
        .into_iter()
        .enumerate()
        .map(|(i, length)| {
            (0..length)
                .map(|j| u8::try_from((i * 77 + j * 31 + 47) % 256).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(&mut hex, "{byte:02x}").expect("writes into String cannot fail");
        hex
    })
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
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let (config, target, ca) = match arguments.as_slice() {
        [config, target] => (config, target, None),
        #[cfg(feature = "transport-xhttp-h3")]
        [config, target, ca] => (config, target, Some(ca.as_str())),
        _ => return Err("usage: vless_http_udp CONFIG 127.0.0.1:PORT [CA.pem]".into()),
    };
    let target: SocketAddrV4 = target.parse()?;
    if *target.ip() != Ipv4Addr::LOCALHOST {
        return Err("fixture target must be 127.0.0.1".into());
    }
    let plan = parse_packet_probe_config(&std::fs::read_to_string(config)?)?;
    let coverage = PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::VlessRawTcp)
        .with(PlatformNetworkPurpose::FreedomTcp)
        .with(PlatformNetworkPurpose::FreedomUdp);
    #[cfg(feature = "transport-xhttp-h3")]
    let coverage = coverage.with(PlatformNetworkPurpose::VlessQuicUdp);
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage);
    let poll = Duration::from_millis(5);
    let policy = build_policy(poll)?;
    #[cfg(feature = "transport-xhttp-h3")]
    let client = ca.map(Path::new).map(client_dependencies).transpose()?;
    #[cfg(not(feature = "transport-xhttp-h3"))]
    let client = ca;
    let prepared = PreparedTunCore::prepare(
        &plan,
        NoDns,
        FirstAddress,
        platform,
        policy,
        client.as_ref(),
    )?;
    let (device, mut app) = MemoryPacketIo::pair(MTU, 32)?;
    let core = prepared.start(device, TunTcpConfig::default()).await?;
    let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 26295);
    let expected = expected_payloads();
    let exchange = tokio::time::timeout(Duration::from_secs(12), async {
        // The sequence shares one UDP flow. Queue every datagram before consuming replies.
        for payload in &expected {
            let datagram = UdpDatagram {
                source: source.into(),
                destination: target.into(),
                payload: payload.clone(),
            };
            app.try_send(&encode_udp_packet(&datagram, MTU)?)?;
        }
        let mut received = Vec::with_capacity(expected.len());
        for payload in &expected {
            let packet = loop {
                if let Some(packet) = app.try_recv()? {
                    break packet;
                }
                tokio::time::sleep(poll).await;
            };
            let datagram = decode_udp_packet(&packet, MTU)?;
            assert_eq!(datagram.source, std::net::SocketAddr::V4(target));
            assert_eq!(datagram.destination, std::net::SocketAddr::V4(source));
            assert_eq!(&datagram.payload, payload);
            received.push(
                json!({"sent_hex":to_hex(payload),"received_hex":to_hex(&datagram.payload)}),
            );
        }
        Ok::<_, std::io::Error>(received)
    })
    .await;
    let report = core.stop().await?;
    let udp = &report.udp.snapshot;
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    let quic = report.quic.map(|quic| {
        json!({
            "local_port": quic.last_local_port,
            "connections_established": quic.connections_established,
            "streams_opened": quic.streams_opened,
            "tasks_started": quic.tasks_started, "tasks_joined": quic.tasks_joined,
            "workers_started": quic.workers_started, "workers_joined": quic.workers_joined,
            "clean": quic.clean(),
        })
    });
    #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
    let quic = serde_json::Value::Null;
    println!(
        "{}",
        json!({
            "event":"PACKET_CHANNEL_STOP","pid":std::process::id(),
            "active_sessions":udp.active_sessions,"active_sockets":udp.active_sockets,
            "started":udp.tasks_started,"finished":udp.tasks_finished,"joined":udp.tasks_joined,
            "sent":udp.sent_datagrams,"received":udp.received_datagrams,
            "failed":udp.failed_sessions,"drain_timed_out":report.udp.drain_timed_out,
            "target":target,"datagrams":exchange.as_ref().ok().and_then(|result|result.as_ref().ok()),
            "cleanup_clean":report.cleanup_clean, "quic":quic
        })
    );
    exchange??;
    assert_eq!(udp.sent_datagrams, 6);
    assert_eq!(udp.received_datagrams, 6);
    assert_eq!(udp.active_sessions, 0);
    assert_eq!(udp.active_sockets, 0);
    assert_eq!(udp.tasks_started, udp.tasks_joined);
    assert!(!report.udp.drain_timed_out && report.cleanup_clean);
    Ok(())
}

#[cfg(feature = "transport-xhttp-h3")]
fn client_dependencies(
    path: &Path,
) -> Result<weneed_runtime::CoreVlessClientConfig, Box<dyn Error>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use weneed_runtime::{
        CoreVlessClientConfig, RealityClientDeadlinePolicy,
    };

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(&std::fs::read(path)?) {
        roots.add(certificate?)?;
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()?;
    let poll = Duration::from_millis(5);
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        poll,
    )?;
    Ok(CoreVlessClientConfig::new(
        reality,
        [26, 6, 27],
        provider,
        verifier,
    ))
}
