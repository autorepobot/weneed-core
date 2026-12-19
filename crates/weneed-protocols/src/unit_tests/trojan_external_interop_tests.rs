// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in external peer interoperability. The orchestrator owns all processes,
//! credentials, certificates, loopback echo sockets and dynamic ports.
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use crate::trojan_protocol::PasswordHash;
use crate::vless_raw_native::{RawEndpoint, RawEndpointPrepareContext, WsDomainResolutionMode};
use crate::trojan_udp::{TrojanUdpError, split_udp_association, wire_destination};
use crate::vless_raw_state::{RawCounters, RawSessionFacts, VlessRawBodyMode, VlessRawSecurity};
use crate::{
    AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
};
use weneed_reality_server_flight::CancellationToken;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{Destination, DomainName, FirstAddress, Host, Network};

const IO_BOUND: Duration = Duration::from_secs(30);

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing orchestrator variable {name}"))
}

fn socket(name: &str) -> SocketAddr {
    required(name).parse().unwrap()
}

fn outbound() -> CoreConfigPlan {
    let server = socket("TROJAN_INTEROP_SERVER");
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080}
            }],
            "outbound": [{
                "tag": "external-trojan",
                "protocol": "trojan",
                "server": {"address": server.ip().to_string(), "port": server.port()},
                "settings": {"password": required("TROJAN_INTEROP_PASSWORD")},
                "transport": {"type": "tcp"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": required("TROJAN_INTEROP_TLS_NAME"),
                        "trust": {
                            "caCertFiles": [required("TROJAN_INTEROP_ROOT")]
                        }
                    }
                }
            }],
            "route": {"final": "external-trojan"}
        })
        .to_string(),
    )
    .unwrap()
}

fn endpoint(config: &CoreConfigPlan) -> RawEndpoint {
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::TrojanRawTcp),
    );
    RawEndpoint::prepare(
        &config.outbounds()[0],
        RawEndpointPrepareContext {
            platform,
            download_platform: None,
            client: None,
            counters: Arc::new(RawCounters::default()),
            resolution_backend: None,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: WsDomainResolutionMode::Scoped,
            quic_general: config.quic(),
            quic_limits: config.quic_limits(),
            resource_budgets: None,
            runtime: None,
        },
    )
    .expect("prepare the configured Trojan endpoint")
}

fn routing_target(network: Network, address: SocketAddr, domain: bool) -> Destination {
    let host = if domain {
        Host::Domain(DomainName::new("localhost").unwrap())
    } else {
        Host::Ip(address.ip())
    };
    Destination::new(network, host, address.port())
}

async fn tcp_round_trip(
    endpoint: &RawEndpoint,
    target: &Destination,
    payload: &[u8],
) -> Result<(), Box<dyn Error>> {
    let facts = Arc::new(RawSessionFacts::new());
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + IO_BOUND;
    let ready = endpoint
        .begin_scoped(target, deadline, &cancel, facts, None)
        .await?;
    let crate::socks_raw_async_session::RawUploadReady::Vless(mut ready) = ready else {
        panic!("Trojan must retain its raw upload-ready owner");
    };
    let mut committed = 0;
    while committed < payload.len() {
        let count = ready.writer.write(&payload[committed..]).await?;
        assert_ne!(count, 0);
        committed += count;
    }
    let mut received = vec![0_u8; payload.len()];
    let mut offset = 0;
    while offset < received.len() {
        let count = ready.reader.read(&mut received[offset..]).await?;
        assert_ne!(count, 0, "peer closed before complete TCP echo");
        offset += count;
    }
    assert_eq!(received, payload);
    ready.writer.finish_upload().await?;
    assert_eq!(ready.reader.read(&mut [0_u8; 1]).await?, 0);
    ready.writer.close_session().await?;
    Ok(())
}

async fn udp_round_trip(
    endpoint: &RawEndpoint,
    authentication: PasswordHash,
    first: SocketAddr,
    second: SocketAddr,
) -> Result<(), Box<dyn Error>> {
    let facts = Arc::new(RawSessionFacts::new());
    facts.update(|state| {
        state.security = Some(VlessRawSecurity::Tls);
        state.body_mode = Some(VlessRawBodyMode::Plain);
    });
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + IO_BOUND;
    let io = endpoint
        .connect_transport(deadline, &cancel, &facts, None)
        .await?;
    let first_target = routing_target(Network::Udp, first, false);
    let second_target = routing_target(Network::Udp, second, false);
    let first_wire = wire_destination(&first_target)?;
    let second_wire = wire_destination(&second_target)?;
    let (mut reader, mut writer) = split_udp_association(io, authentication, first_wire.clone());

    writer.send(&first_wire, b"A").await?;
    writer.send(&second_wire, b"B").await?;
    assert!(matches!(
        writer.send(&first_wire, &vec![0_u8; 8193]).await,
        Err(TrojanUdpError::Protocol(
            crate::trojan_protocol::ProtocolError::PayloadTooLarge { length: 8193 }
        ))
    ));
    let mut seen = [false; 2];
    for _ in 0..2 {
        let packet = reader.recv().await?;
        if packet.payload == b"A" {
            assert_eq!(packet.destination, first_wire);
            seen[0] = true;
        } else if packet.payload == b"B" {
            assert_eq!(packet.destination, second_wire);
            seen[1] = true;
        } else {
            panic!(
                "unexpected basic UDP payload length {}",
                packet.payload.len()
            );
        }
    }
    assert!(seen.into_iter().all(|seen| seen));

    let boundary = vec![0x5a; 8192];
    let boundary_result = tokio::time::timeout(Duration::from_secs(5), async {
        writer.send(&first_wire, &boundary).await?;
        reader.recv().await
    })
    .await;
    match boundary_result {
        Ok(Ok(packet)) => {
            assert_eq!(packet.destination, first_wire);
            assert_eq!(packet.payload, boundary);
            writer.shutdown().await?;
            println!(
                "TROJAN_INTEROP_8192 peer={} supported=true",
                required("TROJAN_INTEROP_PEER")
            );
        }
        Ok(Err(error)) => {
            println!(
                "TROJAN_INTEROP_8192 peer={} supported=false detail={error:?}",
                required("TROJAN_INTEROP_PEER")
            );
        }
        Err(_) => {
            println!(
                "TROJAN_INTEROP_8192 peer={} supported=false detail=timeout",
                required("TROJAN_INTEROP_PEER")
            );
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the loopback external-peer orchestrator"]
async fn external_trojan_peer_round_trip() {
    let config = outbound();
    let endpoint = endpoint(&config);
    let weneed_config_adapter::OutboundProtocolPlan::Trojan(plan) =
        config.outbounds()[0].protocol()
    else {
        panic!("fixture must provide a Trojan server")
    };
    let authentication = PasswordHash::from_wire_bytes_ref(plan.password_sha224_hex())
        .expect("validated Trojan hash");
    let tcp = socket("TROJAN_INTEROP_TCP");
    let first = socket("TROJAN_INTEROP_UDP1");
    let second = socket("TROJAN_INTEROP_UDP2");
    let mut binary = vec![0_u8; 4096];
    for (index, byte) in binary.iter_mut().enumerate() {
        *byte = u8::try_from(index % 251).unwrap();
    }
    binary[17] = 0;
    binary[18] = 13;
    binary[19] = 10;

    tokio::time::timeout(IO_BOUND, async {
        tcp_round_trip(
            &endpoint,
            &routing_target(Network::Tcp, tcp, false),
            &binary,
        )
        .await
        .unwrap();
        tcp_round_trip(
            &endpoint,
            &routing_target(Network::Tcp, tcp, true),
            b"domain-target",
        )
        .await
        .unwrap();
        udp_round_trip(&endpoint, authentication, first, second)
            .await
            .expect("multi-target Trojan UDP interop");
    })
    .await
    .expect("external peer round-trip deadline");
    println!(
        "TROJAN_INTEROP_OK peer={} tcp_ipv4=true tcp_domain=true udp_multi_target=true udp_1=true local_8193_rejected=true udp_8192=see_separate_marker",
        required("TROJAN_INTEROP_PEER")
    );
}
