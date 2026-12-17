// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::vless_raw_state::VlessRawFailureKind as Kind;
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_reality_server_flight::CancellationToken;
use crate::PlatformNetwork;
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use std::net::Ipv4Addr;
use weneed_config_adapter::{GeneralQuicLimits, NativeQuicGeneralPlan, OutboundProtocolPlan};
use weneed_routing_core::{Destination, FirstAddress, Host, Network};

#[derive(Clone, Copy, Debug)]
enum End {
    Stop,
    Caller,
    Revoked,
    DropDial,
}

async fn silent_peer(protocol: &str, end: End) {
    let receiver = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut settings = serde_json::json!({"password":"test"});
    if protocol == "tuic" {
        settings["uuid"] = serde_json::json!("11111111-2222-3333-4444-555555555555");
    }
    let cfg = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"peer","protocol":protocol,
            "server":{"address":"127.0.0.1","port":receiver.local_addr().unwrap().port()},
            "security":{"type":"tls","settings":{"serverName":"local.test","insecure":true}},
            "settings":settings}],
        "route":{"final":"peer"}
    });
    let cfg = weneed_config_adapter::parse_native_config_json(&cfg.to_string()).unwrap();
    let platform = PlatformNetwork::default();
    let authority = platform.network_authority().clone();
    let counters = Arc::new(RawCounters::default());
    let destination = Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443);
    let token = CancellationToken::new();
    macro_rules! check {
        ($ep:ident) => {{
            let dial = || {
                $ep.begin_scoped(
                    &destination,
                    Instant::now() + Duration::from_secs(30),
                    &token,
                    Arc::new(RawSessionFacts::new()),
                    None,
                )
            };
            let mut pending = Box::pin(dial());
            let mut buf = [0; 4096];
            let (_, src) = tokio::select! {
                r = receiver.recv_from(&mut buf) => r.unwrap(),
                _ = &mut pending => panic!("silent peer completed the handshake"),
            };
            // The first datagram proves ownership of a real socket and lease.
            assert!(authority.snapshot().active_leases > 0);
            match end {
                End::Stop => {
                    // Deliberately leave the dial unpolled until shutdown returns.
                    $ep.shutdown().await;
                    assert_eq!(pending.await.err().unwrap().kind, Kind::Cancelled);
                }
                End::Caller => {
                    token.cancel();
                    assert_eq!(pending.await.err().unwrap().kind, Kind::Cancelled);
                }
                End::Revoked => {
                    authority.stop();
                    assert_eq!(pending.await.err().unwrap().kind, Kind::Cancelled);
                }
                End::DropDial => drop(pending),
            }
            $ep.shutdown().await;
            let done = $ep.transport_snapshot();
            assert!(done.clean(), "{protocol} {end:?} {done:?}");
            assert!(done.tasks_started > 0);
            assert_eq!(authority.snapshot().active_leases, 0);
            assert!(src.port() != 0 && done.sockets_opened == 1 && done.sockets_closed == 1, "{protocol} {end:?} {done:?}");
            assert_eq!(dial().await.err().unwrap().kind, Kind::Cancelled);
            $ep.shutdown().await;
            assert_eq!($ep.transport_snapshot(), done);
        }};
    }
    match cfg.outbounds()[0].protocol() {
        #[cfg(feature = "transport-hysteria2")]
        OutboundProtocolPlan::Hysteria2(plan) => {
            let ep = crate::hysteria2::Hysteria2OutboundEndpoint::prepare(
                plan,
                crate::quic_endpoint::QuicEndpointPrepareContext {
                    dial_options: None,
                    platform,
                    counters,
                    resolution_backend: None,
                    selector: Arc::new(FirstAddress),
                    general_quic: NativeQuicGeneralPlan::default(),
                    quic_limits: GeneralQuicLimits::default(),
                },
            )
            .unwrap();
            check!(ep);
        }
        #[cfg(feature = "transport-tuic")]
        OutboundProtocolPlan::Tuic(plan) => {
            let ep = crate::tuic::TuicOutboundEndpoint::prepare(
                plan,
                crate::quic_endpoint::QuicEndpointPrepareContext {
                    dial_options: None,
                    platform,
                    counters,
                    resolution_backend: None,
                    selector: Arc::new(FirstAddress),
                    general_quic: NativeQuicGeneralPlan::default(),
                    quic_limits: GeneralQuicLimits::default(),
                },
            )
            .unwrap();
            check!(ep);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn lifecycle_inflight_quic_stops_and_joins_before_port_reuse() {
    for protocol in [
        #[cfg(feature = "transport-hysteria2")]
        "hysteria2",
        #[cfg(feature = "transport-tuic")]
        "tuic",
    ] {
        for end in [End::Stop, End::Caller, End::Revoked, End::DropDial] {
            tokio::time::timeout(Duration::from_secs(5), silent_peer(protocol, end))
                .await
                .expect("shutdown waited for the dial deadline");
        }
    }
}
