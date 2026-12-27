// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive both transports with the same policy and independent packet owners.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{UdpEchoServer, test_platform, test_policy};
use serde_json::json;
use tokio::time::{MissedTickBehavior, timeout};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PreparedTunCore, TunCore, TunUdpConfig, TunUdpEnd};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};

#[path = "tcp_idle.rs"]
mod tcp_idle;

const BOUND: Duration = Duration::from_secs(30);
const SOURCE: Ipv4Addr = Ipv4Addr::new(172, 19, 0, 1);
const MTU: usize = 1500;

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("literal only"))
    }
}

async fn start_tun(explicit_udp_idle: Option<u64>) -> (TunCore, MemoryPacketIo) {
    let mut cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {
                "connIdleTimeoutSecs": 300, "udpIdleTimeoutSecs": 0,
                "profiles": {
                    "tun-policy": {
                        "connIdleTimeoutSecs": 1, "udpIdleTimeoutSecs": 0,
                        "rateLimit": {"uploadBytesPerSec": 64, "uploadBurstBytes": 64}
                    },
                    "outbound-udp": {"udpIdleTimeoutSecs": 1}
                }
            }
        },
        "inbound": [{
            "tag": "tun-in", "protocol": "tun", "policy": "tun-policy",
            "settings": {
                "address": ["172.19.0.1/30"], "mtu": MTU,
                "dns": {"mode": "disabled"}
            }
        }],
        "outbound": [{"tag": "direct-tight", "protocol": "direct", "policy": "outbound-udp"}],
        "route": {"final": "direct-tight"}
    });
    if let Some(seconds) = explicit_udp_idle {
        cfg["inbound"][0]["settings"]["udpTimeoutSecs"] = json!(seconds);
    }
    let plan = parse_native_config_json(&cfg.to_string()).expect("TUN policy configuration");
    let (dev, app) = MemoryPacketIo::pair(MTU, 64).expect("packet link");
    let prepared = PreparedTunCore::prepare(
        &plan,
        NoDns,
        FirstAddress,
        test_platform(),
        test_policy(),
        None,
    )
    .expect("prepare policy core");
    let core = timeout(
        BOUND,
        prepared.start_with_udp(dev, TunTcpConfig::default(), TunUdpConfig::default()),
    )
    .await
    .expect("bounded policy startup")
    .expect("start policy core");
    (core, app)
}

async fn inject(link: &mut MemoryPacketIo, datagram: &UdpDatagram) {
    let packet = encode_udp_packet(datagram, MTU).expect("encode test datagram");
    timeout(BOUND, async {
        loop {
            match link.try_send(&packet) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => tokio::task::yield_now().await,
                Err(e) => panic!("TUN UDP injection failed: {e}"),
            }
        }
    })
    .await
    .expect("bounded UDP injection");
}

async fn verify_echo(core: &TunCore, app: &mut MemoryPacketIo, datagram: &UdpDatagram) {
    inject(app, datagram).await;
    let packet = timeout(BOUND, async {
        loop {
            if let Some(packet) = app.try_recv().expect("receive UDP echo") {
                return packet;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|e| panic!("missing UDP echo: {e}, {:?}", core.udp_snapshot()));
    let reply = decode_udp_packet(&packet, MTU).expect("decode echo");
    assert_eq!(reply.payload, datagram.payload);
}

#[tokio::test]
async fn tun_udp_inherited_idle_respects_outbound_limit_during_rate_drops() {
    assert_eq!(
        TunUdpConfig::default().idle_timeout,
        Duration::from_secs(300)
    );
    TunUdpConfig {
        idle_timeout: Duration::ZERO,
        ..TunUdpConfig::default()
    }
    .validate()
    .expect("unlimited UDP idle is valid");
    let echo = UdpEchoServer::start();
    let (control, mut control_link) = start_tun(Some(0)).await;
    let (core, mut app) = start_tun(None).await;
    let mut datagram = UdpDatagram {
        source: SocketAddr::from((SOURCE, 41001)),
        destination: echo.addr(),
        payload: b"tun-udp-ok".to_vec(),
    };
    // Both flows use the same outbound. Only the explicit TUN timeout takes priority.
    verify_echo(&control, &mut control_link, &datagram).await;
    verify_echo(&core, &mut app, &datagram).await;

    // Keep supplying over-budget traffic until the original session expires.
    // A limiter that refreshed the session on drops would never reach this state.
    datagram.payload = vec![0xef; 200];
    let mut ticks = tokio::time::interval(Duration::from_millis(250));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut sent = 0;
    let result = timeout(BOUND, async {
        loop {
            ticks.tick().await;
            let state = core.udp_snapshot();
            if state.idle_expirations > 0 && sent >= 6 {
                break;
            }
            inject(&mut app, &datagram).await;
            sent += 1;
        }
        loop {
            let state = core.udp_snapshot();
            if state.admitted_datagrams == sent + 1
                && state.active_sessions == 0
                && state.tasks_started == state.tasks_joined
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    datagram.payload = b"control-still-alive".to_vec();
    verify_echo(&control, &mut control_link, &datagram).await;
    let control_state = control.udp_snapshot();
    let hits = Arc::clone(&echo.hits);
    drop(echo);
    let control_report = timeout(BOUND, control.stop())
        .await
        .expect("bounded control shutdown")
        .expect("join control owner");
    let report = timeout(BOUND, core.stop())
        .await
        .expect("bounded UDP shutdown")
        .expect("join UDP owner");
    assert!(
        result.is_ok() && report.cleanup_clean,
        "sent={sent}, {result:?}, {report:?}"
    );
    let snap = report.udp.snapshot;
    assert_eq!(
        (
            snap.sent_datagrams,
            snap.received_datagrams,
            snap.failed_sessions
        ),
        (1, 1, 0),
        "{report:?}"
    );
    assert_eq!(
        hits.load(Ordering::Acquire),
        3,
        "only the three positive echoes"
    );
    assert!(control_report.cleanup_clean, "{control_report:?}");
    assert_eq!(
        (
            control_state.tasks_started,
            control_state.active_sessions,
            control_state.idle_expirations,
            control_state.sent_datagrams
        ),
        (1, 1, 0, 2),
        "{control_report:?}"
    );
    assert!(
        report
            .udp
            .records
            .iter()
            .any(|r| r.sent_datagrams == 1 && r.end == TunUdpEnd::Idle),
        "{report:?}"
    );
}
