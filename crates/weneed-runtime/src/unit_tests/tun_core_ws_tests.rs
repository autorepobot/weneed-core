// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUN WS packet ingress uses the native dispatcher and live maintenance owner.
use super::*;

const WS_PATH: &str = "/TunWsAcceptance";

fn ws_server() -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let value = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-ws-server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": address.port()},
            "settings": {"users": [{"uuid": UUID}]},
            "transport": {
                "type": "ws",
                "settings": {"path": WS_PATH, "heartbeatIntervalSecs": 1}
            },
            "security": {"type": "none"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"rules": [], "final": "direct"}
    });
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        NoDns,
        FirstAddress,
        platform(),
        policy(),
    )
    .prepare()
    .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "One end-to-end WS flow retains heartbeat, exact payload and owner cleanup evidence"
)]
async fn tun_ws_business_survives_heartbeat_and_joins_packet_transport_and_server() {
    tokio::time::timeout(BOUND, async {
        let server = ws_server();
        let server_address = server.listener_addrs()[0];
        let value = config(
            json!([{
                "tag": "ws",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": server_address.port()},
                "settings": {"uuid": UUID},
                "transport": {
                    "type": "ws",
                    "settings": {"path": WS_PATH, "heartbeatIntervalSecs": 1}
                },
                "security": {"type": "none"}
            }]),
            json!([]),
        );
        let network = platform();
        let prepared = PreparedTunCore::prepare(
            &parse_native_config_json(&value.to_string()).unwrap(),
            NoDns,
            FirstAddress,
            network.clone(),
            policy(),
            None,
        )
        .unwrap();
        let (hub, mut peers) = PacketHub::new(1);
        let core = prepared.start(hub, TunTcpConfig::default()).await.unwrap();
        let (target, target_task) = echo_target().await;
        let (source, link) = peers.pop().unwrap();
        let (owner, mut stream, _) = client(source, link, target);
        let first = payload(32_003, 71);
        let second = payload(48_011, 73);
        echo(&mut stream, &first).await;
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        echo(&mut stream, &second).await;
        stream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, [] as [u8; 0]);
        target_task.await.unwrap();
        wait_finished(&core, 1).await;
        let records = core.drain_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outbound_index, Some(0));
        let TunFlowOutcome::Relayed(report) = &records[0].outcome else {
            panic!("WS TUN dispatch failed: {:?}", records[0]);
        };
        assert_eq!(
            report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        assert_eq!(
            report.counters.uplink.committed_bytes,
            u64::try_from(first.len() + second.len()).unwrap()
        );
        assert_eq!(
            report.counters.downlink.committed_bytes,
            u64::try_from(first.len() + second.len()).unwrap()
        );
        assert!(report.close_error.is_none());
        assert_eq!(network.report().connects_completed(), 1);
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        owner.stop().await.unwrap();
        let server_report = server.shutdown().unwrap();
        assert!(
            server_report.cleanup_failures().is_empty(),
            "{server_report:?}"
        );
        eprintln!("TUN_WS_MAINTENANCE records={records:?} report={report:?}");
    })
    .await
    .unwrap();
}
