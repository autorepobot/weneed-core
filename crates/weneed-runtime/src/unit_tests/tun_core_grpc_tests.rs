// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUN TCP cancellation retains the shared, existing gRPC physical owner.
use super::*;
use crate::{GrpcCorePolicy, VlessServerCoreReport};

const SERVICE: &str = "/TunTcpAcceptance/Upload|Shared";

fn grpc_server() -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let value = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "tun-grpc-server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": address.port()},
            "settings": {"users": [{"uuid": UUID}]},
            "transport": {
                "type": "grpc",
                "settings": {"serviceName": SERVICE}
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
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
    .prepare()
    .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "One end-to-end transaction retains the same gRPC parent through stream reset, sibling traffic, reuse and final owner cleanup"
)]
async fn tun_grpc_one_flow_rst_preserves_sibling_parent_and_new_flow_reuses_connection() {
    tokio::time::timeout(BOUND, async {
        let server = grpc_server();
        let server_address = server.listener_addrs()[0];
        let value = config(
            json!([{
                "tag": "grpc",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": server_address.port()},
                "settings": {"uuid": UUID},
                "transport": {
                    "type": "grpc",
                    "settings": {
                        "serviceName": "/TunTcpAcceptance/Upload",
                        "authority": "authority.tun-tcp.invalid",
                        "multiMode": false
                    }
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
            policy().with_grpc(GrpcCorePolicy {
                max_connections: 1,
                max_streams_per_connection: 8,
                ..GrpcCorePolicy::strict()
            }),
            None,
        )
        .unwrap();
        let (hub, mut peers) = PacketHub::new(3);
        let core = prepared.start(hub, TunTcpConfig::default()).await.unwrap();
        let (cancelled_target, cancelled_task) = echo_target().await;
        let (healthy_target, healthy_task) = echo_target().await;
        let (cancelled_source, cancelled_link) = peers.pop().unwrap();
        let (healthy_source, healthy_link) = peers.pop().unwrap();
        let (cancelled_owner, mut cancelled, reset) =
            client(cancelled_source, cancelled_link, cancelled_target);
        let (healthy_owner, mut healthy, _) = client(healthy_source, healthy_link, healthy_target);
        echo(&mut cancelled, b"grpc-flow-to-reset").await;
        echo(&mut healthy, b"grpc-sibling-before-reset").await;
        let live_grpc = core.grpc_snapshot().unwrap();
        assert_eq!(live_grpc.physical_connections, 1);
        assert_eq!(live_grpc.active_streams, 2);
        let retained_monitor = core.grpc_monitor_for_test().unwrap();
        assert_eq!(network.report().connects_completed(), 1);
        reset.abort();
        cancelled_task.await.unwrap();
        wait_finished(&core, 1).await;
        assert_eq!(core.snapshot().active, 1);
        echo(&mut healthy, b"grpc-sibling-after-reset").await;
        let upload = payload(70_003, 41);
        let reply = payload(79_111, 43);
        let (reused_target, reused_task) = after_upload_eof(upload.clone(), reply.clone()).await;
        let (reused_source, reused_link) = peers.pop().unwrap();
        let (reused_owner, reused, _) = client(reused_source, reused_link, reused_target);
        exchange(reused, &upload, &reply).await;
        reused_task.await.unwrap();
        echo(&mut healthy, b"grpc-sibling-after-new-flow").await;
        assert_eq!(
            network.report().connects_completed(),
            1,
            "all RPCs must reuse the physical parent"
        );
        healthy.shutdown().await.unwrap();
        let mut tail = Vec::new();
        healthy.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, [] as [u8; 0]);
        healthy_task.await.unwrap();
        wait_finished(&core, 3).await;
        let records = core.drain_records();
        assert_eq!(records.len(), 3);
        let parent = records
            .iter()
            .find_map(|record| match &record.outcome {
                TunFlowOutcome::Relayed(report) => report.io.grpc_parent_generation,
                _ => None,
            })
            .expect("actual gRPC parent generation");
        for record in &records {
            assert_eq!(record.outbound_index, Some(0));
            let TunFlowOutcome::Relayed(report) = &record.outcome else {
                panic!("gRPC dispatch failed: {record:?}");
            };
            assert_eq!(report.io.grpc_parent_generation, Some(parent));
            if record.destination == std::net::SocketAddr::V4(cancelled_target) {
                assert_eq!(
                    report.result,
                    Ok(AsyncRawSocksSessionTermination::Cancelled)
                );
            } else {
                assert_eq!(
                    report.result,
                    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                );
                assert!(matches!(
                    report.upload_end,
                    Some(crate::VlessRawUploadEnd::GrpcRequestEndStream { .. })
                ));
            }
        }
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        let grpc = report.grpc.unwrap();
        assert_eq!(retained_monitor.snapshot(), grpc);
        assert_eq!(grpc.h2_connections_created, 1);
        assert_eq!(grpc.streams_opened, 3);
        assert!(grpc.active_streams_peak >= 2);
        assert_eq!(
            (
                grpc.physical_connections,
                grpc.active_streams,
                grpc.pending_admission
            ),
            (0, 0, 0)
        );
        assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_finished);
        assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
        cancelled_owner.stop().await.unwrap();
        healthy_owner.stop().await.unwrap();
        reused_owner.stop().await.unwrap();
        let server_report = server.shutdown().unwrap();
        assert!(
            server_report.cleanup_failures().is_empty(),
            "{server_report:?}"
        );
        let Some(VlessServerCoreReport::Grpc(server_grpc)) = server_report.native_vless_server()
        else {
            panic!("actual gRPC server report missing: {server_report:?}");
        };
        assert_eq!(server_grpc.parents_accepted, 1);
        assert_eq!(server_grpc.requests_received, 3);
        assert_eq!(server_grpc.requests_rejected, 0);
        assert_eq!(server_grpc.parents_active, 0);
        assert_eq!(
            server_grpc.parent_tasks_started,
            server_grpc.parent_tasks_joined
        );
        assert_eq!(server_grpc.first_rpc_identities.len(), 3);
        let server_parent = server_grpc.first_rpc_identities[0].0;
        assert!(
            server_grpc
                .first_rpc_identities
                .iter()
                .all(|(generation, _)| *generation == server_parent)
        );
        eprintln!("TUN_GRPC_PARENT client={report:?} records={records:?} server={server_grpc:?}");
    })
    .await
    .unwrap();
}
