// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The shared classifier can outlive the supervisor through a TCP flow guard.
use super::*;

#[tokio::test(flavor = "current_thread")]
async fn shutdown_retires_udp_classification_even_if_a_reader_outlives_the_worker() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let shared = Arc::new(WeneedWgShared::new(1));
        let (commands, cmd_rx) = mpsc::channel(2);
        let (stop, stop_rx) = watch::channel(false);
        let stack = Arc::new(RwLock::new(None));
        let telemetry = Arc::new(WeneedStackTelemetry::new(
            0,
            CongestionAlgorithm::Bbr,
            Arc::clone(&stack),
        ));
        let state = SupervisorArgs {
            cfg: Arc::new(WgStackConfig::default()),
            local_v4: Some(Ipv4Addr::new(10, 55, 0, 1)),
            local_v6: None,
            local_ips: HashSet::from([[10, 55, 0, 1].into()]),
            stack,
            telemetry,
            shared: Arc::clone(&shared),
            rx_wake: Arc::default(),
            cmd_notify: Arc::default(),
            cmd_rx,
            tunnel_egress_tx: mpsc::channel(1).0,
            tcp_listener: None,
            accepted_tcp: mpsc::channel(1).0,
            udp_netstack: None,
            accepted_udp: mpsc::channel(1).0,
            icmp_netstack: None,
            accepted_icmp: mpsc::channel(1).0,
            stop_rx,
        };
        let worker = tokio::spawn(run_weneed_wg_supervisor(state));
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(StackCmd::OpenOutboundUdp { reply_tx })
            .await
            .expect("admit");
        let (guard, _, _, mut replies) = reply_rx.await.expect("reply").expect("bind");
        let port = guard.port();
        assert!(shared.has_outbound_udp_port(port));
        stop.send_replace(true);
        worker.await.expect("supervisor stopped");
        assert!(replies.recv().await.is_none());
        assert!(commands.is_closed());
        assert!(
            !shared.has_outbound_udp_port(port),
            "stale shared registration after shutdown"
        );
        drop(guard);
    })
    .await
    .expect("supervisor stop");
}
