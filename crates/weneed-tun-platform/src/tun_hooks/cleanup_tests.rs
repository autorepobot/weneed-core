// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify independent cleanup requirements with no operating-system devices.
use super::*;

fn clean() -> TunAuxiliaryShutdownReport {
    TunAuxiliaryShutdownReport {
        background_clean: true,
        cohosted_clean: true,
        dns_ingress_clean: true,
        configured_dns: None,
        configured_dns_joined: true,
        configured_dns_owner: None,
        dispatcher: weneed_stream_transport::socks_types::TcpDispatcherReport::default(),
        registry_entries: 0,
        raw_io: 0,
        native_resources: TunNativeResources::default(),
        #[cfg(feature = "transport-grpc")]
        grpc: None,
        #[cfg(feature = "transport-mkcp")]
        mkcp: None,
        #[cfg(feature = "quic")]
        quic: None,
        #[cfg(feature = "transport-anytls")]
        anytls_pool: Vec::new(),
        #[cfg(feature = "transport-xhttp")]
        xhttp_tcp_clean: true,
    }
}

#[test]
fn cleanup_requires_the_monitor_receipt_and_every_resource_owner() {
    let mut report = clean();
    let mut status = NetworkMonitorStatus {
        stopped: true,
        worker_joined: true,
        ..Default::default()
    };
    assert!(report.audit_cleanup(None).is_ok());
    assert!(report.audit_cleanup(Some(&status)).is_ok());
    status.stopped = false;
    status.worker_joined = false;
    status.worker_panicked = true;
    status.pending_registrations = 1;
    report.registry_entries = 1;
    report.raw_io = 1;
    report.native_resources.pending_reads = 1;
    report.background_clean = false;
    report.cohosted_clean = false;
    report.dns_ingress_clean = false;
    report.configured_dns_joined = false;
    let failed = report
        .audit_cleanup(Some(&status))
        .expect_err("all failed observations");
    assert_eq!(
        failed,
        [
            "monitor.running",
            "monitor.not_joined",
            "monitor.worker_panicked",
            "monitor.pending_registrations",
            "background",
            "cohosted",
            "dns.ingress",
            "dns.owner",
            "registry",
            "raw_io",
            "native_resources"
        ]
    );
}

#[test]
#[cfg(all(
    feature = "transport-xhttp",
    feature = "transport-grpc",
    feature = "transport-anytls",
    feature = "transport-mkcp",
    feature = "quic"
))]
fn transport_receipts_survive_an_otherwise_clean_join() {
    let mut report = clean();
    report.xhttp_tcp_clean = false;
    report.grpc = Some(weneed_protocols::grpc_client::GrpcClientSnapshot {
        pending_stream_reservations: 1,
        ..Default::default()
    });
    report.mkcp = Some(crate::mkcp::MkcpClientSnapshot {
        started: 1,
        ..Default::default()
    });
    report.quic = Some(weneed_protocols::QuicTransportSnapshot {
        retiring_connections: 1,
        ..Default::default()
    });
    report
        .anytls_pool
        .push(weneed_protocols::anytls_client::AnyTlsPoolSnapshot {
            outbound_index: 0,
            physical_started: 1,
            physical_io_joined: 0,
            task_panics: 0,
            task_cancellations: 0,
            idle_shutdown_failures: 0,
            idle_worker_running: false,
            sessions: Vec::new(),
        });
    assert_eq!(
        report
            .audit_cleanup(None)
            .expect_err("incomplete transports"),
        ["xhttp", "grpc", "anytls", "mkcp", "quic"]
    );
}
