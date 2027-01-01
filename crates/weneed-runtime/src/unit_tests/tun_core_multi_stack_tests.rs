// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Device shutdown must retain faults from non-primary packet actors.
use super::*;
use std::sync::atomic::AtomicBool;
use tokio::sync::Notify;
use weneed_tun_platform::tun_core::{TunDeviceRuntimeSpec, TunDnsConfig, TunUdpConfig};

#[path = "tun_handoff_failures.rs"]
mod handoff_failures;

#[derive(Default)]
struct PacketProbe {
    fail: AtomicBool,
    access: AtomicUsize,
    closes: AtomicUsize,
    closed: Notify,
}

struct TestDevice(Arc<PacketProbe>);

impl PacketIo for TestDevice {
    fn mtu(&self) -> usize {
        MTU
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.0.access.fetch_add(1, Ordering::Relaxed);
        if self.0.fail.load(Ordering::Acquire) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(None)
    }

    fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
        self.0.access.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn close(&mut self) {
        self.0.closes.fetch_add(1, Ordering::AcqRel);
        self.0.closed.notify_one();
    }
}

#[tokio::test]
async fn tun_secondary_backend_error_survives_clean_primary_shutdown() {
    for secondary in ["weneed", "smoltcp"] {
        let mut config = direct_config();
        let mut sibling = config["inbound"][0].clone();
        sibling["tag"] = json!("other");
        sibling["settings"]["address"] = json!(["198.19.0.1/16"]);
        sibling["settings"]["stack"] = json!(secondary);
        config["inbound"]
            .as_array_mut()
            .expect("TUN inbounds")
            .push(sibling);
        let plan = parse_native_config_json(&config.to_string()).expect("multi-stack TUN plan");
        let prepared =
            PreparedTunCore::prepare(&plan, NoDns, FirstAddress, platform(), policy(), None)
                .expect("prepare two packet actors");
        let probes = [
            Arc::new(PacketProbe::default()),
            Arc::new(PacketProbe::default()),
        ];
        let specs = plan
            .tuns()
            .iter()
            .zip(&probes)
            .map(|(tun, probe)| TunDeviceRuntimeSpec {
                io: Box::new(TestDevice(Arc::clone(probe))),
                tun: tun.clone(),
                tcp_config: TunTcpConfig::default(),
                udp_config: TunUdpConfig::default(),
                dns_config: TunDnsConfig::default(),
            })
            .collect();
        let core = tokio::time::timeout(BOUND, prepared.start_multi_tun(specs))
            .await
            .expect("bounded startup")
            .expect("both actors ready");
        assert_eq!(core.device_stack_snapshots().len(), 2);
        assert!(!core.network_authority().snapshot().stopped);
        probes[1].fail.store(true, Ordering::Release);
        let closed = tokio::time::timeout(BOUND, probes[1].closed.notified()).await;
        let fenced = core.network_authority().snapshot().stopped;
        let snapshots = core.device_stack_snapshots();
        let report = tokio::time::timeout(BOUND, core.stop())
            .await
            .expect("bounded packet owner shutdown")
            .expect("join multi-stack owner");
        assert!(
            closed.is_ok() && fenced,
            "{secondary}: {snapshots:?} {report:?}"
        );
        assert_eq!(
            report.packet_error,
            Some(io::ErrorKind::PermissionDenied),
            "{report:?}"
        );
        assert!(!report.cleanup_clean, "{report:?}");
        let primary = report.stack.as_ref().expect("successful primary report");
        assert_eq!(primary.exit_error, None);
        assert!(primary.snapshot.backend_closed && !primary.snapshot.actor_alive);
        assert_eq!(
            (
                report.registry_entries,
                report.raw_io,
                report.network_active_leases
            ),
            (0, 0, 0)
        );
        assert_eq!(report.snapshot.tasks_started, report.snapshot.tasks_joined);
        assert_eq!(report.snapshot.task_panics, 0);
        for probe in &probes {
            assert_eq!(probe.closes.load(Ordering::Acquire), 1, "{secondary}");
        }
    }
}
