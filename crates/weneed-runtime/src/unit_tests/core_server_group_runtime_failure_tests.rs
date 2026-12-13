// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn unexpected_slot_exit_or_listener_error_reaches_the_shared_supervisor() {
    for fatal in [false, true] {
        let (plan, addresses) = prepared_pair();
        let core = plan.start().unwrap();
        let control = core.control();
        let peer = TcpStream::connect(addresses[1]).unwrap();
        wait_for(&control, |c| {
            c.native_vless_server_snapshots()[1].1.active == 1
        });
        let slot = Arc::clone(&lock_recover(&control.shared.state).vless[0].state);
        if fatal {
            slot.raw.accept_failed();
        } else {
            slot.stop.cancel();
        }
        wait_for(&control, |c| {
            c.status().state() == CoreLifecycleState::Stopped
        });
        let report = control.wait().unwrap();
        assert_eq!(
            report.runtime_failure(),
            Some(CoreRuntimeFailure::NativeInboundExited { inbound_index: 0 })
        );
        let Some(crate::VlessServerCoreReport::Group(group)) = report.native_vless_server() else {
            panic!("group report missing")
        };
        assert!(group[0].failed);
        assert!(!group[1].failed);
        assert!(!report.is_clean());
        for (_, snapshot) in control.native_vless_server_snapshots() {
            assert_eq!(snapshot.active, 0);
            assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
            assert!(!snapshot.listener_alive);
        }
        drop((peer, core));
        for address in addresses {
            drop(TcpListener::bind(address).unwrap());
        }
    }
}
