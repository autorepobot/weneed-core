// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::core_host_raw_native::RawCoreTestFault;
use std::net::UdpSocket;

#[test]
fn udp_task_is_joined_on_startup_unwind_and_normal_shutdown() {
    for fail in [true, false] {
        let reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve listener");
        let address = reservation.local_addr().expect("UDP address");
        let config = serde_json::json!({
            "general": {"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"dg","protocol":"direct","listen":{
                "address":"127.0.0.1","port":address.port(),"networks":["udp"]
            }, "settings":{"overrideTargets":["127.0.0.1:5353"]}}],
            "outbound":[{"tag":"local","protocol":"direct"}],
            "route":{"final":"local"}
        });
        let poll = Duration::from_millis(10);
        let bound = Duration::from_secs(30);
        let handshake = crate::SocksHandshakePolicy::new(bound, poll).expect("handshake limits");
        let session =
            crate::SocksSessionPolicy::new(handshake, bound, poll).expect("session policy");
        let listener =
            crate::SocksListenerPolicy::new(1, 2, poll, bound, session).expect("listener");
        let plan = ConfiguredCoreInstanceBuilder::new(
            parse_native_config_json(&config.to_string()).expect("UDP config"),
            FirstAddress,
            PlatformNetwork::default(),
            CoreHostPolicy::new(1, listener, poll, poll, bound).expect("UDP host"),
        )
        .prepare()
        .expect("UDP plan");
        drop(reservation);
        let report = if fail {
            let error = plan
                .with_native_raw_test_fault(RawCoreTestFault::AfterListeners)
                .start()
                .expect_err("injected failure before readiness");
            Arc::clone(error.report())
        } else {
            plan.start()
                .expect("start UDP")
                .shutdown()
                .expect("stop UDP")
        };
        let raw = report.native_raw_socks().expect("UDP owner receipt");
        assert_eq!(raw.snapshot.owner_panics, usize::from(fail));
        let tasks = raw.listener_tasks;
        assert!(tasks.clean() && tasks.started >= 1, "{tasks:?}");
        assert!(raw.resource_cleanup_clean, "{raw:?}");
        assert_eq!(report.is_clean(), !fail, "{report:?}");
        drop(UdpSocket::bind(address).expect("the listener released its port"));
    }
}
