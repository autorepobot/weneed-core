// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pin the terminal notification after publication but before the caller
//! receives its one-shot result. The ledger is already authoritative.
use super::super::peer_publication::pause_when_notified;
use super::support::{BOUND, Service, TAG, request};
use std::task::{Context, Poll, Waker};
use weneed_platform_net::event_bus::EventDelivery;

#[test]
fn a_blocked_terminal_notification_does_not_turn_a_known_success_into_a_pending_response() {
    let service = Service::start();
    let port = service.port;
    let bridge = service.core.control().api_bridge().expect("bridge");
    let owner = bridge
        .handles()
        .inbound_accounts
        .expect("manager")
        .peer_owner_for_test(TAG)
        .expect("device");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("observer");
    let gate = rt.block_on(async {
        tokio::time::timeout(BOUND, owner.hold_device_for_test())
            .await
            .expect("command barrier")
            .expect("running")
    });
    let mut events = bridge.event_bus.subscribe(None);
    let path = service.path.clone();
    let (details, reply) = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let response = request(
                port,
                "PATCH",
                &path,
                "Weneed-Operation-Id: notified\r\n",
                r#"{"name":"confirmed"}"#,
            );
            tx.send(response).expect("deliver HTTP response");
        });
        let pending = rt.block_on(async {
            tokio::time::timeout(BOUND, events.next())
                .await
                .expect("pending")
        });
        assert!(matches!(pending,EventDelivery::Event(e) if e.kind=="operationChanged"));
        let mut business = Box::pin(events.next());
        let before = pause_when_notified(business.as_mut());
        gate.send(()).expect("run the device");
        let release_business = before.recv_timeout(BOUND).expect("business event");
        let delivered = business
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(delivered,Poll::Ready(EventDelivery::Event(e)) if e.kind=="userMutation"));
        drop(business);
        let mut terminal = Box::pin(events.next());
        let notified = pause_when_notified(terminal.as_mut());
        release_business.send(()).expect("publish receipt");
        let release = notified.recv_timeout(BOUND).expect("terminal event");
        let details = request(
            port,
            "GET",
            "/api/v1/operations/detail?operationId=notified",
            "",
            "",
        );
        let reply = rx
            .recv_timeout(BOUND)
            .expect("response at original wait deadline");
        release.send(()).expect("release device publisher");
        (details, reply)
    });
    let version = service.version();
    service.close();
    eprintln!(
        "visible_status={} response={} generation={version}",
        details.json()["status"],
        reply.status
    );
    assert_eq!(details.json()["status"], "succeeded");
    assert_eq!(details.json()["configGen"], 2);
    assert_eq!(reply.id(), Some("notified"));
    assert_eq!(reply.status, 200);
    assert_eq!(reply.json()["configGen"], 2);
    assert_eq!(version, 2);
}
