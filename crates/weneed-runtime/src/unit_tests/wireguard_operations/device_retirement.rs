// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Close the real device inside the first operation notification.
use super::super::peer_publication::pause_when_notified;
use super::support::{BOUND, Service, TAG, request};
use crate::inbound_accounts::InboundAccountError;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use weneed_config_adapter::ApiUserPatchRequest;
use weneed_platform_net::event_bus::EventDelivery;

#[derive(Clone, Copy)]
enum Retirement {
    BeforeSubmission,
    AfterReservation,
}

fn observe(timing: Retirement, kick: bool) {
    let service = Service::start();
    let bridge = service.core.control().api_bridge().expect("live bridge");
    let manager = bridge.handles().inbound_accounts.expect("peer manager");
    let owner = manager.peer_owner_for_test(TAG).expect("device");
    let weak_owner = Arc::downgrade(&owner);
    let weak_manager = Arc::downgrade(&manager);
    let controller = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("observer runtime");
    let port = service.port;
    let path = if kick {
        format!("{}/kick", service.path)
    } else {
        service.path.clone()
    };
    let method = if kick { "POST" } else { "PATCH" };
    let body = if kick {
        ""
    } else {
        r#"{"name":"never-applied"}"#
    };
    let headers = "Weneed-Operation-Id: retirement\r\nWeneed-Operation-Wait: accepted\r\n";
    let before = bridge.event_bus.current_seq();
    let submit = || request(port, method, &path, headers, body);
    let drain = || {
        controller.block_on(async {
            tokio::time::timeout(BOUND, owner.stop_and_drain(BOUND))
                .await
                .expect("bound device drain")
        })
    };
    let reply = if matches!(timing, Retirement::AfterReservation) {
        let mut subscription = bridge.event_bus.subscribe(None);
        let mut event = Box::pin(subscription.next());
        let notified = pause_when_notified(event.as_mut());
        std::thread::scope(|scope| {
            let http = scope.spawn(submit);
            let resume = notified
                .recv_timeout(BOUND)
                .expect("entered pending notification");
            let clean = drain();
            let mut terminals = bridge.event_bus.subscribe(None);
            let mut terminal = Box::pin(terminals.next());
            let announced = pause_when_notified(terminal.as_mut());
            resume.send(()).expect("resume request");
            let finish = announced.recv_timeout(BOUND).expect("terminal publication");
            let account = service.path.rsplit('/').next().expect("account");
            let later =
                manager.prepare_endpoint_patch(TAG, account, &ApiUserPatchRequest::default());
            finish.send(()).expect("complete publication");
            let response = http.join().expect("accepted HTTP call");
            assert!(matches!(later, Err(InboundAccountError::DeviceUnavailable)));
            assert!(clean, "device drain must complete before resuming send");
            let observed = event.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(
                matches!(observed, Poll::Ready(EventDelivery::Event(e)) if e.kind == "operationChanged")
            );
            response
        })
    } else {
        assert!(drain(), "close before the request starts");
        submit()
    };
    let detail = request(
        port,
        "GET",
        "/api/v1/operations/detail?operationId=retirement",
        "",
        "",
    );
    let repeated = submit();
    let follow = service.patch("fresh", r#"{"name":"after-drain"}"#);
    let state = detail.json();
    let after = bridge.event_bus.current_seq();
    let unchanged = service.version() == 1;
    drop((owner, manager, bridge));
    service.close();
    let retained = weak_owner.strong_count();
    let retained_manager = weak_manager.strong_count();
    assert!(unchanged);
    assert_eq!(
        follow.status, 503,
        "a fresh edit must reach the unavailable device"
    );
    assert_eq!(reply.status, 503);
    assert_eq!(repeated.status, 503);
    assert_eq!(repeated.id(), reply.id());
    match timing {
        Retirement::AfterReservation => {
            assert_eq!(reply.id(), Some("retirement"));
            assert_eq!(detail.status, 200);
            assert_eq!(state["status"], "unknown");
            assert_eq!(reply.json()["accepted"], true);
            assert_eq!(repeated.json(), reply.json());
            assert_eq!(after - before, 2, "one acceptance and one terminal event");
        }
        Retirement::BeforeSubmission => {
            assert_eq!(detail.status, 404);
            assert!(reply.id().is_none());
            assert_eq!(reply.json()["accepted"], false);
            assert_eq!(after, before);
        }
    }
    assert_eq!((retained, retained_manager), (0, 0));
}

#[test]
fn closed_before_preparation_releases_every_owner() {
    observe(Retirement::BeforeSubmission, false);
}

#[test]
fn actor_exits_after_patch_reservation_before_queue_delivery() {
    observe(Retirement::AfterReservation, false);
}

#[test]
fn actor_exits_after_kick_reservation_before_queue_delivery() {
    observe(Retirement::AfterReservation, true);
}
