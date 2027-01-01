// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The original edit, duplicate writes and receipt reads use real management sockets.
use super::access::{SECONDARY, additional_listener};
use super::support::{BOUND, Reply, Service, TAG, request, with_secret};
use serde_json::{Value, json};

fn detail(service: &Service, id: &str) -> Reply {
    request(
        service.port,
        "GET",
        &format!("/api/v1/operations/detail?operationId={id}"),
        "",
        "",
    )
}

#[test]
fn a_detail_lookup_cannot_fall_back_to_listing() {
    let service = Service::start();
    for id in [".", "..", "a-b_C.5"] {
        let first = service.patch(id, &json!({"name":id}).to_string());
        assert_eq!(first.status, 200, "{first:?}");
        let read = detail(&service, id);
        assert_eq!(read.status, 200, "{read:?}");
        assert_eq!(read.json()["operationId"], id);
    }
    for query in [
        "",
        "?",
        "?operationId=",
        "?operationId=.",
        "/detail",
        "/detail?operationId=",
        "/detail?operationId=.&operationId=.",
        "/detail?operationId=.&pageSize=1",
        "/detail?operationId=%GG",
        "/detail?status=pending",
    ] {
        let invalid = request(
            service.port,
            "GET",
            &format!("/api/v1/operations{query}"),
            "",
            "",
        );
        if matches!(query, "" | "?") {
            assert_eq!(invalid.status, 200, "{invalid:?}");
            assert_eq!(
                invalid.json()["operations"].as_array().expect("list").len(),
                3
            );
        } else {
            assert_eq!(invalid.status, 400, "{query:?} {invalid:?}");
            assert!(invalid.json().get("operations").is_none());
        }
    }
    assert_eq!(detail(&service, "%2E%2E").json()["operationId"], "..");
    assert_eq!(detail(&service, "never").status, 404);
    service.close();
}

#[test]
fn malformed_wait_preferences_do_not_reserve_an_id() {
    let service = Service::start();
    for value in [
        "",
        "100",
        "true",
        "accepted, accepted",
        "accepted\r\nWeneed-Operation-Wait: accepted",
    ] {
        let invalid = request(
            service.port,
            "PATCH",
            &service.path,
            &format!("Weneed-Operation-Id: check\r\nWeneed-Operation-Wait: {value}\r\n"),
            r#"{"name":"not-committed"}"#,
        );
        assert_eq!(invalid.status, 400, "{invalid:?}");
        assert_eq!(invalid.id(), None);
        assert_eq!(invalid.json()["accepted"], false);
        assert_eq!(invalid.json()["retryHint"], "stop");
        assert_eq!(detail(&service, "check").status, 404);
    }
    assert_eq!(service.version(), 1);
    service.close();
}

#[test]
fn a_second_listener_cannot_reset_the_hosts_receipt_limits() {
    let service = Service::with_limits(&json!({
        "maxManagementOperations": 2,
        "maxManagementOperationDetails": 1
    }));
    assert_eq!(service.patch("first", r#"{"name":"one"}"#).status, 200);
    let listener = additional_listener(&service, SECONDARY, false);
    let port = listener.addrs()[0].port();
    let submit = |id: &str, name: &str| {
        with_secret(
            port,
            SECONDARY,
            "PATCH",
            &service.path,
            &format!("Weneed-Operation-Id: {id}\r\n"),
            &json!({"name":name}).to_string(),
        )
    };
    assert_eq!(submit("second", "two").status, 200);
    let rejected = submit("third", "three");
    assert_eq!(rejected.status, 429, "{rejected:?}");
    assert_eq!(rejected.json()["accepted"], false);
    assert_eq!(rejected.json()["code"], "operationCapacityExhausted");
    assert_eq!(rejected.json()["retryHint"], "retrySame");
    assert_eq!(rejected.id(), None);
    let first = detail(&service, "first").json();
    assert_eq!(first["detailsAvailable"], false);
    assert_eq!(first["status"], "succeeded");
    let replay = submit("first", "one");
    assert_eq!(replay.status, 200);
    assert_eq!(replay.json()["detailsAvailable"], false);
    assert_eq!(submit("first", "other").status, 409);
    assert_eq!(service.get().json()["peer"]["name"], "two");
    assert_eq!(service.version(), 3);
    assert!(listener.shutdown());
    service.close();
}

#[test]
fn async_receipt_is_queryable_before_completion_and_keeps_the_failure_category() {
    let service = Service::with_limits(&json!({"maxManagementOperationDetails":1}));
    let bridge = service.core.control().api_bridge().expect("bridge");
    let accounts = bridge.handles().inbound_accounts.expect("manager");
    let device = accounts.peer_owner_for_test(TAG).expect("device");
    let mut events = bridge.event_bus.subscribe(None);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("management test");
    let gate = rt.block_on(async {
        tokio::time::timeout(BOUND, device.hold_device_for_test())
            .await
            .expect("hold bound")
            .expect("running")
    });
    let body = r#"{"name":"stale","expectedConfigGen":1}"#;
    let first = request(
        service.port,
        "PATCH",
        &service.path,
        "Weneed-Operation-Id: async\r\nWeneed-Operation-Wait: accepted\r\n",
        body,
    );
    assert_eq!(first.status, 202, "{first:?}");
    assert_eq!(first.id(), Some("async"));
    assert_eq!(detail(&service, "async").json()["status"], "pending");
    let replay = service.patch("async", body);
    assert_eq!(replay.status, 202);
    let busy = service.patch("other", body);
    assert_eq!(busy.status, 429);
    assert_eq!(busy.json()["accepted"], false);
    assert_eq!(busy.json()["retryHint"], "retrySame");
    assert_eq!(detail(&service, "other").status, 404);
    let changed = bridge
        .generation_state()
        .reserve_reload(Some(1), true)
        .expect("next generation");
    assert_eq!(changed.commit(), 2);
    gate.send(()).expect("allow stale request to complete");
    for state in ["pending", "failed"] {
        let event = rt.block_on(async {
            tokio::time::timeout(BOUND, events.next())
                .await
                .expect("event bound")
        });
        let weneed_platform_net::event_bus::EventDelivery::Event(record) = event else {
            panic!("missing operation change");
        };
        assert_eq!(record.kind, "operationChanged");
        assert_eq!(
            serde_json::from_str::<Value>(&record.data_json).expect("event"),
            json!({"operationId":"async", "status":state})
        );
    }
    for full in [true, false] {
        let read = detail(&service, "async");
        assert_eq!(read.status, 200);
        assert_eq!(read.json()["detailsAvailable"], full);
        assert_eq!(read.json()["code"], "peerOwnerChanged");
        assert_eq!(read.json().get("error").is_some(), full);
        let error = service.patch("async", body);
        assert_eq!(error.id(), Some("async"));
        assert_eq!(error.status, 409);
        assert_eq!(error.json()["code"], "peerOwnerChanged");
        assert_eq!(error.json()["accepted"], true);
        assert_eq!(error.json()["retryHint"], "refreshState");
        assert_eq!(error.json()["detailsAvailable"], full);
        if full {
            assert_eq!(service.patch("new", r#"{"name":"applied"}"#).status, 200);
        }
    }
    assert_eq!(service.version(), 3);
    assert_eq!(service.get().json()["peer"]["name"], "applied");
    service.close();
}
