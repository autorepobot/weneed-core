// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify the transition sequence on two real transports, including replays.
use super::{
    Client, KICK, Message, PATCH, Service, TAG, get_http, json, rename, request, run, target,
};
use serde_json::Value;

fn changed(value: &Value, id: &str, status: &str) {
    assert_eq!(value["kind"], "operationChanged");
    assert_eq!(value["data"], json!({"operationId":id,"status":status}));
}

#[test]
fn grpc_timeout_is_not_a_terminal_event_and_the_original_device_can_still_finish() {
    let service = Service::start();
    let manager = service
        .core
        .control()
        .api_bridge()
        .expect("bridge")
        .handles()
        .inbound_accounts
        .expect("manager");
    let owner = manager.peer_owner_for_test(TAG).expect("device");
    run(async {
        let mut writer = Client::connect(service.port).await;
        let mut reader = Client::connect(service.port).await;
        let mut feed = reader.events(Message::default()).await;
        let gate = owner.hold_device_for_test().await.expect("hold device");
        let body = r#"{"name":"delayed"}"#;
        let first = writer
            .call(PATCH, &["late-rpc"], rename(&service, "delayed"))
            .await;
        assert_eq!(first.code, 0);
        assert_eq!(first.fields.text(2), Some("pending"));
        assert_eq!(first.id.as_deref(), Some("late-rpc"));
        let pending = feed.next().await;
        changed(&pending, "late-rpc", "pending");
        assert_eq!(get_http(&service, "late-rpc")["status"], "pending");
        let second = service.patch("late-rpc", body);
        assert_eq!(second.status, 202);
        assert_eq!(second.id(), Some("late-rpc"));
        assert_eq!(second.json()["status"], "pending");
        let in_flight = writer
            .call(PATCH, &["late-rpc"], rename(&service, "delayed"))
            .await;
        assert_eq!(in_flight.code, 0);
        assert_eq!(in_flight.id.as_deref(), Some("late-rpc"));
        assert_eq!(in_flight.fields.text(2), Some("pending"));
        assert!(in_flight.fields.nested(4).is_none());
        assert!(reader.lookup("late-rpc").await.fields.integer(9).is_none());
        assert_eq!(service.version(), 1);
        let rejected = writer
            .call(PATCH, &["blocked"], rename(&service, "delayed"))
            .await;
        assert_eq!(rejected.code, 8);
        assert_eq!(rejected.accepted, Some(false));
        assert_eq!(rejected.error_code.as_deref(), Some("peerDeviceBusy"));
        assert_eq!(rejected.retry_hint.as_deref(), Some("retrySame"));
        assert!(rejected.id.is_none());
        assert_eq!(reader.lookup("blocked").await.code, 5);
        gate.send(()).expect("release late result");
        let mutation = feed.next().await;
        assert_eq!(mutation["kind"], "userMutation");
        let final_event = feed.next().await;
        changed(&final_event, "late-rpc", "succeeded");
        assert_eq!(get_http(&service, "late-rpc")["configGen"], 2);
        assert_eq!(reader.lookup("late-rpc").await.fields.integer(9), Some(0));
        let seq = service
            .core
            .control()
            .api_bridge()
            .expect("bridge")
            .event_bus
            .current_seq();
        assert_eq!(service.patch("late-rpc", body).json()["configGen"], 2);
        let late = writer
            .call(PATCH, &["late-rpc"], rename(&service, "delayed"))
            .await;
        assert_eq!(late.code, 0);
        let result = late.fields.nested(4).expect("late result");
        assert_eq!(result.integer(6), Some(0));
        assert_eq!(result.nested(7).expect("peer").text(2), Some("delayed"));
        assert_eq!(
            service
                .core
                .control()
                .api_bridge()
                .expect("bridge")
                .event_bus
                .current_seq(),
            seq
        );
        feed.close();
        let resume = Message::default()
            .text(1, pending["bootId"].as_str().expect("event epoch"))
            .integer(2, pending["seq"].as_u64().expect("event seq"));
        let mut again = reader.events(resume).await;
        assert_eq!(again.next().await, mutation);
        assert_eq!(again.next().await, final_event);
        again.close();
        reader.close().await;
        writer.close().await;
    });
    service.close();
}

#[test]
fn a_definitive_failure_keeps_the_id_and_can_be_queried_and_retried_from_http() {
    let service = Service::start();
    let bridge = service.core.control().api_bridge().expect("bridge");
    let manager = bridge.handles().inbound_accounts.expect("manager");
    let owner = manager.peer_owner_for_test(TAG).expect("device");
    run(async {
        let mut client = Client::connect(service.port).await;
        let mut feed = client.events(Message::default()).await;
        let gate = owner.hold_device_for_test().await.expect("hold device");
        let body = r#"{"name":"cannot-commit","expectedConfigGen":1}"#;
        let issued = client.call(
            PATCH,
            &["refused"],
            rename(&service, "cannot-commit").integer(4, 1),
        );
        let control = async {
            changed(&feed.next().await, "refused", "pending");
            assert_eq!(get_http(&service, "refused")["status"], "pending");
            assert_eq!(
                bridge
                    .generation_state()
                    .reserve_reload(Some(1), true)
                    .expect("new owner")
                    .commit(),
                2
            );
            gate.send(()).expect("device rechecks version");
        };
        let (failure, ()) = tokio::join!(issued, control);
        assert_eq!(failure.code, 10);
        assert_eq!(failure.accepted, Some(true));
        assert_eq!(failure.error_code.as_deref(), Some("peerOwnerChanged"));
        assert_eq!(failure.retry_hint.as_deref(), Some("refreshState"));
        assert_eq!(failure.id.as_deref(), Some("refused"));
        changed(&feed.next().await, "refused", "failed");
        let detail = client.lookup("refused").await;
        assert_eq!(detail.fields.text(2), Some("failed"));
        assert_eq!(detail.fields.text(13), Some("peerOwnerChanged"));
        assert!(
            detail
                .fields
                .text(12)
                .expect("safe reason")
                .contains("generation")
        );
        assert!(detail.fields.integer(9).is_none());
        let replay = service.patch("refused", body);
        assert_eq!(replay.status, 409);
        assert_eq!(replay.id(), Some("refused"));
        assert_eq!(get_http(&service, "refused")["status"], "failed");
        assert_eq!(service.get().json()["peer"]["name"], "original");
        feed.close();
        client.close().await;
    });
    service.close();
}

#[test]
fn lost_device_envelope_is_unknown_on_both_transports_and_not_an_absent_record() {
    let service = Service::start();
    let bridge = service.core.control().api_bridge().expect("bridge");
    let manager = bridge.handles().inbound_accounts.expect("manager");
    let owner = manager.peer_owner_for_test(TAG).expect("device");
    run(async {
        let mut client = Client::connect(service.port).await;
        let mut feed = client.events(Message::default()).await;
        let (ready, waiting) = tokio::sync::oneshot::channel();
        let submit = async {
            waiting.await.expect("controlled mailbox installed");
            client.call(KICK, &["lost"], target(&service)).await
        };
        let (outcome, abandoned) =
            tokio::join!(submit, owner.abandon_accepted_peer_for_test(ready));
        assert!(abandoned);
        assert_eq!(outcome.code, 2);
        assert_eq!(outcome.id.as_deref(), Some("lost"));
        changed(&feed.next().await, "lost", "pending");
        changed(&feed.next().await, "lost", "unknown");
        let observed = get_http(&service, "lost");
        assert_eq!(observed["status"], "unknown");
        assert!(observed.get("kickedSessions").is_none());
        let detail = client.lookup("lost").await;
        assert_eq!(detail.fields.text(2), Some("unknown"));
        assert!(detail.fields.integer(9).is_none());
        let prior = bridge.event_bus.current_seq();
        let attempted = request(
            service.port,
            "POST",
            &format!("{}/kick", service.path),
            "Weneed-Operation-Id: lost\r\n",
            "",
        );
        assert_eq!(attempted.status, 503);
        assert_eq!(attempted.json()["status"], "unknown");
        assert_eq!(attempted.json()["retryHint"], "refreshState");
        assert_eq!(attempted.json()["accepted"], true);
        assert_eq!(attempted.id(), Some("lost"));
        assert_eq!(client.lookup("never-registered").await.code, 5);
        assert_eq!(bridge.event_bus.current_seq(), prior);
        assert_eq!(service.version(), 1);
        feed.close();
        client.close().await;
    });
    service.close();
}

#[test]
fn accepted_wait_survives_transport_switch_and_keeps_metadata_unambiguous() {
    let service = Service::start();
    let bridge = service.core.control().api_bridge().expect("bridge");
    let manager = bridge.handles().inbound_accounts.expect("manager");
    let owner = manager.peer_owner_for_test(TAG).expect("device owner");
    run(async {
        let mut client = Client::connect(service.port).await;
        for wait in [vec![""], vec!["0"], vec!["accepted", "accepted"]] {
            let denied = client
                .with_wait(KICK, &["retry"], &wait, target(&service))
                .await;
            assert_eq!(denied.code, 3);
            assert_eq!(denied.id, None);
            assert_eq!(denied.accepted, Some(false));
            assert_eq!(denied.retry_hint.as_deref(), Some("stop"));
            assert_eq!(denied.error_code.as_deref(), Some("invalidPeerRequest"));
            assert_eq!(client.lookup("retry").await.code, 5);
        }
        let mut feed = client.events(Message::default()).await;
        let gate = owner.hold_device_for_test().await.expect("device held");
        let accepted = client
            .with_wait(KICK, &["retry"], &["accepted"], target(&service))
            .await;
        assert_eq!(accepted.code, 0);
        assert_eq!(accepted.id.as_deref(), Some("retry"));
        assert_eq!(accepted.error_code, None);
        assert_eq!(accepted.accepted, None);
        assert_eq!(accepted.fields.text(2), Some("pending"));
        changed(&feed.next().await, "retry", "pending");
        let retry = request(
            service.port,
            "POST",
            &format!("{}/kick", service.path),
            "Weneed-Operation-Id: retry\r\n",
            "",
        );
        assert_eq!(retry.status, 202);
        assert_eq!(retry.id(), Some("retry"));
        let read = client.lookup("retry").await;
        assert_eq!(read.code, 0);
        assert_eq!(read.fields.text(2), Some("pending"));
        gate.send(()).expect("complete original request");
        let mutation = feed.next().await;
        assert_eq!(mutation["kind"], "userMutation");
        changed(&feed.next().await, "retry", "succeeded");
        assert_eq!(get_http(&service, "retry")["kickedSessions"], 0);
        let seq = bridge.event_bus.current_seq();
        let replay = client.call(KICK, &["retry"], target(&service)).await;
        assert_eq!(replay.code, 0);
        assert_eq!(replay.fields.text(2), Some("succeeded"));
        assert_eq!(seq, bridge.event_bus.current_seq());
        feed.close();
        client.close().await;
    });
    service.close();
}
