// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent HTTP/2 client against live Core listeners. No external endpoints.
mod authority;
mod client;
mod pressure;
mod transfers;
mod typed;
mod wire;

use self::client::Client;
use self::wire::{Fields, Message};
use super::support::{BOUND, SECRET, Service, TAG, request};
use serde_json::{Value, json};

const KICK: &str = "KickEndpointPeer";
const PATCH: &str = "PatchEndpointPeer";

fn peer(service: &Service) -> &str {
    service.path.rsplit('/').next().expect("account ID")
}

fn target(service: &Service) -> Message {
    Message::default().text(1, TAG).text(2, peer(service))
}

fn rename(service: &Service, name: &str) -> Message {
    target(service).nested(5, Message::default().text(2, name))
}

fn run(task: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("RPC observer");
    runtime.block_on(async {
        tokio::time::timeout(BOUND, task)
            .await
            .expect("bounded control traffic");
    });
}

fn get_http(service: &Service, id: &str) -> Value {
    let reply = request(
        service.port,
        "GET",
        &format!("/api/v1/operations/detail?operationId={id}"),
        "",
        "",
    );
    assert_eq!(reply.status, 200);
    reply.json()
}

#[test]
fn multipart_conditions_across_protocols_and_real_response_metadata() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        let requested = "Case.42-A";
        let reply = service.patch(requested, r#"{"name":"new","expectedConfigGen":1}"#);
        assert_eq!(reply.status, 200);
        let checked = client.lookup(requested).await;
        assert_eq!(checked.code, 0);
        assert_eq!(checked.fields.text(1), Some(requested));
        assert_eq!(checked.fields.text(2), Some("succeeded"));
        assert_eq!(checked.fields.text(4), Some("patchPeer"));
        assert_eq!(checked.fields.text(6), Some(peer(&service)));
        assert_eq!(checked.fields.integer(9), Some(0));
        assert_eq!(checked.fields.integer(10), Some(2));
        let equivalent = rename(&service, "new").integer(4, 1);
        let repeated = client.call(PATCH, &[requested], equivalent).await;
        assert_eq!(repeated.code, 0);
        assert_eq!(repeated.id.as_deref(), Some(requested));
        assert_eq!(repeated.fields.text(2), Some("succeeded"));
        typed::compare_simple_change(&repeated.fields, &reply.json());
        let conflict = client.call(KICK, &[requested], target(&service)).await;
        assert_eq!(conflict.code, 6);
        assert!(conflict.id.is_none());
        assert_eq!(client.lookup("case.42-A").await.code, 5);
        let submission = client.call(KICK, &[], target(&service)).await;
        let id = submission.id.expect("generated UUID");
        assert_eq!(id.len(), 36);
        let observed = get_http(&service, &id);
        assert_eq!(observed["kickedSessions"], 0);
        assert_eq!(observed["status"], "succeeded");
        let repeat = request(
            service.port,
            "POST",
            &format!("{}/kick", service.path),
            &format!("Weneed-Operation-Id: {id}\r\n"),
            "",
        );
        assert_eq!(repeat.status, 200);
        assert_eq!(repeat.id(), Some(id.as_str()));
        assert_eq!(service.version(), 2);
        client.close().await;
    });
    service.close();
}

#[test]
fn metadata_bounds_and_current_authority_precede_every_replay() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        for bad in ["", "two words", "invalid!", "a/b", &"x".repeat(65)] {
            let rejected = client.call(KICK, &[bad], target(&service)).await;
            assert_eq!(rejected.code, 3);
            assert!(rejected.id.is_none());
        }
        assert_eq!(
            client
                .call(KICK, &["same", "same"], target(&service))
                .await
                .code,
            3
        );
        let full = "a".repeat(64);
        for raw in [".", "..", "A", "a", &full] {
            let receipt = client.call(KICK, &[raw], target(&service)).await;
            assert_eq!(receipt.code, 0);
            assert_eq!(receipt.id.as_deref(), Some(raw));
            assert_eq!(get_http(&service, raw)["operation"], "kickPeer");
        }
        client.secret = "other-synthetic-credential";
        assert_eq!(client.lookup("A").await.code, 16);
        let answer = client.call(KICK, &["A"], target(&service)).await;
        assert_eq!(answer.code, 16);
        assert!(answer.id.is_none());
        client.secret = SECRET;
        assert_eq!(client.lookup("A").await.code, 0);
        assert_eq!(service.version(), 1);
        client.close().await;
    });
    service.close();
}

#[test]
fn operation_summary_filters_and_cursors_continue_in_both_directions() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        for id in ["first", "second", "third"] {
            assert_eq!(client.call(KICK, &[id], target(&service)).await.code, 0);
        }
        let head = request(
            service.port,
            "GET",
            "/api/v1/operations?pageSize=1&status=succeeded",
            "",
            "",
        )
        .json();
        let cursor = head["nextCursor"].as_str().expect("HTTP cursor");
        assert_eq!(client.call(KICK, &["new"], target(&service)).await.code, 0);
        let query = Message::default()
            .integer(1, 1)
            .text(2, cursor)
            .text(4, "succeeded");
        let next = client.call("ListOperations", &[], query).await;
        assert_eq!(next.code, 0);
        assert_eq!(next.fields.rows()[0].text(1), Some("second"));
        let cursor = next.fields.text(2).expect("gRPC cursor");
        let response = request(
            service.port,
            "GET",
            &format!("/api/v1/operations?pageSize=1&cursor={cursor}&status=succeeded"),
            "",
            "",
        )
        .json();
        assert_eq!(response["operations"][0]["operationId"], "first");
        assert!(response.get("nextCursor").is_none());
        let wrong = Message::default()
            .integer(1, 1)
            .text(2, cursor)
            .text(4, "failed");
        assert_eq!(client.call("ListOperations", &[], wrong).await.code, 10);
        assert_eq!(
            client
                .call("ListOperations", &[], Message::default().integer(1, 257))
                .await
                .code,
            3
        );
        client.close().await;
    });
    service.close();
}

#[test]
fn a_created_then_deleted_peer_is_never_reconstructed_during_replay() {
    let service = Service::start();
    let (_, public, _) = super::super::key_pair(104);
    run(async {
        let mut client = Client::connect(service.port).await;
        let body =
            json!({"name":"created","publicKey":public,"allowedIps":["10.89.0.7/32"]}).to_string();
        let fields = Message::default()
            .text(1, &public)
            .text(2, "created")
            .nested(9, Message::default().text(1, "10.89.0.7/32"));
        let add = Message::default().text(1, TAG).nested(5, fields);
        let created = client.call("CreateEndpointPeer", &["create"], add).await;
        assert_eq!(created.code, 0, "{created:?}");
        let account = get_http(&service, "create")["accountId"]
            .as_str()
            .expect("created ID")
            .to_owned();
        let remove = Message::default().text(1, TAG).text(2, &account);
        let deleted = client.call("DeleteEndpointPeer", &["delete"], remove).await;
        assert_eq!(deleted.code, 0);
        let deletion = deleted.fields.nested(4).expect("deletion outcome");
        assert_eq!(deletion.text(5), Some(account.as_str()));
        assert_eq!(deletion.integer(6), Some(0));
        assert_eq!(deletion.integer(8), Some(1));
        assert!(deletion.nested(7).is_none());
        let path = format!("/api/v1/endpoints/{TAG}/peers");
        let replay = request(
            service.port,
            "POST",
            &path,
            "Weneed-Operation-Id: create\r\n",
            &body,
        );
        assert_eq!(replay.status, 201);
        assert_eq!(replay.json()["peer"]["accountId"], account);
        typed::compare_simple_change(&created.fields, &replay.json());
        let object = format!("{path}/{account}");
        assert_eq!(
            request(
                service.port,
                "DELETE",
                &object,
                "Weneed-Operation-Id: delete\r\n",
                ""
            )
            .status,
            200
        );
        assert_eq!(request(service.port, "GET", &object, "", "").status, 404);
        assert_eq!(service.version(), 3);
        client.close().await;
    });
    service.close();
}
