// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Peer write contracts exercised through the public HTTP/2 listener.
use super::{Client, Fields, KICK, Message, PATCH, Service, TAG, peer, run, target};
use serde_json::{Value, json};

pub(super) fn compare_simple_change(receipt: &Fields, http: &Value) {
    assert!(receipt.bytes(1).is_none());
    assert_eq!(receipt.text(2), Some("succeeded"));
    assert_eq!(receipt.integer(3), Some(1));
    let result = receipt.nested(4).expect("confirmed change");
    let peer = result.nested(7).expect("redacted peer");
    assert!(result.integer(8).is_none());
    assert_eq!(result.text(5), peer.text(1));
    assert!(peer.nested(5).is_none());
    assert!(peer.nested(8).is_none());
    assert!(peer.integer(11).is_none());
    assert!(peer.integer(12).is_none());
    let original = json!({
        "ok":true, "configGen":result.integer(1),
        "hasRuntimeMutations":result.integer(2)==Some(1),
        "endpoint":result.text(3), "type":result.text(4),
        "kickedSessions":result.integer(6),
        "peer": {
            "accountId":peer.text(1), "type":result.text(4), "name":peer.text(2),
            "publicKey":peer.text(3), "hasPreSharedKey":peer.integer(4)==Some(1),
            "endpoint":null, "allowedIps":[peer.text(6)], "persistentKeepaliveSecs":peer.integer(7),
            "reserved":peer.bytes(9), "enabled":peer.integer(10)==Some(1),
            "notBefore":null, "notBeforeMs":null, "expiresAt":null, "expiresAtMs":null,
            "policy":peer.text(13),
        },
        "warnings":result.strings(9)
    });
    assert_eq!(http, &original);
}

#[test]
fn explicit_false_is_a_typed_change_and_a_native_retry_is_the_same_operation() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        let update = Message::default().text(2, "typed").integer(3, 0);
        let reply = client
            .call(PATCH, &["typed-false"], target(&service).nested(5, update))
            .await;
        assert_eq!(reply.code, 0, "{reply:?}");
        assert_eq!(reply.id.as_deref(), Some("typed-false"));
        assert!(reply.fields.bytes(1).is_none(), "removed JSON envelope");
        let result = reply.fields.nested(4).expect("typed write outcome");
        assert_eq!(result.integer(1), Some(2));
        assert_eq!(result.integer(6), Some(0));
        let view = result.nested(7).expect("redacted peer");
        assert_eq!(view.text(2), Some("typed"));
        assert_eq!(view.integer(10).unwrap_or_default(), 0);
        assert_eq!(service.get().json()["peer"]["enabled"], false);
        let repeat = service.patch("typed-false", r#"{"name":"typed","enabled":false}"#);
        assert_eq!(repeat.status, 200);
        assert_eq!(repeat.json()["configGen"], 2);
        assert_eq!(service.version(), 2);
        client.close().await;
    });
    service.close();
}

#[test]
fn kick_has_a_typed_confirmed_zero_and_no_peer_or_deleted_count() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        let reply = client.call(KICK, &[], target(&service)).await;
        assert_eq!(reply.code, 0);
        assert!(
            reply.fields.bytes(1).is_none(),
            "write result cannot be a JSON string"
        );
        let result = reply.fields.nested(4).expect("typed kick outcome");
        assert_eq!(result.text(3), Some(TAG));
        assert_eq!(result.text(4), Some("wireguard"));
        assert_eq!(result.text(5), Some(peer(&service)));
        assert_eq!(result.integer(6), Some(0));
        assert!(result.nested(7).is_none());
        assert!(result.integer(8).is_none());
        assert_eq!(service.version(), 1);
        client.close().await;
    });
    service.close();
}

#[test]
fn legacy_patch_text_cannot_be_mistaken_for_a_typed_change() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        let legacy = target(&service).text(3, r#"{"name":"obsolete"}"#);
        let reply = client.call(PATCH, &["retired"], legacy).await;
        assert_eq!(reply.code, 3);
        assert_eq!(client.lookup("retired").await.code, 5);
        assert_eq!(service.version(), 1);
        client.close().await;
    });
    service.close();
}

#[test]
fn allowed_network_replay_preserves_the_first_occurrence_order() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        let id = "same-networks";
        let original = service.patch(
            id,
            r#"{"allowedIps":["10.89.7.42/24","2001:db8::7/64","10.89.7.0/24"]}"#,
        );
        assert_eq!(original.status, 200, "{:?}", original.json());
        let canonical = ["10.89.7.0/24", "2001:db8::/64"];
        assert_eq!(original.json()["peer"]["allowedIps"], json!(canonical));
        let change = |networks: &[&str]| {
            let prefixes = networks
                .iter()
                .fold(Message::default(), |out, prefix| out.text(1, prefix));
            target(&service).nested(5, Message::default().nested(9, prefixes))
        };
        let replay = client.call(PATCH, &[id], change(&canonical)).await;
        assert_eq!(replay.code, 0, "{replay:?}");
        assert_eq!(replay.id.as_deref(), Some(id));
        let result = replay.fields.nested(4).expect("original peer edit");
        assert_eq!(result.nested(7).expect("peer").strings(6), canonical);
        for distinct in [
            change(&[canonical[1], canonical[0]]),
            change(&[canonical[0], canonical[1], "bad"]),
            change(&["10.89.7.0/25", canonical[1]]),
        ] {
            let conflict = client.call(PATCH, &[id], distinct).await;
            assert_eq!(conflict.code, 6);
            assert!(conflict.id.is_none());
        }
        let second = client
            .call(PATCH, &["another-edit"], change(&canonical))
            .await;
        assert_eq!(second.code, 0);
        let native = service.patch(
            "another-edit",
            r#"{"allowedIps":["10.89.7.0/24","10.89.7.1/24","2001:0db8::/64"]}"#,
        );
        assert_eq!(native.status, 200);
        assert_eq!(native.json()["peer"]["allowedIps"], json!(canonical));
        assert_eq!(service.version(), 3);
        client.close().await;
    });
    service.close();
}

#[test]
fn large_prefix_lists_round_trip_across_data_frames_and_native_replay() {
    let service = Service::start();
    let prefixes: Vec<_> = (0..2048)
        .map(|index| format!("10.114.{}.{}/32", index / 256, index % 256))
        .collect();
    let encoded = prefixes
        .iter()
        .fold(Message::default(), |out, prefix| out.text(1, prefix));
    let input = target(&service).nested(5, Message::default().nested(9, encoded));
    assert!(input.0.len() > 16 * 1024);
    run(async {
        let mut client = Client::connect(service.port).await;
        let reply = client.call(PATCH, &["many-prefixes"], input).await;
        assert_eq!(reply.code, 0);
        let result = reply.fields.nested(4).expect("large outcome");
        let view = result.nested(7).expect("large peer");
        assert_eq!(view.strings(6), prefixes);
        assert_eq!(view.integer(10), Some(1));
        let request = json!({"allowedIps":prefixes}).to_string();
        let native = service.patch("many-prefixes", &request);
        assert_eq!(native.status, 200);
        assert_eq!(native.json()["peer"]["allowedIps"], json!(prefixes));
        assert_eq!(service.version(), 2);
        client.close().await;
    });
    service.close();
}

#[test]
fn invalid_alternatives_do_not_register_or_change_the_peer() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        let empty = Message::default;
        let changes = [
            empty().text(2, "twice").text(2, "again"),
            empty().integer(3, 0).integer(3, 1),
            empty().integer(3, 2),
            empty().text(3, "false"),
            empty().bytes(2, &[0xff]),
            empty().text(2, "name").nested(13, empty()),
            empty().text(6, "policy").nested(16, empty()),
            empty().text(7, "key").nested(17, empty()),
            empty().nested(8, empty()).nested(18, empty()),
            empty().nested(14, empty().integer(1, 0)),
            empty().nested(9, empty()),
            empty().nested(9, empty().integer(1, 42)),
            empty().nested(9, empty().text(1, "not-a-prefix")),
            empty().nested(8, empty().text(1, "127.0.0.1").integer(2, 65536)),
            empty()
                .integer(10, 0)
                .nested(11, empty().integer(1, 2).integer(2, 3)),
            empty().integer(10, u64::from(u32::MAX) + 1),
            empty().nested(11, empty().integer(1, 2).integer(2, 1)),
            empty().bytes(12, &[]),
            empty().bytes(12, &[1, 2, 3, 4]),
            empty().integer(19, 1),
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let id = format!("rejected-{index}");
            let reply = client
                .call(PATCH, &[&id], target(&service).nested(5, change))
                .await;
            assert_eq!(reply.code, 3, "change {index}: {reply:?}");
            assert!(reply.id.is_none());
            assert_eq!(client.lookup(&id).await.code, 5);
        }
        for (method, message) in [
            (PATCH, target(&service)),
            (
                PATCH,
                target(&service)
                    .nested(5, empty())
                    .integer(4, 1)
                    .integer(4, 1),
            ),
            (KICK, target(&service).nested(5, empty())),
            ("DeleteEndpointPeer", target(&service).nested(5, empty())),
            ("CreateEndpointPeer", target(&service).nested(5, empty())),
            (
                "CreateEndpointPeer",
                empty().text(1, TAG).nested(5, empty().nested(16, empty())),
            ),
        ] {
            let reply = client.call(method, &["bad-target"], message).await;
            assert_eq!(reply.code, 3, "{method}");
            assert_eq!(client.lookup("bad-target").await.code, 5);
        }
        assert_eq!(service.version(), 1);
        assert_eq!(service.get().json()["peer"]["name"], "original");
        client.close().await;
    });
    service.close();
}

#[test]
fn explicit_clear_and_zero_are_not_omitted_even_when_the_effect_looks_the_same() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        let update = Message::default()
            .integer(10, 0)
            .bytes(12, &[0; 3])
            .nested(13, Message::default())
            .nested(14, Message::default())
            .nested(15, Message::default())
            .nested(16, Message::default())
            .nested(17, Message::default())
            .nested(18, Message::default());
        let reply = client
            .call(PATCH, &["clear"], target(&service).nested(5, update))
            .await;
        assert_eq!(reply.code, 0);
        let result = reply.fields.nested(4).expect("cleared peer");
        let view = result.nested(7).expect("peer outcome");
        assert_eq!(view.text(2).unwrap_or_default(), "");
        assert_eq!(view.integer(7), Some(0));
        assert_eq!(view.bytes(9), Some(&[0; 3][..]));
        assert_eq!(view.integer(10), Some(1));
        let same=service.patch("clear",r#"{"name":null,"notBefore":null,"expiresAt":null,"policy":null,"preSharedKey":null,"endpoint":null,"persistentKeepaliveSecs":0,"reserved":[0,0,0]}"#);
        assert_eq!(same.status, 200);
        assert_eq!(same.json()["peer"]["name"], "");
        assert_eq!(service.patch("clear", r#"{"name":""}"#).status, 409);
        assert_eq!(service.version(), 2);
        client.close().await;
    });
    service.close();
}

#[test]
fn equivalent_peer_options_replay_across_native_and_typed_requests() {
    let service = Service::start();
    run(async {
        let mut client = Client::connect(service.port).await;
        let key = "equivalent-encodings";
        let original = service.patch(
            key,
            r#"{"reserved":"AQID","persistentKeepaliveSecs":{"min":15,"max":15}}"#,
        );
        assert_eq!(original.status, 200, "{:?}", original.json());
        let request = |reserved: &[u8]| {
            target(&service).nested(5, Message::default().integer(10, 15).bytes(12, reserved))
        };
        let repeated = client.call(PATCH, &[key], request(&[1, 2, 3])).await;
        assert_eq!(repeated.code, 0, "{repeated:?}");
        assert_eq!(repeated.id.as_deref(), Some(key));
        compare_simple_change(&repeated.fields, &original.json());
        let conflict = client.call(PATCH, &[key], request(&[1, 2, 4])).await;
        assert_eq!(conflict.code, 6);
        assert!(conflict.id.is_none());
        let malformed = service.patch(
            key,
            r#"{"reserved":[1,2,3],"persistentKeepaliveSecs":{"min":15,"max":15,"extra":1}}"#,
        );
        assert_eq!(malformed.status, 409);
        assert_eq!(service.version(), 2);
        client.close().await;
    });
    service.close();
}
