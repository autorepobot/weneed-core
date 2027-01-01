// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Management traffic stays on loopback. Only the in-process `WireGuard` device is edited.
mod access;
mod admission;
mod device_retirement;
mod readback;
mod reload;
mod rpc;
mod support;
mod terminal;

use serde_json::json;
use support::{Service, request};

#[test]
fn replay_binds_the_original_condition_instead_of_rechecking_the_mutated_version() {
    let service = Service::start();
    let first = service.patch("same-op", r#"{"expectedConfigGen":1,"name":"updated"}"#);
    let replay = request(
        service.port,
        "PATCH",
        &service.path,
        "Weneed-Operation-Id: same-op\r\nIf-Match: \"1\"\r\n",
        r#"{ "name" : "updated" }"#,
    );
    let version = service.version();
    service.close();
    eprintln!(
        "original={} retry={} version={version}",
        first.status, replay.status
    );
    assert_eq!(first.status, 200);
    assert_eq!(replay.status, first.status);
    assert_eq!(replay.json(), first.json());
    assert_eq!(first.id(), Some("same-op"));
    assert_eq!(replay.id(), first.id());
    assert_eq!(version, 2);
}

#[test]
fn conflicting_content_does_not_reexecute_or_replace_the_first_answer() {
    let service = Service::start();
    let first = service.patch("bound", r#"{"name":"first"}"#);
    let other = service.patch("bound", r#"{"name":"second"}"#);
    let version = service.version();
    let name = service.get().json()["peer"]["name"].clone();
    service.close();
    eprintln!("conflict={} version={version} name={name}", other.status);
    assert_eq!(first.status, 200);
    assert_eq!(other.status, 409);
    assert_eq!(name, "first");
    assert_eq!(version, 2);
}

#[test]
fn omitted_header_is_generated_for_a_bodyless_kick() {
    let service = Service::start();
    let reply = request(
        service.port,
        "POST",
        &format!("{}/kick", service.path),
        "",
        "",
    );
    let version = service.version();
    service.close();
    eprintln!("kick={} id_present={}", reply.status, reply.id().is_some());
    assert_eq!(reply.status, 200);
    assert_eq!(version, 1);
    assert_eq!(reply.json()["kickedSessions"], 0);
    assert!(reply.json().get("operationId").is_none());
    let id = reply.id().expect("accepted identifier");
    assert_eq!(id.len(), 36);
    assert_eq!(id.as_bytes()[14], b'4');
    assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
}

#[test]
fn invalid_or_duplicate_identifiers_cannot_change_a_peer() {
    let service = Service::start();
    let mut statuses = Vec::new();
    for id in [
        "",
        "two words",
        "invalid!",
        &"a".repeat(65),
        "dupe\r\nWeneed-Operation-Id: dupe",
    ] {
        let result = service.patch(id, &json!({"name":"not-admitted"}).to_string());
        statuses.push((result.status, result.id().is_some()));
    }
    let version = service.version();
    service.close();
    eprintln!("invalid={statuses:?} version={version}");
    assert_eq!(statuses, [(400, false); 5]);
    assert_eq!(version, 1);
}
