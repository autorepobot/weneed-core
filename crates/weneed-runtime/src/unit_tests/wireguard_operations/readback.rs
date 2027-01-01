// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! HTTP mutation tests read actual completed operations, not current peer state.
use super::support::{BOUND, Reply, SECRET, Service, TAG, request};
use serde_json::{Value, json};
use std::io::Write;
use std::net::{Ipv4Addr, TcpStream};
use tokio::runtime::{Builder, Runtime};
use weneed_platform_net::event_bus::{EventDelivery, EventSubscription};

fn read(port: u16, id: &str) -> Reply {
    request(
        port,
        "GET",
        &format!("/api/v1/operations/detail?operationId={id}"),
        "",
        "",
    )
}

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("observer runtime")
}

fn next(rt: &Runtime, events: &mut EventSubscription, kind: &str) -> Value {
    let next = rt.block_on(async {
        tokio::time::timeout(BOUND, events.next())
            .await
            .expect("bounded notification")
    });
    let EventDelivery::Event(record) = next else {
        panic!("event stream lost a transition")
    };
    assert_eq!(record.kind, kind);
    serde_json::from_str(&record.data_json).expect("valid event")
}

fn event(rt: &Runtime, events: &mut EventSubscription, port: u16, id: &str, status: &str) -> Value {
    let data = next(rt, events, "operationChanged");
    assert_eq!(data, json!({"operationId":id,"status":status}));
    let reply = read(port, id);
    assert_eq!(reply.status, 200);
    let detail = reply.json();
    assert_eq!(detail["operationId"], id);
    assert_eq!(detail["status"], status);
    assert_eq!(detail["detailsAvailable"], true);
    assert!(detail.get("publicKey").is_none() && detail.get("preSharedKey").is_none());
    detail
}

#[test]
fn pending_replay_and_rejected_reservation_keep_exactly_one_device_edit() {
    let service = Service::start();
    let port = service.port;
    let bridge = service.core.control().api_bridge().expect("bridge");
    let accounts = bridge.handles().inbound_accounts.expect("manager");
    let device = accounts.peer_owner_for_test(TAG).expect("device");
    let mut events = bridge.event_bus.subscribe(None);
    let rt = runtime();
    let gate = rt.block_on(async {
        tokio::time::timeout(BOUND, device.hold_device_for_test())
            .await
            .expect("command gate")
            .expect("running")
    });
    let body = r#"{"name":"late","expectedConfigGen":1}"#;
    let path = service.path.clone();
    std::thread::scope(|scope| {
        let first = scope
            .spawn(move || request(port, "PATCH", &path, "Weneed-Operation-Id: held\r\n", body));
        let detail = event(&rt, &mut events, port, "held", "pending");
        assert!(detail.get("completedAt").is_none() && detail.get("kickedSessions").is_none());
        let duplicate = service.patch("held", body);
        assert_eq!(duplicate.status, 202);
        assert_eq!(duplicate.id(), Some("held"));
        assert_eq!(duplicate.json()["status"], "pending");
        let busy = service.patch("other", body);
        assert_eq!(busy.status, 429);
        assert!(busy.id().is_none());
        assert_eq!(read(port, "other").status, 404);
        let answer = first.join().expect("initial HTTP caller");
        assert_eq!(answer.status, 202);
        assert!(answer.json().get("error").is_none());
        assert_eq!(answer.id(), Some("held"));
        assert_eq!(answer.json()["status"], "pending");
        assert_eq!(read(port, "held").json()["status"], "pending");
        assert_eq!(service.version(), 1);
    });
    gate.send(()).expect("allow late completion");
    assert_eq!(next(&rt, &mut events, "userMutation")["action"], "update");
    let terminal = event(&rt, &mut events, port, "held", "succeeded");
    assert_eq!(terminal["configGen"], 2);
    assert_eq!(terminal["kickedSessions"], 0);
    assert!(terminal["completedAt"].is_string());
    let at = bridge.event_bus.current_seq();
    let replay = service.patch("held", body);
    assert_eq!(replay.status, 200);
    assert_eq!(replay.json()["configGen"], 2);
    assert_eq!(bridge.event_bus.current_seq(), at);
    assert_eq!(service.version(), 2);
    service.close();
}

#[test]
fn a_lost_initial_response_still_allows_readback_of_a_superseded_edit() {
    let service = Service::start();
    let port = service.port;
    let bridge = service.core.control().api_bridge().expect("bridge");
    let device = bridge
        .handles()
        .inbound_accounts
        .expect("manager")
        .peer_owner_for_test(TAG)
        .expect("device");
    let mut events = bridge.event_bus.subscribe(None);
    let rt = runtime();
    let gate = rt.block_on(async {
        tokio::time::timeout(BOUND, device.hold_device_for_test())
            .await
            .expect("command gate")
            .expect("running")
    });
    let body = r#"{"name":"obsolete","expectedConfigGen":1}"#;
    let mut client =
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("management connection");
    client.set_write_timeout(Some(BOUND)).expect("write bound");
    let request = format!(
        "PATCH {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {SECRET}\r\n\
         Connection: close\r\nX-Weneed-Api: 1\r\nWeneed-Operation-Id: abandoned\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        service.path,
        body.len()
    );
    client.write_all(request.as_bytes()).expect("write request");
    event(&rt, &mut events, port, "abandoned", "pending");
    drop(client);
    let version = bridge
        .generation_state()
        .reserve_reload(Some(1), true)
        .expect("replace generation")
        .commit();
    assert_eq!(version, 2);
    gate.send(())
        .expect("let the device recheck the old request");
    let result = event(&rt, &mut events, port, "abandoned", "failed");
    assert!(
        result["error"]
            .as_str()
            .expect("failure reason")
            .contains("generation")
    );
    assert!(!result.to_string().contains("obsolete"));
    assert!(result.get("kickedSessions").is_none());
    assert_eq!(service.get().json()["peer"]["name"], "original");
    let sequence = bridge.event_bus.current_seq();
    let replay = service.patch("abandoned", body);
    assert_eq!(replay.status, 409);
    assert_eq!(replay.id(), Some("abandoned"));
    assert_eq!(bridge.event_bus.current_seq(), sequence);
    assert_eq!(replay.json()["accepted"], true);
    assert_eq!(replay.json()["retryHint"], "refreshState");
    assert_eq!(replay.json()["code"], "peerOwnerChanged");
    service.close();
}

#[test]
fn case_sensitive_header_and_deletion_survive_target_disappearance() {
    let service = Service::start();
    let path = &service.path;
    let port = service.port;
    let first = service.patch("Peer-A", r#"{"name":"first"}"#);
    let second = service.patch("peer-a", r#"{"name":"second"}"#);
    assert_eq!((first.status, second.status), (200, 200));
    let header = "Weneed-Operation-Id: ..\r\n";
    let deletion = request(port, "DELETE", path, header, "");
    assert_eq!(deletion.status, 200, "{deletion:?}");
    assert_eq!(deletion.id(), Some(".."));
    assert_eq!(service.get().status, 404);
    assert_eq!(
        request(port, "DELETE", path, header, "").json(),
        deletion.json()
    );
    assert_eq!(
        service.patch("Peer-A", r#"{"name":"first"}"#).json(),
        first.json()
    );
    assert_eq!(read(port, "Peer-A").json()["configGen"], 2);
    assert_eq!(read(port, "peer-a").json()["configGen"], 3);
    assert_eq!(read(port, "..").json()["configGen"], 4);
    assert_eq!(read(port, "missing").status, 404);
    assert_eq!(service.version(), 4);
    service.close();
}

#[test]
fn recent_operations_use_a_fixed_window_and_do_not_publish_on_read() {
    let service = Service::start();
    let port = service.port;
    for name in ["old", "middle", "new"] {
        assert_eq!(
            service
                .patch(name, &json!({"name":name}).to_string())
                .status,
            200
        );
    }
    let query =
        |params: &str| request(port, "GET", &format!("/api/v1/operations?{params}"), "", "");
    let front = query("pageSize=1&operation=patchPeer&status=succeeded").json();
    assert_eq!(front["operations"][0]["operationId"], "new");
    let cursor = front["nextCursor"].as_str().expect("older operations");
    assert_eq!(
        service.patch("later", r#"{"name":"different"}"#).status,
        200
    );
    let bridge = service.core.control().api_bridge().expect("bridge");
    let sequence = bridge.event_bus.current_seq();
    let older = query(&format!(
        "pageSize=1&cursor={cursor}&status=succeeded&operation=patchPeer"
    ))
    .json();
    assert_eq!(older["operations"][0]["operationId"], "middle");
    assert_eq!(
        query(&format!(
            "pageSize=1&cursor={cursor}&status=failed&operation=patchPeer"
        ))
        .status,
        409
    );
    assert_eq!(
        query("pageSize=0").json()["operations"][0]["operationId"],
        "later"
    );
    for invalid in [
        "pageSize=-1",
        "pageSize=1.5",
        "pageSize=257",
        "pageSize=1&pageSize=1",
        "operationId=",
        "operationId=old",
        "operationId=old&status=succeeded",
        "endpoint=%xy",
        "status=other",
    ] {
        assert_eq!(query(invalid).status, 400, "{invalid}");
    }
    assert_eq!(bridge.event_bus.current_seq(), sequence);
    service.close();
}
