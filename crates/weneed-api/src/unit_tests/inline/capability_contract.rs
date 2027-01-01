// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent protobuf reconstruction and public HTTP/H2/gRPC comparisons.
use super::{AUTH, BOUND, append, exchange, http, prepare};
use crate::api_runtime::{
    ApiControlBridge, ApiReloadCallback, ApiReloadFuture, ApiReloadInvoke, ApiReloadOutcome,
};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::timeout;
use weneed_config_adapter::{StreamNetwork, creation::Requirement};

#[path = "capability_operations.rs"]
mod operations;
#[path = "capability_refresh.rs"]
mod refresh;

pub(super) const RPC: &str = "/weneed.api.v1.ManagementService/GetCapabilities";
const HTTP: &str = "/api/v1/capabilities";

fn answer(value: &Value) -> u8 {
    match value.as_str().expect("typed status") {
        "unknown" => 0,
        "yes" => 1,
        "no" => 2,
        "notApplicable" => 3,
        other => panic!("invalid decision {other}"),
    }
}

fn scalar(buf: &mut Vec<u8>, number: u8, value: u8) {
    if value != 0 {
        buf.extend_from_slice(&[number << 3, value]);
    }
}

fn text(out: &mut Vec<u8>, number: u8, value: &Value) {
    append(out, number, value.as_str().expect("string").as_bytes());
}

fn conditions(out: &mut Vec<u8>, number: u8, item: &Value) {
    for row in item["conditions"].as_array().expect("conditions") {
        let mut body = Vec::new();
        text(&mut body, 1, &row["field"]);
        text(&mut body, 2, &row["rule"]);
        for value in row["values"].as_array().expect("options") {
            text(&mut body, 3, value);
        }
        for (field, key) in [(4, "whenField"), (5, "whenValue")] {
            if row[key] != "" {
                text(&mut body, field, &row[key]);
            }
        }
        scalar(&mut body, 6, answer(&row["supported"]));
        append(out, number, &body);
    }
}

fn expected(document: &Value) -> Vec<u8> {
    let mut data = Vec::new();
    assert_eq!(document.as_object().expect("object").len(), 5);
    for item in document["operations"].as_array().expect("operations") {
        let mut op = Vec::new();
        text(&mut op, 1, &item["name"]);
        scalar(&mut op, 2, answer(&item["supported"]));
        scalar(&mut op, 3, answer(&item["available"]));
        scalar(&mut op, 4, answer(&item["permitted"]));
        append(&mut data, 1, &op);
    }
    for (field, key, count) in [
        (2, "inbounds", 20),
        (3, "outbounds", 13),
        (4, "groups", 4),
        (5, "endpoints", 1),
    ] {
        let mut names = std::collections::HashSet::new();
        let objects = document[key].as_array().expect("types");
        assert_eq!(objects.len(), count, "{key}");
        for item in objects {
            let name = item["type"].as_str().expect("type");
            assert!(names.insert(name), "duplicate {key} {name}");
            let mut obj = Vec::new();
            text(&mut obj, 1, &item["type"]);
            scalar(&mut obj, 2, answer(&item["supported"]));
            scalar(
                &mut obj,
                3,
                u8::from(item["builtIn"].as_bool().expect("built in flag")),
            );
            for carrier in item["transports"].as_array().expect("transports") {
                let mut trans = Vec::new();
                text(&mut trans, 1, &carrier["type"]);
                scalar(&mut trans, 2, answer(&carrier["supported"]));
                for security in carrier["security"].as_array().expect("security") {
                    text(&mut trans, 3, security);
                }
                conditions(&mut trans, 4, carrier);
                append(&mut obj, 4, &trans);
            }
            conditions(&mut obj, 5, item);
            for platform in item["platforms"].as_array().expect("platforms") {
                text(&mut obj, 6, platform);
            }
            append(&mut data, field, &obj);
        }
    }
    let mut frame = vec![0];
    frame.extend_from_slice(&u32::try_from(data.len()).expect("frame size").to_be_bytes());
    frame.extend(data);
    frame
}

fn named<'a>(values: &'a Value, name: &str) -> &'a Value {
    values
        .as_array()
        .expect("types")
        .iter()
        .find(|item| item["type"] == name)
        .expect("type present")
}

fn limited(feature: Requirement) -> bool {
    !matches!(
        feature,
        Requirement::Tuic | Requirement::Stream(StreamNetwork::Ws)
    )
}

#[test]
fn a_tls_only_nowhere_listener_must_override_the_dual_carrier_default() {
    use crate::api_runtime::capabilities::Snapshot;
    let mut listener = (*super::test_state(true, Some(AUTH), &[])).clone();
    let describe = |listener: &crate::api_runtime::ApiEndpointState| -> Value {
        serde_json::from_str(&Snapshot::capture(listener).json()).expect("catalog")
    };
    let undeclared = describe(&listener);
    let portal = named(&undeclared["inbounds"], "nowhere");
    assert_eq!(portal["supported"], "unknown");
    assert_eq!(portal["conditions"], serde_json::json!([]));
    for (tls, quic) in [(true, false), (true, true), (false, false)] {
        let host: fn(Requirement) -> bool = match (tls, quic) {
            (true, true) => |_| true,
            (true, false) => |r| r != Requirement::NowhereQuic,
            _ => |r| !matches!(r, Requirement::Nowhere | Requirement::NowhereQuic),
        };
        listener.bridge = ApiControlBridge::new_inheriting_with_support(
            Arc::clone(&listener.bridge.event_bus),
            listener.bridge.handles(),
            host,
        );
        let data = describe(&listener);
        let inbound = named(&data["inbounds"], "nowhere");
        let choices = &inbound["transports"];
        assert_eq!(
            named(choices, "tls")["supported"],
            if tls { "yes" } else { "no" }
        );
        assert_eq!(
            named(choices, "quic")["supported"],
            if quic { "yes" } else { "no" }
        );
        let rules = inbound["conditions"]
            .as_array()
            .expect("carrier constraints");
        if tls && !quic {
            assert!(rules.iter().any(|item| item["field"] == "settings.carriers"
                && item["rule"] == "required"
                && item["supported"] == "yes"));
            assert!(rules.iter().any(|item| item["field"] == "settings.carriers"
                && item["rule"] == "oneOf"
                && item["values"] == serde_json::json!(["tls"])));
        } else {
            assert_eq!(inbound["conditions"], serde_json::json!([]));
        }
        assert_eq!(
            named(&data["outbounds"], "nowhere")["conditions"],
            serde_json::json!([])
        );
    }
}

struct Reload;

impl ApiReloadCallback for Reload {
    fn reload(self: Arc<Self>, _: ApiReloadInvoke) -> ApiReloadFuture {
        Box::pin(async { Ok(ApiReloadOutcome::default()) })
    }
}

async fn query(address: SocketAddr) -> Value {
    let (status, body) = http(address, "GET", HTTP, true).await;
    assert_eq!(status, 200);
    let json: Value = serde_json::from_slice(&body).expect("capability document");
    let h2 = exchange(address, HTTP, true, None).await;
    assert_eq!(h2.status, 200);
    assert_eq!(h2.payload, body);
    let grpc = exchange(address, RPC, true, Some(&[0; 5])).await;
    assert_eq!(grpc.code.as_deref(), Some("0"));
    assert_eq!(grpc.payload, expected(&json));
    let text = std::str::from_utf8(&body).expect("UTF8");
    for excluded in [
        AUTH,
        "127.0.0.1",
        "Cargo",
        "target/",
        "transport-tuic",
        "secret",
    ] {
        assert!(!text.contains(excluded), "unexpected internal metadata");
    }
    json
}

#[tokio::test]
async fn same_capabilities_over_the_three_management_transports() {
    let (address, owner) =
        super::super::start_prepared_on_free_port(|address| prepare(address, true));
    timeout(BOUND, async {
        let doc = query(address).await;
        assert_eq!(named(&doc["outbounds"], "tuic")["supported"], "unknown");
        assert_eq!(doc["operations"][0]["permitted"], "no");
        assert_eq!(doc["operations"][0]["available"], "no");
        let saved = doc["operations"]
            .as_array()
            .expect("operations")
            .iter()
            .find(|op| op["name"] == "saveConfig")
            .expect("save capability");
        assert_eq!(saved["available"], "notApplicable");
        assert_eq!(http(address, "HEAD", HTTP, true).await, (200, vec![]));
        assert_eq!(http(address, "GET", HTTP, false).await.0, 401);
        assert_eq!(exchange(address, HTTP, false, None).await.status, 401);
        assert_eq!(
            exchange(address, RPC, false, Some(&[0; 5]))
                .await
                .code
                .as_deref(),
            Some("16")
        );
        assert_eq!(
            exchange(address, RPC, true, Some(&[0, 0, 0, 0, 1, 0]))
                .await
                .code
                .as_deref(),
            Some("3")
        );
        let future = exchange(address, RPC, true, Some(&[0, 0, 0, 0, 2, 8, 1])).await;
        assert_eq!(future.payload, expected(&doc));
        assert_eq!(http(address, "POST", HTTP, true).await.0, 404);
    })
    .await
    .expect("capabilities deadline");
    assert!(owner.shutdown());
}

#[tokio::test]
async fn build_and_reload_authority_are_independent() {
    let template = super::test_state(false, Some(AUTH), &[]);
    let bus = Arc::clone(&template.bridge.event_bus);
    let bridge = ApiControlBridge::new_inheriting_with_support(
        Arc::clone(&bus),
        template.bridge.handles(),
        limited,
    );
    let mut writable = (*template).clone();
    writable.bridge = Arc::clone(&bridge);
    let mut read_only = writable.clone();
    read_only.read_only = true;
    let get = |state| crate::api_runtime::capabilities::Snapshot::capture(state).json();
    let before: Value = serde_json::from_str(&get(&writable)).expect("before attachment");
    let mut stream = bus.subscribe(None);
    let seq = bus.current_seq();
    let staged = ApiControlBridge::new(Arc::clone(&bus), template.bridge.handles());
    staged.set_reload_callback(Arc::new(Reload));
    drop(staged);
    assert_eq!(
        bus.current_seq(),
        seq,
        "unpublished bridge announced a change"
    );
    let (address, owner) = super::super::start_prepared_on_free_port(|addr| {
        super::prepare_with_bridge(addr, true, Arc::clone(&bridge))
    });
    let initial = timeout(BOUND, query(address))
        .await
        .expect("before host attachment");
    assert_eq!(initial["operations"][0]["available"], "no");
    bridge.set_reload_callback(Arc::new(Reload));
    assert_eq!(bus.current_seq(), seq + 1);
    let event = stream.try_next().expect("refresh hint");
    let text = bus.format_delivery_json(&event);
    assert!(text.contains("capabilitiesChanged"));
    assert!(!text.contains("permitted"));
    bridge.set_reload_callback(Arc::new(Reload));
    let after: Value = serde_json::from_str(&get(&writable)).expect("after attachment");
    let restricted: Value = serde_json::from_str(&get(&read_only)).expect("read only");
    assert_eq!(bus.current_seq(), seq + 1);
    assert_eq!(before["operations"][0]["available"], "no");
    assert_eq!(before["operations"][0]["permitted"], "yes");
    assert_eq!(after["operations"][0]["available"], "yes");
    assert_eq!(after["operations"][0]["permitted"], "yes");
    assert_eq!(restricted["operations"][0]["available"], "yes");
    assert_eq!(restricted["operations"][0]["permitted"], "no");
    for group in ["inbounds", "outbounds"] {
        let nodes = &after[group];
        let tuic = named(nodes, "tuic");
        assert_eq!(tuic["supported"], "no");
        assert_eq!(tuic["builtIn"], true);
        assert_eq!(tuic["transports"][0]["supported"], "no");
        assert_eq!(
            tuic["transports"][0]["security"],
            serde_json::json!(["tls"])
        );
        let vless = named(nodes, "vless");
        assert_eq!(vless["builtIn"], false);
        let carriers = &vless["transports"];
        assert_eq!(named(carriers, "ws")["supported"], "no");
        assert_eq!(
            named(carriers, "quic")["security"],
            serde_json::json!(["tls"])
        );
        assert_eq!(
            named(carriers, "mkcp")["security"],
            serde_json::json!(["none", "tls"])
        );
        assert_eq!(after[group], restricted[group]);
    }
    assert_eq!(named(&after["inbounds"], "mixed")["supported"], "yes");
    assert_eq!(named(&after["endpoints"], "wireguard")["supported"], "yes");
    assert_eq!(named(&after["groups"], "selector")["supported"], "yes");
    assert!(
        !after["outbounds"]
            .as_array()
            .expect("outbounds")
            .iter()
            .any(|v| matches!(v["type"].as_str(), Some("mixed" | "selector" | "wireguard")))
    );
    let live = timeout(BOUND, query(address))
        .await
        .expect("live capability comparison");
    assert_eq!(live, restricted);
    assert!(owner.shutdown());
}
