// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Single-peer actions use the opaque account ID returned for that endpoint.
use super::{CoreInstance, free_v4_port, http_api_request, key_pair, start_core};
use serde_json::{Value, json};
use std::fmt::Write;
use std::net::{IpAddr, UdpSocket};
use std::time::Duration;
use weneed_reality_server_flight::CancellationToken;

#[path = "wireguard_peer_compatibility.rs"]
mod compatibility;

const SECRET: &str = "peer-identity-control-test";
const MAIN: &str = "/api/v1/endpoints/primary/peers";
const OTHER: &str = "/api/v1/endpoints/secondary/peers";
const ACTIONS: [&str; 5] = ["GET", "HEAD", "PATCH", "POST", "DELETE"];

fn encoded(value: &str) -> String {
    let mut result = String::new();
    for byte in value.as_bytes() {
        write!(&mut result, "%{byte:02X}").expect("append encoded byte");
    }
    result
}

fn start_directory() -> CoreInstance {
    let (primary, _, _) = key_pair(101);
    let (secondary, _, _) = key_pair(111);
    let (_, alpha, _) = key_pair(121);
    let (_, beta, _) = key_pair(131);
    let (_, gamma, _) = key_pair(141);
    let (_, delta, _) = key_pair(151);
    let (_, epsilon, _) = key_pair(161);
    let first = UdpSocket::bind("127.0.0.1:0").expect("primary port");
    let other = UdpSocket::bind("127.0.0.1:0").expect("secondary port");
    let config = json!({
        "general":{"schema":{"major":1,"minor":0},"api":{
            "enabled":true,"secret":SECRET,"protocols":["weneedHttp"],
            "listen":{"address":"127.0.0.1","port":free_v4_port()}
        }},
        "outbound":[{"tag":"d","protocol":"direct"}],
        "endpoints":[
            {"tag":"primary","type":"wireguard","settings":{
                "privateKey":primary,"address":["10.90.0.1/24"],"acceptInbound":true,
                "listen":{"address":"127.0.0.1","port":first.local_addr().expect("port").port()},
                "peers":[
                    {"publicKey":alpha,"name":"Alice","allowedIps":["10.90.0.2/32"]},
                    {"publicKey":beta,"name":"Bob","allowedIps":["10.90.0.3/32"]}
                ]
            }},
            {"tag":"secondary","type":"wireguard","settings":{
                "privateKey":secondary,"address":["10.91.0.1/24"],"acceptInbound":true,
                "listen":{"address":"127.0.0.1","port":other.local_addr().expect("port").port()},
                "peers":[
                    {"publicKey":gamma,"name":"Alice","allowedIps":["10.91.0.2/32"]},
                    {"publicKey":delta,"name":"Alice-2","allowedIps":["10.91.0.3/32"]},
                    {"publicKey":epsilon,"name":"Alice","allowedIps":["10.91.0.4/32"]}
                ]
            }}
        ],
        "route":{"final":"d"}
    });
    drop((first, other));
    start_core(&config.to_string())
}

fn request(port: u16, method: &str, path: &str, version: Option<u64>, body: Option<&str>) -> Value {
    let (status, text) = http_api_request(port, method, path, SECRET, version, body);
    assert_eq!(status, 200, "{method} {path}: {text}");
    serde_json::from_str(&text).expect("management response")
}

fn list(port: u16, path: &str) -> Vec<Value> {
    request(port, "GET", path, None, None)["peers"]
        .as_array()
        .expect("peer list")
        .clone()
}

fn account(row: &Value) -> &str {
    row["accountId"].as_str().expect("returned account ID")
}

fn primary_endpoint(
    core: &CoreInstance,
) -> std::sync::Arc<crate::wireguard::WireguardEndpointRuntime> {
    let manager = core
        .control()
        .api_bridge()
        .expect("bridge")
        .handles()
        .inbound_accounts
        .expect("manager");
    manager.peer_owner_for_test("primary").expect("endpoint")
}

fn device_record(core: &CoreInstance, id: &str) -> Option<(u32, bool)> {
    let owner = primary_endpoint(core);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("observer");
    let peers = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), owner.list_live_peers_for_test())
            .await
            .expect("device snapshot")
    });
    peers
        .iter()
        .find(|entry| entry.account_id.as_ref() == id)
        .map(|entry| (entry.peer_id, entry.enabled))
}

fn flow(core: &CoreInstance, row: &Value, token: CancellationToken) -> impl Send + 'static + use<> {
    let owner = primary_endpoint(core);
    let (peer_id, enabled) = device_record(core, account(row)).expect("device ID");
    assert!(enabled);
    let address = row["allowedIps"][0]
        .as_str()
        .expect("address")
        .split_once('/')
        .expect("prefix")
        .0;
    owner
        .admitted_flow_for_test(
            peer_id,
            address.parse::<IpAddr>().expect("source IP"),
            token,
        )
        .expect("admission")
}

fn statuses<const N: usize>(port: u16, path: &str, actions: [&str; N]) -> [u16; N] {
    actions.map(|method| {
        let body = match method {
            "PATCH" | "PUT" => Some(r#"{"enabled":true}"#),
            "POST" | "DELETE" => Some("{}"),
            _ => None,
        };
        let path = if method == "POST" {
            format!("{path}/kick")
        } else {
            path.to_owned()
        };
        http_api_request(port, method, &path, SECRET, None, body).0
    })
}

#[test]
fn wg_peer_identity_uses_the_same_id_for_read_edit_kick_and_delete_despite_name_collision() {
    check_collision(MAIN, "PATCH", ACTIONS);
}

fn check_collision<const N: usize>(base: &str, enable_method: &str, actions: [&str; N]) {
    let core = start_directory();
    let port = core.api_listener_addrs()[0].port();
    let rows = list(port, base);
    assert_eq!(rows.len(), 2);
    let first = account(&rows[0]);
    let second = account(&rows[1]);
    let first_path = format!("{base}/{}", encoded(first));
    let second_path = format!("{base}/{}", encoded(second));
    let collision = json!({"name":second}).to_string();
    let renamed = request(port, "PATCH", &first_path, Some(1), Some(&collision));
    assert_eq!(account(&renamed["peer"]), first);
    let before = request(port, "GET", &second_path, None, None);
    assert_eq!(account(&before["peer"]), second);
    let survivor = CancellationToken::new();
    let selected = CancellationToken::new();
    let survivor_guard = flow(&core, &rows[0], survivor.clone());
    let old_guard = flow(&core, &rows[1], selected.clone());
    let result = request(
        port,
        "PATCH",
        &second_path,
        Some(2),
        Some(r#"{"enabled":false}"#),
    );
    let correct = account(&result["peer"]) == second;
    let cancelled = (survivor.is_cancelled(), selected.is_cancelled());
    eprintln!(
        "path={base} enable={enable_method} selected ID matched={correct}, cancelled (name owner, ID owner)={cancelled:?}"
    );
    if !correct || cancelled != (false, true) {
        drop((survivor_guard, old_guard));
        assert!(core.shutdown().expect("failed scenario stopped").is_clean());
        panic!(
            "detail and patch selected different peers, ID match={correct}, cancellation={cancelled:?}"
        );
    }
    assert_eq!(result["kickedSessions"], 1);
    assert_eq!(result["configGen"], 3);
    assert!(device_record(&core, first).expect("surviving device").1);
    assert!(!device_record(&core, second).expect("disabled device").1);
    let enabled = request(
        port,
        enable_method,
        &second_path,
        Some(3),
        Some(r#"{"enabled":true}"#),
    );
    assert_eq!(account(&enabled["peer"]), second);
    assert_eq!(enabled["configGen"], 4);
    let fresh = CancellationToken::new();
    let active_guard = flow(&core, &rows[1], fresh.clone());
    let kick_path = format!("{second_path}/kick");
    for expected in [1, 0] {
        let reply = request(port, "POST", &kick_path, Some(4), Some("{}"));
        assert_eq!(account(&reply), second);
        assert_eq!(reply["kickedSessions"], expected);
        assert_eq!(reply["configGen"], 4);
    }
    assert!(fresh.is_cancelled());
    let last = CancellationToken::new();
    let last_guard = flow(&core, &rows[1], last.clone());
    let deletion = request(port, "DELETE", &second_path, Some(4), Some("{}"));
    assert_eq!(account(&deletion), second);
    assert_eq!(deletion["configGen"], 5);
    assert_eq!(deletion["kickedSessions"], 1);
    assert!(last.is_cancelled());
    assert!(device_record(&core, second).is_none());
    assert!(device_record(&core, first).expect("remaining device").1);
    assert_eq!(
        statuses(port, &second_path, actions),
        [404; N],
        "retired ID still matches a name"
    );
    let retained = request(port, "GET", &first_path, None, None);
    assert_eq!(account(&retained["peer"]), first);
    assert_eq!(retained["peer"]["name"], second);
    assert_eq!(retained["configGen"], 5);
    assert!(!survivor.is_cancelled());
    drop((survivor_guard, old_guard, active_guard, last_guard));
    assert!(core.shutdown().expect("core stopped").is_clean());
}

#[test]
fn wg_peer_identity_display_names_never_authorize_single_object_actions() {
    let core = start_directory();
    let port = core.api_listener_addrs()[0].port();
    let bridge = core.control().api_bridge().expect("bridge");
    let original = list(port, MAIN);
    let same_names = list(port, OTHER)
        .iter()
        .filter(|row| row["name"] == "Alice")
        .count();
    assert_eq!(same_names, 2);
    let sequence = bridge.event_bus.current_seq();
    let names = statuses(port, &format!("{MAIN}/Alice"), ACTIONS);
    let duplicates = statuses(port, &format!("{OTHER}/Alice"), ACTIONS);
    let by_public_key = statuses(
        port,
        &format!(
            "{MAIN}/{}",
            encoded(original[0]["publicKey"].as_str().expect("public key"))
        ),
        ACTIONS,
    );
    let generation = bridge.generation_state().snapshot();
    let changes = bridge.event_bus.current_seq() - sequence;
    let current = list(port, MAIN);
    assert!(core.shutdown().expect("core stopped").is_clean());
    eprintln!(
        "unique name={names:?} ambiguous name={duplicates:?} public key={by_public_key:?} version={generation:?} events={changes}"
    );
    assert_eq!(names, [404; ACTIONS.len()]);
    assert_eq!(duplicates, [404; ACTIONS.len()]);
    assert_eq!(by_public_key, [404; ACTIONS.len()]);
    assert_eq!(generation, (1, false));
    assert_eq!(changes, 0);
    assert_eq!(original, current);
}

#[test]
fn wg_peer_identity_requires_the_original_parent_even_when_another_name_matches_the_id() {
    let core = start_directory();
    let port = core.api_listener_addrs()[0].port();
    let primary = list(port, MAIN);
    let other = list(port, OTHER);
    let id = account(&primary[0]);
    let other_path = format!("{OTHER}/{}", encoded(account(&other[0])));
    let body = json!({"name":id}).to_string();
    let _response = request(port, "PATCH", &other_path, Some(1), Some(&body));
    let before = list(port, OTHER);
    let stale = statuses(port, &format!("{OTHER}/{}", encoded(id)), ACTIONS);
    let after = list(port, OTHER);
    let generation = core
        .control()
        .api_bridge()
        .expect("bridge")
        .generation_state()
        .snapshot();
    assert!(core.shutdown().expect("core stopped").is_clean());
    eprintln!("wrong parent={stale:?} version={generation:?}");
    assert_eq!(stale, [404; ACTIONS.len()]);
    assert_eq!(generation, (2, true));
    assert_eq!(before, after);
}

#[test]
fn wg_peer_name_selection_returns_every_exact_match_in_list_order_under_the_requested_parent() {
    let core = start_directory();
    let port = core.api_listener_addrs()[0].port();
    let directory = list(port, OTHER);
    let expected: Vec<_> = directory
        .iter()
        .filter(|row| row["name"] == "Alice")
        .cloned()
        .collect();
    assert_eq!(expected.len(), 2);
    let secondary = list(port, &format!("{OTHER}?name=Alice"));
    let unique = list(port, &format!("{MAIN}?name=%41lice"));
    let missing = list(port, &format!("{OTHER}?name=alice"));
    let longer = list(port, &format!("{OTHER}?name=Alice-2"));
    let inaccessible = list(port, &format!("{MAIN}?name=Alice-2"));
    let unchanged = list(port, OTHER);
    let generation = core
        .control()
        .api_bridge()
        .expect("bridge")
        .generation_state()
        .snapshot();
    assert!(core.shutdown().expect("core stopped").is_clean());
    eprintln!(
        "exact={} primary={} case_miss={} longer={} other_parent={}",
        secondary.len(),
        unique.len(),
        missing.len(),
        longer.len(),
        inaccessible.len()
    );
    assert_eq!(secondary, expected);
    assert_eq!(unique.len(), 1);
    assert_eq!(unique[0]["name"], "Alice");
    assert!(missing.is_empty() && inaccessible.is_empty());
    assert_eq!(longer.len(), 1);
    assert_eq!(longer[0]["name"], "Alice-2");
    assert_eq!(directory, unchanged);
    assert_eq!(generation, (1, false));
}

#[test]
fn wg_peer_name_selection_decodes_values_once_and_rejects_bad_or_ambiguous_filters() {
    let core = start_directory();
    let port = core.api_listener_addrs()[0].port();
    let original = list(port, MAIN);
    let id = account(&original[0]);
    let label = "Group+&\u{96ea}%41";
    let body = json!({"name":label}).to_string();
    let reply = request(
        port,
        "PATCH",
        &format!("{MAIN}/{}", encoded(id)),
        Some(1),
        Some(&body),
    );
    assert_eq!(reply["peer"]["name"], label);
    let exact = list(port, &format!("{MAIN}?name={}", encoded(label)));
    let ambiguous = ["name=Alice&name=Bob", "name=%ZZ", "name=%FF"].map(|query| {
        let (status, _) =
            http_api_request(port, "GET", &format!("{MAIN}?{query}"), SECRET, None, None);
        status
    });
    assert!(core.shutdown().expect("core stopped").is_clean());
    eprintln!("decoded={} invalid={ambiguous:?}", exact.len());
    assert_eq!(exact.len(), 1);
    assert_eq!(account(&exact[0]), id);
    assert_eq!(ambiguous, [400; 3]);
}
