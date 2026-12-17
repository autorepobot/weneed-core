// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reverse handoff eligibility depends on the chosen peer and credentials.

use super::{bridge_pool_digest, portal_pool_digest};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{Value, json};
use weneed_config_adapter::parse_native_config_json;

const ACCOUNT: &str = "aaaabbbb-1111-4111-8111-ccccddddeeee";
const OTHER: &str = "11112222-3333-4444-8555-666677778888";

fn bridge(public_key: u8) -> Value {
    let key = Base64UrlUnpadded::encode_string(&[public_key; 32]);
    json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"bridge","protocol":"vlessReverse","settings":{"outbound":"tunnel","minWorkers":1}}],
        "outbound":[{"tag":"tunnel","protocol":"vless","server":{"address":"127.0.0.1","port":443},
            "settings":{"uuid":ACCOUNT,"flow":"vision",
                "encryption":{"scheme":"mlkem768x25519plus","mode":"native","rtt":"0rtt","publicKeys":[key]}}},
            {"tag":"normal","protocol":"direct"}],
        "route":{"final":"normal"}
    })
}

fn bridge_id(doc: &Value) -> [u8; 32] {
    let config = parse_native_config_json(&doc.to_string()).expect("bridge plan");
    let incoming = &config.inbounds()[0];
    let plan = incoming.vless_reverse().expect("bridge");
    bridge_pool_digest(incoming.tag(), plan)
}

fn portal(tag: &str, inbound: &str) -> Value {
    json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":inbound,"protocol":"vless","listen":{"address":"127.0.0.1","port":443},
            "settings":{"udpRelay":false,"users":[{"uuid":ACCOUNT,"name":"account"}]}}],
        "outbound":[{"tag":tag,"protocol":"vlessReverse","settings":{"inbound":inbound,"users":[ACCOUNT]}}],
        "route":{"final":tag}
    })
}

fn portal_id(doc: &Value) -> [u8; 32] {
    let config = parse_native_config_json(&doc.to_string()).expect("portal plan");
    let outgoing = &config.outbounds()[0];
    portal_pool_digest(outgoing.tag(), outgoing.vless_reverse().expect("portal"))
}

#[test]
fn bridge_rotation_of_the_same_accounts_encryption_key_requires_a_new_connection() {
    let baseline = bridge_id(&bridge(17));
    assert_ne!(baseline, bridge_id(&bridge(19)));
    let mut change = bridge(17);
    change["outbound"][1]["tag"] = json!("other");
    change["route"]["final"] = json!("other");
    assert_eq!(
        baseline,
        bridge_id(&change),
        "a routing-only change can reuse the worker"
    );
}

#[test]
fn portal_tags_have_independent_boundaries() {
    assert_ne!(portal_id(&portal("a", "bc")), portal_id(&portal("ab", "c")));
}

#[test]
fn only_bound_accounts_affect_the_portal_authentication_identity() {
    let mut doc = portal("reverse", "ingress");
    let original = portal_id(&doc);
    doc["inbound"][0]["settings"]["users"]
        .as_array_mut()
        .expect("accounts")
        .push(json!({"uuid":OTHER,"name":"sibling"}));
    assert_eq!(original, portal_id(&doc));
    doc["inbound"][0]["settings"]["users"][0]["enabled"] = json!(false);
    assert_ne!(original, portal_id(&doc));
}
