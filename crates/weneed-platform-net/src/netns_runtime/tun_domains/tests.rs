// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use serde_json::json;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json_for_platform};

fn plan(settings: &[serde_json::Value; 2]) -> CoreConfigPlan {
    let cfg = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[
            {"tag":"main","protocol":"tun","settings":settings[0]},
            {"tag":"peer","protocol":"tun","settings":settings[1]}
        ],
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
        .expect("identity cannot be inferred from these two different paths")
}

fn devices() -> [serde_json::Value; 2] {
    let settings = |index: u8| {
        json!({
            "interfaceName":format!("tun{index}"),
            "address":[format!("192.0.{index}.1/30")],
            "route":{"autoRoute":true,"autoDetectInterface":false},
            "dns":{"mode":"disabled"}
        })
    };
    let mut other = settings(2);
    other["netns"] = json!("/run/netns/alias");
    [settings(1), other]
}

#[test]
fn named_and_current_namespaces_can_refer_to_the_same_kernel_object() {
    let config = plan(&devices());
    let tuns = config.tuns();
    assert_ne!(tuns[0].netns(), tuns[1].netns());
    validate_resolved_domains(tuns, |spec| Ok((u64::from(spec.is_some()), 40_u64)))
        .expect("different device identity, same inode number");
    validate_resolved_domains(tuns, |spec| Ok((8_u64, u64::from(spec.is_some()))))
        .expect("same device, different inode");
    let err = validate_resolved_domains(tuns, |_| Ok((8_u64, 40_u64)))
        .expect_err("one namespace with two implicit route owners");
    assert!(err.contains("tableIndex and ruleIndex"), "{err}");
}

#[test]
fn a_pending_namespace_is_checked_again_when_the_owner_is_known() {
    let mut pair = devices();
    pair[0]["netns"] = json!("app");
    let config = plan(&pair);
    let tuns = config.tuns();
    validate_resolved_domains(tuns, |spec| {
        Ok((spec == Some("app")).then_some((7_u64, 3_u64)))
    })
    .expect("an unmaterialized namespace has an independent identity");
    let err = validate_resolved_domains(tuns, |_| Ok(Some((7_u64, 3_u64))))
        .expect_err("a retained owner and the supplied handle now match");
    assert!(err.contains("tableIndex and ruleIndex"), "{err}");
}

#[test]
fn aliases_succeed_with_explicit_isolated_policy_and_one_dns_publisher() {
    let mut pair = devices();
    for (index, table, rule) in [(0, 100, 200), (1, 101, 210)] {
        pair[index]["route"]["tableIndex"] = json!(table);
        pair[index]["route"]["ruleIndex"] = json!(rule);
    }
    pair[0]["dns"] = json!({"mode":"systemAndHijack"});
    let config = plan(&pair);
    validate_resolved_domains(config.tuns(), |_| Ok(7)).expect("explicit independent policies");
    for (field, replacement, expected) in [
        ("interfaceName", json!("tun1"), "interfaceName"),
        ("address", json!(["192.0.1.1/30"]), "IPv4"),
        (
            "dns",
            json!({"mode":"systemAndHijack"}),
            "publishing system DNS",
        ),
        (
            "route",
            json!({"autoRoute":true,"tableIndex":100,"ruleIndex":210}),
            "tableIndex",
        ),
        (
            "route",
            json!({"autoRoute":true,"tableIndex":101,"ruleIndex":201}),
            "ruleIndex",
        ),
    ] {
        let mut invalid = pair.clone();
        invalid[1][field] = replacement;
        let config = plan(&invalid);
        let err =
            validate_resolved_domains(config.tuns(), |_| Ok(7)).expect_err("cross-alias conflict");
        assert!(err.contains(expected), "{field}: {err}");
    }
}

#[test]
fn missing_identity_fails_closed_only_when_distinct_domains_need_comparison() {
    let config = plan(&devices());
    let unavailable = "namespace identity unavailable";
    let err = validate_resolved_domains(config.tuns(), |_| Err::<u64, _>(unavailable))
        .expect_err("cannot prove namespace isolation");
    assert_eq!(err, unavailable);
    validate_resolved_domains(&config.tuns()[..1], |_| Err::<u64, _>(unavailable))
        .expect("single device needs no identity lookup");
}

#[cfg(target_os = "linux")]
#[test]
fn opened_current_namespace_and_its_alias_have_identical_kernel_keys() {
    use crate::netns_runtime::{LinuxNetnsHandle, LinuxNetnsHandleKind, LinuxNetnsMap};
    use std::sync::Arc;

    // Read the current thread's object twice without setns, a privileged
    // operation even for a handle pointing at the caller's own namespace.
    let current = LinuxNetnsHandle::opened_tun_namespace(None).expect("current namespace");
    let mut map = LinuxNetnsMap::default();
    let pair = devices();
    let config = plan(&pair);
    let alias = config.tuns()[1].netns().expect("alternate name");
    let fd = std::fs::File::open("/proc/thread-self/ns/net").expect("current namespace file");
    let handle = LinuxNetnsHandle {
        kind: LinuxNetnsHandleKind::Existing(fd.into()),
    };
    assert_eq!(
        LinuxNetnsHandle::opened_tun_namespace(Some(&handle)).expect("opened identity"),
        current
    );
    map.named.insert(alias.into(), Arc::new(handle));
    let conflict = map
        .validate_tun_domains(config.tuns())
        .expect_err("alias must share the same numbering");
    assert!(
        conflict.0.contains("tableIndex and ruleIndex"),
        "{conflict}"
    );
    let mut manual = pair;
    manual[1]["route"]["autoRoute"] = json!(false);
    map.validate_tun_domains(plan(&manual).tuns())
        .expect("single automatic owner");
}

#[cfg(target_os = "linux")]
#[test]
fn post_open_identity_does_not_create_an_unmaterialized_namespace() {
    use crate::netns_runtime::{LinuxNetnsHandle, LinuxNetnsMap, RealLinuxUnshareOps};
    use std::sync::Arc;

    let map = LinuxNetnsMap::default();
    let handle = LinuxNetnsHandle::unshare(
        "pending".into(),
        None,
        Arc::new(RealLinuxUnshareOps),
        Arc::clone(&map.registry),
        Arc::clone(&map.handoff_prev),
    );
    let error = LinuxNetnsHandle::opened_tun_namespace(Some(&handle))
        .expect_err("an unmaterialized holder cannot establish isolation");
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    assert!(map.registry.get_slot("pending").is_none());
}
