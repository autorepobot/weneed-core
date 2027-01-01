// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test the public document, independent of the registry's internal shape.
use crate::api_runtime::{ApiEndpointState, capabilities::Snapshot, tests::test_state};
use serde_json::Value;
use std::collections::BTreeMap;
use weneed_config_adapter::NativeApiProtocol::{self, Grpc, WeneedHttp};

type Catalog = BTreeMap<String, [String; 3]>;

fn operations(listener: &ApiEndpointState) -> Catalog {
    let result: Value =
        serde_json::from_str(&Snapshot::capture(listener).json()).expect("capabilities");
    let mut rows = BTreeMap::new();
    for entry in result["operations"].as_array().expect("operation catalog") {
        let name = entry["name"].as_str().expect("operation");
        let answers = ["supported", "available", "permitted"]
            .map(|k| entry[k].as_str().expect("answer").to_owned());
        assert!(rows.insert(name.to_owned(), answers).is_none(), "{name}");
    }
    rows
}

fn view(protocols: &[NativeApiProtocol], read_only: bool) -> Catalog {
    let mut state = (*test_state(read_only, Some("catalog-only"), &[])).clone();
    state.protocols = protocols.into();
    operations(&state)
}

#[test]
fn native_routes_do_not_inherit_unrelated_listener_protocols() {
    let shared = view(&[Grpc, WeneedHttp], true);
    let http = view(&[WeneedHttp], true);
    let grpc = view(&[Grpc], true);
    for key in ["getVersion", "getStatus", "getCapabilities", "streamEvents"] {
        for catalog in [&http, &grpc, &shared] {
            assert_eq!(catalog[key], ["yes", "yes", "yes"], "{key}");
        }
    }
    assert_eq!(http["issueWsTicket"], ["yes", "yes", "yes"]);
    assert_eq!(grpc["issueWsTicket"], ["yes", "no", "yes"]);
    assert_eq!(grpc["queryStats"], ["yes", "no", "yes"]);
    assert_eq!(grpc["resetStats"], ["yes", "no", "no"]);
    assert_eq!(view(&[Grpc], false)["resetStats"], ["yes", "no", "yes"]);
    assert_eq!(http["resetStats"], ["yes", "no", "no"]);
    assert_eq!(shared["issueWsTicket"], http["issueWsTicket"]);
    assert_eq!(shared["closeConnection"], ["yes", "no", "no"]);
    assert_eq!(shared["selectGroup"], ["yes", "no", "no"]);
    assert_eq!(shared["refreshRuleSet"], ["yes", "no", "no"]);
    assert_eq!(shared["createInboundUser"], ["yes", "no", "no"]);
    assert!(!shared.contains_key("getInboundUserCredential"));
    let writable = view(&[WeneedHttp], false);
    assert_eq!(writable["getInboundUserCredential"], ["yes", "no", "yes"]);
    assert_eq!(writable["reload"], ["yes", "no", "yes"]);
}

#[tokio::test]
async fn query_stats_has_a_separate_write_decision_for_reset() {
    use super::{BOUND, exchange, prepare, query};
    const QUERY: &str = "/weneed.api.v1.ManagementService/QueryStats";
    let (address, owner) =
        super::super::super::start_prepared_on_free_port(|addr| prepare(addr, true));
    let (plain, reset, result) = tokio::time::timeout(BOUND, async {
        let plain = exchange(address, QUERY, true, Some(&[0; 5])).await;
        // A true reset flag in field two changes the access requirement.
        let reset = exchange(address, QUERY, true, Some(&[0, 0, 0, 0, 2, 16, 1])).await;
        (plain, reset, query(address).await)
    })
    .await
    .expect("read and reset decisions");
    assert!(owner.shutdown());
    assert_eq!(plain.code.as_deref(), Some("0"));
    assert_eq!(reset.code.as_deref(), Some("7"));
    let rows = result["operations"].as_array().expect("operations");
    for (name, permitted) in [("queryStats", "yes"), ("resetStats", "no")] {
        let row = rows
            .iter()
            .find(|op| op["name"] == name)
            .expect("registered action");
        assert_eq!(row["permitted"], permitted, "{name}");
    }
}

#[test]
fn agreed_but_unimplemented_operations_have_no_dependent_answers() {
    let rows = view(&[Grpc, WeneedHttp], false);
    for key in [
        "createInbound",
        "createGroup",
        "saveConfig",
        "getInbound",
        "getGroup",
        "replaceGroup",
        "replaceEndpoint",
        "patchOutbound",
        "deleteInbound",
        "validateConfig",
        "applyConfigBatch",
        "batchGetObjectStatus",
        "startInbound",
        "stopInbound",
        "streamLogs",
        "getRunningConfig",
        "getStartupConfig",
        "getConfigSchema",
    ] {
        assert_eq!(rows[key], ["no", "notApplicable", "notApplicable"], "{key}");
    }
}

#[test]
fn selectable_objects_and_read_only_queries_are_distinct() {
    let read_only = view(&[Grpc, WeneedHttp], true);
    let writable = view(&[Grpc, WeneedHttp], false);
    for name in [
        "getGroups",
        "getMode",
        "listRuleSets",
        "listOutbounds",
        "getOutbound",
    ] {
        assert_eq!(read_only[name], ["yes", "yes", "yes"], "{name}");
        assert_eq!(read_only[name], writable[name]);
    }
    for name in [
        "setMode",
        "selectGroup",
        "refreshRuleSet",
        "closeAllConnections",
        "patchInboundUser",
        "deleteInboundUser",
        "kickInboundUser",
        "setInboundAuthMode",
    ] {
        assert_eq!(read_only[name], ["yes", "no", "no"], "{name}");
        assert_eq!(writable[name], ["yes", "no", "yes"], "{name}");
    }
}

#[test]
fn operation_reads_are_independent_of_mutation_access_and_target_existence() {
    for name in ["getOperation", "listOperations"] {
        assert_eq!(view(&[WeneedHttp], true)[name], ["yes", "yes", "yes"]);
        assert_eq!(view(&[Grpc], true)[name], ["yes", "yes", "yes"]);
        assert_eq!(view(&[WeneedHttp, Grpc], false)[name], ["yes", "yes", "yes"]);
    }
}
