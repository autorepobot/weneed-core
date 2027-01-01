// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Catalog maintenance guard. Route aliases deliberately share one business name.
use super::{Binding, LIVE, PLANNED, Service};
use std::collections::BTreeSet;

fn literals(source: &str) -> impl Iterator<Item = &str> {
    source.split('"').skip(1).step_by(2)
}

#[test]
fn every_native_rpc_has_a_registered_business_operation() {
    let handlers = include_str!("../../grpc_wire/rpc_handlers.rs");
    let methods = literals(handlers)
        .chain(literals(include_str!("../../grpc_wire/rpc_handlers/peer_operations.rs")))
        .filter_map(|path| path.strip_prefix("/weneed.api.v1.ManagementService/"))
        .map(|method| {
            let mut name = method.to_owned();
            name.get_mut(..1)
                .expect("ASCII method")
                .make_ascii_lowercase();
            name
        })
        .collect::<BTreeSet<_>>();
    let registered = LIVE
        .iter()
        .filter(|op| matches!(op.1, Service::Native | Service::Grpc))
        .map(|op| match op.0 {
            "resetStats" => "queryStats".to_owned(),
            name => name.to_owned(),
        })
        .collect();
    assert_eq!(methods, registered);
}

#[test]
fn native_http_operations_cover_each_object_route_and_keep_compatibility_aliases_out() {
    // Include only the canonical management paths. A second verb reaching
    // the same handler is not another API operation.
    let routes = [
        ("getStatus", "status"),
        ("getOperation", "operations/detail"),
        ("listOperations", "operations"),
        ("getVersion", "version"),
        ("getCapabilities", "capabilities"),
        ("getStats", "stats"),
        ("listConnections", "connections"),
        ("closeAllConnections", "connections"),
        ("closeConnection", "connections/"),
        ("listOutbounds", "outbounds"),
        ("getOutbound", "outbounds/"),
        ("getGroups", "groups"),
        ("selectGroup", "groups/"),
        ("getMode", "mode"),
        ("setMode", "mode"),
        ("listRuleSets", "rulesets"),
        ("refreshRuleSet", "rulesets/"),
        ("issueWsTicket", "ws-ticket"),
        ("reload", "reload"),
        ("streamEvents", "events"),
        ("listInbounds", "inbounds"),
        ("setInboundAuthMode", "inbounds/"),
        ("listInboundUsers", "inbounds/"),
        ("createInboundUser", "inbounds/"),
        ("getInboundUser", "inbounds/"),
        ("patchInboundUser", "inbounds/"),
        ("deleteInboundUser", "inbounds/"),
        ("kickInboundUser", "inbounds/"),
        ("getInboundUserCredential", "inbounds/"),
        ("listEndpoints", "endpoints"),
        ("listEndpointPeers", "endpoints/"),
        ("createEndpointPeer", "endpoints/"),
        ("getEndpointPeer", "endpoints/"),
        ("patchEndpointPeer", "endpoints/"),
        ("deleteEndpointPeer", "endpoints/"),
        ("kickEndpointPeer", "endpoints/"),
    ];
    let names: BTreeSet<_> = routes.iter().map(|(name, _)| *name).collect();
    assert_eq!(names.len(), routes.len());
    let registered = LIVE
        .iter()
        .filter(|op| matches!(op.1, Service::Native | Service::Http))
        .map(|op| op.0)
        .collect();
    assert_eq!(names, registered);
    let paths = literals(include_str!("../../handlers/mod.rs"))
        .chain(literals(include_str!("../../handlers/endpoints_reload.rs")))
        .filter_map(|value| value.strip_prefix("/api/v1/"))
        .filter(|value| !value.is_empty())
        .collect::<BTreeSet<_>>();
    assert_eq!(paths, routes.iter().map(|(_, path)| *path).collect());
    for (source, resources) in [
        (
            include_str!("../../handlers/inbounds.rs"),
            &["auth-mode", "users", "credential", "kick"][..],
        ),
        (
            include_str!("../../handlers/endpoints_reload.rs"),
            &["peers", "users", "kick"][..],
        ),
    ] {
        let actual = source
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("[raw_tag,"))
            .flat_map(literals)
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, resources.iter().copied().collect());
    }
}

#[test]
fn no_operation_name_collides_with_another_binding_or_an_unimplemented_action() {
    let mut seen = BTreeSet::new();
    for name in LIVE
        .iter()
        .map(|Binding(name, ..)| *name)
        .chain(PLANNED.iter().copied())
    {
        assert!(seen.insert(name), "duplicate operation {name}");
        assert!(name.as_bytes().first().is_some_and(u8::is_ascii_lowercase));
        assert!(name.bytes().all(|b| b.is_ascii_alphanumeric()));
    }
}
