// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual Core route strategy controls use real configured protocol peers.
//! Local DNS counts and endpoint accepts distinguish the selected path.
use super::*;
use std::collections::BTreeMap;

const OVERLAP: &str = "overlap.route.mixed.invalid";
const RESOLVED: &str = "resolved.route.mixed.invalid";
const FAILURE: &str = "failure.route.mixed.invalid";
const DEFAULT: &str = "default.route.mixed.invalid";

#[derive(Clone)]
struct RouteDns {
    calls: Arc<Mutex<BTreeMap<String, usize>>>,
}

impl RouteDns {
    fn new() -> Self {
        Self {
            calls: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn count(&self, name: &str) -> usize {
        self.calls.lock().unwrap().get(name).copied().unwrap_or(0)
    }
}

impl Resolver for RouteDns {
    fn lookup(&self, name: &DomainName, query: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(
            query,
            ResolveQuery::BOTH,
            "existing route/Freedom BOTH contract"
        );
        *self
            .calls
            .lock()
            .unwrap()
            .entry(name.as_str().to_owned())
            .or_default() += 1;
        match name.as_str() {
            OVERLAP | RESOLVED | DIRECT_DOMAIN => Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            DEFAULT => Ok(vec!["192.0.2.77".parse().unwrap()]),
            FAILURE => Err(ResolveError::failed("scripted route-only DNS failure")),
            other => panic!("unexpected local DNS for proxy target/node {other}"),
        }
    }
}

fn route_server_value(address: SocketAddr, raw: bool) -> Value {
    let mut value = if raw {
        raw_server_value(address)
    } else {
        server_value(address)
    };
    let names = [OVERLAP, RESOLVED, FAILURE, DEFAULT];
    for name in names {
        value["dns"]["resolvers"][0]["settings"]["entries"][name] = json!("127.0.0.1");
    }
    // Deliberately no literal-IP rule: changing a routed domain into its
    // resolution address would make the actual peer reject the request.
    value["route"]["rules"][0]["when"]["domain"] = json!(names);
    value
}

fn route_value(address: SocketAddr, raw: SocketAddr, grpc: SocketAddr, strategy: &str) -> Value {
    let mut value = mixed_value(address, raw, Some(grpc));
    let rules = match strategy {
        "AsIs" => json!([
            {"when": {"all": [{"domain": [OVERLAP, RESOLVED, FAILURE, DEFAULT]}, {"dstIp": ["127.0.0.1/32"]}]}, "action": {"type": "route", "outbound": "raw"}},
            {"when": {"domain": [OVERLAP, FAILURE]}, "action": {"type": "route", "outbound": "grpc"}},
            {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "direct"}},
            {"action": {"type": "reject"}}
        ]),
        "IPIfNonMatch" => json!([
            {"when": {"domain": [OVERLAP, FAILURE]}, "action": {"type": "route", "outbound": "grpc"}},
            {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "direct"}},
            {"action": {"type": "resolve"}},
            {"when": {"all": [{"domain": [OVERLAP, RESOLVED, FAILURE, DEFAULT]}, {"dstIp": ["127.0.0.1/32"]}]}, "action": {"type": "route", "outbound": "raw"}},
            {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "direct"}},
            {"action": {"type": "reject"}}
        ]),
        "IPOnDemand" => json!([
            {"action": {"type": "resolve"}},
            {"when": {"all": [{"domain": [OVERLAP, RESOLVED, FAILURE, DEFAULT]}, {"dstIp": ["127.0.0.1/32"]}]}, "action": {"type": "route", "outbound": "raw"}},
            {"when": {"domain": [OVERLAP, FAILURE]}, "action": {"type": "route", "outbound": "grpc"}},
            {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "direct"}},
            {"action": {"type": "reject"}}
        ]),
        other => panic!("unexpected strategy {other}"),
    };
    value["route"] = json!({"rules": rules});
    value
}

fn strategy_case(strategy: &str) {
    let raw_listener = reservation();
    let raw_address = raw_listener.local_addr().unwrap();
    let grpc_listener = reservation();
    let grpc_address = grpc_listener.local_addr().unwrap();
    let client_listener = reservation();
    let address = client_listener.local_addr().unwrap();
    let resolver = RouteDns::new();
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(
            &route_value(address, raw_address, grpc_address, strategy).to_string(),
        )
        .unwrap(),
        resolver.clone(),
        FirstAddress,
        platform(),
        policy(),
    )
    .prepare()
    .expect("all existing routing strategies must reach the mixed native dispatcher");
    assert!(
        resolver.calls.lock().unwrap().is_empty(),
        "prepare performs no DNS"
    );
    let raw = raw_server(&route_server_value(raw_address, true), raw_listener);
    let grpc = start_server(&route_server_value(grpc_address, false), grpc_listener);
    drop(client_listener);
    let client = prepared.start().unwrap();
    mixed_exchange(address, OVERLAP, 37);
    mixed_exchange(address, FAILURE, 41);
    mixed_exchange(address, "127.0.0.1", 43);
    let (successes, blocks, raw_connections, grpc_requests) = if strategy == "AsIs" {
        blocked(address, RESOLVED);
        (3, 2, 0, 2)
    } else {
        mixed_exchange(address, RESOLVED, 47);
        (
            4,
            1,
            if strategy == "IPOnDemand" { 2 } else { 1 },
            if strategy == "IPOnDemand" { 1 } else { 2 },
        )
    };
    blocked(address, DEFAULT);
    let on_demand = usize::from(strategy == "IPOnDemand");
    let non_as_is = usize::from(strategy != "AsIs");
    assert_eq!(resolver.count(OVERLAP), on_demand);
    assert_eq!(resolver.count(FAILURE), on_demand);
    assert_eq!(resolver.count(RESOLVED), non_as_is);
    assert_eq!(resolver.count(DEFAULT), non_as_is);
    assert_eq!(
        resolver.calls.lock().unwrap().values().sum::<usize>(),
        2 * on_demand + 2 * non_as_is
    );
    finish_mixed(client, successes, blocks);
    finish_raw_server(raw, raw_connections);
    finish_server(grpc, grpc_requests, grpc_requests);
    eprintln!(
        "MIXED_ROUTING strategy={strategy} calls={:?} raw_connections={raw_connections} grpc_requests={grpc_requests}",
        resolver.calls.lock().unwrap()
    );
}

#[test]
fn mixed_routing_as_is_order_literal_default_and_original_proxy_domain() {
    strategy_case("AsIs");
}

#[test]
fn mixed_routing_ip_if_non_match_order_literal_default_and_original_proxy_domain() {
    strategy_case("IPIfNonMatch");
}

#[test]
fn mixed_routing_ip_on_demand_order_failure_fallback_and_original_proxy_domain() {
    strategy_case("IPOnDemand");
}

#[test]
fn mixed_routing_resolved_direct_reuses_route_lookup_within_one_request() {
    let raw_listener = reservation();
    let raw_address = raw_listener.local_addr().unwrap();
    let client_listener = reservation();
    let address = client_listener.local_addr().unwrap();
    let mut value = mixed_value(address, raw_address, None);
    value["route"] = json!({
        "rules": [
            {"action": {"type": "resolve", "overrideDest": true}},
            {"when": {"all": [{"domain": [DIRECT_DOMAIN]}, {"dstIp": ["127.0.0.1/32"]}]}, "action": {"type": "route", "outbound": "direct"}},
            {"action": {"type": "reject"}}
        ]
    });
    let resolver = RouteDns::new();
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        resolver.clone(),
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .expect("native route DNS and Direct must share the request resolution");
    drop(client_listener);
    let client = prepared.start().unwrap();
    mixed_exchange(address, DIRECT_DOMAIN, 53);
    assert_eq!(
        resolver.count(DIRECT_DOMAIN),
        1,
        "routing BOTH + Direct BOTH reuse the same result"
    );
    mixed_exchange(address, DIRECT_DOMAIN, 59);
    assert_eq!(
        resolver.count(DIRECT_DOMAIN),
        2,
        "request memo does not become an unscoped global cache"
    );
    finish_mixed(client, 2, 0);
    raw_listener.set_nonblocking(true).unwrap();
    assert_eq!(
        raw_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "unused RAW endpoint opened a socket"
    );
}

#[test]
fn mixed_configured_raw_only_uses_owned_hosts_resolver_for_proxy_node() {
    let raw_listener = reservation();
    let raw_address = raw_listener.local_addr().unwrap();
    let client_listener = reservation();
    let address = client_listener.local_addr().unwrap();
    let mut value = mixed_value(address, raw_address, None);
    value["outbound"][1]["server"]["address"] = json!("node.raw.mixed.invalid");
    value["outbound"][1]["dial"] = json!({"domainResolver": "hosts"});
    value["dns"] = json!({
        "ipStrategy": "ipv4Only",
        "resolvers": [{
            "tag": "hosts",
            "type": "hosts",
            "settings": {"entries": {"node.raw.mixed.invalid": "127.0.0.1"}}
        }],
        "final": "hosts"
    });
    let prepared = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .expect("configured RAW-only Core must create its configured DNS owner");
    let raw = raw_server(&raw_server_value(raw_address), raw_listener);
    drop(client_listener);
    let client = prepared.start().unwrap();
    mixed_exchange(address, RAW_DOMAIN, 61);
    let control = client.control();
    finish_mixed(client, 1, 0);
    let report = control.wait().unwrap();
    let network = report
        .configured_network()
        .expect("configured RAW-only DNS owner report");
    assert_eq!(network.commands_admitted(), 1);
    assert_eq!(network.lookups_succeeded(), 1);
    assert_eq!(network.udp_queries(), 0);
    assert_eq!(network.lookups_failed(), 0);
    finish_raw_server(raw, 1);
    eprintln!("MIXED_CONFIGURED_RAW_NODE network={network:?}");
}
