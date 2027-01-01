// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Run the normal host handoff and key rotation. No temporary socket or
//! replacement account manager is allowed to own the receipt ledger.
use super::super::{key_pair, test_policy, wireguard_account_id};
use super::access::Subscription;
use super::support::{SECRET, TAG, with_secret};
use crate::{
    AllowAllSocketPolicy, CoreInstanceBuilder, CoreReloadBlock, CoreReloadError, CoreReloadHost,
    CoreReloadOptions, CoreReloadPermissions, CoreReloadResource, CoreVlessClientConfig,
    PlatformNetwork, PlatformNetworkCoverage,
};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket},
    path::Path,
    sync::Arc,
};
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

struct NoLookup;
impl Resolver for NoLookup {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

#[test]
fn live_reload_rechecks_current_permissions_without_forgetting_completed_requests() {
    let (local, _, _) = key_pair(93);
    let (_, remote, public) = key_pair(65);
    let peer = wireguard_account_id(&public);
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve API");
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve device");
    let port = tcp.local_addr().expect("API port").port();
    let device_port = udp.local_addr().expect("device port").port();
    let prepare = |secret: &str, read_only: bool| {
        let value = json!({
            "general":{"schema":{"major":1,"minor":0},"api":{
                "enabled":true,"secret":secret,"protocols":["weneedHttp","grpc"],
                "readOnly":read_only,"listen":{"address":"127.0.0.1","port":port}
            }},
            "outbound":[{"tag":"d","protocol":"direct"}],
            "endpoints":[{"tag":TAG,"type":"wireguard","settings":{
                "privateKey":local,"address":["10.89.0.1/24"],"acceptInbound":true,
                "listen":{"address":"127.0.0.1","port":device_port},
                "peers":[{"publicKey":remote,"name":"same","allowedIps":["10.89.0.2/32"]}]
            }}],
            "route":{"final":"d"}
        });
        let plan =
            load_core_config_json_at(&value.to_string(), Path::new(".")).expect("reload plan");
        let lifecycle = plan.lifecycle();
        let net = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        CoreInstanceBuilder::new(plan, NoLookup, FirstAddress, net, test_policy())
            .with_vless_client(CoreVlessClientConfig::standard(None).expect("client"))
            .prepare()
            .map(|result| (result, lifecycle))
    };
    let (initial, lifecycle) = prepare(SECRET, false).expect("original");
    drop((tcp, udp));
    let mut host = CoreReloadHost::new(initial.start().expect("live instance"), lifecycle);
    let kick = |secret: &str, id: &str| {
        with_secret(
            port,
            secret,
            "POST",
            &format!("/api/v1/endpoints/{TAG}/peers/{peer}/kick"),
            &format!("Weneed-Operation-Id: {id}\r\nIf-Match: \"1\"\r\n"),
            "",
        )
    };
    let first = kick(SECRET, "before");
    assert_eq!(first.status, 200);
    assert_eq!(kick(SECRET, "second").status, 200);
    let get = |secret: &str, path: &str| with_secret(port, secret, "GET", path, "", "");
    let receipt = "/api/v1/operations/detail?operationId=before";
    let accepted = get(SECRET, receipt).json();
    let front = get(SECRET, "/api/v1/operations?pageSize=1").json();
    let cursor = front["nextCursor"].as_str().expect("continuation");
    let path = format!("/api/v1/operations?pageSize=1&cursor={cursor}");
    let updated = "synthetic-replacement-key";
    let mut old_stream = Subscription::new(port, SECRET, None);
    let change = |version| CoreReloadOptions {
        expected_config_gen: Some(version),
        ..CoreReloadOptions::default()
    };
    // A fixed WireGuard listener cannot share its UDP socket with a new
    // generation. A rejected rotation must leave the old receipt reader live.
    let shared = CoreReloadResource::SharedDatagram;
    let blocked = host.reload_with(change(1), || prepare(updated, true));
    assert!(matches!(
        blocked,
        Err(CoreReloadError::Blocked(CoreReloadBlock::InterruptionRequired(resource))) if resource == shared
    ));
    let blocked = host.reload_controlled(change(1), true, || prepare(updated, true));
    assert!(matches!(
        blocked,
        Err(CoreReloadError::Blocked(CoreReloadBlock::RecoveryRequired { resource, .. })) if resource == shared
    ));
    assert_eq!(host.snapshot().config_gen, 1);
    assert_eq!(get(SECRET, receipt).json(), accepted);
    assert_eq!(get(SECRET, &path).status, 200);
    assert_eq!(get(updated, receipt).status, 401);
    let refused = old_stream.next();
    assert_eq!(refused["kind"], "authFailure", "{refused}");
    assert!(!refused.to_string().contains(updated));

    let rotation = CoreReloadPermissions {
        allow_interruption: true,
        allow_without_recovery: true,
    };
    let next = host
        .reload_controlled(change(1), rotation, || prepare(updated, true))
        .expect("read-only handoff");
    assert_eq!(next.config_gen, 2);
    assert_eq!(old_stream.next()["reason"], "authChanged");
    drop(old_stream);
    assert_eq!(get(SECRET, receipt).status, 401);
    assert_eq!(get(updated, receipt).json(), accepted);
    assert_eq!(get(updated, &path).status, 409);
    let denied = kick(updated, "before");
    assert_eq!(denied.status, 403);
    assert!(denied.id().is_none());
    assert!(matches!(
        host.reload_with(change(2), || prepare(updated, false)),
        Err(CoreReloadError::Blocked(CoreReloadBlock::InterruptionRequired(resource))) if resource == shared
    ));
    assert_eq!(kick(updated, "before").status, 403);
    let next = host
        .reload_controlled(change(2), rotation, || prepare(updated, false))
        .expect("restore write access");
    assert_eq!(next.config_gen, 3);
    let reply = kick(updated, "before");
    assert_eq!(reply.id(), Some("before"));
    assert_eq!(reply.json(), first.json());
    assert_eq!(get(updated, receipt).json(), accepted);
    assert_eq!(
        host.active_control()
            .expect("current")
            .api_bridge()
            .expect("bridge")
            .config_gen(),
        3
    );
    let (_, result) = host.shutdown_and_take_control();
    assert!(result.expect("join").expect("active generation").is_clean());
}

#[test]
fn only_published_limits_can_compact_or_expand_shared_receipts() {
    let (private_key, _, _) = key_pair(105);
    let destination = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve remote peer");
    let remote_port = destination
        .local_addr()
        .expect("remote peer address")
        .port();
    let (_, remote, public) = key_pair(103);
    let peer = wireguard_account_id(&public);
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve API");
    let port = tcp.local_addr().expect("API address").port();
    let occupied =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve conflicting listener");
    let blocked = occupied.local_addr().expect("occupied address").port();
    let prepare = |entries: u32, details: u32, bytes: u32, conflict: bool| {
        let mut listeners = vec![json!({"address":"127.0.0.1","port":port})];
        if conflict {
            listeners.push(json!({"address":"127.0.0.1","port":blocked}));
        }
        let config = json!({
            "general":{
                "schema":{"major":1,"minor":0},
                "limits":{
                    "maxManagementOperations":entries,
                    "maxManagementOperationDetails":details,
                    "maxManagementOperationReplayBytes":bytes,
                    "maxDrainingGenerations":8
                },
                "api":{"enabled":true,"secret":SECRET,"protocols":["weneedHttp","grpc"],
                    "listen":listeners}
            },
            "outbound":[{"tag":"d","protocol":"direct"}],
            "endpoints":[{"tag":TAG,"type":"wireguard","settings":{
                "privateKey":private_key,"address":["10.90.0.1/24"],
                "peers":[{"publicKey":remote,"name":"existing","allowedIps":["10.90.0.2/32"],
                    "endpoint":{"address":"127.0.0.1","port":remote_port}}]
            }}],
            "route":{"final":"d"}
        });
        let plan = load_core_config_json_at(&config.to_string(), Path::new(".")).expect("plan");
        let lifecycle = plan.lifecycle();
        let net = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        CoreInstanceBuilder::new(plan, NoLookup, FirstAddress, net, test_policy())
            .with_vless_client(CoreVlessClientConfig::standard(None).expect("client"))
            .prepare()
            .map(|prepared| (prepared, lifecycle))
    };
    let (initial, lifecycle) = prepare(2, 2, 0, false).expect("initial configuration");
    drop(tcp);
    let mut host = CoreReloadHost::new(initial.start().expect("initial listeners"), lifecycle);
    let kick = |id: &str| {
        with_secret(
            port,
            SECRET,
            "POST",
            &format!("/api/v1/endpoints/{TAG}/peers/{peer}/kick"),
            &format!("Weneed-Operation-Id: {id}\r\n"),
            "",
        )
    };
    let read = |id: &str| {
        let receipt = with_secret(
            port,
            SECRET,
            "GET",
            &format!("/api/v1/operations/detail?operationId={id}"),
            "",
            "",
        );
        assert_eq!(receipt.status, 200, "{receipt:?}");
        receipt.json()
    };
    let current = |generation| CoreReloadOptions {
        expected_config_gen: Some(generation),
        ..CoreReloadOptions::default()
    };
    let first = kick("first");
    assert_eq!(first.status, 200, "{first:?}");
    assert_eq!(kick("second").status, 200);
    assert_eq!(kick("third").status, 429);
    let original = read("first");
    assert_eq!(original["detailsAvailable"], true);

    let failed = host.reload_with(current(1), || prepare(1, 1, 1, true));
    assert!(
        matches!(failed, Err(crate::CoreReloadError::Start(_))),
        "{failed:?}"
    );
    assert_eq!(read("first"), original);
    assert_eq!(kick("first").json(), first.json());
    assert_eq!(kick("third").status, 429);

    let lower = host
        .reload_with(current(1), || prepare(1, 1, 0, false))
        .expect("lower caps");
    assert_eq!(lower.config_gen, 2);
    assert_eq!(read("first")["detailsAvailable"], false);
    assert_eq!(read("second")["detailsAvailable"], true);
    assert_eq!(kick("first").json()["status"], "succeeded");
    assert_eq!(kick("third").status, 429);

    host.reload_with(current(2), || prepare(3, 3, 0, false))
        .expect("raise caps");
    assert_eq!(kick("third").status, 200);
    assert_eq!(read("third")["detailsAvailable"], true);
    assert_eq!(read("first")["detailsAvailable"], false);
    host.reload_with(current(3), || prepare(4, 3, 1, false))
        .expect("byte pressure");
    assert_eq!(read("third")["detailsAvailable"], false);
    assert_eq!(kick("fourth").status, 200);
    assert_eq!(read("fourth")["detailsAvailable"], false);
    let (_, result) = host.shutdown_and_take_control();
    assert!(result.expect("join").expect("active generation").is_clean());
}
