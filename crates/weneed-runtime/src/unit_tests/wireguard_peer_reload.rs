// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep a delayed local device request separate from a real host cutover.
use super::peer_receipts::{BOUND, SECRET, TAG, expect_pending, patch};
use super::{
    free_v4_port, free_v4_udp_port, http_api_request, key_pair, test_policy, wireguard_account_id,
};
use crate::{
    AllowAllSocketPolicy, CoreInstanceBuilder, CoreReloadError, CoreReloadHost, CoreReloadOptions,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage,
};
use serde_json::{Value, json};
use std::{net::IpAddr, path::Path, sync::Arc};
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

struct NoDns;

impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

fn expect_current(port: u16, peer: &str, version: u64, dirty: bool, name: &str) {
    let (status, json) = http_api_request(
        port,
        "GET",
        &format!("/api/v1/endpoints/{TAG}/peers/{peer}"),
        SECRET,
        None,
        None,
    );
    assert_eq!(status, 200, "{json}");
    let body: Value = serde_json::from_str(&json).expect("current peer");
    assert_eq!(body["configGen"], version);
    assert_eq!(body["hasRuntimeMutations"], dirty);
    assert_eq!(body["peer"]["name"], name);
}

#[test]
fn wg_peer_publication_uses_the_active_host_after_real_reload_and_reconciliation() {
    let (local, _, _) = key_pair(81);
    let (_, remote, public) = key_pair(91);
    let peer = wireguard_account_id(&public);
    let port = free_v4_port();
    let device_port = free_v4_udp_port();
    let prepare = |name: &str| {
        let data = json!({
            "general":{"schema":{"major":1,"minor":0},"api":{
                "enabled":true,"secret":SECRET,"protocols":["weneedHttp"],
                "listen":{"address":"127.0.0.1","port":port}
            }},
            "outbound":[{"tag":"d","protocol":"direct"}],
            "endpoints":[{"tag":TAG,"type":"wireguard","settings":{
                "privateKey":local,"address":["10.89.0.1/24"],"acceptInbound":true,
                "listen":{"address":"127.0.0.1","port":device_port},
                "peers":[{"publicKey":remote,"name":name,"allowedIps":["10.89.0.2/32"]}]
            }}],
            "route":{"final":"d"}
        });
        let plan = load_core_config_json_at(&data.to_string(), Path::new(".")).expect("plan");
        let lifecycle = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy())
            .with_vless_client(CoreVlessClientConfig::standard(None).expect("client"))
            .prepare()
            .map(|plan| (plan, lifecycle))
    };
    let options = |version| CoreReloadOptions {
        expected_config_gen: Some(version),
        ..CoreReloadOptions::default()
    };
    let (initial, lifecycle) = prepare("initial").expect("initial");
    let mut host = CoreReloadHost::new(initial.start().expect("active host"), lifecycle);
    let bridge = host
        .active_control()
        .expect("host control")
        .api_bridge()
        .expect("bridge");
    let original = bridge.handles().inbound_accounts.expect("original manager");
    let endpoint = original.peer_owner_for_test(TAG).expect("device");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("client");
    let release = runtime.block_on(async {
        let gate = tokio::time::timeout(BOUND, endpoint.hold_device_for_test())
            .await
            .expect("device barrier")
            .expect("running");
        expect_pending(port, 1, &peer, "obsolete").await;
        gate
    });
    // The same device port is required and the test host has no recovery source.
    let permissions = crate::CoreReloadPermissions {
        allow_interruption: true,
        allow_without_recovery: true,
    };
    let generation = host
        .reload_controlled(options(1), permissions, || {
            release
                .send(())
                .expect("finish while reload owns the generation");
            let installed = runtime.block_on(async {
                tokio::time::timeout(BOUND, endpoint.list_live_peers_for_test())
                    .await
                    .expect("device processed the earlier command")
            });
            assert_eq!(&*installed[0].name, "initial");
            let old = original.get_endpoint_peer(TAG, &peer).expect("original peer");
            assert_eq!(&*old.name, "initial");
            let (status, response) =
                http_api_request(port, "GET", "/api/v1/endpoints", SECRET, None, None);
            assert_eq!(status, 409, "generation transition: {response}");
            prepare("replacement")
        })
        .expect("host reload");
    assert_eq!(
        (generation.config_gen, generation.has_runtime_mutations),
        (2, false)
    );
    let current = bridge.handles().inbound_accounts.expect("new owner");
    assert!(!Arc::ptr_eq(&original, &current));
    expect_current(port, &peer, 2, false, "replacement");
    let (status, receipt) = runtime.block_on(patch(port, 2, &peer, "confirmed"));
    assert_eq!(status, 200, "{receipt}");
    assert_eq!(receipt["configGen"], 3);
    assert!(matches!(
        host.reload_with(options(3), || prepare("obsolete")),
        Err(CoreReloadError::Conflict {
            current_config_gen: 3,
            has_runtime_mutations: true
        })
    ));
    expect_current(port, &peer, 3, true, "confirmed");
    let accepted = host
        .reload_controlled(options(3), permissions, || prepare("confirmed"))
        .expect("matching accounts");
    assert_eq!(
        (accepted.config_gen, accepted.has_runtime_mutations),
        (4, false)
    );
    expect_current(port, &peer, 4, false, "confirmed");
    let (_, wait) = host.shutdown_and_take_control();
    assert!(
        wait.expect("host joined")
            .expect("active generation")
            .is_clean()
    );
}
