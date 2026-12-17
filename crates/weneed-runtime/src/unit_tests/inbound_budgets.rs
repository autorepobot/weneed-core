// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::PreparedNativeRawCore;
use crate::{
    CoreHostPolicy, PlatformNetwork, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

struct Local;

impl Resolver for Local {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "no external resolver in the listener test",
        ))
    }
}

fn prepare() -> PreparedNativeRawCore {
    let first = crate::test_ports::reserve_v4_tcp().expect("reserve first");
    let second = crate::test_ports::reserve_v4_tcp().expect("reserve second");
    let config = json!({
        "general":{"schema":{"major":1,"minor":0},"limits":{"maxInboundConnections":1}},
        "inbound":[
            {"tag":"one","protocol":"socks","listen":{"address":"127.0.0.1",
             "port":first.local_addr().expect("first address").port()},"settings":{"udpRelay":false}},
            {"tag":"two","protocol":"socks","listen":{"address":"127.0.0.1",
             "port":second.local_addr().expect("second address").port()},"settings":{"udpRelay":false}}
        ],
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    let poll = Duration::from_millis(10);
    let limit = Duration::from_secs(30);
    let handshake = SocksHandshakePolicy::new(limit, poll).expect("handshake");
    let session = SocksSessionPolicy::new(handshake, limit, poll).expect("session");
    let listener = SocksListenerPolicy::new(2, 2, poll, limit, session).expect("listener");
    PreparedNativeRawCore::prepare(
        weneed_config_adapter::parse_native_config_json(&config.to_string()).expect("two inbounds"),
        Local,
        FirstAddress,
        PlatformNetwork::default(),
        CoreHostPolicy::new(2, listener, poll, poll, limit).expect("policy"),
        None,
    )
    .expect("prepare inbounds")
}

#[test]
fn device_detours_share_one_listener_budget_within_a_generation() {
    let owner = prepare();
    let first = owner.build_detour_services_for_target(0);
    let second = owner.build_detour_services_for_target(0);
    let next = prepare().build_detour_services_for_target(0);
    let ordinary = owner.inbound_services(PlatformNetwork::default());
    assert!(Arc::ptr_eq(&ordinary.table, &first.table));
    assert!(!Arc::ptr_eq(&next.table, &first.table));
    let budget = first.table.budget(0).expect("first route");
    let other = second.table.budget(0).expect("second route");
    assert_eq!(budget.listener_tag(), "one");
    assert_eq!(budget.limit(), 1);
    let permit = budget.reserve().expect("first slot");
    assert!(
        other.reserve().is_none(),
        "the same listener already has one reservation"
    );
    assert!(Arc::ptr_eq(other, budget));
    let independent = second.table.budget(1).expect("other listener");
    assert_eq!(independent.listener_tag(), "two");
    assert!(independent.reserve().is_some());
    assert!(
        next.table
            .budget(0)
            .expect("new generation")
            .reserve()
            .is_some()
    );
    drop(permit);
    assert_eq!(other.occupied(), 0);
    assert!(other.reserve().is_some());

    let live = Arc::downgrade(&first.table);
    let borrowed = Arc::downgrade(budget);
    drop((owner, ordinary, first));
    assert!(
        live.upgrade().is_some(),
        "the remaining device still uses this table"
    );
    drop(second);
    assert!(live.upgrade().is_none(), "a detour retained the table");
    assert!(borrowed.upgrade().is_none(), "a budget outlived its table");
    assert_eq!(next.table.budget(0).expect("new listener").occupied(), 0);
}
