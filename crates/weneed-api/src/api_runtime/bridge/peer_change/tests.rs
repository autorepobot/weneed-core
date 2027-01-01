// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Split request parsing from the execution boundary to exercise a live owner handoff.
use super::{ApiControlBridge, Arc, CancellationToken, InboundAccountManager, QueuedPeerClaim};
use crate::api_runtime::{ApiBackendHandles, ApiClashConfigSummary, ApiOutboundCatalog};
use crate::event_bus::EventBus;
use crate::inbound_accounts::{InboundAccountRuntimes, InboundAccountServices};
use crate::stats_runtime::StatsCollector;
use std::sync::OnceLock;
use weneed_config_adapter::parse_native_config_json;

fn setup() -> (Arc<ApiControlBridge>, Arc<InboundAccountManager>) {
    let port = std::net::TcpListener::bind("127.0.0.1:0").expect("local reservation");
    let plan = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"socks","protocol":"socks","listen":{
                "address":"127.0.0.1","port":port.local_addr().expect("port").port()
            },"settings":{"versions":["5"],"udpRelay":false}}],
            "outbound":[{"tag":"d","protocol":"direct"}],
            "route":{"final":"d"}
        })
        .to_string(),
    )
    .expect("synthetic plan");
    let events = Arc::new(EventBus::new());
    let stats = Arc::new(StatsCollector::disabled());
    let accounts = InboundAccountManager::from_config(
        &plan,
        InboundAccountServices {
            policy_enforcer: None,
            stats: stats.clone(),
            event_bus: Arc::clone(&events),
            ntp_clock: None,
            log_runtime: None,
        },
        &InboundAccountRuntimes::default(),
    );
    let bridge = ApiControlBridge::new(
        events,
        ApiBackendHandles {
            stats,
            route_mode: None,
            outbound_groups: None,
            ntp_clock: None,
            live_reload: None,
            rule_sets: Box::new([]),
            inbound_accounts: Some(Arc::clone(&accounts)),
            outbounds: ApiOutboundCatalog::from_config(&plan),
            clash_summary: ApiClashConfigSummary::from_config(&plan),
            dns_observer: Arc::new(OnceLock::new()),
            log_runtime: None,
            ui_network: None,
            resource_budgets: None,
        },
    );
    (bridge, accounts)
}

#[test]
fn pending_kick_rechecks_listener_account_owner_and_generation() {
    let (bridge, original) = setup();
    let (_, next) = setup();
    let queued = |source: &Arc<InboundAccountManager>, expected| QueuedPeerClaim {
        bridge: Arc::downgrade(&bridge),
        accounts: Arc::downgrade(source),
        revoked: CancellationToken::new(),
        expected,
        changes_config: false,
    };
    let revoked = queued(&original, None);
    revoked.revoked.cancel();
    assert!(revoked.claim().is_none());
    let replaced = queued(&original, None);
    let mut handles = bridge.handles();
    handles.inbound_accounts = Some(Arc::clone(&next));
    bridge.update_handles(handles);
    assert!(replaced.claim().is_none());
    let stale = queued(&next, Some(1));
    let conflicting = queued(&next, None);
    let reload = bridge
        .generation_state()
        .reserve_reload(Some(1), true)
        .expect("reload");
    assert!(conflicting.claim().is_none());
    assert_eq!(reload.commit(), 2);
    assert!(stale.claim().is_none());
    let approved = queued(&next, Some(2)).claim().expect("current kick");
    assert!(
        bridge
            .generation_state()
            .reserve_reload(None, true)
            .is_err()
    );
    assert_eq!(approved(), (2, false));
    assert_eq!(bridge.generation_state().snapshot(), (2, false));
}

#[test]
fn queued_change_cannot_retain_a_dead_bridge() {
    let (bridge, accounts) = setup();
    let pending = QueuedPeerClaim {
        bridge: Arc::downgrade(&bridge),
        accounts: Arc::downgrade(&accounts),
        revoked: CancellationToken::new(),
        expected: None,
        changes_config: true,
    };
    drop(bridge);
    assert!(pending.claim().is_none());
}

#[test]
fn delayed_endpoint_read_rejects_the_retired_owner_even_after_same_version_recovery() {
    use super::{InboundAccountError, RuntimeMutationError};
    use std::{sync::mpsc, time::Duration};

    let (bridge, retired) = setup();
    let (_, next) = setup();
    let listener = CancellationToken::new();
    let bound = Duration::from_secs(30);
    let (ready, captured) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    std::thread::scope(|scope| {
        let source = Arc::clone(&bridge);
        let token = listener.clone();
        let pending = scope.spawn(move || {
            let original = source.handles().inbound_accounts.expect("captured owner");
            ready.send(()).expect("signal capture");
            wait.recv_timeout(bound).expect("handoff completed");
            source.read_endpoint_view(&original, &token, |stale| Ok(stale.list_endpoints().len()))
        });
        captured
            .recv_timeout(bound)
            .expect("read has original owner");
        let reservation = bridge
            .generation_state()
            .reserve_reload(Some(1), true)
            .expect("reload");
        let mut handles = bridge.handles();
        handles.inbound_accounts = Some(Arc::clone(&next));
        bridge.update_handles(handles);
        for accounts in [&retired, &next] {
            assert!(matches!(
                bridge.read_endpoint_view(accounts, &listener, |_| Ok(())),
                Err(RuntimeMutationError::Conflict {
                    config_gen: 1,
                    has_runtime_mutations: false
                })
            ));
        }
        drop(reservation);
        release.send(()).expect("resume stale reader");
        assert!(matches!(
            pending.join().expect("reader"),
            Err(RuntimeMutationError::Inner(
                InboundAccountError::PeerOwnerChanged
            ))
        ));
    });
    assert_eq!(
        bridge
            .read_endpoint_view(&next, &listener, |owner| Ok(owner.list_endpoints().len()))
            .expect("replacement"),
        (1, false, 0)
    );
    listener.cancel();
    assert!(matches!(
        bridge.read_endpoint_view(&next, &listener, |_| Ok(())),
        Err(RuntimeMutationError::Inner(
            InboundAccountError::PeerOwnerChanged
        ))
    ));
}

#[test]
fn endpoint_copy_holds_the_exact_owner_until_the_view_is_owned() {
    let (bridge, accounts) = setup();
    let listener = CancellationToken::new();
    let result = bridge.read_endpoint_view(&accounts, &listener, |current| {
        assert!(bridge.bindings.try_write().is_err());
        Ok(current.list_endpoints().len())
    });
    assert_eq!(result.expect("coherent view"), (1, false, 0));
    assert!(bridge.bindings.try_write().is_ok());
    assert!(bridge.generation_state().reserve_reload(None, true).is_ok());
}
