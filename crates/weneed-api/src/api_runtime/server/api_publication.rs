// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the real start, release, rebind and publication sequence without
//! sending any requests or loading trust material. Observe only cursor metadata.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::{NativeTrustPlan, load_core_config_json};
use weneed_reality_server_flight::CancellationToken;
use weneed_tls_certs::live_reload::LiveReloadRegistry;

use super::super::{ApiServerOwner, PreparedApiServer};
use super::{ApiControlBridge, ApiStartError, enter_api_handoff};
use crate::api_runtime::tests::test_state;
use crate::event_bus::EventBus;

fn prepared(
    port: u16,
    bus: &Arc<EventBus>,
    registry: &Arc<LiveReloadRegistry>,
) -> PreparedApiServer {
    let plan = load_core_config_json(
        &serde_json::json!({
            "general":{"schema":{"major":1,"minor":0},
                "api":{"enabled":true,"readOnly":true,"protocols":["weneedHttp"],
                       "listen":{"address":"127.0.0.1","port":port}}}
        })
        .to_string(),
    )
    .expect("local API plan");
    let mut handles = test_state(true, None, &[]).bridge.handles();
    registry.set_event_bus(Arc::clone(bus));
    handles.live_reload = Some(Arc::clone(registry));
    let bridge = ApiControlBridge::new(Arc::clone(bus), handles);
    PreparedApiServer::prepare(&plan, bridge).expect("prepared listener")
}

fn initial(bus: &Arc<EventBus>, registry: &Arc<LiveReloadRegistry>) -> ApiServerOwner {
    for _ in 0..8 {
        let window = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("ephemeral address");
        let plan = prepared(
            window.local_addr().expect("bound address").port(),
            bus,
            registry,
        );
        drop(window);
        match plan.start(CancellationToken::new()) {
            Ok(started) => return started,
            Err(ApiStartError::BindFailed(ErrorKind::AddrInUse)) => {}
            Err(err) => panic!("local listener failed: {err}"),
        }
    }
    panic!("ephemeral port reservation raced on every attempt");
}

fn rebind(rotation: &str) {
    let bus = Arc::new(EventBus::new());
    let original = LiveReloadRegistry::new(&NativeTrustPlan::default()).expect("first owner");
    original.activate_certificate_publication();
    let owner = initial(&bus, &original);
    let address = owner.addrs()[0];
    let before = bus.publish("before", "{}".into());
    let position = bus.replay_position();
    assert_eq!(position.0, before);
    let pending = LiveReloadRegistry::new(&NativeTrustPlan::default()).expect("next owner");
    let plan = prepared(address.port(), &bus, &pending);
    let transition = enter_api_handoff(Some(&owner.handoff_handle()));
    let (retiring, released) = transition.release_for_rebind(Duration::from_secs(30));
    assert!(released);
    assert!(owner.shutdown());
    assert!(retiring.finish());
    let successor = plan
        .start(CancellationToken::new())
        .expect("same endpoint rebound");
    assert_eq!(successor.addrs(), &[address]);
    if rotation == "staged" {
        assert_eq!(pending.advance_server_client_auth_gen(), 2);
    }
    let did_change = super::changed_listeners(&successor.bindings);
    assert_eq!(
        bus.replay_position(),
        position,
        "staging must not mutate live history"
    );
    original.handoff_certificate_publication(&pending);
    pending.activate_certificate_publication();
    assert!(transition.commit().finish());
    if rotation == "committed" {
        assert_eq!(pending.advance_server_client_auth_gen(), 2);
    }
    let (last, first) = bus.replay_position();
    pending.retire_certificate_publication();
    assert!(successor.shutdown());
    println!(
        "BIND rotation={rotation} different_at_commit={did_change} before={before} last={last} first={first}"
    );
    assert_eq!(did_change, rotation == "staged");
    if rotation == "stable" {
        assert_eq!(first, position.1);
    } else {
        assert!(
            first > before,
            "a changed generation must advance the replay floor"
        );
    }
}

#[test]
fn unchanged_and_post_commit_controls_follow_their_own_floor() {
    rebind("stable");
    rebind("committed");
}

#[test]
fn a_staged_rotation_at_a_rebound_address_advances_the_floor() {
    rebind("staged");
}
