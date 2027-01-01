// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The real device can reject an otherwise valid management plan.
use super::{CancellationToken, Fixture};
use crate::inbound_accounts::{EndpointPeerCommand, InboundAccountError};
use crate::wireguard::{WgCidr, WgSecretKey, crypto::wireguard_account_id};
use base64ct::{Base64, Encoding};
use std::future::Future;
use std::task::{Context, Waker};
use weneed_config_adapter::{parse_api_user_create_request, parse_api_user_patch_request};

async fn reject<T: Send + 'static>(
    fixture: &mut Fixture,
    command: EndpointPeerCommand<T>,
) -> String {
    let mut response = Box::pin(command.execute(|| Some(|| panic!("rejected edit published"))));
    assert!(
        response
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(fixture.device.queued(), 1);
    fixture.device.execute().await;
    let Err(InboundAccountError::DeviceRejected(reason)) = response.await else {
        panic!("expected a device rejection");
    };
    reason
}

#[tokio::test]
async fn conflicting_device_route_never_consumes_a_valid_peer_or_its_flow() {
    let mut fixture = Fixture::new(true, 3);
    let flow = CancellationToken::new();
    let held = fixture.admit(flow.clone()).expect("existing flow");
    let mut other = super::peer_plan_to_spec(&fixture.peer).expect("template");
    other.remote_public = WgSecretKey::generate()
        .expect("alternate identity")
        .public_key()
        .expect("alternate public key");
    let encoded = Base64::encode_string(&other.remote_public);
    other.account_id = wireguard_account_id(&other.remote_public);
    other.name = "device-only".into();
    other.allowed_ips =
        vec![WgCidr::from_ip_prefix([10, 99, 0, 3].into(), 32).expect("alternate route")];
    fixture.device.install_on_device(other);
    let before = fixture.device.installed().await;
    let request =
        parse_api_user_patch_request(br#"{"name":"replacement","allowedIps":["10.99.0.3/32"]}"#)
            .expect("valid management patch");
    let patch = fixture
        .manager
        .prepare_endpoint_patch("wg-local", &fixture.peer.account_id, &request)
        .expect("the device owns the unreported conflict");
    let failure = reject(&mut fixture, patch).await;
    assert!(failure.contains("allowedIps"));
    let create = serde_json::json!({
        "publicKey": encoded,
        "allowedIps": ["10.99.0.4/32"],
        "name": "another"
    });
    let request =
        parse_api_user_create_request(create.to_string().as_bytes()).expect("create request");
    let add = fixture
        .manager
        .prepare_endpoint_create("wg-local", &request)
        .expect("valid create");
    let failure = reject(&mut fixture, add).await;
    assert!(failure.contains("duplicate") && !failure.contains(&encoded));
    let after = fixture.device.installed().await;
    assert_eq!(after.len(), 2);
    for (left, right) in before.iter().zip(&after) {
        assert_eq!(left.peer_id, right.peer_id);
        assert_eq!(left.name, right.name);
        assert_eq!(left.allowed_ips, right.allowed_ips);
        assert_eq!(left.enabled, right.enabled);
    }
    assert_eq!(fixture.endpoint.total_peer_count(), 1);
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert_eq!(fixture.events.current_seq(), 0);
    assert_eq!(fixture.registrations(), 1);
    assert!(!flow.is_cancelled());
    drop(held);
    fixture.shutdown().await;
}
