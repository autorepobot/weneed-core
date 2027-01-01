// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise a held device, management timeouts, generation cutover and owner replacement on loopback.
use super::{free_v4_port, free_v4_udp_port, key_pair, start_core};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) const SECRET: &str = "local-peer-control-fixture";
pub(super) const TAG: &str = "wg-held";
pub(super) const BOUND: Duration = Duration::from_secs(30);

pub(super) async fn patch(port: u16, expected: u64, peer: &str, name: &str) -> (u16, Value) {
    tokio::time::timeout(BOUND, async {
        let address = (Ipv4Addr::LOCALHOST, port);
        let mut client = tokio::net::TcpStream::connect(address).await.expect("connect to loopback control listener");
        let body = json!({"name":name}).to_string();
        let request = format!(
            "PATCH /api/v1/endpoints/{TAG}/peers/{peer} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Authorization: Bearer {SECRET}\r\nConnection: close\r\nX-Weneed-Api: 1\r\n\
             If-Match: \"{expected}\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        );
        client.write_all(request.as_bytes()).await.expect("submit mutation");
        let mut response = String::new();
        client.read_to_string(&mut response).await.expect("complete HTTP response");
        let (headers, json) = response.split_once("\r\n\r\n").expect("header terminator");
        let status = headers.split_whitespace().nth(1).expect("status").parse::<u16>().expect("HTTP status");
        (status, serde_json::from_str(json).expect("management JSON"))
    }).await.expect("bounded response from the management listener")
}

pub(super) async fn expect_pending(port: u16, expected: u64, peer: &str, name: &str) {
    let (status, body) = patch(port, expected, peer, name).await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["status"], "pending");
    assert!(body.get("error").is_none() && body.get("message").is_none());
    assert!(body.get("ok").is_none() && body.get("configGen").is_none());
    assert!(body.get("kickedSessions").is_none());
}

#[test]
fn wg_peer_receipt_timeout_rechecks_generation_and_publishes_late_success_once() {
    let (local, _, _) = key_pair(41);
    let (_, remote, public) = key_pair(51);
    let peer = super::wireguard_account_id(&public);
    let service = start_core(
        &json!({
            "general":{
                "schema":{"major":1,"minor":0},
                "api":{"enabled":true,"secret":SECRET,"protocols":["weneedHttp"],
                       "listen":{"address":"127.0.0.1","port":free_v4_port()}}
            },
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "endpoints":[{
                "tag":TAG,"type":"wireguard",
                "settings":{
                    "privateKey":local,"address":["10.77.0.1/24"],"acceptInbound":true,
                    "listen":{"address":"127.0.0.1","port":free_v4_udp_port()},
                    "peers":[{"publicKey":remote,"name":"original","allowedIps":["10.77.0.2/32"]}]
                }
            }],
            "route":{"final":"direct"}
        })
        .to_string(),
    );
    let port = service.api_listener_addrs()[0].port();
    let bridge = service.control().api_bridge().expect("control bridge");
    let manager = bridge.handles().inbound_accounts.expect("managed peer");
    let endpoint = manager.peer_owner_for_test(TAG).expect("live endpoint");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    runtime.block_on(async {
        let check = |name: &str, expected| {
            assert_eq!(bridge.generation_state().snapshot(), expected);
            let current = manager.get_endpoint_peer(TAG, &peer).expect("published peer");
            assert_eq!(&*current.name, name);
        };
        let device_name = || async {
            let peers = tokio::time::timeout(BOUND, endpoint.list_live_peers_for_test())
                .await
                .expect("device command barrier");
            assert_eq!(peers.len(), 1);
            peers[0].name.clone()
        };
        let hold = || async {
            tokio::time::timeout(BOUND, endpoint.hold_device_for_test())
                .await
                .expect("device entered gate")
                .expect("device running")
        };

        // A queued request has no exclusive claim over reload.
        let release = hold().await;
        expect_pending(port, 1, &peer, "obsolete").await;
        check("original", (1, false));
        let (busy, error) = patch(port, 1, &peer, "never-admitted").await;
        assert_eq!(busy, 429, "{error}");
        assert!(error["message"].as_str().expect("busy").contains("busy"));
        assert_eq!(error["accepted"], false);
        assert_eq!(error["retryHint"], "retrySame");
        let reload = bridge
            .generation_state()
            .reserve_reload(Some(1), true)
            .expect("cutover");
        assert_eq!(reload.commit(), 2);
        release.send(()).expect("release stale mutation");
        assert_eq!(&*device_name().await, "original");
        check("original", (2, false));

        // The caller stopped waiting. The device still owns publication.
        let release = hold().await;
        expect_pending(port, 2, &peer, "confirmed").await;
        check("original", (2, false));
        release.send(()).expect("release current mutation");
        assert_eq!(&*device_name().await, "confirmed");
        check("confirmed", (3, true));

        // Replacing the exact account owner invalidates a submitted command even at the same version.
        let release = hold().await;
        expect_pending(port, 3, &peer, "retired-owner").await;
        let previous = bridge.handles();
        let mut retired = previous.clone();
        retired.inbound_accounts = None;
        bridge.update_handles(retired);
        release.send(()).expect("release retired mutation");
        assert_eq!(&*device_name().await, "confirmed");
        bridge.update_handles(previous);
        check("confirmed", (3, true));
    });
    assert!(service.shutdown().expect("joined service").is_clean());
}
