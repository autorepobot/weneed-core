// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise statistics and endpoint cancellation against the same live TCP flows.
use super::super::stack::WgTcpStream;
use super::{WgDeviceHandle, http_api_request};
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn connections(snapshot: &str, account: &str) -> Vec<u64> {
    let body: Value = serde_json::from_str(snapshot).expect("connections response");
    body["connections"]
        .as_array()
        .expect("connection array")
        .iter()
        .filter(|row| row["accountId"] == account && row["inbound"] == "wg-api")
        .map(|row| row["id"].as_u64().expect("connection ID"))
        .collect()
}

pub(super) async fn close_one_of_two(
    device: &WgDeviceHandle,
    api_port: u16,
    secret: &str,
    echo_port: u16,
    account: &str,
    first_snapshot: &str,
) -> WgTcpStream {
    let ids = connections(first_snapshot, account);
    assert_eq!(ids.len(), 1, "the first flow must be tracked");
    let mut other = device
        .stack
        .dial_tcp(
            SocketAddr::from((Ipv4Addr::LOCALHOST, echo_port)),
            Duration::from_secs(15),
        )
        .await
        .expect("second loopback stream");
    tokio::time::timeout(Duration::from_secs(20), async {
        other.write_all(b"tracked").await.expect("write");
        let mut response = [0u8; 7];
        other.read_exact(&mut response).await.expect("read");
        assert_eq!(&response, b"tracked");
    })
    .await
    .expect("second stream exchange");
    let (status, snapshot) =
        http_api_request(api_port, "GET", "/api/v1/connections", secret, None, None);
    assert_eq!(status, 200);
    let active = connections(&snapshot, account);
    assert_eq!(active.len(), 2, "two distinct flows must be tracked");
    assert!(active.contains(&ids[0]));
    let id = active
        .into_iter()
        .find(|id| *id != ids[0])
        .expect("new stream ID");
    let (status, reply) = http_api_request(
        api_port,
        "DELETE",
        &format!("/api/v1/connections/{id}"),
        secret,
        None,
        None,
    );
    assert_eq!(status, 200, "individual cancellation: {reply}");
    let receipt: Value = serde_json::from_str(&reply).expect("close receipt");
    assert_eq!(receipt["closed"], true);
    assert_eq!(receipt["id"], id);
    other
}

pub(super) fn verify_kick(reply: &str, expected: u64) {
    let body: Value = serde_json::from_str(reply).expect("kick receipt");
    assert_eq!(body["ok"], true);
    assert_eq!(body["configGen"], 2);
    assert_eq!(
        body["kickedSessions"], expected,
        "only new cancellations count"
    );
}
