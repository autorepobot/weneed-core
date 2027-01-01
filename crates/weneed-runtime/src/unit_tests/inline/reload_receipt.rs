// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The issuer cannot finish until the host hands its result to this callback.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use super::{
    CoreReloadOptions, UdpReloadFixture, apply, await_drains, check, start, stop, stream_config,
};
use crate::api_runtime::{
    ApiReloadCallback, ApiReloadFailure, ApiReloadFuture, ApiReloadInvoke, ApiReloadOutcome,
};
use serde_json::json;
use tokio::sync::oneshot;

struct Receipt {
    sender: mpsc::SyncSender<oneshot::Sender<ApiReloadOutcome>>,
}

impl ApiReloadCallback for Receipt {
    fn reload(self: Arc<Self>, _: ApiReloadInvoke) -> ApiReloadFuture {
        Box::pin(async move {
            let (send, receive) = oneshot::channel();
            self.sender
                .try_send(send)
                .map_err(|_| ApiReloadFailure::Unavailable)?;
            tokio::time::timeout(Duration::from_secs(45), receive)
                .await
                .map_err(|_| ApiReloadFailure::Unavailable)?
                .map_err(|_| ApiReloadFailure::Unavailable)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Endpoint {
    Remove,
    Move,
    Reuse,
}

fn check_receipt(change: Endpoint) {
    let fixture = UdpReloadFixture::new("drain-reply");
    let first = stream_config(&fixture, 1);
    let mut host = start(&fixture, &first);
    let mut old_tunnel = fixture.live_tunnel(b"protected");
    let hold = crate::test_ports::reserve_v4_tcp().expect("management endpoint");
    let address = hold.local_addr().expect("management address");
    let mut second = first.clone();
    second["general"]["api"] = json!({
        "enabled":true, "secret":"local-test-receipt", "protocols":["weneedHttp"], "readOnly":false,
        "listen":{"address":address.ip(),"port":address.port()}
    });
    let installed = host
        .reload_controlled(CoreReloadOptions::default(), false, || {
            let plan = fixture.prepare(&second.to_string())?;
            drop(hold);
            Ok(plan)
        })
        .expect("retain the first generation");
    assert_eq!(installed.draining_generations, 1);
    let current = host.active_control().expect("current generation");
    let (sender, received) = mpsc::sync_channel(1);
    current
        .api_bridge()
        .expect("management bridge")
        .set_reload_callback(Arc::new(Receipt { sender }));
    let mut client =
        TcpStream::connect_timeout(&address, Duration::from_secs(30)).expect("management client");
    client
        .set_write_timeout(Some(Duration::from_secs(30)))
        .expect("write deadline");
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read deadline");
    let request = format!(
        "POST /api/v1/reload HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer local-test-receipt\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    client
        .write_all(request.as_bytes())
        .expect("submit request");
    let answer = received
        .recv_timeout(Duration::from_secs(30))
        .expect("reload in flight");
    assert!(!current.has_active_sessions(), "no data-plane sessions");
    let old_api = current.api_handoff_handle().expect("old API");
    let snapshot = match change {
        Endpoint::Remove => apply(&fixture, &mut host, &first, false),
        Endpoint::Reuse => apply(&fixture, &mut host, &second, false),
        Endpoint::Move => {
            let next = crate::test_ports::reserve_v4_tcp().expect("replacement endpoint");
            let new_addr = next.local_addr().expect("replacement address");
            second["general"]["api"]["listen"]["port"] = json!(new_addr.port());
            host.reload_controlled(CoreReloadOptions::default(), false, || {
                let candidate = fixture.prepare(&second.to_string())?;
                drop(next);
                Ok(candidate)
            })
        }
    }
    .expect("retire the idle data plane");
    let old_done = current.status().terminal_report_available();
    let pending = old_api.retiring_with_active_sessions();
    let protected = !old_api.needs_deferred_join(&host.retired_api);
    answer
        .send(ApiReloadOutcome {
            config_gen: snapshot.config_gen,
            has_runtime_mutations: snapshot.has_runtime_mutations,
            draining_generations: snapshot.draining_generations,
            listener_addrs: snapshot.listener_addrs,
            api_listener_addrs: snapshot.api_listener_addrs,
        })
        .expect("reply still owned by the retired listener");
    let mut response = String::new();
    client
        .read_to_string(&mut response)
        .expect("complete reply on old socket");
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let (_, body) = response.split_once("\r\n\r\n").expect("reply body");
    let outcome: serde_json::Value = serde_json::from_str(body).expect("JSON receipt");
    assert_eq!(outcome["configGen"], 3, "{outcome}");
    assert_eq!(outcome["drainingGenerations"], 1, "{outcome}");
    assert_eq!(pending, change != Endpoint::Reuse, "{change:?}");
    assert!(protected, "the listener must have an independent owner");
    check(&mut old_tunnel);
    drop(old_tunnel);
    await_drains(&mut host, 0);
    stop(host, fixture);
    assert_eq!(
        snapshot.draining_generations, 1,
        "reply parked, old done={old_done}"
    );
    assert!(
        old_done,
        "the previous host must be joined independently of its reply"
    );
}

#[test]
fn a_reply_on_a_removed_api_does_not_consume_an_extra_drain_slot() {
    check_receipt(Endpoint::Remove);
}

#[test]
fn moved_and_reused_listeners_return_replies_without_an_extra_generation() {
    check_receipt(Endpoint::Move);
    check_receipt(Endpoint::Reuse);
}
