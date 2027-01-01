// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic query cutoffs at cancellation and event delivery.
use super::{
    free_v4_port, free_v4_udp_port, http_api_request, key_pair, start_core, wireguard_account_id,
};
use serde_json::{Value, json};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;
use weneed_platform_net::event_bus::EventDelivery;
use weneed_reality_server_flight::CancellationToken;

const BOUND: Duration = Duration::from_secs(30);
const SECRET: &str = "peer-event-test-control";
const TAG: &str = "wg-visibility";

// A fresh one-shot handshake transfers control from the publishing worker to
// the test thread. No lock is held by the test during the HTTP requests.
struct WakeBarrier(mpsc::Sender<mpsc::Sender<()>>);

impl Wake for WakeBarrier {
    fn wake(self: Arc<Self>) {
        let (release, wait) = mpsc::channel();
        if self.0.send(release).is_ok() {
            match wait.recv_timeout(BOUND) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("observer did not release the publishing worker")
                }
            }
        }
    }
}

pub(super) fn pause_when_notified<T>(
    mut future: Pin<&mut impl Future<Output = T>>,
) -> mpsc::Receiver<mpsc::Sender<()>> {
    let (sender, receiver) = mpsc::channel();
    let waker = Waker::from(Arc::new(WakeBarrier(sender)));
    assert!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    receiver
}

#[derive(Debug, PartialEq, Eq)]
struct Observation {
    status: u16,
    version: Option<u64>,
    dirty: Option<bool>,
    updated: bool,
}

fn endpoint_paths(id: &str) -> [String; 5] {
    let collection = format!("/api/v1/endpoints/{TAG}");
    [
        "/api/v1/endpoints".to_string(),
        format!("{collection}/peers"),
        format!("{collection}/peers/{id}"),
        format!("{collection}/users"),
        format!("{collection}/users/{id}"),
    ]
}

fn head_statuses(port: u16, peer: &str) -> [u16; 5] {
    endpoint_paths(peer).map(|path| {
        let (status, body) = http_api_request(port, "HEAD", &path, SECRET, None, None);
        assert!(body.is_empty(), "HEAD returned a body for {path}");
        status
    })
}

fn observe(port: u16, id: &str) -> Vec<Observation> {
    endpoint_paths(id)
        .iter()
        .enumerate()
        .map(|(i, path)| {
            let (status, body) = http_api_request(port, "GET", path, SECRET, None, None);
            let value: Value = serde_json::from_str(&body).expect("endpoint query");
            let updated = match i {
                0 => value["endpoints"][0]["enabledPeerCount"] == 0,
                1 | 3 => value["peers"][0]["name"] == "updated",
                _ => value["peer"]["name"] == "updated",
            };
            if status != 200 {
                assert!(value.get("error").is_some(), "missing explicit restriction");
                assert!(
                    value.get("endpoints").is_none()
                        && value.get("peers").is_none()
                        && value.get("peer").is_none()
                );
            }
            Observation {
                status,
                version: value["configGen"].as_u64(),
                dirty: value["hasRuntimeMutations"].as_bool(),
                updated,
            }
        })
        .collect()
}

fn start_visible_endpoint(updated: bool) -> (super::CoreInstance, Box<str>) {
    let (local, _, _) = key_pair(61);
    let (_, remote, public) = key_pair(71);
    let peer = wireguard_account_id(&public);
    let core = start_core(
        &json!({
            "general":{"schema":{"major":1,"minor":0},"api":{
                "enabled":true,"secret":SECRET,"protocols":["weneedHttp"],
                "listen":{"address":"127.0.0.1","port":free_v4_port()}
            }},
            "outbound":[{"tag":"d","protocol":"direct"}],
            "endpoints":[{"tag":TAG,"type":"wireguard","settings":{
                "privateKey":local,"address":["10.88.0.1/24"],"acceptInbound":true,
                "listen":{"address":"127.0.0.1","port":free_v4_udp_port()},
                "peers":[{"publicKey":remote,"name":if updated {"updated"} else {"original"},
                    "enabled":!updated,"allowedIps":["10.88.0.2/32"]}]
            }}],
            "route":{"final":"d"}
        })
        .to_string(),
    );
    (core, peer)
}

#[test]
fn wg_peer_publication_keeps_all_endpoint_reads_coherent_at_both_notifications() {
    let (core, peer) = start_visible_endpoint(false);
    let port = core.api_listener_addrs()[0].port();
    let bridge = core.control().api_bridge().expect("API bridge");
    let manager = bridge.handles().inbound_accounts.expect("accounts");
    let endpoint = manager.peer_owner_for_test(TAG).expect("endpoint");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("observer");
    let device = rt.block_on(async {
        tokio::time::timeout(BOUND, endpoint.list_live_peers_for_test())
            .await
            .expect("device query")
    });
    let token = CancellationToken::new();
    let flow = endpoint
        .admitted_flow_for_test(device[0].peer_id, [10, 88, 0, 2].into(), token.clone())
        .expect("test flow");
    let initial = observe(port, &peer);
    let mut events = bridge.event_bus.subscribe(None);
    let mut cancellation = Box::pin(token.cancelled());
    let at_cancel = pause_when_notified(cancellation.as_mut());
    let observations = std::thread::scope(|scope| {
        let mut accepted = Box::pin(events.next());
        let at_admission = pause_when_notified(accepted.as_mut());
        let operation = scope.spawn(|| {
            http_api_request(
                port,
                "PATCH",
                &format!("/api/v1/endpoints/{TAG}/peers/{peer}"),
                SECRET,
                Some(1),
                Some(r#"{"name":"updated","enabled":false}"#),
            )
        });
        let admission_gate = at_admission.recv_timeout(BOUND).expect("accepted edit");
        let Poll::Ready(EventDelivery::Event(first)) = accepted
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("missing pending operation event");
        };
        assert_eq!(first.kind, "operationChanged");
        let pending: Value = serde_json::from_str(&first.data_json).expect("pending receipt");
        assert_eq!(pending["status"], "pending");
        assert!(!token.is_cancelled());
        drop(accepted);
        let mut event = Box::pin(events.next());
        let at_event = pause_when_notified(event.as_mut());
        admission_gate
            .send(())
            .expect("release pending notification");
        let cancel_gate = at_cancel.recv_timeout(BOUND).expect("flow cancellation");
        assert!(token.is_cancelled());
        let before_event = observe(port, &peer);
        let edit_ready_at_cancel = manager.prepare_endpoint_kick(TAG, &peer).is_ok();
        let during_cancel_reload = bridge
            .generation_state()
            .reserve_reload(None, true)
            .is_err();
        cancel_gate.send(()).expect("release cancellation");
        let event_gate = at_event.recv_timeout(BOUND).expect("success event");
        let Poll::Ready(EventDelivery::Event(delivery)) =
            event.as_mut().poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("missing management notification");
        };
        assert_eq!(delivery.kind, "userMutation");
        let payload: Value = serde_json::from_str(&delivery.data_json).expect("peer event");
        assert_eq!(payload["action"], "update");
        assert_eq!(payload["endpoint"], TAG);
        assert_eq!(payload["accountId"].as_str(), Some(&*peer));
        let on_event = observe(port, &peer);
        let visible_version = bridge.generation_state().snapshot();
        let edit_ready_on_event = manager.prepare_endpoint_kick(TAG, &peer).is_ok();
        let during_event_reload = bridge
            .generation_state()
            .reserve_reload(None, true)
            .is_err();
        event_gate.send(()).expect("release event");
        let (status, body) = operation.join().expect("mutation response");
        assert_eq!(status, 200, "{body}");
        let receipt: Value = serde_json::from_str(&body).expect("success receipt");
        assert_eq!(receipt["kickedSessions"], 1);
        assert_eq!(receipt["configGen"], 2);
        drop(event);
        let EventDelivery::Event(last) = rt.block_on(async {
            tokio::time::timeout(BOUND, events.next())
                .await
                .expect("terminal receipt")
        }) else {
            panic!("missing terminal operation event");
        };
        assert_eq!(last.kind, "operationChanged");
        let terminal: Value = serde_json::from_str(&last.data_json).expect("terminal result");
        assert_eq!(terminal["status"], "succeeded");
        assert_eq!(terminal["operationId"], pending["operationId"]);
        (
            before_event,
            on_event,
            visible_version,
            edit_ready_at_cancel,
            edit_ready_on_event,
            during_cancel_reload,
            during_event_reload,
        )
    });
    let after = observe(port, &peer);
    drop((flow, cancellation, events));
    assert!(core.shutdown().expect("core stopped").is_clean());
    let (during, event_view, version, free_cancel, free_event, reload_cancel, reload_event) =
        observations;
    eprintln!(
        "cancel={during:?} event={event_view:?} version={version:?} edit_available={free_cancel}/{free_event} reload_blocked={reload_cancel}/{reload_event}"
    );
    let committed = |row: &Observation| {
        row.status == 200 && row.version == Some(2) && row.dirty == Some(true) && row.updated
    };
    assert!(
        initial.iter().all(|r| r.status == 200
            && r.version == Some(1)
            && r.dirty == Some(false)
            && !r.updated)
    );
    assert!(after.iter().all(committed), "after={after:?}");
    assert!(
        during.iter().all(|r| r.status == 409 || committed(r))
            && event_view.iter().all(committed)
            && version == (2, true)
            && free_cancel
            && free_event
            && reload_cancel
            && reload_event,
        "during={during:?} event={event_view:?} version={version:?} free={free_cancel}/{free_event} reload_blocked={reload_cancel}/{reload_event}"
    );
}

#[test]
fn wg_peer_publication_restricts_observers_between_owner_installation_and_reload_commit() {
    let (core, peer) = start_visible_endpoint(false);
    let (new_core, same_peer) = start_visible_endpoint(true);
    assert_eq!(peer, same_peer);
    let port = core.api_listener_addrs()[0].port();
    let bridge = core.control().api_bridge().expect("API bridge");
    let replacement = new_core.control().api_bridge().expect("new owner");
    let original = bridge.handles();
    let mut entering = original.clone();
    entering.inbound_accounts = replacement.handles().inbound_accounts;
    let before = observe(port, &peer);
    let reservation = bridge
        .generation_state()
        .reserve_reload(Some(1), false)
        .expect("handoff");
    bridge.update_handles(entering);
    let switching = observe(port, &peer);
    let switching_head = head_statuses(port, &peer);
    assert_eq!(reservation.commit(), 2);
    let after = observe(port, &peer);
    let committed_head = head_statuses(port, &peer);
    let restore = bridge
        .generation_state()
        .reserve_reload(Some(2), false)
        .expect("restore");
    bridge.update_handles(original);
    assert_eq!(restore.commit(), 3);
    assert!(new_core.shutdown().expect("new core stopped").is_clean());
    assert!(core.shutdown().expect("core stopped").is_clean());
    eprintln!("owner transition={switching:?} HEAD={switching_head:?}/{committed_head:?}");
    assert_eq!(committed_head, [200; 5]);
    assert_eq!(switching_head, [409; 5]);
    assert!(
        before
            .iter()
            .all(|row| row.status == 200 && row.version == Some(1) && !row.updated)
    );
    assert!(
        after
            .iter()
            .all(|row| row.status == 200 && row.version == Some(2) && row.updated)
    );
    assert!(
        switching
            .iter()
            .all(|row| row.status == 409 && !row.updated),
        "partial handoff {switching:?}"
    );
}
