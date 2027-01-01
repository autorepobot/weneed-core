// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Use actual management framing, but keep every connection in memory.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use weneed_config_adapter::NativeApiProtocol;

use crate::api_runtime::{ApiPhysicalListener, ConnSessionMeta};
use crate::event_bus::{EventBus, EventDelivery};
use crate::tls_client_auth::ClientCertificateAdmission;

use super::{AUTH, HOST};

mod h2;

const BOUND: Duration = Duration::from_secs(30);

fn listener() -> (Arc<ApiPhysicalListener>, ConnSessionMeta, Arc<EventBus>) {
    let mut state = (*super::state()).clone();
    state.protocols = Box::new([
        NativeApiProtocol::WeneedHttp,
        NativeApiProtocol::Grpc,
        NativeApiProtocol::ClashCompat,
    ]);
    let meta = ConnSessionMeta {
        conn_auth_gen: state.auth_gen,
        initial_client_auth_gen: 1,
        mtls_admission: ClientCertificateAdmission::default(),
        has_client_cert: false,
        is_tls: false,
    };
    let bus = Arc::clone(&state.bridge.event_bus);
    bus.set_history_capacity(2);
    (ApiPhysicalListener::in_memory(Arc::new(state)), meta, bus)
}

fn oracle(bus: &Arc<EventBus>) -> Vec<EventDelivery> {
    let mut feed = bus.subscribe(Some((Some(bus.boot_id()), 0)));
    let mut items = Vec::new();
    while let Some(item) = feed.try_next() {
        items.push(item);
    }
    items
}

fn publish(bus: &EventBus, count: u32) {
    for n in 0..count {
        bus.publish("hint", format!(r#"{{"index":{n}}}"#));
    }
}

async fn until(io: &mut DuplexStream, delimiter: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    while !data.ends_with(delimiter) {
        assert!(data.len() < 128 * 1024, "unterminated stream frame");
        data.push(io.read_u8().await.expect("stream byte"));
    }
    data
}

async fn ws_frame(io: &mut DuplexStream, opcode: u8) -> Vec<u8> {
    assert_eq!(io.read_u8().await.expect("opcode"), opcode);
    let size = match io.read_u8().await.expect("server frame") {
        126 => usize::from(io.read_u16().await.expect("16-bit size")),
        127 => usize::try_from(io.read_u64().await.expect("64-bit size")).expect("small test body"),
        raw => usize::from(raw),
    };
    assert!(size < 128 * 1024);
    let mut body = vec![0; size];
    io.read_exact(&mut body).await.expect("complete frame");
    body
}

async fn open(
    physical: &Arc<ApiPhysicalListener>,
    meta: ConnSessionMeta,
    path: &str,
    extra: &str,
    ws: bool,
) -> (DuplexStream, JoinHandle<()>) {
    let (left, right) = tokio::io::duplex(192);
    let task = tokio::spawn(super::super::serve_http_io(
        Arc::clone(physical),
        Box::new(left),
        meta,
        physical.stop.clone(),
        physical.session_stop.clone(),
    ));
    let upgrade = if ws {
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    } else {
        "Connection: close\r\n"
    };
    let request = format!("GET {path} HTTP/1.1\r\n{HOST}{AUTH}{upgrade}{extra}\r\n");
    let mut peer = right;
    peer.write_all(request.as_bytes()).await.expect("request");
    let head = until(&mut peer, b"\r\n\r\n").await;
    let status = if ws { "HTTP/1.1 101 " } else { "HTTP/1.1 200 " };
    assert!(
        head.starts_with(status.as_bytes()),
        "{}",
        String::from_utf8_lossy(&head)
    );
    (peer, task)
}

#[test]
fn management_status_reports_the_current_replay_floor_without_revealing_policy_fields() {
    let (physical, _, bus) = listener();
    let status = |seq: u64, min: u64| {
        let rendered =
            crate::api_runtime::handlers::render_weneed_status(&physical.current_state());
        let json: serde_json::Value = serde_json::from_str(&rendered).expect("valid status");
        assert_eq!(json["bootId"], bus.boot_id());
        assert_eq!(json["seq"], seq);
        assert_eq!(json["minReplaySeq"], min);
        assert!(!rendered.contains("maxManagementEvents"));
        assert!(!rendered.contains("max_management_events"));
    };
    status(0, 1);
    publish(&bus, 9);
    status(9, 8);
    bus.set_history_capacity(1);
    status(9, 9);
    bus.set_history_capacity(32_768);
    status(9, 9);
    bus.advance_auth_boundary();
    status(9, 10);
    publish(&bus, 2);
    status(11, 10);
}

#[tokio::test]
async fn an_idle_stopped_websocket_writes_close_if_immediately_writable() {
    timeout(BOUND, async {
        for path in ["/events", "/logs"] {
            let (physical, meta, _) = listener();
            let (mut peer, worker) = open(&physical, meta, path, "", true).await;
            physical.session_stop.cancel();
            assert_eq!(ws_frame(&mut peer, 0x88).await, Vec::<u8>::new());
            worker.await.expect("stopped session");
        }
    })
    .await
    .expect("bounded graceful stream stop");
}

#[tokio::test]
async fn a_buffered_websocket_close_precedes_available_replay() {
    let state = super::state();
    state.bridge.event_bus.publish("queued", "{}".into());
    let mut input = format!(
        "GET /api/v1/events?sinceSeq=0 HTTP/1.1\r\n{HOST}{AUTH}Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    ).into_bytes();
    input.extend_from_slice(&[0x88, 0x80, 1, 2, 3, 4]);
    let (response, reads) =
        super::exchange(state, [bytes::Bytes::from(input)].into(), |_| {}).await;
    assert_eq!(reads, 1);
    assert!(response.starts_with(b"HTTP/1.1 101 "));
    let end = response
        .windows(4)
        .position(|v| v == b"\r\n\r\n")
        .expect("end of headers")
        + 4;
    assert_eq!(&response[end..], &[0x88, 0]);
}

#[tokio::test]
async fn sse_header_and_websocket_cursor_report_the_same_gap_and_order() {
    timeout(BOUND, async {
        for ws in [false, true] {
            let (physical, meta, bus) = listener();
            publish(&bus, 5);
            let expected = oracle(&bus);
            assert_eq!(expected.len(), 3);
            assert!(matches!(
                expected[0],
                EventDelivery::Gap {
                    reason: "evicted",
                    dropped_count: 3,
                    from_seq: 1,
                    next_seq: 4,
                }
            ));
            let (path, headers) = if ws {
                (
                    format!("/api/v1/events?bootId={}&sinceSeq=0", bus.boot_id()),
                    String::new(),
                )
            } else {
                (
                    "/events".to_owned(),
                    format!("Last-Event-ID: {}:0\r\n", bus.boot_id()),
                )
            };
            let (mut peer, worker) = open(&physical, meta, &path, &headers, ws).await;
            for delivery in &expected {
                if ws {
                    assert_eq!(
                        ws_frame(&mut peer, 0x81).await,
                        bus.format_delivery_json(delivery).as_bytes()
                    );
                } else {
                    assert_eq!(
                        until(&mut peer, b"\n\n").await,
                        bus.format_sse_frame(delivery).as_bytes()
                    );
                }
            }
            physical.current_state().auth_revoke.cancel();
            bus.advance_auth_boundary();
            bus.publish("private", r#"{"value":"next-authority"}"#.into());
            let revoked = if ws {
                let gap = ws_frame(&mut peer, 0x81).await;
                assert_eq!(ws_frame(&mut peer, 0x88).await, Vec::<u8>::new());
                gap
            } else {
                until(&mut peer, b"\n\n").await
            };
            let gap = String::from_utf8(revoked).expect("final gap");
            assert!(gap.contains("authChanged") && !gap.contains("next-authority"));
            worker.await.expect("owner released");
            assert_eq!(peer.read(&mut [0]).await.expect("stream EOF"), 0);
        }
    })
    .await
    .expect("bounded replay and revocation");
}

#[tokio::test]
async fn a_parked_http_writer_rechecks_the_live_listener_after_handoff() {
    timeout(BOUND, async {
        for ws in [false, true] {
            let (physical, meta, bus) = listener();
            let mut initial = (*physical.current_state()).clone();
            initial.server_client_auth_gen_handle = Some(Arc::new(AtomicU64::new(1)));
            physical.swap_state(Arc::new(initial));
            let (mut peer, worker) = open(&physical, meta, "/events", "", ws).await;
            bus.publish("queued", format!("\"{}\"", "q".repeat(16384)));
            peer.read_u8().await.expect("one frame began");
            let mut replacement = (*physical.current_state()).clone();
            let authority = Arc::new(AtomicU64::new(1));
            replacement.server_client_auth_gen_handle = Some(Arc::clone(&authority));
            physical.swap_state(Arc::new(replacement));
            authority.store(2, Ordering::Release);
            bus.publish("private", "{}".to_owned());
            // Never grant the writer another byte of credit before it exits.
            worker.await.expect("stale writer stopped without capacity");
            let mut residual = Vec::new();
            peer.read_to_end(&mut residual)
                .await
                .expect("drain partial frame");
            assert!(residual.len() <= 192);
            assert!(!String::from_utf8_lossy(&residual).contains("private"));
        }
    })
    .await
    .expect("a stale HTTP stream must not stay parked");
}

#[tokio::test]
async fn new_credit_cannot_resume_a_stale_http_frame_before_the_permission_timer() {
    use std::task::{Context, Poll, Waker};

    timeout(BOUND, async {
        let (physical, meta, _) = listener();
        let prior = physical.current_state();
        let mut access = crate::api_runtime::events::StreamAccess::new(
            &prior,
            Some(&physical),
            &meta,
            &physical.session_stop,
        );
        let (mut sender, mut peer) = tokio::io::duplex(1);
        {
            let mut write = std::pin::pin!(access.write(sender.write_all(b"ab")));
            assert_eq!(
                write.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Pending
            );
            let mut next = (*prior).clone();
            next.server_client_auth_gen_handle = Some(Arc::new(AtomicU64::new(2)));
            physical.swap_state(Arc::new(next));
            assert_eq!(peer.read_u8().await.expect("first byte"), b'a');
            assert!(!write.await, "stale authority regained write credit");
        }
        drop(sender);
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await.expect("end of frame");
        assert_eq!(tail, Vec::<u8>::new());
    })
    .await
    .expect("blocked writer must exit on a live authority change");
}

#[tokio::test]
async fn clash_log_view_reads_only_live_events_and_cancels_a_blocked_writer() {
    timeout(BOUND, async {
        for ws in [false, true] {
            let (physical, meta, bus) = listener();
            bus.publish("earlier", "{}".into());
            let (mut peer, worker) = open(&physical, meta, "/logs", "", ws).await;
            bus.publish(
                "operationChanged",
                r#"{"operationId":"shown-to-native-readers"}"#.into(),
            );
            bus.publish("present", "{}".into());
            let body = if ws {
                ws_frame(&mut peer, 0x81).await
            } else {
                let header = until(&mut peer, b"\r\n").await;
                let size = usize::from_str_radix(
                    std::str::from_utf8(&header).expect("text length").trim(),
                    16,
                )
                .expect("chunk size");
                assert!(size < 2048);
                let mut body = vec![0; size + 2];
                peer.read_exact(&mut body).await.expect("chunk");
                body
            };
            let line = String::from_utf8(body).expect("wrapped event");
            assert!(line.contains("present") && !line.contains("earlier"));
            assert!(!line.contains("shown-to-native-readers"));
            assert_eq!(
                bus.current_seq(),
                3,
                "reading logs must not create an event"
            );
            bus.publish("parked", format!("\"{}\"", "x".repeat(4096)));
            peer.read_u8().await.expect("partial write");
            physical.current_state().auth_revoke.cancel();
            worker.await.expect("blocked log stream closed");
        }
    })
    .await
    .expect("bounded compatibility stream");
}

#[cfg(test)]
#[path = "event_lifetime.rs"]
mod event_lifetime;
