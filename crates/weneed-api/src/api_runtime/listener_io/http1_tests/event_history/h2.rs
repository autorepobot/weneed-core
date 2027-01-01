// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! HTTP/2, gRPC and compatibility streams over a bounded in-memory pipe.

use super::{Arc, BOUND, EventBus, EventDelivery, JoinHandle, listener, oracle, publish, timeout};
use crate::api_runtime::{ApiPhysicalListener, grpc_wire::serve_h2_connection};
use crate::tls_client_auth::ClientCertificateAdmission;
use bytes::{BufMut, Bytes};
use http::{Request, StatusCode};
use weneed_reality_server_flight::CancellationToken;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    Events,
    Grpc,
    Clash,
}

struct Session {
    server: JoinHandle<()>,
    client: JoinHandle<Result<(), ::h2::Error>>,
    request: ::h2::SendStream<Bytes>,
    body: ::h2::RecvStream,
    stop: CancellationToken,
    endpoint: Arc<ApiPhysicalListener>,
}

fn varint(mut n: u64, data: &mut Vec<u8>) {
    while n >= 128 {
        data.push(u8::try_from(n & 127).expect("seven bits") | 128);
        n >>= 7;
    }
    data.push(u8::try_from(n).expect("final byte"));
}

fn grpc_frame(message: &[u8]) -> Bytes {
    let mut bytes = Vec::new();
    bytes.push(0);
    bytes.put_u32(u32::try_from(message.len()).expect("small test message"));
    bytes.extend_from_slice(message);
    bytes.into()
}

fn encoded(wire: Wire, bus: &EventBus, item: &EventDelivery) -> Vec<u8> {
    let json = bus.format_delivery_json(item);
    match wire {
        Wire::Grpc => {
            let mut body = vec![10];
            varint(
                u64::try_from(json.len()).expect("message length"),
                &mut body,
            );
            body.extend_from_slice(json.as_bytes());
            grpc_frame(&body).to_vec()
        }
        Wire::Events => bus.format_sse_frame(item).into_bytes(),
        Wire::Clash => format!(
            "{{\"type\":\"info\",\"payload\":{}}}\n",
            serde_json::to_string(&json).expect("escaped JSON")
        )
        .into_bytes(),
    }
}

async fn open(
    wire: Wire,
    physical: Arc<ApiPhysicalListener>,
    credit: u32,
    cursor: Option<(&str, u64)>,
) -> Session {
    let meta = crate::api_runtime::ConnSessionMeta {
        conn_auth_gen: physical.current_state().auth_gen,
        initial_client_auth_gen: 1,
        mtls_admission: ClientCertificateAdmission::default(),
        has_client_cert: false,
        is_tls: false,
    };
    let (front, back) = tokio::io::duplex(4096);
    let stop = CancellationToken::new();
    let server = tokio::spawn(serve_h2_connection(
        Arc::clone(&physical),
        Box::new(back),
        meta,
        stop.clone(),
    ));
    let (mut sender, connection) = ::h2::client::Builder::new()
        .initial_window_size(credit)
        .handshake::<_, Bytes>(front)
        .await
        .expect("client handshake");
    let client = tokio::spawn(connection);
    let target = "http://127.0.0.1:19123";
    let request = match wire {
        Wire::Events => {
            let query = cursor.map_or_else(String::new, |(boot, seq)| {
                format!("?bootId={boot}&sinceSeq={seq}")
            });
            Request::get(format!("{target}/api/v1/events{query}"))
        }
        Wire::Grpc => Request::post(format!(
            "{target}/weneed.api.v1.ManagementService/StreamEvents"
        ))
        .header("te", "trailers")
        .header("content-type", "application/grpc+proto"),
        Wire::Clash => Request::get(format!("{target}/logs")),
    }
    .header("authorization", "Bearer fixture-management-only")
    .body(())
    .expect("request headers");
    let (response, mut upload) = sender
        .send_request(request, wire != Wire::Grpc)
        .expect("request");
    if wire == Wire::Grpc {
        let mut input = Vec::new();
        if let Some((boot, seq)) = cursor {
            input.push(10);
            varint(
                u64::try_from(boot.len()).expect("boot ID length"),
                &mut input,
            );
            input.extend_from_slice(boot.as_bytes());
            input.push(16);
            varint(seq, &mut input);
            input.extend([24, 1]);
        }
        upload.send_data(grpc_frame(&input), true).expect("cursor");
    }
    let reply = response.await.expect("response headers");
    assert_eq!(reply.status(), StatusCode::OK);
    Session {
        server,
        client,
        request: upload,
        body: reply.into_body(),
        stop,
        endpoint: physical,
    }
}

impl Session {
    async fn read(&mut self, expected: &[u8]) {
        let mut observed = Vec::new();
        while observed.len() < expected.len() {
            let item = self
                .body
                .data()
                .await
                .expect("remaining response")
                .expect("stream bytes");
            self.body
                .flow_control()
                .release_capacity(item.len())
                .expect("return credit");
            observed.extend_from_slice(&item);
        }
        assert_eq!(observed, expected);
    }

    async fn close(mut self, reset: bool) {
        if reset {
            self.request.send_reset(::h2::Reason::CANCEL);
        }
        self.stop.cancel();
        drop((self.body, self.request));
        self.client
            .await
            .expect("client task")
            .expect("client shutdown");
        self.server.await.expect("server shutdown");
    }
}

#[tokio::test]
async fn resume_epoch_and_future_cursor_match_between_h2_and_grpc() {
    timeout(BOUND, async {
        for wire in [Wire::Events, Wire::Grpc] {
            for action in ["evicted", "authChanged", "bootChanged", "future"] {
                let (physical, _, bus) = listener();
                publish(&bus, 5);
                if action == "authChanged" {
                    bus.advance_auth_boundary();
                    publish(&bus, 1);
                }
                let boot = if action == "bootChanged" {
                    "unrelated"
                } else {
                    bus.boot_id()
                };
                let seq = if action == "future" { u64::MAX } else { 0 };
                let mut view = bus.subscribe(Some((Some(boot), seq)));
                let gap = view.try_next().expect("initial resume gap");
                let reason_expected = if action == "future" {
                    "bootChanged"
                } else {
                    action
                };
                assert!(
                    matches!(&gap, EventDelivery::Gap { reason, .. } if *reason == reason_expected)
                );
                let mut expected = encoded(wire, &bus, &gap);
                while let Some(next) = view.try_next() {
                    expected.extend(encoded(wire, &bus, &next));
                }
                let mut session = open(wire, physical, 512, Some((boot, seq))).await;
                session.read(&expected).await;
                session.close(true).await;
            }
        }
    })
    .await
    .expect("bounded H2 cursor test");
}

#[tokio::test]
async fn a_skipped_payload_does_not_hide_neighbors_with_a_multibyte_cursor() {
    timeout(BOUND, async {
        for wire in [Wire::Events, Wire::Grpc] {
            let (physical, _, bus) = listener();
            bus.set_history_capacity(3);
            publish(&bus, 600);
            bus.publish("tooLarge", format!(r#""{}""#, "x".repeat(8 * 1024 * 1024)));
            publish(&bus, 2);
            let mut view = bus.subscribe(Some((Some(bus.boot_id()), 599)));
            let mut expected = Vec::new();
            for seq in 600..=603 {
                let delivery = view.try_next().expect("complete continuation");
                if seq == 601 {
                    assert!(matches!(
                        delivery,
                        EventDelivery::Gap {
                            reason: "evicted",
                            from_seq: 601,
                            next_seq: 602,
                            dropped_count: 1,
                        }
                    ));
                } else {
                    assert!(matches!(&delivery, EventDelivery::Event(r) if r.seq == seq));
                }
                expected.extend(encoded(wire, &bus, &delivery));
            }
            assert_eq!(view.try_next(), None);
            let mut session = open(wire, physical, 128, Some((bus.boot_id(), 599))).await;
            session.read(&expected).await;
            session.close(true).await;
        }
    })
    .await
    .expect("bounded sparse replay");
}

#[tokio::test]
async fn one_byte_window_parks_exactly_one_frame_before_the_live_gap() {
    timeout(BOUND, async {
        for wire in [Wire::Events, Wire::Grpc, Wire::Clash] {
            let (physical, _, bus) = listener();
            let mut session = open(wire, physical, 1, None).await;
            let mut view = bus.subscribe(None);
            publish(&bus, 1);
            let initial = encoded(wire, &bus, &view.try_next().expect("initial event"));
            let first = session
                .body
                .data()
                .await
                .expect("prefix")
                .expect("first byte");
            assert_eq!(first.as_ref(), &initial[..1]);
            publish(&bus, 7);
            let skipped = view.try_next().expect("gap");
            assert!(matches!(
                skipped,
                EventDelivery::Gap {
                    reason: "slowConsumer",
                    dropped_count: 5,
                    from_seq: 2,
                    next_seq: 7
                }
            ));
            let mut expected = initial[1..].to_vec();
            expected.extend(encoded(wire, &bus, &skipped));
            for next in oracle(&bus).into_iter().skip(1) {
                expected.extend(encoded(wire, &bus, &next));
            }
            session
                .body
                .flow_control()
                .release_capacity(1)
                .expect("grant one");
            session.read(&expected).await;
            session.close(true).await;
        }
    })
    .await
    .expect("bounded one-byte flow control");
}

#[tokio::test]
async fn idle_revocation_signals_an_auth_gap_and_ends_the_stream() {
    use std::sync::atomic::{AtomicU64, Ordering};

    timeout(BOUND, async {
        for wire in [Wire::Events, Wire::Grpc] {
            for rotate_trust in [false, true] {
                let (physical, _, bus) = listener();
                let generation = Arc::new(AtomicU64::new(1));
                let mut state = (*physical.current_state()).clone();
                state.server_client_auth_gen_handle = Some(Arc::clone(&generation));
                physical.swap_state(Arc::new(state));
                let mut session = open(wire, physical, 512, None).await;
                if rotate_trust {
                    generation.store(2, Ordering::Release);
                } else {
                    session.endpoint.current_state().auth_revoke.cancel();
                }
                bus.advance_auth_boundary();
                bus.publish("private", "{}".into());
                let gap = EventDelivery::Gap {
                    reason: "authChanged",
                    // The first private event belongs to the next authority.
                    from_seq: 1,
                    next_seq: 1,
                    dropped_count: 0,
                };
                session.read(&encoded(wire, &bus, &gap)).await;
                assert!(session.body.data().await.is_none(), "no later event");
                if wire == Wire::Grpc {
                    let trailers = session.body.trailers().await.expect("end").expect("status");
                    assert_eq!(trailers["grpc-status"], "16");
                }
                session.close(false).await;
            }
        }
    })
    .await
    .expect("bounded authorization gap");
}

#[tokio::test]
async fn revocation_cancels_a_partially_written_frame_without_credit() {
    timeout(BOUND, async {
        for wire in [Wire::Events, Wire::Grpc, Wire::Clash] {
            let (physical, _, bus) = listener();
            let mut session = open(wire, physical, 1, None).await;
            publish(&bus, 1);
            let first = session
                .body
                .data()
                .await
                .expect("prefix")
                .expect("one byte");
            assert_eq!(first.len(), 1);
            session.endpoint.current_state().auth_revoke.cancel();
            bus.advance_auth_boundary();
            bus.publish("other", "{}".to_owned());
            let denied = session
                .body
                .data()
                .await
                .expect("partial frame requires reset")
                .expect_err("no additional bytes after revocation");
            assert_eq!(denied.reason(), Some(::h2::Reason::CANCEL));
            session.close(false).await;
        }
    })
    .await
    .expect("bounded partial reset");
}

#[tokio::test]
async fn native_receipt_notifications_do_not_leak_or_terminate_legacy_log_streams() {
    timeout(BOUND, async {
        for wire in [Wire::Clash, Wire::Events, Wire::Grpc] {
            let (physical, _, bus) = listener();
            let mut session = open(wire, physical, 65535, None).await;
            let mut reference = bus.subscribe(None);
            bus.publish(
                "operationChanged",
                r#"{"operationId":"readers-only","status":"pending"}"#.into(),
            );
            bus.publish("hint", r#"{"index":1}"#.into());
            let operation = reference.try_next().expect("receipt");
            let update = reference.try_next().expect("normal update");
            let mut expected = Vec::new();
            if wire != Wire::Clash {
                expected.extend(encoded(wire, &bus, &operation));
            }
            expected.extend(encoded(wire, &bus, &update));
            session.read(&expected).await;
            session.close(true).await;
        }
    })
    .await
    .expect("native and log subscriptions must both keep making progress");
}

#[cfg(test)]
#[path = "terminal_cursor.rs"]
mod terminal_cursor;
