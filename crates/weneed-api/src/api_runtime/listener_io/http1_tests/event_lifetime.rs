// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read actual management frames. A single-thread executor fixes a publish and
//! revoke pair between two completed socket operations, with no timer race.

use super::{ApiPhysicalListener, BOUND, EventBus, listener, open, until, ws_frame};
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::timeout;

async fn frame(peer: &mut DuplexStream, ws: bool) -> Value {
    let raw = if ws {
        ws_frame(peer, 0x81).await
    } else {
        let message = until(peer, b"\n\n").await;
        let content = std::str::from_utf8(&message).expect("SSE text");
        content
            .lines()
            .find_map(|s| s.strip_prefix("data: "))
            .expect("SSE payload")
            .as_bytes()
            .to_vec()
    };
    serde_json::from_slice(&raw).expect("event JSON")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cut {
    Immediate,
    ListenerOnly,
    DelayedFence,
    MultipleRotations,
}

impl Cut {
    pub(super) fn prepare(self, listener: &ApiPhysicalListener) {
        if self == Self::MultipleRotations {
            let mut current = (*listener.current_state()).clone();
            current.server_client_auth_gen_handle = Some(Arc::new(AtomicU64::new(1)));
            listener.swap_state(Arc::new(current));
        }
    }

    // Keep the single-thread executor between the last old event and every
    // following action. No scheduling guess selects which authority owns them.
    pub(super) fn revoke(self, listener: &ApiPhysicalListener, bus: &EventBus) -> u64 {
        let state = listener.current_state();
        let end = bus.current_seq() + 1;
        if self == Self::MultipleRotations {
            assert_eq!(bus.advance_auth_boundary(), end);
            let version = state
                .server_client_auth_gen_handle
                .as_ref()
                .expect("live authority");
            version.store(2, Ordering::Release);
            assert_eq!(bus.publish("private", "{}".into()), end);
            assert_eq!(bus.advance_auth_boundary(), end + 1);
            version.store(3, Ordering::Release);
            assert_eq!(bus.publish("later", "{}".into()), end + 1);
        } else {
            state.auth_revoke.cancel();
            if self == Self::Immediate {
                assert_eq!(bus.advance_auth_boundary(), end);
            } else {
                assert_eq!(bus.publish("after", "{}".into()), end);
                state.auth_revoke.cancel();
                if self == Self::DelayedFence {
                    assert_eq!(bus.advance_auth_boundary(), end + 1);
                    assert_eq!(bus.publish("later", "{}".into()), end + 1);
                }
            }
        }
        end
    }
}

async fn revoke_with_backlog(ws: bool, count: u64, cut: Cut) {
    let (physical, meta, bus) = listener();
    cut.prepare(&physical);
    let (mut peer, task) = open(&physical, meta, "/events", "", ws).await;
    assert_eq!(bus.publish("delivered", "{}".to_owned()), 1);
    let first = frame(&mut peer, ws).await;
    assert_eq!(first["seq"], 1);
    let mut observer = bus.subscribe(Some((Some(bus.boot_id()), 1)));
    // All queued records up to this cut belong to the old authority.
    for n in 0..count {
        assert_eq!(bus.publish("queued", format!("{n}")), 2 + n);
    }
    let next = cut.revoke(&physical, &bus);
    assert_eq!(next, 2 + count);
    let gap = frame(&mut peer, ws).await;
    if ws {
        assert_eq!(ws_frame(&mut peer, 0x88).await, Vec::<u8>::new());
    }
    task.await.expect("end of stream owner");
    assert_eq!(gap["type"], "gap");
    assert_eq!(gap["reason"], "authChanged");
    assert_eq!(gap["nextSeq"], next);
    if count > 0 && cut == Cut::Immediate {
        let seen = observer.try_next().expect("reference cursor");
        println!("BUS {}", bus.format_delivery_json(&seen));
    }
    println!(
        "FINAL ws={ws} unread={count} last=1 next={next} from={} dropped={} cut={cut:?}",
        gap["fromSeq"], gap["droppedCount"]
    );
    assert_eq!(gap["fromSeq"], 2, "first unread event");
    assert_eq!(gap["droppedCount"], count, "unread old epoch");
}

#[tokio::test(flavor = "current_thread")]
async fn an_up_to_date_cursor_has_no_drops_when_closed() {
    timeout(BOUND, async {
        revoke_with_backlog(false, 0, Cut::Immediate).await;
        revoke_with_backlog(true, 0, Cut::Immediate).await;
    })
    .await
    .expect("bounded empty case");
}

#[tokio::test(flavor = "current_thread")]
async fn sse_termination_reports_the_known_unread_range() {
    timeout(BOUND, revoke_with_backlog(false, 2, Cut::Immediate))
        .await
        .expect("SSE terminal gap");
}

#[tokio::test(flavor = "current_thread")]
async fn websocket_termination_reports_the_known_unread_range() {
    timeout(BOUND, revoke_with_backlog(true, 2, Cut::Immediate))
        .await
        .expect("WS terminal gap");
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_side_half_close_keeps_sse_working_and_a_real_disconnect_releases_on_write() {
    timeout(BOUND, async {
        let (physical, meta, bus) = listener();
        let (mut peer, task) = open(&physical, meta, "/events", "", false).await;
        peer.shutdown().await.expect("request finished");
        bus.publish("afterHalfClose", "{}".into());
        assert_eq!(frame(&mut peer, false).await["kind"], "afterHalfClose");
        drop(peer);
        bus.publish("afterDisconnect", "{}".into());
        task.await.expect("transport ended");
        let (physical, meta, _) = listener();
        let (mut peer, task) = open(&physical, meta, "/events", "", true).await;
        peer.write_all(&[0x88, 0x80, 2, 3, 4, 5])
            .await
            .expect("masked close");
        assert_eq!(ws_frame(&mut peer, 0x88).await, Vec::<u8>::new());
        let mut tail = Vec::new();
        assert_eq!(peer.read_to_end(&mut tail).await.expect("transport EOF"), 0);
        task.await.expect("WS transport ended");
    })
    .await
    .expect("bounded client lifetimes");
}

#[tokio::test(flavor = "current_thread")]
async fn later_activity_cannot_extend_a_closed_http_or_websocket_range() {
    timeout(BOUND, async {
        for cut in [Cut::ListenerOnly, Cut::DelayedFence, Cut::MultipleRotations] {
            for ws in [false, true] {
                revoke_with_backlog(ws, 2, cut).await;
            }
        }
    })
    .await
    .expect("bounded late HTTP activity");
}
