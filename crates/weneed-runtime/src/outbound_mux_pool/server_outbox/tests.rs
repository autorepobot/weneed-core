// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test(start_paused = true)]
async fn an_unflushed_end_keeps_the_parent_active_without_a_child_handler() {
    let activity = MuxActivity::default();
    let queue = EndQueue::tracking(&activity);
    queue.enqueue(9);
    let period = Some(std::time::Duration::from_secs(1));
    assert!(tokio::time::timeout(std::time::Duration::from_secs(2), activity.retire_when_idle(period)).await.is_err());
    queue.flushed(9).expect("finish wire END");
    tokio::time::timeout(std::time::Duration::from_secs(30), activity.retire_when_idle(period)).await
        .expect("reclaim after release");
}

#[tokio::test]
async fn only_a_physical_flush_releases_the_reserved_id() {
    let ends = EndQueue::default();
    ends.enqueue(8);
    ends.enqueue(9);
    assert_eq!(ends.next().await.expect("oldest"), 8);
    assert!(ends.contains(8));
    assert_eq!(ends.next().await.expect("same until committed"), 8);
    ends.flushed(8).expect("first flush");
    assert!(!ends.contains(8));
    ends.seal();
    ends.enqueue(10);
    assert!(!ends.contains(10), "retired carrier cannot take new work");
    assert_eq!(ends.next().await.expect("second"), 9);
    ends.flushed(9).expect("drain existing work after seal");
    ends.check().expect("order preserved");
}

#[tokio::test]
async fn overflow_is_a_terminal_error_and_cannot_grow_the_control_queue() {
    let ends = EndQueue::default();
    for _ in 0..MUX_WRITER_CAP {
        ends.enqueue(1);
    }
    ends.check().expect("entire control reserve available");
    for _ in 0..MUX_WRITER_CAP {
        ends.enqueue(2);
    }
    assert_eq!(ends.lock().queue.len(), MUX_WRITER_CAP);
    assert_eq!(ends.failure().await.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        ends.next().await.expect_err("fail writer").kind(),
        io::ErrorKind::WouldBlock
    );
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn an_upload_survives_sealing_without_blocking_a_ready_sibling() {
    let ends = EndQueue::default();
    ends.begin_drain(3, Instant::now() + MUX_DRAIN_LIMIT);
    assert!(ends.contains(3));
    ends.enqueue(4);
    ends.seal();
    assert_eq!(ends.next().await.expect("ready sibling"), 4);
    assert_eq!(ends.message(4).expect("ordinary END").frame.opt, 0);
    ends.flushed(4).expect("sibling released");
    assert!(!ends.empty());
    ends.complete_upload(3, true);
    assert_eq!(ends.next().await.expect("terminal failure"), 3);
    assert_eq!(
        ends.message(3).expect("failed END").frame.opt,
        crate::vless_reverse::MUX_OPT_ERROR
    );
    ends.flushed(3).expect("failed END flushed");
    assert!(ends.empty());
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn unfinished_uploads_and_rejections_share_the_same_hard_limit() {
    let ends = EndQueue::default();
    for id in 0..u16::try_from(MUX_WRITER_CAP).expect("bounded capacity") {
        ends.begin_drain(id, Instant::now() + MUX_DRAIN_LIMIT);
    }
    ends.complete_upload(2, false);
    ends.check()
        .expect("completion needs no additional capacity");
    ends.enqueue(u16::MAX);
    assert_eq!(ends.failure().await.kind(), io::ErrorKind::WouldBlock);
}
