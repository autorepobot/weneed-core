// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::{
    CancellationToken, PacketInboxLimits, PacketUpServerError, PacketUpServerInbox,
};
use super::*;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;
use weneed_transport_core::PacketInboxError;

fn queue() -> PacketUpServerInbox {
    let limits = PacketInboxLimits::new(3, 12, 4, 16).expect("bounded queue");
    PacketUpServerInbox::new(limits, CancellationToken::new())
}

fn admit(
    inbox: &PacketUpServerInbox,
    seq: u64,
    bytes: &[u8],
    paired: bool,
) -> Option<ResponseTurn> {
    let post = inbox
        .admit_for_response(seq, &mut Some(bytes.to_vec()), None, None, paired)
        .expect("admission")
        .expect("live producer");
    assert_eq!(post.accepted, PacketUpAccept::New);
    post.turn
}

async fn pending(mut f: Pin<&mut impl Future<Output = bool>>) {
    poll_fn(|cx| {
        assert!(f.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn expired_response_cannot_be_revived_by_a_late_first_or_second_poll() {
    for poll_first in [false, true] {
        let inbox = queue();
        let mut reader = inbox.take_reader().expect("reader");
        let mut wait = Box::pin(admit(&inbox, 0, b"x", true).expect("owned").wait());
        if poll_first {
            pending(wait.as_mut()).await;
        }
        let mut byte = [0];
        assert_eq!(reader.read_async(&mut byte).await.expect("consume"), 1);
        tokio::time::advance(
            PacketRetryPolicy::standard().response_timeout() + Duration::from_secs(1),
        )
        .await;
        assert!(!wait.await);
    }
}

#[tokio::test(start_paused = true)]
async fn a_gap_filler_covers_early_responses_but_not_future_arrivals() {
    for initial in [b"ab".as_slice(), b""] {
        let inbox = queue();
        let mut reader = inbox.take_reader().expect("consumer");
        assert!(admit(&inbox, 1, b"cd", true).is_none());
        let post = admit(&inbox, 0, initial, true).expect("fills the hole");
        assert_eq!(post.through, 2);
        let mut wait = Box::pin(post.wait());
        let later = admit(&inbox, 2, b"ef", true).expect("independent successor");
        pending(wait.as_mut()).await;
        for expected in initial.iter().copied().chain(std::iter::once(b'c')) {
            let mut byte = [0];
            assert_eq!(reader.read_async(&mut byte).await.expect("read prefix"), 1);
            assert_eq!(byte[0], expected);
            pending(wait.as_mut()).await;
        }
        let mut byte = [0];
        assert_eq!(reader.read_async(&mut byte).await.expect("last byte"), 1);
        assert_eq!(byte[0], b'd');
        assert!(wait.await);
        let mut next = Box::pin(later.wait());
        pending(next.as_mut()).await;
        inbox.close();
        assert!(!next.await);
    }
}

#[tokio::test(start_paused = true)]
async fn withheld_responses_neither_replace_quota_checks_nor_duplicate_uploads() {
    let inbox = queue();
    let mut reader = inbox.take_reader().expect("consumer");
    assert!(admit(&inbox, 0, b"aa", false).is_none());
    let turn = admit(&inbox, 1, b"bb", true).expect("active slot");
    let mut wait = Box::pin(turn.wait());
    pending(wait.as_mut()).await;
    drop(wait);
    assert_eq!(
        inbox.admit(1, b"bb".to_vec()).expect("duplicate"),
        PacketUpAccept::Duplicate
    );
    let last = admit(&inbox, 2, b"cc", true).expect("last free slot");
    assert_eq!(
        inbox.admit(3, b"d".to_vec()),
        Err(PacketUpServerError::Inbox(
            PacketInboxError::PacketBudgetExceeded
        ))
    );
    let mut chunk = [0; 2];
    for value in [b"aa", b"bb", b"cc"] {
        assert_eq!(
            reader
                .read_async(&mut chunk)
                .await
                .expect("exactly one payload"),
            2
        );
        assert_eq!(&chunk, value);
    }
    assert!(last.wait().await);
}

#[tokio::test(start_paused = true)]
async fn a_response_cannot_outlive_its_original_queue_or_renew_its_budget() {
    let inbox = queue();
    let mut wait = Box::pin(admit(&inbox, 0, b"a", true).expect("paired").wait());
    pending(wait.as_mut()).await;
    inbox.close();
    let other = queue();
    let replacement = admit(&other, 0, b"b", true).expect("new session");
    assert!(!wait.await);
    let mut wait = Box::pin(replacement.wait());
    pending(wait.as_mut()).await;
    tokio::time::advance(PacketRetryPolicy::standard().response_timeout() + Duration::from_secs(8))
        .await;
    assert!(!wait.await);
    let cancelled = admit(&other, 1, b"c", true).expect("subsequent admission");
    other.owner.shared.cancellation.cancel();
    assert!(!cancelled.wait().await);
}
