// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::poll_fn;
use std::pin::Pin;
use tokio::time::advance;

async fn sample<F: Future>(mut f: Pin<&mut F>) -> Poll<F::Output> {
    poll_fn(|cx| Poll::Ready(f.as_mut().poll(cx))).await
}

#[test]
fn a_zero_interval_works_without_a_timer_driver() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current thread runtime");
    runtime.block_on(async {
        let pacing = PostPacing::new(Int32Range::default());
        for _ in 0..3 {
            let mut future = Box::pin(pacing.ready());
            let Poll::Ready(Ok(post)) = sample(future.as_mut()).await else {
                panic!("zero spacing cannot require a timer wakeup");
            };
            post.submitted();
        }
    });
}

#[tokio::test(start_paused = true)]
async fn zero_interval_never_registers_an_elapsed_timer() {
    let pacing = PostPacing::new(Int32Range::default());
    let now = Instant::now();
    for _ in 0..8 {
        let mut future = Box::pin(pacing.ready());
        let Poll::Ready(Ok(post)) = sample(future.as_mut()).await else {
            panic!("an uncontended zero interval must be immediately ready")
        };
        post.submitted();
    }
    assert_eq!(Instant::now(), now);
}

#[tokio::test(start_paused = true)]
async fn an_expired_retry_deadline_wins_even_at_an_uncontended_gate() {
    let pacing = PostPacing::new(Int32Range::default());
    assert!(matches!(pacing.ready_before(Instant::now()).await,
             Err(err) if err.kind()==io::ErrorKind::TimedOut));
    let in_flight = pacing.ready().await.expect("own the gate");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut late = Box::pin(pacing.ready_before(deadline));
    assert!(sample(late.as_mut()).await.is_pending());
    advance(Duration::from_secs(6)).await;
    drop(in_flight);
    assert!(matches!(late.await,Err(err) if err.kind()==io::ErrorKind::TimedOut));
    assert!(
        pacing
            .next
            .try_lock()
            .expect("expired request did not take gate")
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn only_successful_submission_moves_the_positive_interval() {
    let pacing = PostPacing::new(Int32Range::default());
    let mut first = pacing.ready().await.expect("initial admission");
    first.interval = Duration::from_secs(12);
    advance(Duration::from_secs(4)).await;
    let when = Instant::now() + first.interval;
    first.submitted();
    let mut waiting = Box::pin(pacing.ready());
    assert!(sample(waiting.as_mut()).await.is_pending());
    advance(Duration::from_secs(9)).await;
    assert!(sample(waiting.as_mut()).await.is_pending());
    drop(waiting);
    assert_eq!(
        *pacing.next.try_lock().expect("cancelled submission"),
        Some(when)
    );
    let mut retry = Box::pin(pacing.ready());
    assert!(sample(retry.as_mut()).await.is_pending());
    advance(Duration::from_secs(5)).await;
    assert!(matches!(sample(retry.as_mut()).await, Poll::Ready(Ok(_))));
    assert_eq!(
        *pacing.next.try_lock().expect("cancelled after admission"),
        Some(when)
    );
}

#[tokio::test(start_paused = true)]
async fn a_zero_interval_preserves_fifo_and_skips_cancelled_waiters() {
    let pacing = PostPacing::new(Int32Range::default());
    let first = pacing.ready().await.expect("initial admission");
    let mut early = Box::pin(pacing.ready());
    let mut cancelled = Box::pin(pacing.ready());
    let mut late = Box::pin(pacing.ready());
    assert!(sample(early.as_mut()).await.is_pending());
    assert!(sample(cancelled.as_mut()).await.is_pending());
    assert!(sample(late.as_mut()).await.is_pending());
    drop(cancelled);
    first.submitted();
    assert!(sample(late.as_mut()).await.is_pending());
    let Poll::Ready(Ok(post)) = sample(early.as_mut()).await else {
        panic!("oldest waiting upload did not get the gate")
    };
    assert!(sample(late.as_mut()).await.is_pending());
    post.submitted();
    assert!(matches!(sample(late.as_mut()).await, Poll::Ready(Ok(_))));
}
