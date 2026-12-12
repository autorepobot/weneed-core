// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};

use super::*;

#[derive(Default)]
struct ReadWake(AtomicUsize);

impl Wake for ReadWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn pending<F: Future>(future: Pin<&mut F>) -> Arc<ReadWake> {
    let observed = Arc::new(ReadWake::default());
    let waker = Waker::from(Arc::clone(&observed));
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    observed
}

fn inbox() -> (PacketUpServerInbox, CancellationToken) {
    let cancellation = CancellationToken::new();
    let inbox = PacketUpServerInbox::new_with_policy(
        PacketInboxLimits::new(4, 64, 32, 8).unwrap(),
        cancellation.clone(),
        // An async cancellation must wake independently of the sync policy.
        PacketUpServerPolicy::new(Duration::from_hours(1)).unwrap(),
    );
    (inbox, cancellation)
}

#[tokio::test(flavor = "current_thread")]
async fn async_packet_read_preserves_order_dedup_and_admission_errors() {
    let (inbox, _) = inbox();
    let mut reader = inbox.take_reader().unwrap();
    assert_eq!(
        inbox.take_reader().unwrap_err(),
        PacketUpServerError::ReaderAlreadyTaken
    );
    assert_eq!(inbox.admit(1, b"cd".to_vec()).unwrap(), PacketUpAccept::New);
    assert_eq!(
        inbox.admit(1, b"cd".to_vec()).unwrap(),
        PacketUpAccept::Duplicate
    );
    assert_eq!(
        inbox.admit(1, b"xx".to_vec()).unwrap_err(),
        PacketUpServerError::Inbox(PacketInboxError::DuplicatePayloadConflict)
    );
    let mut output = [0; 2];
    let mut read = Box::pin(reader.read_async(&mut output));
    let wake = pending(read.as_mut());
    inbox.admit(0, b"ab".to_vec()).unwrap();
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert_eq!(read.await.unwrap(), 2);
    assert_eq!(&output, b"ab");
    assert_eq!(reader.read_async(&mut output).await.unwrap(), 2);
    assert_eq!(&output, b"cd");
    assert_eq!(
        inbox.admit(1, b"cd".to_vec()).unwrap(),
        PacketUpAccept::Duplicate
    );
    let mut no_duplicate = Box::pin(reader.read_async(&mut output));
    pending(no_duplicate.as_mut());
    drop(no_duplicate);
    drop(reader);
    assert_eq!(
        inbox.admit(2, b"late".to_vec()).unwrap_err(),
        PacketUpServerError::Closed
    );
}

#[tokio::test(flavor = "current_thread")]
async fn pending_async_packet_read_wakes_on_close_or_final_inbox_drop() {
    for drop_owner in [false, true] {
        let (inbox, _) = inbox();
        let mut reader = inbox.take_reader().unwrap();
        let mut output = [0; 1];
        let mut read = Box::pin(reader.read_async(&mut output));
        let wake = pending(read.as_mut());
        if drop_owner {
            drop(inbox);
        } else {
            inbox.close();
        }
        assert!(wake.0.load(Ordering::SeqCst) > 0);
        assert_eq!(read.await.unwrap(), 0);
        assert_eq!(reader.read_async(&mut output).await.unwrap(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn async_packet_cancellation_wakes_without_the_sync_poll_and_is_sticky() {
    let (inbox, cancellation) = inbox();
    let mut reader = inbox.take_reader().unwrap();
    let mut output = [0; 1];
    let mut read = Box::pin(reader.read_async(&mut output));
    let wake = pending(read.as_mut());
    cancellation.cancel();
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert_eq!(
        read.await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    inbox.close();
    assert_eq!(
        reader.read_async(&mut output).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(
        inbox.admit(0, b"late".to_vec()).unwrap_err(),
        PacketUpServerError::Cancelled
    );
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_pending_async_packet_read_keeps_the_reader_and_queued_bytes() {
    let (inbox, _) = inbox();
    let mut reader = inbox.take_reader().unwrap();
    inbox.admit(1, b"next".to_vec()).unwrap();
    let mut output = [0; 4];
    let mut cancelled_read = Box::pin(reader.read_async(&mut output));
    pending(cancelled_read.as_mut());
    drop(cancelled_read);
    assert_eq!(output, [0; 4]);
    // An empty sequence still unlocks the existing queued payload.
    inbox.admit(0, Vec::new()).unwrap();
    assert_eq!(reader.read_async(&mut output).await.unwrap(), 4);
    assert_eq!(&output, b"next");
    assert_eq!(
        inbox.take_reader().unwrap_err(),
        PacketUpServerError::ReaderAlreadyTaken
    );
}

#[tokio::test(flavor = "current_thread")]
async fn async_packet_failure_wakes_and_remains_terminal() {
    let (inbox, _) = inbox();
    let mut reader = inbox.take_reader().unwrap();
    let mut output = [0; 1];
    let mut read = Box::pin(reader.read_async(&mut output));
    let wake = pending(read.as_mut());
    // Inject the otherwise defensive invariant-failure transition itself;
    // ordinary admission conflicts must remain recoverable (covered above).
    {
        let shared = &inbox.owner.shared;
        let mut state = shared.lock_state();
        PacketUpServerShared::fail_locked(&mut state, None, PacketInboxError::InvariantViolation);
        shared.notify_readers();
    }
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert_eq!(read.await.unwrap_err().kind(), io::ErrorKind::InvalidData);
    inbox.close();
    assert_eq!(
        reader.read_async(&mut output).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[tokio::test(flavor = "current_thread")]
async fn async_and_sync_packet_reads_share_the_exact_consumption_position() {
    let (inbox, _) = inbox();
    let mut reader = inbox.take_reader().unwrap();
    inbox.admit(0, b"abcd".to_vec()).unwrap();
    assert_eq!(reader.read_async(&mut []).await.unwrap(), 0);
    let mut prefix = [0; 2];
    assert_eq!(reader.read_async(&mut prefix).await.unwrap(), 2);
    assert_eq!(&prefix, b"ab");
    let mut suffix = [0; 2];
    reader.read_exact(&mut suffix).unwrap();
    assert_eq!(&suffix, b"cd");
    let mut pending_read = Box::pin(reader.read_async(&mut suffix));
    pending(pending_read.as_mut());
}
