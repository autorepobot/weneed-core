// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::{OutPacket, channel};

#[derive(Default)]
struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

fn marker() -> OutPacket {
    OutPacket {
        dst: (Ipv4Addr::LOCALHOST, 0).into(),
        payload: vec![1],
    }
}

#[tokio::test]
async fn a_ready_observer_cannot_hide_capacity_from_any_writer() {
    let (send, mut receive) = channel(2);
    send.try_send(marker()).expect("first slot");
    send.try_send(marker()).expect("last slot");
    let mut first = send.poller();
    let mut second = send.poller();
    let a = Arc::new(Flag::default());
    let b = Arc::new(Flag::default());
    let first_waker = Waker::from(a.clone());
    let second_waker = Waker::from(b.clone());
    let mut cx = Context::from_waker(&first_waker);
    let mut other = Context::from_waker(&second_waker);
    assert!(first.as_mut().poll_writable(&mut cx).is_pending());
    assert!(second.as_mut().poll_writable(&mut other).is_pending());
    receive.recv().await.expect("release one slot");
    assert!(a.0.load(Ordering::Acquire) && b.0.load(Ordering::Acquire));
    assert!(matches!(
        first.as_mut().poll_writable(&mut cx),
        Poll::Ready(Ok(()))
    ));
    send.try_send(marker())
        .expect("slot stays usable by the socket");
    assert!(second.as_mut().poll_writable(&mut other).is_pending());
    receive.recv().await.expect("release first slot");
    receive.recv().await.expect("release last slot");
    assert!(matches!(
        second.as_mut().poll_writable(&mut other),
        Poll::Ready(Ok(()))
    ));
    send.try_send(marker()).expect("first capacity after wake");
    send.try_send(marker()).expect("second capacity after wake");
    assert_eq!(
        send.try_send(marker()).expect_err("full").kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn dropping_a_full_receiver_releases_a_registered_writer() {
    let (send, receive) = channel(1);
    send.try_send(marker()).expect("last slot");
    let mut writer = send.poller();
    let flag = Arc::new(Flag::default());
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(writer.as_mut().poll_writable(&mut cx).is_pending());
    drop(receive);
    assert!(flag.0.load(Ordering::Acquire));
    assert!(
        matches!(writer.as_mut().poll_writable(&mut cx), Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe)
    );
    assert_eq!(
        send.try_send(marker()).expect_err("closed").kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

// The queue can be replenished by a different thread between releasing a
// slot and observing the remaining capacity. Exercise the exact ordering.
#[tokio::test]
async fn an_immediately_reused_slot_still_notifies_the_registered_writer() {
    let (send, mut receive) = channel(2);
    send.try_send(marker()).expect("first slot");
    send.try_send(marker()).expect("last slot");
    let mut poller = send.poller();
    let flag = Arc::new(Flag::default());
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
    let packet = receive.rx.recv().await.expect("release one slot");
    send.try_send(packet).expect("consume the only free slot");
    receive.on_dequeue();
    assert!(flag.0.swap(false, Ordering::AcqRel));
    assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
    assert!(flag.0.swap(false, Ordering::AcqRel));
    assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
    assert!(!flag.0.load(Ordering::Acquire));
    receive.recv().await.expect("next release");
    assert!(flag.0.load(Ordering::Acquire));
    assert!(matches!(
        poller.as_mut().poll_writable(&mut cx),
        Poll::Ready(Ok(()))
    ));
    send.try_send(marker()).expect("recovered capacity");
}

#[tokio::test]
async fn spare_capacity_skips_the_broadcast_but_close_always_signals() {
    use std::future::Future;

    let (send, mut receive) = channel(2);
    let mut notice = Box::pin(receive.changed.clone().notified_owned());
    let flag = Arc::new(Flag::default());
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(notice.as_mut().poll(&mut cx).is_pending());
    send.try_send(marker()).expect("use one of two slots");
    receive.recv().await.expect("restore two free slots");
    assert!(!flag.0.load(Ordering::Acquire));
    assert!(notice.as_mut().poll(&mut cx).is_pending());
    drop(receive);
    assert!(flag.0.load(Ordering::Acquire));
    assert!(notice.as_mut().poll(&mut cx).is_ready());
}
