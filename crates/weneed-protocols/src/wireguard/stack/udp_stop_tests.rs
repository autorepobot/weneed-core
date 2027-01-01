// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold the stack receiver still while the public handle observes shutdown.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
struct Signal(AtomicBool);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

fn register<F: Future>(mut task: Pin<&mut F>) -> Arc<Signal> {
    let signal = Arc::<Signal>::default();
    let waker = Waker::from(Arc::clone(&signal));
    assert!(
        task.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(!signal.0.load(Ordering::Acquire));
    signal
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn expect_stopped<T>(result: Poll<io::Result<T>>, operation: &str) {
    match result {
        Poll::Ready(Err(error)) => {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{operation}");
        }
        Poll::Ready(Ok(_)) => panic!("accepted {operation} after stop"),
        Poll::Pending => panic!("{operation} still waits for the command consumer after stop"),
    }
}

fn fill(handle: &WgVirtualStackHandle) {
    for _ in 0..handle.cmd_tx.max_capacity() {
        handle
            .cmd_tx
            .try_send(StackCmd::RevokePeer { peer_id: 41 })
            .expect("fill the mailbox");
    }
}

async fn check_waiters(backend: NativeTunStack, send: bool) {
    let (stack, _packets) = super::udp_ownership_tests::start(backend);
    let handle = stack.handle.clone();
    let socket = handle.open_udp().await.expect("active socket");
    fill(&handle);
    let mut opening = Box::pin(handle.open_udp());
    let mut writing = Box::pin(socket.send_to(vec![1], ([10, 55, 0, 2], 53).into()));
    let open_signal = register(opening.as_mut());
    let send_signal = register(writing.as_mut());
    stack.stop_tx.send_replace(true);
    assert!(
        open_signal.0.load(Ordering::Acquire),
        "blocked open was not woken"
    );
    assert!(
        send_signal.0.load(Ordering::Acquire),
        "blocked send was not woken"
    );
    let opened = poll_once(opening.as_mut());
    let written = poll_once(writing.as_mut());
    drop((opening, writing));
    stack.stop().await;
    if send {
        expect_stopped(written, "backpressured send");
    } else {
        expect_stopped(opened, "backpressured open");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn stop_wakes_an_open_after_enqueue_even_if_its_answer_is_missing() {
    for backend in [NativeTunStack::Smoltcp, NativeTunStack::Weneed] {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (stack, _packets) = super::udp_ownership_tests::start(backend);
            let handle = stack.handle.clone();
            let mut opening = Box::pin(handle.open_udp());
            let signal = register(opening.as_mut());
            assert_eq!(handle.cmd_tx.capacity() + 1, handle.cmd_tx.max_capacity());
            stack.stop_tx.send_replace(true);
            assert!(signal.0.load(Ordering::Acquire));
            expect_stopped(poll_once(opening.as_mut()), "dispatched open");
            stack.stop().await;
        })
        .await
        .expect("opening reply stop");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn stop_wakes_an_open_waiting_for_command_capacity() {
    for backend in [NativeTunStack::Smoltcp, NativeTunStack::Weneed] {
        tokio::time::timeout(Duration::from_secs(30), check_waiters(backend, false))
            .await
            .expect("open stop");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn stop_wakes_a_send_waiting_for_command_capacity() {
    for backend in [NativeTunStack::Smoltcp, NativeTunStack::Weneed] {
        tokio::time::timeout(Duration::from_secs(30), check_waiters(backend, true))
            .await
            .expect("send stop");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn no_new_datagram_is_admitted_after_stop_is_published() {
    for backend in [NativeTunStack::Smoltcp, NativeTunStack::Weneed] {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (stack, _packets) = super::udp_ownership_tests::start(backend);
            let handle = stack.handle.clone();
            let socket = handle.open_udp().await.expect("active socket");
            let before = handle.cmd_tx.capacity();
            stack.stop_tx.send_replace(true);
            let result = poll_once(std::pin::pin!(
                socket.send_to(vec![1], ([10, 55, 0, 2], 53).into())
            ));
            let after = handle.cmd_tx.capacity();
            stack.stop().await;
            expect_stopped(result, "late send");
            assert_eq!(before, after, "stop did not consume a slot");
        })
        .await
        .expect("post-stop send");
    }
}
