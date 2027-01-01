// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe the port allocator through the real stack handles. A second open
//! is a FIFO barrier for a reply whose future has deliberately stopped polling.
use super::*;

const FIRST: u16 = 49152;
const LIMIT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy)]
enum Removal {
    DropSocket,
    CancelQueued,
    CancelReplied,
    Saturated,
}

pub(super) fn start(backend: NativeTunStack) -> (WgVirtualStack, mpsc::Receiver<Vec<u8>>) {
    let cfg = WgStackConfig {
        stack: backend,
        addresses: vec![(IpAddr::V4(Ipv4Addr::new(10, 55, 0, 1)), 24)],
        max_udp_sessions: 1,
        ..WgStackConfig::default()
    };
    let (out, packets) = mpsc::channel(8);
    let (stack, _incoming) = WgVirtualStack::spawn(cfg, out).expect("start virtual stack");
    (stack, packets)
}

async fn queued(
    handle: &WgVirtualStackHandle,
) -> Pin<Box<impl Future<Output = io::Result<WgUdpSocket>> + '_>> {
    let before = handle.cmd_tx.capacity();
    let mut request = Box::pin(handle.open_udp());
    std::future::poll_fn(|cx| {
        assert!(request.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(
        handle.cmd_tx.capacity() + 1,
        before,
        "one open reached the input queue"
    );
    request
}

fn saturate(handle: &WgVirtualStackHandle) {
    let count = handle.cmd_tx.max_capacity();
    for _ in 0..count {
        handle
            .cmd_tx
            .try_send(StackCmd::RevokePeer { peer_id: 5 })
            .expect("one reserved command");
    }
    assert_eq!(handle.cmd_tx.capacity(), 0);
}

async fn exercise(backend: NativeTunStack, action: Removal) {
    let (stack, _packets) = start(backend);
    let handle = stack.handle.clone();
    let last = match action {
        Removal::DropSocket | Removal::Saturated => {
            let socket = handle.open_udp().await.expect("first socket");
            assert_eq!(socket.port(), FIRST);
            if matches!(action, Removal::Saturated) {
                let (reader, writer) = socket.into_split();
                let last_writer = writer.clone();
                drop((reader, writer));
                saturate(&handle);
                drop(last_writer);
            } else {
                drop(socket);
            }
            FIRST
        }
        Removal::CancelQueued => {
            let request = queued(&handle).await;
            drop(request);
            let barrier = handle.open_udp().await.expect("open after cancellation");
            let port = barrier.port();
            assert!(
                port == FIRST || port == FIRST + 1,
                "cancelled opens may be skipped"
            );
            port
        }
        Removal::CancelReplied => {
            let request = queued(&handle).await;
            let barrier = handle.open_udp().await.expect("FIFO barrier");
            assert_eq!(barrier.port(), FIRST + 1);
            drop(request);
            barrier.port()
        }
    };
    // Visit the rest of the real ephemeral range without a timing assertion.
    for expected in last + 1..=u16::MAX {
        let socket = handle.open_udp().await.expect("cycle allocation");
        assert_eq!(socket.port(), expected);
    }
    let actual = handle.open_udp().await.expect("wrap allocation").port();
    stack.stop().await;
    println!("UDP port backend={backend:?} action={action:?} wrapped={actual} expected={FIRST}");
    assert_eq!(
        actual, FIRST,
        "the first endpoint was leaked: {backend:?} {action:?}"
    );
}

macro_rules! check_reuse {
    ($name:ident,$backend:ident,$action:ident) => {
        #[tokio::test(flavor = "current_thread")]
        async fn $name() {
            tokio::time::timeout(LIMIT, exercise(NativeTunStack::$backend, Removal::$action))
                .await
                .expect("port cycle did not finish");
        }
    };
}
check_reuse!(smoltcp_regular_close, Smoltcp, DropSocket);
check_reuse!(weneed_regular_close, Weneed, DropSocket);
check_reuse!(smoltcp_abandoned_queue, Smoltcp, CancelQueued);
check_reuse!(weneed_abandoned_queue, Weneed, CancelQueued);
check_reuse!(smoltcp_abandoned_response, Smoltcp, CancelReplied);
check_reuse!(weneed_abandoned_response, Weneed, CancelReplied);
check_reuse!(smoltcp_saturated_commands, Smoltcp, Saturated);
check_reuse!(weneed_saturated_commands, Weneed, Saturated);

#[tokio::test(flavor = "current_thread")]
async fn a_delayed_open_cannot_return_a_dead_socket() {
    for backend in [NativeTunStack::Smoltcp, NativeTunStack::Weneed] {
        tokio::time::timeout(LIMIT, async {
            let (stack, _packets) = start(backend);
            let handle = stack.handle.clone();
            let pending = queued(&handle).await;
            let mut barrier = handle.open_udp().await.expect("later command completed");
            stack.stop().await;
            assert!(barrier.recv_from().await.is_none());
            let actual = pending
                .await
                .map(|socket| socket.port())
                .map_err(|error| error.kind());
            assert_eq!(
                actual,
                Err(io::ErrorKind::BrokenPipe),
                "shutdown before claiming the reply: {backend:?}"
            );
        })
        .await
        .expect("stop and join");
    }
}
