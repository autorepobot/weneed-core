// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::wire::{
    SMUX_CMD_FIN, WRITER_QUEUE_CAPACITY, YAMUX_FLAG_FIN, YAMUX_FLAG_RST, YAMUX_MAX_FRAME_SIZE,
    YAMUX_TYPE_PING,
};
use super::*;
use tokio::io::DuplexStream;

const BOUND: Duration = Duration::from_secs(20);

fn request() -> StreamRequest {
    StreamRequest {
        flags: 0,
        destination: Destination {
            address: Address::Domain("flow-control.test".to_owned()),
            port: 443,
        },
    }
}

async fn client(
    protocol: SingMuxProtocol,
    capacity: usize,
) -> (SingMuxClientSession, DuplexStream) {
    let (io, mut peer) = tokio::io::duplex(capacity);
    let client = SingMuxClientSession::connect(io, protocol, false, CancellationToken::new())
        .await
        .expect("start mux client");
    let mut session = [0; 3];
    peer.read_exact(&mut session).await.expect("session header");
    assert_eq!(session, [SESSION_VERSION_1, protocol as u8, 0]);
    (client, peer)
}

async fn yamux_send(peer: &mut DuplexStream, ty: u8, flags: u16, id: u32, len: u32) {
    let mut header = [0_u8; YAMUX_HEADER_LEN];
    header[0] = YAMUX_VERSION;
    header[1] = ty;
    header[2..4].copy_from_slice(&flags.to_be_bytes());
    header[4..8].copy_from_slice(&id.to_be_bytes());
    header[8..].copy_from_slice(&len.to_be_bytes());
    peer.write_all(&header).await.expect("send yamux header");
}

async fn yamux_recv(peer: &mut DuplexStream) -> (u8, u16, u32, u32) {
    assert_eq!(peer.read_u8().await.expect("version"), YAMUX_VERSION);
    let ty = peer.read_u8().await.expect("frame type");
    let flags = peer.read_u16().await.expect("flags");
    let id = peer.read_u32().await.expect("stream ID");
    let len = peer.read_u32().await.expect("frame length");
    if ty == YAMUX_TYPE_DATA {
        assert!(len as usize <= YAMUX_MAX_FRAME_SIZE);
        let mut bytes = vec![0; len as usize];
        peer.read_exact(&mut bytes).await.expect("complete payload");
    }
    (ty, flags, id, len)
}

async fn yamux_barrier(peer: &mut DuplexStream) {
    yamux_send(peer, YAMUX_TYPE_PING, YAMUX_FLAG_SYN, 0, 101).await;
    assert_eq!(
        yamux_recv(peer).await,
        (YAMUX_TYPE_PING, YAMUX_FLAG_ACK, 0, 101)
    );
}

async fn poll_once<F: Future>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
}

#[tokio::test]
async fn yamux_remote_half_close_preserves_credit_for_the_response() {
    tokio::time::timeout(BOUND, async {
        let (client, mut peer) = client(SingMuxProtocol::Yamux, 1024 * 1024).await;
        let mut sub = client.open_stream(&request()).await.expect("open");
        let header_len = request().encode().expect("request").len();
        let fill = YAMUX_INITIAL_WINDOW as usize - header_len;
        sub.write_all(&vec![1; fill]).await.expect("fill window");
        sub.flush().await.expect("flush window");
        assert_eq!(
            yamux_recv(&mut peer).await,
            (YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_SYN, 1, 0)
        );
        let mut sent = 0;
        while sent < YAMUX_INITIAL_WINDOW {
            let (ty, _, id, len) = yamux_recv(&mut peer).await;
            assert_eq!((ty, id), (YAMUX_TYPE_DATA, 1));
            sent += len;
        }
        assert_eq!(sent, YAMUX_INITIAL_WINDOW);
        yamux_send(&mut peer, YAMUX_TYPE_DATA, YAMUX_FLAG_FIN, 1, 1).await;
        peer.write_all(&[STREAM_STATUS_SUCCESS])
            .await
            .expect("status");
        let mut byte = [0; 1];
        assert_eq!(sub.read(&mut byte).await.expect("peer half-close"), 0);
        let write = sub.write(&[2, 3]);
        tokio::pin!(write);
        assert!(poll_once(write.as_mut()).await.is_pending());
        yamux_send(&mut peer, YAMUX_TYPE_WINDOW_UPDATE, 0, 1, 1).await;
        yamux_barrier(&mut peer).await;
        assert!(
            matches!(poll_once(write.as_mut()).await, Poll::Ready(Ok(1))),
            "peer FIN must not discard a later window update for our open write half"
        );
        assert_eq!(yamux_recv(&mut peer).await, (YAMUX_TYPE_DATA, 0, 1, 1));
        client.shutdown().await;
    })
    .await
    .expect("half-close must make progress");
}

#[tokio::test]
async fn yamux_reset_is_an_error_on_both_halves() {
    tokio::time::timeout(BOUND, async {
        let (client, mut peer) = client(SingMuxProtocol::Yamux, 4096).await;
        let mut sub = client.open_stream(&request()).await.expect("open");
        sub.flush().await.expect("request");
        yamux_recv(&mut peer).await;
        yamux_recv(&mut peer).await;
        yamux_send(&mut peer, YAMUX_TYPE_DATA, 0, 1, 2).await;
        peer.write_all(&[STREAM_STATUS_SUCCESS, 87])
            .await
            .expect("response");
        assert_eq!(sub.read_u8().await.expect("first byte"), 87);
        yamux_send(&mut peer, YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_RST, 1, 0).await;
        yamux_barrier(&mut peer).await;
        let mut byte = [0; 1];
        assert_eq!(
            sub.read(&mut byte)
                .await
                .expect_err("RST is not EOF")
                .kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            sub.write(&[1])
                .await
                .expect_err("RST forbids writes")
                .kind(),
            io::ErrorKind::ConnectionReset
        );
        client.shutdown().await;
    })
    .await
    .expect("reset must terminate both halves");
}

#[tokio::test]
async fn smux_full_queue_cannot_acknowledge_a_lost_fin() {
    tokio::time::timeout(BOUND, async {
        let (client, mut peer) = client(SingMuxProtocol::Smux, 16).await;
        let mut sub = client.open_stream(&request()).await.expect("open");
        let mut queued = 0;
        loop {
            let write = sub.write(&[1]);
            tokio::pin!(write);
            match poll_once(write.as_mut()).await {
                Poll::Pending => break,
                Poll::Ready(Ok(1)) => queued += 1,
                Poll::Ready(other) => panic!("unexpected one-byte write: {other:?}"),
            }
            assert!(queued <= WRITER_QUEUE_CAPACITY + 4);
        }
        assert!(queued > 0);
        let shutdown = sub.shutdown();
        tokio::pin!(shutdown);
        assert!(
            poll_once(shutdown.as_mut()).await.is_pending(),
            "a full writer cannot have flushed FIN"
        );
        let receive = async {
            let mut got = Vec::new();
            loop {
                assert_eq!(peer.read_u8().await.expect("version"), SMUX_VERSION_1);
                let cmd = peer.read_u8().await.expect("command");
                let len = peer.read_u16_le().await.expect("length") as usize;
                assert_eq!(peer.read_u32_le().await.expect("sid"), 1);
                if cmd == SMUX_CMD_FIN {
                    assert_eq!(len, 0);
                    break;
                }
                let mut piece = vec![0; len];
                peer.read_exact(&mut piece).await.expect("frame");
                got.extend(piece);
            }
            let mut expected = request().encode().expect("request");
            expected.extend(vec![1; queued]);
            assert_eq!(got, expected, "FIN must follow all accepted data");
        };
        let (result, ()) = tokio::join!(shutdown, receive);
        result.expect("flush FIN once");
        client.shutdown().await;
    })
    .await
    .expect("smux queue must drain");
}

#[tokio::test]
async fn cancelled_open_does_not_leak_a_stream() {
    tokio::time::timeout(BOUND, async {
        for protocol in [SingMuxProtocol::Smux, SingMuxProtocol::Yamux] {
            let (client, _peer) = client(protocol, 16).await;
            let mut held = Vec::new();
            let destination = request();
            loop {
                let open = client.open_stream(&destination);
                tokio::pin!(open);
                match poll_once(open.as_mut()).await {
                    Poll::Pending => break,
                    Poll::Ready(result) => held.push(result.expect("open while capacity remains")),
                }
                assert!(held.len() <= WRITER_QUEUE_CAPACITY + 4);
            }
            assert_eq!(
                client.active_streams(),
                held.len(),
                "cancelled {protocol:?} opener"
            );
            client.shutdown().await;
        }
    })
    .await
    .expect("cancelled opens must not hang shutdown");
}

#[tokio::test]
async fn yamux_reset_clears_only_unsent_frames_of_that_stream() {
    tokio::time::timeout(BOUND, async {
        let (client, mut peer) = client(SingMuxProtocol::Yamux, 128).await;
        let mut old = client.open_stream(&request()).await.expect("first stream");
        let mut live = client.open_stream(&request()).await.expect("sibling");
        old.flush().await.expect("first header");
        live.flush().await.expect("second header");
        for _ in 0..4 {
            yamux_recv(&mut peer).await;
        }
        // A 4 KiB frame cannot pass the 128-byte carrier. Ensure its header
        // was consumed before resetting the old stream.
        old.write_all(&[42; 4096]).await.expect("first frame");
        assert_eq!(
            peer.read_u8().await.expect("partial version"),
            YAMUX_VERSION
        );
        old.write_all(&[17; 31]).await.expect("queued old frame");
        live.write_all(&[23; 57]).await.expect("sibling frame");
        yamux_send(&mut peer, YAMUX_TYPE_DATA, YAMUX_FLAG_RST, 1, 0).await;
        assert_eq!(
            old.read_u8().await.expect_err("reset wakeup").kind(),
            io::ErrorKind::ConnectionReset
        );
        let mut rest = vec![0; YAMUX_HEADER_LEN - 1 + 4096];
        peer.read_exact(&mut rest)
            .await
            .expect("finish current frame");
        assert!(rest[YAMUX_HEADER_LEN - 1..].iter().all(|&b| b == 42));
        assert_eq!(yamux_recv(&mut peer).await, (YAMUX_TYPE_DATA, 0, 3, 57));
        live.shutdown().await.expect("complete sibling");
        assert_eq!(
            yamux_recv(&mut peer).await,
            (YAMUX_TYPE_DATA, YAMUX_FLAG_FIN, 3, 0)
        );
        client.shutdown().await;
    })
    .await
    .expect("one reset must not block the carrier");
}

#[tokio::test]
async fn yamux_large_inbound_fin_survives_carrier_eof() {
    tokio::time::timeout(BOUND, async {
        let (client, mut peer) = client(SingMuxProtocol::Yamux, 512 * 1024).await;
        let mut sub = client.open_stream(&request()).await.expect("open");
        sub.flush().await.expect("request");
        yamux_recv(&mut peer).await;
        yamux_recv(&mut peer).await;
        let mut response = vec![45; YAMUX_INITIAL_WINDOW as usize];
        response[0] = STREAM_STATUS_SUCCESS;
        yamux_send(
            &mut peer,
            YAMUX_TYPE_DATA,
            YAMUX_FLAG_FIN,
            1,
            YAMUX_INITIAL_WINDOW,
        )
        .await;
        peer.write_all(&response).await.expect("large response");
        drop(peer);
        while !client.is_closed() {
            tokio::task::yield_now().await;
        }
        let mut output = Vec::new();
        sub.read_to_end(&mut output)
            .await
            .expect("response complete before EOF");
        assert_eq!(output, response[1..]);
        client.shutdown().await;
    })
    .await
    .expect("large inbound response and terminal state");
}

#[tokio::test]
async fn yamux_zero_window_writers_wake_on_grant_reset_and_session_shutdown() {
    tokio::time::timeout(BOUND, async {
        let (client, mut peer) = client(SingMuxProtocol::Yamux, 1024 * 1024).await;
        let fill = YAMUX_INITIAL_WINDOW as usize - request().encode().expect("request").len();
        for id in [1, 3, 5] {
            let mut sub = client.open_stream(&request()).await.expect("open");
            sub.write_all(&vec![17; fill]).await.expect("fill credit");
            sub.flush().await.expect("flush data");
            let (parked, waiting) = tokio::sync::oneshot::channel();
            let writer = tokio::spawn(async move {
                let write = sub.write(&[9]);
                tokio::pin!(write);
                assert!(poll_once(write.as_mut()).await.is_pending());
                parked.send(()).expect("writer parked");
                write.await
            });
            waiting.await.expect("window exhausted");
            match id {
                1 => yamux_send(&mut peer, YAMUX_TYPE_WINDOW_UPDATE, 0, id, 1).await,
                3 => yamux_send(&mut peer, YAMUX_TYPE_DATA, YAMUX_FLAG_RST, id, 0).await,
                _ => client.shutdown().await,
            }
            let result = writer.await.expect("writer task");
            match id {
                1 => assert_eq!(result.expect("granted byte"), 1),
                3 => assert_eq!(
                    result.expect_err("reset").kind(),
                    io::ErrorKind::ConnectionReset
                ),
                _ => assert_eq!(
                    result.expect_err("shutdown").kind(),
                    io::ErrorKind::ConnectionAborted
                ),
            }
        }
    })
    .await
    .expect("a parked writer must be woken without an unrelated frame");
}

#[tokio::test]
async fn paired_yamux_half_close_allows_a_multi_window_response() {
    tokio::time::timeout(BOUND, async {
        let (left, right) = tokio::io::duplex(4096);
        let (client, server) = tokio::join!(
            SingMuxClientSession::connect(
                left,
                SingMuxProtocol::Yamux,
                false,
                CancellationToken::new()
            ),
            SingMuxServerSession::accept_connection(right, false, CancellationToken::new()),
        );
        let client = client.expect("connect");
        let mut server = server.expect("accept");
        let mut sub = client.open_stream(&request()).await.expect("open");
        let response = vec![37; YAMUX_INITIAL_WINDOW as usize * 3 + 11];
        let serve = async {
            let mut inbound = server
                .accept_stream()
                .await
                .expect("accept")
                .expect("substream");
            let mut input = Vec::new();
            inbound
                .stream
                .read_to_end(&mut input)
                .await
                .expect("request FIN");
            assert_eq!(input, b"hello");
            inbound
                .stream
                .write_all(&response)
                .await
                .expect("cross multiple windows");
            inbound.stream.shutdown().await.expect("finish response");
        };
        let receive = async {
            sub.write_all(b"hello").await.expect("request");
            sub.shutdown().await.expect("finish upload");
            let mut output = Vec::new();
            sub.read_to_end(&mut output)
                .await
                .expect("receive after FIN");
            assert_eq!(output, response);
        };
        tokio::join!(serve, receive);
        client.shutdown().await;
    })
    .await
    .expect("a half-closed peer may still return credit");
}
