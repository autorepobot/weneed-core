// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::wire::{SMUX_CMD_UPD, SMUX_DEFAULT_WINDOW, SMUX_MAX_FRAME_SIZE};
use super::*;
use tokio::io::DuplexStream;

async fn send(peer: &mut DuplexStream, cmd: u8, body: &[u8]) {
    let mut header = [SMUX_VERSION_2, cmd, 0, 0, 1, 0, 0, 0];
    header[2..4].copy_from_slice(
        &u16::try_from(body.len())
            .expect("smux body length")
            .to_le_bytes(),
    );
    peer.write_all(&header).await.expect("header");
    peer.write_all(body).await.expect("body");
}

async fn update(peer: &mut DuplexStream) -> u32 {
    let mut header = [0; SMUX_HEADER_LEN];
    peer.read_exact(&mut header).await.expect("credit frame");
    assert_eq!(header, [SMUX_VERSION_2, SMUX_CMD_UPD, 8, 0, 1, 0, 0, 0]);
    let consumed = peer.read_u32_le().await.expect("cumulative count");
    assert_eq!(
        peer.read_u32_le().await.expect("credit window"),
        SMUX_DEFAULT_WINDOW
    );
    consumed
}

#[tokio::test]
async fn smux_v2_advertises_cumulative_credit_even_under_backpressure() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (mut peer, io) = tokio::io::duplex(128 * 1024);
        peer.write_all(&[SESSION_VERSION_1, SingMuxProtocol::Smux as u8, 0])
            .await
            .expect("session");
        let mut server =
            SingMuxServerSession::accept_connection(io, false, CancellationToken::new())
                .await
                .expect("accept smux");
        let header = StreamRequest {
            flags: 0,
            destination: Destination {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 4555,
            },
        }
        .encode()
        .expect("request");
        send(&mut peer, SMUX_CMD_SYN, &[]).await;
        send(&mut peer, SMUX_CMD_PSH, &header).await;
        let mut stream = server
            .accept_stream()
            .await
            .expect("session")
            .expect("stream")
            .stream;
        let mut total = u32::try_from(header.len()).expect("request length");
        assert!((1..=total).contains(&update(&mut peer).await));
        let chunk = vec![19; SMUX_MAX_FRAME_SIZE];
        for _ in 0..3 {
            send(&mut peer, SMUX_CMD_PSH, &chunk).await;
            let mut received = vec![0; chunk.len()];
            stream
                .read_exact(&mut received)
                .await
                .expect("read smux payload");
            assert_eq!(received, chunk);
            total += u32::try_from(chunk.len()).expect("chunk");
            assert_eq!(update(&mut peer).await, total);
        }
        // UPD reports the peer's total bytes read, including the status prefix.
        let mut upd = [0_u8; 8];
        upd[4..].copy_from_slice(&2_u32.to_le_bytes());
        send(&mut peer, SMUX_CMD_UPD, &upd).await;
        send(&mut peer, SMUX_CMD_PSH, &[3]).await;
        assert_eq!(stream.read_u8().await.expect("marker after UPD"), 3);
        assert_eq!(stream.write(&[4, 5, 6]).await.expect("status plus one"), 1);
        send(&mut peer, SMUX_CMD_UPD, &upd).await;
        send(&mut peer, SMUX_CMD_PSH, &[7]).await;
        assert_eq!(
            stream.read_u8().await.expect("marker after duplicate UPD"),
            7
        );
        let write = stream.write(&[8, 9]);
        tokio::pin!(write);
        std::future::poll_fn(|cx| {
            assert!(
                write.as_mut().poll(cx).is_pending(),
                "duplicate grant must not increase credit"
            );
            Poll::Ready(())
        })
        .await;
        upd[..4].copy_from_slice(&1_u32.to_le_bytes());
        send(&mut peer, SMUX_CMD_UPD, &upd).await;
        assert_eq!(write.await.expect("one acknowledged byte"), 1);
    })
    .await
    .expect("smux v2 credit must progress");
}
