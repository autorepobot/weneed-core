// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Raw H2 frames make the order of DATA, `END_STREAM` and RST observable.
//! A PING acknowledgment proves that the driver processed earlier frames.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinSet;

const BOUND: Duration = Duration::from_secs(20);

struct Exchange {
    client: H2StreamIo,
    peer: DuplexStream,
    driver: JoinSet<Result<(), h2::Error>>,
}

async fn frame(peer: &mut DuplexStream, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("small payload");
    let mut data = BytesMut::with_capacity(9 + payload.len());
    data.extend_from_slice(&len.to_be_bytes()[1..]);
    data.extend_from_slice(&[kind, flags]);
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(payload);
    peer.write_all(&data).await.expect("write peer frame");
}

async fn until(peer: &mut DuplexStream, kind: u8, flags: u8) -> Vec<u8> {
    loop {
        let mut header = [0; 9];
        peer.read_exact(&mut header).await.expect("read frame");
        let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let mut data = vec![0; len];
        peer.read_exact(&mut data).await.expect("read payload");
        if header[3] == kind && (header[4] & flags) == flags {
            return data;
        }
    }
}

impl Exchange {
    async fn start() -> Self {
        Self::with_status(0x88).await
    }

    async fn with_status(status: u8) -> Self {
        let (client, mut peer) = tokio::io::duplex(4096);
        let (mut sender, connection) = h2::client::handshake(client).await.expect("client");
        let mut driver = JoinSet::new();
        driver.spawn(connection);
        let mut preface = [0; 24];
        peer.read_exact(&mut preface)
            .await
            .expect("connection preface");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        // Zero stream credit gives a deterministic queued DATA case.
        frame(&mut peer, 4, 0, 0, &[0, 4, 0, 0, 0, 0]).await;
        until(&mut peer, 4, 1).await;
        let request = http::Request::builder()
            .uri("https://localhost/")
            .body(())
            .expect("request");
        let (response, send) = sender.send_request(request, false).expect("open");
        until(&mut peer, 1, 4).await;
        frame(&mut peer, 1, 4, 1, &[status]).await;
        Self {
            client: H2StreamIo::client(send, response),
            peer,
            driver,
        }
    }

    async fn reset(&mut self, end: bool, reason: h2::Reason) {
        frame(&mut self.peer, 0, u8::from(end), 1, b"hello").await;
        frame(&mut self.peer, 3, 0, 1, &u32::from(reason).to_be_bytes()).await;
        frame(&mut self.peer, 6, 0, 0, b"barrier!").await;
        assert_eq!(until(&mut self.peer, 6, 1).await, b"barrier!");
        let remote = self
            .client
            .send
            .send_state()
            .remote_reset
            .expect("remote RST");
        assert_eq!((remote.reason, remote.after_end_stream), (reason, end));
    }
}

#[tokio::test]
async fn h2mux_rejected_headers_are_never_repolled_as_clean_eof() {
    tokio::time::timeout(BOUND, async {
        let mut exchange = Exchange::with_status(0x8d).await;
        for _ in 0..2 {
            let mut buf = [0; 8];
            let error = exchange
                .client
                .read(&mut buf)
                .await
                .expect_err("rejected status");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        exchange.driver.shutdown().await;
    })
    .await
    .expect("rejected header deadline");
}

#[tokio::test]
async fn h2mux_failed_write_cannot_become_a_successful_flush() {
    tokio::time::timeout(BOUND, async {
        let mut h = Exchange::start().await;
        h.reset(true, h2::Reason::NO_ERROR).await;
        let error = h
            .client
            .write(b"too late")
            .await
            .expect_err("closed upload");
        assert_eq!(
            h.client.flush().await.expect_err("failed upload").kind(),
            error.kind()
        );
        assert_eq!(
            h.client
                .shutdown()
                .await
                .expect_err("failed shutdown")
                .kind(),
            error.kind()
        );
        let mut data = Vec::new();
        h.client
            .read_to_end(&mut data)
            .await
            .expect("independent response");
        assert_eq!(data, b"hello");
        h.driver.shutdown().await;
    })
    .await
    .expect("closed upload deadline");
}

#[tokio::test]
async fn h2mux_late_codec_drain_does_not_repair_a_failed_flush() {
    tokio::time::timeout(BOUND, async {
        let mut h = Exchange::start().await;
        // The carrier holds only 4096 bytes. Reading the header proves the
        // driver moved the full DATA frame into the codec but cannot drain it.
        let upload = Bytes::from(vec![0x61; 8192]);
        frame(&mut h.peer, 8, 0, 1, &8192_u32.to_be_bytes()).await;
        h.client
            .send
            .send_data(upload.clone(), false)
            .expect("queue upload");
        let mut header = [0; 9];
        h.peer
            .read_exact(&mut header)
            .await
            .expect("outbound DATA header");
        assert_eq!(header, [0, 32, 0, 0, 0, 0, 0, 0, 1]);
        frame(&mut h.peer, 0, 1, 1, b"ok").await;
        frame(&mut h.peer, 3, 0, 1, &0_u32.to_be_bytes()).await;
        let mut response = Vec::new();
        h.client
            .read_to_end(&mut response)
            .await
            .expect("complete response");
        assert_eq!(response, b"ok");
        let state = h.client.send.send_state();
        assert!(state.codec_pending_data_bytes > 0, "{state:?}");
        let failed = h.client.flush().await.expect_err("upload still pending");
        let mut bytes = vec![0; upload.len()];
        h.peer
            .read_exact(&mut bytes)
            .await
            .expect("late codec drain");
        assert_eq!(bytes, upload);
        frame(&mut h.peer, 6, 0, 0, b"barrier!").await;
        assert_eq!(until(&mut h.peer, 6, 1).await, b"barrier!");
        assert_eq!(h.client.send.send_state().codec_pending_data_bytes, 0);
        assert_eq!(
            h.client.flush().await.expect_err("late flush").kind(),
            failed.kind()
        );
        assert_eq!(
            h.client.shutdown().await.expect_err("late close").kind(),
            failed.kind()
        );
        h.driver.shutdown().await;
    })
    .await
    .expect("ordered codec drain");
}

#[tokio::test]
async fn h2mux_close_complete_response_survives_a_no_error_reset() {
    tokio::time::timeout(BOUND, async {
        let mut h = Exchange::start().await;
        h.reset(true, h2::Reason::NO_ERROR).await;
        let mut data = Vec::new();
        h.client
            .read_to_end(&mut data)
            .await
            .expect("complete response");
        assert_eq!(data, b"hello");
        h.client.flush().await.expect("no outstanding DATA");
        h.client.shutdown().await.expect("clean half-close");
        h.client.shutdown().await.expect("idempotent shutdown");
        assert!(h.client.write(b"late").await.is_err());
        h.driver.shutdown().await;
    })
    .await
    .expect("complete response deadline");
}

#[tokio::test]
async fn h2mux_close_shutdown_before_read_keeps_the_complete_response() {
    tokio::time::timeout(BOUND, async {
        let mut h = Exchange::start().await;
        h.reset(true, h2::Reason::NO_ERROR).await;
        h.client.shutdown().await.expect("peer finished response");
        let mut data = Vec::new();
        h.client
            .read_to_end(&mut data)
            .await
            .expect("still readable");
        assert_eq!(data, b"hello");
        h.driver.shutdown().await;
    })
    .await
    .expect("shutdown before reading must finish");
}

#[tokio::test]
async fn h2mux_close_discards_are_never_successful_flushes() {
    tokio::time::timeout(BOUND, async {
        let mut h = Exchange::start().await;
        h.client
            .send
            .send_data(Bytes::from_static(b"unsent"), false)
            .expect("hold DATA behind window");
        assert_eq!(h.client.send.send_state().queued_data_bytes, 6);
        h.reset(true, h2::Reason::NO_ERROR).await;
        let mut data = Vec::new();
        h.client
            .read_to_end(&mut data)
            .await
            .expect("keep completed response");
        assert_eq!(data, b"hello");
        let state = h.client.send.send_state();
        assert!(state.discarded_data_bytes > 0 || state.queued_data_bytes > 0);
        assert!(
            h.client.flush().await.is_err(),
            "discarded DATA was reported flushed"
        );
        assert!(h.client.shutdown().await.is_err());
        h.driver.shutdown().await;
    })
    .await
    .expect("discarded DATA deadline");
}

#[tokio::test]
async fn h2mux_close_early_or_nonzero_resets_remain_errors() {
    tokio::time::timeout(BOUND, async {
        for (end, reason) in [
            (false, h2::Reason::NO_ERROR),
            (true, h2::Reason::CANCEL),
            (true, h2::Reason::INTERNAL_ERROR),
        ] {
            let mut h = Exchange::start().await;
            h.reset(end, reason).await;
            let mut data = Vec::new();
            let err = h
                .client
                .read_to_end(&mut data)
                .await
                .expect_err("invalid reset must fail");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            let second = h
                .client
                .read(&mut [0; 1])
                .await
                .expect_err("error became EOF");
            assert_eq!(second.kind(), err.kind());
            assert!(h.client.flush().await.is_err());
            assert!(h.client.shutdown().await.is_err());
            h.driver.shutdown().await;
        }
    })
    .await
    .expect("abnormal reset deadline");
}
