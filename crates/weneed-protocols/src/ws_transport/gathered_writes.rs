// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::io::IoSlice;

#[tokio::test]
async fn gather_is_one_bounded_message_and_keeps_the_next_offer_separate() {
    for (role, header) in [(WsRole::Server, 4), (WsRole::Client, 8)] {
        let (io, state) = scripted(Vec::new());
        let mut ws = stream(io, role).with_max_plaintext(Some(512));
        let suffix = vec![0xbc; 600];
        let parts = [
            IoSlice::new(b""),
            IoSlice::new(b"x"),
            IoSlice::new(b"yza"),
            IoSlice::new(&suffix),
        ];
        let n = ws.write_vectored(&parts).await.expect("gathered write");
        assert_eq!(n, 512 - header);
        assert!(ws.is_write_vectored());
        ws.write_all(b"next").await.expect("next message");
        ws.flush().await.expect("flush");
        let expected = [b"xyza".as_slice(), &suffix[..n - 4]].concat();
        let state = state.lock().expect("recording");
        assert_eq!(
            decode_frames(&state.output),
            vec![(2, expected), (2, b"next".to_vec())]
        );
        assert_eq!(state.output[1] & 128 != 0, role == WsRole::Client);
    }
}

#[tokio::test]
async fn cancelled_gather_does_not_reuse_pending_bytes_or_cross_a_control_boundary() {
    let (io, state) = scripted(Vec::new());
    allow_writes(&state, Some(1));
    let mut ws = stream(io, WsRole::Client);
    let first = [IoSlice::new(b"left"), IoSlice::new(b"-right")];
    assert_eq!(ws.write_vectored(&first).await.expect("first message"), 10);
    let old = [IoSlice::new(b"cancel"), IoSlice::new(b"led")];
    assert_pending(std::pin::pin!(ws.write_vectored(&old))).await;
    ws.queue_control(Control::pong(b"control".to_vec()))
        .expect("pong");
    let empty = [IoSlice::new(&[]), IoSlice::new(&[])];
    assert_eq!(ws.write_vectored(&empty).await.expect("empty"), 0);
    allow_writes(&state, None);
    let next = [IoSlice::new(b"n"), IoSlice::new(b"ew")];
    assert_eq!(ws.write_vectored(&next).await.expect("retry"), 3);
    ws.flush().await.expect("flush");
    let wire = &state.lock().expect("wire").output;
    assert_eq!(
        decode_frames(wire),
        vec![
            (2, b"left-right".to_vec()),
            (10, b"control".to_vec()),
            (2, b"new".to_vec())
        ]
    );
}

#[tokio::test]
async fn gathered_data_keeps_the_original_budget_and_precedes_local_close() {
    let (io, state) = scripted(Vec::new());
    let mut ws = stream(io, WsRole::Server);
    let parts = [IoSlice::new(b"room"), IoSlice::new(b"-for-two")];
    assert_eq!(ws.write_vectored(&parts).await.expect("data"), 12);
    ws.start_close(1000_u16.to_be_bytes().to_vec())
        .expect("close");
    let error = ws.write_vectored(&parts).await.expect_err("closed");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    ws.flush().await.expect("drain both frames");
    assert_eq!(
        decode_frames(&state.lock().expect("wire").output),
        vec![
            (2, b"room-for-two".to_vec()),
            (8, 1000_u16.to_be_bytes().to_vec())
        ]
    );
}

#[tokio::test]
async fn mask_and_short_length_boundaries_survive_many_non_aligned_buffers() {
    for role in [WsRole::Client, WsRole::Server] {
        let (io, state) = scripted(Vec::new());
        let mut ws = stream(io, role);
        for length in [1, 2, 3, 4, 5, 7, 15, 16, 125, 126, 127, 255, 256, 16_384] {
            let data: Vec<_> = (0..length).map(|i: u32| i.to_be_bytes()[3]).collect();
            let fragments: Vec<_> = data.chunks(7).map(IoSlice::new).collect();
            assert_eq!(
                ws.write_vectored(&fragments).await.expect("payload"),
                data.len()
            );
            ws.flush().await.expect("flush");
            let bytes = std::mem::take(&mut state.lock().expect("wire").output);
            let short = bytes[1] & 0x7f;
            assert_eq!(short == 126, length >= 126);
            assert_eq!(bytes[1] & 128 != 0, role == WsRole::Client);
            assert_eq!(decode_frames(&bytes), vec![(2, data)]);
        }
    }
}
