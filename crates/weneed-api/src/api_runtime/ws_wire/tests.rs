// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::time::Duration;

fn masked(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x80 | opcode];
    match payload.len() {
        n @ 0..=125 => frame.push(0x80 | u8::try_from(n).expect("short length")),
        n @ 126..=65_535 => {
            frame.push(0xfe);
            frame.extend_from_slice(&u16::try_from(n).expect("extended length").to_be_bytes());
        }
        n => {
            frame.push(0xff);
            frame.extend_from_slice(&u64::try_from(n).expect("long length").to_be_bytes());
        }
    }
    let mask = [1, 2, 3, 4];
    frame.extend_from_slice(&mask);
    frame.extend(payload.iter().zip(mask.iter().cycle()).map(|(a, b)| a ^ b));
    frame
}

async fn interrupt_and_resume(opcode: u8, payload: &[u8], split: usize, saved: usize) {
    let frame = masked(opcode, payload);
    let (prefix, suffix) = frame.split_at(split);
    let (pre, partial) = prefix.split_at(saved);
    let mut buffered = pre.to_vec();
    let (mut io, mut peer) = tokio::io::duplex(frame.len() + 64);
    peer.write_all(partial)
        .await
        .expect("fragment before event");
    let completed = tokio::select! {
        biased;
        result = read_client_frame(&mut io, &mut buffered) => Some(result),
        () = std::future::ready(()) => None,
    };
    assert!(
        completed.is_none(),
        "early result at {split}: {completed:?}"
    );
    write_server_frame(&mut io, OP_TEXT, b"update")
        .await
        .expect("publish event");
    let mut event = [0; 8];
    peer.read_exact(&mut event).await.expect("event delivery");
    assert_eq!(&event, b"\x81\x06update");
    peer.write_all(suffix).await.expect("fragment after event");
    peer.write_all(&masked(OP_CLOSE, &[]))
        .await
        .expect("following control");
    peer.shutdown().await.expect("end client input");
    let result = read_client_frame(&mut io, &mut buffered).await;
    let expected = if opcode == OP_PING {
        WsClientFrame::Ping(payload.to_vec())
    } else {
        WsClientFrame::Binary(payload.to_vec())
    };
    assert_eq!(
        result.expect("resume the same frame"),
        expected,
        "split {split} saved {saved}"
    );
    assert_eq!(
        read_client_frame(&mut io, &mut buffered)
            .await
            .expect("following frame"),
        WsClientFrame::Close
    );
    assert_eq!(
        read_client_frame(&mut io, &mut buffered)
            .await
            .expect("clean boundary"),
        WsClientFrame::Eof
    );
}

#[tokio::test]
async fn event_delivery_can_interrupt_each_masked_header_and_payload_prefix() {
    tokio::time::timeout(Duration::from_secs(30), async {
        for split in 1..masked(OP_PING, b"hello").len() {
            for saved in [0, split / 2, split] {
                interrupt_and_resume(OP_PING, b"hello", split, saved).await;
            }
        }
        for len in [126, 65_535, 65_536] {
            let payload = vec![0x53; len];
            for split in (1..=14).chain([len / 2, len - 1]) {
                interrupt_and_resume(2, &payload, split, split / 2).await;
            }
        }
    })
    .await
    .expect("bounded event delivery and frame completion");
}

#[tokio::test]
async fn only_an_empty_header_at_transport_eof_is_a_clean_boundary() {
    let frame = masked(OP_PING, b"end");
    for split in 1..frame.len() {
        let mut reader = &frame[..split];
        let error = read_client_frame(&mut reader, &mut Vec::new())
            .await
            .expect_err("partial frame at EOF");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "prefix {split}");
    }
}

#[tokio::test]
async fn control_frames_stop_at_125_and_data_uses_the_shortest_length_code() {
    let mut valid = masked(OP_PING, &[0x55; 125]);
    valid.extend(masked(2, &[0x11; 126]));
    let mut reader = tokio::io::empty();
    assert_eq!(
        read_client_frame(&mut reader, &mut valid)
            .await
            .expect("largest Ping"),
        WsClientFrame::Ping(vec![0x55; 125])
    );
    assert_eq!(
        read_client_frame(&mut reader, &mut valid)
            .await
            .expect("first extended data length"),
        WsClientFrame::Binary(vec![0x11; 126])
    );
    assert_eq!(valid.as_slice(), b"");
    for opcode in [OP_PING, OP_PONG, OP_CLOSE] {
        let mut control = masked(opcode, &[0x22; 126]);
        let error = read_client_frame(&mut reader, &mut control)
            .await
            .expect_err("oversized control");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "opcode {opcode}");
    }
}

#[tokio::test]
async fn nonminimal_data_lengths_are_rejected_before_the_payload() {
    for mut header in [
        vec![0x82, 0xfe, 0, 125],
        vec![0x82, 0xff, 0, 0, 0, 0, 0, 0, 0xff, 0xff],
    ] {
        let error = read_client_frame(&mut tokio::io::empty(), &mut header)
            .await
            .expect_err("nonminimal length");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn large_frames_release_connection_storage_without_losing_following_bytes() {
    let payload = vec![0x53; MAX_WS_INBOUND_FRAME];
    let next = masked(OP_CLOSE, &[]);
    for tail in [&[][..], next.as_slice()] {
        let mut buffered = masked(2, &payload);
        buffered.extend_from_slice(tail);
        let mut reader = tokio::io::empty();
        let frame = read_client_frame(&mut reader, &mut buffered)
            .await
            .expect("large data");
        assert_eq!(frame, WsClientFrame::Binary(payload.clone()));
        drop(frame);
        assert_eq!(buffered, tail);
        assert!(
            buffered.capacity() < MAX_WS_INBOUND_FRAME,
            "completed frame retained {} bytes on the connection",
            buffered.capacity()
        );
        if !tail.is_empty() {
            assert_eq!(
                read_client_frame(&mut reader, &mut buffered)
                    .await
                    .expect("queued Close"),
                WsClientFrame::Close
            );
        }
    }
}

#[tokio::test]
async fn short_pings_reuse_the_connection_buffer() {
    let mut buffered = Vec::with_capacity(256);
    let capacity = buffered.capacity();
    let storage = buffered.as_ptr();
    for byte in 0..16 {
        let bytes = masked(OP_PING, &[byte; 125]);
        let frame = read_client_frame(&mut bytes.as_slice(), &mut buffered)
            .await
            .expect("Ping");
        assert_eq!(frame, WsClientFrame::Ping(vec![byte; 125]));
        assert_eq!(buffered.as_slice(), b"");
        assert_eq!(
            (buffered.capacity(), buffered.as_ptr()),
            (capacity, storage)
        );
    }
}
