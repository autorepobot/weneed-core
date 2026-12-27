// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn custom_frame(first: u8, payload: &[u8], key: Option<[u8; 4]>) -> Vec<u8> {
    let masked = if key.is_some() { 0x80 } else { 0 };
    let mut wire = vec![first, masked | 0x7e];
    wire.extend_from_slice(
        &u16::try_from(payload.len())
            .expect("payload fits")
            .to_be_bytes(),
    );
    if let Some(key) = key {
        wire.extend(key);
        wire.extend(
            payload
                .iter()
                .enumerate()
                .map(|(i, &value)| value ^ key[i % 4]),
        );
    } else {
        wire.extend_from_slice(payload);
    }
    wire
}

#[tokio::test]
async fn binary_fragments_reset_the_mask_after_interleaved_controls() {
    for (role, peer, key) in [
        (WsRole::Server, WsRole::Client, Some([3, 4, 17, 255])),
        (WsRole::Server, WsRole::Client, Some([0; 4])),
        (WsRole::Client, WsRole::Server, None),
    ] {
        let first = vec![0x88; 1023];
        let second: Vec<_> = (0..16_384_u32).map(|i| i.to_be_bytes()[3]).collect();
        let mut wire = custom_frame(0x02, &first, key);
        wire.extend(frame(peer, 9, b"here"));
        wire.extend(custom_frame(0x80, &second, key.map(|_| [11, 27, 200, 0])));
        wire.extend(frame(peer, 2, b"new"));
        let mut want = first;
        want.extend_from_slice(&second);
        want.extend_from_slice(b"new");
        let input = wire.chunks(389).map(|p| Input::Bytes(p.to_vec())).collect();
        let (io, state) = scripted(input);
        let mut ws = stream(io, role);
        let mut got = Vec::new();
        let mut bytes = [0x6b; 293];
        while got.len() < want.len() {
            let mut dest = ReadBuf::new(&mut bytes);
            dest.put_slice(b"prefix");
            poll_fn(|cx| Pin::new(&mut ws).poll_read(cx, &mut dest))
                .await
                .expect("read fragmented message");
            assert!(dest.filled().starts_with(b"prefix"));
            assert!(dest.filled().len() > 6);
            got.extend_from_slice(&dest.filled()[6..]);
        }
        assert_eq!(got, want);
        ws.flush().await.expect("send pong");
        assert_eq!(
            decode_frames(&state.lock().expect("wire").output),
            vec![(10, b"here".to_vec())]
        );
    }
}

#[tokio::test]
async fn queued_bytes_cross_both_deque_slices_before_more_wire_reads() {
    let input = vec![Input::Bytes(frame(WsRole::Server, 2, b"later"))];
    let (io, state) = scripted(input);
    let mut ws = stream(io, WsRole::Client);
    let mut queued = VecDeque::with_capacity(32);
    let capacity = queued.capacity();
    // Keep two prefix bytes and append the rest through the wrap point.
    queued.resize(capacity - 1, b'x');
    drop(queued.drain(..capacity - 3));
    queued.extend(b"abcdefgh");
    assert_ne!(queued.as_slices().1, b"", "fixture must span the wrap point");
    ws.application = queued;
    let mut head = [0; 5];
    ws.read_exact(&mut head).await.expect("wrap");
    assert_eq!(&head, b"xxabc");
    ws.read_exact(&mut head).await.expect("queued tail");
    assert_eq!(&head, b"defgh");
    assert_eq!(state.lock().expect("fixture").reads, 0);
    ws.read_exact(&mut head).await.expect("new binary message");
    assert_eq!(&head, b"later");
}

#[tokio::test]
async fn invalid_masked_text_keeps_the_valid_prefix_and_then_fails() {
    let payload = [b'x', b'y', b'z', 0xff, b'u'];
    let (io, _) = scripted(vec![Input::Bytes(frame(WsRole::Client, 1, &payload))]);
    let mut ws = stream(io, WsRole::Server);
    let mut buf = [0; 16];
    let n = ws.read(&mut buf).await.expect("valid prefix");
    assert_eq!(&buf[..n], b"xyz");
    for _ in 0..2 {
        assert_eq!(
            ws.read(&mut buf).await.expect_err("invalid UTF-8").kind(),
            io::ErrorKind::InvalidData
        );
    }
}
