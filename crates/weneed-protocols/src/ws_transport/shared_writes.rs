// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::vless_raw_io::RawIo;
use std::io::IoSlice;

const BOUND: Duration = Duration::from_secs(30);

fn client(io: ScriptIo, limit: usize, strict: bool) -> WsClientIo<ScriptIo> {
    let mut opts = options();
    opts.max_early_data = limit;
    opts.strict_native_wire_budget = strict;
    WsClientIo::new(io, opts, Instant::now() + BOUND, CancellationToken::new())
}

#[tokio::test]
async fn shared_server_accepts_one_gathered_prefix_without_crossing_a_frame() {
    let (io, state) = scripted(Vec::new());
    let server = stream(io, WsRole::Server).with_max_plaintext(Some(256));
    let (mut shared, _maintenance) = shared_with_maintenance(server);
    let tail = [0x99; 256];
    let parts = [IoSlice::new(b"abc"), IoSlice::new(&tail)];
    let count = shared.write_vectored(&parts).await.expect("buffer frame");
    assert_eq!(count, 252);
    assert!(shared.is_write_vectored());
    shared.flush().await.expect("drain frame");
    let frames = decode_frames(&state.lock().expect("server wire").output);
    assert_eq!(
        frames,
        vec![(2, [b"abc".as_slice(), &tail[..249]].concat())]
    );
}

#[tokio::test]
async fn early_offer_is_bounded_across_slices_and_never_replayed_on_rejection() {
    for (limit, strict) in [(5, true), (8, false)] {
        let denied = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        let (io, state) = scripted(vec![Input::Bytes(denied.to_vec())]);
        let (mut ws, _maintenance) = shared_with_maintenance(client(io, limit, strict));
        let empty = [IoSlice::new(b""), IoSlice::new(b"")];
        assert_eq!(ws.write_vectored(&empty).await.expect("empty"), 0);
        ws.flush().await.expect("no Upgrade");
        assert_eq!(state.lock().expect("wire").writes, 0);
        let parts = [
            IoSlice::new(b"ab"),
            IoSlice::new(b""),
            IoSlice::new(b"cdefgh"),
        ];
        assert_eq!(ws.write_vectored(&parts).await.expect("early data"), limit);
        assert!(ws.is_write_vectored());
        ws.flush().await.expect_err("rejected Upgrade");
        let request = state.lock().expect("wire").output.clone();
        let encoded = if strict { "YWJjZGU" } else { "YWJjZGVmZ2g" };
        let marker = format!("Sec-WebSocket-Protocol: {encoded}\r\n");
        assert_eq!(
            String::from_utf8_lossy(&request).matches(&marker).count(),
            1
        );
        ws.write_vectored(&parts)
            .await
            .expect_err("cannot retry rejected data");
        assert_eq!(state.lock().expect("same wire").output, request);
    }
}

#[tokio::test]
async fn cancelling_an_oversized_compatibility_offer_does_not_embed_the_first_slice() {
    let (io, state) = scripted(vec![Input::Barrier]);
    let (mut ws, _maintenance) = shared_with_maintenance(client(io, 3, false));
    let parts = [IoSlice::new(b"ab"), IoSlice::new(b"cdef")];
    assert_pending(std::pin::pin!(ws.write_vectored(&parts))).await;
    let request = state.lock().expect("wire").output.clone();
    let text = String::from_utf8_lossy(&request);
    assert!(text.contains("Sec-WebSocket-Key:"));
    assert!(!text.contains("Sec-WebSocket-Protocol:"));
}

#[tokio::test]
async fn raw_client_and_shared_server_exchange_vectors_after_upgrade_and_cancel() {
    tokio::time::timeout(BOUND, async {
        let (a, b) = duplex(65_536);
        let deadline = Instant::now() + BOUND;
        let lazy = WsClientIo::new(
            RawIo::TestStream(a),
            options(),
            deadline,
            CancellationToken::new(),
        )
        .with_max_plaintext(Some(256));
        let (owner, _client_maintenance) = shared_with_maintenance(lazy);
        let mut client = RawIo::Ws(Box::new(owner));
        let stale = [IoSlice::new(b"not"), IoSlice::new(b" accepted")];
        assert_pending(std::pin::pin!(client.write_vectored(&stale))).await;
        let tail = [0x39; 256];
        let app = async {
            let parts = [IoSlice::new(b"abc"), IoSlice::new(&tail)];
            assert_eq!(
                client.write_vectored(&parts).await.expect("new message"),
                248
            );
            assert!(client.is_write_vectored());
            client.flush().await.expect("flush");
            let mut reply = [0; 4];
            client.read_exact(&mut reply).await.expect("echo");
            assert_eq!(&reply, b"done");
        };
        let server = async {
            let upgraded = server_upgrade(b, options(), deadline, CancellationToken::new())
                .await
                .expect("upgrade");
            let (mut sender, _maintenance) = shared_with_maintenance(upgraded);
            let mut payload = [0; 248];
            sender.read_exact(&mut payload).await.expect("prefix");
            assert_eq!(&payload[..3], b"abc");
            assert_eq!(&payload[3..], &tail[..245]);
            let ack = [IoSlice::new(b"d"), IoSlice::new(b"one")];
            assert_eq!(sender.write_vectored(&ack).await.expect("response"), 4);
            sender.flush().await.expect("reply");
        };
        tokio::join!(app, server);
    })
    .await
    .expect("bounded duplex exchange");
}

#[tokio::test]
async fn first_write_budget_does_not_restart_after_the_early_prefix() {
    tokio::time::timeout(BOUND, async {
        let (a, b) = duplex(65_536);
        let deadline = Instant::now() + BOUND;
        let mut opts = options();
        opts.max_early_data = 5;
        opts.strict_native_wire_budget = true;
        let lazy = WsClientIo::new(a, opts, deadline, CancellationToken::new());
        let (mut ws, _maintenance) = shared_with_maintenance(lazy);
        let app = async {
            let mut payload = [
                IoSlice::new(b"ab"),
                IoSlice::new(b"cdef"),
                IoSlice::new(b"gh"),
            ];
            let mut pending = payload.as_mut_slice();
            let n = ws.write_vectored(pending).await.expect("early");
            assert_eq!(n, 5);
            IoSlice::advance_slices(&mut pending, n);
            assert_eq!(ws.write_vectored(pending).await.expect("remainder"), 3);
            ws.flush().await.expect("flush");
        };
        let peer = async {
            let mut config = options();
            config.max_early_data = 5;
            let mut reader = server_upgrade(b, config, deadline, CancellationToken::new())
                .await
                .expect("server");
            let mut payload = [0; 8];
            reader
                .read_exact(&mut payload)
                .await
                .expect("whole message");
            assert_eq!(&payload, b"abcdefgh");
        };
        tokio::join!(app, peer);
    })
    .await
    .expect("first data and continuation");
}
