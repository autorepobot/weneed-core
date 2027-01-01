// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

async fn open_json_reply(payload: &[u8]) -> io::Result<(StatusCode, Vec<u8>)> {
    let (io, mut peer) = tokio::io::duplex(payload.len());
    peer.write_all(payload).await.expect("queue JSON reply");
    let mut connection = RealmTransportIo::Plain(RealmPlainStream::Detour {
        io,
        _guard: DetourPumpGuard {
            cancel: CancellationToken::new(),
            task: None,
        },
    });
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    // All required bytes are queued. Do not rely on the peer closing its
    // socket or on an arbitrary timeout to terminate a bodyless response.
    tokio::select! {
        biased;
        result = read_h1_json_response(&mut connection, deadline, &cancel) => result,
        () = std::future::ready(()) => Err(io::ErrorKind::WouldBlock.into()),
    }
}

#[tokio::test]
async fn informational_realm_json_rejects_a_switch_without_reading_the_new_protocol() {
    let switch = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\n\r\n";
    let hint = b"HTTP/1.1 103 Early Hints\r\n\r\n";
    for wire in [
        switch.to_vec(),
        [hint.as_slice(), switch, b"\xff\x00"].concat(),
    ] {
        let error = open_json_reply(&wire)
            .await
            .expect_err("unsolicited switch");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn informational_realm_json_does_not_wait_for_a_bodyless_reply_to_close() {
    let payload = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
    let (status, bytes) = open_json_reply(payload)
        .await
        .expect("bodyless deletion reply");
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(bytes.as_slice(), b"");
}

#[tokio::test]
async fn informational_realm_head_preserves_the_first_event() {
    let payload = b"HTTP/1.1 103 Early Hints\r\nContent-Type: text/plain\r\n\r\n\
                    HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: ready\n\n";
    let (io, mut peer) = tokio::io::duplex(payload.len());
    peer.write_all(payload).await.expect("queue Realm reply");
    peer.shutdown().await.expect("finish Realm reply");
    let mut connection = RealmTransportIo::Plain(RealmPlainStream::Detour {
        io,
        _guard: DetourPumpGuard {
            cancel: CancellationToken::new(),
            task: None,
        },
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let cancel = CancellationToken::new();
    let (status, headers, mut body) = read_h1_response_head(&mut connection, deadline, &cancel)
        .await
        .expect("read final event response");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "text/event-stream");
    connection.read_to_end(&mut body).await.expect("read event");
    assert_eq!(body, b"data: ready\n\n");
}
