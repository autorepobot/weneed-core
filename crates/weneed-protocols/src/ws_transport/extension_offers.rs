// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

async fn accept(
    fields: &str,
    first_frame: &[u8],
    config: WsOptions,
) -> (io::Result<WsStream<ScriptIo>>, Vec<u8>) {
    let mut request = format!(
        "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{fields}\r\n"
    )
    .into_bytes();
    request.extend_from_slice(first_frame);
    let (io, state) = scripted(vec![Input::Bytes(request)]);
    let result = server_upgrade(
        io,
        config,
        Instant::now() + Duration::from_secs(30),
        CancellationToken::new(),
    )
    .await;
    let response = state.lock().expect("response capture").output.clone();
    (result, response)
}

#[tokio::test]
async fn valid_extension_offers_are_declined_without_touching_early_or_preread_data() {
    let payload = frame(WsRole::Client, 2, b"post");
    for fields in [
        "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n",
        "SEC-WebSocket-Extensions: first; flag; type = \"a\\bc\", second; size=9\r\n",
        "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover\r\nsec-websocket-extensions: third\t; arg = foo\r\n",
        "Sec-WebSocket-Extensions: , example, , other,\r\n",
    ] {
        for strict in [false, true] {
            let mut opts = options();
            opts.strict_native_wire_budget = strict;
            opts.max_early_data = 16;
            let request = format!("{fields}Sec-WebSocket-Protocol: ZWFybHk\r\n");
            let (result, response) = accept(&request, &payload, opts).await;
            let mut stream = result.expect("legal offers must not prevent the upgrade");
            let response = std::str::from_utf8(&response).expect("header encoding");
            assert!(response.starts_with("HTTP/1.1 101 "));
            assert!(
                !response
                    .to_ascii_lowercase()
                    .contains("sec-websocket-extensions")
            );
            assert!(response.contains("Sec-WebSocket-Protocol: ZWFybHk\r\n"));
            let mut bytes = [0u8; 9];
            stream.read_exact(&mut bytes).await.expect("plain WS bytes");
            assert_eq!(&bytes, b"earlypost");
        }
    }
}

#[tokio::test]
async fn malformed_extension_fields_fail_before_switching_protocols() {
    for value in [
        "",
        " , , ",
        ";x",
        "deflate ;",
        "deflate;=1",
        "deflate;p=",
        "deflate ; p = \"\"",
        "deflate;p=\"bad space\"",
        "deflate;p=\"ab\\,cd\"",
        "deflate;p=\"unclosed",
        "deflate;p=\"x\\",
        "deflate;p=\"foo\"z",
        "x y",
        "x; p==v",
        "x, y=z",
        "foo; name = a/b",
        "ok\r\nSEC-WEBSOCKET-EXTENSIONS: bad;",
    ] {
        let fields = format!("Sec-WebSocket-Extensions: {value}\r\n");
        let (result, response) = accept(&fields, &[], options()).await;
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData),
            "{value:?}"
        );
        assert_eq!(response, [] as [u8; 0]);
    }
}

#[tokio::test]
async fn declining_a_compression_offer_never_enables_rsv1() {
    let mut wire = frame(WsRole::Client, 2, b"payload");
    wire[0] |= 0x40;
    let (result, _) = accept(
        "Sec-WebSocket-Extensions: permessage-deflate\r\n",
        &wire,
        options(),
    )
    .await;
    let mut stream = result.expect("ordinary upgrade");
    let mut output = [0; 7];
    let err = stream
        .read(&mut output)
        .await
        .expect_err("RSV1 is still reserved");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(output, [0; 7]);
}

#[tokio::test]
async fn client_rejects_unsolicited_extension_response() {
    let (io, state) = scripted(vec![Input::Barrier]);
    let future = client_upgrade(
        io,
        options(),
        Instant::now() + Duration::from_secs(30),
        CancellationToken::new(),
    );
    tokio::pin!(future);
    assert_pending(future.as_mut()).await;
    let mut response = upgrade_response(&state, &[]);
    response.truncate(response.len() - 2);
    response.extend_from_slice(b"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n");
    {
        let mut capture = state.lock().expect("client handshake");
        assert!(
            !String::from_utf8_lossy(&capture.output)
                .to_ascii_lowercase()
                .contains("sec-websocket-extensions")
        );
        capture.input.push_back(Input::Bytes(response));
    }
    release_input(&state);
    assert_eq!(
        future.await.err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
}

#[test]
fn no_manual_extension_negotiation_through_handshake_options() {
    for strict in [true, false] {
        let mut opts = options();
        opts.strict_native_wire_budget = strict;
        opts.response_headers.push((
            "SEC-WebSocket-Extensions".into(),
            "permessage-deflate".into(),
        ));
        assert!(opts.validate(WsRole::Server).is_err());
        opts.response_headers.clear();
        opts.max_early_data = 32;
        opts.early_data_header = Some("Sec-WebSocket-Extensions".into());
        for role in [WsRole::Client, WsRole::Server] {
            assert!(opts.validate(role).is_err());
        }
    }
}
