// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{AUTH, END, HOST, JSON, exchange, run, state, test_state};
use bytes::Bytes;
use std::sync::Arc;

fn upload() -> String {
    format!("POST /api/v1/ws-ticket HTTP/1.1\r\n{HOST}{AUTH}{JSON}Content-Length: 2\r\n{END}")
}

#[tokio::test]
async fn losing_authority_wakes_a_parked_body_read_without_dispatch() {
    let (out, _) = run(vec![upload(), String::new()], |phys| {
        phys.current_state().auth_revoke.cancel();
    })
    .await;
    assert!(out.starts_with("HTTP/1.1 401 "), "{out}");
    assert!(!out.contains("\"ticket\""));
}

#[tokio::test]
async fn both_stop_tokens_release_a_parked_body_reader() {
    for physical in [true, false] {
        let (out, _) = run(vec![upload(), String::new()], move |phys| {
            if physical {
                phys.stop.cancel();
            } else {
                phys.session_stop.cancel();
            }
        })
        .await;
        assert!(out.is_empty(), "{out}");
    }
}

#[tokio::test]
async fn malformed_head_preserves_status_and_omits_the_body() {
    use crate::api_runtime::http_wire::MAX_HEAD_BYTES;

    let headers = [
        (format!("{HOST}{HOST}"), 400),
        (format!("{HOST}Content-Length: -1\r\n"), 400),
        (
            format!(
                "{HOST}Content-Length: {}\r\n",
                crate::api_runtime::http_wire::DEFAULT_MAX_BODY_BYTES + 1
            ),
            413,
        ),
        (
            format!("{HOST}X-Long: {}\r\n", "a".repeat(MAX_HEAD_BYTES)),
            431,
        ),
    ];
    for (fields, expected) in headers {
        for method in ["HEAD", "GET"] {
            let request = format!("{method} /api/v1/version HTTP/1.1\r\n{fields}{END}");
            let (reply, _) = run(vec![request], |_| {}).await;
            assert!(reply.starts_with(&format!("HTTP/1.1 {expected} ")));
            let (_, data) = reply.split_once("\r\n\r\n").expect("HTTP response head");
            assert_eq!(data.is_empty(), method == "HEAD", "{method} {expected}");
        }
    }
}

#[tokio::test]
async fn an_explicit_header_limit_does_not_depend_on_the_last_read_size() {
    use crate::api_runtime::http_wire::MAX_HEAD_BYTES;

    let start =
        format!("GET /api/v1/version HTTP/1.1\r\n{HOST}{AUTH}Connection: close\r\nX-Fill: ");
    for extra in [0, 1] {
        let prefix = format!(
            "{start}{}",
            "x".repeat(MAX_HEAD_BYTES - start.len() + extra)
        );
        for split in 0..=4 {
            let (left, right) = "\r\n\r\n".split_at(split);
            let mut parts = vec![format!("{prefix}{left}")];
            if !right.is_empty() {
                parts.push(right.into());
            }
            let (out, _) = run(parts, |_| {}).await;
            let expected = if extra == 0 {
                "HTTP/1.1 200 "
            } else {
                "HTTP/1.1 431 "
            };
            assert!(
                out.starts_with(expected),
                "split={split}, extra={extra}: {out}"
            );
        }
    }
}

#[tokio::test]
async fn chunked_writes_require_json_before_reading_the_payload() {
    let head = format!(
        "POST /api/v1/ws-ticket HTTP/1.1\r\n{HOST}{AUTH}Transfer-Encoding: chunked\r\n{END}"
    );
    let (response, n) = run(vec![head, "2\r\n".into()], |_| {}).await;
    assert_eq!(n, 2);
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
}

#[tokio::test]
async fn a_rejected_chunk_does_not_reuse_withdrawn_cors_headers() {
    let head = format!(
        "POST /api/v1/ws-ticket HTTP/1.1\r\n{HOST}{AUTH}Origin: https://panel.example\r\nTransfer-Encoding: chunked\r\n{END}"
    );
    let (response, reads) = run(vec![head, "2\r\n".into()], |listener| {
        let mut next = (*listener.current_state()).clone();
        next.cors = test_state(false, Some("fixture-management-only"), &[])
            .cors
            .clone();
        listener.swap_state(Arc::new(next));
    })
    .await;
    assert_eq!(reads, 2);
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert!(response.contains("Origin not allowed"), "{response}");
    assert!(
        !response
            .to_ascii_lowercase()
            .contains("access-control-allow-origin:")
    );
    assert!(!response.contains("\"ticket\""));
}

#[tokio::test]
async fn incomplete_and_excessive_chunked_bodies_never_reach_a_handler() {
    let start = format!(
        "POST /api/v1/ws-ticket HTTP/1.1\r\n{HOST}{AUTH}{JSON}Transfer-Encoding: chunked\r\n{END}"
    );
    for (body, status) in [
        ("2\r\n{}", 400),
        ("2\r\n{}zz0\r\n\r\n", 400),
        ("20001\r\n", 413),
        ("2\r\n{}\r\n20000\r\n", 413),
    ] {
        let (response, _) = run(vec![format!("{start}{body}")], |_| {}).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
        assert!(!response.contains("\"ticket\""));
    }
}

#[tokio::test]
async fn draining_preflight_consumes_only_the_declared_body_and_preserves_the_limit() {
    use crate::api_runtime::http_wire::DEFAULT_MAX_BODY_BYTES;

    let start =
        format!("OPTIONS /api/v1/status HTTP/1.1\r\n{HOST}Transfer-Encoding: chunked\r\n\r\n");
    let next = format!("GET /api/v1/version HTTP/1.1\r\n{HOST}{AUTH}{END}");
    for (tail, status) in [("0\r\nX-Trailer: kept\r\n\r\n", 204), ("1\r\n", 413)] {
        let parts = vec![
            format!("{start}{DEFAULT_MAX_BODY_BYTES:X}\r\n"),
            "x".repeat(DEFAULT_MAX_BODY_BYTES),
            format!("\r\n{tail}{next}"),
        ];
        let (output, _) = run(parts, |_| {}).await;
        assert!(
            output.starts_with(&format!("HTTP/1.1 {status} ")),
            "{output}"
        );
        assert_eq!(
            output.matches("HTTP/1.1 200 ").count(),
            usize::from(status == 204)
        );
    }
}

#[tokio::test]
async fn a_ticket_is_consumed_once_and_the_coalesced_close_remains_websocket_input() {
    let initial = state();
    let ticket = initial
        .ws_tickets
        .issue(initial.auth_gen, initial.listener_id, initial.read_only);
    let request = format!(
        "GET /api/v1/events?ticket={ticket} HTTP/1.1\r\n{HOST}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nContent-Length: 0\r\n\r\n"
    );
    let mut bytes = request.as_bytes().to_vec();
    bytes.extend_from_slice(&[0x88, 0x80, 1, 2, 3, 4]);
    let (output, reads) = exchange(Arc::clone(&initial), [Bytes::from(bytes)].into(), |_| {}).await;
    assert!(output.starts_with(b"HTTP/1.1 101 "));
    assert_eq!(
        reads, 1,
        "the Close frame was already in the upgrade buffer"
    );
    let (output, _) = exchange(initial, [Bytes::from(request)].into(), |_| {}).await;
    assert!(output.starts_with(b"HTTP/1.1 401 "));
}
