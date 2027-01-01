// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive a physical connection with a traceable header/body boundary.
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::super::{ApiEndpointState, ApiPhysicalListener, ConnSessionMeta, tests::test_state};
use crate::tls_client_auth::ClientCertificateAdmission;

mod boundaries;
mod event_history;

const AUTH: &str = "Authorization: Bearer fixture-management-only\r\n";
const HOST: &str = "Host: 127.0.0.1:19123\r\n";
const JSON: &str = "Content-Type: application/json\r\n";
const END: &str = "Connection: close\r\n\r\n";

#[derive(Default)]
struct Observation {
    data: Vec<u8>,
    reads: usize,
    shutdown: bool,
}

struct Wire {
    parts: VecDeque<Bytes>,
    observed: Arc<Mutex<Observation>>,
    change: Option<Box<dyn FnOnce() + Send>>,
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = {
            let mut values = self.observed.lock().expect("test observation");
            values.reads += 1;
            values.reads
        };
        if count == 2
            && let Some(change) = self.change.take()
        {
            change();
        }
        if let Some(next) = self.parts.front_mut() {
            if next.is_empty() {
                // An explicit empty segment represents a parked transport.
                // Only the cancellation or revocation token can wake it.
                return Poll::Pending;
            }
            let len = next.len().min(dst.remaining());
            dst.put_slice(&next.split_to(len));
            if next.is_empty() {
                self.parts.pop_front();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.observed
            .lock()
            .expect("test output")
            .data
            .extend_from_slice(src);
        Poll::Ready(Ok(src.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut observed = self.observed.lock().expect("test close");
        assert!(!observed.shutdown, "duplicate transport shutdown");
        observed.shutdown = true;
        Poll::Ready(Ok(()))
    }
}

fn state() -> Arc<ApiEndpointState> {
    test_state(
        false,
        Some("fixture-management-only"),
        &["https://panel.example"],
    )
}

async fn run(
    parts: Vec<String>,
    change: impl FnOnce(&ApiPhysicalListener) + Send + 'static,
) -> (String, usize) {
    let (data, count) = exchange(
        state(),
        parts.into_iter().map(Bytes::from).collect(),
        change,
    )
    .await;
    (String::from_utf8(data).expect("text response"), count)
}

async fn exchange(
    initial: Arc<ApiEndpointState>,
    parts: VecDeque<Bytes>,
    change: impl FnOnce(&ApiPhysicalListener) + Send + 'static,
) -> (Vec<u8>, usize) {
    let meta = ConnSessionMeta {
        conn_auth_gen: initial.auth_gen,
        initial_client_auth_gen: initial.auth_fingerprint.server_client_auth_gen,
        mtls_admission: ClientCertificateAdmission::default(),
        has_client_cert: false,
        is_tls: false,
    };
    let listener = ApiPhysicalListener::in_memory(initial);
    let on_body = Arc::clone(&listener);
    let observed = Arc::new(Mutex::new(Observation::default()));
    let io = Wire {
        parts,
        observed: Arc::clone(&observed),
        change: Some(Box::new(move || change(&on_body))),
    };
    tokio::time::timeout(
        Duration::from_secs(30),
        super::serve_http_io(
            Arc::clone(&listener),
            Box::new(io),
            meta,
            listener.stop.clone(),
            listener.session_stop.clone(),
        ),
    )
    .await
    .expect("bounded scripted exchange");
    let result = observed.lock().expect("test output");
    assert!(result.shutdown);
    (result.data.clone(), result.reads)
}

async fn reject(head: String, expected: u16) {
    let (response, count) = run(vec![head], |_| {}).await;
    assert_eq!(count, 1, "rejection requested body bytes: {response}");
    assert!(
        response.starts_with(&format!("HTTP/1.1 {expected} ")),
        "{response}"
    );
    assert!(response.to_ascii_lowercase().contains("connection: close"));
    assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
}

#[tokio::test]
async fn rejects_unapproved_reload_before_reading_a_single_body_chunk() {
    for framing in ["Content-Length: 2097152", "Transfer-Encoding: chunked"] {
        reject(
            format!("POST /api/v1/reload HTTP/1.1\r\n{HOST}{JSON}{framing}\r\n\r\n"),
            401,
        )
        .await;
        reject(
            format!("POST /api/v1/reload HTTP/1.1\r\n{HOST}{JSON}{framing}\r\n\r\npart"),
            401,
        )
        .await;
    }
}

#[tokio::test]
async fn origin_host_and_write_policy_do_not_wait_for_a_body() {
    let line = "PATCH /api/v1/mode HTTP/1.1\r\n";
    let tail = "Content-Length: 15\r\n\r\n";
    reject(
        format!("{line}{HOST}Origin: https://other.example\r\n{AUTH}{JSON}{tail}"),
        403,
    )
    .await;
    reject(
        format!("{line}Host: other.example\r\n{AUTH}{JSON}{tail}"),
        403,
    )
    .await;
    reject(
        format!("{line}{HOST}Sec-Fetch-Site: cross-site\r\n{AUTH}{JSON}{tail}"),
        403,
    )
    .await;
    reject(format!("{line}{HOST}{AUTH}{tail}"), 403).await;
}

#[tokio::test]
async fn an_unapproved_head_never_writes_a_response_body() {
    let head = format!("HEAD /api/v1/status HTTP/1.1\r\n{HOST}Content-Length: 12\r\n\r\n");
    let (response, count) = run(vec![head], |_| {}).await;
    assert_eq!(count, 1);
    assert!(response.starts_with("HTTP/1.1 401 "), "{response}");
    assert!(response.ends_with("\r\n\r\n"));
}

#[tokio::test]
async fn an_invalid_request_head_is_rejected_before_credentials() {
    let request = format!("POST /api/v1/reload HTTP/1.1\r\n{HOST}{JSON}");
    for (headers, expected) in [
        ("Content-Length: 2097153", 413),
        ("Content-Length: 1\r\nTransfer-Encoding: chunked", 400),
        ("Content-Length: 3\r\nContent-Length: 9", 400),
    ] {
        reject(format!("{request}{headers}\r\n\r\n"), expected).await;
    }
}

#[tokio::test]
async fn a_new_authority_invalidates_an_incomplete_upload() {
    let head =
        format!("POST /api/v1/ws-ticket HTTP/1.1\r\n{HOST}{AUTH}{JSON}Content-Length: 2\r\n{END}");
    let (response, _) = run(vec![head, "{}".into()], |phys| {
        let prior = phys.current_state();
        let mut next = (*prior).clone();
        next.auth_gen += 1;
        next.renew_revocation();
        phys.swap_state(Arc::new(next));
        prior.auth_revoke.cancel();
    })
    .await;
    assert!(response.starts_with("HTTP/1.1 401 "), "{response}");
    assert!(!response.contains("\"ticket\""));
}

#[tokio::test]
async fn same_epoch_policy_changes_are_observed_at_dispatch() {
    let head = format!(
        "POST /api/v1/ws-ticket HTTP/1.1\r\n{HOST}{AUTH}{JSON}Origin: https://panel.example\r\nContent-Length: 2\r\n{END}"
    );
    let (response, _) = run(vec![head, "{}".into()], |phys| {
        let replacement = test_state(false, Some("fixture-management-only"), &[]);
        let mut next = (*phys.current_state()).clone();
        next.cors = replacement.cors.clone();
        phys.swap_state(Arc::new(next));
    })
    .await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert!(!response.contains("\"ticket\""));
}

#[tokio::test]
async fn both_body_encodings_preserve_the_next_pipelined_request() {
    let first = format!("POST /api/v1/ws-ticket HTTP/1.1\r\n{HOST}{AUTH}{JSON}");
    let next = format!("GET /api/v1/version HTTP/1.1\r\n{HOST}{AUTH}{END}");
    for body in [
        "Content-Length: 2\r\n\r\n{}",
        "Transfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n",
    ] {
        let (response, _) = run(vec![format!("{first}{body}{next}")], |_| {}).await;
        assert_eq!(response.matches("HTTP/1.1 200 ").count(), 2, "{response}");
        assert_eq!(response.matches("\"ticket\"").count(), 1);
    }
}

#[tokio::test]
async fn an_empty_chunked_write_still_uses_the_bodyless_policy() {
    let first = format!(
        "POST /api/v1/ws-ticket HTTP/1.1\r\n{HOST}{AUTH}Transfer-Encoding: chunked\r\n{END}"
    );
    let (response, _) = run(vec![format!("{first}0\r\n\r\n")], |_| {}).await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    let (response, _) = run(vec![format!("{first}2\r\n{{}}\r\n0\r\n\r\n")], |_| {}).await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
}

#[tokio::test]
async fn preflight_preserves_keep_alive_and_does_not_authorize_the_next_request() {
    let next = format!("GET /api/v1/status HTTP/1.1\r\n{HOST}{END}");
    let start =
        format!("OPTIONS /api/v1/reload HTTP/1.1\r\n{HOST}Origin: https://panel.example\r\n");
    for framed in [
        "Content-Length: 2\r\n\r\n{}",
        "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    ] {
        let (response, _) = run(vec![format!("{start}{framed}{next}")], |_| {}).await;
        assert!(response.starts_with("HTTP/1.1 204 "), "{response}");
        assert_eq!(response.matches("HTTP/1.1 401 ").count(), 1);
    }
}
