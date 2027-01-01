// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Put the policy change strictly between authenticated headers and the final body bytes.
use bytes::Bytes;
use http::{Request, StatusCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use weneed_config_adapter::NativeApiProtocol;
use weneed_reality_server_flight::CancellationToken;

use super::handle_h2_stream;
use crate::api_runtime::{ApiPhysicalListener, ConnSessionMeta, tests::test_state};
use crate::tls_client_auth::ClientCertificateAdmission;

mod response;
mod shutdown;

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Http,
    Grpc,
}

#[derive(Clone, Copy, Debug)]
enum Update {
    None,
    Rotate,
    RevokeWhileParked,
    ClientAuthority,
    Cors,
    Acl,
}

fn listener() -> (
    Arc<ApiPhysicalListener>,
    Arc<ConnSessionMeta>,
    Arc<AtomicU64>,
) {
    let prepared = test_state(
        false,
        Some("fixture-management-only"),
        &["https://panel.example"],
    );
    let mut state = (*prepared).clone();
    let generation = Arc::new(AtomicU64::new(1));
    state.server_client_auth_gen_handle = Some(Arc::clone(&generation));
    state.protocols = Box::new([NativeApiProtocol::WeneedHttp, NativeApiProtocol::Grpc]);
    let meta = ConnSessionMeta {
        conn_auth_gen: state.auth_gen,
        initial_client_auth_gen: 1,
        mtls_admission: ClientCertificateAdmission::default(),
        has_client_cert: false,
        is_tls: false,
    };
    (
        ApiPhysicalListener::in_memory(Arc::new(state)),
        Arc::new(meta),
        generation,
    )
}

fn apply(listener: &ApiPhysicalListener, generation: &AtomicU64, change: Update) {
    let previous = listener.current_state();
    match change {
        Update::None => {}
        Update::Rotate | Update::Acl => {
            let mut next = (*previous).clone();
            next.auth_gen += 1;
            next.acl_revoked = matches!(change, Update::Acl);
            next.auth_revoke = CancellationToken::new();
            listener.swap_state(Arc::new(next));
            previous.auth_revoke.cancel();
        }
        Update::RevokeWhileParked => previous.auth_revoke.cancel(),
        Update::ClientAuthority => generation.store(2, Ordering::Release),
        Update::Cors => {
            let mut next = (*previous).clone();
            next.cors = test_state(false, Some("fixture-management-only"), &[])
                .cors
                .clone();
            listener.swap_state(Arc::new(next));
        }
    }
}

async fn exchange(wire: Protocol, change: Update) -> (StatusCode, Option<String>, usize, bool) {
    let (listener, meta, generation) = listener();
    let tickets = Arc::clone(&listener.current_state().ws_tickets);
    let (left, right) = tokio::io::duplex(64 * 1024);
    let capture = response::ResponseCapture::default();
    let right = capture.observe(right);
    let ((mut client, client_driver), mut server) =
        tokio::try_join!(h2::client::handshake(left), h2::server::handshake(right))
            .expect("in-memory H2 handshake");
    let (path, content, bytes) = match wire {
        Protocol::Http => (
            "/api/v1/ws-ticket",
            "application/json",
            Bytes::from_static(b"{}"),
        ),
        Protocol::Grpc => (
            "/weneed.api.v1.ManagementService/GetStatus",
            "application/grpc+proto",
            Bytes::from_static(&[0; 5]),
        ),
    };
    let request = Request::post(format!("http://127.0.0.1:19123{path}"))
        .header("authorization", "Bearer fixture-management-only")
        .header("content-type", content)
        .header("origin", "https://panel.example")
        .body(())
        .expect("request head");
    let (answer, mut upload) = client
        .send_request(request, false)
        .expect("send headers only");
    let transaction = async {
        let (req, respond) = server
            .accept()
            .await
            .expect("server open")
            .expect("stream received");
        let handle = handle_h2_stream(
            Arc::clone(&listener),
            req,
            respond,
            meta,
            CancellationToken::new(),
        );
        tokio::pin!(handle);
        tokio::select! {
            biased;
            () = &mut handle => panic!("admissible headers must wait for body"),
            () = std::future::ready(()) => {}
        }
        apply(&listener, &generation, change);
        if matches!(change, Update::RevokeWhileParked) {
            tokio::select! {
                biased;
                () = &mut handle => {}
                () = std::future::ready(()) => panic!("revocation must release a pending body reader"),
            }
        } else {
            upload
                .send_data(bytes, true)
                .expect("complete body after policy change");
        }
        let result = async {
            if !matches!(change, Update::RevokeWhileParked) {
                handle.await;
            }
            let response = answer.await.expect("response headers");
            let status = response.status();
            let cors = response
                .headers()
                .contains_key("access-control-allow-origin");
            let grpc = capture.inspect(response).await;
            let pending = tickets.tickets.lock().expect("test tickets").len();
            (status, grpc, pending, cors)
        };
        tokio::select! {
            value = result => value,
            closed = std::future::poll_fn(|cx| server.poll_closed(cx)) => panic!("server closed: {closed:?}"),
        }
    };
    tokio::select! {
        value = transaction => value,
        closed = client_driver => panic!("client closed: {closed:?}"),
    }
}

async fn assert_exchange(wire: Protocol, change: Update) {
    let got = tokio::time::timeout(Duration::from_secs(30), exchange(wire, change))
        .await
        .expect("H2 exchange did not complete");
    let ok = matches!(change, Update::None);
    let forbidden = matches!(change, Update::Cors | Update::Acl);
    let expected = match wire {
        Protocol::Http if ok => (StatusCode::OK, None, 1, true),
        Protocol::Http if forbidden => (StatusCode::FORBIDDEN, None, 0, false),
        Protocol::Http => (StatusCode::UNAUTHORIZED, None, 0, false),
        Protocol::Grpc => {
            let code = if ok {
                "0"
            } else if forbidden {
                "7"
            } else {
                "16"
            };
            (StatusCode::OK, Some(code.to_owned()), 0, false)
        }
    };
    assert_eq!(got, expected, "{wire:?} after {change:?}");
}

#[tokio::test]
async fn authenticated_http_and_grpc_complete_without_reload() {
    for wire in [Protocol::Http, Protocol::Grpc] {
        assert_exchange(wire, Update::None).await;
    }
}

#[tokio::test]
async fn http_rechecks_the_current_generation_before_issuing_a_ticket() {
    assert_exchange(Protocol::Http, Update::Rotate).await;
}

#[tokio::test]
async fn grpc_rechecks_the_current_generation_before_dispatch() {
    assert_exchange(Protocol::Grpc, Update::Rotate).await;
}

#[tokio::test]
async fn a_parked_body_reader_observes_revocation_without_peer_progress() {
    for wire in [Protocol::Http, Protocol::Grpc] {
        assert_exchange(wire, Update::RevokeWhileParked).await;
    }
}

#[tokio::test]
async fn both_transports_observe_the_live_client_authority() {
    for wire in [Protocol::Grpc, Protocol::Http] {
        assert_exchange(wire, Update::ClientAuthority).await;
    }
}

#[tokio::test]
async fn both_transports_apply_new_origin_restrictions_with_the_same_generation() {
    for wire in [Protocol::Http, Protocol::Grpc] {
        assert_exchange(wire, Update::Cors).await;
    }
}

#[tokio::test]
async fn both_transports_distinguish_acl_revocation_from_a_rotated_secret() {
    for wire in [Protocol::Grpc, Protocol::Http] {
        assert_exchange(wire, Update::Acl).await;
    }
}
