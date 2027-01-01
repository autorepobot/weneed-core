// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CancellationToken, Request, StatusCode, handle_h2_stream, listener};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Timing {
    Active,
    BeforeDispatch,
    WhileReading,
    RevokedAndStopped,
}

async fn observe(timing: Timing) {
    let (listener, meta, _) = listener();
    let state = listener.current_state();
    let (left, right) = tokio::io::duplex(64 * 1024);
    let ((mut client, driver), mut server) =
        tokio::try_join!(h2::client::handshake(left), h2::server::handshake(right))
            .expect("in-memory H2 handshake");
    let request = Request::post("http://127.0.0.1:19123/api/v1/ws-ticket")
        .header("authorization", "Bearer fixture-management-only")
        .header("content-type", "application/json")
        .header("origin", "https://panel.example")
        .body(())
        .expect("management request");
    let ended = !matches!(timing, Timing::WhileReading | Timing::RevokedAndStopped);
    let (answer, _upload) = client
        .send_request(request, ended)
        .expect("request headers");
    let transaction = async {
        let (req, response) = server.accept().await.expect("server open").expect("stream");
        assert_eq!(req.body().is_end_stream(), ended);
        let token = CancellationToken::new();
        let handle = handle_h2_stream(listener, req, response, meta, token.clone());
        tokio::pin!(handle);
        if !ended {
            tokio::select! {
                biased;
                () = &mut handle => panic!("bodyless peer must remain pending until cancellation"),
                () = std::future::ready(()) => {}
            }
        }
        if timing == Timing::RevokedAndStopped {
            state.auth_revoke.cancel();
        }
        if timing != Timing::Active {
            token.cancel();
        }
        handle.await;
        let issued = state.ws_tickets.tickets.lock().expect("test tickets").len();
        assert_eq!(issued, usize::from(timing == Timing::Active), "{timing:?}");
        let result = tokio::select! {
            result = answer => result,
            closed = std::future::poll_fn(|cx| server.poll_closed(cx)) =>
                panic!("server closed: {closed:?}"),
        };
        match timing {
            Timing::Active => assert_eq!(result.expect("ticket").status(), StatusCode::OK),
            Timing::RevokedAndStopped => {
                assert_eq!(result.expect("revoked").status(), StatusCode::UNAUTHORIZED);
            }
            Timing::WhileReading | Timing::BeforeDispatch => {
                let error = result.expect_err("cancel before dispatch");
                assert!(error.is_remote() && error.is_reset(), "{error:?}");
                assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
            }
        }
    };
    tokio::select! {
        () = transaction => {},
        result = driver => panic!("client closed: {result:?}"),
    }
}

#[tokio::test]
async fn stop_before_dispatch_preserves_the_ticket_boundary() {
    for timing in [
        Timing::Active,
        Timing::BeforeDispatch,
        Timing::WhileReading,
        Timing::RevokedAndStopped,
    ] {
        tokio::time::timeout(Duration::from_secs(30), observe(timing))
            .await
            .expect("bounded stream shutdown");
    }
}
