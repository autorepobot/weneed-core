// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::{Future, poll_fn};
use std::task::Poll;
use std::time::Duration;
use super::super::accept_loop::{H1ServeOptions, connection_report, serve_h1_connection_observed};
use super::super::{
    H1ServerPolicy, H1ServerRequest, H1ServerResponse, H1ServerTimeouts,
};
use super::*;
use weneed_stream_transport::http1::H1CodecLimits;

const SERVER_LIFETIME: Duration = Duration::from_millis(200);

fn short_server_policy() -> H1ServerPolicy {
    H1ServerPolicy::new(
        1,
        8,
        H1ServerTimeouts::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            SERVER_LIFETIME,
            Duration::from_secs(1),
            Duration::from_millis(100),
            Duration::from_secs(1),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_pending_serve_has_unknown_end_and_no_duplicate_report() {
    let sink = H1ServerConnectionDiagnostics::new(2).unwrap();
    let forced = CancellationToken::new();
    let draining = CancellationToken::new();
    let diagnostic = sink.start(None, None, forced.clone(), draining.clone());
    let (_peer, io) = tokio::io::duplex(64);
    let handler = Arc::new(|_: H1ServerRequest| async {
        H1ServerResponse::new(200, Vec::new(), Vec::new(), false)
    });
    let mut serving = Box::pin(serve_h1_connection_observed(
        io,
        handler,
        H1ServeOptions {
            draining,
            forced,
            policy: short_server_policy(),
            peer: None,
            endpoint: None,
            observer: None,
            mtls_admission: None,
            diagnostic,
        },
    ));
    let pending = poll_fn(|context| Poll::Ready(serving.as_mut().poll(context).is_pending())).await;
    assert!(pending);
    drop(serving);
    let report = sink.take_report();
    assert_eq!(report.observed, 1);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.records[0].end, None);
    assert_eq!(
        report.records[0].phase,
        H1ServerConnectionDiagnosticPhase::RequestIdleRead
    );
    assert!(report.records[0].born.is_some());
    assert_eq!(report.records[0].requests, 0);
    assert!(sink.take_report().records.is_empty());
}

#[test]
fn diagnostic_target_and_event_storage_are_bounded() {
    assert!(H1ServerConnectionDiagnostics::new(0).is_err());
    assert!(H1ServerConnectionDiagnostics::new(8193).is_err());
    let sink = H1ServerConnectionDiagnostics::new(1).unwrap();
    for _ in 0..2 {
        let mut diagnostic = sink
            .start(
                None,
                None,
                CancellationToken::new(),
                CancellationToken::new(),
            )
            .unwrap();
        diagnostic.request_head(&"界".repeat(100));
        diagnostic.finish(connection_report(
            H1ServerConnectionEnd::PeerClosed,
            0,
            0,
            0,
        ));
        drop(diagnostic);
    }
    let report = sink.take_report();
    assert_eq!(report.observed, 2);
    assert_eq!(report.dropped, 1);
    assert_eq!(report.records.len(), 1);
    assert!(report.records[0].target_omitted);
    assert_eq!(report.records[0].last_request_target.len(), 255);
    assert_eq!(report.records[0].last_request_target, "界".repeat(85));
    assert_eq!(
        report.records[0].end,
        Some(H1ServerConnectionEnd::PeerClosed)
    );
}
