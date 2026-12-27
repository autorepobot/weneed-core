// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::{InboundTransport, PreparedTransport, TransportRequirements};
use crate::{CoreHostPolicy, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use weneed_reality_server_flight::CancellationToken;

fn prepared() -> Option<(
    CoreHostPolicy,
    crate::XhttpH2ConnectionPolicy,
    weneed_config_adapter::XhttpPlan,
)> {
    let json = serde_json::json!({
        "general": { "schema": {"major": 1, "minor": 0}, "lifecycle":{"shutdownDrainSecs":10} },
        "inbound": [{
            "tag":"local-h2", "protocol":"vless",
            "listen":{"address":"127.0.0.1","port":18447},
            "settings":{"users":[{"uuid":"00112233-4455-6677-8899-aabbccddeeff"}]},
            "transport":{"type":"xhttp","settings":{"httpVersions":["h2"],"path":"/local"}},
            "security":{"type":"none"}
        }],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    });
    let cfg = weneed_config_adapter::parse_native_config_json(&json.to_string()).expect("H2 input");
    let poll = Duration::from_millis(20);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).expect("handshake");
    let session =
        SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).expect("session");
    let listener =
        SocksListenerPolicy::new(8, 32, poll, Duration::from_secs(8), session).expect("listener");
    let host = CoreHostPolicy::new(16, listener, poll, poll, Duration::from_secs(15))
        .expect("host")
        .with_config_limits(&cfg);
    let entry = PreparedTransport::prepare(
        &cfg.inbounds()[0],
        host,
        cfg.quic(),
        cfg.quic_limits(),
        TransportRequirements::default(),
    )
    .expect("prepare H2");
    let InboundTransport::Xhttp(http) = entry.transport else {
        return None;
    };
    Some((host, http.options.h2, http.options.plan.clone()))
}

#[tokio::test(start_paused = true)]
async fn silent_parent_cancellation_fits_inside_the_post_drain_host_budget() {
    let (host, policy, plan) = prepared().expect("prepared XHTTP transport");
    let grace = host.shutdown_drain().expect("configured grace");
    assert_eq!(
        policy.shutdown_timeout(),
        host.listener().shutdown_timeout()
    );
    let stop = CancellationToken::new();
    let service = crate::XhttpH2ConnectionService::spawn_with_policy(&plan, stop.clone(), policy)
        .expect("start");
    let (mut peer, server) = tokio::io::duplex(16 * 1024);
    let task = tokio::spawn(async move {
        service
            .serve(server, |_| async { Ok::<(), String>(()) })
            .await
    });
    // Prove that the first SETTINGS was processed before withholding further frames.
    peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .expect("preface and SETTINGS");
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let mut header = [0u8; 9];
            peer.read_exact(&mut header).await.expect("frame header");
            let length = u32::from_be_bytes([0, header[0], header[1], header[2]]);
            assert!(length <= 16_384);
            let mut payload = vec![0; usize::try_from(length).expect("frame length")];
            peer.read_exact(&mut payload).await.expect("frame body");
            if header[3] == 4 && header[4] & 1 == 1 {
                break;
            }
        }
    })
    .await
    .expect("server SETTINGS acknowledgement");
    let begin = tokio::time::Instant::now();
    tokio::time::advance(grace).await;
    assert!(!task.is_finished());
    stop.cancel();
    let receipt = tokio::time::timeout_at(begin + host.shutdown_timeout(), task)
        .await
        .expect("silent parent consumed the entire host deadline")
        .expect("join H2 owner")
        .expect("controlled cancellation");
    assert_eq!(receipt.accepted_requests(), 0);
    assert_eq!(receipt.graceful_shutdowns(), 1);
    assert_eq!(receipt.drain_timeouts(), 1);
    assert!(begin.elapsed() < host.shutdown_timeout());
}

#[tokio::test(start_paused = true)]
async fn parent_disconnect_keeps_observing_shutdown_while_joining_a_request() {
    for reset in [false, true] {
        check_request_join(reset, Some(Duration::ZERO)).await;
        check_request_join(reset, Some(Duration::from_secs(7))).await;
        check_request_join(reset, None).await;
    }
}

struct PeerRead<R> {
    inner: R,
    reset: bool,
}

impl<R: AsyncRead + Unpin> AsyncRead for PeerRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let room = dst.remaining();
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, dst))?;
        if self.reset && room != 0 && dst.remaining() == room {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Ready(Ok(()))
    }
}

async fn check_request_join(reset: bool, cancel_after: Option<Duration>) {
    let (host, policy, plan) = prepared().expect("prepared XHTTP transport");
    let grace = host.shutdown_drain().expect("configured grace");
    let stop = CancellationToken::new();
    let service = crate::XhttpH2ConnectionService::spawn_with_policy(&plan, stop.clone(), policy)
        .expect("H2 service");
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (inner, writer) = tokio::io::split(server);
    let server = tokio::io::join(PeerRead { inner, reset }, writer);
    let entered = std::sync::Arc::new(tokio::sync::Notify::new());
    let signal = entered.clone();
    let serving = service.serve(server, move |request| {
        signal.notify_one();
        async move {
            let _request = request;
            std::future::pending::<Result<(), String>>().await
        }
    });
    tokio::pin!(serving);
    let (mut sender, driver) = h2::client::handshake(client).await.expect("H2 client");
    let client = tokio::spawn(driver);
    let request = http::Request::get(format!("/local/legacy?x_padding={}", "X".repeat(100)))
        .body(())
        .expect("GET");
    let (_response, _sender) = sender.send_request(request, true).expect("send");
    let premature = tokio::select! {
        biased;
        early = &mut serving => Some(early),
        admitted = tokio::time::timeout(Duration::from_secs(30), entered.notified()) => {
            admitted.expect("request admission");
            None
        }
    };
    assert!(premature.is_none(), "early H2 exit: {premature:?}");
    // Deliver a known EOF before the owner requests shutdown. Poll the service
    // synchronously so the cancellation cannot win the original accept select.
    client.abort();
    assert!(client.await.expect_err("aborted client").is_cancelled());
    let joining = tokio::time::Instant::now();
    let early = tokio::select! {
        biased;
        result = &mut serving => Some(result),
        () = std::future::ready(()) => None,
    };
    assert!(early.is_none(), "request was not retained: {early:?}");
    let mut expected = policy.shutdown_timeout();
    let mut bound = expected + Duration::from_secs(1);
    if let Some(delay) = cancel_after {
        tokio::time::advance(delay).await;
        stop.cancel();
        expected = expected.min(delay + super::cancellation_budget(host));
        let remaining = host
            .shutdown_timeout()
            .checked_sub(grace)
            .expect("host covers the grace period");
        bound = bound.min(delay + remaining);
    }
    let result = tokio::time::timeout_at(joining + bound, serving)
        .await
        .expect("request join ignored cancellation after connection EOF");
    let report = if reset {
        let error = result.expect_err("preserve the original reset");
        assert!(matches!(
            &error,
            crate::XhttpH2ConnectionError::Connection { source, .. }
                if source.get_io().is_some_and(|e| e.kind() == io::ErrorKind::ConnectionReset)
        ));
        error.report().expect("connection error report").clone()
    } else {
        result.expect("read EOF")
    };
    assert_eq!(report.graceful_shutdowns(), 0);
    assert_eq!(report.accepted_requests(), 1);
    assert_eq!(report.requests_aborted(), 1);
    assert_eq!(report.request_panics(), 0);
    assert_eq!(report.drain_timeouts(), 1);
    assert!(joining.elapsed() >= expected);
    assert!(joining.elapsed() < bound);
}
