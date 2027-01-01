// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

// An early 2xx permits a streaming upload to continue. It cannot turn
// source EOF into a completed Content-Length or last-chunk.
async fn upload_eof(
    prefix: &[u8],
    chunked: bool,
    expect: bool,
    continued: bool,
) -> io::Result<HttpExchangeOutcome> {
    let (mut peer, mut client) = stream(512);
    let (mut origin, up) = tokio::io::duplex(512);
    let mut writer = Writer::default();
    let mut input = prefix.to_vec();
    let mut req = if chunked {
        request(CHUNKED, HttpBodyFraming::Chunked)
    } else {
        request(POST, HttpBodyFraming::ContentLength(4))
    };
    if expect {
        req.head_bytes = b"POST / HTTP/1.1\r\nHost: test.invalid\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n";
        req.expect_continue = true;
    }
    let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
    let answer = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
    if continued {
        origin.write_all(interim).await.expect("continue");
    }
    origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .expect("early success");
    let transfer = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut input,
            req,
            true,
            &mut Reader(up),
            &mut writer,
            None,
            &CancellationToken::new(),
            &[],
        )
        .await
    });
    let finish = async {
        if continued {
            read_exact(&mut peer, interim).await;
        }
        read_exact(&mut peer, answer).await;
        peer.shutdown()
            .await
            .expect("real client EOF after response");
    };
    let (outcome, ()) = timeout(BOUND, async { tokio::join!(transfer, finish) })
        .await
        .expect("upload EOF handled");
    drop(client);
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest)
        .await
        .expect("complete downstream response");
    assert!(rest.is_empty(), "no extra status after 2xx: {rest:?}");
    outcome
}

#[tokio::test(start_paused = true)]
async fn an_early_success_does_not_hide_fixed_body_truncation() {
    for (prefix, expect, continued) in [
        (b"da".as_slice(), false, false),
        (b"d", true, false),
        (b"", true, true),
    ] {
        let result = upload_eof(prefix, false, expect, continued).await;
        assert_eq!(
            result
                .err()
                .expect("a short fixed request must fail")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    let result = upload_eof(b"", false, true, false)
        .await
        .expect("no body required before 100");
    assert!(!result.keep_alive);
}

#[tokio::test(start_paused = true)]
async fn an_early_success_does_not_hide_chunk_or_trailer_truncation() {
    for prefix in [
        b"4\r\nda".as_slice(),
        b"2\r\nda\r",
        b"0\r\n",
        b"0\r\nX-End: yes\r\n",
    ] {
        let result = upload_eof(prefix, true, false, false).await;
        assert_eq!(
            result.err().expect("missing request framing").kind(),
            io::ErrorKind::UnexpectedEof,
            "prefix={prefix:?}"
        );
    }
}

async fn early_reply(
    writer: &mut Writer,
    until_eof: bool,
    after_reply: impl AsyncFnOnce(&mut DuplexStream),
) -> HttpExchangeOutcome {
    let (mut peer, mut client) = stream(512);
    let (mut origin, up) = tokio::io::duplex(512);
    let gate = writer.gate_after.map(|_| writer.submitted.clone());
    let mut input = if gate.is_some() {
        b"data".to_vec()
    } else {
        Vec::new()
    };
    let transfer = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut input,
            request(POST, HttpBodyFraming::ContentLength(4)),
            true,
            &mut Reader(up),
            writer,
            None,
            &CancellationToken::new(),
            &[],
        )
        .await
    });
    let parties = async {
        if let Some(started) = gate {
            started.cancelled().await;
        }
        if until_eof {
            origin
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nok")
                .await
                .expect("unframed reply");
            origin.shutdown().await.expect("response EOF");
            let mut actual = Vec::new();
            peer.read_to_end(&mut actual).await.expect("client EOF");
            assert_eq!(actual, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok");
        } else {
            origin
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .expect("fixed reply");
            read_exact(
                &mut peer,
                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
            )
            .await;
        }
        after_reply(&mut peer).await;
    };
    let (response, ()) = timeout(BOUND, async { tokio::join!(transfer, parties) })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "stalled {:?} after success, eof={until_eof}, accepted={}",
                writer.end,
                writer.bytes.len()
            )
        });
    let outcome = response.expect("valid early reply");
    assert!(!outcome.keep_alive);
    outcome
}

#[tokio::test(start_paused = true)]
async fn terminal_carriers_stop_reading_only_when_the_transport_ends() {
    for end in [
        StreamEndPolicy::WholeSession,
        StreamEndPolicy::FinalResponse,
    ] {
        let mut writer = Writer {
            end,
            ..Writer::default()
        };
        let response = early_reply(&mut writer, true, async |_| {}).await;
        assert_eq!(response.uplink_bytes, POST.len() as u64);
        assert!(writer.finishing.is_cancelled() && writer.closing.is_cancelled());
        assert!(!writer.aborted.is_cancelled());
    }
}

#[tokio::test(start_paused = true)]
async fn a_complete_framed_reply_does_not_signal_carrier_close() {
    for end in [
        StreamEndPolicy::WholeSession,
        StreamEndPolicy::FinalResponse,
    ] {
        let mut writer = Writer {
            end,
            ..Writer::default()
        };
        let response = early_reply(&mut writer, false, async |peer| {
            tokio::time::advance(HTTP_CLOSE_GRACE * 2).await;
            peer.write_all(b"data").await.expect("upload still open");
        })
        .await;
        assert_eq!(response.uplink_bytes, POST.len() as u64 + 4);
        assert_eq!(writer.bytes, [POST, b"data"].concat());
        assert!(!writer.aborted.is_cancelled());
    }
}

#[tokio::test(start_paused = true)]
async fn carrier_close_wakes_a_pending_body_read_after_the_http_reply() {
    let stop = CancellationToken::new();
    let mut writer = Writer {
        carrier_stop: Some(stop.clone()),
        ..Writer::default()
    };
    let response = early_reply(&mut writer, false, async |_| stop.cancel()).await;
    assert_eq!(response.uplink_bytes, POST.len() as u64);
    assert!(writer.finishing.is_cancelled() && writer.closing.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn carrier_close_drains_an_owned_write_once_or_aborts_at_the_deadline() {
    for finish in [false, true] {
        let stop = CancellationToken::new();
        let mut writer = Writer {
            carrier_stop: Some(stop.clone()),
            gate_after: Some(POST.len()),
            ..Writer::default()
        };
        let release = writer.release.clone();
        let response = early_reply(&mut writer, false, async |_| {
            stop.cancel();
            if finish {
                release.cancel();
            }
        })
        .await;
        assert_eq!(
            response.uplink_bytes,
            POST.len() as u64 + if finish { 4 } else { 0 }
        );
        assert_eq!(writer.aborted.is_cancelled(), !finish);
        assert_eq!(writer.closing.is_cancelled(), finish);
    }
}

#[cfg(feature = "transport-mkcp")]
#[tokio::test(start_paused = true)]
async fn a_peer_write_stop_prevents_resubmitting_an_owned_suffix() {
    let stop = CancellationToken::new();
    let mut writer = Writer {
        peer_stop: Some(stop.clone()),
        gate_after: Some(POST.len()),
        ..Writer::default()
    };
    let release = writer.release.clone();
    let response = early_reply(&mut writer, false, async |_| {
        stop.cancel();
        release.cancel();
    })
    .await;
    assert_eq!(response.uplink_bytes, POST.len() as u64 + 1);
    assert_eq!(writer.bytes, [POST, b"d"].concat());
}

#[tokio::test(start_paused = true)]
async fn a_legacy_request_cannot_acquire_a_continue_handshake_on_the_next_hop() {
    let (mut peer, mut client) = stream(512);
    let mut input = Vec::new();
    let cancel = CancellationToken::new();
    peer.write_all(
        concat!(
            "POST http://test.invalid/upload HTTP/1.0\r\n",
            "Connection: keep-alive\r\n",
            "Expect: 100-continue\r\n",
            "Expect: sample=\"a,100-continue,b\", 100-ConTinue\r\n",
            "Content-Length: 4, 4\r\n\r\ndata",
        )
        .as_bytes(),
    )
    .await
    .expect("legacy request with an expectation");
    let req = read_proxy_request(&mut client, &mut input, BOUND, &cancel)
        .await
        .expect("accepted legacy request")
        .expect("request");
    assert!(!req.is_http11);
    let (head, expect) = serialize_upstream_request_head(&req, "test.invalid", "/upload");
    assert!(!expect);
    assert_eq!(
        head,
        concat!(
            "POST /upload HTTP/1.1\r\nHost: test.invalid\r\nConnection: close\r\n",
            "expect: sample=\"a,100-continue,b\"\r\nContent-Length: 4\r\n\r\n",
        )
    );
    assert!(!req.keep_alive);
    assert_eq!(input, b"data");
}

#[tokio::test(start_paused = true)]
async fn only_a_forwarded_expectation_changes_the_first_body_read() {
    for (fields, forwarded, expect) in [
        ("Expect: 100-Continue\r\n", "expect: 100-Continue\r\n", true),
        ("Connection: Expect\r\nExpect: 100-continue\r\n", "", false),
        (
            "Expect: foo=\"a\\\",100-continue,b\"\r\n",
            "expect: foo=\"a\\\",100-continue,b\"\r\n",
            false,
        ),
        (
            "Expect: extra, 100-continue\r\n",
            "expect: extra, 100-continue\r\n",
            true,
        ),
    ] {
        let (_peer, mut client) = stream(512);
        let mut input =
            format!("POST / HTTP/1.1\r\nHost: test.invalid\r\n{fields}Content-Length: 4\r\n\r\n")
                .into_bytes();
        let req = read_proxy_request(&mut client, &mut input, BOUND, &CancellationToken::new())
            .await
            .expect("valid expected field list")
            .expect("request");
        let (head, actual) = serialize_upstream_request_head(&req, "test.invalid", "/");
        assert_eq!(actual, expect, "expectation state: {fields:?}");
        assert_eq!(
            head,
            format!(
                "POST / HTTP/1.1\r\nHost: test.invalid\r\nConnection: close\r\n{forwarded}Content-Length: 4\r\n\r\n"
            )
        );
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_a_pending_upload_aborts_the_unsettled_carrier() {
    let (_peer, mut client) = stream(256);
    let (_origin, up) = tokio::io::duplex(256);
    let mut writer = Writer {
        gate_after: Some(POST.len()),
        ..Writer::default()
    };
    let started = writer.submitted.clone();
    let mut input = b"data".to_vec();
    let mut reader = Reader(up);
    let cancel = CancellationToken::new();
    {
        let exchange = execute_http_exchange_on_upstream(
            &mut client,
            &mut input,
            request(POST, HttpBodyFraming::ContentLength(4)),
            true,
            &mut reader,
            &mut writer,
            None,
            &cancel,
            &[],
        );
        tokio::pin!(exchange);
        tokio::select! {
            biased;
            _ = &mut exchange => panic!("blocked upload completed without its gate"),
            () = started.cancelled() => {}
            () = tokio::time::sleep(BOUND) => panic!("payload did not start"),
        }
    }
    assert!(
        writer.aborted.is_cancelled(),
        "dropped exchange abandoned its carrier"
    );
    assert!(!writer.finishing.is_cancelled());
    assert!(!writer.closing.is_cancelled());
    assert_eq!(writer.bytes, POST);
}

#[tokio::test(start_paused = true)]
async fn cancellation_after_the_final_reply_still_interrupts_carrier_retirement() {
    let (mut peer, mut client) = stream(256);
    let (mut origin, up) = tokio::io::duplex(256);
    let mut writer = Writer {
        stall_close: true,
        ..Writer::default()
    };
    let started = writer.closing.clone();
    let cancel = CancellationToken::new();
    let work = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut Vec::new(),
            request(GET, HttpBodyFraming::None),
            true,
            &mut Reader(up),
            &mut writer,
            None,
            &cancel,
            &[],
        )
        .await
    });
    let peer_work = async {
        origin.write_all(RESPONSE).await.expect("reply");
        read_exact(&mut peer, RESPONSE_HEAD).await;
        read_exact(&mut peer, b"data").await;
        started.cancelled().await;
        cancel.cancel();
    };
    let before = Clock::now();
    let (result, ()) = timeout(BOUND, async { tokio::join!(work, peer_work) })
        .await
        .expect("bounded release");
    assert_eq!(
        result.err().expect("cancelled").kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(
        before.elapsed(),
        Duration::ZERO,
        "no virtual timer should be required"
    );
    assert!(writer.aborted.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn upstream_eof_activates_only_the_remaining_direction_idle_limit() {
    let (mut peer, mut client) = stream(256);
    let (mut origin, up) = tokio::io::duplex(256);
    let mut writer = Writer::default();
    let policy = Arc::new(AsyncPolicyMonitor::new(
        None,
        Some(EffectiveStreamTimeouts {
            conn_idle: None,
            uplink_only: Some(Duration::from_secs(8)),
            downlink_only: None,
            udp_idle: None,
            buffer_bytes: 4096,
            live_counters: None,
        }),
    ));
    let work = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut Vec::new(),
            request(POST, HttpBodyFraming::ContentLength(4)),
            true,
            &mut Reader(up),
            &mut writer,
            Some(&policy),
            &CancellationToken::new(),
            &[],
        )
        .await
    });
    let peer_work = async {
        origin
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nok")
            .await
            .expect("close-delimited success");
        origin.shutdown().await.expect("origin EOF");
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire)
            .await
            .expect("read to downstream EOF");
        assert_eq!(wire, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok");
        tokio::time::advance(Duration::from_secs(6)).await;
        peer.write_all(b"x").await.expect("one later byte");
    };
    let before = Clock::now();
    let (result, ()) = timeout(BOUND, async { tokio::join!(work, peer_work) })
        .await
        .expect("must not retain the idle upload");
    assert_eq!(
        result.err().expect("elapsed directional policy").kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert!(
        before.elapsed() >= Duration::from_secs(14),
        "last upload progress must refresh idle"
    );
    assert_eq!(writer.bytes, [POST, b"x"].concat());
    assert!(writer.aborted.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn invalid_upstream_heads_never_publish_success_and_return_a_gateway_error() {
    let advisory = b"HTTP/1.1 103 Early Hints\r\n\r\n";
    let gateway = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    for (reply, expected) in [
        (
            "HTTP/1.1 205 Reset Content\r\nContent-Length: invalid\r\n\r\n",
            io::ErrorKind::InvalidData,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 2,3\r\n\r\n",
            io::ErrorKind::InvalidData,
        ),
        (
            "HTTP/1.1 101 Switching Protocols\r\n\r\n",
            io::ErrorKind::InvalidData,
        ),
        (
            "HTTP/1.1 0205 Reset Content\r\nContent-Length: 0\r\n\r\n",
            io::ErrorKind::InvalidData,
        ),
        ("HTTP/1.1 200", io::ErrorKind::UnexpectedEof),
    ] {
        let (mut peer, mut client) = stream(512);
        let (mut origin, up) = tokio::io::duplex(512);
        let mut writer = Writer::default();
        origin
            .write_all(advisory)
            .await
            .expect("valid informational head");
        origin
            .write_all(reply.as_bytes())
            .await
            .expect("invalid final head");
        origin.shutdown().await.expect("origin closed");
        let result = timeout(BOUND, async {
            execute_http_exchange_on_upstream(
                &mut client,
                &mut Vec::new(),
                request(GET, HttpBodyFraming::None),
                true,
                &mut Reader(up),
                &mut writer,
                None,
                &CancellationToken::new(),
                &[],
            )
            .await
        })
        .await
        .expect("bounded bad response");
        assert_eq!(
            result.err().expect("bad response must fail").kind(),
            expected
        );
        drop(client);
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual)
            .await
            .expect("client response");
        assert_eq!(
            actual,
            [advisory.as_slice(), gateway.as_slice()].concat(),
            "{reply:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn truncated_payload_closes_without_appending_another_final_status() {
    let (mut peer, mut client) = stream(512);
    let (mut origin, up) = tokio::io::duplex(512);
    let mut writer = Writer::default();
    origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nd")
        .await
        .expect("partial final reply");
    origin.shutdown().await.expect("origin ends prematurely");
    let result = timeout(BOUND, async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut Vec::new(),
            request(GET, HttpBodyFraming::None),
            true,
            &mut Reader(up),
            &mut writer,
            None,
            &CancellationToken::new(),
            &[],
        )
        .await
    })
    .await
    .expect("aborted transfer");
    assert_eq!(
        result
            .err()
            .expect("must not accept a truncated reply")
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    drop(client);
    let mut actual = Vec::new();
    peer.read_to_end(&mut actual)
        .await
        .expect("client response");
    assert_eq!(actual, [RESPONSE_HEAD, b"d"].concat());
}
