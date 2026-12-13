// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use bytes::Bytes;
use std::io::Cursor;
use weneed_protocols::vless_raw_state::{VlessRawFailureKind, VlessRawPhase};

async fn wait_for_report(control: &CoreControl) {
    tokio::time::timeout(WAIT, async {
        while control.native_raw_socks_snapshot().unwrap().tasks_joined == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("HTTP/2 client did not finish independently");
}

async fn run_stream_response(fault: Response, pipelined: bool) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
    let socks = reservation.local_addr().unwrap();
    let mut cfg = config(socks, &json!({"uuid":UUID}));
    let out = &mut cfg["outbound"][0];
    out["server"]["port"] = json!(address.port());
    out["transport"]["settings"] = json!({
        "path":"/xhttp/", "host":"test.example", "httpVersion":"h2", "mode":"stream-one"
    });
    let prepared = prepare_core(&cfg);
    drop(reservation);
    let cl = prepared.start().unwrap();
    let control = cl.control();
    let generator = tokio::task::spawn_blocking(move || socks_exchange(socks, pipelined, true));

    let (socket, _) = tokio::time::timeout(WAIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut parent = h2::server::handshake(socket).await.unwrap();
    let (mut request, mut respond) = tokio::time::timeout(WAIT, parent.accept())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(request.method(), http::Method::POST);
    let driver = tokio::spawn(async move {
        while let Some(next) = parent.accept().await {
            if let Ok((req, _)) = next {
                panic!("unexpected second XHTTP request: {}", req.uri().path());
            }
        }
    });

    // Withhold even the HTTP response headers until the original request has
    // delivered its complete payload and END_STREAM.
    let mut upload = Vec::new();
    tokio::time::timeout(WAIT, async {
        while let Some(frame) = request.body_mut().data().await {
            let bytes = frame.unwrap();
            request
                .body_mut()
                .flow_control()
                .release_capacity(bytes.len())
                .unwrap();
            upload.extend_from_slice(&bytes);
            assert!(upload.len() < 1024);
        }
    })
    .await
    .expect("client waited for a response before uploading");
    let mut body = Cursor::new(upload.as_slice());
    let header = weneed_vless_wire::decode_request(&mut body).unwrap();
    assert_eq!(header.destination.unwrap().port, 443);
    assert_eq!(
        &upload[usize::try_from(body.position()).unwrap()..],
        PAYLOAD
    );
    match fault {
        Response::Cancel => assert!(control.cancel_native_raw_session(1)),
        Response::Timeout => {}
        _ => {
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(Bytes::from(response_bytes(fault)), true)
                .unwrap();
        }
    }
    wait_for_report(&control).await;
    drop(respond);
    drop(request);
    assert_eq!(
        generator.await.unwrap(),
        if fault == Response::Valid { REPLY } else { &[] }
    );
    let results = control.drain_native_raw_socks_sessions();
    let [record] = results.as_slice() else {
        panic!("expected exactly one SOCKS result")
    };
    assert_stream_report(&record.report, fault, pipelined);
    let terminal = cl.shutdown().unwrap();
    assert_eq!(terminal.dispatcher().established(), 1);
    assert!(terminal.native_raw_socks().unwrap().resource_cleanup_clean);
    tokio::time::timeout(WAIT, driver)
        .await
        .expect("H2 parent remained live")
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(15), listener.accept())
            .await
            .is_err()
    );
}

fn assert_stream_report(
    report: &weneed_runtime::AsyncRawSocksSessionReport,
    fault: Response,
    pipelined: bool,
) {
    assert_eq!(
        report.connect_reply,
        Some(weneed_socks_wire::SocksReplyCode::Succeeded)
    );
    assert!(report.protocol_session_id.is_none() && !report.protocol_session_id_omitted);
    assert_eq!(
        report.io.response_validated_at.is_some(),
        fault == Response::Valid
    );
    assert_eq!(report.counters.uplink.committed_bytes, PAYLOAD.len() as u64);
    assert_eq!(report.io.payload_write_accepted_bytes, PAYLOAD.len() as u64);
    assert_eq!(
        report.counters.downlink.committed_bytes,
        if fault == Response::Valid {
            REPLY.len() as u64
        } else {
            0
        }
    );
    assert_eq!(
        report.counters.pipeline_committed,
        if pipelined { PAYLOAD.len() } else { 0 }
    );
    assert!(matches!(
        report.upload_end,
        Some(weneed_runtime::VlessRawUploadEnd::XhttpRequestBodyFinished { .. })
    ));
    match fault {
        Response::Valid => assert!(report.result.is_ok() && report.io.first_failure.is_none()),
        Response::Malformed | Response::Timeout | Response::Addons => {
            let error = report.io.first_failure.unwrap();
            assert_eq!(error.phase, VlessRawPhase::ResponseHeader);
            let kind = match fault {
                Response::Malformed => VlessRawFailureKind::VlessVersion(1),
                Response::Timeout => VlessRawFailureKind::Deadline,
                _ => VlessRawFailureKind::UnexpectedAddons,
            };
            assert_eq!(error.kind, kind);
            assert!(report.timings.cancellation_observed.is_none());
        }
        Response::Eof => assert!(report.io.first_failure.is_some()),
        Response::Cancel => {
            assert_eq!(
                report.result,
                Ok(weneed_runtime::AsyncRawSocksSessionTermination::Cancelled),
                "stream cancellation did not reach the relay: {:?}",
                report.io.first_failure
            );
            assert!(report.timings.cancellation_observed.is_some());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streaming_upload_precedes_response_and_failure_never_replays() {
    for pipelined in [false, true] {
        for fault in [
            Response::Valid,
            Response::Eof,
            Response::Malformed,
            Response::Addons,
            Response::Timeout,
            Response::Cancel,
        ] {
            eprintln!("H2 stream-one pipelined={pipelined} response={fault:?}");
            run_stream_response(fault, pipelined).await;
        }
    }
}
