// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Receive-window regression tests for the production XHTTP H2 server
//! connection: the advertised first flight and connection-level credit
//! isolation between concurrent upload streams.

use tokio::sync::Notify;

use super::*;

const RFC_DEFAULT_WINDOW_SIZE: u32 = 65_535;
const EXPECTED_STREAM_RECEIVE_WINDOW: u32 = 1_048_576;
const EXPECTED_CONNECTION_RECEIVE_WINDOW: u32 = 4_194_304;
const EXPECTED_CONNECTION_WINDOW_INCREMENT: u32 = 4_128_769;
const H2_FRAME_TYPE_SETTINGS: u8 = 0x4;
const H2_FRAME_TYPE_WINDOW_UPDATE: u8 = 0x8;
const H2_FLAG_ACK: u8 = 0x1;
const H2_SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
const H2_WINDOW_INCREMENT_MASK: u32 = 0x7fff_ffff;
const MAX_FIRST_FLIGHT_FRAMES: usize = 4;

const HELD_UPLOAD_BYTES: usize = 1 << 20;
const SIBLING_UPLOAD_BYTES: usize = 256 * 1024;
const HELD_UPLOAD_PATH: &str = "/xhttp/held-upload-session";
const SIBLING_UPLOAD_PATH: &str = "/xhttp/sibling-upload-session";
/// Generous bound separating bounded progress from permanent starvation.
const SIBLING_PROGRESS_DEADLINE: Duration = Duration::from_secs(15);

#[derive(Debug, Eq, PartialEq)]
enum UploadEvent {
    HeldStreamFilled {
        received: usize,
        used_capacity: usize,
        available_capacity: isize,
    },
    SiblingStreamDrained {
        received: usize,
    },
    HeldStreamDrained {
        received: usize,
    },
}

fn stream_up_plan() -> XhttpPlan {
    native_inbound_xhttp(r#"{"path":"/xhttp/","mode":"stream-up"}"#)
}

fn upload_request(path: &str, length: usize) -> Request<()> {
    let mut upload = request(Method::POST, path);
    upload
        .headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from(length));
    upload
}

/// Reads the whole request body without releasing any flow-control capacity,
/// so every received byte stays charged against both receive windows.
async fn receive_without_releasing(body: &mut h2::RecvStream) -> Result<usize, String> {
    let mut received = 0_usize;
    while let Some(next) = body.data().await {
        received += next.map_err(|error| error.to_string())?.len();
    }
    Ok(received)
}

fn send_no_content(respond: &mut h2::server::SendResponse<Bytes>) -> Result<(), String> {
    let response = Response::builder()
        .status(StatusCode::NO_CONTENT)
        .body(())
        .map_err(|error| error.to_string())?;
    respond
        .send_response(response, true)
        .map(drop)
        .map_err(|error| error.to_string())
}

#[tokio::test(flavor = "current_thread")]
async fn server_first_flight_advertises_stream_and_connection_receive_windows() {
    let cancellation = CancellationToken::new();
    let service = XhttpH2ConnectionService::spawn(&plan(), cancellation.clone())
        .expect("XHTTP H2 connection service must build from the test plan");
    let (mut client_io, server_io) = duplex(64 * 1024);
    let server = tokio::spawn(async move {
        service
            .serve(server_io, |_legacy| async { Ok::<(), String>(()) })
            .await
    });

    client_io
        .write_all(CLIENT_CONNECTION_PREFACE)
        .await
        .expect("client connection preface write failed");
    client_io
        .write_all(EMPTY_SETTINGS_FRAME)
        .await
        .expect("client SETTINGS write failed");
    client_io
        .flush()
        .await
        .expect("client preface flush failed");

    let mut observed_frames = Vec::new();
    let mut initial_window_size = None;
    let mut connection_window_increment = None;
    while observed_frames.len() < MAX_FIRST_FLIGHT_FRAMES
        && (initial_window_size.is_none() || connection_window_increment.is_none())
    {
        let (kind, flags, stream_id, payload) = read_raw_frame(&mut client_io).await;
        observed_frames.push((kind, flags, stream_id, payload.len()));
        match (kind, stream_id) {
            (H2_FRAME_TYPE_SETTINGS, 0) if flags & H2_FLAG_ACK == 0 => {
                initial_window_size = decode_settings(&payload)
                    .get(&H2_SETTINGS_INITIAL_WINDOW_SIZE)
                    .copied();
            }
            (H2_FRAME_TYPE_WINDOW_UPDATE, 0) => {
                let increment: [u8; 4] = payload
                    .as_slice()
                    .try_into()
                    .expect("connection WINDOW_UPDATE payload must be exactly four bytes");
                connection_window_increment =
                    Some(u32::from_be_bytes(increment) & H2_WINDOW_INCREMENT_MASK);
            }
            _ => {}
        }
    }

    cancellation.cancel();
    drop(client_io);
    let server_result = timeout(TEST_TIMEOUT, server)
        .await
        .expect("XHTTP H2 server did not stop after cancellation")
        .expect("XHTTP H2 server task panicked");
    report_from(server_result);

    assert_eq!(
        observed_frames
            .first()
            .map(|frame| (frame.0, frame.1 & H2_FLAG_ACK, frame.2)),
        Some((H2_FRAME_TYPE_SETTINGS, 0, 0)),
        "the server connection preface must start with a non-ACK SETTINGS frame; observed {observed_frames:?}"
    );
    assert_eq!(
        initial_window_size,
        Some(EXPECTED_STREAM_RECEIVE_WINDOW),
        "SETTINGS_INITIAL_WINDOW_SIZE must advertise the per-stream receive window; observed {observed_frames:?}"
    );
    assert_eq!(
        connection_window_increment,
        Some(EXPECTED_CONNECTION_WINDOW_INCREMENT),
        "the stream 0 WINDOW_UPDATE must raise the connection receive window; observed {observed_frames:?}"
    );
    assert_eq!(
        RFC_DEFAULT_WINDOW_SIZE.checked_add(EXPECTED_CONNECTION_WINDOW_INCREMENT),
        Some(EXPECTED_CONNECTION_RECEIVE_WINDOW)
    );
    assert_eq!(
        DEFAULT_H2_STREAM_RECEIVE_WINDOW_SIZE,
        EXPECTED_STREAM_RECEIVE_WINDOW
    );
    assert_eq!(
        DEFAULT_H2_CONNECTION_RECEIVE_WINDOW_SIZE,
        EXPECTED_CONNECTION_RECEIVE_WINDOW
    );
}

#[tokio::test(flavor = "current_thread")]
async fn unconsumed_full_stream_window_does_not_starve_a_sibling_upload() {
    let (events, mut event_receiver) = mpsc::unbounded_channel();
    let release_held = Arc::new(Notify::new());
    let handler_release = Arc::clone(&release_held);
    let mut h2 = H2Harness::spawn(&stream_up_plan(), move |legacy| {
        let events = events.clone();
        let release = Arc::clone(&handler_release);
        async move {
            let (_, mut request, mut respond, _) = legacy.into_parts();
            if request.uri().path() == HELD_UPLOAD_PATH {
                let body = request.body_mut();
                let received = receive_without_releasing(body).await?;
                let flow = body.flow_control();
                events
                    .send(UploadEvent::HeldStreamFilled {
                        received,
                        used_capacity: flow.used_capacity(),
                        available_capacity: flow.available_capacity(),
                    })
                    .map_err(|_| "upload event receiver closed".to_owned())?;
                release.notified().await;
                body.flow_control()
                    .release_capacity(received)
                    .map_err(|error| error.to_string())?;
                events
                    .send(UploadEvent::HeldStreamDrained { received })
                    .map_err(|_| "upload event receiver closed".to_owned())?;
            } else {
                let received = collect_recv_stream(request.body_mut()).await?.len();
                events
                    .send(UploadEvent::SiblingStreamDrained { received })
                    .map_err(|_| "upload event receiver closed".to_owned())?;
            }
            send_no_content(&mut respond)
        }
    })
    .await;

    // Fill the entire per-stream receive window of the held stream. The server
    // reads the body but deliberately releases no capacity yet.
    let mut ready = timeout(TEST_TIMEOUT, h2.sender.clone().ready())
        .await
        .expect("held upload request readiness timed out")
        .expect("held upload request readiness failed");
    let (held_response, held_stream) = ready
        .send_request(upload_request(HELD_UPLOAD_PATH, HELD_UPLOAD_BYTES), false)
        .expect("held upload request could not be opened");
    timeout(
        TEST_TIMEOUT,
        send_body(held_stream, Bytes::from(vec![0xa5; HELD_UPLOAD_BYTES])),
    )
    .await
    .expect("held upload did not fit the advertised stream receive window")
    .expect("held upload send failed");
    let filled = timeout(TEST_TIMEOUT, event_receiver.recv())
        .await
        .expect("server did not report the filled held stream")
        .expect("upload event channel closed before the held stream filled");
    assert_eq!(
        filled,
        UploadEvent::HeldStreamFilled {
            received: HELD_UPLOAD_BYTES,
            used_capacity: HELD_UPLOAD_BYTES,
            available_capacity: 0,
        },
        "the held stream must hold its full receive window as unreleased credit"
    );

    // With the held stream still charging its full window against the
    // connection, a sibling upload on the same connection must still progress.
    let sibling_response = timeout(
        SIBLING_PROGRESS_DEADLINE,
        h2.exchange(
            upload_request(SIBLING_UPLOAD_PATH, SIBLING_UPLOAD_BYTES),
            Bytes::from(vec![0x5a; SIBLING_UPLOAD_BYTES]),
        ),
    )
    .await
    .unwrap_or_else(|elapsed| {
        panic!(
            "sibling upload starved by connection-level receive credit after {elapsed}; held stream state {filled:?}"
        )
    })
    .expect("sibling upload exchange failed");
    assert_eq!(sibling_response.status(), StatusCode::NO_CONTENT);
    let sibling_drained = timeout(TEST_TIMEOUT, event_receiver.recv())
        .await
        .expect("server did not report the drained sibling stream")
        .expect("upload event channel closed before the sibling stream drained");
    assert_eq!(
        sibling_drained,
        UploadEvent::SiblingStreamDrained {
            received: SIBLING_UPLOAD_BYTES,
        }
    );

    release_held.notify_one();
    let held_response = timeout(TEST_TIMEOUT, held_response)
        .await
        .expect("held upload response timed out after release")
        .expect("held upload response failed");
    assert_eq!(held_response.status(), StatusCode::NO_CONTENT);
    let held_drained = timeout(TEST_TIMEOUT, event_receiver.recv())
        .await
        .expect("server did not report the drained held stream")
        .expect("upload event channel closed before the held stream drained");
    assert_eq!(
        held_drained,
        UploadEvent::HeldStreamDrained {
            received: HELD_UPLOAD_BYTES,
        }
    );

    let report = h2.stop().await;
    assert_eq!(report.accepted_requests(), 2);
    assert_eq!(report.completed_requests(), 2);
    assert_eq!(report.legacy_requests(), 2);
    assert_eq!(report.legacy_failures(), 0);
}

#[test]
fn aligned_h2_data_frame_floor_matches_encoder_and_producer_consistently() {
    assert_eq!(aligned_h2_data_frame_bytes(None), None);
    assert_eq!(aligned_h2_data_frame_bytes(Some(0)), None);
    assert_eq!(aligned_h2_data_frame_bytes(Some(64)), None);
    assert_eq!(aligned_h2_data_frame_bytes(Some(264)), None);
    assert_eq!(aligned_h2_data_frame_bytes(Some(265)), Some(256));
    assert_eq!(aligned_h2_data_frame_bytes(Some(16_383)), Some(16_374));
    assert_eq!(aligned_h2_data_frame_bytes(Some(16_384)), Some(16_375));
}
