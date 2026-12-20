// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Default HTTP/2 flow-control receive windows for data-plane clients and server carriers.

/// Per-stream initial HTTP/2 receive window (`2 MiB`) advertised by data-plane clients.
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
pub(crate) const DATA_PLANE_CLIENT_INITIAL_STREAM_WINDOW_BYTES: u32 = 2 * 1024 * 1024;

/// Connection-level HTTP/2 receive window (`4 MiB`) advertised by data-plane clients.
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
pub(crate) const DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
const _: () = assert!(
    DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES
        > DATA_PLANE_CLIENT_INITIAL_STREAM_WINDOW_BYTES
);

/// Largest HTTP/2 flow-control window, `2^31 - 1` octets (RFC 9113 Section 6.9.1).
#[cfg(feature = "transport-grpc")]
pub(crate) const MAX_FLOW_CONTROL_WINDOW_BYTES: u32 = (1 << 31) - 1;

#[cfg(feature = "transport-grpc")]
const _: () =
    assert!(DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES <= MAX_FLOW_CONTROL_WINDOW_BYTES);

/// Per-stream initial HTTP/2 receive window (`1 MiB`) advertised by data-plane server carriers.
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
pub(crate) const DATA_PLANE_SERVER_INITIAL_STREAM_WINDOW_BYTES: u32 = 1024 * 1024;

/// Connection-level HTTP/2 receive window (`4 MiB`) advertised by data-plane server carriers.
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
pub(crate) const DATA_PLANE_SERVER_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
const _: () = assert!(
    DATA_PLANE_SERVER_INITIAL_CONNECTION_WINDOW_BYTES
        > DATA_PLANE_SERVER_INITIAL_STREAM_WINDOW_BYTES
);

/// Applies data-plane client HTTP/2 receive windows (`2 MiB` stream, `4 MiB` connection),
/// disables server push, and rejects server-initiated streams on `builder`.
#[cfg(any(feature = "transport-xhttp", feature = "transport-legacy-http"))]
pub(crate) fn configure_data_plane_client(
    builder: &mut h2::client::Builder,
) -> &mut h2::client::Builder {
    builder
        .initial_window_size(DATA_PLANE_CLIENT_INITIAL_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES)
        .enable_push(false)
        .max_concurrent_streams(0)
}

/// Connection-level receive window for a client whose per-stream window is configurable.
///
/// Returns `2 * stream_window`, raised to at least the `4 MiB` data-plane client default and
/// capped at the HTTP/2 maximum of `2^31 - 1`. The result is strictly larger than
/// `stream_window` for every positive `stream_window` below `2^31 - 1`, and equal to it only
/// at that cap, which RFC 9113 permits.
#[cfg(feature = "transport-grpc")]
pub(crate) fn client_connection_window_for_stream_window(stream_window: u32) -> u32 {
    // Both bounds are constants with `min <= max` (asserted above), so `clamp` cannot panic.
    stream_window.saturating_mul(2).clamp(
        DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES,
        MAX_FLOW_CONTROL_WINDOW_BYTES,
    )
}

/// Applies data-plane server HTTP/2 receive windows (`1 MiB` stream, `4 MiB` connection)
/// on `builder`.
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
pub(crate) fn configure_data_plane_server(
    builder: &mut h2::server::Builder,
) -> &mut h2::server::Builder {
    builder
        .initial_window_size(DATA_PLANE_SERVER_INITIAL_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(DATA_PLANE_SERVER_INITIAL_CONNECTION_WINDOW_BYTES)
}

/// HTTP/2 frame header size in bytes (RFC 9113 Section 4.1).
pub(crate) const H2_FRAME_HEADER_BYTES: usize = 9;
/// Minimum local HTTP/2 send frame cap matching `vendor/h2`'s safe encoding floor.
const MIN_ALIGNED_H2_SEND_FRAME_BYTES: usize = 256;

/// Computes the local HTTP/2 outgoing DATA frame payload cap that keeps one
/// framed H2 record within an outer TLS record's plaintext budget.
/// Returns `None` for plaintext carriers (no outer TLS record budget) or
/// abnormally tiny record budgets below `MIN_ALIGNED_H2_SEND_FRAME_BYTES + 9`.
#[must_use]
pub(crate) fn h2_max_send_frame_for_record_budget(
    effective_max_plaintext: Option<usize>,
) -> Option<u32> {
    let limit = effective_max_plaintext?;
    let payload = limit.checked_sub(H2_FRAME_HEADER_BYTES)?;
    if payload < MIN_ALIGNED_H2_SEND_FRAME_BYTES {
        return None;
    }
    u32::try_from(payload).ok()
}

/// Computes the aligned H2 DATA payload size as `usize` for producer chunking.
#[must_use]
pub(crate) fn h2_aligned_data_payload(effective_max_plaintext: Option<usize>) -> Option<usize> {
    h2_max_send_frame_for_record_budget(effective_max_plaintext)
        .and_then(|value| usize::try_from(value).ok())
}

#[cfg(test)]
#[path = "h2_receive_windows/open_order.rs"]
mod open_order;

#[cfg(test)]
mod frame_budget_tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[cfg(feature = "test-support")]
    fn drive_in_memory_tls_handshake(
        client: &mut rustls::ClientConnection,
        server: &mut rustls::ServerConnection,
    ) {
        for _ in 0..32 {
            let mut progressed = false;
            let mut buf = Vec::new();
            if client.wants_write() {
                client.write_tls(&mut buf).expect("client write_tls");
                if !buf.is_empty() {
                    let mut cursor = io::Cursor::new(&buf);
                    server.read_tls(&mut cursor).expect("server read_tls");
                    server
                        .process_new_packets()
                        .expect("server process_new_packets");
                    progressed = true;
                }
            }
            buf.clear();
            if server.wants_write() {
                server.write_tls(&mut buf).expect("server write_tls");
                if !buf.is_empty() {
                    let mut cursor = io::Cursor::new(&buf);
                    client.read_tls(&mut cursor).expect("client read_tls");
                    client
                        .process_new_packets()
                        .expect("client process_new_packets");
                    progressed = true;
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return;
            }
            assert!(progressed, "in-memory TLS handshake stalled");
        }
        panic!("in-memory TLS handshake exceeded iteration limit");
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn rustls_effective_max_plaintext_tracks_default_fragment_and_rfc8449_limits() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cert = rcgen::generate_simple_self_signed(vec!["loopback.test".to_owned()])
            .expect("generate self-signed cert");
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).expect("add test root cert");

        let make_client = || {
            let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .expect("tls13/tls12 versions")
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            cfg = cfg.with_client_hello_profile(weneed_tls_certs::browser_tls::profile(
                weneed_config_adapter::BrowserFingerprint::Firefox148,
            ));
            Arc::new(cfg)
        };
        let make_server = |limit: Option<u16>| {
            let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13 versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
                .expect("server config");
            cfg.record_size_limit = limit;
            Arc::new(cfg)
        };
        let name = || {
            rustls::pki_types::ServerName::try_from("loopback.test").expect("server name")
        };

        let default_client =
            rustls::ClientConnection::new(make_client(), name()).expect("default client");
        assert_eq!(default_client.effective_max_plaintext(), 16_384);

        let mut custom_cfg = (*make_client()).clone();
        custom_cfg.max_fragment_size = Some(4_101);
        let custom_client =
            rustls::ClientConnection::new(Arc::new(custom_cfg), name()).expect("custom fragment client");
        assert_eq!(custom_client.effective_max_plaintext(), 4_096);

        let mut client_4000 =
            rustls::ClientConnection::new(make_client(), name()).expect("client 0x4000");
        let mut server_4000 =
            rustls::ServerConnection::new(make_server(Some(0x4000))).expect("server 0x4000");
        drive_in_memory_tls_handshake(&mut client_4000, &mut server_4000);
        assert_eq!(client_4000.effective_max_plaintext(), 16_383);

        let mut client_4001 =
            rustls::ClientConnection::new(make_client(), name()).expect("client 0x4001");
        let mut server_4001 =
            rustls::ServerConnection::new(make_server(Some(0x4001))).expect("server 0x4001");
        drive_in_memory_tls_handshake(&mut client_4001, &mut server_4001);
        assert_eq!(client_4001.effective_max_plaintext(), 16_384);
    }

    struct RecordingVectoredIo {
        inner: tokio::io::DuplexStream,
        write_sizes: Arc<Mutex<Vec<usize>>>,
        captured_bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for RecordingVectoredIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for RecordingVectoredIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &res {
                self.write_sizes.lock().expect("lock sizes").push(*n);
                if let Some(chunk) = buf.get(..*n) {
                    self.captured_bytes
                        .lock()
                        .expect("lock bytes")
                        .extend_from_slice(chunk);
                }
            }
            res
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut combined = Vec::new();
            for slice in bufs {
                combined.extend_from_slice(slice);
            }
            let res = Pin::new(&mut self.inner).poll_write(cx, &combined);
            if let Poll::Ready(Ok(n)) = &res {
                self.write_sizes.lock().expect("lock sizes").push(*n);
                if let Some(chunk) = combined.get(..*n) {
                    self.captured_bytes
                        .lock()
                        .expect("lock bytes")
                        .extend_from_slice(chunk);
                }
            }
            res
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn h2_max_send_frame_size_preserves_local_settings_ignores_larger_peer_settings_and_bounds_control_plus_data()
     {
        let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
        let write_sizes = Arc::new(Mutex::new(Vec::new()));
        let captured_bytes = Arc::new(Mutex::new(Vec::new()));
        let client_io = RecordingVectoredIo {
            inner: client_raw,
            write_sizes: Arc::clone(&write_sizes),
            captured_bytes: Arc::clone(&captured_bytes),
        };
        let payload = vec![0x42_u8; 40_000];
        let expected_payload = payload.clone();

        let server_task = tokio::spawn(async move {
            let mut builder = h2::server::Builder::new();
            builder.max_frame_size(32_768);
            let mut conn = builder
                .handshake::<_, Bytes>(server_raw)
                .await
                .expect("server handshake");
            let (req, mut respond) = conn
                .accept()
                .await
                .expect("accept option")
                .expect("accept request");
            let mut body = req.into_body();
            let serve_req = async {
                let mut received = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.expect("data chunk");
                    received.extend_from_slice(&chunk);
                    body.flow_control()
                        .release_capacity(chunk.len())
                        .expect("release capacity");
                }
                assert_eq!(received, expected_payload);
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(())
                    .expect("response");
                respond.send_response(resp, true).expect("send response");
            };
            tokio::join!(serve_req, async {
                while let Some(next) = conn.accept().await {
                    next.expect("connection ok");
                }
            });
        });

        let mut client_builder = h2::client::Builder::new();
        client_builder.max_send_frame_size(16_375);
        let (mut sender, mut conn) = client_builder
            .handshake::<_, Bytes>(client_io)
            .await
            .expect("client handshake");
        let mut ping_pong = conn.ping_pong().expect("ping_pong handle");
        let conn_task = tokio::spawn(conn);

        // Wait for server SETTINGS (max_frame_size = 32_768) round-trip before sending data.
        ping_pong
            .ping(h2::Ping::opaque())
            .await
            .expect("settings round-trip ping");

        // Queue another control PING right before sending 40_000 bytes of DATA.
        let _ = ping_pong.send_ping(h2::Ping::opaque());
        sender = sender.ready().await.expect("sender ready");
        let req = http::Request::post("https://loopback.test/upload")
            .body(())
            .expect("request");
        let (resp_fut, mut stream) = sender.send_request(req, false).expect("send request");
        stream.reserve_capacity(payload.len());
        let mut offset = 0_usize;
        while offset < payload.len() {
            let cap = std::future::poll_fn(|cx| stream.poll_capacity(cx))
                .await
                .expect("capacity option")
                .expect("capacity result");
            let take = cap.min(payload.len() - offset);
            let end = offset + take;
            stream
                .send_data(
                    Bytes::copy_from_slice(&payload[offset..end]),
                    end == payload.len(),
                )
                .expect("send data");
            offset = end;
        }

        let resp = tokio::time::timeout(Duration::from_secs(10), resp_fut)
            .await
            .expect("response timeout")
            .expect("response result");
        assert_eq!(resp.status(), http::StatusCode::OK);
        drop(resp);
        drop(stream);
        drop(ping_pong);
        drop(sender);
        tokio::time::timeout(Duration::from_secs(10), conn_task)
            .await
            .expect("client conn join timeout")
            .expect("client conn join")
            .expect("client conn clean exit");
        tokio::time::timeout(Duration::from_secs(10), server_task)
            .await
            .expect("server join timeout")
            .expect("server join");

        let sizes = write_sizes.lock().expect("lock sizes").clone();
        assert!(!sizes.is_empty(), "expected recorded client writes");
        for size in &sizes {
            assert!(
                *size <= 16_384,
                "client H2 write exceeded 16384-byte TLS record budget: {size} (all={sizes:?})"
            );
        }

        let wire = captured_bytes.lock().expect("lock bytes").clone();
        assert!(wire.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        let settings_hdr = &wire[24..33];
        assert_eq!(settings_hdr[3], 0x04, "first client frame must be SETTINGS");
        let settings_len = usize::from(u16::from_be_bytes([settings_hdr[1], settings_hdr[2]]));
        let settings_payload = &wire[33..33 + settings_len];
        for entry in settings_payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([entry[0], entry[1]]);
            let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
            assert_ne!(
                (id, val),
                (5, 16_375),
                "local max_send_frame_size must never alter advertised SETTINGS_MAX_FRAME_SIZE"
            );
        }
    }

    #[test]
    fn tiny_outer_record_budgets_skip_h2_send_frame_alignment() {
        assert_eq!(super::h2_max_send_frame_for_record_budget(None), None);
        assert_eq!(super::h2_max_send_frame_for_record_budget(Some(64)), None);
        assert_eq!(super::h2_max_send_frame_for_record_budget(Some(264)), None);
        assert_eq!(
            super::h2_max_send_frame_for_record_budget(Some(265)),
            Some(256)
        );
        assert_eq!(
            super::h2_max_send_frame_for_record_budget(Some(16_383)),
            Some(16_374)
        );
        assert_eq!(
            super::h2_max_send_frame_for_record_budget(Some(16_384)),
            Some(16_375)
        );
    }

    #[tokio::test]
    async fn large_headers_bypass_small_local_data_cap_without_continuations() {
        fn parse_h2_wire_frames(wire: &[u8], skip_preface: bool) -> (Vec<usize>, usize, Vec<usize>) {
            let mut off = if skip_preface {
                assert!(wire.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
                24_usize
            } else {
                0_usize
            };
            let mut headers_lens = Vec::new();
            let mut continuation_count = 0_usize;
            let mut data_lens = Vec::new();
            while off + 9 <= wire.len() {
                let len = ((usize::from(wire[off])) << 16)
                    | ((usize::from(wire[off + 1])) << 8)
                    | usize::from(wire[off + 2]);
                let kind = wire[off + 3];
                match kind {
                    0x00 => data_lens.push(len),
                    0x01 => headers_lens.push(len),
                    0x09 => continuation_count += 1,
                    _ => {}
                }
                off += 9 + len;
            }
            assert_eq!(off, wire.len(), "captured HTTP/2 frames must parse cleanly");
            (headers_lens, continuation_count, data_lens)
        }

        let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
        let client_write_sizes = Arc::new(Mutex::new(Vec::new()));
        let client_captured = Arc::new(Mutex::new(Vec::new()));
        let client_io = RecordingVectoredIo {
            inner: client_raw,
            write_sizes: Arc::clone(&client_write_sizes),
            captured_bytes: Arc::clone(&client_captured),
        };
        let server_write_sizes = Arc::new(Mutex::new(Vec::new()));
        let server_captured = Arc::new(Mutex::new(Vec::new()));
        let server_io = RecordingVectoredIo {
            inner: server_raw,
            write_sizes: Arc::clone(&server_write_sizes),
            captured_bytes: Arc::clone(&server_captured),
        };

        let server_task = tokio::spawn(async move {
            let mut srv_builder = h2::server::Builder::new();
            srv_builder.max_header_list_size(16_384);
            srv_builder.max_send_frame_size(256);
            let mut conn = srv_builder
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("server handshake");
            let (req, mut respond) = conn
                .accept()
                .await
                .expect("accept option")
                .expect("accept request");
            let mut body = req.into_body();
            let serve = async {
                let mut received = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.expect("data chunk");
                    received.extend_from_slice(&chunk);
                    body.flow_control()
                        .release_capacity(chunk.len())
                        .expect("release capacity");
                }
                assert_eq!(received.len(), 1_000);
                let mut resp_builder = http::Response::builder().status(http::StatusCode::OK);
                for idx in 0..40_usize {
                    let name = format!("x-server-header-{idx:02}");
                    let value = format!("s{idx:02}-{}", "fedcba9876543210".repeat(4));
                    resp_builder = resp_builder.header(name, value);
                }
                let resp = resp_builder.body(()).expect("response");
                let mut send_body = respond.send_response(resp, false).expect("send response");
                send_body
                    .send_data(Bytes::from(vec![0xa5_u8; 1_000]), true)
                    .expect("send response data");
            };
            tokio::join!(serve, async {
                while let Some(next) = conn.accept().await {
                    next.expect("connection ok");
                }
            });
        });

        let mut cli_builder = h2::client::Builder::new();
        cli_builder.max_header_list_size(16_384);
        cli_builder.max_send_frame_size(256);
        let (mut sender, conn) = cli_builder
            .handshake::<_, Bytes>(client_io)
            .await
            .expect("client handshake");
        let conn_task = tokio::spawn(conn);

        // > 2.5 KiB of distinct custom headers would require > 8 CONTINUATION frames
        // (and trip peer too_many_continuations) if the 256 B local DATA cap were applied to HEADERS.
        let mut req_builder = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://loopback.test/large-headers");
        for idx in 0..40_usize {
            let name = format!("x-custom-header-{idx:02}");
            let value = format!("v{idx:02}-{}", "abcdef0123456789".repeat(4));
            req_builder = req_builder.header(name, value);
        }
        let req = req_builder.body(()).expect("request");
        sender = sender.ready().await.expect("sender ready");
        let (resp_fut, mut stream) = sender.send_request(req, false).expect("send request");
        stream
            .send_data(Bytes::from(vec![0x5a_u8; 1_000]), true)
            .expect("send data");
        let resp = tokio::time::timeout(Duration::from_secs(10), resp_fut)
            .await
            .expect("response timeout")
            .expect("response result");
        assert_eq!(resp.status(), http::StatusCode::OK);
        let mut resp_body = resp.into_body();
        let mut received_resp = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(10), resp_body.data())
            .await
            .expect("response body timeout")
        {
            let chunk = chunk.expect("response body chunk");
            received_resp.extend_from_slice(&chunk);
            resp_body
                .flow_control()
                .release_capacity(chunk.len())
                .expect("release response capacity");
        }
        assert_eq!(received_resp.len(), 1_000);
        drop(resp_body);
        drop(stream);
        drop(sender);
        tokio::time::timeout(Duration::from_secs(10), conn_task)
            .await
            .expect("client conn join timeout")
            .expect("client conn join")
            .expect("client conn clean exit");
        tokio::time::timeout(Duration::from_secs(10), server_task)
            .await
            .expect("server join timeout")
            .expect("server join");

        for (label, captured, skip_preface) in [
            ("client", &client_captured, true),
            ("server", &server_captured, false),
        ] {
            let wire = captured.lock().expect("lock captured").clone();
            let (headers_lens, continuation_count, data_lens) =
                parse_h2_wire_frames(&wire, skip_preface);
            assert_eq!(
                continuation_count, 0,
                "{label} large HEADERS must not be split into CONTINUATION frames by local DATA cap"
            );
            assert_eq!(headers_lens.len(), 1, "{label} expected one HEADERS frame");
            assert!(
                headers_lens[0] > 256,
                "{label} expected compressed HEADERS > 256 B, got {}",
                headers_lens[0]
            );
            assert!(
                !data_lens.is_empty() && data_lens.iter().all(|&n| n <= 256),
                "{label} every DATA frame must still obey the 256 B local DATA cap: {data_lens:?}"
            );
            assert_eq!(data_lens.iter().sum::<usize>(), 1_000);
        }
    }

    #[tokio::test]
    async fn small_data_followed_by_trailers_and_headers_respects_record_budget() {
        let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
        let write_sizes = Arc::new(Mutex::new(Vec::new()));
        let captured_bytes = Arc::new(Mutex::new(Vec::new()));
        let client_io = RecordingVectoredIo {
            inner: client_raw,
            write_sizes: Arc::clone(&write_sizes),
            captured_bytes: Arc::clone(&captured_bytes),
        };

        let server_task = tokio::spawn(async move {
            let mut srv_builder = h2::server::Builder::new();
            srv_builder.max_header_list_size(16_384);
            let mut conn = srv_builder
                .handshake::<_, Bytes>(server_raw)
                .await
                .expect("server handshake");
            let mut tasks = Vec::new();
            while let Some(next) = conn.accept().await {
                let (req, mut respond) = next.expect("accept request");
                tasks.push(tokio::spawn(async move {
                    let path = req.uri().path().to_owned();
                    let mut body = req.into_body();
                    let mut data = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk.expect("data chunk");
                        data.extend_from_slice(&chunk);
                        body.flow_control()
                            .release_capacity(chunk.len())
                            .expect("release capacity");
                    }
                    if path == "/with-trailers" {
                        assert_eq!(data.len(), 200);
                        let trailers = body
                            .trailers()
                            .await
                            .expect("trailers result")
                            .expect("expected trailers");
                        assert_eq!(trailers.len(), 8);
                    } else {
                        assert_eq!(path, "/sibling-headers");
                        assert_eq!(data, [] as [u8; 0]);
                    }
                    let resp = http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(())
                        .expect("response");
                    respond.send_response(resp, true).expect("send response");
                }));
            }
            assert_eq!(tasks.len(), 2);
            for t in tasks {
                t.await.expect("handler join");
            }
        });

        // 512 B local DATA cap -> 521 B TLS record budget.
        let mut cli_builder = h2::client::Builder::new();
        cli_builder.max_send_frame_size(512);
        let (mut sender, mut conn) = cli_builder
            .handshake::<_, Bytes>(client_io)
            .await
            .expect("client handshake");
        let mut ping_pong = conn.ping_pong().expect("ping_pong");
        let conn_task = tokio::spawn(conn);
        ping_pong
            .ping(h2::Ping::opaque())
            .await
            .expect("handshake ping");

        sender = sender.ready().await.expect("sender ready 1");
        let req1 = http::Request::post("https://loopback.test/with-trailers")
            .body(())
            .expect("req1");
        let (resp1_fut, mut stream1) = sender.send_request(req1, false).expect("send req1");

        // Queue a 200 B DATA frame (< 256 B chain threshold, so copied into FramedWrite::buf)
        // immediately followed by ~360 B of Trailers AND a sibling ~360 B HEADERS frame.
        // Without flushing buffered bytes before HEADERS, 209 B + ~370 B would exceed 521 B.
        let mut trailers = http::HeaderMap::new();
        for idx in 0..8_usize {
            let name = http::header::HeaderName::from_bytes(
                format!("x-trailer-key-{idx:02}").as_bytes(),
            )
            .expect("trailer name");
            let val = http::header::HeaderValue::from_str(&format!(
                "tv{idx:02}-{}",
                "0123456789abcdef".repeat(2)
            ))
            .expect("trailer value");
            trailers.insert(name, val);
        }
        stream1
            .send_data(Bytes::from(vec![0x33_u8; 200]), false)
            .expect("send small data");
        stream1.send_trailers(trailers).expect("send trailers");

        sender = sender.ready().await.expect("sender ready 2");
        let mut req2_builder = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://loopback.test/sibling-headers");
        for idx in 0..8_usize {
            req2_builder = req2_builder.header(
                format!("x-sibling-hdr-{idx:02}"),
                format!("sv{idx:02}-{}", "fedcba9876543210".repeat(2)),
            );
        }
        let req2 = req2_builder.body(()).expect("req2");
        let (resp2_fut, stream2) = sender.send_request(req2, true).expect("send req2");

        let resp1 = tokio::time::timeout(Duration::from_secs(10), resp1_fut)
            .await
            .expect("resp1 timeout")
            .expect("resp1 result");
        assert_eq!(resp1.status(), http::StatusCode::OK);
        let resp2 = tokio::time::timeout(Duration::from_secs(10), resp2_fut)
            .await
            .expect("resp2 timeout")
            .expect("resp2 result");
        assert_eq!(resp2.status(), http::StatusCode::OK);

        drop(resp1);
        drop(resp2);
        drop(stream1);
        drop(stream2);
        drop(ping_pong);
        drop(sender);
        tokio::time::timeout(Duration::from_secs(10), conn_task)
            .await
            .expect("client conn join timeout")
            .expect("client conn join")
            .expect("client conn exit");
        tokio::time::timeout(Duration::from_secs(10), server_task)
            .await
            .expect("server join timeout")
            .expect("server join");

        let sizes = write_sizes.lock().expect("lock sizes").clone();
        assert_ne!(sizes, [] as [usize; 0]);
        for size in &sizes {
            assert!(
                *size <= 521,
                "small DATA + Trailers/HEADERS write exceeded 521-byte record budget: {size} (all={sizes:?})"
            );
        }
        let wire = captured_bytes.lock().expect("lock wire").clone();
        assert!(wire.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
        let mut off = 24_usize;
        let mut continuations = 0_usize;
        let mut headers_max = 0_usize;
        while off + 9 <= wire.len() {
            let len = ((usize::from(wire[off])) << 16)
                | ((usize::from(wire[off + 1])) << 8)
                | usize::from(wire[off + 2]);
            match wire[off + 3] {
                0x01 => headers_max = headers_max.max(len),
                0x09 => continuations += 1,
                _ => {}
            }
            off += 9 + len;
        }
        assert_eq!(off, wire.len());
        assert_eq!(continuations, 0, "headers/trailers must not fragment into CONTINUATION");
        assert!(
            headers_max > 256 && headers_max <= 512,
            "expected > 256 B trailers/headers within 512 B budget, got max={headers_max}"
        );
    }
}
