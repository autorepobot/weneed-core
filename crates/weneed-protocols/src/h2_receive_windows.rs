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
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(10), conn_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(10), server_task).await;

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
}
