// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{IoState, ProbeIo, adapter, add_wire, established};
use crate::xhttp_h1_close::{PeerEnd, Shutdown};
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use weneed_stream_transport::reality_async::direct_tests::make_test_reality_ktls_state;
use weneed_stream_transport::reality_async::{
    RustlsAsyncStream, TlsFailureOperation, TlsFailureSource,
};
use weneed_transport_core::PhysicalRealityClientConnection;

fn userspace(
    state: &Arc<Mutex<IoState>>,
) -> RustlsAsyncStream<PhysicalRealityClientConnection, ProbeIo> {
    RustlsAsyncStream::from_test_ktls_state(
        ProbeIo(Arc::clone(state)),
        make_test_reality_ktls_state(None),
        false,
    )
}

#[tokio::test(start_paused = true)]
async fn userspace_handoff_distinguishes_partial_records_from_a_missing_notification() {
    let header_and_byte = [23, 3, 3, 0, 18, 0];
    for length in [1, 4, 5, 6, 0] {
        let state = Arc::new(Mutex::new(IoState::default()));
        let mut tls = userspace(&state);
        add_wire(&state, header_and_byte[..length].to_vec(), true);
        let mut close = Shutdown::new(Duration::from_secs(5), true);
        let result = poll_fn(|cx| close.poll(cx, &mut tls)).await;
        let facts = tls.closure_snapshot();
        assert!(facts.local_close_notify_flushed_at.is_some());
        assert!(facts.local_shutdown_at.is_some());
        assert!(facts.peer_close_notify_at.is_none());
        let failure = facts.first_failure.expect("unnotified EOF");
        assert_eq!(failure.operation, TlsFailureOperation::ReadPlaintext);
        if length == 0 {
            assert_eq!(failure.source, TlsFailureSource::MissingCloseNotify);
            assert_eq!(
                result.expect("complete record boundary"),
                PeerEnd::Disconnect(io::ErrorKind::UnexpectedEof),
            );
        } else {
            assert_eq!(failure.source, TlsFailureSource::TruncatedRecord, "prefix {length}");
            assert_eq!(result.expect_err("partial TLS record").kind(), io::ErrorKind::UnexpectedEof);
        }
    }
}

fn inject_socket_error(state: &Mutex<IoState>) {
    state.lock().expect("I/O state").read_error = Some(io::Error::new(
        io::ErrorKind::UnexpectedEof, "carrier EOF without a TLS observation",
    ));
}

fn require_socket_error(result: io::Result<PeerEnd>, source: TlsFailureSource) {
    let error = result.expect_err("a carrier error must not be accepted as a missing TLS alert");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(error.to_string(), "carrier EOF without a TLS observation");
    assert_eq!(source, TlsFailureSource::Io);
}

#[tokio::test(start_paused = true)]
async fn userspace_handoff_keeps_an_underlying_read_error_unclassified() {
    let state = Arc::new(Mutex::new(IoState::default()));
    let mut tls = userspace(&state);
    inject_socket_error(&state);
    let mut close = Shutdown::new(Duration::from_secs(5), true);
    let result = poll_fn(|cx| close.poll(cx, &mut tls)).await;
    require_socket_error(result, tls.closure_snapshot().first_failure.expect("read error").source);
}

#[tokio::test(start_paused = true)]
async fn raw_client_never_relabels_an_underlying_read_error_as_a_tls_boundary() {
    let (client, _server) = established();
    let (mut tls, state, _facts) = adapter(client);
    inject_socket_error(&state);
    let mut close = Shutdown::new(Duration::from_secs(5), true);
    let result = poll_fn(|cx| close.poll(cx, &mut tls)).await;
    let failure = tls.closure_snapshot().first_failure.expect("read error");
    assert_eq!(failure.operation, TlsFailureOperation::Read);
    require_socket_error(result, failure.source);
}
