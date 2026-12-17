// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Review regression; execution status is recorded separately per run.
//! A child module of `raw_server_async_tls_tests.rs`; the
//! existing TLS1.3-only `configs()` and `test_runtime()` are reused unchanged.
//! Reviewed against product HEAD 3f0c2a6040db09f4000980846832f661bf24dbc4.

use super::{BOUND, configs, test_runtime};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::raw_server_async_relay::relay_directions;
use weneed_stream_transport::reality_async::RustlsAsyncStream;

#[derive(Default)]
struct KeepaliveProbe {
    armed: AtomicBool,
    ciphertext_write_pending: AtomicUsize,
    plaintext_accepted: AtomicUsize,
    plaintext_flush_pending: AtomicUsize,
    changed: tokio::sync::Notify,
}

#[derive(Clone, Copy)]
enum ProbeLayer {
    Ciphertext,
    Plaintext,
}

/// Transparent observation only: every poll delegates once to the real I/O.
/// No injected Pending, artificial wake, shortened write, or forced flush.
struct KeepaliveObserved<I> {
    inner: I,
    probe: Arc<KeepaliveProbe>,
    layer: ProbeLayer,
}

impl<I: AsyncRead + Unpin> AsyncRead for KeepaliveObserved<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, output)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for KeepaliveObserved<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(context, input);
        if self.probe.armed.load(Ordering::Acquire) {
            match (self.layer, &result) {
                (ProbeLayer::Ciphertext, Poll::Pending) => {
                    self.probe
                        .ciphertext_write_pending
                        .fetch_add(1, Ordering::AcqRel);
                    self.probe.changed.notify_one();
                }
                (ProbeLayer::Plaintext, Poll::Ready(Ok(accepted))) => {
                    self.probe
                        .plaintext_accepted
                        .fetch_add(*accepted, Ordering::AcqRel);
                    self.probe.changed.notify_one();
                }
                _ => {}
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(context);
        if self.probe.armed.load(Ordering::Acquire)
            && matches!(self.layer, ProbeLayer::Plaintext)
            && result.is_pending()
        {
            self.probe
                .plaintext_flush_pending
                .fetch_add(1, Ordering::AcqRel);
            self.probe.changed.notify_one();
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Full real TLS setup and mandatory bounded cleanup remain in one control"
)]
fn tls_async_keepalive_download_flushes_after_plaintext_acceptance() {
    test_runtime().block_on(async {
        let (client_config, server_config) = configs();
        let (server_transport, client_transport) = tokio::io::duplex(64);
        let probe = Arc::new(KeepaliveProbe::default());
        let server_transport = KeepaliveObserved {
            inner: server_transport,
            probe: Arc::clone(&probe),
            layer: ProbeLayer::Ciphertext,
        };
        let mut server_connection = rustls::ServerConnection::new(server_config).unwrap();
        server_connection.set_buffer_limit(Some(64 * 1024));
        let client_connection = rustls::ClientConnection::new(
            client_config,
            ServerName::try_from("raw-tls.test").unwrap().to_owned(),
        )
        .unwrap();
        let mut server = RustlsAsyncStream::new(server_transport, server_connection);
        let mut peer = RustlsAsyncStream::new(client_transport, client_connection);

        // Both real TLS1.3 peers must finish, including pending handshake
        // ciphertext. No handshake wait can be counted as application proof.
        tokio::time::timeout(BOUND, async {
            tokio::try_join!(
                server.complete_server_handshake(),
                peer.complete_client_handshake(),
            )
        })
        .await
        .expect("bounded real TLS handshake")
        .expect("real TLS handshake succeeded");
        assert_eq!(
            server.negotiated_protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
        );
        assert_eq!(
            peer.negotiated_protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3),
        );
        probe.armed.store(true, Ordering::Release);

        let (mut client_reader, client_writer) = tokio::io::split(server);
        let mut client_writer = KeepaliveObserved {
            inner: client_writer,
            probe: Arc::clone(&probe),
            layer: ProbeLayer::Plaintext,
        };
        let (target_transport, mut target_peer) = tokio::io::duplex(1024);
        let (mut target_reader, mut target_writer) = tokio::io::split(target_transport);
        let observer = RawServerAsyncObserver::new(4, 4);
        let relay_observer = observer.clone();
        let cancellation = CancellationToken::new();
        let relay_cancellation = cancellation.clone();
        let mut relay = tokio::spawn(async move {
            Box::pin(relay_directions(
                &mut client_reader,
                &mut client_writer,
                &mut target_reader,
                &mut target_writer,
                &[],
                None,
                Some(BOUND),
                &relay_cancellation,
                &relay_observer,
            ))
            .await
        });

        let expected = [0x5a_u8; 1024];
        // Do not panic or early-return after spawn until the original relay
        // has been cancelled and joined below. The timeout drops only this
        // observation, never the original relay future/JoinHandle.
        let observation = tokio::time::timeout(BOUND, async {
            target_peer.write_all(&expected).await?;
            loop {
                // notify_one retains a permit across a check/await race.
                // This sole waiter always rechecks both actual I/O facts.
                let changed = probe.changed.notified();
                if probe.plaintext_accepted.load(Ordering::Acquire) >= expected.len()
                    && probe.ciphertext_write_pending.load(Ordering::Acquire) > 0
                {
                    break;
                }
                changed.await;
            }

            // Peer starts consuming only AFTER all plaintext was accepted
            // and the real 64-byte transport returned write Pending.
            // target_peer remains alive, with no shutdown, EOF or extra byte.
            let mut received = [0_u8; 1024];
            peer.read_exact(&mut received).await?;
            Ok::<_, io::Error>(received)
        })
        .await;

        // Mandatory cleanup on success, read error AND observation timeout.
        // Keep both peers open through cancellation, so neither EOF nor an
        // extra target write can accidentally release the trapped TLS tail.
        cancellation.cancel();
        let joined = tokio::time::timeout(BOUND, &mut relay).await;
        let Ok(termination) = joined else {
            relay.abort();
            let aborted_join = tokio::time::timeout(BOUND, &mut relay).await;
            panic!("relay ignored cancellation; bounded abort/join: {aborted_join:?}");
        };
        // All assertions after the running relay has been reaped.
        let termination = termination
            .expect("original relay task joined")
            .expect("keep-alive relay cancellation was not an I/O failure");
        assert!(matches!(termination, AuthenticatedRelayTermination::Cancelled));
        assert_eq!(probe.plaintext_accepted.load(Ordering::Acquire), expected.len());
        assert!(probe.ciphertext_write_pending.load(Ordering::Acquire) > 0);
        eprintln!(
            "K3_KEEPALIVE_REVIEW accepted={} cipher_pending={} flush_pending={} complete={} cancelled_and_joined=true target_still_open=true",
            probe.plaintext_accepted.load(Ordering::Acquire),
            probe.ciphertext_write_pending.load(Ordering::Acquire),
            probe.plaintext_flush_pending.load(Ordering::Acquire),
            matches!(&observation, Ok(Ok(bytes)) if bytes == &expected),
        );
        let received = observation
            .expect("accepted TLS download stayed buffered while target remained open")
            .expect("peer decrypted the entire keep-alive download");
        assert_eq!(received, expected);
        assert_eq!(observer.snapshot().application_bytes_accepted, 1024);
        assert_eq!(observer.snapshot().close_notify_sent, 0);
        // Avoid presenting forced EOF as a progress mechanism.
        drop(target_peer);
        drop(peer);
    });
}

#[derive(Clone, Copy)]
enum SinkBehavior {
    PartialError,
    PartialPending,
    FlushError,
    FlushPending,
    WriteZero,
}

#[derive(Default)]
struct SinkFacts {
    accepted: std::sync::Mutex<Vec<u8>>,
    write_pending: AtomicUsize,
    flush_calls: AtomicUsize,
    changed: tokio::sync::Notify,
}

struct CountedSink {
    facts: Arc<SinkFacts>,
    behavior: SinkBehavior,
    yielded: bool,
}

impl AsyncWrite for CountedSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.behavior, SinkBehavior::WriteZero) {
            return Poll::Ready(Ok(0));
        }
        let already = self.facts.accepted.lock().unwrap().len();
        if matches!(
            self.behavior,
            SinkBehavior::PartialError | SinkBehavior::PartialPending
        ) && already > 0
        {
            self.facts.write_pending.fetch_add(1, Ordering::AcqRel);
            self.facts.changed.notify_one();
            if matches!(self.behavior, SinkBehavior::PartialError) {
                if self.yielded {
                    return Poll::Ready(Err(io::Error::from_raw_os_error(10060)));
                }
                self.yielded = true;
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        }
        let n = if matches!(
            self.behavior,
            SinkBehavior::PartialError | SinkBehavior::PartialPending
        ) {
            bytes.len().min(3)
        } else {
            bytes.len()
        };
        self.facts
            .accepted
            .lock()
            .unwrap()
            .extend_from_slice(&bytes[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.facts.flush_calls.fetch_add(1, Ordering::AcqRel);
        self.facts.changed.notify_one();
        match self.behavior {
            SinkBehavior::FlushError => Poll::Ready(Err(io::Error::from_raw_os_error(10060))),
            SinkBehavior::FlushPending => Poll::Pending,
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn relay_repair_header_prefix_is_counted_exactly_once() {
    test_runtime().block_on(async {
        let observer = RawServerAsyncObserver::new(1, 1);
        let prefix = b"already-read-body";
        let (mut target, mut peer) = tokio::io::duplex(64);
        let mut client = tokio::io::empty();
        let mut received = Vec::new();
        let (relay, data) = Box::pin(tokio::time::timeout(BOUND, async {
            tokio::join!(
                crate::raw_server_async_relay::relay_uplink(
                    &mut client,
                    &mut target,
                    prefix,
                    None,
                    &observer
                ),
                peer.read_to_end(&mut received),
            )
        }))
        .await
        .unwrap();
        relay.unwrap();
        data.unwrap();
        assert_eq!(received, prefix);
        assert_eq!(
            observer.snapshot().application_bytes_read,
            prefix.len() as u64
        );
    });
}

async fn error_case(behavior: SinkBehavior, accepted: usize, kind: io::ErrorKind) {
    let observer = RawServerAsyncObserver::new(1, 1);
    let facts = Arc::new(SinkFacts::default());
    let mut writer = CountedSink {
        facts: Arc::clone(&facts),
        behavior,
        yielded: false,
    };
    let (mut reader, mut target) = tokio::io::duplex(64);
    target.write_all(b"abcdef").await.unwrap();
    // Target stays open: flush error must not depend on a following EOF.
    let result = Box::pin(tokio::time::timeout(
        BOUND,
        crate::raw_server_async_relay::relay_downlink(&mut reader, &mut writer, &observer),
    ))
    .await;
    let error = result
        .expect("downlink must progress or report its real error")
        .unwrap_err();
    assert_eq!(error.kind(), kind);
    if !matches!(behavior, SinkBehavior::WriteZero) {
        assert_eq!(error.raw_os_error(), Some(10060));
    }
    assert_eq!(*facts.accepted.lock().unwrap(), b"abcdef"[..accepted]);
    assert_eq!(
        observer.snapshot().application_bytes_accepted,
        accepted as u64
    );
    if matches!(behavior, SinkBehavior::PartialError) {
        assert_eq!(facts.flush_calls.load(Ordering::Acquire), 0);
    }
}

#[test]
fn relay_repair_partial_success_then_pending_error_keeps_count_and_source() {
    test_runtime().block_on(error_case(
        SinkBehavior::PartialError,
        3,
        io::Error::from_raw_os_error(10060).kind(),
    ));
}

#[test]
fn relay_repair_flush_error_is_terminal_after_accepted_bytes() {
    test_runtime().block_on(error_case(
        SinkBehavior::FlushError,
        6,
        io::Error::from_raw_os_error(10060).kind(),
    ));
}

#[test]
fn relay_repair_write_zero_does_not_spin_or_count_bytes() {
    test_runtime().block_on(error_case(
        SinkBehavior::WriteZero,
        0,
        io::ErrorKind::WriteZero,
    ));
}

async fn cancellation_case(behavior: SinkBehavior, accepted: usize) {
    let observer = RawServerAsyncObserver::new(1, 1);
    let statistics = observer.clone();
    let facts = Arc::new(SinkFacts::default());
    let mut writer = CountedSink {
        facts: Arc::clone(&facts),
        behavior,
        yielded: false,
    };
    let (mut reader, mut target_peer) = tokio::io::duplex(64);
    let (mut client_reader, client_peer) = tokio::io::duplex(64);
    let mut target_writer = tokio::io::sink();
    let cancellation = CancellationToken::new();
    let relay_stop = cancellation.clone();
    let mut relay = tokio::spawn(async move {
        Box::pin(relay_directions(
            &mut client_reader,
            &mut writer,
            &mut reader,
            &mut target_writer,
            &[],
            None,
            None,
            &relay_stop,
            &statistics,
        ))
        .await
    });
    let reached = tokio::time::timeout(BOUND, async {
        target_peer.write_all(b"abcdef").await.unwrap();
        loop {
            let notified = facts.changed.notified();
            let pending = match behavior {
                SinkBehavior::PartialPending => facts.write_pending.load(Ordering::Acquire),
                SinkBehavior::FlushPending => facts.flush_calls.load(Ordering::Acquire),
                _ => unreachable!(),
            };
            if pending > 0 {
                break;
            }
            notified.await;
        }
    })
    .await;
    cancellation.cancel();
    let joined = tokio::time::timeout(BOUND, &mut relay).await;
    let Ok(result) = joined else {
        relay.abort();
        let _ = tokio::time::timeout(BOUND, &mut relay).await;
        panic!("relay did not cancel");
    };
    let result = result.unwrap().unwrap();
    assert!(matches!(result, AuthenticatedRelayTermination::Cancelled));
    reached.expect("the selected Pending phase must actually be reached");
    assert_eq!(*facts.accepted.lock().unwrap(), b"abcdef"[..accepted]);
    assert_eq!(
        observer.snapshot().application_bytes_accepted,
        accepted as u64
    );
    drop(target_peer);
    drop(client_peer);
}

#[test]
fn relay_repair_partial_write_cancellation_preserves_accepted_prefix() {
    test_runtime().block_on(cancellation_case(SinkBehavior::PartialPending, 3));
}

#[test]
fn relay_repair_flush_pending_is_cancelled_without_target_eof() {
    test_runtime().block_on(cancellation_case(SinkBehavior::FlushPending, 6));
}
