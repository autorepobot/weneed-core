// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;

use super::{LeasedUdpSocket, RelayContext, TlsBoundaryObserver, relay};
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_session::RawAsyncServerDeadline;
use crate::{
    AllowAllSocketPolicy, NetworkAuthority, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose,
};

const BOUND: Duration = Duration::from_secs(2);
const CLOSE_BUDGET: Duration = Duration::from_millis(50);
const TEST_IO_ERROR: i32 = 12345;

#[derive(Clone, Copy)]
enum Shutdown {
    Pending,
    Error,
}

#[derive(Default)]
struct ShutdownProbe {
    polls: AtomicUsize,
    started: Notify,
    #[cfg(feature = "transport-xhttp")]
    upload_end: Notify,
}

struct ProbeIo {
    stream: DuplexStream,
    probe: Arc<ShutdownProbe>,
    shutdown: Shutdown,
}

impl AsyncRead for ProbeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        #[cfg(feature = "transport-xhttp")]
        let before = output.remaining();
        let turn = Pin::new(&mut self.stream).poll_read(cx, output);
        #[cfg(feature = "transport-xhttp")]
        if matches!(turn, Poll::Ready(Ok(()))) && before != 0 && output.remaining() == before {
            self.probe.upload_end.notify_one();
        }
        turn
    }
}

impl AsyncWrite for ProbeIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.probe.polls.fetch_add(1, Ordering::Relaxed);
        self.probe.started.notify_one();
        match self.shutdown {
            Shutdown::Pending => Poll::Pending,
            Shutdown::Error => Poll::Ready(Err(io::Error::from_raw_os_error(TEST_IO_ERROR))),
        }
    }
}

fn pair(shutdown: Shutdown, capacity: usize) -> (DuplexStream, ProbeIo, Arc<ShutdownProbe>) {
    let (peer, stream) = tokio::io::duplex(capacity);
    let probe = Arc::new(ShutdownProbe::default());
    let io = ProbeIo {
        stream,
        probe: Arc::clone(&probe),
        shutdown,
    };
    (peer, io, probe)
}

async fn target() -> (UdpSocket, LeasedUdpSocket, NetworkAuthority) {
    let app = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomUdp),
    );
    let socket = platform
        .prepare_udp_connect(
            app.local_addr().unwrap(),
            None,
            Instant::now() + BOUND,
            &CancellationToken::new(),
            None,
        )
        .unwrap()
        .register()
        .unwrap();
    (app, socket, platform.network_authority().clone())
}

async fn tls_record_boundary(observer: &RawServerAsyncObserver) -> TlsBoundaryObserver {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_, boundary) = ObservedAsyncIo::client_tls(stream, observer);
    boundary
}

fn assert_notify_counts(observer: &RawServerAsyncObserver, received: usize, sent: usize) {
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.close_notify_received, received);
    assert_eq!(snapshot.close_notify_sent, sent);
    assert_eq!(snapshot.tcp_write_shutdowns, sent);
}

#[tokio::test]
async fn pending_shutdown_reaches_one_close_deadline() {
    let (_app, target, _authority) = target().await;
    let (mut peer, io, probe) = pair(Shutdown::Pending, 8);
    peer.shutdown().await.unwrap();
    let observer = RawServerAsyncObserver::new(1, 1);
    let boundary = tls_record_boundary(&observer).await;
    let cancel = CancellationToken::new();
    let result = tokio::time::timeout(
        BOUND,
        relay(
            io,
            Vec::new(),
            &target,
            RelayContext {
                cancellation: &cancel,
                observer: &observer,
                tls_boundary: Some(&boundary),
                peer_close: None,
                #[cfg(feature = "transport-xhttp")]
                replies: None,
                close_budget: CLOSE_BUDGET,
            },
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(result.kind(), io::ErrorKind::TimedOut);
    assert!(result.get_ref().unwrap().is::<RawAsyncServerDeadline>());
    assert_ne!(probe.polls.load(Ordering::Relaxed), 0);
    assert_notify_counts(&observer, 1, 0);
}

#[tokio::test]
async fn cancellation_and_revocation_interrupt_pending_shutdown() {
    for revoke_path in [false, true] {
        let (_app, target, authority) = target().await;
        let (mut peer, io, probe) = pair(Shutdown::Pending, 8);
        peer.shutdown().await.unwrap();
        let observer = RawServerAsyncObserver::new(1, 1);
        let boundary = tls_record_boundary(&observer).await;
        let cancel = CancellationToken::new();
        let relay = relay(
            io,
            Vec::new(),
            &target,
            RelayContext {
                cancellation: &cancel,
                observer: &observer,
                tls_boundary: Some(&boundary),
                peer_close: None,
                #[cfg(feature = "transport-xhttp")]
                replies: None,
                close_budget: BOUND,
            },
        );
        let interrupt = async {
            probe.started.notified().await;
            if revoke_path {
                authority.stop();
            } else {
                cancel.cancel();
            }
        };
        let (result, ()) = tokio::time::timeout(BOUND, async { tokio::join!(relay, interrupt) })
            .await
            .unwrap();
        assert!(matches!(
            result.unwrap(),
            AuthenticatedRelayTermination::Cancelled
        ));
        assert_notify_counts(&observer, 1, 0);
    }
}

#[tokio::test]
async fn shutdown_keeps_the_original_io_error() {
    let (_app, target, _authority) = target().await;
    let (mut peer, io, _) = pair(Shutdown::Error, 8);
    peer.shutdown().await.unwrap();
    let observer = RawServerAsyncObserver::new(1, 1);
    let boundary = tls_record_boundary(&observer).await;
    let result = relay(
        io,
        Vec::new(),
        &target,
        RelayContext {
            cancellation: &CancellationToken::new(),
            observer: &observer,
            tls_boundary: Some(&boundary),
            peer_close: None,
            #[cfg(feature = "transport-xhttp")]
            replies: None,
            close_budget: BOUND,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(result.raw_os_error(), Some(TEST_IO_ERROR));
    assert_notify_counts(&observer, 1, 0);
}

#[tokio::test]
async fn partial_uplink_header_and_payload_are_relay_failures() {
    for partial in [b"\x00".as_slice(), b"\x00\x02\x01".as_slice()] {
        let (_app, target, _authority) = target().await;
        let (mut peer, io, probe) = pair(Shutdown::Error, 8);
        peer.write_all(partial).await.unwrap();
        peer.shutdown().await.unwrap();
        let observer = RawServerAsyncObserver::new(1, 1);
        let boundary = tls_record_boundary(&observer).await;
        let result = relay(
            io,
            Vec::new(),
            &target,
            RelayContext {
                cancellation: &CancellationToken::new(),
                observer: &observer,
                tls_boundary: Some(&boundary),
                peer_close: None,
                #[cfg(feature = "transport-xhttp")]
                replies: None,
                close_budget: BOUND,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(result.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(probe.polls.load(Ordering::Relaxed), 0);
        assert_notify_counts(&observer, 0, 0);
    }
}

#[tokio::test]
async fn orderly_eof_finishes_the_pending_downlink_frame_before_fin() {
    let (app, target, _authority) = target().await;
    let destination = target.test_socket().local_addr().unwrap();
    let (mut peer, io) = tokio::io::duplex(1);
    let observer = RawServerAsyncObserver::new(1, 1);
    let cancel = CancellationToken::new();
    let relay = relay(
        io,
        Vec::new(),
        &target,
        RelayContext {
            cancellation: &cancel,
            observer: &observer,
            tls_boundary: None,
            peer_close: None,
            #[cfg(feature = "transport-xhttp")]
            replies: None,
            close_budget: BOUND,
        },
    );
    let client = async {
        app.send_to(b"reply", destination).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 0);
        peer.shutdown().await.unwrap();
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"\x05reply");
    };
    let (result, ()) = tokio::time::timeout(BOUND, async { tokio::join!(relay, client) })
        .await
        .unwrap();
    assert!(matches!(
        result.unwrap(),
        AuthenticatedRelayTermination::EndOfStream
    ));
    assert_notify_counts(&observer, 0, 0);
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn standalone_udp_keeps_the_response_after_the_http_upload_ends() {
    let (app, target, _authority) = target().await;
    let destination = target.test_socket().local_addr().expect("target address");
    let (mut peer, io, probe) = pair(Shutdown::Error, 128);
    let observer = RawServerAsyncObserver::new(1, 1);
    let cancel = CancellationToken::new();
    let marker = weneed_xhttp::upload_boundary::UploadBoundary::default();
    let relay = relay(
        io,
        Vec::new(),
        &target,
        RelayContext {
            cancellation: &cancel,
            observer: &observer,
            tls_boundary: None,
            peer_close: None,
            replies: Some(super::reply_window::Replies::new(
                marker,
                weneed_config_adapter::NativeConnectionPolicyPlan::default().merge_session_policy(None, None, None),
            )),
            close_budget: BOUND,
        },
    );
    let client = async {
        peer.write_all(b"\0\x01x").await.expect("datagram");
        peer.shutdown().await.expect("HTTP request EOF");
        probe.upload_end.notified().await;
        let mut first = [0];
        let (count, _) = app.recv_from(&mut first).await.expect("request");
        assert_eq!((count, first), (1, *b"x"));
        app.send_to(b"late", destination).await.expect("reply after upload");
        let mut response = [0; 6];
        peer.read_exact(&mut response).await.expect("complete reply");
        assert_eq!(&response, b"\0\x04late");
        cancel.cancel();
    };
    let (outcome, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(relay, client)
    }).await.expect("HTTP relay cancellation");
    assert!(matches!(outcome, Ok(AuthenticatedRelayTermination::Cancelled)));
    assert_eq!(probe.polls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn blocked_downlink_frame_uses_the_close_budget() {
    let (app, target, _authority) = target().await;
    let destination = target.test_socket().local_addr().unwrap();
    let (mut peer, io, probe) = pair(Shutdown::Pending, 1);
    let observer = RawServerAsyncObserver::new(1, 1);
    let boundary = tls_record_boundary(&observer).await;
    let cancel = CancellationToken::new();
    let relay = relay(
        io,
        Vec::new(),
        &target,
        RelayContext {
            cancellation: &cancel,
            observer: &observer,
            tls_boundary: Some(&boundary),
            peer_close: None,
            #[cfg(feature = "transport-xhttp")]
            replies: None,
            close_budget: CLOSE_BUDGET,
        },
    );
    let client = async {
        app.send_to(b"reply", destination).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 0);
        peer.shutdown().await.unwrap();
    };
    let (result, ()) = tokio::time::timeout(BOUND, async { tokio::join!(relay, client) })
        .await
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(probe.polls.load(Ordering::Relaxed), 0);
    assert_notify_counts(&observer, 1, 0);
}
