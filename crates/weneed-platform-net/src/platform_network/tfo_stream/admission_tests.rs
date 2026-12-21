// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the boundary between a candidate, a published binding and a
//! revoked path, including a delayed blocking worker and a partial send.
use super::*;
use crate::{NetworkAdmissionError, NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId};
use tokio::io::AsyncWriteExt;

const BOUND: Duration = Duration::from_secs(30);
const STALE: PlatformNetworkError =
    PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleCandidate);

fn selection(sequence: u64, retain_first: bool) -> NetworkSourceSnapshot {
    let mut paths = vec![NetworkPath::new(PathId(2), None)];
    if retain_first {
        paths.push(NetworkPath::new(PathId(1), None));
    }
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(if sequence == 1 { 1 } else { 2 })),
        paths,
        resolver_view: 1,
    }
}

fn network() -> NetworkAuthority {
    NetworkAuthority::from_snapshot(selection(1, true)).expect("initial selection")
}

fn candidate(authority: &NetworkAuthority) -> crate::PathLease {
    authority
        .commit_candidate(authority.begin_candidate().expect("current selection"))
        .expect("register binding")
}

fn deferred(authority: &NetworkAuthority, lease: &crate::PathLease) -> DeferredTfoTcpStream {
    let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
        .expect("create unconnected TCP socket");
    DeferredTfoTcpStream::new_pending(PendingTfoSocket {
        platform: PlatformNetwork::default().with_network_authority(authority.clone()),
        socket,
        target: SocketAddr::from(([127, 0, 0, 1], 0)),
        local_addr: None,
        deadline: Instant::now() + BOUND,
        tcp_no_delay: true,
        path: DeferredPath::new(authority, Some(lease.clone())),
        egress_meta: DeferredEgressMeta {
            enabled: false,
            bind_interface: None,
            netns_name: None,
            #[cfg(target_os = "linux")]
            netns_handle: None,
        },
        cancellation: DeferredTfoCancellation::from_platform_cancellation(&CancellationToken::new()),
    })
}

fn assert_cause(error: &io::Error, reason: PlatformNetworkError) {
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<PlatformNetworkError>()),
        Some(&reason),
        "opening failure: {error:?}"
    );
}

#[test]
fn deferred_candidate_must_still_be_selected_before_the_first_syscall() {
    let authority = network();
    let lease = candidate(&authority);
    let stream = deferred(&authority, &lease);
    authority
        .apply_snapshot(selection(2, true))
        .expect("switch defaults");
    assert!(!lease.is_revoked());
    let DeferredTfoState::Pending(socket) = &stream.state else {
        unreachable!("fixture is pending")
    };
    assert_eq!(socket.check_lifetime(), Err(STALE));
}

#[tokio::test]
async fn receipt_keeps_the_tcp_error_even_when_the_driver_discards_its_cause() {
    for ready in [true, false] {
        let authority = network();
        let lease = candidate(&authority);
        let mut stream = deferred(&authority, &lease);
        let receipt = stream.opening_receipt().expect("receipt");
        let saved = receipt.clone();
        lease.cancellation_token().cancel();
        {
            let mut driver = std::future::poll_fn(|cx| {
                let result = Pin::new(&mut stream).poll_write(cx, b"request");
                assert!(matches!(result, Poll::Ready(Err(_))));
                if ready {
                    Poll::Ready(Err(io::Error::other("driver replaced TCP failure")))
                } else {
                    Poll::Pending
                }
            });
            let failure = tokio::time::timeout(BOUND, receipt.confirm(&mut driver))
                .await
                .expect("receipt was signalled")
                .expect_err("failed opening");
            assert_cause(&failure, STALE);
        }
        let late = stream.opening_receipt().expect("late observer");
        for observer in [saved, late] {
            let mut driver = std::future::ready(Ok::<(), io::Error>(()));
            let failure = observer
                .confirm(&mut driver)
                .await
                .expect_err("stored failure");
            assert_cause(&failure, STALE);
        }
        assert_cause(&stream.flush().await.expect_err("failed stream"), STALE);
    }
}

#[tokio::test]
async fn receipt_keeps_a_native_socket_error_code() {
    let authority = network();
    let mut stream = deferred(&authority, &candidate(&authority));
    let receipt = stream.opening_receipt().expect("receipt");
    let failure = stream.fail(
        None,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        io::Error::from_raw_os_error(13),
    );
    let mut driver = std::future::ready(Ok::<(), io::Error>(()));
    let recorded = receipt
        .confirm(&mut driver)
        .await
        .expect_err("socket failure");
    assert_eq!(recorded.raw_os_error(), failure.raw_os_error());
}

#[tokio::test]
async fn revoked_binding_blocks_the_unsent_suffix_before_notification() {
    let authority = network();
    let lease = candidate(&authority);
    let cancellation =
        DeferredTfoCancellation::from_platform_cancellation(&CancellationToken::new());
    let mut suffix = Unsent::after_connect(
        &Bytes::from_static(b"abcdef"),
        2,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &cancellation,
        DeferredPath::Published(lease.clone()),
    )
    .expect("native prefix")
    .expect("remaining bytes");
    let (entered, release) = lease.arm_cancellation_probe_for_test();
    let worker = std::thread::spawn(move || authority.apply_snapshot(selection(2, false)));
    entered.recv_timeout(BOUND).expect("revocation started");
    assert!(lease.is_revoked() && !lease.is_cancelled());
    let mut output = Vec::new();
    let status = suffix.poll_drain(
        &mut output,
        Interest::Flush,
        &Context::from_waker(Waker::noop()),
    );
    release.send(()).expect("finish revocation");
    worker.join().expect("worker").expect("remove binding");
    assert!(output.is_empty(), "sent after revocation: {output:?}");
    let Poll::Ready(Err(error)) = status else {
        unreachable!("revocation must immediately fail the suffix: {status:?}")
    };
    assert_cause(&error, STALE);
}

#[cfg(windows)]
async fn prepare_windows(
    authority: &NetworkAuthority,
    target: SocketAddr,
) -> (PlatformTcpStream, crate::PathLease) {
    use crate::platform_network::{OutboundDialConfig, PlatformNetworkPurpose};

    let platform = PlatformNetwork::default()
        .with_network_authority(authority.clone())
        .with_outbound_dial(OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..OutboundDialConfig::default()
        });
    let (stream, lease) = platform
        .connect_tcp_platform_event_with_lease_scoped(
            PlatformNetworkPurpose::FreedomTcp,
            target,
            None,
            Instant::now() + BOUND,
            &CancellationToken::new(),
            None,
            false,
            false,
        )
        .await
        .expect("prepare deferred connection");
    assert!(matches!(stream, PlatformTcpStream::DeferredTfo(_)));
    (stream, lease)
}

#[cfg(windows)]
#[test]
fn windows_queued_connect_rechecks_selection_before_touching_the_socket() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("single blocking lane");
    runtime.block_on(async {
        tokio::time::timeout(BOUND, async {
            let authority = network();
            let listener =
                std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("listen");
            listener
                .set_nonblocking(true)
                .expect("nonblocking observation");
            let (mut stream, lease) =
                prepare_windows(&authority, listener.local_addr().expect("loopback")).await;
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, gate) = std::sync::mpsc::sync_channel(1);
            let blocking = tokio::task::spawn_blocking(move || {
                started.send(()).expect("worker ready");
                gate.recv_timeout(BOUND)
            });
            ready.await.expect("blocking lane occupied");
            stream.write_all(b"prefix").await.expect("locally accepted");
            authority
                .apply_snapshot(selection(2, true))
                .expect("select another path");
            assert!(!lease.is_revoked());
            release.send(()).expect("release blocking lane");
            blocking
                .await
                .expect("blocking lane")
                .expect("release signal");
            let failure = stream.flush().await.expect_err("stale candidate");
            assert_cause(&failure, STALE);
            assert_eq!(
                listener
                    .accept()
                    .expect_err("rejected before ConnectEx")
                    .kind(),
                io::ErrorKind::WouldBlock
            );
        })
        .await
        .expect("queued connect must complete");
    });
}

#[test]
fn publishing_a_direct_relay_requires_the_exact_socket_binding() {
    let authority = network();
    let lease = candidate(&authority);
    let mut stream = PlatformTcpStream::DeferredTfo(Box::new(deferred(&authority, &lease)));
    let other = network();
    for (network, binding) in [
        (&authority, candidate(&authority)),
        (&other, candidate(&other)),
    ] {
        assert_eq!(
            stream.publish_direct_relay(network, &binding),
            Err(NetworkAdmissionError::StaleCandidate)
        );
    }
    authority
        .apply_snapshot(selection(2, true))
        .expect("retain binding");
    assert_eq!(
        stream.publish_direct_relay(&authority, &lease),
        Err(NetworkAdmissionError::StaleCandidate)
    );
}

#[test]
fn a_published_direct_relay_retains_the_binding_only_until_revocation() {
    let authority = network();
    let lease = candidate(&authority);
    let mut stream = PlatformTcpStream::DeferredTfo(Box::new(deferred(&authority, &lease)));
    stream
        .publish_direct_relay(&authority, &lease)
        .expect("handoff");
    let stream = stream.into_connected_or_deferred().expect_err("deferred");
    let DeferredTfoState::Pending(socket) = &stream.state else {
        unreachable!("fixture is pending")
    };
    authority
        .apply_snapshot(selection(2, true))
        .expect("retain binding");
    assert_eq!(socket.check_lifetime(), Ok(()));
    authority
        .apply_snapshot(selection(3, false))
        .expect("remove binding");
    assert_eq!(socket.check_lifetime(), Err(STALE));
}

#[cfg(windows)]
#[tokio::test]
async fn windows_direct_relay_can_defer_its_first_write_across_a_route_change() {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(BOUND, async {
        let authority = network();
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("listen");
        let (mut stream, lease) =
            prepare_windows(&authority, listener.local_addr().expect("loopback")).await;
        stream
            .publish_direct_relay(&authority, &lease)
            .expect("handoff");
        authority
            .apply_snapshot(selection(2, true))
            .expect("retain binding");
        assert_eq!(
            authority.publish_candidate(&lease),
            Err(NetworkAdmissionError::StaleCandidate)
        );
        stream.write_all(b"delayed").await.expect("first write");
        stream.shutdown().await.expect("flush deferred bytes");
        let (mut peer, _) = listener.accept().await.expect("retained binding connected");
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.expect("read until FIN");
        assert_eq!(data, b"delayed");
    })
    .await
    .expect("published direct relay must complete");
}
