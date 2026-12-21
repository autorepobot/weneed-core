// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A revoked binding must reject both directions before lease notification.
//! Preserve the typed refusal and leave an already queued datagram untouched.
use super::*;
use crate::{NetworkPath, NetworkSourceSnapshot, PathId};
use std::net::Ipv4Addr;
use std::time::Duration;
use weneed_platform_net::network_causal::NetworkCancellationCause;

const BOUND: Duration = Duration::from_secs(20);

fn assert_admission_failure(error: &io::Error, expected: NetworkAdmissionError) {
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<NetworkAdmissionError>()),
        Some(&expected),
        "lost admission failure: {error:?}"
    );
}

async fn check_fence(expected: NetworkAdmissionError, cause: NetworkCancellationCause) {
    let authority = NetworkAuthority::default();
    let lease = authority
        .commit_candidate(authority.begin_candidate().expect("initial route"))
        .expect("register UDP path");
    let address = (Ipv4Addr::LOCALHOST, 0);
    let peer = std::net::UdpSocket::bind(address).expect("bind peer");
    peer.set_nonblocking(true).expect("nonblocking peer");
    let socket = Socket::new_with_udp_noise(
        OutboundSocket::new(UdpSocket::bind(address).await.expect("bind client"), None),
        #[cfg(feature = "transport-quic")]
        PacketProtection::unwrapped(),
        Some(UdpClientCarrier::new_hopping(
            authority.clone(),
            lease.clone(),
            None,
            true,
        )),
        None,
        None,
    );
    let marker = b"queued";
    let local = socket.local_addr().expect("local address");
    peer.send_to(marker, local).expect("queue datagram");
    let mut bytes = [0_u8; 32];
    let (n, source) = tokio::time::timeout(BOUND, socket.udp.peek_from(&mut bytes))
        .await
        .expect("datagram readiness")
        .expect("peek marker");
    assert_eq!(&bytes[..n], marker);
    assert_eq!(source, peer.local_addr().expect("peer address"));

    tokio::task::spawn_blocking(move || {
        std::thread::scope(|scope| {
            let (entered, release) = lease.arm_cancellation_probe_for_test();
            let worker = scope.spawn(move || {
                if cause == NetworkCancellationCause::ScopeStop {
                    authority.stop();
                } else {
                    let next = PathId(2);
                    authority
                        .apply_snapshot(NetworkSourceSnapshot {
                            source_epoch: 1,
                            accepted_sequence: 2,
                            default_ipv4: Some(next),
                            paths: vec![NetworkPath::new(next, None)],
                            resolver_view: 1,
                        })
                        .expect("remove the original path");
                }
            });
            assert_eq!(
                entered.recv_timeout(BOUND).expect("begin revocation"),
                cause
            );
            assert!(lease.is_revoked() && !lease.is_cancelled());
            let send = socket.try_send(&Transmit {
                destination: source,
                ecn: None,
                contents: b"fenced",
                segment_size: None,
                src_ip: None,
            });
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let read = socket.poll_recv(
                &mut cx,
                &mut [IoSliceMut::new(&mut bytes)],
                &mut [RecvMeta::default()],
            );
            let queued = socket.udp.try_recv_from(&mut bytes);
            let outbound = peer.recv_from(&mut [0; 32]);
            release.send(()).expect("complete cancellation");
            worker.join().expect("authority worker");
            assert!(lease.is_cancelled());

            assert_admission_failure(
                &send.expect_err("write accepted after revocation"),
                expected,
            );
            let Poll::Ready(Err(error)) = read else {
                panic!("expected an immediate terminal read refusal, got {read:?}");
            };
            assert_admission_failure(&error, expected);
            assert_eq!(
                queued.expect("queued datagram preserved"),
                (marker.len(), source)
            );
            assert_eq!(&bytes[..marker.len()], marker);
            assert_eq!(
                outbound.expect_err("unexpected datagram").kind(),
                io::ErrorKind::WouldBlock
            );
        });
    })
    .await
    .expect("revocation observer");
}

#[tokio::test]
async fn authority_stop_fences_quic_socket_before_lease_cancellation() {
    check_fence(
        NetworkAdmissionError::Stopped,
        NetworkCancellationCause::ScopeStop,
    )
    .await;
}

#[tokio::test]
async fn path_removal_fences_quic_socket_before_lease_cancellation() {
    check_fence(
        NetworkAdmissionError::StaleCandidate,
        NetworkCancellationCause::SourceSnapshot,
    )
    .await;
}
