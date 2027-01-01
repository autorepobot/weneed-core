// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold two real write selections before the first syscall. Neither the pool
//! nor the parked reader may own a socket without an application datagram.
use super::*;
use crate::adaptive_udp_nat_pool::capacity::MappingCapacity;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{UdpDestinationOpenRequest, UdpOpen, submission::Completion};
use std::net::Ipv4Addr;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use weneed_platform_net::connection_budget::ConnectionBudget;

struct Loopback(Arc<ConnectionBudget>);

impl UdpDispatcher for Loopback {
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(std::future::ready(Err(UdpDispatchError::Unsupported)))
    }

    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        _: ServerDirectUdpBindRequest,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, UdpDispatchError>> {
        Box::pin(async move {
            let permit = self.0.reserve().ok_or(UdpDispatchError::Platform(
                PlatformNetworkError::OutboundSocketLimit,
            ))?;
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            Ok(BoundServerDirectUdpSocket {
                socket: Arc::new(socket),
                permit: Some(permit),
                authority: None,
                lease: None,
                egress_filter: None,
                udp_noise: None,
            })
        })
    }
}

fn endpoint(peer: SocketAddr) -> Destination {
    Destination::new(Network::Udp, Host::Ip(peer.ip()), peer.port())
}

fn binding(remote: SocketAddr) -> ServerDirectUdpBinding {
    ServerDirectUdpBinding {
        egress: weneed_platform_net::PlatformNetwork::default()
            .udp_egress_selector(None)
            .select(remote.ip(), Some(remote.ip()))
            .expect("loopback selection"),
        group_cancel: None,
    }
}

struct Held {
    socket: Weak<UdpSocket>,
    stop: CancellationToken,
    from: SocketAddr,
}

async fn pause(bucket: &DirectBucket, peer: SocketAddr, ready: oneshot::Sender<Held>) {
    let dst = endpoint(peer);
    let mut route = bucket
        .admit(LogicalDestKey::from_destination(&dst), &dst)
        .expect("claim");
    let selected = bucket
        .select_socket(
            &mut route,
            peer,
            binding(peer),
            None,
            Instant::now()
                .checked_add(Duration::from_secs(30))
                .expect("deadline"),
        )
        .await
        .expect("select");
    let held = Held {
        socket: Arc::downgrade(&selected.handle.socket),
        stop: selected.handle.lifetime.0.clone(),
        from: selected.handle.socket.local_addr().expect("source"),
    };
    assert!(ready.send(held).is_ok());
    std::future::pending::<()>().await;
    drop((selected, route));
}

async fn observe(
    bucket: &DirectBucket,
    request: SocketAddr,
) -> (impl Future<Output = ()> + '_, Held) {
    let (ready, observed) = oneshot::channel();
    let mut write = Box::pin(pause(bucket, request, ready));
    let held = tokio::select! {
        () = &mut write => panic!("write unexpectedly completed"),
        item = observed => item.expect("selected an unpublished socket"),
    };
    (write, held)
}

async fn exercise(same_target: bool, publish: bool, drop_first: bool) {
    let socket_budget = ConnectionBudget::new(1);
    let route = UdpRouteBucket {
        outbound_index: 0,
        mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        filtering: NativeTunUdpNatPolicy::EndpointIndependent,
    };
    let stop = CancellationToken::new();
    let mut roots = HashMap::new();
    let (out, mut incoming) = mpsc::channel(4);
    let admitted = MappingCapacity::new(None, Some(1))
        .admit(roots.entry(()), |slots| {
            DirectBucket::new(
                route,
                slots,
                super::super::aliases::ReplyScope::default(),
                Arc::new(Loopback(Arc::clone(&socket_budget))),
                None,
                out,
                MAX_UDP_PAYLOAD_LEN,
                Arc::default(),
                Arc::default(),
                None,
                None,
                Instant::now(),
                &stop,
            )
        })
        .expect("admit");
    let bucket = &admitted.bucket;
    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("initial peer");
    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("second peer");
    let a = first.local_addr().expect("first destination");
    let target = if same_target { &first } else { &second };
    let b = target.local_addr().expect("other destination");
    let (left, initial) = observe(bucket, a).await;
    let (right, other) = observe(bucket, b).await;
    assert!(initial.socket.ptr_eq(&other.socket));
    assert!(!bucket.has_bindings());
    let pending = if drop_first {
        drop(left);
        right
    } else {
        drop(right);
        left
    };
    assert_eq!(socket_budget.occupied(), 1);
    assert!(!initial.stop.is_cancelled() && initial.socket.upgrade().is_some());
    if publish {
        let dst = endpoint(b);
        let claim = bucket
            .admit(LogicalDestKey::from_destination(&dst), &dst)
            .expect("pending sibling");
        bucket
            .send_to(
                claim,
                dst.clone(),
                b,
                binding(b),
                None,
                false,
                Instant::now()
                    .checked_add(Duration::from_secs(30))
                    .expect("deadline"),
                &[9],
                &Completion::Written.into(),
            )
            .await
            .expect("published");
        drop(pending);
        let mut bytes = [0; 2];
        let (n, from) = target
            .recv_from(&mut bytes)
            .await
            .expect("only submitted payload");
        assert_eq!((&bytes[..n], from), (&[9][..], initial.from));
        assert!(bucket.has_bindings() && !initial.stop.is_cancelled());
        assert_eq!(socket_budget.occupied(), 1);
        assert_eq!(target.send_to(&[7], from).await.expect("reply"), 1);
        let reply = incoming.recv().await.expect("live reader");
        assert_eq!((reply.source, reply.payload), (dst, vec![7]));
    } else {
        drop(pending);
        assert!(!bucket.has_bindings());
        assert!(initial.stop.is_cancelled());
        assert!(initial.socket.upgrade().is_none());
        assert_eq!(socket_budget.occupied(), 0);
        assert_eq!(
            bucket
                .counters
                .active_direct_sockets
                .load(Ordering::Acquire),
            0
        );
        assert_eq!(
            bucket.counters.active_reader_tasks.load(Ordering::Acquire),
            0
        );
    }
    bucket.close().await;
    assert_eq!(socket_budget.occupied(), 0);
    assert!(initial.socket.upgrade().is_none());
}

#[tokio::test]
async fn last_abandoned_selection_returns_only_an_unpublished_socket() {
    for same in [false, true] {
        for committed in [false, true] {
            for left in [false, true] {
                tokio::time::timeout(Duration::from_secs(60), exercise(same, committed, left))
                    .await
                    .unwrap_or_else(|_| {
                        panic!("unfinished same={same} published={committed} drop_left={left}")
                    });
            }
        }
    }
}
