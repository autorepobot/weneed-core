// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive the production WireGuard transfer loop with explicit packet and lease events.
use super::*;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    ProtocolFullConeReader, ProtocolFullConeWriter, UdpFullConeReader, UdpFullConeWriter,
};
use crate::{NetworkAuthority, PathLease, PlatformNetworkError, TcpDispatchError};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

type Error = UdpDispatchError;
type Reply = Result<UdpFullConePacket, Error>;
const LIMIT: Duration = Duration::from_secs(30);

fn target(host: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, host], 9040))
}

fn selected(error: Error) -> Error {
    Error::Selected {
        index: 0,
        error: Box::new(error),
    }
}

struct Reader {
    packets: mpsc::UnboundedReceiver<Reply>,
    individual: bool,
}

impl ProtocolFullConeReader for Reader {
    fn per_socket_delivery(&self) -> bool {
        self.individual
    }

    fn recv_from(&mut self) -> NativeFuture<'_, Reply> {
        Box::pin(async {
            self.packets
                .recv()
                .await
                .expect("the relay still owns the writer")
        })
    }
}

struct Writer {
    replies: mpsc::UnboundedSender<Reply>,
    paths: [CancellationToken; 2],
    other: Error,
    closes: Arc<AtomicUsize>,
}

impl ProtocolFullConeWriter for Writer {
    fn send_routed<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
        route: &'a crate::udp_hooks::UdpIngressRoute,
    ) -> NativeFuture<'a, Result<(), Error>> {
        if route.alias.is_none() {
            return self.send_to(payload, dst);
        }
        // Mirror the native writer's canonical source for virtual addresses.
        self.replies
            .send(Ok(UdpFullConePacket {
                source: SocketAddr::new(dst.ip().to_canonical(), dst.port()),
                payload: payload.to_vec(),
            }))
            .expect("enqueue the alias reply");
        Box::pin(std::future::ready(Ok(())))
    }

    fn send_to<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let path = if dst == target(1) {
                0
            } else if dst == target(2) {
                1
            } else {
                return Err(self.other.clone());
            };
            if self.paths[path].is_cancelled() {
                if self.paths[1 - path].is_cancelled() {
                    return Err(Error::Platform(PlatformNetworkError::Cancelled));
                }
                let withdrawn = Error::MappingWithdrawn;
                return Err(if path == 0 {
                    withdrawn
                } else {
                    selected(selected(withdrawn))
                });
            }
            self.replies
                .send(Ok(UdpFullConePacket {
                    source: dst,
                    payload: payload.to_vec(),
                }))
                .expect("enqueue a reply");
            Ok(())
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), Error>> {
        self.closes.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::ready(Ok(())))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct Relay {
    owners: [NetworkAuthority; 2],
    physical: [Option<PathLease>; 2],
    incoming: mpsc::UnboundedSender<Reply>,
    send: mpsc::Sender<Upload>,
    replies: mpsc::UnboundedReceiver<UdpFullConePacket>,
    fallback: mpsc::Receiver<Fallback>,
    stop: CancellationToken,
    closes: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<(u64, u64, bool)>,
}

impl Relay {
    fn start(individual: bool, other: Error) -> Self {
        let owners = [NetworkAuthority::default(), NetworkAuthority::default()];
        let leases = owners.each_ref().map(|owner| {
            let lease = owner
                .commit_candidate(owner.begin_candidate().expect("path"))
                .expect("commit path");
            owner.publish_candidate(&lease).expect("publish path");
            lease
        });
        let closes = Arc::new(AtomicUsize::new(0));
        let (enqueue, packets) = mpsc::unbounded_channel();
        let writer = Writer {
            replies: enqueue.clone(),
            paths: leases.each_ref().map(PathLease::cancellation_token),
            other,
            closes: Arc::clone(&closes),
        };
        let mut open = UdpFullConeOpen {
            outbound_index: 0,
            writer: UdpFullConeWriter::new(Box::new(writer)),
            reader: UdpFullConeReader::new(Box::new(Reader {
                packets,
                individual,
            })),
            lease: Some(leases[0].clone()),
            stream: None,
            udp_timeout_secs_override: None,
        };
        let (send, mut input) = mpsc::channel(8);
        let (delivered, replies) = mpsc::unbounded_channel();
        let (fallback_tx, fallback) = mpsc::channel(1);
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let task = tokio::spawn(async move {
            transfer(
                &mut open,
                &mut input,
                &fallback_tx,
                &cancel,
                None,
                None,
                |reply| {
                    std::future::ready(
                        delivered
                            .send(reply)
                            .map_err(|_| io::ErrorKind::BrokenPipe.into()),
                    )
                },
            )
            .await
        });
        Self {
            owners,
            physical: leases.map(Some),
            incoming: enqueue,
            send,
            replies,
            fallback,
            stop,
            closes,
            task,
        }
    }

    fn withdraw(&mut self, path: usize) {
        self.owners[path].stop();
        let binding = self.physical[path].take().expect("retire a live path");
        assert!(binding.is_revoked());
        drop(binding);
    }

    fn submit(&self, host: u8, data: &[u8]) {
        self.send
            .try_send(Upload {
                claim: super::super::claims::Claim::default(),
                admission: crate::udp_hooks::destinations::Admission::default(),
                destination: target(host),
                payload: data.to_vec(),
                route: None,
                epoch: 7,
            })
            .expect("enqueue one upload");
    }

    async fn exchange(&mut self, host: u8, data: &[u8]) {
        self.submit(host, data);
        let reply = tokio::time::timeout(LIMIT, self.replies.recv())
            .await
            .expect("bounded reply")
            .expect("relay exited before its sibling replied");
        assert_eq!(reply.source, target(host));
        assert_eq!(reply.payload, data);
    }

    async fn finish(mut self, counts: (u64, u64, bool)) {
        let actual = tokio::time::timeout(LIMIT, &mut self.task)
            .await
            .expect("bounded relay exit")
            .expect("relay worker");
        assert_eq!(actual, counts);
        assert!(
            matches!(
                self.fallback.try_recv(),
                Err(mpsc::error::TryRecvError::Disconnected)
            ),
            "no extra reroute or live fallback sender"
        );
        assert_eq!(
            self.replies.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected),
            "no extra reply or live delivery sender"
        );
        assert_eq!(
            self.closes.load(Ordering::Relaxed),
            0,
            "no new terminal frames"
        );
        drop(self.physical);
        for owner in self.owners {
            assert_eq!(owner.snapshot().active_leases, 0);
        }
    }
}

#[tokio::test]
async fn opening_lease_lifetime_follows_the_reader_contract() {
    for individual in [false, true] {
        let mut relay = Relay::start(individual, Error::Unsupported);
        relay.exchange(1, b"a").await;
        relay.exchange(2, b"bb").await;
        relay.withdraw(0);
        relay.exchange(2, b"ok").await;
        let retained = relay.owners[0].snapshot().active_leases;
        let survivor = relay.owners[1].snapshot().active_leases;
        relay.stop.cancel();
        relay.finish((5, 5, false)).await;
        assert_eq!(survivor, 1);
        assert_eq!(
            retained,
            usize::from(!individual),
            "individual={individual}"
        );
    }
}

async fn sibling_survives(withdrawn: usize) {
    let mut relay = Relay::start(true, Error::Unsupported);
    relay.exchange(1, b"a").await;
    relay.exchange(2, b"bb").await;
    relay.withdraw(withdrawn);
    let (dead, live) = if withdrawn == 0 { (1, 2) } else { (2, 1) };
    relay.submit(dead, b"not counted");
    relay.exchange(live, b"ok").await;
    assert_eq!(relay.owners[withdrawn].snapshot().active_leases, 0);
    assert_eq!(relay.owners[1 - withdrawn].snapshot().active_leases, 1);
    relay.withdraw(1 - withdrawn);
    relay.submit(live, b"last path lost");
    relay.finish((5, 5, false)).await;
}

#[tokio::test]
async fn withdrawal_of_the_first_target_keeps_the_second_target() {
    sibling_survives(0).await;
}

#[tokio::test]
async fn nested_selected_withdrawal_of_the_second_target_keeps_the_first() {
    sibling_survives(1).await;
}

#[tokio::test]
async fn fallback_only_for_unsupported_and_never_accounted_as_upload() {
    let mut relay = Relay::start(true, Error::Unsupported);
    relay.submit(3, b"separate");
    relay.submit(3, b"queue full");
    relay.exchange(1, b"one").await;
    let (to, payload, epoch, alias) = relay.fallback.try_recv().expect("one fallback");
    assert_eq!((to, payload, epoch), (target(3), b"separate".to_vec(), 7));
    assert!(alias.is_none());
    relay.fallback.close();
    relay.submit(3, b"closed");
    relay.exchange(2, b"ok").await;
    relay.stop.cancel();
    relay.finish((5, 5, false)).await;
}

#[tokio::test]
async fn cancelled_reader_and_failed_reply_keep_their_exit_and_accounting() {
    let mut relay = Relay::start(true, Error::Unsupported);
    relay.exchange(1, b"ok").await;
    relay
        .incoming
        .send(Err(Error::Dispatch(TcpDispatchError::Cancelled)))
        .expect("signal group cancellation on the reader");
    relay.finish((2, 2, false)).await;

    let mut relay = Relay::start(true, Error::Unsupported);
    relay.replies.close();
    relay.submit(1, b"out");
    relay.finish((3, 0, false)).await;
}

#[tokio::test]
async fn group_revocation_and_other_failures_keep_the_original_exit() {
    for failure in [
        Error::Dispatch(TcpDispatchError::Cancelled),
        selected(Error::Dispatch(TcpDispatchError::Cancelled)),
        Error::Platform(PlatformNetworkError::Cancelled),
        Error::Io(io::ErrorKind::BrokenPipe),
        Error::Wire,
        Error::DnsCapacity,
        Error::EmptyDatagramUnsupported,
        Error::DatagramTooLarge {
            actual: 2,
            maximum: 1,
        },
        selected(Error::DnsCapacity),
        Error::Dispatch(TcpDispatchError::RouteDropped),
    ] {
        let mut relay = Relay::start(true, failure);
        relay.exchange(1, b"ok").await;
        relay.submit(3, b"error");
        relay.finish((2, 2, false)).await;
    }
}

#[path = "ingress_withdrawal.rs"]
mod ingress_withdrawal;
