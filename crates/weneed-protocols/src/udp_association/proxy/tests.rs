// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    ProtocolMultiTargetUdpReader, ProtocolMultiTargetUdpWriter, ProtocolUdpReader, ProtocolUdpWriter,
};
use tokio::sync::{Notify, mpsc};

struct RemoteClosed;
impl ProtocolUdpReader for RemoteClosed {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(std::future::ready(Err(UdpDispatchError::Wire)))
    }
}

impl ProtocolMultiTargetUdpReader for RemoteClosed {
    fn recv_with_addr(&mut self) -> NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>> {
        Box::pin(std::future::ready(Err(UdpDispatchError::Wire)))
    }
}

#[derive(Default)]
struct Gates {
    accepted: Notify,
    handoff: Notify,
    closing: Notify,
    release: Notify,
}

struct Controlled(Arc<Gates>);

impl Controlled {
    fn send_packet(&self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async {
            self.0.accepted.notify_one();
            self.0.handoff.notified().await;
            Ok(())
        })
    }

    fn retire(&self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async {
            self.0.closing.notify_one();
            self.0.release.notified().await;
            Ok(())
        })
    }
}

impl ProtocolUdpWriter for Controlled {
    fn send<'a>(&'a mut self, _: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        self.send_packet()
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.retire()
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.retire()
    }
}

impl ProtocolMultiTargetUdpWriter for Controlled {
    fn send_to<'a>(&'a mut self, _: &'a Destination, _: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        self.send_packet()
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.retire()
    }
}

fn packet(payload: Submission) -> ProxyAssocDatagram {
    ProxyAssocDatagram {
        virtual_dst: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53),
        dest: Destination::new(Network::Udp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 53),
        payload,
    }
}

#[tokio::test(start_paused = true)]
async fn confirmation_follows_the_write_and_retirement_closes_admission_first() {
    for multi in [true, false] {
        let (tx, requests) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let gates = Arc::new(Gates::default());
        let writer = Controlled(Arc::clone(&gates));
        let (first, receipt) = Completion::Written.prepare(vec![7]);
        let first = packet(first);
        let stop = cancel.clone();
        let worker = async move {
            if multi {
                MultiSession {
                    first, requests, replies, cancel,
                    filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                    domain_only: false,
                }.run((Box::new(RemoteClosed), Box::new(writer))).await;
            } else {
                let conn = UdpConnection::from_parts(
                    Box::new(RemoteClosed), Box::new(writer), None,
                    #[cfg(feature = "transport-mkcp")]
                    None,
                );
                run_single_target_proxy_assoc(conn, first, requests, replies, cancel).await;
            }
        };
        let check = async {
            gates.accepted.notified().await;
            let mut receipt = std::pin::pin!(receipt.wait(&stop));
            std::future::poll_fn(|cx| {
                assert!(receipt.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            }).await;
            gates.handoff.notify_one();
            receipt.await.expect("writer confirmed");
            gates.closing.notified().await;
            assert!(tx.is_closed(), "no upload can be queued while the carrier drains");
            gates.release.notify_one();
        };
        tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(worker, check) })
            .await.expect("handoff and close");
    }
}
