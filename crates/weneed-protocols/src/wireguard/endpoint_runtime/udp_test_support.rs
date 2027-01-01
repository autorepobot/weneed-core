// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive a prepared endpoint through the same channels as an accepted UDP flow.
//! No device, listener, host route or tunnel is started.

use super::{WireguardEndpointRuntime, WireguardStartServices};
use crate::wireguard::stack::{InboundUdpReply, WgUdpDatagram, accepted_wg_udp_flow};
use std::net::SocketAddr;
use std::sync::{Arc, atomic::Ordering};
use tokio::sync::{Notify, mpsc};
use weneed_reality_server_flight::CancellationToken;

pub struct DatagramHarness {
    endpoint: Arc<WireguardEndpointRuntime>,
    source: SocketAddr,
    packets: mpsc::Sender<WgUdpDatagram>,
    replies: mpsc::Receiver<InboundUdpReply>,
    stop: CancellationToken,
    worker: tokio::task::JoinHandle<()>,
}

impl DatagramHarness {
    #[must_use]
    pub fn start(
        endpoint: Arc<WireguardEndpointRuntime>,
        services: WireguardStartServices,
        source: SocketAddr,
        initial: SocketAddr,
    ) -> Self {
        let device_id = 1;
        {
            let mut peers = endpoint.peers.lock().expect("prepared peer table");
            assert!(peers.by_peer_id.is_empty());
            assert_eq!(peers.by_account.len(), 1);
            let (account, peer) = peers.by_account.iter_mut().next().expect("synthetic peer");
            let account = account.clone();
            peer.attach(Some(device_id));
            peers.by_peer_id.insert(device_id, account);
        }
        let (packets, incoming) = mpsc::channel(16);
        let (delivery, replies) = mpsc::channel(16);
        let flow = accepted_wg_udp_flow(
            device_id,
            source,
            initial,
            incoming,
            delivery,
            Arc::new(Notify::new()),
        );
        let stop = CancellationToken::new();
        let owner = Arc::clone(&endpoint);
        let token = stop.clone();
        let worker = tokio::spawn(async move {
            owner
                .handle_inbound_udp(flow, Arc::new(services), token)
                .await;
        });
        Self {
            endpoint,
            source,
            packets,
            replies,
            stop,
            worker,
        }
    }

    pub async fn submit(&self, dst: SocketAddr, payload: Vec<u8>) {
        self.packets
            .send(WgUdpDatagram {
                src: self.source,
                dst,
                payload,
            })
            .await
            .expect("active peer");
    }

    pub async fn reply(&mut self) -> (SocketAddr, SocketAddr, Vec<u8>) {
        let reply = self.replies.recv().await.expect("WireGuard delivery");
        (reply.from, reply.to, reply.payload)
    }

    #[must_use]
    pub fn refusals(&self) -> u32 {
        self.endpoint.capacity_rejections.load(Ordering::Acquire)
    }

    pub async fn finish(mut self) {
        self.stop.cancel();
        self.worker.await.expect("join accepted flow");
        assert!(matches!(
            self.replies.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }
}
