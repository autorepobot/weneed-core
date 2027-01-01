// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Single-step device actor with the production peer table and an in-memory stack.
use super::engine::DeviceEngine;
use super::handle::{DeviceCmd, SharedCounters, WgDeviceHandle, WgPeerSnapshot, WgPeerSpec};
use crate::wireguard::crypto::WgSecretKey;
use crate::wireguard::protocol::AmneziaWireConfig;
use crate::wireguard::stack::{StackCmd, WgStackConfig, WgVirtualStack, WgVirtualStackHandle};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

pub(in crate::wireguard) struct PeerDevice {
    pub handle: WgDeviceHandle,
    pub peer_id: u32,
    stack: WgVirtualStack,
    engine: DeviceEngine,
    commands: mpsc::Receiver<DeviceCmd>,
    outer: mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
}

impl PeerDevice {
    pub fn new(peer: Option<WgPeerSpec>) -> Self {
        let (egress, _sink) = mpsc::channel(1);
        let config = WgStackConfig {
            addresses: vec![("10.99.0.1".parse().expect("local test address"), 24)],
            ..WgStackConfig::default()
        };
        let (stack, _incoming) = WgVirtualStack::spawn(config, egress).expect("memory stack");
        let local = WgSecretKey::generate().expect("local test identity");
        let public = local.public_key().expect("local public key");
        let counters = Arc::new(SharedCounters::default());
        let mut engine = DeviceEngine::new(
            local,
            public,
            AmneziaWireConfig::default(),
            false,
            stack.handle.clone(),
            None,
            None,
            Arc::clone(&counters),
            None,
            None,
        );
        let peer_id = peer.map_or(7, |p| {
            engine.add_peer_inner(p).expect("install starting peer")
        });
        let (cmd_tx, commands) = mpsc::channel(4);
        let handle = WgDeviceHandle {
            tag: "wg-local".into(),
            stack: stack.handle.clone(),
            cmd_tx,
            shared_counters: counters,
        };
        let (outer, _output) = mpsc::channel(1);
        Self {
            handle,
            peer_id,
            stack,
            engine,
            commands,
            outer,
        }
    }

    pub fn fill(&self) {
        while self.handle.cmd_tx.capacity() > 0 {
            assert!(
                self.handle
                    .cmd_tx
                    .try_send(DeviceCmd::SetForceUnderLoad(false))
                    .is_ok()
            );
        }
    }

    pub fn close(&mut self) {
        self.commands.close();
    }

    pub fn install_on_device(&mut self, peer: WgPeerSpec) {
        self.engine.add_peer_inner(peer).expect("device-only peer");
    }

    pub fn hold_stack_queue(
        &mut self,
    ) -> (tokio::sync::watch::Sender<bool>, mpsc::Receiver<StackCmd>) {
        let (commands, queued) = mpsc::channel(1);
        assert!(
            commands
                .try_send(StackCmd::RevokePeer { peer_id: 0 })
                .is_ok()
        );
        let (ingress, _incoming) = mpsc::channel(1);
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        self.engine.stack = WgVirtualStackHandle::from_parts(
            Arc::new(WgStackConfig::default()),
            commands,
            ingress,
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
            stop_rx,
            None,
        );
        (stop, queued)
    }

    pub fn queued(&self) -> usize {
        self.commands.len()
    }

    pub fn abandon_command(&mut self) {
        drop(self.commands.try_recv().expect("pending command"));
    }

    pub async fn execute(&mut self) {
        let command = self.commands.try_recv().expect("one submitted command");
        self.engine.handle_cmd(command, &self.outer).await;
    }

    pub async fn installed(&mut self) -> Vec<WgPeerSnapshot> {
        let (reply, receive) = oneshot::channel();
        self.engine
            .handle_cmd(DeviceCmd::ListPeers { reply }, &self.outer)
            .await;
        receive.await.expect("device snapshot")
    }

    pub async fn shutdown(self) {
        drop((self.commands, self.handle, self.engine));
        self.stack.stop().await;
    }
}
