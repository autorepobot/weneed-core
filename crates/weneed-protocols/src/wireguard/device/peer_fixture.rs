// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Single-step device actor with the production peer table and an in-memory stack.
use super::command_queue::CommandQueue;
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
    commands: CommandQueue,
    outer: mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
}

impl PeerDevice {
    pub async fn replace_stack(&mut self, stack: WgVirtualStack) {
        self.engine.stack = stack.handle.clone();
        self.handle.stack = stack.handle.clone();
        let previous = std::mem::replace(&mut self.stack, stack);
        previous.stop().await;
    }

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
        let (cmd_tx, commands) = CommandQueue::channel(4);
        let handle = WgDeviceHandle {
            tag: "wg-local".into(),
            stack: stack.handle.clone(),
            cmd_tx,
            peer_sender: commands.peer_sender(),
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
        self.commands.rx.close();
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
        self.commands.rx.len()
    }

    pub fn abandon_command(&mut self) {
        drop(self.commands.rx.try_recv().expect("pending command"));
    }

    pub async fn execute(&mut self) {
        let command = self.commands.rx.try_recv().expect("one submitted command");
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

#[tokio::test]
async fn no_accepted_edit_is_retained_if_the_receiver_drops_during_admission() {
    let mut device = PeerDevice::new(None);
    let command = device.handle.clone();
    let held = command.clone();
    let owner = Arc::new(());
    let witness = Arc::downgrade(&owner);
    let (_, unused) = CommandQueue::channel(1);
    command
        .try_manage(|| {
            // Reserving a slot keeps it usable even after the device has
            // dropped its receiver and drained the previously queued work.
            drop(std::mem::replace(&mut device.commands, unused));
            Box::new(move |_| drop((held, owner)))
        })
        .expect("the slot was reserved");
    let retained = witness.strong_count();
    drop(command);
    device.shutdown().await;
    assert_eq!(retained, 0, "the unfinished edit retained its own mailbox");
    assert!(witness.upgrade().is_none());
}

#[tokio::test]
async fn a_callback_can_enqueue_more_work_without_losing_the_reused_slot() {
    let mut device = PeerDevice::new(None);
    let sender = device.handle.clone();
    let next = sender.clone();
    let (notified, mut observed) = oneshot::channel();
    sender
        .try_manage(move || {
            Box::new(move |_| {
                next.try_manage(move || {
                    Box::new(move |_| {
                        notified.send(73).expect("observer");
                    })
                })
                .expect("nested edit");
            })
        })
        .expect("initial edit");
    device.execute().await;
    assert_eq!(device.queued(), 1);
    device.execute().await;
    assert_eq!(observed.try_recv().expect("nested completion"), 73);
    device.shutdown().await;
}

#[tokio::test]
async fn discarding_an_unclaimed_edit_releases_only_its_own_payload() {
    let mut device = PeerDevice::new(None);
    let sender = device.handle.clone();
    let queue = || {
        let (notified, observer) = oneshot::channel();
        sender
            .try_manage(|| {
                Box::new(move |_| {
                    notified.send(()).expect("observer alive");
                })
            })
            .expect("reserve work");
        observer
    };
    let mut dropped = queue();
    let mut first = queue();
    device.abandon_command();
    assert_eq!(
        dropped.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    );
    let mut second = queue();
    device.execute().await;
    device.execute().await;
    first.try_recv().expect("kept work");
    second.try_recv().expect("replacement work");
    device.shutdown().await;
}
