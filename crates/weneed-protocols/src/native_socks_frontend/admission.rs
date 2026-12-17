// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fair TCP admission shared by all bound addresses of one Core.

use super::BoundRawInbound;
use crate::inbound_listener::reserve_and_accept;
use std::io;
use std::net::SocketAddr;
use std::task::Poll;
use std::time::Instant;
use weneed_config_adapter::{CoreConfigPlan, InboundSocketOptions};

pub(super) struct InboundSocket {
    pub socket: tokio::net::TcpStream,
    pub peer_addr: SocketAddr,
    pub admitted_at: Instant,
    pub inbound_index: usize,
    pub physical_socket_options: InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub physical_netns:
        Option<std::sync::Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>>,
}

pub(super) struct ListenerAdmission {
    listeners: Vec<BoundRawInbound>,
    cursor: usize,
    vet_first: bool,
    // Retain the inbound identity and original physical options, never an
    // index into the vector that can shift when another listener is stopped.
    pending: Option<InboundSocket>,
}

impl ListenerAdmission {
    pub fn new(mut listeners: Vec<BoundRawInbound>, config: &CoreConfigPlan) -> Self {
        for listener in &mut listeners {
            if listener.spec.access_control.is_none() {
                listener.spec.access_control = config
                    .inbounds()
                    .get(listener.spec.index)
                    .and_then(|inbound| inbound.access_control().cloned());
            }
        }
        let vet_first = listeners
            .iter()
            .any(|bound| bound.spec.access_control.is_some());
        Self {
            listeners,
            cursor: 0,
            vet_first,
            pending: None,
        }
    }

    pub(super) fn can_suspend(&self, original_count: usize) -> bool {
        self.pending.is_none() && self.listeners.len() == original_count
    }

    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }

    pub fn stop(&mut self) {
        self.pending = None;
        self.listeners.clear();
    }

    pub fn stop_inbound(&mut self, inbound_index: usize) {
        if self
            .pending
            .as_ref()
            .is_some_and(|peer| peer.inbound_index == inbound_index)
        {
            self.pending = None;
        }
        self.listeners
            .retain(|listener| listener.spec.index != inbound_index);
        self.cursor = 0;
        self.vet_first = self
            .listeners
            .iter()
            .any(|bound| bound.spec.access_control.is_some());
    }

    pub async fn next<P>(
        &mut self,
        reserve: impl Future<Output = io::Result<P>>,
    ) -> io::Result<Option<(InboundSocket, P)>> {
        reserve_and_accept(
            &mut self.pending,
            accept(&self.listeners, &mut self.cursor),
            reserve,
            self.vet_first,
        )
        .await
    }
}

async fn accept(
    listeners: &[BoundRawInbound],
    cursor: &mut usize,
) -> io::Result<Option<InboundSocket>> {
    std::future::poll_fn(|cx| {
        let count = listeners.len();
        for offset in 0..count {
            let index = (*cursor + offset) % count;
            let slot = &listeners[index];
            // Tokio registers a new socket against the current driver at
            // poll_accept. Keep the listening FD on the generation runtime.
            let accepted = {
                let _scope = slot
                    .accepted_driver
                    .as_ref()
                    .map(tokio::runtime::Handle::enter);
                slot.listener.poll_accept(cx)
            };
            if let Poll::Ready(result) = accepted {
                let (socket, peer_addr) = result?;
                *cursor = (index + 1) % count;
                if slot
                    .spec
                    .access_control
                    .as_ref()
                    .is_some_and(|acl| !acl.allows(peer_addr.ip()))
                {
                    return Poll::Ready(Ok(None));
                }
                return Poll::Ready(Ok(Some(InboundSocket {
                    socket,
                    peer_addr,
                    admitted_at: Instant::now(),
                    inbound_index: slot.spec.index,
                    physical_socket_options: slot.spec.socket_options.clone(),
                    #[cfg(target_os = "linux")]
                    physical_netns: slot.netns.clone(),
                })));
            }
        }
        Poll::Pending
    })
    .await
}
