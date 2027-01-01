// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One return slot belongs to each allocated virtual UDP port. Only the
//! allocating actor consumes returns and makes those ports available again.
use super::{StackCmd, stack_stopped};
use std::io;
use tokio::sync::{mpsc, watch};

pub(in crate::wireguard) const FIRST_EPHEMERAL: u16 = 49_152;
pub(in crate::wireguard) const EPHEMERAL_COUNT: usize = (u16::MAX - FIRST_EPHEMERAL) as usize + 1;

pub(in crate::wireguard) struct PortReturns {
    tickets: mpsc::Sender<u16>,
    returned: mpsc::Receiver<u16>,
}

impl PortReturns {
    pub(in crate::wireguard) fn new() -> Self {
        let (tickets, returned) = mpsc::channel(EPHEMERAL_COUNT);
        Self { tickets, returned }
    }

    pub(in crate::wireguard) fn allocate(
        &self,
        allocate: impl FnOnce() -> io::Result<u16>,
    ) -> io::Result<WgUdpPortGuard> {
        let ticket = self
            .tickets
            .clone()
            .try_reserve_owned()
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "exhausted WireGuard stack ephemeral ports",
                ),
                mpsc::error::TrySendError::Closed(_) => stack_stopped(),
            })?;
        Ok(WgUdpPortGuard {
            port: allocate()?,
            ticket: Some(ticket),
        })
    }

    pub(in crate::wireguard) async fn next(&mut self) -> Option<u16> {
        self.returned.recv().await
    }

    pub(in crate::wireguard) fn before_command(
        &mut self,
        cmd: &StackCmd,
        release: impl FnMut(u16),
    ) {
        if matches!(
            cmd,
            StackCmd::DialTcp { .. } | StackCmd::OpenOutboundUdp { .. }
        ) {
            self.drain(release);
        }
    }

    pub(in crate::wireguard) fn drain(&mut self, mut release: impl FnMut(u16)) {
        if self.returned.is_empty() {
            return;
        }
        // Allocation is serialized with this loop, so at most one return
        // per port can arrive even if every outstanding owner is dropped.
        while let Ok(port) = self.returned.try_recv() {
            release(port);
        }
    }
}

// The unclaimed reply, socket halves, queued commands and pending device
// frames all share the same guard. The delivery table does not retain it.
pub(in crate::wireguard) struct WgUdpPortGuard {
    port: u16,
    ticket: Option<mpsc::OwnedPermit<u16>>,
}

impl WgUdpPortGuard {
    pub(in crate::wireguard) fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for WgUdpPortGuard {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            // The sender returned by send is not needed by the departing owner.
            drop(ticket.send(self.port));
        }
    }
}

/// A stopped stack cannot admit a new open or send. Once enqueued, a
/// datagram stays with the consumer and cannot be retried by its caller.
pub(super) async fn enqueue(
    commands: &mpsc::Sender<StackCmd>,
    stop: &watch::Receiver<bool>,
    cmd: StackCmd,
) -> io::Result<()> {
    if *stop.borrow() {
        return Err(stack_stopped());
    }
    match commands.try_send(cmd) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(stack_stopped()),
        Err(mpsc::error::TrySendError::Full(pending)) => {
            let mut stopped = stop.clone();
            tokio::select! {
                biased;
                _ = stopped.changed() => Err(stack_stopped()),
                result = commands.send(pending) => result.map_err(|_| stack_stopped()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[test]
    fn return_capacity_is_reserved_once_and_tcp_also_reclaims_pending_ports() {
        let mut ports = PortReturns::new();
        let capacity = ports.tickets.clone();
        let held = capacity
            .try_reserve_many(EPHEMERAL_COUNT - 1)
            .expect("hold all but one slot");
        let failed = ports.allocate(|| Err(io::ErrorKind::AddrNotAvailable.into()));
        assert!(matches!(failed,Err(err) if err.kind()==io::ErrorKind::AddrNotAvailable));
        let guard = ports
            .allocate(|| Ok(FIRST_EPHEMERAL))
            .expect("recovered slot");
        assert_eq!(capacity.capacity(), 0);
        let denied = ports.allocate(|| panic!("allocator called with no return capacity"));
        assert!(matches!(denied,Err(err) if err.kind()==io::ErrorKind::AddrInUse));
        drop(guard);
        assert_eq!(capacity.capacity(), 0, "return still outstanding");
        let (reply_tx, _reply_rx) = oneshot::channel();
        let dial = StackCmd::DialTcp {
            dst: ([10, 55, 0, 2], 443).into(),
            deadline: tokio::time::Instant::now(),
            reply_tx,
        };
        let mut returned = Vec::new();
        ports.before_command(&dial, |port| returned.push(port));
        assert_eq!(returned, [FIRST_EPHEMERAL]);
        assert_eq!(capacity.capacity(), 1);
        drop(held);
        assert_eq!(capacity.capacity(), EPHEMERAL_COUNT);
    }
}
