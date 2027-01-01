// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stack reports are ordered by device, independent of actor completion order.
use crate::tun_hooks::{SystemTunRollback, SystemTunRollbackOutcome};
use std::io;
use std::time::Instant;
use weneed_tun_tcp::{TunTcpHandle, TunTcpReport};

/// Keep the original setup error while joining every earlier packet owner.
pub(super) async fn rollback_started(stacks: Vec<TunTcpHandle>, cause: io::Error) -> io::Error {
    if stacks.is_empty() {
        return cause;
    }
    let started_at = Instant::now();
    let mut reports = Vec::with_capacity(stacks.len());
    for stack in stacks {
        reports.push(stack.stop().await);
    }
    let status = StackShutdown::summarize(reports);
    let (outcome, detail) = if !status.drained || status.packet_error.is_some() {
        let message = format!(
            "packet stack rollback after startup failure: drained={}, packet_error={:?}",
            status.drained, status.packet_error,
        );
        weneed_platform_net::log_runtime::emit_global_runtime_warn("tun", &message);
        (
            SystemTunRollbackOutcome::Incomplete,
            Some(io::Error::other(message)),
        )
    } else {
        (SystemTunRollbackOutcome::Complete, None)
    };
    SystemTunRollback {
        started_at,
        outcome,
    }
    .attach(cause, detail)
}

pub(super) struct StackShutdown {
    pub primary: Option<TunTcpReport>,
    pub packet_error: Option<io::ErrorKind>,
    pub drained: bool,
}

impl StackShutdown {
    pub fn summarize(reports: Vec<io::Result<TunTcpReport>>) -> Self {
        let drained = reports.iter().all(|result| {
            result.as_ref().is_ok_and(|report| {
                !report.snapshot.actor_alive
                    && report.snapshot.backend_closed
                    && report.snapshot.active_flows == 0
                    && report.snapshot.queued_packets == 0
            })
        });
        let packet_error = reports
            .iter()
            .find_map(|result| match result {
                Ok(report) => report.exit_error,
                Err(error) => Some(error.kind()),
            })
            .or_else(|| reports.is_empty().then_some(io::ErrorKind::Other));
        Self {
            primary: reports.into_iter().next().and_then(Result::ok),
            packet_error,
            drained,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use io::ErrorKind::{BrokenPipe, Other, PermissionDenied};
    use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig, spawn};

    #[tokio::test]
    async fn failed_partial_stack_join_cannot_be_hidden_by_a_clean_outer_adapter() {
        use crate::tun_hooks::SystemTunStartFailure;
        use std::sync::Arc;
        use tokio::sync::Notify;
        struct Broken(Arc<Notify>);
        impl weneed_tun_tcp::PacketIo for Broken {
            fn mtu(&self) -> usize {
                1500
            }
            fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
                Err(PermissionDenied.into())
            }
            fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
                Err(PermissionDenied.into())
            }
            fn close(&mut self) {
                self.0.notify_one();
            }
        }
        let closed = Arc::new(Notify::new());
        let (stack, _rx) = spawn(Broken(Arc::clone(&closed)), TunTcpConfig::default())
            .expect("start a controlled failing actor");
        let error = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            closed.notified().await;
            rollback_started(
                vec![stack],
                io::Error::from(io::ErrorKind::AddrNotAvailable),
            )
            .await
        })
        .await
        .expect("bound the partial teardown");
        let earlier = SystemTunRollback::from_start_error(&error).expect("partial stack receipt");
        let auxiliary = SystemTunRollback {
            started_at: Instant::now(),
            outcome: SystemTunRollbackOutcome::Complete,
        }
        .attach(error, None);
        let outer = SystemTunStartFailure::roll_back_io(&auxiliary, false, || Ok(()));
        assert_eq!(auxiliary.kind(), io::ErrorKind::AddrNotAvailable);
        assert_eq!(outer.rollback, Some(earlier));
        assert_eq!(
            outer.rollback.expect("receipt").outcome,
            SystemTunRollbackOutcome::Incomplete
        );
        assert_eq!(Arc::strong_count(&closed), 1);
    }

    #[tokio::test]
    async fn stack_reports_keep_primary_identity_and_first_error_in_device_order() {
        let (device, _peer) = MemoryPacketIo::pair(1500, 2).expect("packet pair");
        let (handle, _rx) = spawn(device, TunTcpConfig::default()).expect("test packet actor");
        let clean = tokio::time::timeout(std::time::Duration::from_secs(30), handle.stop())
            .await
            .expect("bounded stop")
            .expect("clean actor");
        assert!(clean.exit_error.is_none());
        let mut failed = clean.clone();
        failed.exit_error = Some(PermissionDenied);
        let mut busy = clean.clone();
        busy.snapshot.queued_packets = 1;
        for (reports, primary, error, drained) in [
            (vec![], None, Some(Other), true),
            (
                vec![Ok(clean.clone()), Ok(clean.clone())],
                Some(None),
                None,
                true,
            ),
            (vec![Ok(clean.clone()), Ok(busy)], Some(None), None, false),
            (
                vec![Ok(clean.clone()), Ok(failed.clone())],
                Some(None),
                Some(PermissionDenied),
                true,
            ),
            (
                vec![Ok(clean.clone()), Err(BrokenPipe.into())],
                Some(None),
                Some(BrokenPipe),
                false,
            ),
            (
                vec![Err(BrokenPipe.into()), Ok(clean)],
                None,
                Some(BrokenPipe),
                false,
            ),
            (
                vec![Ok(failed), Err(BrokenPipe.into())],
                Some(Some(PermissionDenied)),
                Some(PermissionDenied),
                false,
            ),
        ] {
            let result = StackShutdown::summarize(reports);
            assert_eq!(result.primary.map(|report| report.exit_error), primary);
            assert_eq!(result.packet_error, error);
            assert_eq!(result.drained, drained);
        }
    }
}
