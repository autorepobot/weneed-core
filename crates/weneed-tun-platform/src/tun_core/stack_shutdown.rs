// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stack reports are ordered by device, independent of actor completion order.
use std::io;
use weneed_tun_tcp::{TunTcpHandle, TunTcpReport};

/// Keep the original setup error while joining every earlier packet owner.
pub(super) async fn rollback_started(stacks: Vec<TunTcpHandle>, cause: io::Error) -> io::Error {
    if stacks.is_empty() {
        return cause;
    }
    let mut reports = Vec::with_capacity(stacks.len());
    for stack in stacks {
        reports.push(stack.stop().await);
    }
    let status = StackShutdown::summarize(reports);
    if !status.drained || status.packet_error.is_some() {
        weneed_platform_net::log_runtime::emit_global_runtime_warn(
            "tun",
            &format!(
                "packet stack rollback after startup failure: drained={}, packet_error={:?}",
                status.drained, status.packet_error,
            ),
        );
    }
    cause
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
