// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fixed-size per-listener information for the host. The accept loop never
//! resolves a logger, formats an error, waits for a reader or spawns a reporter.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

/// A physical management listener that has failed to set `TCP_NODELAY`.
/// Reusing a binding preserves its history. Rebinding starts a new history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApiTcpNoDelayDiagnostic {
    pub address: SocketAddr,
    /// Failed socket option calls, saturating at `usize::MAX >> 2`.
    pub failures: usize,
    /// The first failure retains its requested value and error category.
    pub first_requested: bool,
    pub first_error: io::ErrorKind,
    /// The value requested by the most recent failed call.
    pub last_failed_request: bool,
    /// A later attempt on this listener succeeded. Already accepted sockets
    /// are not revisited when a subsequent connection succeeds.
    pub recovered: bool,
}

// This word is local process state, never a wire or persistence format.
// Reserve two bits for the most recent failure and its recovery, so a reader
// cannot pair a new count with an old flag on 32-bit or 64-bit hosts.
const REQUESTED: usize = 1;
const FAILED: usize = 2;
const SHIFT: u32 = 2;
const MAX_FAILURES: usize = usize::MAX >> SHIFT;

pub(super) struct TcpNoDelayMonitor {
    address: SocketAddr,
    first: OnceLock<(bool, io::ErrorKind)>,
    summary: AtomicUsize,
}

impl TcpNoDelayMonitor {
    pub(super) fn new(address: SocketAddr) -> Self {
        Self {
            address,
            first: OnceLock::new(),
            summary: AtomicUsize::new(0),
        }
    }

    // Exactly one accept loop writes this monitor throughout its lifetime,
    // including across handoffs. Readers only use load and OnceLock::get.
    pub(super) fn record(&self, requested: bool, outcome: io::Result<()>) {
        let previous = self.summary.load(Ordering::Relaxed);
        let next = match outcome {
            Ok(()) if previous & FAILED == 0 => return,
            Ok(()) => previous & !FAILED,
            Err(error) => {
                self.first.get_or_init(|| (requested, error.kind()));
                let count = ((previous >> SHIFT) + 1).min(MAX_FAILURES);
                (count << SHIFT) | FAILED | usize::from(requested)
            }
        };
        self.summary.store(next, Ordering::Release);
    }

    fn snapshot(&self) -> Option<ApiTcpNoDelayDiagnostic> {
        let word = self.summary.load(Ordering::Acquire);
        if word == 0 {
            return None;
        }
        let &(first_requested, first_error) = self.first.get()?;
        Some(ApiTcpNoDelayDiagnostic {
            address: self.address,
            failures: word >> SHIFT,
            first_requested,
            first_error,
            last_failed_request: word & REQUESTED != 0,
            recovered: word & FAILED == 0,
        })
    }
}

/// A host view has the lifetime of its published server owner. Its entries
/// never retain a socket, an executor or another host.
pub(super) struct TcpListenerDiagnostics {
    pub(super) monitors: Box<[Arc<TcpNoDelayMonitor>]>,
}

impl TcpListenerDiagnostics {
    pub(super) fn snapshot(&self) -> Vec<ApiTcpNoDelayDiagnostic> {
        self.monitors.iter().filter_map(|m| m.snapshot()).collect()
    }
}

#[test]
fn failure_history_counts_attempts_and_recovers_even_at_saturation() {
    let address = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    let monitor = TcpNoDelayMonitor::new(address);
    monitor.record(true, Ok(()));
    assert!(monitor.snapshot().is_none());
    for _ in 0..3 {
        monitor.record(false, Err(io::ErrorKind::Unsupported.into()));
    }
    let first = ApiTcpNoDelayDiagnostic {
        address,
        failures: 3,
        first_requested: false,
        first_error: io::ErrorKind::Unsupported,
        last_failed_request: false,
        recovered: false,
    };
    assert_eq!(monitor.snapshot(), Some(first));
    monitor.record(true, Ok(()));
    assert_eq!(
        monitor.snapshot(),
        Some(ApiTcpNoDelayDiagnostic {
            recovered: true,
            ..first
        })
    );
    monitor.record(true, Err(io::ErrorKind::InvalidInput.into()));
    let again = ApiTcpNoDelayDiagnostic {
        failures: 4,
        last_failed_request: true,
        ..first
    };
    assert_eq!(monitor.snapshot(), Some(again));
    monitor.summary.store(usize::MAX, Ordering::Relaxed);
    monitor.record(false, Err(io::ErrorKind::NotConnected.into()));
    monitor.record(false, Ok(()));
    assert_eq!(
        monitor.snapshot(),
        Some(ApiTcpNoDelayDiagnostic {
            failures: MAX_FAILURES,
            recovered: true,
            ..first
        })
    );
}
