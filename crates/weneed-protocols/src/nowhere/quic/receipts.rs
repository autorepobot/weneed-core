// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One optional accounting sink per listener generation. A pending stream owns
//! its registry entry through publication, without granting the sink stop rights.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use super::super::flow::FlowResult;
use crate::inbound::InboundServices;
use crate::native_socks_transport::NativeFrontendReport as _;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::vless_raw_state::{RawRegistry, SessionRegistration};

/// Synchronous bookkeeping for Portal requests, not QUIC connections or packets.
pub trait QuicFlowReports: Send + Sync + 'static {
    /// Start observing a request and indicate whether to capture optional details.
    fn started(&self) -> bool;

    /// Release the in-flight observation if no terminal result was produced.
    fn abandoned(&self);

    /// The registry entry identified by 'id' is still live during this call.
    fn completed(
        &self,
        id: usize,
        admitted_at: Instant,
        peer_addr: SocketAddr,
        report: AsyncRawSocksSessionReport,
    );
}

/// Bind the current generation's reporting capability to one listener.
/// Bare inbound services retain the standalone protocol runner's behavior.
pub struct QuicListenerServices {
    pub(super) inbound: Arc<InboundServices>,
    pub(super) reports: Option<Arc<dyn QuicFlowReports>>,
}

impl QuicListenerServices {
    #[must_use]
    pub fn observed(inbound: Arc<InboundServices>, reports: Arc<dyn QuicFlowReports>) -> Self {
        Self {
            inbound,
            reports: Some(reports),
        }
    }
}

impl From<Arc<InboundServices>> for QuicListenerServices {
    fn from(inbound: Arc<InboundServices>) -> Self {
        Self {
            inbound,
            reports: None,
        }
    }
}

pub(super) struct FlowReceipt<'a> {
    pub(super) registration: SessionRegistration,
    reports: Option<&'a dyn QuicFlowReports>,
}

impl<'a> FlowReceipt<'a> {
    pub(super) fn begin(
        registry: &Arc<RawRegistry>,
        reports: Option<&'a dyn QuicFlowReports>,
    ) -> Self {
        let details = reports.is_none_or(QuicFlowReports::started);
        Self {
            registration: registry.register_with_report_details(details),
            reports,
        }
    }

    pub(super) fn finish(
        mut self,
        outcome: FlowResult,
        mut report: AsyncRawSocksSessionReport,
        admitted_at: Instant,
        peer: SocketAddr,
    ) {
        if let Some(reports) = self.reports.take() {
            report.set_result(outcome);
            reports.completed(self.registration.id(), admitted_at, peer, report);
        }
    }
}

impl Drop for FlowReceipt<'_> {
    fn drop(&mut self) {
        if let Some(reports) = self.reports.take() {
            reports.abandoned();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Pending(AtomicUsize);

    impl QuicFlowReports for Pending {
        fn started(&self) -> bool {
            self.0.fetch_add(1, Ordering::Relaxed);
            false
        }

        fn abandoned(&self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }

        fn completed(&self, _: usize, _: Instant, _: SocketAddr, _: AsyncRawSocksSessionReport) {
            panic!("dropping a pending future must not invent a terminal result");
        }
    }

    #[test]
    fn an_unfinished_request_only_releases_its_own_registration() {
        let registry = Arc::new(RawRegistry::default());
        let parent = registry.register();
        let watcher = Pending::default();
        let flow = FlowReceipt::begin(&registry, Some(&watcher));
        assert_eq!(registry.len(), 2);
        assert_eq!(watcher.0.load(Ordering::Relaxed), 1);
        drop(flow);
        assert_eq!(watcher.0.load(Ordering::Relaxed), 0);
        assert_eq!(registry.len(), 1);
        assert!(registry.get(parent.id()).is_some());
        drop(parent);
        assert!(registry.is_empty());
    }
}
