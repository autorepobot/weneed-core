// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Identical completion requirements before and after packet ownership moves.
use super::{TunAuxiliaryShutdownReport, TunNativeResources};
use crate::NetworkMonitorStatus;

#[cfg(test)]
#[path = "cleanup_tests.rs"]
mod tests;

impl TunAuxiliaryShutdownReport {
    /// Check the receipts themselves. Labels are for bounded diagnostics only.
    ///
    /// # Errors
    /// Lists every auxiliary component that did not confirm cleanup.
    #[doc(hidden)]
    pub fn audit_cleanup(
        &self,
        monitor: Option<&NetworkMonitorStatus>,
    ) -> Result<(), Vec<&'static str>> {
        let mut failures = Vec::new();
        let mut check = |clean: bool, name: &'static str| {
            if !clean {
                failures.push(name);
            }
        };
        if let Some(status) = monitor {
            check(status.stopped, "monitor.running");
            check(status.worker_joined, "monitor.not_joined");
            check(!status.worker_panicked, "monitor.worker_panicked");
            check(
                status.pending_registrations == 0,
                "monitor.pending_registrations",
            );
        }
        check(self.background_clean, "background");
        check(self.cohosted_clean, "cohosted");
        check(self.dns_ingress_clean, "dns.ingress");
        check(self.configured_dns_joined, "dns.owner");
        if let Some(dns) = &self.configured_dns {
            check(!dns.detour_cleanup_failed(), "dns.detour");
            check(dns.quic_drain().is_none_or(|drain| drain.clean), "dns.quic");
        }
        check(self.registry_entries == 0, "registry");
        check(self.raw_io == 0, "raw_io");
        check(
            self.native_resources == TunNativeResources::default(),
            "native_resources",
        );
        #[cfg(feature = "transport-xhttp")]
        check(self.xhttp_tcp_clean, "xhttp");
        #[cfg(feature = "transport-grpc")]
        check(
            self.grpc
                .is_none_or(weneed_protocols::grpc_client::GrpcClientSnapshot::clean),
            "grpc",
        );
        #[cfg(feature = "transport-anytls")]
        check(
            self.anytls_pool
                .iter()
                .all(weneed_protocols::anytls_client::AnyTlsPoolSnapshot::clean),
            "anytls",
        );
        #[cfg(feature = "transport-mkcp")]
        check(
            self.mkcp.is_none_or(crate::mkcp::MkcpClientSnapshot::clean),
            "mkcp",
        );
        #[cfg(feature = "quic")]
        check(
            self.quic
                .is_none_or(weneed_protocols::QuicTransportSnapshot::clean),
            "quic",
        );
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures)
        }
    }
}
