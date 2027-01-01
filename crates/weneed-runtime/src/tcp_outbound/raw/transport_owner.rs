// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The sole transport owner travels from preparation to the primary I/O runtime.
//! A co-hosted dispatch view only borrows endpoints. It cannot publish a runtime
//! or acquire the shutdown handles of the parent.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::DetourBackendLease;

type Endpoint = Arc<crate::wireguard::WireguardEndpointRuntime>;

pub(crate) struct TransportOwner {
    pub(super) io_owner: tokio::sync::watch::Sender<Option<tokio::runtime::Handle>>,
    pub(super) relays: crate::raw_native::RelayOwners,
    #[cfg(feature = "transport-grpc")]
    pub(super) grpc: Option<crate::grpc_client::GrpcClientRegistry>,
    #[cfg(feature = "transport-mkcp")]
    pub(super) mkcp: Option<crate::mkcp::client::ClientDrivers>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(super) quic: Option<Arc<crate::vless_quic::client::ClientRegistry>>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) xhttp_tasks: Option<Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
    pub(super) mux_pools: Box<[Arc<crate::outbound_mux_pool::OutboundMuxPool>]>,
    pub(super) wireguard: Vec<Endpoint>,
    pub(super) endpoints_clean: bool,
    pub(super) detour: DetourBackendLease,
}

pub(crate) struct TransportShutdown {
    endpoints_clean: bool,
    #[cfg(feature = "transport-grpc")]
    pub(crate) grpc: Option<crate::grpc_client::GrpcClientSnapshot>,
    #[cfg(feature = "transport-mkcp")]
    pub(crate) mkcp: Option<crate::MkcpClientSnapshot>,
    #[cfg(feature = "quic")]
    pub(crate) quic: Option<crate::QuicTransportSnapshot>,
    #[cfg(feature = "transport-anytls")]
    pub(crate) anytls: Vec<crate::anytls_client::AnyTlsPoolSnapshot>,
    #[cfg(feature = "transport-xhttp")]
    pub(crate) xhttp: Option<crate::xhttp_tcp_tasks::XhttpTcpTaskSnapshot>,
}

impl TransportShutdown {
    pub(crate) fn tasks_clean(&self) -> bool {
        #[cfg(feature = "transport-xhttp")]
        if self.xhttp.is_some_and(|s| !s.clean()) {
            return false;
        }
        #[cfg(feature = "transport-anytls")]
        if self.anytls.iter().any(|pool| !pool.clean()) {
            return false;
        }
        self.endpoints_clean
    }
}

/// A non-owning view of carriers that must finish while their paths still
/// admit final writes. Active sessions keep their existing drain budget.
#[derive(Default)]
pub(crate) struct IdlePools {
    #[cfg(feature = "transport-xhttp")]
    xhttp: Option<std::sync::Weak<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
    #[cfg(feature = "transport-anytls")]
    anytls: crate::anytls_client::IdleDrain,
    mux: Box<[std::sync::Weak<crate::outbound_mux_pool::OutboundMuxPool>]>,
}

impl IdlePools {
    pub(crate) fn begin(&self) {
        #[cfg(feature = "transport-xhttp")]
        if let Some(tasks) = self.xhttp.as_ref().and_then(std::sync::Weak::upgrade) {
            tasks.begin_idle_drain();
        }
        #[cfg(feature = "transport-anytls")]
        self.anytls.begin();
        for pool in self.mux.iter().filter_map(std::sync::Weak::upgrade) {
            pool.begin_idle_drain();
        }
    }

    pub(crate) fn pending(&self) -> bool {
        #[cfg(feature = "transport-xhttp")]
        if self.xhttp.as_ref().and_then(std::sync::Weak::upgrade)
            .is_some_and(|tasks| tasks.idle_drain_pending())
        {
            return true;
        }
        #[cfg(feature = "transport-anytls")]
        if self.anytls.pending() {
            return true;
        }
        self.mux.iter().filter_map(std::sync::Weak::upgrade)
            .any(|pool| pool.drain_pending())
    }
}

#[cfg(all(feature = "quic", feature = "tun-tcp"))]
pub(crate) struct IdleQuicPools {
    relays: weneed_quic_transport::runtime::IdleSweep,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    clients: Option<crate::vless_quic::client::IdleClientMonitor>,
}

#[cfg(all(feature = "quic", feature = "tun-tcp"))]
#[derive(Default)]
pub(crate) struct IdleQuicRelease {
    relays: weneed_quic_transport::runtime::IdleRetirement,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    clients: crate::vless_quic::client::RetiringClients,
}

#[cfg(all(feature = "quic", feature = "tun-tcp"))]
impl IdleQuicPools {
    pub(crate) fn begin(&self) -> IdleQuicRelease {
        IdleQuicRelease {
            relays: self.relays.begin(),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            clients: self.clients.as_ref().map_or_default(crate::vless_quic::client::IdleClientMonitor::begin),
        }
    }
}

#[cfg(all(feature = "quic", feature = "tun-tcp"))]
impl IdleQuicRelease {
    pub(crate) fn pending(&self) -> bool {
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if self.clients.pending() {
            return true;
        }
        self.relays.pending()
    }
}

impl TransportOwner {
    #[cfg(all(feature = "quic", feature = "tun-tcp"))]
    pub(crate) fn quic_idle_sweep(&self) -> IdleQuicPools {
        IdleQuicPools {
            relays: self.relays.quic_idle_sweep(),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            clients: self.quic.as_deref().map(crate::vless_quic::client::ClientRegistry::idle_monitor),
        }
    }

    pub(crate) fn idle_pools(&self) -> IdlePools {
        IdlePools {
            #[cfg(feature = "transport-xhttp")]
            xhttp: self.xhttp_tasks.as_ref().map(Arc::downgrade),
            #[cfg(feature = "transport-anytls")]
            anytls: self.relays.idle_pools(),
            mux: self.mux_pools.iter().map(Arc::downgrade).collect(),
        }
    }

    pub(crate) fn bind_endpoints(&self, runtime: &tokio::runtime::Handle) -> std::io::Result<()> {
        self.detour.backend.bind_runtime(runtime)?;
        for endpoint in self.endpoints() {
            endpoint.bind_io_owner(runtime, &self.detour.shutdown)?;
        }
        Ok(())
    }

    pub(crate) fn publish_runtime(&self, runtime: &tokio::runtime::Handle) -> std::io::Result<()> {
        self.bind_endpoints(runtime)?;
        self.io_owner.send_replace(Some(runtime.clone()));
        Ok(())
    }

    #[cfg(feature = "transport-grpc")]
    pub(crate) fn grpc_monitor(&self) -> Option<crate::grpc_client::GrpcClientMonitor> {
        self.grpc
            .as_ref()
            .map(crate::grpc_client::GrpcClientRegistry::monitor)
    }

    #[cfg(feature = "transport-mkcp")]
    pub(crate) fn mkcp_monitor(&self) -> Option<crate::mkcp::client::ClientDriverMonitor> {
        self.mkcp
            .as_ref()
            .map(crate::mkcp::client::ClientDrivers::monitor)
    }

    #[cfg(feature = "quic")]
    pub(crate) fn quic_monitor(&self) -> weneed_quic_transport::runtime::Monitor {
        let monitor = self.relays.quic_monitor();
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        let mut monitor = monitor;
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if let Some(registry) = &self.quic {
            registry.observe(&mut monitor);
        }
        monitor
    }

    #[cfg(all(feature = "tun-tcp", feature = "transport-anytls"))]
    pub(crate) fn anytls_observers(
        &self,
    ) -> Vec<(usize, crate::anytls_client::AnyTlsPoolObserver)> {
        self.relays.anytls_observers()
    }

    pub(crate) fn endpoints(&self) -> &[Endpoint] {
        &self.wireguard
    }

    /// Stop endpoints while the transports used by their detours still exist.
    /// Retire a slot only after its drain completes, including on startup unwind.
    pub(crate) async fn stop_endpoints(&mut self, started: Instant, limit: Duration) {
        self.endpoints_clean &= self.detour.backend.finish(started, limit).await;
        while let Some(endpoint) = self.wireguard.last() {
            self.endpoints_clean &= endpoint
                .stop_and_drain(limit.saturating_sub(started.elapsed()))
                .await;
            self.wireguard.pop();
        }
    }

    pub(crate) async fn shutdown(mut self, started: Instant, limit: Duration) -> TransportShutdown {
        self.stop_endpoints(started, limit).await;
        self.io_owner.send_replace(None);
        // A pooled mux carrier can retain an RPC after the last application
        // stream leaves. Join the carrier before its parent takes a final
        // snapshot. All the pools share the original shutdown deadline.
        let deadline = started.checked_add(limit).unwrap_or(started);
        for pool in &self.mux_pools {
            self.endpoints_clean &= pool.shutdown_bounded(deadline).await;
        }
        #[cfg(feature = "transport-grpc")]
        let grpc = if let Some(pool) = &self.grpc {
            Some(pool.shutdown().await)
        } else {
            None
        };
        self.relays.shutdown(
            #[cfg(feature = "quic")]
            || limit.saturating_sub(started.elapsed()),
        ).await;
        #[cfg(feature = "transport-mkcp")]
        let mkcp = if let Some(drivers) = &self.mkcp {
            drivers
                .shutdown(limit.saturating_sub(started.elapsed()))
                .await;
            Some(drivers.monitor().snapshot())
        } else {
            None
        };
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        let quic = if let Some(registry) = &self.quic {
            registry
                .shutdown(limit.saturating_sub(started.elapsed()))
                .await;
            Some(registry.snapshot())
        } else {
            None
        };
        #[cfg(all(feature = "quic", not(any(feature = "transport-quic", feature = "transport-xhttp-h3"))))]
        let quic = None;
        #[cfg(feature = "quic")]
        let mut quic = quic;
        #[cfg(feature = "quic")]
        self.relays.include_quic_stats(&mut quic);
        #[cfg(feature = "transport-xhttp")]
        let xhttp = if let Some(tasks) = &self.xhttp_tasks {
            let clean = tasks
                .shutdown(limit.saturating_sub(started.elapsed()))
                .await;
            let snapshot = tasks.snapshot();
            debug_assert_eq!(clean, !snapshot.failed);
            Some(snapshot)
        } else {
            None
        };
        TransportShutdown {
            endpoints_clean: self.endpoints_clean,
            #[cfg(feature = "transport-grpc")]
            grpc,
            #[cfg(feature = "transport-mkcp")]
            mkcp,
            #[cfg(feature = "quic")]
            quic,
            #[cfg(feature = "transport-anytls")]
            anytls: self.relays.anytls_snapshot(),
            #[cfg(feature = "transport-xhttp")]
            xhttp,
        }
    }
}
