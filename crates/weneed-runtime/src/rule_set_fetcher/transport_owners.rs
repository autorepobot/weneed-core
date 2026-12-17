// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Detour leaves share lazy drivers without a reference back to their cache.
//! Only the copy leased to an external consumer keeps the backend alive.

use std::sync::Arc;
#[cfg(any(
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp"
))]
use std::sync::OnceLock;

use weneed_config_adapter::OutboundHandlerPlan;

use crate::dial_detour::{DetourBackend, DetourHub};
use crate::ntp_sync::NtpClock;
use crate::raw_native::{EndpointTransport, RawNativeEndpoint, RawNativePrepareError, RelayOwners};
use crate::vless_raw_native::{RawEndpointPrepareContext, RawEndpointRuntime};

pub(crate) struct DetourTransportOwners {
    drivers: Arc<Drivers>,
    backend: Option<Arc<dyn DetourBackend>>,
    relays: Arc<crate::dial_detour::DetourRelays>,
    stop: crate::CancellationToken,
}

#[derive(Default)]
struct EndpointPools {
    relays: RelayOwners,
    mux: Vec<Arc<crate::outbound_mux_pool::OutboundMuxPool>>,
    wireguard: Vec<Arc<crate::wireguard::WireguardEndpointRuntime>>,
}

struct Drivers {
    clock: Arc<NtpClock>,
    hub: Arc<DetourHub>,
    retired: tokio::sync::OnceCell<bool>,
    endpoint_pools: std::sync::Mutex<EndpointPools>,
    #[cfg(feature = "transport-grpc")]
    grpc: std::sync::Mutex<crate::grpc_client::GrpcClientRegistry>,
    #[cfg(feature = "transport-mkcp")]
    mkcp: OnceLock<crate::mkcp::client::ClientDrivers>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    quic: OnceLock<Arc<crate::vless_quic::client::ClientRegistry>>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    quic_max_memory_bytes: u64,
    #[cfg(feature = "transport-xhttp")]
    xhttp: OnceLock<Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>>,
}

impl DetourTransportOwners {
    pub(crate) fn cached(
        clock: Arc<NtpClock>,
        hub: Arc<DetourHub>,
        relays: Arc<crate::dial_detour::DetourRelays>,
        stop: crate::CancellationToken,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        quic_max_memory_bytes: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend: None,
            relays,
            stop,
            drivers: Arc::new(Drivers {
                clock,
                hub,
                retired: tokio::sync::OnceCell::new(),
                endpoint_pools: std::sync::Mutex::default(),
                #[cfg(feature = "transport-grpc")]
                grpc: std::sync::Mutex::default(),
                #[cfg(feature = "transport-mkcp")]
                mkcp: OnceLock::new(),
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                quic: OnceLock::new(),
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                quic_max_memory_bytes,
                #[cfg(feature = "transport-xhttp")]
                xhttp: OnceLock::new(),
            }),
        })
    }

    pub(crate) fn lease(&self, backend: Arc<dyn DetourBackend>) -> Arc<Self> {
        debug_assert!(self.backend.is_none());
        debug_assert!(
            self.drivers
                .hub
                .upgrade()
                .is_some_and(|bound| Arc::ptr_eq(&bound, &backend))
        );
        Arc::new(Self {
            backend: Some(backend),
            drivers: Arc::clone(&self.drivers),
            relays: Arc::clone(&self.relays),
            stop: self.stop.clone(),
        })
    }

    pub(crate) fn cancellation(&self) -> crate::CancellationToken {
        self.stop.clone()
    }

    pub(crate) fn spawn_relay(
        &self,
        work: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), crate::PlatformNetworkError> {
        if self.stop.is_cancelled() {
            return Err(crate::PlatformNetworkError::Cancelled);
        }
        // Retain drivers, not the backend or JoinSet that owns this task.
        let drivers = Arc::clone(&self.drivers);
        self.relays.spawn(async move {
            let _drivers = drivers;
            work.await;
        })
    }

    pub(crate) fn prepare_endpoint(
        &self,
        outbound: &OutboundHandlerPlan,
        inputs: RawEndpointPrepareContext<'_>,
        index: usize,
    ) -> Result<RawNativeEndpoint, RawNativePrepareError> {
        let mut pools = self.drivers.endpoint_pools.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let endpoint = RawNativeEndpoint::prepare(outbound, inputs, Some((&mut pools.relays, index)))?;
        if let EndpointTransport::Stream(stream) = endpoint.transport() {
            pools.mux.extend(
                [stream.mux_pool.clone(), stream.xudp_mux_pool.clone()]
                    .into_iter()
                    .flatten()
                    .filter_map(crate::protocols_runtime_bridge::downcast_mux_pool),
            );
        }
        Ok(endpoint)
    }

    pub(crate) fn register_wireguard(
        &self,
        runtime: Arc<crate::wireguard::WireguardEndpointRuntime>,
    ) {
        self.drivers
            .endpoint_pools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .wireguard
            .push(runtime);
    }

    pub(crate) async fn shutdown(&self, deadline: std::time::Instant) -> bool {
        *self.drivers.retired.get_or_init(|| async {
            self.stop.cancel();
            let now = std::time::Instant::now();
            let mut clean = self.relays.finish(now, deadline.saturating_duration_since(now)).await;
            let pools = std::mem::take(&mut *self.drivers.endpoint_pools.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner));
            for endpoint in pools.wireguard {
                clean &= endpoint
                    .stop_and_drain(deadline.saturating_duration_since(std::time::Instant::now()))
                    .await;
            }
            for pool in pools.mux {
                clean &= pool.shutdown_bounded(deadline).await;
            }
            pools.relays.shutdown(
                #[cfg(feature = "quic")]
                || deadline.saturating_duration_since(std::time::Instant::now()),
            ).await;
            #[cfg(feature = "transport-anytls")]
            {
                clean &= pools
                    .relays
                    .anytls_snapshot()
                    .iter()
                    .all(crate::anytls_client::AnyTlsPoolSnapshot::clean);
            }
            #[cfg(feature = "quic")]
            {
                clean &= pools
                    .relays
                    .quic_monitor()
                    .snapshot()
                    .is_none_or(weneed_protocols::QuicTransportSnapshot::clean);
            }
            #[cfg(feature = "transport-grpc")]
            let clean = {
                let registry = self.drivers.grpc.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner).clone();
                registry.shutdown().await.clean() && clean
            };
            #[cfg(feature = "transport-mkcp")]
            let clean = if let Some(drivers) = self.drivers.mkcp.get() {
                drivers.shutdown(deadline.saturating_duration_since(std::time::Instant::now())).await;
                drivers.monitor().snapshot().clean() && clean
            } else {
                clean
            };
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            let clean = if let Some(registry) = self.drivers.quic.get() {
                registry.shutdown(deadline.saturating_duration_since(std::time::Instant::now())).await;
                registry.snapshot().clean() && clean
            } else {
                clean
            };
            #[cfg(feature = "transport-xhttp")]
            let clean = if let Some(tasks) = self.drivers.xhttp.get() {
                tasks.shutdown(deadline.saturating_duration_since(std::time::Instant::now())).await && clean
            } else {
                clean
            };
            clean
        }).await
    }

    pub(crate) fn clock(&self) -> &Arc<NtpClock> {
        &self.drivers.clock
    }

    #[cfg(not(any(
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    )))]
    pub(crate) fn runtime(&self, _: &OutboundHandlerPlan) -> RawEndpointRuntime<'_> {
        RawEndpointRuntime::new(self.clock())
    }

    /// Only instantiate drivers for leaves actually reached by the detour tree.
    #[cfg(any(
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    pub(crate) fn runtime(&self, outbound: &OutboundHandlerPlan) -> RawEndpointRuntime<'_> {
        let Some(stream) = outbound.stream() else {
            return RawEndpointRuntime::new(self.clock());
        };
        RawEndpointRuntime {
            ntp_clock: self.clock(),
            #[cfg(feature = "transport-mkcp")]
            mkcp: stream.mkcp().map(|_| {
                self.drivers
                    .mkcp
                    .get_or_init(|| crate::mkcp::client::ClientDrivers::new(32))
            }),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            quic: uses_quic(stream).then(|| {
                self.drivers.quic.get_or_init(|| {
                    let registry = crate::vless_quic::client::ClientRegistry::new(32, 16);
                    Arc::new(match crate::connection_budget::current_resource_budgets() {
                        Some(budgets) => {
                            registry.with_shared_memory_budget(Arc::clone(&budgets.quic_memory))
                        }
                        None => registry.with_memory_budget(self.drivers.quic_max_memory_bytes),
                    })
                })
            }),
            #[cfg(feature = "transport-xhttp")]
            xhttp: stream.xhttp().map(|_| {
                self.drivers
                    .xhttp
                    .get_or_init(|| Arc::new(crate::xhttp_tcp_tasks::XhttpTcpTasks::new()))
            }),
        }
    }

    #[cfg(feature = "transport-grpc")]
    pub(crate) fn register(&self, pool: &mut crate::grpc_client::GrpcClientPool) {
        self.drivers
            .grpc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register(pool);
    }

    #[cfg(test)]
    pub(crate) fn leased_hub(&self) -> &Arc<DetourHub> {
        let hub = &self.drivers.hub;
        let backend = self
            .backend
            .as_ref()
            .expect("a returned proxy retains its backend");
        assert!(Arc::ptr_eq(
            &hub.upgrade().expect("live detour hub"),
            backend
        ));
        hub
    }
}

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
fn uses_quic(stream: &weneed_config_adapter::StreamPlan) -> bool {
    #[cfg(feature = "transport-xhttp-h3")]
    if crate::xhttp_h3_outbound::is_h3(stream) || crate::xhttp_h3_outbound::has_h3_download(stream)
    {
        return true;
    }
    cfg!(feature = "transport-quic") && stream.quic().is_some()
}
