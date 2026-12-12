// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Thin runtime bridge connecting `weneed-dns` seams to `weneed-runtime`'s
//! proxy detour dialers (`rule_set_fetcher` / `rule_set_manager`), shared QUIC
//! client pools (`vless_quic::client`), and `config_driven_reality_h2` traits.

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use weneed_config_adapter::{CoreConfigPlan, DnsPlan, OutboundHandlerPlan};
use weneed_dns::config_driven_dns::{
    ConfigDrivenDnsCapabilityError, ConfiguredDnsResolver, ConfiguredTcpDialer, PreparedDnsPlan,
    configured_network_cancellation_bound,
};
use weneed_dns::hooks::{
    DnsAsyncStream, DnsDetourClient, DnsDetourPreparer, register_dns_detour_preparer,
};
#[cfg(feature = "tun-tcp")]
use weneed_dns::hooks::register_dns_udp_detour_opener;
use weneed_platform_net::PlatformNetwork;
use weneed_reality_server_flight::CancellationToken;

use crate::config_driven_reality_h2::{ConfigDrivenResolver, ConfigDrivenTcpDialer};
use crate::rule_set_fetcher::{ConnectedStream, PreparedDetour, dial_detour_host_tcp};
use crate::rule_set_manager::{prepare_detours_map, prepare_dns_detours_from_outbounds};

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use weneed_dns::hooks::register_dns_quic_backend;

// =========================================================================
// 1. Local `config_driven_reality_h2` trait impls for `weneed-dns` types
// =========================================================================

impl ConfigDrivenResolver for ConfiguredDnsResolver {
    fn cancellation_bound(&self) -> Duration {
        configured_network_cancellation_bound()
    }

    fn cancel(&self) {
        self.cancel_owner();
    }
}

impl ConfigDrivenTcpDialer for ConfiguredTcpDialer {
    fn cancellation_bound(&self) -> Duration {
        configured_network_cancellation_bound()
    }

    fn cancel(&self) {
        self.cancel_owner();
    }
}

// =========================================================================
// 2. DNS Detour Bridge (`rule_set_fetcher` / `rule_set_manager`)
// =========================================================================

impl DnsAsyncStream for ConnectedStream {
    #[cfg(target_os = "linux")]
    fn ktls_tcp_socket(&self) -> Option<(&tokio::net::TcpStream, bool)> {
        match self {
            Self::Direct { stream, .. } => Some((stream, false)),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::DetourDuplex { .. } => None,
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct RuntimeDnsDetourClient {
    detour: Arc<PreparedDetour>,
    group_registry_slot: Arc<OnceLock<Arc<crate::OutboundGroupRegistry>>>,
}

impl DnsDetourClient for RuntimeDnsDetourClient {
    fn dial_host_tcp<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        platform: &'a PlatformNetwork,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn DnsAsyncStream>>> + Send + 'a>> {
        Box::pin(async move {
            #[cfg(feature = "experimental-vless-raw-async")]
            let connected = {
                use crate::dial_detour::PlatformNetworkDetourExt as _;
                crate::wireguard::with_wireguard_detour_hub(
                    platform.detour_hub(),
                    dial_detour_host_tcp(host, port, &self.detour, None, platform, deadline, cancel),
                )
                .await
                .map_err(|err| io::Error::other(format!("{err:?}")))?
            };
            #[cfg(not(feature = "experimental-vless-raw-async"))]
            let connected =
                dial_detour_host_tcp(host, port, &self.detour, None, platform, deadline, cancel)
                    .await
                    .map_err(|err| io::Error::other(format!("{err:?}")))?;
            Ok(Box::new(connected) as Box<dyn DnsAsyncStream>)
        })
    }

    fn set_outbound_groups(&self, groups: &Arc<dyn Any + Send + Sync>) {
        if let Ok(arc_reg) = Arc::clone(groups).downcast::<crate::OutboundGroupRegistry>() {
            let _ = self.group_registry_slot.set(arc_reg);
        }
    }

    fn selection_epoch(&self) -> u64 {
        match self.detour.as_ref() {
            PreparedDetour::Group {
                registry, fallback, ..
            } => registry
                .get()
                .map_or(fallback.as_ref(), Arc::as_ref)
                .selection_epoch(),
            _ => 0,
        }
    }
}

struct RuntimeDnsDetourPreparer;

impl DnsDetourPreparer for RuntimeDnsDetourPreparer {
    fn prepare_dns_detours(
        &self,
        outbounds: &[OutboundHandlerPlan],
        detour_indices: Vec<usize>,
        platform: &PlatformNetwork,
    ) -> Result<HashMap<usize, Arc<dyn DnsDetourClient>>, String> {
        let prepared =
            prepare_dns_detours_from_outbounds(outbounds, detour_indices, platform, None)
                .map_err(|err| err.to_string())?;
        let slot = Arc::new(OnceLock::new());
        Ok(prepared
            .into_iter()
            .map(|(idx, detour)| {
                (
                    idx,
                    Arc::new(RuntimeDnsDetourClient {
                        detour,
                        group_registry_slot: Arc::clone(&slot),
                    }) as Arc<dyn DnsDetourClient>,
                )
            })
            .collect())
    }

    fn prepare_dns_detours_full(
        &self,
        config: &CoreConfigPlan,
        detour_indices: Vec<usize>,
        platform: &PlatformNetwork,
        dns_slot: Option<&Arc<OnceLock<ConfiguredDnsResolver>>>,
        group_registry: Option<&Arc<dyn Any + Send + Sync>>,
    ) -> Result<HashMap<usize, Arc<dyn DnsDetourClient>>, String> {
        let group_registry_slot = Arc::new(OnceLock::new());
        if let Some(groups) = group_registry
            && let Ok(arc_reg) = Arc::clone(groups).downcast::<crate::OutboundGroupRegistry>()
        {
            let _ = group_registry_slot.set(arc_reg);
        } else if let Some(existing) =
            crate::OutboundGroupRegistry::lookup_registry_for_config_ptr(
                config.outbounds().as_ptr() as usize,
            )
        {
            let _ = group_registry_slot.set(existing);
        }
        let prepared = prepare_detours_map(
            config,
            detour_indices,
            platform,
            None,
            dns_slot,
            &group_registry_slot,
        )
        .map_err(|err| err.to_string())?;
        Ok(prepared
            .into_iter()
            .map(|(idx, detour)| {
                (
                    idx,
                    Arc::new(RuntimeDnsDetourClient {
                        detour,
                        group_registry_slot: Arc::clone(&group_registry_slot),
                    }) as Arc<dyn DnsDetourClient>,
                )
            })
            .collect())
    }
}

// =========================================================================
// 2b. DNS UDP Detour Bridge (`dial_detour` / `tun_udp_outbound`)
// =========================================================================

#[cfg(feature = "tun-tcp")]
mod udp_detour_bridge {
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::time::Instant;

    use weneed_dns::hooks::{DnsUdpDetourOpener, DnsUdpDetourSession};
    use weneed_platform_net::PlatformNetwork;
    use weneed_platform_net::connection_budget::StreamPermit;
    use weneed_reality_server_flight::CancellationToken;

    use crate::dial_detour::PlatformNetworkDetourExt as _;
    use crate::tun_udp_outbound::{TunUdpReader, TunUdpWriter};

    struct RuntimeUdpDetourSession {
        reader: TunUdpReader,
        writer: TunUdpWriter,
        _permit: Option<StreamPermit>,
    }

    impl DnsUdpDetourSession for RuntimeUdpDetourSession {
        fn send<'a>(
            &'a mut self,
            payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async move { self.writer.send(payload).await.map_err(|_| io::Error::other("udp detour send failed")) })
        }

        fn recv<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + 'a>> {
            Box::pin(async move { self.reader.recv().await.map_err(|_| io::Error::other("udp detour recv failed")) })
        }

        fn close<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                let _ = self.writer.close().await;
            })
        }
    }

    pub(super) struct RuntimeDnsUdpDetourOpener;

    impl DnsUdpDetourOpener for RuntimeDnsUdpDetourOpener {
        fn open_udp<'a>(
            &'a self,
            platform: &'a PlatformNetwork,
            target: weneed_routing_core::Destination,
            deadline: Instant,
            cancel: CancellationToken,
        ) -> Option<
            Pin<
                Box<
                    dyn Future<
                            Output = Result<
                                Option<Box<dyn DnsUdpDetourSession>>,
                                weneed_platform_net::PlatformNetworkError,
                            >,
                        > + Send
                        + 'a,
                >,
            >,
        > {
            let detour = platform.detour_dialer()?;
            Some(Box::pin(async move {
                let open = detour.open_udp(target, deadline, cancel).await?;
                let Some(conn) = open.connection else {
                    return Ok(None);
                };
                let (reader, writer) = conn.split();
                Ok(Some(Box::new(RuntimeUdpDetourSession {
                    reader,
                    writer,
                    _permit: open.stream,
                }) as Box<dyn DnsUdpDetourSession>))
            }))
        }
    }
}

// =========================================================================
// 3. DNS QUIC Bridge (`vless_quic::client` for DoQ / DoH3)
// =========================================================================

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
mod quic_bridge {
    use std::any::Any;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::Duration;

    use weneed_config_adapter::{GeneralQuicLimits, NativeQuicGeneralPlan, RawTlsClientPlan};
    use weneed_dns::hooks::{
        DnsQuicBackend, DnsQuicClient, DnsQuicDial, DnsQuicFailure, DnsQuicPreparedEndpoint,
        DnsQuicRegistry, DnsQuicStreamReservation,
    };
    use weneed_platform_net::connection_budget::CoreResourceBudgets;
    use weneed_tls_certs::RawTlsConfigError;

    use crate::vless_quic::client::{
        Client as VlessQuicClient, ClientRegistry, Dial, PreparedDnsQuic, StreamReservation,
    };
    use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind};

    fn map_quic_failure(error: VlessRawFailure) -> DnsQuicFailure {
        match error.kind {
            VlessRawFailureKind::Cancelled => DnsQuicFailure::Cancelled,
            VlessRawFailureKind::Deadline => DnsQuicFailure::Deadline,
            VlessRawFailureKind::Platform(err) => DnsQuicFailure::Platform(err),
            _ => DnsQuicFailure::Network,
        }
    }

    struct RuntimeQuicReservation {
        connection: quinn::Connection,
        reservation: Option<StreamReservation>,
    }

    impl DnsQuicStreamReservation for RuntimeQuicReservation {
        fn connection(&self) -> &quinn::Connection {
            &self.connection
        }

        fn local_addr(&self) -> Option<std::net::SocketAddr> {
            self.reservation
                .as_ref()
                .and_then(StreamReservation::local_addr)
        }

        fn mark_opened(&mut self) {
            if let Some(reservation) = self.reservation.take() {
                self.reservation = Some(reservation.opened());
            }
        }

        fn record_doq_fin(&self, received: bool) {
            if let Some(reservation) = self.reservation.as_ref() {
                reservation.record_doq_fin(received);
            }
        }

        #[cfg(feature = "transport-xhttp-h3")]
        fn h3_sender(
            &self,
        ) -> Result<
            weneed_h3_transport::h3::client::SendRequest<
                weneed_h3_transport::h3_quinn::OpenStreams,
                bytes::Bytes,
            >,
            DnsQuicFailure,
        > {
            self.reservation
                .as_ref()
                .ok_or(DnsQuicFailure::Network)?
                .h3_sender()
                .map_err(map_quic_failure)
        }
    }

    struct RuntimeQuicRegistry(Arc<ClientRegistry>);

    impl DnsQuicRegistry for RuntimeQuicRegistry {
        fn shutdown_snapshot(&self) -> Option<weneed_dns::hooks::DnsQuicDrain> {
            let q = self.0.snapshot();
            Some(weneed_dns::hooks::DnsQuicDrain {
                active_connections: q.active_connections(),
                retiring_connections: q.retiring_connections,
                peak_retiring_per_pool: q.peak_retiring_per_pool,
                retirement_waits: q.retirement_waits,
                endpoint_idle_timeouts: q.endpoint_idle_timeouts,
                driver_drain_timeouts: q.driver_drain_timeouts,
                supervisor_drain_timeouts: q.supervisor_drain_timeouts,
                forced_drains: q.forced_drains,
                task_failures: q.task_failures,
                worker_budget_exceeded: q.worker_budget_exceeded,
                clean: q.clean(),
            })
        }

        fn shutdown<'a>(&'a self, grace: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.0.shutdown(grace).await;
            })
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct RuntimeQuicClient(VlessQuicClient);

    impl DnsQuicClient for RuntimeQuicClient {
        fn run_with_parent<'a>(
            &'a self,
            registry: &'a Arc<dyn DnsQuicRegistry>,
            dial: DnsQuicDial<'a>,
            operation: Box<
                dyn FnOnce(
                        Box<dyn DnsQuicStreamReservation>,
                    ) -> Pin<Box<dyn Future<Output = Box<dyn Any + Send>> + Send + 'a>>
                    + Send
                    + 'a,
            >,
        ) -> Pin<Box<dyn Future<Output = Result<Box<dyn Any + Send>, DnsQuicFailure>> + Send + 'a>>
        {
            Box::pin(async move {
                let Some(runtime_reg) = registry.as_any().downcast_ref::<RuntimeQuicRegistry>()
                else {
                    return Err(DnsQuicFailure::Network);
                };
                let native_dial = Dial {
                    platform: dial.platform,
                    remote: dial.remote,
                    detour_domain: dial.detour_domain,
                    source: dial.source,
                    deadline: dial.deadline,
                    cancel: dial.cancel,
                    scope: dial.scope,
                };
                self.0
                    .with_parent(&runtime_reg.0, &native_dial, async move |reservation| {
                        let connection = reservation.connection().clone();
                        let wrapped: Box<dyn DnsQuicStreamReservation> =
                            Box::new(RuntimeQuicReservation {
                                connection,
                                reservation: Some(reservation),
                            });
                        Ok(operation(wrapped).await)
                    })
                    .await
                    .map_err(map_quic_failure)
            })
        }
    }

    struct RuntimePreparedQuic(PreparedDnsQuic);

    impl DnsQuicPreparedEndpoint for RuntimePreparedQuic {
        fn identity(&self) -> [u8; 32] {
            self.0.identity()
        }

        fn client(&self) -> Arc<dyn DnsQuicClient> {
            Arc::new(RuntimeQuicClient(self.0.client()))
        }
    }

    pub(super) struct RuntimeDnsQuicBackend;

    impl DnsQuicBackend for RuntimeDnsQuicBackend {
        fn prepare_doq(
            &self,
            tls: &RawTlsClientPlan,
            quic: NativeQuicGeneralPlan,
            limits: GeneralQuicLimits,
        ) -> Result<Arc<dyn DnsQuicPreparedEndpoint>, RawTlsConfigError> {
            let prepared = PreparedDnsQuic::doq_with_quic_limits(tls, quic, limits)?;
            Ok(Arc::new(RuntimePreparedQuic(prepared)))
        }

        #[cfg(feature = "transport-xhttp-h3")]
        fn prepare_doh3(
            &self,
            tls: &RawTlsClientPlan,
            quic: NativeQuicGeneralPlan,
            limits: GeneralQuicLimits,
        ) -> Result<Arc<dyn DnsQuicPreparedEndpoint>, RawTlsConfigError> {
            let prepared = PreparedDnsQuic::doh3_with_quic_limits(tls, quic, limits)?;
            Ok(Arc::new(RuntimePreparedQuic(prepared)))
        }

        fn create_registry(
            &self,
            max_servers: usize,
            queue_capacity: usize,
            resource_budgets: Option<&Arc<CoreResourceBudgets>>,
            quic_limits: GeneralQuicLimits,
        ) -> Arc<dyn DnsQuicRegistry> {
            let registry = ClientRegistry::new(max_servers, queue_capacity);
            let registry = match resource_budgets {
                Some(budgets) => {
                    registry.with_shared_memory_budget(Arc::clone(&budgets.quic_memory))
                }
                None => registry.with_memory_budget(quic_limits.max_memory_bytes),
            };
            Arc::new(RuntimeQuicRegistry(Arc::new(registry)))
        }
    }
}

// =========================================================================
// 4. Idempotent Hook Registration & Facade Plan Builders
// =========================================================================

static REGISTERED: OnceLock<()> = OnceLock::new();

pub(crate) fn ensure_dns_runtime_hooks_registered() {
    REGISTERED.get_or_init(|| {
        register_dns_detour_preparer(Arc::new(RuntimeDnsDetourPreparer));
        #[cfg(feature = "tun-tcp")]
        register_dns_udp_detour_opener(Arc::new(udp_detour_bridge::RuntimeDnsUdpDetourOpener));
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        register_dns_quic_backend(Arc::new(quic_bridge::RuntimeDnsQuicBackend));
    });
}

/// Runtime-wired `prepare_dns_plan` ensuring detour and QUIC backends are registered.
///
/// # Errors
/// Returns [`ConfigDrivenDnsCapabilityError`] if the DNS plan contains unsupported or invalid
/// server/transport configuration.
pub fn prepare_dns_plan(
    dns: Option<&DnsPlan>,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    ensure_dns_runtime_hooks_registered();
    weneed_dns::config_driven_dns::prepare_dns_plan(dns)
}

pub fn prepare_dns_plan_with_remote(
    dns: Option<&DnsPlan>,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    ensure_dns_runtime_hooks_registered();
    weneed_dns::config_driven_dns::prepare_dns_plan_with_remote(dns)
}

#[cfg(test)]
pub fn prepare_dns_plan_with_remote_and_quic(
    dns: Option<&DnsPlan>,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    ensure_dns_runtime_hooks_registered();
    weneed_dns::config_driven_dns::prepare_dns_plan_with_remote_and_quic(dns, quic)
}

pub fn prepare_dns_plan_with_remote_and_quic_limits(
    dns: Option<&DnsPlan>,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    ensure_dns_runtime_hooks_registered();
    weneed_dns::config_driven_dns::prepare_dns_plan_with_remote_and_quic_limits(
        dns,
        quic,
        quic_limits,
    )
}
