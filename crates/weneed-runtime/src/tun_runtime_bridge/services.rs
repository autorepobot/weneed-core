// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Activated TUN services share one lifetime with the packet owner. All fallible
//! service starts after stack creation use the same shutdown path as a live host.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use weneed_tun_platform::tun_core::native_resources;
use weneed_tun_platform::tun_hooks::{TunAuxiliaryShutdownReport, TunRuntimeOwnerServices};

use crate::core_host_raw_native::{NativeRawCoreService, PreparedNativeRawCore};
use crate::host_workers::{HostWorkers, Worker};
use crate::native_socks_transport::NativeFuture;
use crate::tcp_outbound::raw::{RawDispatchBundle, TransportOwner};
use crate::{CancellationToken, CoreHostPolicy};
#[cfg(test)]
use super::StartupFault;

mod bootstrap;
mod devices;
pub(super) use bootstrap::{HostServices, NetworkSetup};

pub(super) struct RuntimeTunOwnerServices {
    startup: super::TunStartup,
    bundle: RawDispatchBundle,
    transports: TransportOwner,
    configured_owner: Option<crate::config_driven_dns::ConfiguredNetworkOwner>,
    state_store: Option<Arc<crate::config_driven_dns::state_store::StateStore>>,
    workers: HostWorkers,
    dns_ingress: Option<crate::dns_inbound::DnsIngressOwner>,
    api_server: Option<crate::api_runtime::ApiServerOwner>,
    cohosted_service: Option<NativeRawCoreService>,
    #[cfg(test)]
    pub(super) startup_fault: Option<StartupFault>,
}

impl RuntimeTunOwnerServices {
    pub(super) fn prepare(
        mut bundle: RawDispatchBundle,
        startup: super::TunStartup,
    ) -> io::Result<Box<Self>> {
        let transports = bundle.take_transports()
            .ok_or_else(|| io::Error::other("missing primary TUN transport owner"))?;
        #[cfg(feature = "quic")]
        startup.observe_pools(transports.quic_idle_sweep())?;
        Ok(Box::new(Self {
            startup,
            bundle,
            transports,
            configured_owner: None,
            state_store: None,
            workers: HostWorkers::default(),
            dns_ingress: None,
            api_server: None,
            cohosted_service: None,
            #[cfg(test)]
            startup_fault: None,
        }))
    }

    pub(super) fn startup_log(&self) -> Arc<crate::LogRuntime> {
        Arc::clone(&self.bundle.log_runtime)
    }

    pub(super) fn session_sources(
        &self,
        streams: &Arc<std::sync::Mutex<super::TunCoreState>>,
        datagrams: &crate::tun_udp::SharedState,
    ) -> super::TunSessions {
        let listener = self
            .cohosted_service
            .as_ref()
            .map(NativeRawCoreService::observer);
        super::TunSessions::new(streams, datagrams, listener)
    }

    pub(super) fn retire_before_packets(&self, deadline: Option<Instant>) {
        if let Some(store) = &self.state_store {
            store.retire_selections();
        }
        self.cancel_auxiliary_with_deadline(deadline);
    }

    #[cfg(test)]
    pub(super) fn checkpoint(&self, point: StartupFault) -> io::Result<()> {
        if self.startup_fault == Some(point) {
            return Err(io::Error::other(point.message()));
        }
        Ok(())
    }

    pub(super) async fn activate(
        &mut self,
        parent: CancellationToken,
        wireguard: Option<crate::wireguard::WireguardStartServices>,
        cohosted: Option<PreparedNativeRawCore>,
        reverse_handoff: Option<weneed_protocols::reverse::ActiveReversePools>,
        local_time: Option<crate::local_timezone::PreparedLocalTime>,
    ) -> io::Result<Box<[SocketAddr]>> {
        if let Some(services) = wireguard {
            for endpoint in self.transports.endpoints() {
                endpoint
                    .start(Some(services.clone()), parent.clone())
                    .await?;
            }
        }
        let mut addresses = Vec::new();
        if let Some(cohosted) = cohosted {
            let stop = parent.clone();
            let service = tokio::task::spawn_blocking(move || {
                cohosted.start_with_io(stop, None, reverse_handoff)
            })
                .await
                .map_err(io::Error::other)?
                .map_err(|error| {
                    io::Error::new(error.kind, "co-hosted inbound listener startup failed")
                })?;
            addresses.extend_from_slice(service.local_addrs());
            let listener = service.accept_stop_signal();
            self.cohosted_service = Some(service);
            self.startup.register_proxy_listener(listener)?;
            #[cfg(test)]
            self.checkpoint(StartupFault::Listeners)?;
        }
        if let Some(ingress) = &self.dns_ingress {
            addresses.extend_from_slice(ingress.local_addrs());
        }

        // Probes borrow this owner's I/O runtime. The owner already holds the
        // teardown handles before a first connection or pooled driver can start.
        if let Some(prepared) = self.bundle.health_check.take()
            && prepared.registry.needs_health_check()
        {
            let stop = parent.clone();
            let manager = tokio::task::spawn_blocking(move || {
                crate::outbound_group::HealthCheckManager::start(prepared, stop)
            })
            .await
            .map_err(io::Error::other)??;
            self.workers.adopt(Worker::Probes(manager));
            #[cfg(test)]
            self.checkpoint(StartupFault::HealthChecks)?;
        }
        if let Some(prepared) = local_time {
            let clock = Arc::clone(&self.bundle.ntp_clock);
            let log = Arc::clone(&self.bundle.log_runtime);
            let stop = parent.clone();
            let worker =
                tokio::task::spawn_blocking(move || prepared.start(stop, Some(clock), Some(log)))
                    .await
                    .map_err(io::Error::other)??;
            self.workers.adopt(Worker::TimeZone(worker));
            #[cfg(test)]
            if self.workers.has_time_zone() {
                self.checkpoint(StartupFault::TimeZone)?;
            }
        }
        if parent.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "TUN startup cancelled",
            ));
        }
        Ok(addresses.into_boxed_slice())
    }
}

impl TunRuntimeOwnerServices for RuntimeTunOwnerServices {
    fn has_dns_ingress(&self) -> bool {
        self.dns_ingress.is_some()
    }

    fn wait_dns_ingress_finished(&mut self) -> NativeFuture<'_, ()> {
        Box::pin(async move {
            if let Some(ingress) = self.dns_ingress.as_mut() {
                ingress.wait_finished().await;
            } else {
                std::future::pending::<()>().await;
            }
        })
    }

    fn activate_dns_ingress(&mut self) {
        if let Some(ingress) = self.dns_ingress.as_mut() {
            ingress.activate();
        }
    }

    fn cancel_auxiliary(&self) {
        self.cancel_auxiliary_with_deadline(None);
    }

    fn cancel_auxiliary_with_deadline(&self, deadline: Option<Instant>) {
        if let Some(svc) = self.cohosted_service.as_ref() {
            svc.request_shutdown();
        }
        if let Some(owner) = self.configured_owner.as_ref() {
            owner.cancellation_handle().cancel_with_deadline(deadline);
        }
        self.workers.cancel();
        if let Some(api) = &self.api_server {
            api.stop_accepting();
            api.cancel_sessions();
        }
    }

    fn finish_auxiliary(
        self: Box<Self>,
        shutdown_started: Instant,
        policy: CoreHostPolicy,
    ) -> NativeFuture<'static, TunAuxiliaryShutdownReport> {
        Box::pin(async move {
            let Self {
                startup,
                bundle,
                transports,
                configured_owner,
                state_store,
                workers,
                dns_ingress,
                api_server,
                cohosted_service,
                #[cfg(test)]
                startup_fault: _,
            } = *self;

            let workers_clean = workers.finish_async().await;
            let cohosted_clean = if let Some(svc) = cohosted_service {
                tokio::task::spawn_blocking(move || svc.shutdown())
                    .await
                    .is_ok_and(|r| {
                        let clean = r.exit_error.is_none()
                            && r.listener_tasks.clean()
                            && !r.frontend_drain.timed_out()
                            && !r.shutdown_bound_exceeded
                            && r.snapshot.owner_panics == 0;
                        if let Some(sessions) = startup.sessions() {
                            sessions.finish_proxy(r);
                        }
                        clean
                    })
            } else {
                true
            };
            let dns_ingress_clean = if let Some(ingress) = dns_ingress {
                let joined = tokio::task::spawn_blocking(move || ingress.shutdown()).await;
                matches!(joined, Ok(Ok(())))
            } else {
                true
            };
            let api_clean = if let Some(api) = api_server {
                matches!(
                    tokio::task::spawn_blocking(move || api.shutdown()).await,
                    Ok(true)
                )
            } else {
                true
            };
            let (configured_dns, configured_dns_joined, configured_dns_owner) =
                if let Some(owner) = configured_owner {
                    tokio::task::spawn_blocking(move || {
                        let completed = owner.finish();
                        // An observer holds a weak reference. Take the terminal receipt
                        // after the join but before this closure releases the owner.
                        let snapshot = owner.observer().snapshot();
                        match completed {
                            Ok(report) => (Some(report), true, snapshot),
                            Err(_) => (None, false, snapshot),
                        }
                    })
                    .await
                    .unwrap_or((None, false, None))
                } else {
                    (None, true, None)
                };
            drop(state_store);
            let closed = transports
                .shutdown(shutdown_started, policy.shutdown_timeout())
                .await;
            let dispatcher = bundle.counters.snapshot();
            let registry_entries = bundle.registry.len();
            let raw_io = bundle.io_counters.io.values().0;
            let native_res = native_resources(&bundle.io_counters);
            bundle.log_runtime.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Info,
                "core",
                "tun core stopped",
            );
            let report = TunAuxiliaryShutdownReport {
                background_clean: workers_clean && api_clean && closed.tasks_clean()
                    && configured_dns.as_ref().is_none_or(|r| !r.detour_cleanup_failed()),
                cohosted_clean,
                dns_ingress_clean,
                configured_dns,
                configured_dns_joined,
                configured_dns_owner,
                dispatcher,
                registry_entries,
                raw_io,
                native_resources: native_res,
                #[cfg(feature = "transport-grpc")]
                grpc: closed.grpc,
                #[cfg(feature = "transport-mkcp")]
                mkcp: closed.mkcp,
                #[cfg(feature = "quic")]
                quic: closed.quic,
                #[cfg(feature = "transport-anytls")]
                anytls_pool: closed.anytls,
                #[cfg(feature = "transport-xhttp")]
                xhttp_tcp_clean: closed.xhttp.is_none_or(crate::xhttp_tcp_tasks::XhttpTcpTaskSnapshot::clean),
            };
            if let Err(failed) = report.audit_cleanup(None) {
                startup.record_auxiliary(failed);
            }
            report
        })
    }
}
