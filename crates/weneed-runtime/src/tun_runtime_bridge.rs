// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime orchestration wrapper for `PreparedTunCore`, `TunCore`, and 5-platform
//! `SystemTunCoreHost` bridging `weneed-tun-platform` with `weneed-runtime` services.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use tokio::task::JoinHandle;
use weneed_config_adapter::CoreConfigPlan;
use weneed_routing_core::{AddressSelector, DomainName, ResolveError, ResolveQuery, Resolver};
use weneed_tun_platform::tun_core::{
    CorePacketIo, CoreStop, PreparedDeviceInput, SpawnedTunStacks,
    TunCoreReport, TunCoreSnapshot, TunCoreState, TunDeviceRuntimeOverrides, TunDeviceRuntimeSpec,
    TunDeviceDispatchOverride, TunFlowRecord, TunNativeResources, TunOwnerDispatchBundle,
    native_resources, run_owner,
    spawn_tun_stacks, validate_prepared_tun_devices,
};
use weneed_tun_platform::tun_hooks::{
    PreparedSystemTunCore, StartedSystemTunCore, SystemTunCoreHost, SystemTunPreparedMeta,
    TunAuxiliaryShutdownReport, TunRuntimeOwnerServices,
};
use weneed_tun_tcp::{OwnedPacketIo, PacketIo, TunTcpConfig, TunTcpHandle, TunTcpObserver};

use crate::cert_manager::PreparedCertificateManagerRuntimeExt as _;
use crate::config_driven_dns::{ConfiguredDnsResolver, ConfiguredNetworkOwnerSnapshot};
use crate::native_socks_transport::NativeFuture;
use crate::tcp_outbound::raw::{self as raw_outbound, RawDispatchBundle};
use crate::tun_dns::{TunDns, TunDnsConfig, TunDnsReport, TunDnsSnapshot};
use crate::tun_udp::{TunUdpConfig, TunUdpSnapshot};
use crate::vless_raw_state::{RawCounters, RawRegistry};
use crate::{
    CoreHostPolicy, CoreNativeRawSocksPrepareError, CoreVlessClientConfig, NetworkAuthority,
    NetworkChangeSource, NetworkMonitor, NetworkMonitorStatus, PlatformNetwork,
    TcpDispatcherReport,
};
#[cfg(feature = "transport-anytls")]
use crate::anytls_client::AnyTlsPoolSnapshot;

#[derive(Clone, Copy)]
enum TunConfigRef<'a> {
    Borrowed(&'a CoreConfigPlan),
    Shared(&'a Arc<CoreConfigPlan>),
}

struct RuntimeTunOwnerServices {
    bundle: RawDispatchBundle,
    configured_owner: Option<crate::config_driven_dns::ConfiguredNetworkOwner>,
    state_store: Option<Arc<crate::config_driven_dns::state_store::StateStore>>,
    rule_sets: Option<crate::rule_set_manager::RuleSetManager>,
    cert_manager: crate::cert_manager::CertificateRuntimeManager,
    resource_reload: crate::live_reload::ResourceReloadManager,
    health_check: Option<crate::outbound_group::HealthCheckManager>,
    ntp_sync: Option<crate::ntp_sync::NtpSyncManager>,
    local_time: Option<crate::local_timezone::LocalTimeWorker>,
    dns_ingress: Option<crate::dns_inbound::DnsIngressOwner>,
    api_server: Option<crate::api_runtime::ApiServerOwner>,
    cohosted_service: Option<crate::core_host_raw_native::NativeRawCoreService>,
}

impl RuntimeTunOwnerServices {
    /// Start only once the owner can drain every service on a failed handoff.
    async fn start_local_time(
        &mut self,
        prepared: Option<crate::local_timezone::PreparedLocalTime>,
        parent: crate::CancellationToken,
    ) -> io::Result<()> {
        if let Some(prepared) = prepared {
            let clock = Arc::clone(&self.bundle.ntp_clock);
            let log = Arc::clone(&self.bundle.log_runtime);
            self.local_time = Some(
                tokio::task::spawn_blocking(move || prepared.start(parent, Some(clock), Some(log)))
                    .await
                    .map_err(io::Error::other)??,
            );
        }
        Ok(())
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
        if let Some(rs) = self.rule_sets.as_ref() {
            rs.cancel();
        }
        self.cert_manager.cancel();
        self.resource_reload.cancel();
        if let Some(hc) = self.health_check.as_ref() {
            hc.cancel();
        }
        if let Some(ntp) = self.ntp_sync.as_ref() {
            ntp.cancel();
        }
        if let Some(worker) = &self.local_time {
            worker.cancel();
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "auxiliary shutdown sequence must preserve exact drain ordering across DNS, API, rule sets, and transport pools"
    )]
    fn finish_auxiliary(
        self: Box<Self>,
        shutdown_started: Instant,
        policy: CoreHostPolicy,
    ) -> NativeFuture<'static, TunAuxiliaryShutdownReport> {
        Box::pin(async move {
            let Self {
                bundle,
                configured_owner,
                state_store,
                rule_sets,
                cert_manager,
                resource_reload,
                health_check,
                ntp_sync,
                local_time,
                dns_ingress,
                api_server,
                cohosted_service,
            } = *self;

            let cohosted_clean = if let Some(svc) = cohosted_service {
                tokio::task::spawn_blocking(move || svc.shutdown())
                    .await
                    .is_ok_and(|r| {
                        r.exit_error.is_none()
                            && !r.frontend_drain.timed_out()
                            && !r.shutdown_bound_exceeded
                            && r.snapshot.owner_panics == 0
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
            if let Some(api) = api_server {
                let _ = tokio::task::spawn_blocking(move || api.shutdown()).await;
            }
            if let Some(rs) = rule_sets {
                let _ = tokio::task::spawn_blocking(move || rs.finish()).await;
            }
            let _ = tokio::task::spawn_blocking(move || cert_manager.finish()).await;
            let _ = tokio::task::spawn_blocking(move || resource_reload.finish()).await;
            if let Some(hc) = health_check {
                let _ = tokio::task::spawn_blocking(move || hc.finish()).await;
            }
            if let Some(ntp) = ntp_sync {
                let _ = tokio::task::spawn_blocking(move || ntp.finish()).await;
            }
            if let Some(worker) = local_time
                && !matches!(tokio::task::spawn_blocking(move || worker.finish()).await, Ok(Ok(())))
            {
                bundle.log_runtime.emit_runtime(
                    weneed_config_adapter::NativeLogLevel::Warn,
                    "route.timezone",
                    "Failed to join the TUN timezone worker",
                );
            }
            let (configured_dns, configured_dns_joined, configured_dns_owner) =
                if let Some(owner) = configured_owner {
                    let finished = owner.finish();
                    let snapshot = owner.observer().snapshot();
                    match finished {
                        Ok(report) => (Some(report), true, snapshot),
                        Err(_) => (None, false, snapshot),
                    }
                } else {
                    (None, true, None)
                };
            drop(state_store);
            #[cfg(feature = "transport-grpc")]
            let grpc = if let Some(grpc) = bundle.grpc.as_ref() {
                Some(grpc.shutdown().await)
            } else {
                None
            };
            #[cfg(feature = "transport-anytls")]
            bundle.anytls.shutdown().await;
            #[cfg(feature = "transport-hysteria2")]
            bundle
                .hysteria2
                .shutdown_with_budget(
                    policy
                        .shutdown_timeout()
                        .saturating_sub(shutdown_started.elapsed()),
                )
                .await;
            #[cfg(feature = "transport-tuic")]
            bundle
                .tuic
                .shutdown_with_budget(
                    policy
                        .shutdown_timeout()
                        .saturating_sub(shutdown_started.elapsed()),
                )
                .await;
            bundle.detour.cancel();
            for wg_ep in bundle.wireguard_start_order.iter().rev() {
                wg_ep.stop_and_drain(policy.shutdown_timeout()).await;
            }
            bundle.shutdown_http_h2_pools().await;
            #[cfg(feature = "transport-anytls")]
            let anytls_pool = bundle.anytls.snapshot();
            #[cfg(feature = "transport-mkcp")]
            let mkcp = if let Some(drivers) = &bundle.mkcp {
                let budget = policy
                    .shutdown_timeout()
                    .saturating_sub(shutdown_started.elapsed());
                drivers.shutdown(budget).await;
                Some(drivers.monitor().snapshot())
            } else {
                None
            };
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            let quic = if let Some(registry) = &bundle.quic {
                let budget = policy
                    .shutdown_timeout()
                    .saturating_sub(shutdown_started.elapsed());
                registry.shutdown(budget).await;
                Some(registry.snapshot())
            } else {
                None
            };
            #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
            let mut quic = quic;
            #[cfg(feature = "transport-hysteria2")]
            bundle.hysteria2.include_shutdown_stats(&mut quic);
            #[cfg(feature = "transport-tuic")]
            bundle.tuic.include_shutdown_stats(&mut quic);
            #[cfg(feature = "transport-xhttp")]
            let xhttp_tcp_clean = if let Some(registry) = &bundle.xhttp_tasks {
                let budget = policy
                    .shutdown_timeout()
                    .saturating_sub(shutdown_started.elapsed());
                registry.shutdown(budget).await
            } else {
                true
            };
            let dispatcher = bundle.counters.snapshot();
            let registry_entries = bundle.registry.len();
            let raw_io = bundle.io_counters.io.values().0;
            let native_res = native_resources(&bundle.io_counters);
            bundle.log_runtime.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Info,
                "core",
                "tun core stopped",
            );
            TunAuxiliaryShutdownReport {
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
                grpc,
                #[cfg(feature = "transport-mkcp")]
                mkcp,
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                quic,
                #[cfg(feature = "transport-anytls")]
                anytls_pool,
                #[cfg(feature = "transport-xhttp")]
                xhttp_tcp_clean,
            }
        })
    }
}

/// Pure preparation: no packet reads, sockets, threads or network registration.
pub struct PreparedTunCore {
    pub(crate) bundle: RawDispatchBundle,
    authority: NetworkAuthority,
    source: Option<Arc<dyn NetworkChangeSource>>,
    policy: CoreHostPolicy,
    dns_plan: Option<crate::PreparedDnsPlan>,
    dns_ingress: Option<crate::dns_inbound::PreparedDnsIngress>,
    dns_slot: Arc<OnceLock<crate::ConfiguredDnsResolver>>,
    dns_config: TunDnsConfig,
    platform: PlatformNetwork,
    dns_escape_platform: PlatformNetwork,
    native_tun: Option<Box<weneed_config_adapter::NativeTunPlan>>,
    runtime_tun_geometry: Option<(weneed_tun_tcp::TunInterfaceAddresses, u16)>,
    state_plan: Option<weneed_config_adapter::NativeStatePlan>,
    rule_sets: Option<crate::rule_set_manager::PreparedRuleSets>,
    cert_manager: crate::cert_manager::PreparedCertificateManager,
    live_reload: Arc<crate::live_reload::LiveReloadRegistry>,
    ntp_sync: Option<crate::ntp_sync::PreparedNtpSync>,
    local_time: Option<crate::local_timezone::PreparedLocalTime>,
    #[cfg(test)]
    fail_after_local_time_start: bool,
    api_bridge: Arc<crate::api_runtime::ApiControlBridge>,
    api_server: Option<crate::api_runtime::PreparedApiServer>,
    cohosted_inbounds: Option<crate::core_host_raw_native::PreparedNativeRawCore>,
    routed_dns: bool,
    dns_query_timeout: std::time::Duration,
    planned_reload_binds: crate::core_host::ReloadBindInventory,
}

impl PreparedTunCore {
    /// Reuse the current native router, socket factory and protocol owners.
    /// An effective configured DNS plan enables the bounded DNS frontend.
    /// WS/WSS uses the existing native dispatcher and same-owner maintenance.
    /// Native packet configurations can also supply DNS socket listeners.
    /// # Errors
    /// Returns native preparation errors, including unsupported protocol modes.
    pub fn prepare<R, S>(
        config: &CoreConfigPlan,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
    ) -> Result<Self, CoreNativeRawSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        Self::prepare_inner(config, None, resolver, selector, platform, policy, client)
    }

    /// Reuse the current native router, socket factory and protocol owners with an `Arc<CoreConfigPlan>`,
    /// enabling co-hosted standalone proxy inbounds alongside native TUN devices.
    /// # Errors
    /// Returns native preparation errors, including unsupported protocol modes.
    pub fn prepare_shared<R, S>(
        config: &Arc<CoreConfigPlan>,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
    ) -> Result<Self, CoreNativeRawSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        Self::prepare_inner(
            config,
            Some(config),
            resolver,
            selector,
            platform,
            policy,
            client,
        )
    }

    fn prepare_tun_dns_and_ingress(
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        policy: CoreHostPolicy,
        dns_slot: &Arc<OnceLock<crate::ConfiguredDnsResolver>>,
    ) -> Result<
        (
            Option<crate::PreparedDnsPlan>,
            Option<crate::dns_inbound::PreparedDnsIngress>,
        ),
        CoreNativeRawSocksPrepareError,
    > {
        let dns_plan = if config.dns().is_some() {
            let mut plan =
                crate::config_driven_dns::prepare_dns_plan_with_remote_and_quic_limits(
                    config.dns(),
                    config.quic(),
                    config.quic_limits(),
                )
                .map_err(|_| {
                    CoreNativeRawSocksPrepareError::Unsupported(
                        "TUN DNS plan exceeds configured DNS capabilities",
                    )
                })?;
            plan.attach_tun_remote_dispatcher_for_config(config, platform, Some(dns_slot), None)
                .map_err(|_| {
                    CoreNativeRawSocksPrepareError::Unsupported(
                        "TUN DNS remote dispatcher is unsupported",
                    )
                })?;
            if !plan.is_effective() {
                return Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "TUN DNS plan must be effective",
                ));
            }
            platform
                .validate_coverage(&plan.required_platform_purposes())
                .map_err(|_| {
                    CoreNativeRawSocksPrepareError::Unsupported(
                        "TUN DNS platform coverage is incomplete",
                    )
                })?;
            if crate::config_driven_dns::configured_network_cancellation_bound()
                > policy.listener().shutdown_timeout()
            {
                return Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "TUN DNS cancellation exceeds listener shutdown bound",
                ));
            }
            Some(plan)
        } else {
            None
        };
        let dns_ingress = if config.dns_inbounds().is_empty() {
            None
        } else {
            let plan = dns_plan.as_ref().ok_or(CoreNativeRawSocksPrepareError::Unsupported(
                "DNS socket listeners require a configured DNS owner",
            ))?;
            Some(
                crate::dns_inbound::PreparedDnsIngress::new_with_policy_and_quic(
                    config.dns_inbounds(),
                    policy.listener(),
                    plan.query_timeout(),
                    config.quic(),
                    Some(config.connection_policy()),
                )
                .map_err(|_| {
                    CoreNativeRawSocksPrepareError::Unsupported(
                        "DNS socket listener preparation failed",
                    )
                })?,
            )
        };
        Ok((dns_plan, dns_ingress))
    }

    fn prepare_tun_management_api(
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        dns_slot: Option<Arc<OnceLock<crate::ConfiguredDnsResolver>>>,
        bundle: &RawDispatchBundle,
        live_reload: &Arc<crate::live_reload::LiveReloadRegistry>,
        cohosted_inbounds: Option<&crate::core_host_raw_native::PreparedNativeRawCore>,
    ) -> Result<
        (
            Arc<crate::api_runtime::ApiControlBridge>,
            crate::api_runtime::PreparedApiServer,
        ),
        CoreNativeRawSocksPrepareError,
    > {
        let dns_observer_cell = Arc::new(std::sync::OnceLock::new());
        let ui_network = crate::api_runtime::build_api_ui_network(
            config,
            platform,
            client,
            dns_slot,
            Some(&bundle.groups),
        )
        .map_err(|_| {
            CoreNativeRawSocksPrepareError::Unsupported("management UI network preparation failed")
        })?;
        let api_handles = crate::api_runtime::ApiBackendHandles {
            stats: Arc::clone(&bundle.stats),
            route_mode: Some(
                Arc::clone(&bundle.route_mode)
                    as Arc<dyn weneed_api::api_hooks::ApiRouteModeController>,
            ),
            outbound_groups: Some(
                Arc::clone(&bundle.groups)
                    as Arc<dyn weneed_api::api_hooks::ApiOutboundGroupController>,
            ),
            ntp_clock: Some(Arc::clone(&bundle.ntp_clock)),
            live_reload: Some(Arc::clone(live_reload)),
            rule_sets: crate::api_runtime::api_rule_set_entries(config),
            inbound_accounts: Some(crate::inbound_accounts::InboundAccountManager::from_config(
                config,
                crate::inbound_accounts::InboundAccountServices {
                    policy_enforcer: Some(Arc::clone(&bundle.policy_enforcer)),
                    stats: Arc::clone(&bundle.stats) as crate::stats_runtime::DynStatsCollector,
                    event_bus: Arc::clone(&bundle.event_bus),
                    ntp_clock: Some(Arc::clone(&bundle.ntp_clock)),
                    log_runtime: Some(Arc::clone(&bundle.log_runtime)),
                },
                &crate::inbound_accounts::InboundAccountRuntimes {
                    vless: cohosted_inbounds.map_or_else(
                        std::collections::BTreeMap::new,
                        crate::core_host_raw_native::PreparedNativeRawCore::vless_inbounds_snapshot,
                    ),
                    anytls: cohosted_inbounds.map_or_else(
                        std::collections::BTreeMap::new,
                        crate::core_host_raw_native::PreparedNativeRawCore::anytls_inbounds_snapshot,
                    ),
                    hysteria2: cohosted_inbounds.map_or_else(
                        std::collections::BTreeMap::new,
                        crate::core_host_raw_native::PreparedNativeRawCore::hysteria2_inbounds_snapshot,
                    ),
                    hysteria_realm: cohosted_inbounds.map_or_else(
                        std::collections::BTreeMap::new,
                        crate::core_host_raw_native::PreparedNativeRawCore::hysteria_realm_inbounds_snapshot,
                    ),
                    trojan: cohosted_inbounds.map_or_else(
                        std::collections::BTreeMap::new,
                        crate::core_host_raw_native::PreparedNativeRawCore::trojan_inbounds_snapshot,
                    ),
                    vmess: cohosted_inbounds.map_or_else(
                        std::collections::BTreeMap::new,
                        crate::core_host_raw_native::PreparedNativeRawCore::vmess_inbounds_snapshot,
                    ),
                    shadowsocks: cohosted_inbounds.map_or_else(
                        std::collections::BTreeMap::new,
                        crate::core_host_raw_native::PreparedNativeRawCore::shadowsocks_inbounds_snapshot,
                    ),
                    tuic: cohosted_inbounds.map_or_else(
                        std::collections::BTreeMap::new,
                        crate::core_host_raw_native::PreparedNativeRawCore::tuic_inbounds_snapshot,
                    ),
                    wireguard_endpoints: bundle.wireguard_endpoints.clone(),
                },
            )),
            outbounds: crate::api_runtime::ApiOutboundCatalog::from_config(config),
            clash_summary: crate::api_runtime::ApiClashConfigSummary::from_config(config),
            dns_observer: Arc::clone(&dns_observer_cell),
            log_runtime: Some(Arc::clone(&bundle.log_runtime)),
            ui_network,
            resource_budgets: Some(Arc::clone(&bundle.resource_budgets)),
        };
        let api_bridge = crate::api_runtime::ApiControlBridge::new_inheriting(
            Arc::clone(&bundle.event_bus),
            api_handles,
        );
        let api_server =
            crate::api_runtime::PreparedApiServer::prepare(config, Arc::clone(&api_bridge))
                .map_err(|_| {
                    CoreNativeRawSocksPrepareError::Unsupported(
                        "management API preparation failed",
                    )
                })?;
        Ok((api_bridge, api_server))
    }

    fn prepare_tun_auxiliary_services(
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        dns_plan: Option<&crate::PreparedDnsPlan>,
        dns_slot: &Arc<OnceLock<crate::ConfiguredDnsResolver>>,
        bundle: &RawDispatchBundle,
        cert_manager: &mut crate::cert_manager::PreparedCertificateManager,
    ) -> Result<
        (
            Option<crate::rule_set_manager::PreparedRuleSets>,
            Option<crate::ntp_sync::PreparedNtpSync>,
        ),
        CoreNativeRawSocksPrepareError,
    > {
        let mut rule_sets = crate::rule_set_manager::PreparedRuleSets::from_config(
            config,
            platform,
            client,
            dns_plan.map(|_| Arc::clone(dns_slot)),
        )
        .map_err(|_| {
            CoreNativeRawSocksPrepareError::Unsupported("TUN rule-set preparation failed")
        })?;
        if let Some(rs) = rule_sets.as_mut() {
            rs.set_outbound_groups(Arc::clone(&bundle.groups));
            rs.attach_event_bus(Arc::clone(&bundle.event_bus));
        }
        if let Some(dp) = dns_plan {
            let any_groups: Arc<dyn std::any::Any + Send + Sync> =
                Arc::clone(&bundle.groups) as Arc<dyn std::any::Any + Send + Sync>;
            dp.set_detour_outbound_groups(&any_groups);
        }
        cert_manager
            .bind_network(
                config,
                platform,
                client,
                dns_plan.map(|_| Arc::clone(dns_slot)),
                Some(&bundle.groups),
            )
            .map_err(|_| {
                CoreNativeRawSocksPrepareError::Unsupported(
                    "certificate provider network binding failed",
                )
            })?;
        let ntp_sync = crate::ntp_sync::PreparedNtpSync::from_config(
            config,
            Arc::clone(&bundle.ntp_clock),
            Some(Arc::clone(&bundle.groups)),
            platform,
            None,
            dns_plan.map(|_| Arc::clone(dns_slot)),
        )
        .map(|p| p.with_log_runtime(Some(Arc::clone(&bundle.log_runtime))));
        Ok((rule_sets, ntp_sync))
    }

    fn prepare_tun_live_reload(
        config: &CoreConfigPlan,
        policy: CoreHostPolicy,
    ) -> Result<Arc<crate::live_reload::LiveReloadRegistry>, CoreNativeRawSocksPrepareError> {
        if config.tuns().is_empty()
            || config.tuns().len() > 16
            || config.inbounds().len() > policy.max_socks_inbounds()
        {
            return Err(CoreNativeRawSocksPrepareError::Unsupported(
                "the packet frontend accepts 1..=16 native TUNs with optional proxy and DNS listeners",
            ));
        }
        let live_reload = crate::live_reload::LiveReloadRegistry::new(config.trust()).map_err(
            |_| CoreNativeRawSocksPrepareError::Unsupported("TLS trust configuration invalid"),
        )?;
        live_reload.set_ntp_enabled(config.ntp().enabled);
        live_reload.register_dns_plan(config.dns());
        Ok(live_reload)
    }

    fn prepare_tun_cohosted_inbounds(
        config: &CoreConfigPlan,
        shared_config: Option<&Arc<CoreConfigPlan>>,
        bundle: &raw_outbound::RawDispatchBundle,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
    ) -> Result<Option<crate::core_host_raw_native::PreparedNativeRawCore>, CoreNativeRawSocksPrepareError>
    {
        if config.inbounds().is_empty() {
            return Ok(None);
        }
        let shared = shared_config.ok_or(CoreNativeRawSocksPrepareError::Unsupported(
            "co-hosted standalone inbounds require PreparedTunCore::prepare_shared",
        ))?;
        crate::core_host_raw_native::PreparedNativeRawCore::prepare_cohosted_with_bundle(
            Arc::clone(shared),
            bundle,
            policy,
            client,
            // Linux TUN runtime publishes its single netns map around
            // `prepare_shared`; co-hosted inbounds share (never rebuild,
            // re-materialize or clean) it.
            #[cfg(target_os = "linux")]
            raw_outbound::current_linux_netns_map(),
        )
        .map(Some)
    }

    fn prepare_tun_bundle<R, S>(
        config: &CoreConfigPlan,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
        dns_slot: Option<&Arc<OnceLock<ConfiguredDnsResolver>>>,
    ) -> Result<(PlatformNetwork, raw_outbound::RawDispatchBundle, PlatformNetwork), CoreNativeRawSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        let backend = dns_slot.map(|slot| {
            crate::server_resolution::ServerResolutionBackend::configured(Arc::clone(slot))
        });
        let mut bundle = raw_outbound::prepare_tun(
            config,
            resolver,
            selector,
            platform.clone(),
            policy,
            client,
            backend,
        )?;
        #[cfg(feature = "tun-tcp")]
        let platform = platform.with_active_tun_subnets(bundle.active_tun_subnets.clone());
        #[cfg(feature = "tun-tcp")]
        {
            bundle.platform = platform.clone();
        }
        let dns_escape_platform =
            crate::outbound_group::build_internal_escape_platform(config, &platform);
        #[cfg(feature = "tun-tcp")]
        let dns_escape_platform =
            dns_escape_platform.with_active_tun_subnets(bundle.active_tun_subnets.clone());
        Ok((platform, bundle, dns_escape_platform))
    }

    fn build_tun_reload_binds(
        config: &CoreConfigPlan,
        cohosted_inbounds: Option<&crate::core_host_raw_native::PreparedNativeRawCore>,
        dns_ingress: Option<&crate::dns_inbound::PreparedDnsIngress>,
        cert_manager: &crate::cert_manager::PreparedCertificateManager,
    ) -> crate::core_host::ReloadBindInventory {
        let mut binds = cohosted_inbounds
            .map_or_default(crate::core_host_raw_native::PreparedNativeRawCore::planned_reload_binds);
        binds.has_tun = true;
        if let Some(dns) = dns_ingress {
            binds.extend_from_dns_planned(&dns.planned_bind_endpoints());
        }
        binds.extend_tcp_stoppable(cert_manager.planned_challenge_addrs());
        binds.extend_from_api_plan(config);
        binds.extend_from_wireguard_config(config);
        binds
    }

    fn prepare_inner<R, S>(
        config: &CoreConfigPlan,
        shared_config: Option<&Arc<CoreConfigPlan>>,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
    ) -> Result<Self, CoreNativeRawSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        let resource_budgets = crate::connection_budget::current_or_new_resource_budgets(config);
        let _budget_scope =
            crate::connection_budget::enter_resource_budget_scope(Arc::clone(&resource_budgets));
        let platform = crate::core_host::prepare_outbound_socket_budget(config, platform);
        let authority = platform.network_authority().clone();
        let policy = policy.with_config_limits(config);
        let native_tun = config.tun().cloned().map(Box::new);
        let routed_dns = config
            .routing()
            .is_some_and(weneed_config_adapter::RoutingPlan::hijacks_dns);
        let live_reload = Self::prepare_tun_live_reload(config, policy)?;
        let _live_scope = crate::live_reload::enter_prepare_scope(&live_reload);
        let dns_slot = Arc::new(OnceLock::new());
        let (dns_plan, dns_ingress) =
            Self::prepare_tun_dns_and_ingress(config, &platform, policy, &dns_slot)?;
        let mut cert_manager =
            crate::cert_manager::PreparedCertificateManager::prepare_registry(config, &live_reload)
                .map_err(|_| {
                    CoreNativeRawSocksPrepareError::Unsupported(
                        "certificate provider preparation failed",
                    )
                })?;
        let (platform, bundle, dns_escape_platform) = Self::prepare_tun_bundle(
            config,
            resolver,
            selector,
            platform,
            policy,
            client,
            dns_plan.as_ref().map(|_| &dns_slot),
        )?;
        let cohosted_inbounds =
            Self::prepare_tun_cohosted_inbounds(config, shared_config, &bundle, policy, client)?;
        let (rule_sets, ntp_sync) = Self::prepare_tun_auxiliary_services(
            config,
            &platform,
            client,
            dns_plan.as_ref(),
            &dns_slot,
            &bundle,
            &mut cert_manager,
        )?;
        live_reload.set_event_bus(Arc::clone(&bundle.event_bus));
        let (api_bridge, api_server) = Self::prepare_tun_management_api(
            config,
            &platform,
            client,
            dns_plan.as_ref().map(|_| Arc::clone(&dns_slot)),
            &bundle,
            &live_reload,
            cohosted_inbounds.as_ref(),
        )?;
        let dns_query_timeout = dns_plan.as_ref().map_or(
            std::time::Duration::from_secs(4),
            crate::PreparedDnsPlan::query_timeout,
        );
        let planned_reload_binds = Self::build_tun_reload_binds(
            config,
            cohosted_inbounds.as_ref(),
            dns_ingress.as_ref(),
            &cert_manager,
        );
        Ok(Self {
            bundle,
            authority,
            source: None,
            policy,
            dns_plan,
            dns_ingress,
            dns_slot,
            dns_config: TunDnsConfig::default(),
            platform,
            dns_escape_platform,
            native_tun,
            runtime_tun_geometry: None,
            state_plan: config.state().cloned(),
            rule_sets,
            cert_manager,
            live_reload,
            ntp_sync,
            local_time: crate::local_timezone::PreparedLocalTime::prepare(config),
            #[cfg(test)]
            fail_after_local_time_start: false,
            api_bridge,
            api_server: Some(api_server),
            cohosted_inbounds,
            routed_dns,
            dns_query_timeout,
            planned_reload_binds,
        })
    }

    #[must_use]
    pub(crate) fn with_runtime_tun_geometry(
        mut self,
        addresses: weneed_tun_tcp::TunInterfaceAddresses,
        mtu: u16,
    ) -> Self {
        self.runtime_tun_geometry = Some((addresses, mtu));
        self
    }

    #[cfg(test)]
    pub(crate) fn fail_after_local_time_start_for_test(&mut self) {
        assert!(self.local_time.is_some(), "test requires a prepared timezone");
        self.fail_after_local_time_start = true;
    }

    // Native parsing supplies implicit DNS even when the input omits the section.
    // Exercise the independent rules-only startup branch without changing the parser.
    #[cfg(all(test, any(windows, unix)))]
    pub(crate) fn omit_dns_plan_for_test(&mut self) {
        assert!(self.dns_ingress.is_none() && self.rule_sets.is_some());
        self.dns_plan = None;
    }

    /// Select the explicit intercepted DNS IPv4 destination and resource limits.
    /// # Errors
    /// Rejects a frontend without a configured resolver or invalid limits.
    pub fn with_dns_config(mut self, config: TunDnsConfig) -> io::Result<Self> {
        if self.dns_plan.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS frontend requires configured DNS",
            ));
        }
        config.validate()?;
        self.dns_config = config;
        Ok(self)
    }

    /// Prepare with a fresh pending authority for the existing read-only monitor.
    /// Source epoch/sequence identities cannot collide with a default `SystemPath`.
    /// # Errors
    /// Returns native preparation errors. Registration remains deferred to start.
    pub fn prepare_observed<R, S>(
        config: &CoreConfigPlan,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
        source: Arc<dyn NetworkChangeSource>,
    ) -> Result<Self, CoreNativeRawSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        Self::prepare_observed_inner(
            TunConfigRef::Borrowed(config),
            resolver,
            selector,
            platform,
            policy,
            client,
            source,
        )
    }

    /// Variant of [`Self::prepare_observed`] accepting a shared `Arc<CoreConfigPlan>` for co-hosted
    /// standalone proxy inbounds.
    /// # Errors
    /// Returns native preparation errors. Registration remains deferred to start.
    pub fn prepare_shared_observed<R, S>(
        config: &Arc<CoreConfigPlan>,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
        source: Arc<dyn NetworkChangeSource>,
    ) -> Result<Self, CoreNativeRawSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        Self::prepare_observed_inner(
            TunConfigRef::Shared(config),
            resolver,
            selector,
            platform,
            policy,
            client,
            source,
        )
    }

    fn prepare_observed_inner<R, S>(
        config_ref: TunConfigRef<'_>,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
        source: Arc<dyn NetworkChangeSource>,
    ) -> Result<Self, CoreNativeRawSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        let (config, shared_config) = match config_ref {
            TunConfigRef::Borrowed(cfg) => (cfg, None),
            TunConfigRef::Shared(cfg) => (cfg.as_ref(), Some(cfg)),
        };
        let pending = NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 0,
            accepted_sequence: 0,
            default_ipv4: None,
            paths: Vec::new(),
            resolver_view: 0,
        })
        .map_err(|_| {
            CoreNativeRawSocksPrepareError::Unsupported("pending TUN network authority")
        })?;
        let mut prepared = Self::prepare_inner(
            config,
            shared_config,
            resolver,
            selector,
            platform.with_network_authority(pending),
            policy,
            client,
        )?;
        prepared.source = Some(source);
        Ok(prepared)
    }

    /// The host must give each Core its own authority. Core stop fences it.
    #[must_use]
    pub fn platform_report(&self) -> crate::PlatformNetworkReport {
        self.platform.report()
    }
    #[must_use]
    pub fn network_authority(&self) -> NetworkAuthority {
        self.authority.clone()
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn planned_api_addrs(&self) -> Box<[std::net::SocketAddr]> {
        self.api_server.as_ref().map_or_else(
            || Vec::new().into_boxed_slice(),
            |srv| srv.listener_addrs().to_vec().into_boxed_slice(),
        )
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn planned_listener_addrs(&self) -> Box<[std::net::SocketAddr]> {
        self.cohosted_inbounds.as_ref().map_or_else(
            || Vec::new().into_boxed_slice(),
            |cohosted| cohosted.bind_addrs().to_vec().into_boxed_slice(),
        )
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn planned_acme_addrs(&self) -> Box<[std::net::SocketAddr]> {
        self.cert_manager
            .planned_challenge_addrs()
            .to_vec()
            .into_boxed_slice()
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn api_bridge_arc(&self) -> Arc<crate::api_runtime::ApiControlBridge> {
        Arc::clone(&self.api_bridge)
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn route_mode_arc(&self) -> Arc<crate::RouteModeController> {
        Arc::clone(&self.bundle.route_mode)
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn stats_arc(&self) -> Arc<crate::StatsCollector> {
        Arc::clone(&self.bundle.stats)
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn event_bus_arc(&self) -> Arc<crate::EventBus> {
        Arc::clone(&self.bundle.event_bus)
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn log_runtime_arc(&self) -> Arc<crate::LogRuntime> {
        Arc::clone(&self.bundle.log_runtime)
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn live_reload_arc(&self) -> Arc<crate::live_reload::LiveReloadRegistry> {
        Arc::clone(&self.live_reload)
    }

    #[cfg(all(any(windows, unix), feature = "tun-tcp"))]
    pub(crate) fn resource_budgets_arc(
        &self,
    ) -> Arc<crate::connection_budget::CoreResourceBudgets> {
        Arc::clone(&self.bundle.resource_budgets)
    }

    /// Transfer the packet device immediately and start on the current Tokio
    /// runtime when polled. Dropping even an unpolled startup future closes the
    /// backend and fences this Core's authority.
    /// # Errors
    /// Returns monitor, configuration or packet-owner startup errors. Startup
    /// failure stops any monitor already owned by this attempt.
    pub fn start<I: PacketIo + 'static>(
        self,
        io: I,
        config: TunTcpConfig,
    ) -> impl Future<Output = io::Result<TunCore>> + Send {
        self.start_with_udp(io, config, TunUdpConfig::default())
    }

    /// Transfer the backend immediately, with explicit UDP session limits.
    /// # Errors
    /// Returns the same startup errors as `start`, or invalid UDP limits.
    pub fn start_with_udp<I: PacketIo + 'static>(
        self,
        io: I,
        config: TunTcpConfig,
        udp_config: TunUdpConfig,
    ) -> impl Future<Output = io::Result<TunCore>> + Send {
        let stop = CoreStop::new(self.authority.clone());
        let boxed: Box<dyn PacketIo> = Box::new(io);
        let core_io = CorePacketIo {
            inner: OwnedPacketIo::new(boxed),
            stop: stop.clone(),
        };
        let tun = self.native_tun.as_deref().cloned();
        let dns_config = self.dns_config.clone();
        self.start_devices(
            stop,
            vec![PreparedDeviceInput {
                io: core_io,
                tun,
                tcp_config: config,
                udp_config,
                dns_config,
                runtime_ipv4_addresses: None,
                runtime_ipv6_addresses: None,
                runtime_mtu: None,
            }],
        )
    }

    /// Starts 1..=16 native TUN packet devices sharing one Core dispatcher, DNS engine,
    /// rule sets, management API, and network authority.
    /// # Errors
    /// Returns startup errors and closes every transferred device backend on failure.
    pub fn start_multi_tun(
        self,
        devices: Vec<TunDeviceRuntimeSpec>,
    ) -> impl Future<Output = io::Result<TunCore>> + Send {
        let wrapped = devices
            .into_iter()
            .map(|spec| (spec, TunDeviceRuntimeOverrides::default()))
            .collect();
        self.start_multi_tun_with_overrides(wrapped)
    }

    /// Starts 1..=16 native TUN packet devices with optional per-device runtime geometry
    /// (resolved FD / `externalDevice` / `PacketFlow` prefixes and MTU).
    pub(crate) fn start_multi_tun_with_overrides(
        self,
        devices: Vec<(TunDeviceRuntimeSpec, TunDeviceRuntimeOverrides)>,
    ) -> impl Future<Output = io::Result<TunCore>> + Send {
        let stop = CoreStop::new(self.authority.clone());
        let prepared = devices
            .into_iter()
            .map(|(spec, overrides)| PreparedDeviceInput {
                io: CorePacketIo {
                    inner: OwnedPacketIo::new(spec.io),
                    stop: stop.clone(),
                },
                tun: Some(spec.tun),
                tcp_config: spec.tcp_config,
                udp_config: spec.udp_config,
                dns_config: spec.dns_config,
                runtime_ipv4_addresses: overrides.runtime_ipv4_addresses,
                runtime_ipv6_addresses: overrides.runtime_ipv6_addresses,
                runtime_mtu: overrides.runtime_mtu,
            })
            .collect();
        self.start_devices(stop, prepared)
    }


    #[allow(
        clippy::too_many_lines,
        reason = "shared single-TUN and multi-TUN startup preserves exact rollback ordering"
    )]
    fn start_devices(
        self,
        stop: CoreStop,
        mut devices: Vec<PreparedDeviceInput>,
    ) -> std::pin::Pin<Box<dyn Future<Output = io::Result<TunCore>> + Send>> {
        Box::pin(async move {
            validate_prepared_tun_devices(
                &mut devices,
                self.runtime_tun_geometry,
                &self.bundle.policy_enforcer,
                self.dns_plan.is_some(),
            )?;
            let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
            self.bundle.io_owner.send_replace(Some(runtime));
            self.bundle.log_runtime.activate()?;
            let monitor = self
                .source
                .map(|source| NetworkMonitor::start_into(source, self.authority.clone()))
                .transpose()
                .map_err(io::Error::other)?;
            let monitor_observer = monitor.as_ref().map(NetworkMonitor::observer);
            let (dns_resolver, configured_owner, shared_state_store, dns_ingress) =
                if let Some(plan) = self.dns_plan.as_ref() {
                    let parts = {
                        let _live_scope =
                            crate::live_reload::enter_prepare_scope(&self.live_reload);
                        crate::config_driven_dns::spawn_configured_network_with_platform(
                            plan,
                            self.dns_escape_platform.clone(),
                        )
                        .map_err(io::Error::other)?
                    };
                    parts
                        .owner
                        .set_log_runtime(Arc::clone(&self.bundle.log_runtime));
                    self.dns_slot
                        .set(parts.resolver.clone())
                        .map_err(|_| io::Error::other("TUN DNS resolver slot already installed"))?;
                    self.live_reload
                        .set_ech_dns_backend(Arc::new(parts.resolver.clone()));
                    let dns_ingress = if let Some(ingress) = self.dns_ingress {
                        let resolver = parts.resolver.clone();
                        let authority = self.authority.clone();
                        let cancellation = stop.cancellation.clone();
                        Some(
                            tokio::task::spawn_blocking(move || {
                                ingress.start(&resolver, &authority, cancellation)
                            })
                            .await
                            .map_err(io::Error::other)??,
                        )
                    } else {
                        None
                    };
                    (
                        Some(parts.resolver),
                        Some(parts.owner),
                        parts.state_store,
                        dns_ingress,
                    )
                } else {
                    (None, None, None, None)
                };
            // Handoff is thread-local. Resolve the profile here, before transferring
            // rule-set startup to a blocking worker that cannot see the handoff.
            let shared_state_store = match (shared_state_store, self.state_plan.as_ref()) {
                (None, Some(plan)) => Some(
                    crate::config_driven_dns::state_store::open_or_reuse(plan)
                        .map_err(io::Error::other)?,
                ),
                (existing, _) => existing,
            };
            let rule_sets = if let Some(prepared_rs) = self.rule_sets {
                let rs_cancel = stop.cancellation.clone();
                let rs_state_store = shared_state_store.clone();
                let (mgr, _warnings) = tokio::task::spawn_blocking(move || {
                    crate::rule_set_manager::RuleSetManager::start(
                        prepared_rs,
                        rs_state_store,
                        rs_cancel,
                    )
                })
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?;
                Some(mgr)
            } else {
                None
            };
            let configured_dns_observer = configured_owner
                .as_ref()
                .map(crate::config_driven_dns::ConfiguredNetworkOwner::observer);
            if let Some(obs) = configured_dns_observer.clone() {
                self.api_bridge.set_dns_observer(obs);
            }
            let mut bundle = self.bundle;
            if let Some(store) = shared_state_store.as_ref() {
                bundle.groups.attach_state_store(Arc::clone(store));
                bundle.route_mode.attach_state_store(Arc::clone(store));
            }
            let health_check = if let Some(hc) = bundle.health_check.take()
                && hc.registry.needs_health_check()
            {
                Some(crate::outbound_group::HealthCheckManager::start(
                    hc,
                    stop.cancellation.clone(),
                )?)
            } else {
                None
            };
            let ntp_sync = self
                .ntp_sync
                .map(|ntp| crate::ntp_sync::NtpSyncManager::start(ntp, stop.cancellation.clone()))
                .transpose()?;
            let resource_reload = crate::live_reload::ResourceReloadManager::start(
                Arc::clone(&self.live_reload),
                stop.cancellation.clone(),
            )
            .map_err(io::Error::other)?;
            let cert_manager = self
                .cert_manager
                .start(Some(Arc::clone(&bundle.log_runtime)), stop.cancellation.clone())
                .map_err(io::Error::other)?;
            let api_server = self
                .api_server
                .map(|srv| srv.start(stop.cancellation.clone()))
                .transpose()
                .map_err(io::Error::other)?;
            let api_addrs: Box<[std::net::SocketAddr]> = api_server
                .as_ref()
                .map_or_else(|| Vec::new().into_boxed_slice(), |srv| srv.addrs().to_vec().into_boxed_slice());
            for wg_ep in &*bundle.wireguard_start_order {
                wg_ep.bind_listeners()?;
            }

            let tun_detour_targets: Vec<Option<usize>> = devices
                .iter()
                .map(|dev| {
                    dev.tun
                        .as_ref()
                        .and_then(|t| t.detour())
                        .map(|det| det.inbound_index)
                })
                .collect();

            let SpawnedTunStacks {
                stacks,
                tcp_receivers,
                udp_channels,
                icmp_channels,
                active_devices,
            } = spawn_tun_stacks(
                devices,
                &self.authority,
                self.runtime_tun_geometry,
                bundle.resource_budgets.max_memory_bytes(),
                dns_resolver.as_ref(),
                self.routed_dns,
                &bundle.active_tun_subnets,
            )
            .await?;

            let primary_dns = active_devices.first().and_then(|d| d.dns.clone());
            let primary_stack_observer = stacks
                .first()
                .ok_or_else(|| io::Error::other("TUN startup produced no TCP stacks"))?
                .observer();
            let extra_stack_observers: Vec<TunTcpObserver> =
                stacks.iter().skip(1).map(TunTcpHandle::observer).collect();
            let route_mode = Arc::clone(&bundle.route_mode);
            let log_runtime = Arc::clone(&bundle.log_runtime);
            let mut core = TunCore {
                stop,
                state: Arc::new(Mutex::new(TunCoreState::default())),
                udp_state: Arc::new(Mutex::new(crate::tun_udp::UdpState::default())),
                dns: primary_dns,
                stack: primary_stack_observer,
                extra_stacks: extra_stack_observers,
                authority: self.authority.clone(),
                platform: self.platform.clone(),
                monitor_observer,
                configured_dns_observer,
                native_counters: Arc::clone(&bundle.io_counters),
                registry: Arc::downgrade(&bundle.registry),
                dispatcher_counters: Arc::clone(&bundle.counters),
                stats: Arc::clone(&bundle.stats),
                route_mode,
                log_runtime: Arc::clone(&log_runtime),
                api_addrs,
                listener_addrs: dns_ingress
                    .as_ref()
                    .map_or_else(|| Vec::new().into_boxed_slice(), |d| d.local_addrs().to_vec().into_boxed_slice()),
                api_bridge: self.api_bridge,
                #[cfg(feature = "transport-anytls")]
                anytls_observers: bundle.anytls.observers(),
                #[cfg(feature = "transport-grpc")]
                grpc_monitor: bundle
                    .grpc
                    .as_ref()
                    .map(crate::grpc_client::GrpcClientRegistry::monitor),
                #[cfg(feature = "transport-mkcp")]
                mkcp_monitor: bundle
                    .mkcp
                    .as_ref()
                    .map(crate::mkcp::client::ClientDrivers::monitor),
                owner: None,
            };
            let owner_stop = core.stop.clone();
            let mut started_wg: Vec<Arc<crate::wireguard::WireguardEndpointRuntime>> =
                Vec::with_capacity(bundle.wireguard_start_order.len());
            if !bundle.wireguard_endpoints.is_empty() {
                let dns_hijack = self
                    .routed_dns
                    .then(|| {
                        bundle.resolution_backend.configured_slot().map(|slot| {
                            crate::tun_dns::SocketDnsHijack::new(
                                slot,
                                self.authority.clone(),
                                self.dns_query_timeout,
                            )
                        })
                    })
                    .flatten();
                let wg_services = crate::wireguard::WireguardStartServices {
                    tcp_dispatcher: Arc::clone(&bundle.dispatcher),
                    udp_dispatcher: bundle.udp.clone(),
                    dns_hijack,
                    icmp_router: Arc::clone(&bundle.icmp_router),
                    outbound_tags: Arc::clone(&bundle.outbound_tags),
                };
                for wg_ep in &*bundle.wireguard_start_order {
                    if let Err(err) = wg_ep
                        .start(Some(wg_services.clone()), owner_stop.cancellation.clone())
                        .await
                    {
                        owner_stop.request();
                        bundle.detour.cancel();
                        for started in started_wg.iter().rev() {
                            started.stop_and_drain(self.policy.shutdown_timeout()).await;
                        }
                        return Err(err);
                    }
                    started_wg.push(Arc::clone(wg_ep));
                }
            }
            let per_device_detours: Box<[Option<TunDeviceDispatchOverride>]> = tun_detour_targets
                .iter()
                .map(|target_idx| {
                    let target_idx = (*target_idx)?;
                    let cohosted = self.cohosted_inbounds.as_ref()?;
                    let det = cohosted.build_detour_services_for_target(target_idx);
                    Some(TunDeviceDispatchOverride {
                        dispatcher: Arc::clone(&det.tcp_dispatcher),
                        udp: det.udp_dispatcher.clone(),
                    })
                })
                .collect();
            let cohosted_service = if let Some(cohosted) = self.cohosted_inbounds {
                let cancel = owner_stop.cancellation.clone();
                match tokio::task::spawn_blocking(move || cohosted.start(cancel)).await {
                    Ok(Ok(service)) => {
                        let mut addrs = service.local_addrs().to_vec();
                        if let Some(ingress) = dns_ingress.as_ref() {
                            addrs.extend_from_slice(ingress.local_addrs());
                        }
                        core.listener_addrs = addrs.into_boxed_slice();
                        Some(service)
                    }
                    join_or_start_err => {
                        owner_stop.request();
                        bundle.detour.cancel();
                        for started in started_wg.iter().rev() {
                            started.stop_and_drain(self.policy.shutdown_timeout()).await;
                        }
                        for stack in stacks {
                            let _ = stack.stop().await;
                        }
                        if let Some(owner) = configured_owner.as_ref() {
                            owner.cancel();
                        }
                        if let Some(rs) = rule_sets.as_ref() {
                            rs.cancel();
                        }
                        cert_manager.cancel();
                        resource_reload.cancel();
                        if let Some(hc) = health_check.as_ref() {
                            hc.cancel();
                        }
                        if let Some(ntp) = ntp_sync.as_ref() {
                            ntp.cancel();
                        }
                        if let Some(mut mon) = monitor {
                            mon.stop();
                        }
                        if let Some(ingress) = dns_ingress {
                            let _ = tokio::task::spawn_blocking(move || ingress.shutdown()).await;
                        }
                        if let Some(api) = api_server {
                            let _ = tokio::task::spawn_blocking(move || api.shutdown()).await;
                        }
                        if let Some(rs) = rule_sets {
                            let _ = tokio::task::spawn_blocking(move || rs.finish()).await;
                        }
                        let _ = tokio::task::spawn_blocking(move || cert_manager.finish()).await;
                        let _ = tokio::task::spawn_blocking(move || resource_reload.finish()).await;
                        if let Some(hc) = health_check {
                            let _ = tokio::task::spawn_blocking(move || hc.finish()).await;
                        }
                        if let Some(ntp) = ntp_sync {
                            let _ = tokio::task::spawn_blocking(move || ntp.finish()).await;
                        }
                        if let Some(owner) = configured_owner {
                            let _ = owner.finish();
                        }
                        #[cfg(feature = "transport-grpc")]
                        if let Some(grpc) = bundle.grpc.as_ref() {
                            let _ = grpc.shutdown().await;
                        }
                        #[cfg(feature = "transport-anytls")]
                        bundle.anytls.shutdown().await;
                        #[cfg(feature = "transport-hysteria2")]
                        bundle.hysteria2.shutdown().await;
                        #[cfg(feature = "transport-tuic")]
                        bundle.tuic.shutdown().await;
                        bundle.shutdown_http_h2_pools().await;
                        let kind = match join_or_start_err {
                            Ok(Err(err)) => err.kind,
                            _ => io::ErrorKind::Other,
                        };
                        return Err(io::Error::new(
                            kind,
                            "co-hosted inbound listener startup failed",
                        ));
                    }
                }
            } else {
                None
            };
            let (default_dispatcher, default_udp) = if let [Some(ov)] = &*per_device_detours {
                (Arc::clone(&ov.dispatcher), ov.udp.clone())
            } else {
                (Arc::clone(&bundle.dispatcher), bundle.udp.clone())
            };
            let dispatch_bundle = TunOwnerDispatchBundle {
                udp: default_udp,
                streams: bundle.streams.clone(),
                dispatcher: default_dispatcher,
                per_device: per_device_detours,
                registry: Arc::clone(&bundle.registry),
                resource_budgets: Arc::clone(&bundle.resource_budgets),
            };
            let mut owner_services = Box::new(RuntimeTunOwnerServices {
                bundle,
                configured_owner,
                state_store: shared_state_store,
                rule_sets,
                cert_manager,
                resource_reload,
                health_check,
                ntp_sync,
                local_time: None,
                dns_ingress,
                api_server,
                cohosted_service,
            });
            let (ready, started) = tokio::sync::oneshot::channel();
            let owner_state = Arc::clone(&core.state);
            let owner_udp_state = Arc::clone(&core.udp_state);
            core.owner = Some(tokio::spawn(async move {
                // Earlier fallible setup owns only the prewarmed snapshot. Once
                // started, the refresher always goes through run_owner cleanup,
                // including when the caller drops its startup future.
                let activation = owner_services
                    .start_local_time(self.local_time, owner_stop.cancellation.clone())
                    .await;
                #[cfg(test)]
                let activation = activation.and_then(|()| {
                    if self.fail_after_local_time_start && owner_services.local_time.is_some() {
                        Err(io::Error::other("injected failure after timezone startup"))
                    } else {
                        Ok(())
                    }
                });
                let activated = activation.is_ok();
                if ready.send(activation).is_err() || !activated {
                    owner_stop.request();
                } else {
                    owner_services.activate_dns_ingress();
                }
                Box::pin(run_owner(
                    dispatch_bundle,
                    self.authority,
                    self.policy,
                    monitor,
                    stacks,
                    tcp_receivers,
                    owner_stop,
                    owner_state,
                    udp_channels,
                    icmp_channels,
                    owner_udp_state,
                    active_devices,
                    owner_services,
                ))
                .await
            }));
            let activation = started.await.unwrap_or_else(|err| Err(io::Error::other(err)));
            if let Err(error) = activation {
                if !matches!(core.stop().await, Ok(report) if report.cleanup_clean) {
                    log_runtime.emit_runtime(
                        weneed_config_adapter::NativeLogLevel::Warn,
                        "route.timezone",
                        "TUN cleanup did not finish cleanly after owner startup failed",
                    );
                }
                return Err(error);
            }
            log_runtime.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Info,
                "core",
                "tun core started",
            );
            Ok(core)
        })
    }
}

/// Sole runtime owner. Drop requests stop; `stop` provides the join receipt.
pub struct TunCore {
    pub(crate) stop: CoreStop,
    state: Arc<Mutex<TunCoreState>>,
    udp_state: crate::tun_udp::SharedState,
    dns: Option<TunDns>,
    stack: TunTcpObserver,
    extra_stacks: Vec<TunTcpObserver>,
    authority: NetworkAuthority,
    platform: PlatformNetwork,
    monitor_observer: Option<crate::NetworkMonitorObserver>,
    pub(crate) configured_dns_observer: Option<crate::config_driven_dns::ConfiguredNetworkObserver>,
    pub(crate) native_counters: Arc<RawCounters>,
    registry: std::sync::Weak<RawRegistry>,
    dispatcher_counters: Arc<crate::tcp_dispatcher::DispatcherCounters>,
    stats: Arc<crate::StatsCollector>,
    route_mode: Arc<crate::RouteModeController>,
    log_runtime: Arc<crate::LogRuntime>,
    api_addrs: Box<[std::net::SocketAddr]>,
    listener_addrs: Box<[std::net::SocketAddr]>,
    api_bridge: Arc<crate::api_runtime::ApiControlBridge>,
    #[cfg(feature = "transport-anytls")]
    anytls_observers: Vec<(usize, crate::anytls_client::AnyTlsPoolObserver)>,
    #[cfg(feature = "transport-grpc")]
    grpc_monitor: Option<crate::grpc_client::GrpcClientMonitor>,
    #[cfg(feature = "transport-mkcp")]
    mkcp_monitor: Option<crate::mkcp::client::ClientDriverMonitor>,
    pub(crate) owner: Option<JoinHandle<TunCoreReport>>,
}
impl TunCore {
    #[must_use]
    pub fn route_mode_snapshot(&self) -> crate::RouteModeSnapshot {
        self.route_mode.snapshot()
    }

    /// Manually select a declared `route.modes` entry on this running TUN core.
    ///
    /// # Errors
    /// Returns [`crate::RouteModeSelectError`] if `route.modes` is absent, unknown, or fails persistence.
    pub fn select_route_mode(
        &self,
        mode: &str,
    ) -> Result<(String, bool), crate::RouteModeSelectError> {
        self.route_mode.select(mode)
    }

    #[must_use]
    pub fn log_runtime(&self) -> &Arc<crate::LogRuntime> {
        &self.log_runtime
    }

    #[must_use]
    pub fn stats_snapshot(&self) -> crate::StatsRuntimeSnapshot {
        self.stats.snapshot()
    }

    #[must_use]
    pub fn stats_collector(&self) -> &Arc<crate::StatsCollector> {
        &self.stats
    }

    #[must_use]
    pub fn configured_dns_owner_snapshot(&self) -> Option<ConfiguredNetworkOwnerSnapshot> {
        self.configured_dns_observer
            .as_ref()
            .and_then(crate::config_driven_dns::ConfiguredNetworkObserver::snapshot)
    }
    #[must_use]
    pub fn network_monitor_snapshot(&self) -> Option<NetworkMonitorStatus> {
        self.monitor_observer
            .as_ref()
            .map(crate::NetworkMonitorObserver::status)
    }
    #[cfg(feature = "transport-grpc")]
    #[must_use]
    pub fn grpc_snapshot(&self) -> Option<crate::GrpcClientSnapshot> {
        self.grpc_monitor
            .as_ref()
            .map(crate::grpc_client::GrpcClientMonitor::snapshot)
    }
    #[cfg(all(test, feature = "transport-grpc"))]
    pub(crate) fn grpc_monitor_for_test(&self) -> Option<crate::grpc_client::GrpcClientMonitor> {
        self.grpc_monitor.clone()
    }
    #[cfg(feature = "transport-mkcp")]
    #[must_use]
    pub fn mkcp_snapshot(&self) -> Option<crate::MkcpClientSnapshot> {
        self.mkcp_monitor
            .as_ref()
            .map(crate::mkcp::client::ClientDriverMonitor::snapshot)
    }
    #[must_use]
    pub fn dispatcher_snapshot(&self) -> TcpDispatcherReport {
        self.dispatcher_counters.snapshot()
    }
    #[must_use]
    pub fn native_resources_snapshot(&self) -> TunNativeResources {
        native_resources(&self.native_counters)
    }
    #[must_use]
    pub fn live_registry_entries(&self) -> Option<usize> {
        self.registry.upgrade().map(|registry| registry.len())
    }
    #[cfg(feature = "transport-anytls")]
    #[must_use]
    pub fn anytls_pool_snapshot(&self) -> Vec<AnyTlsPoolSnapshot> {
        self.anytls_observers
            .iter()
            .filter_map(|(index, observer)| observer.snapshot(*index))
            .collect()
    }
    #[must_use]
    pub fn raw_io_count(&self) -> usize {
        self.native_counters.io.values().0
    }
    #[must_use]
    pub fn dns_snapshot(&self) -> Option<TunDnsSnapshot> {
        self.dns.as_ref().map(TunDns::snapshot)
    }
    #[must_use]
    pub fn dns_report(&self) -> Option<TunDnsReport> {
        self.dns.as_ref().map(TunDns::report)
    }
    #[must_use]
    pub fn udp_snapshot(&self) -> TunUdpSnapshot {
        crate::tun_udp::snapshot(&self.udp_state)
    }
    #[must_use]
    pub fn platform_report(&self) -> crate::PlatformNetworkReport {
        self.platform.report()
    }
    #[must_use]
    pub fn network_authority(&self) -> NetworkAuthority {
        self.authority.clone()
    }
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.owner.as_ref().is_none_or(JoinHandle::is_finished)
    }
    #[must_use]
    pub fn stack_snapshot(&self) -> weneed_tun_tcp::TunTcpSnapshot {
        self.stack.snapshot()
    }
    #[must_use]
    pub fn device_stack_snapshots(&self) -> Vec<weneed_tun_tcp::TunTcpSnapshot> {
        std::iter::once(self.stack.snapshot())
            .chain(self.extra_stacks.iter().map(TunTcpObserver::snapshot))
            .collect()
    }
    #[must_use]
    pub fn drop_diagnostics(&self) -> weneed_tun_tcp::DropDiagnosticsExport {
        self.stack.drop_diagnostics()
    }
    #[must_use]
    pub fn snapshot(&self) -> TunCoreSnapshot {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
    }
    #[must_use]
    pub fn drain_records(&self) -> Vec<TunFlowRecord> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .records
            .drain(..)
            .collect()
    }
    #[must_use]
    pub fn api_listener_addrs(&self) -> &[std::net::SocketAddr] {
        &self.api_addrs
    }
    #[must_use]
    pub fn listener_addrs(&self) -> &[std::net::SocketAddr] {
        &self.listener_addrs
    }
    #[must_use]
    pub fn api_bridge(&self) -> &Arc<crate::api_runtime::ApiControlBridge> {
        &self.api_bridge
    }
    pub fn request_stop(&self) {
        self.stop.request();
    }
    /// Cancel admissions, fence authority, drain flows, then close shared parents.
    /// # Errors
    /// Returns an owner panic; unsuccessful packet/cleanup observations remain
    /// explicit in the report rather than being reported as successful cleanup.
    pub async fn stop(mut self) -> io::Result<TunCoreReport> {
        self.stop.request();
        self.owner
            .take()
            .ok_or_else(|| io::Error::other("TUN owner already joined"))?
            .await
            .map_err(io::Error::other)
    }
}
impl Drop for TunCore {
    fn drop(&mut self) {
        self.stop.request();
    }
}


// =========================================================================
// System TUN Host Factory Bridge (`weneed-tun-platform` -> `weneed-runtime`)
// =========================================================================

#[derive(Clone)]
pub(crate) struct RuntimeTunHostMeta {
    pub(crate) api_bridge: Arc<crate::api_runtime::ApiControlBridge>,
    pub(crate) route_mode: Arc<crate::RouteModeController>,
    pub(crate) stats: Arc<crate::StatsCollector>,
    pub(crate) bind_inventory: crate::core_host::ReloadBindInventory,
}

impl StartedSystemTunCore for TunCore {
    fn listener_addrs(&self) -> &[SocketAddr] {
        self.listener_addrs()
    }

    fn api_listener_addrs(&self) -> &[SocketAddr] {
        self.api_listener_addrs()
    }

    fn is_finished(&self) -> bool {
        self.is_finished()
    }

    fn request_stop(&self) {
        self.request_stop();
    }

    fn stop(self: Box<Self>) -> NativeFuture<'static, io::Result<TunCoreReport>> {
        Box::pin((*self).stop())
    }
}

impl PreparedSystemTunCore<RuntimeTunHostMeta> for PreparedTunCore {
    fn planned_meta(&self) -> SystemTunPreparedMeta<RuntimeTunHostMeta> {
        SystemTunPreparedMeta {
            local_addrs: self.planned_listener_addrs(),
            api_addrs: self.planned_api_addrs(),
            acme_addrs: self.planned_acme_addrs(),
            event_bus: self.event_bus_arc(),
            resource_budgets: self.resource_budgets_arc(),
            log_runtime: self.log_runtime_arc(),
            live_reload: self.live_reload_arc(),
            host_meta: RuntimeTunHostMeta {
                api_bridge: self.api_bridge_arc(),
                route_mode: self.route_mode_arc(),
                stats: self.stats_arc(),
                bind_inventory: self.planned_reload_binds.clone(),
            },
        }
    }

    fn with_runtime_tun_geometry(
        self: Box<Self>,
        addrs: weneed_tun_tcp::TunInterfaceAddresses,
        mtu: u16,
    ) -> Box<dyn PreparedSystemTunCore<RuntimeTunHostMeta>> {
        Box::new((*self).with_runtime_tun_geometry(addrs, mtu))
    }

    fn with_dns_config(
        self: Box<Self>,
        config: TunDnsConfig,
    ) -> io::Result<Box<dyn PreparedSystemTunCore<RuntimeTunHostMeta>>> {
        Ok(Box::new((*self).with_dns_config(config)?))
    }

    fn start_multi_tun(
        self: Box<Self>,
        devices: Vec<TunDeviceRuntimeSpec>,
    ) -> NativeFuture<'static, io::Result<Box<dyn StartedSystemTunCore>>> {
        Box::pin(async move {
            let core = (*self).start_multi_tun(devices).await?;
            Ok(Box::new(core) as Box<dyn StartedSystemTunCore>)
        })
    }

    fn start_multi_tun_with_overrides(
        self: Box<Self>,
        devices: Vec<(TunDeviceRuntimeSpec, TunDeviceRuntimeOverrides)>,
    ) -> NativeFuture<'static, io::Result<Box<dyn StartedSystemTunCore>>> {
        Box::pin(async move {
            let core = (*self).start_multi_tun_with_overrides(devices).await?;
            Ok(Box::new(core) as Box<dyn StartedSystemTunCore>)
        })
    }
}

struct SharedResolver<R>(Arc<R>);
impl<R> Clone for SharedResolver<R> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}
impl<R: Resolver + Send + Sync + 'static> Resolver for SharedResolver<R> {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        self.0.lookup(domain, query)
    }
}

struct SharedSelector<S>(Arc<S>);
impl<S> Clone for SharedSelector<S> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}
impl<S: AddressSelector + Send + Sync + 'static> AddressSelector for SharedSelector<S> {
    fn select(&self, candidates: &[std::net::IpAddr]) -> usize {
        self.0.select(candidates)
    }
}

pub(crate) struct RuntimeSystemTunHost<R, S> {
    resolver: SharedResolver<R>,
    selector: SharedSelector<S>,
    policy: CoreHostPolicy,
    client: Option<CoreVlessClientConfig>,
}

impl<R, S> RuntimeSystemTunHost<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    pub(crate) fn new(
        resolver: R,
        selector: S,
        policy: CoreHostPolicy,
        client: Option<CoreVlessClientConfig>,
    ) -> Arc<Self> {
        Arc::new(Self {
            resolver: SharedResolver(Arc::new(resolver)),
            selector: SharedSelector(Arc::new(selector)),
            policy,
            client,
        })
    }
}

impl<R, S> SystemTunCoreHost<RuntimeTunHostMeta, CoreNativeRawSocksPrepareError>
    for RuntimeSystemTunHost<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn prepare_dry_run(
        &self,
        config: &Arc<CoreConfigPlan>,
        platform: PlatformNetwork,
    ) -> Result<Box<dyn PreparedSystemTunCore<RuntimeTunHostMeta>>, CoreNativeRawSocksPrepareError>
    {
        let prepared = PreparedTunCore::prepare_shared(
            config,
            self.resolver.clone(),
            self.selector.clone(),
            platform,
            self.policy,
            self.client.as_ref(),
        )?;
        Ok(Box::new(prepared))
    }

    fn prepare_live(
        &self,
        config: &Arc<CoreConfigPlan>,
        platform: PlatformNetwork,
        observed_source: Option<Arc<dyn NetworkChangeSource>>,
        event_bus: &Arc<crate::EventBus>,
        resource_budgets: &Arc<crate::connection_budget::CoreResourceBudgets>,
        dry_run_meta: &RuntimeTunHostMeta,
    ) -> Result<Box<dyn PreparedSystemTunCore<RuntimeTunHostMeta>>, CoreNativeRawSocksPrepareError>
    {
        let _bus_scope = crate::api_runtime::enter_reload_prepare_scope(
            Some(Arc::clone(event_bus)),
            Some(Arc::clone(&dry_run_meta.api_bridge)),
        );
        let _budget_scope =
            crate::connection_budget::enter_resource_budget_scope(Arc::clone(resource_budgets));
        let prepared = match observed_source {
            Some(source) => PreparedTunCore::prepare_shared_observed(
                config,
                self.resolver.clone(),
                self.selector.clone(),
                platform,
                self.policy,
                self.client.as_ref(),
                source,
            )?,
            None => PreparedTunCore::prepare_shared(
                config,
                self.resolver.clone(),
                self.selector.clone(),
                platform,
                self.policy,
                self.client.as_ref(),
            )?,
        };
        Ok(Box::new(prepared))
    }

    fn dns_setup_error(&self, msg: &'static str) -> CoreNativeRawSocksPrepareError {
        CoreNativeRawSocksPrepareError::Unsupported(msg)
    }
}
