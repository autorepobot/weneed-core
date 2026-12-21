// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use weneed_config_adapter::{CoreConfigPlan, InboundHandlerPlan, ProxyProtocolKind};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Resolver};

use super::bindings::ListenerTargets;
use crate::tcp_outbound::raw::{
    self as raw_outbound, CoreNativeRawSocksPrepareError, RawDispatchBundle,
};
use crate::{CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork};

use super::CoreNativeRawSocksObserver;
use super::inbound_setup::{NativeInboundCollect, prepare_native_inbound_entry};
use super::listeners::{CoreNativeRawSocksStartError, NativeRawCoreService, empty_report};
use super::owner::{RunOwnerArgs, run_owner};

pub(super) enum PreSlot {
    Proxy {
        protocol: ProxyProtocolKind,
        security: weneed_protocols::inbound::InboundSecurity,
    },
    Direct,
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "macos"
    ))]
    Redirect {
        #[cfg(target_os = "linux")]
        netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
    },
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Tproxy {
        #[cfg(target_os = "linux")]
        netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
        listener_addrs: Arc<[SocketAddr]>,
    },
    SniRouter,
    Vless,
    #[cfg(feature = "transport-anytls")]
    AnyTls,
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2,
    #[cfg(feature = "transport-hysteria2")]
    HysteriaRealm,
    #[cfg(feature = "transport-tuic")]
    Tuic,
    #[cfg(feature = "transport-nowhere")]
    Nowhere,
    #[cfg(feature = "transport-nowhere")]
    NowhereEgress,
    Trojan,
    Vmess,
    Shadowsocks,
    VlessReverse,
}

pub(crate) struct PreparedNativeRawCore {
    #[cfg(test)]
    pub(super) test_fault: Option<RawCoreTestFault>,
    pub(super) table: Arc<weneed_protocols::inbound::InboundTable>,
    pub(super) client_config: Option<CoreVlessClientConfig>,
    pub(super) bind_addrs: Box<[SocketAddr]>,
    pub(super) targets: ListenerTargets,
    pub(super) policy: CoreHostPolicy,
    pub(super) bundle: RawDispatchBundle,
    #[cfg(feature = "udp-relay")]
    pub(super) migrations: crate::outbound_mux_pool::MigrationOwner,
    pub(super) dns_hijack: Option<crate::tun_dns::SocketDnsHijack>,
    pub(super) reverse_handoff: weneed_protocols::reverse::ReverseReloadHandoffHandle,
    pub(super) live_reload: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
    /// Owner lease for standalone raw cores; `Shared` lease of the Linux TUN runtime's
    /// map for co-hosted inbounds (which then never materialize or clean it).
    #[cfg(target_os = "linux")]
    pub(super) netns_map: crate::netns_runtime::NetnsMapLease<raw_outbound::LinuxNetnsMap>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) mixed_xhttp_tcp: bool,
}

pub(super) struct CompiledRawInboundTargets {
    sockets: ListenerTargets,
    pre_slots: Vec<PreSlot>,
}

fn compile_raw_inbound_targets(
    config: &CoreConfigPlan,
    policy: CoreHostPolicy,
    #[cfg(target_os = "linux")] netns_map: &mut raw_outbound::LinuxNetnsMap,
) -> Result<CompiledRawInboundTargets, CoreNativeRawSocksPrepareError> {
    let empty_allowed =
        !config.dns_inbounds().is_empty() || config.api().enabled || !config.tuns().is_empty();
    if (config.inbounds().is_empty() && config.endpoints().is_empty() && !empty_allowed)
        || config.inbounds().len() > policy.max_socks_inbounds()
    {
        return Err(CoreNativeRawSocksPrepareError::Unsupported("inbound count"));
    }
    let mut sockets = ListenerTargets::default();
    let mut pre_slots = Vec::with_capacity(config.inbounds().len());
    let mut collect = NativeInboundCollect {
        tcp_targets: &mut sockets.tcp,
        udp_targets: &mut sockets.udp,
        host_selection_groups: &mut sockets.deferred,
        #[cfg(target_os = "linux")]
        netns_map,
    };
    for (index, inbound) in config.inbounds().iter().enumerate() {
        let slot = prepare_native_inbound_entry(index, inbound, &mut collect)?;
        if !cfg!(feature = "udp-relay") && inbound.has_udp_listener() {
            let unsupported = match inbound.protocol() {
                weneed_config_adapter::InboundProtocolPlan::Direct(_)
                | weneed_config_adapter::InboundProtocolPlan::Tproxy(_) => {
                    Some("direct UDP inbound requires udp-relay feature")
                }
                weneed_config_adapter::InboundProtocolPlan::Shadowsocks(_)
                    if inbound.accepts_shadowsocks_datagrams() =>
                {
                    Some("Shadowsocks UDP inbound requires udp-relay feature")
                }
                _ => None,
            };
            if let Some(reason) = unsupported {
                return Err(CoreNativeRawSocksPrepareError::Unsupported(reason));
            }
        }
        pre_slots.push(slot);
    }
    sockets.order_udp(config);
    Ok(CompiledRawInboundTargets { sockets, pre_slots })
}

struct RawWorkerExitGuard(crate::core_host::AcceptStopSignal);

impl Drop for RawWorkerExitGuard {
    fn drop(&mut self) {
        self.0.mark_stopped();
    }
}

fn rollback_raw_start_failure(
    stop: &CancellationToken,
    session_stop: &CancellationToken,
    observer: &CoreNativeRawSocksObserver,
    worker: thread::JoinHandle<super::CoreNativeRawSocksReport>,
    kind: io::ErrorKind,
) -> CoreNativeRawSocksStartError {
    session_stop.cancel();
    stop.cancel();
    let shutdown_started_at = observer.stopping();
    let report = worker.join().unwrap_or_else(|_| {
        observer.update(|s| s.owner_panics += 1);
        empty_report(observer)
    });
    CoreNativeRawSocksStartError {
        kind,
        report: Box::new(report),
        shutdown_started_at,
        physical_resolution: None,
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RawCoreTestFault {
    AfterRuntime,
    AfterAuth,
    AfterBind,
    AfterListeners,
    SessionPanic(usize),
}
#[cfg(test)]
pub(super) fn startup_fault(prepared: &PreparedNativeRawCore, at: RawCoreTestFault) {
    assert_ne!(
        prepared.test_fault,
        Some(at),
        "controlled raw owner startup panic"
    );
}
impl PreparedNativeRawCore {
    #[cfg(test)]
    pub(crate) fn set_test_fault(&mut self, fault: RawCoreTestFault) {
        self.test_fault = Some(fault);
    }
    pub(crate) fn prepare<R, S>(
        config: CoreConfigPlan,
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
        Self::prepare_with_resolution_backend(
            config, resolver, selector, platform, policy, client, None,
        )
    }

    /// Prepares standalone inbounds co-hosted on a TUN core's dispatch bundle.
    ///
    /// On Linux, `shared_netns_map` is the TUN runtime's single `LinuxNetnsMap`: the
    /// co-hosted inbounds resolve namespaces from it under a `Shared` lease and never
    /// run `unshare`/`pidFile` materialization or `cleanup_all` themselves (the TUN
    /// owner does both, after stopping the co-hosted service). Only when no map is
    /// shared (no TUN owner scope) is a private, owned map built as before.
    #[cfg(feature = "tun-tcp")]
    pub(crate) fn prepare_cohosted_with_bundle(
        config: Arc<CoreConfigPlan>,
        shared_bundle: &RawDispatchBundle,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
        #[cfg(target_os = "linux")] shared_netns_map: Option<raw_outbound::LinuxNetnsMap>,
    ) -> Result<Self, CoreNativeRawSocksPrepareError> {
        #[cfg(target_os = "linux")]
        let mut netns_map = crate::netns_runtime::NetnsMapLease::acquire(shared_netns_map, || {
            raw_outbound::LinuxNetnsMap::from_config(&config)
        })?;
        let targets = compile_raw_inbound_targets(
            &config,
            policy,
            #[cfg(target_os = "linux")]
            netns_map.map_mut(),
        )?;
        let synthesized_client = if client.is_none() {
            let roots = crate::live_reload::current_registry()
                .map(|reg| (*reg.default_roots_snapshot()).clone());
            CoreVlessClientConfig::standard(roots).ok()
        } else {
            None
        };
        let effective_client = client.or(synthesized_client.as_ref());
        let bundle = shared_bundle.clone_for_cohosted_inbounds();
        Self::finish_with_bundle(
            config,
            targets,
            bundle,
            effective_client,
            policy,
            #[cfg(target_os = "linux")]
            netns_map,
        )
    }

    pub(crate) fn prepare_with_resolution_backend<R, S>(
        config: CoreConfigPlan,
        resolver: R,
        selector: S,
        platform: PlatformNetwork,
        policy: CoreHostPolicy,
        client: Option<&CoreVlessClientConfig>,
        resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
    ) -> Result<Self, CoreNativeRawSocksPrepareError>
    where
        R: Resolver + Send + Sync + 'static,
        S: AddressSelector + Send + Sync + 'static,
    {
        let config = Arc::new(config);
        #[cfg(target_os = "linux")]
        let mut netns_map = crate::netns_runtime::NetnsMapLease::Owner(
            raw_outbound::LinuxNetnsMap::from_config(&config)?,
        );
        let targets = compile_raw_inbound_targets(
            &config,
            policy,
            #[cfg(target_os = "linux")]
            netns_map.map_mut(),
        )?;
        let synthesized_client = if client.is_none() {
            let roots = crate::live_reload::current_registry()
                .map(|reg| (*reg.default_roots_snapshot()).clone());
            CoreVlessClientConfig::standard(roots).ok()
        } else {
            None
        };
        let effective_client = client.or(synthesized_client.as_ref());
        #[cfg(target_os = "linux")]
        let netns_scope = raw_outbound::enter_linux_netns_map_scope(netns_map.map());
        let bundle = raw_outbound::prepare(
            &config,
            resolver,
            selector,
            platform,
            policy,
            effective_client,
            resolution_backend,
        )?;
        #[cfg(target_os = "linux")]
        drop(netns_scope);
        Self::finish_with_bundle(
            config,
            targets,
            bundle,
            effective_client,
            policy,
            #[cfg(target_os = "linux")]
            netns_map,
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "exhaustive inbound slot construction across OS and feature cfg matrices"
    )]
    fn build_prepared_inbound_slot(
        handler: &InboundHandlerPlan,
        pre: PreSlot,
        config: &CoreConfigPlan,
        bundle: &RawDispatchBundle,
        policy: CoreHostPolicy,
        dns_hijack: Option<&crate::tun_dns::SocketDnsHijack>,
    ) -> Result<weneed_protocols::inbound::PreparedInboundSlot, CoreNativeRawSocksPrepareError>
    {
        let slot = match pre {
            PreSlot::Proxy { protocol, security } => {
                weneed_protocols::inbound::PreparedInboundSlot::Proxy { protocol, security }
            }
            PreSlot::Direct => {
                let plan = handler
                    .direct()
                    .ok_or(CoreNativeRawSocksPrepareError::Unsupported(
                        "validated direct inbound plan missing",
                    ))?
                    .clone();
                weneed_protocols::inbound::PreparedInboundSlot::Direct(Arc::new(
                    crate::direct_inbound::PreparedDirectInbound::new(
                        handler.tag(),
                        plan,
                        handler.policy().map(Into::into),
                    )
                    .with_dns_hijack(dns_hijack.cloned()),
                ))
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "macos"
            ))]
            PreSlot::Redirect {
                #[cfg(target_os = "linux")]
                netns,
            } => {
                let plan = handler
                    .redirect()
                    .ok_or(CoreNativeRawSocksPrepareError::Unsupported(
                        "validated redirect inbound plan missing",
                    ))?
                    .clone();
                weneed_protocols::inbound::PreparedInboundSlot::Redirect(Arc::new(
                    crate::transparent_inbound::PreparedRedirectInbound::new(
                        handler.tag(),
                        plan,
                        dns_hijack.cloned(),
                        #[cfg(target_os = "linux")]
                        netns,
                    ),
                ))
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            PreSlot::Tproxy {
                #[cfg(target_os = "linux")]
                netns,
                listener_addrs,
            } => {
                let plan = handler
                    .tproxy()
                    .ok_or(CoreNativeRawSocksPrepareError::Unsupported(
                        "validated tproxy inbound plan missing",
                    ))?
                    .clone();
                let opts = handler.socket_options();
                weneed_protocols::inbound::PreparedInboundSlot::Tproxy(Arc::new(
                    crate::transparent_inbound::PreparedTproxyInbound::new(
                        handler.tag(),
                        plan,
                        handler.policy().map(Into::into),
                        dns_hijack.cloned(),
                        opts.routing_mark,
                        opts.bind_interface.as_deref().map(Into::into),
                        #[cfg(target_os = "linux")]
                        netns,
                        listener_addrs,
                    ),
                ))
            }
            PreSlot::SniRouter => weneed_protocols::inbound::PreparedInboundSlot::SniRouter,
            PreSlot::Vless => weneed_protocols::inbound::PreparedInboundSlot::Vless(Arc::new(
                crate::vless_inbound_transports::PreparedVlessInbound::prepare(
                    handler,
                    policy,
                    config.quic(),
                    config.quic_limits(),
                    &bundle.ntp_clock,
                    &bundle.portal_registry,
                )
                .map_err(|error| match error {
                    weneed_protocols::inbound::transport::InboundTransportError::Tls(cause) => {
                        CoreNativeRawSocksPrepareError::InboundTls(cause)
                    }
                    weneed_protocols::inbound::transport::InboundTransportError::Unsupported(reason) => {
                        CoreNativeRawSocksPrepareError::Unsupported(reason)
                    }
                })?,
            )),
            #[cfg(feature = "transport-anytls")]
            PreSlot::AnyTls => weneed_protocols::inbound::PreparedInboundSlot::AnyTls(Arc::new(
                crate::anytls_inbound::PreparedAnyTlsInbound::prepare(handler, &bundle.ntp_clock)
                    .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            #[cfg(feature = "transport-hysteria2")]
            PreSlot::Hysteria2 => {
                weneed_protocols::inbound::PreparedInboundSlot::Hysteria2(Arc::new(
                    crate::hysteria2::PreparedHysteria2Inbound::prepare(
                        handler,
                        &bundle.ntp_clock,
                        config.quic(),
                        config.quic_limits(),
                    )
                    .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
                ))
            }
            #[cfg(feature = "transport-hysteria2")]
            PreSlot::HysteriaRealm => {
                weneed_protocols::inbound::PreparedInboundSlot::HysteriaRealm(Arc::new(
                    crate::hysteria_realm::PreparedHysteriaRealmInbound::prepare(
                        handler,
                        &bundle.ntp_clock,
                    )
                    .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
                ))
            }
            #[cfg(feature = "transport-tuic")]
            PreSlot::Tuic => weneed_protocols::inbound::PreparedInboundSlot::Tuic(Arc::new(
                crate::tuic::PreparedTuicInbound::prepare(
                    handler,
                    &bundle.ntp_clock,
                    config.quic(),
                    config.quic_limits(),
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            #[cfg(feature = "transport-nowhere")]
            PreSlot::Nowhere => weneed_protocols::inbound::PreparedInboundSlot::Nowhere(Arc::new(
                weneed_protocols::nowhere::Portal::prepare(
                    handler,
                    policy,
                    config.quic(),
                    config.quic_limits(),
                    &bundle.ntp_clock,
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            #[cfg(feature = "transport-nowhere")]
            PreSlot::NowhereEgress => {
                weneed_protocols::inbound::PreparedInboundSlot::NowhereEgress(Arc::new(
                    weneed_protocols::nowhere::PreparedNowhereEgressInbound::prepare(handler)
                        .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
                ))
            }
            PreSlot::Trojan => weneed_protocols::inbound::PreparedInboundSlot::Trojan(Arc::new(
                crate::trojan_inbound::PreparedTrojanInbound::prepare(
                    handler,
                    policy,
                    config.quic(),
                    config.quic_limits(),
                    &bundle.ntp_clock,
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            PreSlot::Vmess => weneed_protocols::inbound::PreparedInboundSlot::Vmess(Arc::new(
                crate::vmess_inbound::PreparedVmessInbound::prepare_with_policy(
                    handler,
                    policy,
                    config.quic(),
                    config.quic_limits(),
                    &bundle.ntp_clock,
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            PreSlot::Shadowsocks => {
                weneed_protocols::inbound::PreparedInboundSlot::Shadowsocks(Arc::new(
                    crate::shadowsocks_inbound::PreparedShadowsocksInbound::prepare(
                        handler,
                        policy,
                        config.quic(),
                        config.quic_limits(),
                        &bundle.ntp_clock,
                    )
                    .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
                ))
            }
            PreSlot::VlessReverse => weneed_protocols::inbound::PreparedInboundSlot::VlessReverse,
        };
        Ok(slot)
    }

    fn build_prepared_dns_slots(
        config: &CoreConfigPlan,
        bundle: &RawDispatchBundle,
        policy: CoreHostPolicy,
    ) -> Result<Vec<Arc<crate::dns_inbound::PreparedDnsSniTarget>>, CoreNativeRawSocksPrepareError>
    {
        let dns_query_timeout = config
            .dns()
            .and_then(weneed_config_adapter::DnsPlan::native)
            .map_or(
                Duration::from_secs(4),
                weneed_config_adapter::NativeDnsPlan::timeout_limit,
            );
        let resolver_slot = bundle.resolution_backend.configured_slot();
        let authority = bundle.platform.network_authority().clone();
        config
            .dns_inbounds()
            .iter()
            .enumerate()
            .map(|(dns_idx, dns_plan)| {
                let carrier = Arc::new(
                    crate::dns_inbound::PreparedDnsSlotCarrier::from_plan(
                        dns_idx,
                        dns_plan,
                        policy.listener(),
                        dns_query_timeout,
                        Some(config.connection_policy()),
                    )
                    .map_err(|_| {
                        CoreNativeRawSocksPrepareError::Unsupported(
                            "DNS inbound TLS configuration failed",
                        )
                    })?,
                );
                Ok(Arc::new(crate::dns_inbound::PreparedDnsSniTarget::new(
                    carrier,
                    resolver_slot.clone(),
                    authority.clone(),
                )))
            })
            .collect()
    }

    pub(super) fn finish_with_bundle(
        config: Arc<CoreConfigPlan>,
        targets: CompiledRawInboundTargets,
        bundle: RawDispatchBundle,
        effective_client: Option<&CoreVlessClientConfig>,
        policy: CoreHostPolicy,
        #[cfg(target_os = "linux")] netns_map: crate::netns_runtime::NetnsMapLease<
            raw_outbound::LinuxNetnsMap,
        >,
    ) -> Result<Self, CoreNativeRawSocksPrepareError> {
        let CompiledRawInboundTargets { sockets, pre_slots } = targets;
        let dns_hijack = if config
            .routing()
            .is_some_and(weneed_config_adapter::RoutingPlan::hijacks_dns)
        {
            bundle.resolution_backend.configured_slot().map(|slot| {
                let query_timeout = config
                    .dns()
                    .and_then(weneed_config_adapter::DnsPlan::native)
                    .map_or(
                        Duration::from_secs(4),
                        weneed_config_adapter::NativeDnsPlan::timeout_limit,
                    );
                crate::tun_dns::SocketDnsHijack::new(
                    slot,
                    bundle.platform.network_authority().clone(),
                    query_timeout,
                )
            })
        } else {
            None
        };
        let mut prepared_slots = Vec::with_capacity(pre_slots.len());
        for (index, pre) in pre_slots.into_iter().enumerate() {
            let Some(handler) = config.inbounds().get(index) else {
                return Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "inbound slot index mismatch",
                ));
            };
            prepared_slots.push(Self::build_prepared_inbound_slot(
                handler,
                pre,
                &config,
                &bundle,
                policy,
                dns_hijack.as_ref(),
            )?);
        }
        let dns_slots = Self::build_prepared_dns_slots(&config, &bundle, policy)?;
        #[cfg(feature = "transport-xhttp")]
        let mixed_xhttp_tcp = needs_mixed_xhttp_tcp_budget(&config, bundle.transports().is_none());
        let table = weneed_protocols::inbound::InboundTable::prepare(
            config,
            prepared_slots,
            dns_slots,
            &bundle.resource_budgets,
        )
        .map_err(CoreNativeRawSocksPrepareError::Unsupported)?;
        Ok(Self {
            #[cfg(test)]
            test_fault: None,
            table,
            client_config: effective_client.cloned(),
            bind_addrs: sockets.addresses(),
            targets: sockets,
            policy,
            #[cfg(feature = "transport-xhttp")]
            mixed_xhttp_tcp,
            bundle,
            #[cfg(feature = "udp-relay")]
            migrations: crate::outbound_mux_pool::MigrationOwner::default(),
            dns_hijack,
            reverse_handoff: weneed_protocols::reverse::ReverseReloadHandoffHandle::default(),
            live_reload: crate::live_reload::current_registry(),
            #[cfg(target_os = "linux")]
            netns_map,
        })
    }

    pub(crate) fn reverse_handoff_handle(
        &self,
    ) -> weneed_protocols::reverse::ReverseReloadHandoffHandle {
        self.reverse_handoff.clone()
    }

    pub(crate) fn vless_reports(&self) -> Vec<crate::vless_reports::VlessReportSource> {
        self.table
            .slots()
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| {
                if let weneed_protocols::inbound::PreparedInboundSlot::Vless(inbound) = slot {
                    Some(crate::vless_reports::VlessReportSource::new(index, inbound))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Share the prepared account stores with either management host.
    pub(crate) fn account_runtimes(&self) -> crate::inbound_accounts::InboundAccountRuntimes {
        let mut runtimes = crate::inbound_accounts::InboundAccountRuntimes {
            wireguard_endpoints: self.bundle.wireguard_endpoints.clone(),
            ..Default::default()
        };
        for (inbound, slot) in self.config().inbounds().iter().zip(self.table.slots()) {
            runtimes.attach(inbound.tag(), slot);
        }
        runtimes
    }

    pub(crate) fn outbound_groups(&self) -> Option<Arc<crate::OutboundGroupRegistry>> {
        self.bundle.groups.clone()
    }

    pub(crate) fn ntp_clock(&self) -> Arc<crate::ntp_sync::NtpClock> {
        Arc::clone(&self.bundle.ntp_clock)
    }

    pub(crate) fn route_mode(&self) -> Arc<crate::RouteModeController> {
        Arc::clone(&self.bundle.route_mode)
    }

    pub(crate) fn log_runtime(&self) -> Arc<crate::LogRuntime> {
        Arc::clone(&self.bundle.log_runtime)
    }

    pub(crate) fn take_health_check(
        &mut self,
    ) -> Option<crate::outbound_group::PreparedHealthCheck> {
        self.bundle.health_check.take()
    }
    pub(crate) fn bind_addrs(&self) -> &[SocketAddr] {
        &self.bind_addrs
    }
    pub(crate) fn planned_reload_binds(&self) -> crate::core_host::ReloadBindInventory {
        let mut inventory = self.targets.reload_inventory();
        inventory.extend_from_inbound_unix_config(self.config());
        inventory.extend_from_wireguard_config(self.config());
        inventory
    }
    pub(crate) fn policy_enforcer(&self) -> Arc<crate::PolicyEnforcer> {
        Arc::clone(&self.bundle.policy_enforcer)
    }
    pub(crate) fn stats(&self) -> Arc<crate::stats_runtime::StatsCollector> {
        Arc::clone(&self.bundle.stats)
    }
    pub(crate) fn event_bus(&self) -> Arc<crate::EventBus> {
        Arc::clone(&self.bundle.event_bus)
    }
    pub(crate) fn config(&self) -> &CoreConfigPlan {
        self.table.config()
    }

    pub(super) fn inbound_services(
        &self,
        platform: crate::PlatformNetwork,
    ) -> Arc<weneed_protocols::inbound::InboundServices> {
        Arc::new(weneed_protocols::inbound::InboundServices {
            table: Arc::clone(&self.table),
            platform,
            resolution_backend: self.bundle.resolution_backend.clone(),
            selector: Arc::clone(&self.bundle.selector),
            log_runtime: Arc::clone(&self.bundle.log_runtime),
            portal_registry: Arc::clone(&self.bundle.portal_registry),
            #[cfg(feature = "transport-nowhere")]
            nowhere_egress_registry: Arc::clone(&self.bundle.nowhere_egress_registry),
            #[cfg(feature = "udp-relay")]
            udp_dispatcher: self.bundle.udp.clone(),
            tcp_dispatcher: Arc::clone(&self.bundle.dispatcher),
            registry: Arc::clone(&self.bundle.registry),
            io_counters: Arc::clone(&self.bundle.io_counters),
            stats: Arc::clone(&self.bundle.stats) as crate::stats_runtime::DynStatsCollector,
            outbound_tags: Arc::clone(&self.bundle.outbound_tags),
            establishment_timeout: self.policy.listener().session().establishment_timeout(),
            max_streams_per_connection: self.config().max_streams_per_connection(),
            #[cfg(feature = "udp-relay")]
            xudp_global: self.migrations.handle(),
            #[cfg(not(feature = "udp-relay"))]
            xudp_global: Arc::new(weneed_protocols::hooks::NoopXudpMigrationTable),
            resource_budgets: Arc::clone(&self.bundle.resource_budgets),
        })
    }

    #[cfg(feature = "tun-tcp")]
    pub(crate) fn build_detour_services_for_target(
        &self,
        target_inbound_index: usize,
    ) -> Arc<weneed_protocols::inbound::InboundServices> {
        let server_escape_platform = crate::outbound_group::build_internal_escape_platform(
            self.config(),
            &self.bundle.platform,
        );
        let root_services = self.inbound_services(server_escape_platform);
        crate::inbound_detour::services_for_detour_target(
            &root_services,
            target_inbound_index,
            self.policy.listener().session(),
        )
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn netns_handoff_handle(&self) -> crate::netns_runtime::LinuxNetnsHandoffHandle {
        self.netns_map.map().handoff_handle()
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn linux_netns_map(&self) -> raw_outbound::LinuxNetnsMap {
        self.netns_map.map().clone()
    }
    fn resolve_physical_outbounds(
        &mut self,
        parent: &CancellationToken,
        observer: &CoreNativeRawSocksObserver,
    ) -> Result<(), CoreNativeRawSocksStartError> {
        for resolution in std::mem::take(&mut self.bundle.physical_resolution) {
            let outbound_index = resolution.outbound_index;
            let deadline = Instant::now()
                .checked_add(self.policy.listener().session().establishment_timeout());
            let result = match deadline {
                Some(deadline) => {
                    catch_unwind(AssertUnwindSafe(|| resolution.resolve(deadline, parent)))
                        .unwrap_or(Err(crate::TcpDispatchError::Internal))
                }
                None => Err(crate::TcpDispatchError::DeadlineExceeded),
            };
            if let Err(failure) = result {
                let kind = match failure {
                    crate::TcpDispatchError::Cancelled => io::ErrorKind::Interrupted,
                    crate::TcpDispatchError::DeadlineExceeded => io::ErrorKind::TimedOut,
                    crate::TcpDispatchError::DnsNoAddress => io::ErrorKind::NotFound,
                    crate::TcpDispatchError::DnsContract => io::ErrorKind::InvalidData,
                    _ => io::ErrorKind::Other,
                };
                let mut report = empty_report(observer);
                report.exit_error = Some(kind);
                report.resource_cleanup_clean = true;
                return Err(CoreNativeRawSocksStartError {
                    kind,
                    report: Box::new(report),
                    shutdown_started_at: observer.stopping(),
                    physical_resolution: Some((outbound_index, failure)),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn start_with_io(
        mut self,
        parent: CancellationToken,
        startup: Option<super::StartupIo>,
        caller_reverse_handoff: Option<weneed_protocols::reverse::ActiveReversePools>,
    ) -> Result<NativeRawCoreService, CoreNativeRawSocksStartError> {
        let observer = startup
            .as_ref()
            .map_or_else(|| self.observer(), |io| Arc::clone(&io.observer));
        self.resolve_physical_outbounds(&parent, &observer)?;
        let live_reload = self
            .live_reload
            .take()
            .or_else(crate::live_reload::current_registry);
        #[cfg(target_os = "linux")]
        self.netns_map
            .if_owner(raw_outbound::LinuxNetnsMap::capture_caller_handoff);
        let stop = CancellationToken::new();
        let owned_stop = stop.clone();
        let session_stop = CancellationToken::new();
        let owned_session_stop = session_stop.clone();
        let has_shutdown_drain = self.policy.shutdown_drain().is_some_and(|d| !d.is_zero());
        #[cfg(feature = "transport-anytls")]
        let idle_pools = self.idle_pools(startup.as_ref());
        let accept_stop = crate::core_host::AcceptStopSignal::new();
        let owned_accept_stop = accept_stop.clone();
        let owned_observer = Arc::clone(&observer);
        let (ready, started) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("weneed-socks-raw-native".to_owned())
            .spawn(move || {
                let _exit_guard = RawWorkerExitGuard(owned_accept_stop.clone());
                run_owner(RunOwnerArgs {
                    prepared: self,
                    startup,
                    live_reload: live_reload.as_ref(),
                    caller_reverse_handoff: caller_reverse_handoff.as_ref(),
                    parent: &parent,
                    stop: &owned_stop,
                    session_stop: &owned_session_stop,
                    accept_stop: &owned_accept_stop,
                    observer: &owned_observer,
                    ready: Some(ready),
                })
            });
        let worker = match worker {
            Ok(worker) => worker,
            Err(error) => {
                let mut report = empty_report(&observer);
                report.resource_cleanup_clean = true;
                return Err(CoreNativeRawSocksStartError {
                    kind: error.kind(),
                    report: Box::new(report),
                    shutdown_started_at: observer.stopping(),
                    physical_resolution: None,
                });
            }
        };
        match started.recv() {
            Ok(Ok(super::listeners::ReadyPayload {
                counters: report_source,
                local_addrs,
                tcp_addrs,
                udp_addrs,
            })) => Ok(NativeRawCoreService {
                stop,
                session_stop,
                has_shutdown_drain,
                #[cfg(feature = "transport-anytls")]
                idle_pools,
                accept_stop,
                observer,
                report_source,
                local_addrs,
                tcp_addrs,
                udp_addrs,
                worker: Some(worker),
            }),
            Ok(Err(kind)) => Err(rollback_raw_start_failure(
                &stop,
                &session_stop,
                &observer,
                worker,
                kind,
            )),
            Err(_) => Err(rollback_raw_start_failure(
                &stop,
                &session_stop,
                &observer,
                worker,
                io::ErrorKind::Other,
            )),
        }
    }
}

#[cfg(feature = "transport-xhttp")]
fn needs_mixed_xhttp_tcp_budget(config: &CoreConfigPlan, cohosted_bundle: bool) -> bool {
    (cohosted_bundle
        && config
            .outbounds()
            .iter()
            .any(|ob| ob.stream().is_some_and(|s| s.xhttp().is_some())))
        || config.inbounds().iter().any(|ib| {
            (ib.vmess().is_some()
                || ib.vless().is_some()
                || ib.trojan().is_some()
                || ib.shadowsocks().is_some())
                && ib.stream().is_some_and(|s| s.xhttp().is_some())
        })
}

#[cfg(all(test, feature = "transport-xhttp"))]
mod mixed_xhttp_budget_tests {
    use super::needs_mixed_xhttp_tcp_budget;

    #[test]
    fn mixed_xhttp_tcp_budget_accounts_for_trojan_and_shadowsocks_xhttp_inbounds() {
        let trojan_xhttp = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "trojan-xhttp",
                    "protocol": "trojan",
                    "listen": {"address": "127.0.0.1", "port": 24501},
                    "settings": {"users": [{"password": "pw"}]},
                    "transport": {"type": "xhttp", "settings": {"path": "/tr"}}
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .unwrap();
        assert!(needs_mixed_xhttp_tcp_budget(&trojan_xhttp, false));

        let ss_xhttp = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "ss-xhttp",
                    "protocol": "shadowsocks",
                    "listen": {"address": "127.0.0.1", "port": 24502},
                    "settings": {"method": "aes-128-gcm", "password": "pw"},
                    "transport": {"type": "xhttp", "settings": {"path": "/ss"}}
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .unwrap();
        assert!(needs_mixed_xhttp_tcp_budget(&ss_xhttp, false));

        // Negative: plain TCP Trojan and Shadowsocks inbounds must not inflate blocking budget.
        let plain_inbounds = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [
                    {
                        "tag": "trojan-tcp",
                        "protocol": "trojan",
                        "listen": {"address": "127.0.0.1", "port": 24503},
                        "settings": {"users": [{"password": "pw"}]}
                    },
                    {
                        "tag": "ss-tcp",
                        "protocol": "shadowsocks",
                        "listen": {"address": "127.0.0.1", "port": 24504},
                        "settings": {"method": "aes-128-gcm", "password": "pw"}
                    }
                ],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }"#,
        )
        .unwrap();
        assert!(!needs_mixed_xhttp_tcp_budget(&plain_inbounds, false));
    }
}
