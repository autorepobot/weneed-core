// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    CoreConfigPlan, InboundAccessControl, InboundHandlerPlan, ProxyProtocolKind,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Resolver};

use crate::native_socks_frontend::PreparedRawInbound;
use crate::tcp_outbound::raw::{
    self as raw_outbound, CoreNativeRawSocksPrepareError, RawDispatchBundle,
};
use crate::{CoreHostPolicy, CoreVlessClientConfig, PlatformNetwork};

use super::CoreNativeRawSocksObserver;
use super::inbound_setup::{NativeInboundCollect, prepare_native_inbound_entry};
use super::listeners::{CoreNativeRawSocksStartError, NativeRawCoreService, empty_report};
use super::owner::{RunOwnerArgs, run_owner};

pub(super) struct RawInboundTarget {
    pub(super) spec: PreparedRawInbound,
    pub(super) bind_addr: SocketAddr,
    pub(super) options: weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) is_transparent: bool,
}

#[cfg(feature = "tun-tcp")]
pub(super) struct RawUdpTarget {
    pub(super) index: usize,
    pub(super) bind_addr: SocketAddr,
    pub(super) access_control: Option<Arc<InboundAccessControl>>,
    pub(super) options: weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) is_tproxy: bool,
}

#[cfg(not(feature = "tun-tcp"))]
pub(super) struct RawUdpTargetPlaceholder {
    pub(super) _index: usize,
    pub(super) bind_addr: SocketAddr,
    pub(super) _access_control: Option<Arc<InboundAccessControl>>,
}

pub(super) struct TrojanUdpTarget {
    pub(super) index: usize,
    pub(super) bind_addr: SocketAddr,
    pub(super) access_control: Option<Arc<InboundAccessControl>>,
    pub(super) options: weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
}

#[cfg(feature = "tun-tcp")]
pub(super) type UdpTargetsVec = Vec<RawUdpTarget>;
#[cfg(not(feature = "tun-tcp"))]
pub(super) type UdpTargetsVec = Vec<RawUdpTargetPlaceholder>;

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub(super) struct RawQuicUdpSocketSpec {
    pub(super) bind_addr: SocketAddr,
    pub(super) access_control: Option<Arc<InboundAccessControl>>,
    pub(super) options: weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
}

#[derive(Clone, Copy)]
pub(super) enum HostSelectionTargetKind {
    Standard {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        is_transparent: bool,
        #[cfg(all(any(target_os = "linux", target_os = "android"), feature = "tun-tcp"))]
        is_tproxy: bool,
    },
    #[cfg(feature = "transport-hysteria2")]
    Hy2,
    #[cfg(feature = "transport-tuic")]
    Tuic,
    Trojan,
    Shadowsocks,
}

pub(super) struct PendingHostSelectionGroup {
    pub(super) slot_index: usize,
    pub(super) kind: HostSelectionTargetKind,
    pub(super) plan: weneed_config_adapter::InboundHostSelectionPlan,
    #[cfg(target_os = "linux")]
    pub(super) netns: Option<Arc<raw_outbound::LinuxNetnsHandle>>,
}

#[cfg(feature = "transport-hysteria2")]
pub(super) struct RawHy2Target {
    pub(super) slot_index: usize,
    pub(super) sockets: Vec<RawQuicUdpSocketSpec>,
}

#[cfg(not(feature = "transport-hysteria2"))]
pub(super) struct RawHy2TargetPlaceholder {
    pub(super) _slot_index: usize,
    pub(super) _sockets: Vec<SocketAddr>,
}

#[cfg(feature = "transport-hysteria2")]
pub(super) type Hy2TargetsVec = Vec<RawHy2Target>;
#[cfg(not(feature = "transport-hysteria2"))]
pub(super) type Hy2TargetsVec = Vec<RawHy2TargetPlaceholder>;

#[cfg(feature = "transport-tuic")]
pub(super) struct RawTuicTarget {
    pub(super) slot_index: usize,
    pub(super) sockets: Vec<RawQuicUdpSocketSpec>,
}

#[cfg(not(feature = "transport-tuic"))]
pub(super) struct RawTuicTargetPlaceholder {
    pub(super) _slot_index: usize,
    pub(super) _sockets: Vec<SocketAddr>,
}

#[cfg(feature = "transport-tuic")]
pub(super) type TuicTargetsVec = Vec<RawTuicTarget>;
#[cfg(not(feature = "transport-tuic"))]
pub(super) type TuicTargetsVec = Vec<RawTuicTargetPlaceholder>;

pub(super) enum PreSlot {
    Proxy {
        protocol: ProxyProtocolKind,
        security: crate::sni_router::RawInboundSecurity,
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
    Trojan,
    Vmess,
    Shadowsocks,
    VlessReverse,
}

pub(crate) struct PreparedNativeRawCore {
    #[cfg(test)]
    pub(super) test_fault: Option<RawCoreTestFault>,
    pub(super) config: Arc<CoreConfigPlan>,
    pub(super) client_config: Option<CoreVlessClientConfig>,
    pub(super) bind_addrs: Box<[SocketAddr]>,
    pub(super) inbounds: Vec<RawInboundTarget>,
    pub(super) host_selection_groups: Vec<PendingHostSelectionGroup>,
    #[cfg(feature = "tun-tcp")]
    pub(super) udp_inbounds: Vec<RawUdpTarget>,
    #[cfg(feature = "transport-hysteria2")]
    pub(super) hy2_inbounds: Vec<RawHy2Target>,
    #[cfg(feature = "transport-tuic")]
    pub(super) tuic_inbounds: Vec<RawTuicTarget>,
    pub(super) trojan_udp_inbounds: Vec<TrojanUdpTarget>,
    pub(super) shadowsocks_udp_inbounds: Vec<TrojanUdpTarget>,
    pub(super) slots: Arc<[crate::sni_router::PreparedInboundSlot]>,
    pub(super) dns_slots: Arc<[Arc<crate::dns_inbound::PreparedDnsSniTarget>]>,
    pub(super) policy: CoreHostPolicy,
    pub(super) bundle: RawDispatchBundle,
    pub(super) cohosted_bundle: bool,
    pub(super) dns_hijack: Option<crate::tun_dns::SocketDnsHijack>,
    pub(super) reverse_handoff: crate::vless_reverse::ReverseReloadHandoffHandle,
    pub(super) reverse_pool_digests: Vec<[u8; 32]>,
    pub(super) live_reload: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
    /// Owner lease for standalone raw cores; `Shared` lease of the Linux TUN runtime's
    /// map for co-hosted inbounds (which then never materialize or clean it).
    #[cfg(target_os = "linux")]
    pub(super) netns_map: crate::netns_runtime::NetnsMapLease<raw_outbound::LinuxNetnsMap>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) mixed_xhttp_tcp: bool,
}

pub(super) struct CompiledRawInboundTargets {
    pub(super) bind_addrs: Box<[SocketAddr]>,
    pub(super) inbounds: Vec<RawInboundTarget>,
    pub(super) pre_slots: Vec<PreSlot>,
    pub(super) host_selection_groups: Vec<PendingHostSelectionGroup>,
    #[cfg(feature = "tun-tcp")]
    pub(super) udp_inbounds: Vec<RawUdpTarget>,
    #[cfg(feature = "transport-hysteria2")]
    pub(super) hy2_inbounds: Vec<RawHy2Target>,
    #[cfg(feature = "transport-tuic")]
    pub(super) tuic_inbounds: Vec<RawTuicTarget>,
    pub(super) trojan_udp_inbounds: Vec<TrojanUdpTarget>,
    pub(super) shadowsocks_udp_inbounds: Vec<TrojanUdpTarget>,
}

struct RawTargetsAccum {
    inbounds: Vec<RawInboundTarget>,
    pre_slots: Vec<PreSlot>,
    udp_raw: UdpTargetsVec,
    hy2_raw: Hy2TargetsVec,
    tuic_raw: TuicTargetsVec,
    trojan_udp_raw: Vec<TrojanUdpTarget>,
    shadowsocks_udp_raw: Vec<TrojanUdpTarget>,
}

fn collect_compiled_bind_addrs(accum: &RawTargetsAccum) -> Box<[SocketAddr]> {
    let mut bind_addrs_vec: Vec<SocketAddr> =
        accum.inbounds.iter().map(|entry| entry.bind_addr).collect();
    for target in &accum.udp_raw {
        bind_addrs_vec.push(target.bind_addr);
    }
    #[cfg(feature = "transport-hysteria2")]
    for target in &accum.hy2_raw {
        for sock in &target.sockets {
            bind_addrs_vec.push(sock.bind_addr);
        }
    }
    #[cfg(feature = "transport-tuic")]
    for target in &accum.tuic_raw {
        for sock in &target.sockets {
            bind_addrs_vec.push(sock.bind_addr);
        }
    }
    for target in &accum.trojan_udp_raw {
        bind_addrs_vec.push(target.bind_addr);
    }
    for target in &accum.shadowsocks_udp_raw {
        bind_addrs_vec.push(target.bind_addr);
    }
    bind_addrs_vec.into_boxed_slice()
}

fn compile_native_raw_targets(
    config: &CoreConfigPlan,
    policy: CoreHostPolicy,
    host_selection_groups: &mut Vec<PendingHostSelectionGroup>,
    #[cfg(target_os = "linux")] netns_map: &mut raw_outbound::LinuxNetnsMap,
) -> Result<RawTargetsAccum, CoreNativeRawSocksPrepareError> {
    let empty_allowed =
        !config.dns_inbounds().is_empty() || config.api().enabled || !config.tuns().is_empty();
    if (config.inbounds().is_empty() && config.endpoints().is_empty() && !empty_allowed)
        || config.inbounds().len() > policy.max_socks_inbounds()
    {
        return Err(CoreNativeRawSocksPrepareError::Unsupported("inbound count"));
    }
    let mut tcp_targets = Vec::new();
    let mut udp_targets = Vec::new();
    let mut hy2_targets = Vec::new();
    let mut tuic_targets = Vec::new();
    let mut trojan_udp_targets = Vec::new();
    let mut shadowsocks_udp_targets = Vec::new();
    let mut pre_slots = Vec::with_capacity(config.inbounds().len());
    for (index, inbound) in config.inbounds().iter().enumerate() {
        let entry_slot = prepare_native_inbound_entry(
            index,
            inbound,
            &mut NativeInboundCollect {
                tcp_targets: &mut tcp_targets,
                udp_targets: &mut udp_targets,
                hy2_targets: &mut hy2_targets,
                tuic_targets: &mut tuic_targets,
                trojan_udp_targets: &mut trojan_udp_targets,
                shadowsocks_udp_targets: &mut shadowsocks_udp_targets,
                host_selection_groups,
                #[cfg(target_os = "linux")]
                netns_map,
            },
        )?;
        pre_slots.push(entry_slot);
    }
    #[cfg(not(feature = "tun-tcp"))]
    if !udp_targets.is_empty() {
        return Err(CoreNativeRawSocksPrepareError::Unsupported(
            "direct UDP inbound requires tun-tcp feature",
        ));
    }
    Ok(RawTargetsAccum {
        inbounds: tcp_targets,
        pre_slots,
        udp_raw: udp_targets,
        hy2_raw: hy2_targets,
        tuic_raw: tuic_targets,
        trojan_udp_raw: trojan_udp_targets,
        shadowsocks_udp_raw: shadowsocks_udp_targets,
    })
}

pub(super) fn compile_raw_inbound_targets(
    config: &Arc<CoreConfigPlan>,
    policy: CoreHostPolicy,
    #[cfg(target_os = "linux")] netns_map: &mut raw_outbound::LinuxNetnsMap,
) -> Result<CompiledRawInboundTargets, CoreNativeRawSocksPrepareError> {
    let mut host_selection_groups = Vec::new();
    let accum = compile_native_raw_targets(
        config,
        policy,
        &mut host_selection_groups,
        #[cfg(target_os = "linux")]
        netns_map,
    )?;
    let bind_addrs = collect_compiled_bind_addrs(&accum);
    let RawTargetsAccum {
        inbounds,
        pre_slots,
        udp_raw,
        hy2_raw,
        tuic_raw,
        trojan_udp_raw,
        shadowsocks_udp_raw,
    } = accum;
    #[cfg(not(feature = "transport-hysteria2"))]
    let _ = hy2_raw;
    #[cfg(not(feature = "transport-tuic"))]
    let _ = tuic_raw;
    #[cfg(not(feature = "tun-tcp"))]
    let _ = udp_raw;
    Ok(CompiledRawInboundTargets {
        bind_addrs,
        inbounds,
        pre_slots,
        host_selection_groups,
        #[cfg(feature = "tun-tcp")]
        udp_inbounds: udp_raw,
        #[cfg(feature = "transport-hysteria2")]
        hy2_inbounds: hy2_raw,
        #[cfg(feature = "transport-tuic")]
        tuic_inbounds: tuic_raw,
        trojan_udp_inbounds: trojan_udp_raw,
        shadowsocks_udp_inbounds: shadowsocks_udp_raw,
    })
}

struct RawWorkerExitGuard(
    Arc<std::sync::atomic::AtomicBool>,
    crate::core_host::AcceptStopSignal,
);

impl Drop for RawWorkerExitGuard {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
        self.1.mark_stopped();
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
        let synthesized_client = if client.is_none() && config.is_native() {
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
            true,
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
        let synthesized_client = if client.is_none() && config.is_native() {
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
            false,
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
    ) -> Result<crate::sni_router::PreparedInboundSlot, CoreNativeRawSocksPrepareError> {
        let slot = match pre {
            PreSlot::Proxy { protocol, security } => {
                crate::sni_router::PreparedInboundSlot::Proxy { protocol, security }
            }
            PreSlot::Direct => {
                let plan = handler
                    .direct()
                    .ok_or(CoreNativeRawSocksPrepareError::Unsupported(
                        "validated direct inbound plan missing",
                    ))?
                    .clone();
                crate::sni_router::PreparedInboundSlot::Direct(Arc::new(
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
                crate::sni_router::PreparedInboundSlot::Redirect(Arc::new(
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
                crate::sni_router::PreparedInboundSlot::Tproxy(Arc::new(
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
            PreSlot::SniRouter => crate::sni_router::PreparedInboundSlot::SniRouter,
            PreSlot::Vless => crate::sni_router::PreparedInboundSlot::Vless(Arc::new(
                crate::vless_inbound_transports::PreparedVlessInbound::prepare(
                    handler,
                    policy,
                    config.quic(),
                    config.quic_limits(),
                    &bundle.ntp_clock,
                    &bundle.portal_registry,
                )
                .map_err(|error| match error {
                    crate::vmess_inbound_transports::InboundTransportError::Tls(cause) =>
                        CoreNativeRawSocksPrepareError::InboundTls(cause),
                    crate::vmess_inbound_transports::InboundTransportError::Unsupported(reason) =>
                        CoreNativeRawSocksPrepareError::Unsupported(reason),
                })?,
            )),
            #[cfg(feature = "transport-anytls")]
            PreSlot::AnyTls => crate::sni_router::PreparedInboundSlot::AnyTls(Arc::new(
                crate::anytls_inbound::PreparedAnyTlsInbound::prepare(handler, &bundle.ntp_clock)
                    .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            #[cfg(feature = "transport-hysteria2")]
            PreSlot::Hysteria2 => crate::sni_router::PreparedInboundSlot::Hysteria2(Arc::new(
                crate::hysteria2::PreparedHysteria2Inbound::prepare(
                    handler,
                    &bundle.ntp_clock,
                    config.quic(),
                    config.quic_limits(),
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            #[cfg(feature = "transport-hysteria2")]
            PreSlot::HysteriaRealm => {
                crate::sni_router::PreparedInboundSlot::HysteriaRealm(Arc::new(
                    crate::hysteria_realm::PreparedHysteriaRealmInbound::prepare(
                        handler,
                        &bundle.ntp_clock,
                    )
                    .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
                ))
            }
            #[cfg(feature = "transport-tuic")]
            PreSlot::Tuic => crate::sni_router::PreparedInboundSlot::Tuic(Arc::new(
                crate::tuic::PreparedTuicInbound::prepare(
                    handler,
                    &bundle.ntp_clock,
                    config.quic(),
                    config.quic_limits(),
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            PreSlot::Trojan => crate::sni_router::PreparedInboundSlot::Trojan(Arc::new(
                crate::trojan_inbound::PreparedTrojanInbound::prepare(
                    handler,
                    policy,
                    config.quic(),
                    config.quic_limits(),
                    &bundle.ntp_clock,
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            PreSlot::Vmess => crate::sni_router::PreparedInboundSlot::Vmess(Arc::new(
                crate::vmess_inbound::PreparedVmessInbound::prepare_with_policy(
                    handler,
                    policy,
                    config.quic(),
                    config.quic_limits(),
                    &bundle.ntp_clock,
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            PreSlot::Shadowsocks => crate::sni_router::PreparedInboundSlot::Shadowsocks(Arc::new(
                crate::shadowsocks_inbound::PreparedShadowsocksInbound::prepare(
                    handler,
                    policy,
                    config.quic(),
                    config.quic_limits(),
                    &bundle.ntp_clock,
                )
                .map_err(CoreNativeRawSocksPrepareError::Unsupported)?,
            )),
            PreSlot::VlessReverse => crate::sni_router::PreparedInboundSlot::VlessReverse,
        };
        Ok(slot)
    }

    fn build_prepared_dns_slots(
        config: &CoreConfigPlan,
        bundle: &RawDispatchBundle,
        policy: CoreHostPolicy,
    ) -> Result<Arc<[Arc<crate::dns_inbound::PreparedDnsSniTarget>]>, CoreNativeRawSocksPrepareError> {
        let dns_query_timeout = config
            .dns()
            .and_then(weneed_config_adapter::DnsPlan::native)
            .map_or(
                Duration::from_secs(4),
                weneed_config_adapter::NativeDnsPlan::timeout_limit,
            );
        let resolver_slot = bundle.resolution_backend.configured_slot();
        let authority = bundle.platform.network_authority().clone();
        Ok(config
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
                        config.is_native().then_some(config.connection_policy()),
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
            .collect::<Result<Vec<_>, CoreNativeRawSocksPrepareError>>()?
            .into())
    }

    pub(super) fn finish_with_bundle(
        config: Arc<CoreConfigPlan>,
        targets: CompiledRawInboundTargets,
        bundle: RawDispatchBundle,
        effective_client: Option<&CoreVlessClientConfig>,
        policy: CoreHostPolicy,
        cohosted_bundle: bool,
        #[cfg(target_os = "linux")] netns_map: crate::netns_runtime::NetnsMapLease<
            raw_outbound::LinuxNetnsMap,
        >,
    ) -> Result<Self, CoreNativeRawSocksPrepareError> {
        let CompiledRawInboundTargets {
            bind_addrs,
            inbounds,
            pre_slots,
            host_selection_groups,
            #[cfg(feature = "tun-tcp")]
            udp_inbounds,
            #[cfg(feature = "transport-hysteria2")]
            hy2_inbounds,
            #[cfg(feature = "transport-tuic")]
            tuic_inbounds,
            trojan_udp_inbounds,
            shadowsocks_udp_inbounds,
        } = targets;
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
        let slots: Arc<[crate::sni_router::PreparedInboundSlot]> = prepared_slots.into();
        let dns_slots = Self::build_prepared_dns_slots(&config, &bundle, policy)?;
        let reverse_pools = crate::vless_reverse::ActiveReversePools::default();
        reverse_pools.insert_portals(bundle.portal_registry.all_pools());
        let reverse_pool_digests =
            crate::vless_reverse::ActiveReversePools::collect_config_digests(&config);
        #[cfg(feature = "transport-xhttp")]
        let mixed_xhttp_tcp = needs_mixed_xhttp_tcp_budget(
            &config,
            cohosted_bundle,
        );
        Ok(Self {
            #[cfg(test)]
            test_fault: None,
            config,
            client_config: effective_client.cloned(),
            bind_addrs,
            inbounds,
            host_selection_groups,
            #[cfg(feature = "tun-tcp")]
            udp_inbounds,
            #[cfg(feature = "transport-hysteria2")]
            hy2_inbounds,
            #[cfg(feature = "transport-tuic")]
            tuic_inbounds,
            trojan_udp_inbounds,
            shadowsocks_udp_inbounds,
            slots,
            dns_slots,
            policy,
            #[cfg(feature = "transport-xhttp")]
            mixed_xhttp_tcp,
            bundle,
            cohosted_bundle,
            dns_hijack,
            reverse_handoff: crate::vless_reverse::ReverseReloadHandoffHandle {
                pools: reverse_pools,
            },
            reverse_pool_digests,
            live_reload: crate::live_reload::current_registry(),
            #[cfg(target_os = "linux")]
            netns_map,
        })
    }

    pub(crate) fn reverse_handoff_handle(
        &self,
    ) -> crate::vless_reverse::ReverseReloadHandoffHandle {
        self.reverse_handoff.clone()
    }

    pub(crate) fn reverse_pool_digests(&self) -> &[[u8; 32]] {
        &self.reverse_pool_digests
    }

    pub(crate) fn vless_reports(&self) -> Vec<crate::vless_reports::VlessReportSource> {
        self.slots.iter().enumerate().filter_map(|(index, slot)| {
            if let crate::sni_router::PreparedInboundSlot::Vless(inbound) = slot {
                Some(crate::vless_reports::VlessReportSource::new(index, inbound))
            } else {
                None
            }
        }).collect()
    }

    pub(crate) fn vless_inbounds_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, crate::VlessInboundRuntime> {
        let mut out = std::collections::BTreeMap::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            if let crate::sni_router::PreparedInboundSlot::Vless(vless) = slot
                && let Some(inbound) = self.config.inbounds().get(idx)
            {
                out.insert(inbound.tag().into(), (*vless.runtime).clone());
            }
        }
        out
    }

    pub(crate) fn anytls_inbounds_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, crate::AnyTlsInboundRuntime> {
        #[cfg(not(feature = "transport-anytls"))]
        {
            std::collections::BTreeMap::new()
        }
        #[cfg(feature = "transport-anytls")]
        {
            let mut out = std::collections::BTreeMap::new();
            for (idx, slot) in self.slots.iter().enumerate() {
                if let crate::sni_router::PreparedInboundSlot::AnyTls(anytls) = slot
                    && let Some(inbound) = self.config.inbounds().get(idx)
                {
                    out.insert(inbound.tag().into(), anytls.runtime.clone());
                }
            }
            out
        }
    }
    pub(crate) fn hysteria2_inbounds_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, crate::Hysteria2InboundRuntime> {
        #[cfg(not(feature = "transport-hysteria2"))]
        {
            std::collections::BTreeMap::new()
        }
        #[cfg(feature = "transport-hysteria2")]
        {
            let mut out = std::collections::BTreeMap::new();
            for (idx, slot) in self.slots.iter().enumerate() {
                if let crate::sni_router::PreparedInboundSlot::Hysteria2(hy2) = slot
                    && let Some(inbound) = self.config.inbounds().get(idx)
                {
                    out.insert(inbound.tag().into(), hy2.runtime.clone());
                }
            }
            out
        }
    }

    pub(crate) fn hysteria_realm_inbounds_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, crate::HysteriaRealmInboundRuntime> {
        #[cfg(not(feature = "transport-hysteria2"))]
        {
            std::collections::BTreeMap::new()
        }
        #[cfg(feature = "transport-hysteria2")]
        {
            let mut out = std::collections::BTreeMap::new();
            for (idx, slot) in self.slots.iter().enumerate() {
                if let crate::sni_router::PreparedInboundSlot::HysteriaRealm(realm) = slot
                    && let Some(inbound) = self.config.inbounds().get(idx)
                {
                    out.insert(inbound.tag().into(), realm.runtime.clone());
                }
            }
            out
        }
    }

    pub(crate) fn tuic_inbounds_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, crate::TuicInboundRuntime> {
        #[cfg(not(feature = "transport-tuic"))]
        {
            std::collections::BTreeMap::new()
        }
        #[cfg(feature = "transport-tuic")]
        {
            let mut out = std::collections::BTreeMap::new();
            for (idx, slot) in self.slots.iter().enumerate() {
                if let crate::sni_router::PreparedInboundSlot::Tuic(tuic) = slot
                    && let Some(inbound) = self.config.inbounds().get(idx)
                {
                    out.insert(inbound.tag().into(), tuic.runtime.clone());
                }
            }
            out
        }
    }

    pub(crate) fn trojan_inbounds_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, crate::TrojanInboundRuntime> {
        let mut out = std::collections::BTreeMap::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            if let crate::sni_router::PreparedInboundSlot::Trojan(trojan) = slot
                && let Some(inbound) = self.config.inbounds().get(idx)
            {
                out.insert(inbound.tag().into(), trojan.runtime.clone());
            }
        }
        out
    }

    pub(crate) fn vmess_inbounds_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, crate::VmessInboundRuntime> {
        let mut out = std::collections::BTreeMap::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            if let crate::sni_router::PreparedInboundSlot::Vmess(vmess) = slot
                && let Some(inbound) = self.config.inbounds().get(idx)
            {
                out.insert(inbound.tag().into(), vmess.runtime.clone());
            }
        }
        out
    }

    pub(crate) fn shadowsocks_inbounds_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, crate::ShadowsocksInboundRuntime> {
        let mut out = std::collections::BTreeMap::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            if let crate::sni_router::PreparedInboundSlot::Shadowsocks(ss) = slot
                && let Some(inbound) = self.config.inbounds().get(idx)
            {
                out.insert(inbound.tag().into(), ss.runtime.clone());
            }
        }
        out
    }

    pub(crate) fn wireguard_endpoints_snapshot(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, Arc<crate::wireguard::WireguardEndpointRuntime>> {
        self.bundle.wireguard_endpoints.clone()
    }

    pub(crate) fn outbound_groups(&self) -> Arc<crate::OutboundGroupRegistry> {
        Arc::clone(&self.bundle.groups)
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
        let mut inventory = crate::core_host::ReloadBindInventory::default();
        for entry in &self.inbounds {
            if !inventory.tcp_stoppable.contains(&entry.bind_addr) {
                inventory.tcp_stoppable.push(entry.bind_addr);
            }
        }
        #[cfg(feature = "tun-tcp")]
        for entry in &self.udp_inbounds {
            if !inventory.udp_shared_fd.contains(&entry.bind_addr) {
                inventory.udp_shared_fd.push(entry.bind_addr);
            }
        }
        #[cfg(feature = "transport-hysteria2")]
        for target in &self.hy2_inbounds {
            for sock in &target.sockets {
                if !inventory.udp_shared_fd.contains(&sock.bind_addr) {
                    inventory.udp_shared_fd.push(sock.bind_addr);
                }
            }
        }
        #[cfg(feature = "transport-tuic")]
        for target in &self.tuic_inbounds {
            for sock in &target.sockets {
                if !inventory.udp_shared_fd.contains(&sock.bind_addr) {
                    inventory.udp_shared_fd.push(sock.bind_addr);
                }
            }
        }
        for entry in &self.trojan_udp_inbounds {
            if !inventory.udp_shared_fd.contains(&entry.bind_addr) {
                inventory.udp_shared_fd.push(entry.bind_addr);
            }
        }
        for entry in &self.shadowsocks_udp_inbounds {
            if !inventory.udp_shared_fd.contains(&entry.bind_addr) {
                inventory.udp_shared_fd.push(entry.bind_addr);
            }
        }
        for group in &self.host_selection_groups {
            let wants_tcp = group
                .plan
                .networks
                .contains(&weneed_routing_core::Network::Tcp);
            let wants_udp = group
                .plan
                .networks
                .contains(&weneed_routing_core::Network::Udp);
            for range in &*group.plan.ports {
                let bounds = (range.from(), range.to());
                if wants_tcp && !inventory.tcp_stoppable_port_ranges.contains(&bounds) {
                    inventory.tcp_stoppable_port_ranges.push(bounds);
                }
                if wants_udp && !inventory.udp_shared_port_ranges.contains(&bounds) {
                    inventory.udp_shared_port_ranges.push(bounds);
                }
            }
        }
        inventory.extend_from_inbound_unix_config(&self.config);
        inventory.extend_from_wireguard_config(&self.config);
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
        &self.config
    }

    pub(crate) fn build_detour_services_for_target(
        &self,
        target_inbound_index: usize,
    ) -> Arc<crate::sni_router::SniRouterServices> {
        let server_escape_platform = crate::outbound_group::build_internal_escape_platform(
            &self.config,
            &self.bundle.platform,
        );
        let inbound_budgets: Arc<[Arc<crate::connection_budget::ConnectionBudget>]> =
            self.config.inbounds().iter()
                .map(|inbound| self.bundle.resource_budgets.new_inbound_listener_budget_for(Some(inbound.tag())))
                .collect::<Vec<_>>()
                .into();
        let xudp_global: Arc<dyn crate::outbound_mux_pool::XudpMigrationTableHandle> =
            Arc::new(crate::outbound_mux_pool::XudpMigrationTable::default());
        let root_services = Arc::new(crate::sni_router::SniRouterServices {
            config: Arc::clone(&self.config),
            platform: server_escape_platform,
            resolution_backend: self.bundle.resolution_backend.clone(),
            selector: Arc::clone(&self.bundle.selector),
            log_runtime: Arc::clone(&self.bundle.log_runtime),
            slots: Arc::clone(&self.slots),
            dns_slots: Arc::clone(&self.dns_slots),
            portal_registry: Arc::clone(&self.bundle.portal_registry),
            #[cfg(feature = "tun-tcp")]
            udp_dispatcher: self.bundle.udp.clone(),
            tcp_dispatcher: Arc::clone(&self.bundle.dispatcher),
            registry: Arc::clone(&self.bundle.registry),
            stats: Arc::clone(&self.bundle.stats) as crate::stats_runtime::DynStatsCollector,
            outbound_tags: Arc::clone(&self.bundle.outbound_tags),
            establishment_timeout: self.policy.listener().session().establishment_timeout(),
            max_streams_per_connection: self.config.max_streams_per_connection(),
            xudp_global,
            resource_budgets: Arc::clone(&self.bundle.resource_budgets),
            inbound_budgets,
        });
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

    pub(crate) fn start(
        mut self,
        parent: CancellationToken,
    ) -> Result<NativeRawCoreService, CoreNativeRawSocksStartError> {
        let observer = Arc::new(CoreNativeRawSocksObserver::new(
            self.policy,
            &self.bundle,
            #[cfg(test)]
            self.test_fault,
        ));
        self.resolve_physical_outbounds(&parent, &observer)?;
        let live_reload = self
            .live_reload
            .take()
            .or_else(crate::live_reload::current_registry);
        let caller_reverse_handoff = crate::vless_reverse::current_reverse_handoff();
        #[cfg(target_os = "linux")]
        self.netns_map
            .if_owner(raw_outbound::LinuxNetnsMap::capture_caller_handoff);
        let stop = CancellationToken::new();
        let owned_stop = stop.clone();
        let session_stop = CancellationToken::new();
        let owned_session_stop = session_stop.clone();
        let has_shutdown_drain = self
            .policy
            .shutdown_drain()
            .is_some_and(|d| !d.is_zero());
        let accept_stop = crate::core_host::AcceptStopSignal::new();
        let owned_accept_stop = accept_stop.clone();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let owned_finished = Arc::clone(&finished);
        let owned_observer = Arc::clone(&observer);
        let (ready, started) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("weneed-socks-raw-native".to_owned())
            .spawn(move || {
                let _exit_guard =
                    RawWorkerExitGuard(owned_finished, owned_accept_stop.clone());
                run_owner(RunOwnerArgs {
                    prepared: self,
                    live_reload: live_reload.as_ref(),
                    caller_reverse_handoff: caller_reverse_handoff.as_ref(),
                    parent: &parent,
                    stop: &owned_stop,
                    session_stop: &owned_session_stop,
                    accept_stop: &owned_accept_stop,
                    observer: &owned_observer,
                    ready: &ready,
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
                accept_stop,
                finished,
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
fn needs_mixed_xhttp_tcp_budget(
    config: &CoreConfigPlan,
    cohosted_bundle: bool,
) -> bool {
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
