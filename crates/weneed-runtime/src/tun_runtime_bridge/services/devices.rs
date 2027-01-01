// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The packet owner receives dispatchers, devices and listeners together.
//! A public handle receives only observers and explicit control handles.
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use weneed_tun_platform::tun_core::{
    CoreStop, PreparedDeviceInput, SpawnedTunStacks, TunCoreState, TunDeviceDispatchOverride,
    TunOwnerDispatchBundle, spawn_tun_stacks,
};
use weneed_tun_tcp::{TunInterfaceAddresses, TunTcpHandle, TunTcpObserver};

use super::RuntimeTunOwnerServices;
use crate::core_host_raw_native::PreparedNativeRawCore;
use crate::tun_runtime_bridge::TunCore;
use crate::{ConfiguredDnsResolver, NetworkMonitor, PlatformNetwork};

impl RuntimeTunOwnerServices {
    pub(in crate::tun_runtime_bridge) async fn spawn_packets(
        &mut self,
        devices: Vec<PreparedDeviceInput>,
        stop: &CoreStop,
        geometry: Option<(TunInterfaceAddresses, u16)>,
        resolver: Option<&ConfiguredDnsResolver>,
        routed_dns: bool,
    ) -> io::Result<SpawnedTunStacks> {
        spawn_tun_stacks(
            devices,
            &stop.authority,
            geometry,
            self.bundle.resource_budgets.max_memory_bytes(),
            resolver,
            routed_dns,
            &self.bundle.active_tun_subnets,
        )
        .await
    }

    pub(in crate::tun_runtime_bridge) fn stage_core(
        &self,
        packets: &SpawnedTunStacks,
        stop: CoreStop,
        monitor: Option<&NetworkMonitor>,
        platform: PlatformNetwork,
        bridge: Arc<crate::api_runtime::ApiControlBridge>,
    ) -> io::Result<TunCore> {
        let primary_stack_observer = packets
            .stacks
            .first()
            .ok_or_else(|| io::Error::other("TUN startup produced no TCP stacks"))?
            .observer();
        let bundle = &self.bundle;
        #[cfg(any(
            feature = "transport-anytls",
            feature = "transport-grpc",
            feature = "transport-mkcp"
        ))]
        let transports = &self.transports;
        let monitor_observer = monitor.map(NetworkMonitor::observer);
        let configured_dns_observer = self
            .configured_owner
            .as_ref()
            .map(crate::config_driven_dns::ConfiguredNetworkOwner::observer);
        if let Some(obs) = configured_dns_observer.clone() {
            bridge.set_dns_observer(obs);
        }
        let api_addrs = self
            .api_server
            .as_ref()
            .map_or_else(|| Box::new([]) as Box<[_]>, |srv| srv.addrs().into());
        let primary_dns = packets.active_devices.first().and_then(|d| d.dns.clone());
        let extra_stack_observers: Vec<TunTcpObserver> = packets
            .stacks
            .iter()
            .skip(1)
            .map(TunTcpHandle::observer)
            .collect();
        let route_mode = Arc::clone(&bundle.route_mode);
        let authority = stop.authority.clone();
        Ok(TunCore {
            stop,
            state: Arc::new(Mutex::new(TunCoreState::default())),
            udp_state: Arc::new(Mutex::new(crate::tun_udp::UdpState::default())),
            dns: primary_dns,
            stack: primary_stack_observer,
            extra_stacks: extra_stack_observers,
            authority,
            platform,
            monitor_observer,
            configured_dns_observer,
            native_counters: Arc::clone(&bundle.io_counters),
            registry: Arc::downgrade(&bundle.registry),
            dispatcher_counters: Arc::clone(&bundle.counters),
            stats: Arc::clone(&bundle.stats),
            route_mode,
            log_runtime: Arc::clone(&bundle.log_runtime),
            api_addrs,
            listener_addrs: Box::new([]),
            api_bridge: bridge,
            #[cfg(feature = "transport-anytls")]
            anytls_observers: transports.anytls_observers(),
            #[cfg(feature = "transport-grpc")]
            grpc_monitor: transports.grpc_monitor(),
            #[cfg(feature = "transport-mkcp")]
            mkcp_monitor: transports.mkcp_monitor(),
            owner: None,
        })
    }

    pub(in crate::tun_runtime_bridge) fn wireguard_services(
        &self,
        stop: &CoreStop,
        routed_dns: bool,
        dns_timeout: Duration,
    ) -> Option<crate::wireguard::WireguardStartServices> {
        let bundle = &self.bundle;
        if bundle.wireguard_endpoints.is_empty() {
            None
        } else {
            let dns_hijack = routed_dns
                .then(|| {
                    bundle.resolution_backend.configured_slot().map(|slot| {
                        crate::tun_dns::SocketDnsHijack::new(
                            slot,
                            stop.authority.clone(),
                            dns_timeout,
                        )
                    })
                })
                .flatten();
            Some(crate::wireguard::WireguardStartServices {
                tcp_dispatcher: Arc::clone(&bundle.dispatcher),
                udp_dispatcher: bundle.udp.clone(),
                dns_hijack,
                icmp_router: Arc::clone(&bundle.icmp_router),
                outbound_tags: Arc::clone(&bundle.outbound_tags),
            })
        }
    }

    pub(in crate::tun_runtime_bridge) fn dispatchers(
        &self,
        cohosted: Option<&PreparedNativeRawCore>,
        targets: Vec<Option<usize>>,
    ) -> TunOwnerDispatchBundle {
        let bundle = &self.bundle;
        let per_device_detours: Box<[Option<TunDeviceDispatchOverride>]> = targets
            .into_iter()
            .map(|target_idx| {
                let target_idx = target_idx?;
                let cohosted = cohosted?;
                let det = cohosted.build_detour_services_for_target(target_idx);
                Some(TunDeviceDispatchOverride {
                    dispatcher: Arc::clone(&det.tcp_dispatcher),
                    udp: det.udp_dispatcher.clone(),
                })
            })
            .collect();
        let (default_dispatcher, default_udp) = if let [Some(ov)] = &*per_device_detours {
            (Arc::clone(&ov.dispatcher), ov.udp.clone())
        } else {
            (Arc::clone(&bundle.dispatcher), bundle.udp.clone())
        };
        TunOwnerDispatchBundle {
            udp: default_udp,
            streams: bundle.streams.clone(),
            dispatcher: default_dispatcher,
            per_device: per_device_detours,
            registry: Arc::clone(&bundle.registry),
            resource_budgets: Arc::clone(&bundle.resource_budgets),
        }
    }
}
