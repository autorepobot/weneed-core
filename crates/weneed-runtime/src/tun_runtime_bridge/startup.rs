// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Validate first, adopt every live resource in one rollback owner, then
//! transfer the full device set to the single long-lived packet task.
//! DNS state and API listener handoffs remain on the caller's startup path.
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::oneshot;
use weneed_tun_platform::tun_core::{
    CoreStop, PreparedDeviceInput, SpawnedTunStacks, TunOwnerDispatchBundle, run_owner,
    validate_prepared_tun_devices,
};
use weneed_tun_platform::tun_hooks::TunRuntimeOwnerServices;

#[cfg(test)]
use super::StartupFault;
use super::activation::PendingActivation;
use super::services::{HostServices, NetworkSetup, RuntimeTunOwnerServices};
use super::{PreparedTunCore, TunCore};
use crate::native_socks_transport::NativeFuture;
use crate::{CoreHostPolicy, NetworkMonitor};

impl PreparedTunCore {
    pub(super) fn start_devices(
        self,
        stop: CoreStop,
        mut devices: Vec<PreparedDeviceInput>,
    ) -> NativeFuture<'static, io::Result<TunCore>> {
        let publication = PendingActivation::new(stop.clone(), self.startup);
        // Reverse handoff is thread-scoped. Capture it before either task boundary.
        let reverse_handoff = weneed_protocols::reverse::current_reverse_handoff();
        Box::pin(async move {
            validate_prepared_tun_devices(
                &mut devices,
                self.runtime_tun_geometry,
                &self.bundle.policy_enforcer,
                self.dns_plan.is_some(),
            )?;
            let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
            publication.check_running()?;
            let mut services =
                RuntimeTunOwnerServices::prepare(self.bundle, publication.startup.clone())?;
            #[cfg(test)]
            {
                services.startup_fault = self.startup_fault;
            }
            let mut monitor = None;
            let mut observer = None;
            let targets = devices
                .iter()
                .map(|dev| {
                    dev.tun
                        .as_ref()
                        .and_then(|t| t.detour())
                        .map(|det| det.inbound_index)
                })
                .collect();

            let prepared = async {
                monitor = services.publish_runtime(&runtime, &stop, self.source, &mut observer)?;
                #[cfg(test)]
                if monitor.is_some() {
                    publication.startup.checkpoint(StartupFault::Monitor).await;
                    services.checkpoint(StartupFault::Monitor)?;
                }
                let network = NetworkSetup {
                    plan: self.dns_plan,
                    ingress: self.dns_ingress,
                    resolver: self.dns_slot,
                    platform: self.dns_escape_platform,
                    selections: self.state_plan,
                };
                let resolver = services
                    .start_network(network, &stop, &self.live_reload)
                    .await?;
                let host = HostServices {
                    rules: self.rule_sets,
                    clock: self.ntp_sync,
                    certificates: self.cert_manager,
                    api: self.api_server,
                    handoff: self.api_handoff,
                };
                services
                    .start_services(host, &stop, self.live_reload)
                    .await?;
                #[cfg(test)]
                services.checkpoint(StartupFault::BeforePackets)?;
                publication.check_running()?;
                services.bind_peers()?;
                let packets = services
                    .spawn_packets(
                        devices,
                        &stop,
                        self.runtime_tun_geometry,
                        resolver.as_ref(),
                        self.routed_dns,
                    )
                    .await?;
                let handle = services.stage_core(
                    &packets,
                    stop.clone(),
                    monitor.as_ref(),
                    self.platform,
                    self.api_bridge,
                )?;
                Ok((packets, handle))
            }
            .await;

            let (packets, core) = match prepared {
                Ok(ready) => ready,
                Err(error) => {
                    let started_at = publication.startup.rollback_start();
                    stop.request();
                    let rollback = super::rollback::EarlyRollback {
                        started_at,
                        log: services.startup_log(),
                        monitor,
                        observer,
                        policy: self.policy,
                        authority: stop.authority.clone(),
                    };
                    return Err(rollback.finish(services, error).await);
                }
            };
            let dispatch = services.dispatchers(self.cohosted_inbounds.as_ref(), targets);
            let listeners = Listeners {
                wireguard: services.wireguard_services(
                    &stop,
                    self.routed_dns,
                    self.dns_query_timeout,
                ),
                cohosted: self.cohosted_inbounds,
                reverse_handoff,
                local_time: self.local_time,
            };
            let owner = PacketOwner {
                services,
                monitor,
                packets,
                dispatch,
                listeners,
                policy: self.policy,
            };
            owner.launch(core, publication).await
        })
    }
}

struct Listeners {
    wireguard: Option<crate::wireguard::WireguardStartServices>,
    cohosted: Option<crate::core_host_raw_native::PreparedNativeRawCore>,
    reverse_handoff: Option<weneed_protocols::reverse::ActiveReversePools>,
    local_time: Option<crate::local_timezone::PreparedLocalTime>,
}

impl Listeners {
    async fn start(
        self,
        services: &mut RuntimeTunOwnerServices,
        stop: &CoreStop,
    ) -> io::Result<Box<[SocketAddr]>> {
        if stop.cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "TUN startup cancelled",
            ));
        }
        #[cfg(test)]
        services.checkpoint(StartupFault::PacketOwner)?;
        let addresses = services
            .activate(
                stop.cancellation.clone(),
                self.wireguard,
                self.cohosted,
                self.reverse_handoff,
                self.local_time,
            )
            .await?;
        #[cfg(test)]
        {
            services.checkpoint(StartupFault::BeforePublication)?;
            if services.startup_fault == Some(StartupFault::StopAuthority) {
                stop.authority.stop();
            }
        }
        Ok(addresses)
    }
}

struct PacketOwner {
    services: Box<RuntimeTunOwnerServices>,
    monitor: Option<NetworkMonitor>,
    packets: SpawnedTunStacks,
    dispatch: TunOwnerDispatchBundle,
    listeners: Listeners,
    policy: CoreHostPolicy,
}

impl PacketOwner {
    async fn launch(
        self,
        mut core: TunCore,
        publication: PendingActivation,
    ) -> io::Result<TunCore> {
        let stop = core.stop.clone();
        let state = Arc::clone(&core.state);
        let udp = Arc::clone(&core.udp_state);
        let (ready, started) = oneshot::channel();
        let startup = publication.startup.clone();
        let timeout = self.policy.shutdown_timeout();
        core.owner = Some(tokio::spawn(async move {
            let mut services = self.services;
            let activation =
                self.listeners
                    .start(&mut services, &stop)
                    .await
                    .and_then(|addresses| {
                        startup.register_sessions(
                            services.session_sources(&state, &udp),
                            weneed_tun_platform::tun_core::PacketSessionAdmission::new(
                                &state, &udp,
                            ),
                        )?;
                        Ok(addresses)
                    });
            if activation.is_ok() {
                services.activate_dns_ingress();
            } else {
                startup.rollback_start();
                stop.request();
            }
            if ready.send(activation).is_err() {
                stop.request();
            }
            // Both late failures and a dropped caller still pass through the
            // same packet drain, worker joins, and transport teardown.
            let report = Box::pin(run_owner(
                self.dispatch,
                stop.authority.clone(),
                self.policy,
                self.monitor,
                self.packets.stacks,
                self.packets.tcp_receivers,
                stop,
                Arc::clone(&state),
                self.packets.udp_channels,
                self.packets.icmp_channels,
                Arc::clone(&udp),
                self.packets.active_devices,
                services,
            ))
            .await;
            if let Some(sessions) = startup.sessions() {
                sessions.finish_packets(&report);
            }
            report
        }));
        publication.finish(core, started, timeout).await
    }
}
