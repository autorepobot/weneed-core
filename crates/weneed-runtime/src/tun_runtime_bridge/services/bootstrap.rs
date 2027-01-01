// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Adopt each startup result before performing another fallible operation.
//! Store and HTTP listener handoff are scoped to the caller. Neither may be
//! moved to the generic blocking pool along with independent worker starts.
use std::io;
use std::sync::{Arc, OnceLock};

use weneed_tun_platform::tun_core::CoreStop;

use super::RuntimeTunOwnerServices;
#[cfg(test)]
use super::StartupFault;
use crate::host_workers::Worker;
use crate::live_reload::LiveReloadRegistry;
use crate::{ConfiguredDnsResolver, NetworkChangeSource, NetworkMonitor, PlatformNetwork};

pub(in crate::tun_runtime_bridge) struct NetworkSetup {
    pub plan: Option<crate::PreparedDnsPlan>,
    pub ingress: Option<crate::dns_inbound::PreparedDnsIngress>,
    pub resolver: Arc<OnceLock<ConfiguredDnsResolver>>,
    pub platform: PlatformNetwork,
    pub selections: Option<weneed_config_adapter::NativeStatePlan>,
}

pub(in crate::tun_runtime_bridge) struct HostServices {
    pub rules: Option<crate::rule_set_manager::PreparedRuleSets>,
    pub clock: Option<crate::ntp_sync::PreparedNtpSync>,
    pub certificates: crate::cert_manager::PreparedCertificateManager,
    pub api: Option<crate::api_runtime::PreparedApiServer>,
    pub handoff: Arc<OnceLock<crate::api_runtime::ApiHandoffHandle>>,
}

impl RuntimeTunOwnerServices {
    pub(in crate::tun_runtime_bridge) fn publish_runtime(
        &self,
        runtime: &tokio::runtime::Handle,
        stop: &CoreStop,
        source: Option<Arc<dyn NetworkChangeSource>>,
        observer: &mut Option<crate::NetworkMonitorObserver>,
    ) -> io::Result<Option<NetworkMonitor>> {
        self.transports.publish_runtime(runtime)?;
        self.bundle.log_runtime.activate()?;
        source
            .map(|source| {
                NetworkMonitor::start_into_observed(source, stop.authority.clone(), observer)
                    .map_err(io::Error::other)
            })
            .transpose()
    }

    pub(in crate::tun_runtime_bridge) async fn start_network(
        &mut self,
        setup: NetworkSetup,
        stop: &CoreStop,
        reload: &Arc<LiveReloadRegistry>,
    ) -> io::Result<Option<ConfiguredDnsResolver>> {
        let network = setup
            .plan
            .as_ref()
            .map(|plan| {
                let _live_scope = crate::live_reload::enter_prepare_scope(reload);
                crate::config_driven_dns::ConfiguredNetworkStartup::prepare(plan, setup.platform)
            })
            .transpose()
            .map_err(io::Error::other)?;
        self.state_store = crate::core_host::restore_selections(
            network.as_ref(),
            setup.selections.as_ref(),
            self.bundle.groups.as_deref(),
            Some(&self.bundle.route_mode),
        )
        .map_err(io::Error::other)?;
        let Some(network) = network else {
            return Ok(None);
        };
        let parts = network.start().map_err(io::Error::other)?;
        parts
            .owner
            .set_log_runtime(Arc::clone(&self.bundle.log_runtime));
        self.configured_owner = Some(parts.owner);
        #[cfg(test)]
        self.checkpoint(StartupFault::Dns)?;
        setup
            .resolver
            .set(parts.resolver.clone())
            .map_err(|_| io::Error::other("TUN DNS resolver slot already installed"))?;
        reload.set_ech_dns_backend(Arc::new(parts.resolver.clone()));
        if let Some(ingress) = setup.ingress {
            let resolver = parts.resolver.clone();
            let authority = stop.authority.clone();
            let cancel = stop.cancellation.clone();
            let owner =
                tokio::task::spawn_blocking(move || ingress.start(&resolver, &authority, cancel))
                    .await
                    .map_err(io::Error::other)??;
            self.dns_ingress = Some(owner);
            #[cfg(test)]
            self.checkpoint(StartupFault::Ingress)?;
        }
        Ok(Some(parts.resolver))
    }

    pub(in crate::tun_runtime_bridge) async fn start_services(
        &mut self,
        prepared: HostServices,
        stop: &CoreStop,
        reload: Arc<LiveReloadRegistry>,
    ) -> io::Result<()> {
        if let Some(prepared_rs) = prepared.rules {
            let rs_cancel = stop.cancellation.clone();
            let rs_state_store = self.state_store.clone();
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
            self.workers.adopt(Worker::Rules(mgr));
            #[cfg(test)]
            self.checkpoint(StartupFault::Rules)?;
        }
        if let Some(ntp) = prepared.clock {
            let ntp_stop = stop.cancellation.clone();
            let manager = tokio::task::spawn_blocking(move || {
                crate::ntp_sync::NtpSyncManager::start(ntp, ntp_stop)
            })
            .await
            .map_err(io::Error::other)??;
            self.workers.adopt(Worker::Clock(manager));
            #[cfg(test)]
            self.checkpoint(StartupFault::Clock)?;
        }
        let resource_reload =
            crate::live_reload::ResourceReloadManager::start(reload, stop.cancellation.clone())
                .map_err(io::Error::other)?;
        self.workers.adopt(Worker::Resources(resource_reload));
        #[cfg(test)]
        self.checkpoint(StartupFault::Resources)?;
        let cert_manager = prepared
            .certificates
            .start_staged(
                Some(Arc::clone(&self.bundle.log_runtime)),
                stop.cancellation.clone(),
            )
            .map_err(io::Error::other)?;
        self.workers.adopt(Worker::Certificates(cert_manager));
        #[cfg(test)]
        self.checkpoint(StartupFault::Certificates)?;
        self.api_server = prepared
            .api
            .map(|srv| srv.start(stop.cancellation.clone()))
            .transpose()
            .map_err(io::Error::other)?;
        if let Some(server) = &self.api_server {
            prepared
                .handoff
                .set(server.handoff_handle())
                .map_err(|_| io::Error::other("management handle already installed"))?;
            #[cfg(test)]
            self.checkpoint(StartupFault::Management)?;
        }
        Ok(())
    }

    pub(in crate::tun_runtime_bridge) fn bind_peers(&self) -> io::Result<()> {
        for endpoint in self.transports.endpoints() {
            endpoint.bind_listeners()?;
        }
        Ok(())
    }
}
