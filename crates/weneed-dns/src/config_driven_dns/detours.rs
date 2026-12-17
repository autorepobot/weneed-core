// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TCP detours used by DNS, `DoT` and HTTP-based resolvers. Datagram
//! resolvers have separate transport backends and need no TCP client.

use super::{
    ConfigDrivenDnsCapabilityError, ConfiguredDnsResolver, PreparedDnsPlan, PreparedDnsTransport,
};
use crate::hooks::{DnsDetourClient, DnsDetourPreparer};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use weneed_config_adapter::{CoreConfigPlan, OutboundHandlerPlan};
use weneed_platform_net::PlatformNetwork;
use weneed_routing_core::{DetourGroups, DetourSelector};

type Clients = HashMap<usize, Arc<dyn DnsDetourClient>>;

#[derive(Clone, Default)]
pub(super) struct PreparedDetours {
    clients: Option<Arc<Clients>>,
    groups: DetourGroups,
}

impl PreparedDetours {
    pub(super) fn client(&self, index: usize) -> Option<Arc<dyn DnsDetourClient>> {
        self.clients.as_ref()?.get(&index).cloned()
    }

    pub(super) async fn shutdown(&self, deadline: std::time::Instant) -> bool {
        let mut clean = true;
        if let Some(clients) = &self.clients {
            for client in clients.values() {
                clean &= client.shutdown(deadline).await;
            }
        }
        clean
    }
}

impl PreparedDnsPlan {
    fn tcp_detours(&self) -> impl Iterator<Item = usize> + '_ {
        self.servers
            .iter()
            .filter(|server| {
                matches!(
                    server.transport,
                    PreparedDnsTransport::TcpLocal | PreparedDnsTransport::DohLocal
                )
            })
            .filter_map(|server| server.detour_index)
    }

    pub(super) fn detours_ready(&self) -> bool {
        self.detours.groups.is_ready()
            && self.tcp_detours().all(|index| {
                self.detours
                    .clients
                    .as_ref()
                    .is_some_and(|clients| clients.contains_key(&index))
            })
    }

    fn prepare_detours(
        &self,
        build: impl FnOnce(
            &dyn DnsDetourPreparer,
            Vec<usize>,
            &mut DetourGroups,
        ) -> Result<Clients, String>,
    ) -> Result<PreparedDetours, ConfigDrivenDnsCapabilityError> {
        let mut indices: Vec<_> = self.tcp_detours().collect();
        if indices.is_empty() {
            return Ok(PreparedDetours::default());
        }
        indices.sort_unstable();
        indices.dedup();
        let preparer = crate::hooks::dns_detour_preparer()
            .ok_or(ConfigDrivenDnsCapabilityError::DetourUnavailable)?;
        let mut groups = DetourGroups::default();
        let clients = build(preparer.as_ref(), indices, &mut groups)
            .map_err(|_| ConfigDrivenDnsCapabilityError::DetourUnavailable)?;
        if self
            .tcp_detours()
            .any(|index| !clients.contains_key(&index))
        {
            return Err(ConfigDrivenDnsCapabilityError::DetourUnavailable);
        }
        Ok(PreparedDetours {
            clients: Some(Arc::new(clients)),
            groups,
        })
    }

    pub(super) fn detours_from_outbounds(
        &self,
        outbounds: &[OutboundHandlerPlan],
    ) -> Result<PreparedDetours, ConfigDrivenDnsCapabilityError> {
        self.prepare_detours(|preparer, indices, _| {
            preparer.prepare_dns_detours(outbounds, indices, &PlatformNetwork::default())
        })
    }

    pub(super) fn detours_for_config(
        &self,
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        dns_slot: Option<&Arc<OnceLock<ConfiguredDnsResolver>>>,
        selector: Option<Arc<dyn DetourSelector>>,
    ) -> Result<PreparedDetours, ConfigDrivenDnsCapabilityError> {
        let detours = self.prepare_detours(|preparer, indices, groups| {
            preparer.prepare_dns_detours_full(config, indices, platform, dns_slot, groups)
        })?;
        if let Some(selector) = selector {
            detours
                .groups
                .bind(Some(selector))
                .map_err(ConfigDrivenDnsCapabilityError::DetourGroup)?;
        }
        Ok(detours)
    }

    /// Finish preparation once the host has built its outbound registry.
    ///
    /// # Errors
    /// Fails when a required selector is missing or belongs to another instance.
    pub fn bind_detour_groups(
        &self,
        selector: Option<Arc<dyn DetourSelector>>,
    ) -> Result<(), ConfigDrivenDnsCapabilityError> {
        self.detours
            .groups
            .bind(selector)
            .map_err(ConfigDrivenDnsCapabilityError::DetourGroup)
    }
}
