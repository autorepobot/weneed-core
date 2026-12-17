// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Thin runtime bridge connecting `weneed-tls-certs` and `weneed-protocols::tls_bridge`
//! primitives to `weneed-runtime`-specific certificate HTTP detour/DNS dialing.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use weneed_config_adapter::CoreConfigPlan;
use weneed_platform_net::PlatformNetwork;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DnsResolverId;
use weneed_tls_certs::cert_manager::PreparedCertificateManager;
use weneed_tls_certs::simple_tls::{CertAsyncStream, CertUrlTransport};

use crate::CoreVlessClientConfig;
use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::reality_async::RustlsAsyncStream;
use crate::rule_set_fetcher::{PreparedDetour, dial_url_stream};
use crate::rule_set_manager::prepare_detours_map;

// Re-export async server TLS acceptor test helpers from `weneed-protocols::tls_bridge`.
#[cfg(test)]
pub(crate) use weneed_protocols::tls_bridge::{AcceptServerTlsOutcome, accept_server_tls_async};

// =========================================================================
// Certificate Manager Runtime Transport & Network Binding Bridge
// =========================================================================

pub(crate) struct RuntimeCertUrlTransport {
    platform: PlatformNetwork,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    detours: HashMap<usize, Arc<PreparedDetour>>,
}

impl RuntimeCertUrlTransport {
    pub(crate) fn new(
        platform: PlatformNetwork,
        dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
        detours: HashMap<usize, Arc<PreparedDetour>>,
    ) -> Self {
        Self {
            platform,
            dns_slot,
            detours,
        }
    }
}

impl CertUrlTransport for RuntimeCertUrlTransport {
    fn shutdown(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            match self.detours.values().find_map(|detour| detour.transport_owners()) {
                Some(owners) => owners.shutdown(deadline).await,
                None => true,
            }
        })
    }

    fn dial_url<'a>(
        &'a self,
        url: &'a str,
        domain_resolver: Option<DnsResolverId>,
        detour_index: Option<usize>,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn CertAsyncStream>, String>> + Send + 'a>> {
        Box::pin(async move {
            let dns = self.dns_slot.as_ref().and_then(|s| s.get().cloned());
            let detour = detour_index.and_then(|idx| self.detours.get(&idx).map(Arc::as_ref));
            let stream = {
                use crate::dial_detour::PlatformNetworkDetourExt as _;
                Box::pin(crate::wireguard::with_wireguard_detour_hub(
                    self.platform.detour_hub(),
                    dial_url_stream(
                        url,
                        domain_resolver,
                        detour,
                        dns.as_ref(),
                        &self.platform,
                        deadline,
                        cancel,
                    ),
                ))
                .await?
            };
            Ok(Box::new(stream) as Box<dyn CertAsyncStream>)
        })
    }

    fn wrap_client_tls<'a>(
        &'a self,
        stream: Box<dyn CertAsyncStream>,
        tls_cfg: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn CertAsyncStream>, String>> + Send + 'a>> {
        Box::pin(async move {
            let client_conn = ClientConnection::new(Arc::clone(&tls_cfg), server_name)
                .map_err(|err| format!("failed to create TLS client connection: {err}"))?;
            let mut tls_stream =
                RustlsAsyncStream::new(stream, client_conn).with_client_config_ktls(&tls_cfg);
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err("cancelled during cert HTTP TLS handshake".to_owned());
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    return Err("cert HTTP TLS handshake timed out".to_owned());
                }
                res = tls_stream.complete_client_handshake() => {
                    res.map_err(|err| format!("cert HTTP TLS handshake failed: {err}"))?;
                }
            }
            Ok(Box::new(tls_stream) as Box<dyn CertAsyncStream>)
        })
    }
}

pub(crate) trait PreparedCertificateManagerRuntimeExt {
    fn bind_network(
        &mut self,
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    ) -> Result<(), String>;
}

impl PreparedCertificateManagerRuntimeExt for PreparedCertificateManager {
    fn bind_network(
        &mut self,
        config: &CoreConfigPlan,
        platform: &PlatformNetwork,
        client: Option<&CoreVlessClientConfig>,
        dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    ) -> Result<(), String> {
        let mut detour_groups = weneed_routing_core::DetourGroups::default();
        let detours = prepare_detours_map(
            config,
            self.detour_indices(),
            platform,
            client,
            dns_slot.as_ref(),
            &mut detour_groups,
        )
        .map_err(|err| format!("failed preparing certificate provider detour: {err}"))?;
        let escape_platform =
            crate::outbound_group::build_internal_escape_platform(config, platform);
        let transport = Arc::new(RuntimeCertUrlTransport::new(
            escape_platform.clone(),
            dns_slot,
            detours,
        ));
        self.bind_transport(escape_platform, transport, detour_groups);
        Ok(())
    }
}
