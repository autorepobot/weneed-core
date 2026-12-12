// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Thin bridge connecting `weneed-api` management plane traits to `weneed-runtime`
//! orchestrators (`OutboundGroupRegistry`, `RouteModeController`, and `rule_set_fetcher` detours).

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use weneed_api::api_hooks::{
    ApiOutboundGroupController, ApiRouteModeController, ApiStreamDialFuture, ApiUiStreamDialer,
    OutboundGroupSelectError, OutboundGroupSnapshot, RouteModeSelectError, RouteModeSnapshot,
};
use weneed_api::api_runtime::ApiUiNetworkContext;
use weneed_config_adapter::CoreConfigPlan;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DnsResolverId;

use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::outbound_group::{OutboundGroupRegistry, build_internal_escape_platform};
use crate::platform_network::PlatformNetwork;
use crate::route_mode::RouteModeController;
use crate::rule_set_fetcher::{PreparedDetour, dial_url_stream};
use crate::rule_set_manager::prepare_detours_map;
use crate::CoreVlessClientConfig;

impl ApiOutboundGroupController for OutboundGroupRegistry {
    fn snapshots(&self) -> Vec<OutboundGroupSnapshot> {
        OutboundGroupRegistry::snapshots(self)
    }

    fn select_member(
        &self,
        group_tag: &str,
        member_tag: &str,
    ) -> Result<bool, OutboundGroupSelectError> {
        OutboundGroupRegistry::select_member(self, group_tag, member_tag)
    }
}

impl ApiRouteModeController for RouteModeController {
    fn snapshot(&self) -> RouteModeSnapshot {
        RouteModeController::snapshot(self)
    }

    fn select(&self, mode: &str) -> Result<(String, bool), RouteModeSelectError> {
        RouteModeController::select(self, mode)
    }
}

struct RuntimeDetourUiStreamDialer {
    detour: Option<Arc<PreparedDetour>>,
}

impl ApiUiStreamDialer for RuntimeDetourUiStreamDialer {
    fn dial_url_stream<'a>(
        &'a self,
        raw_url: &'a str,
        domain_resolver: Option<DnsResolverId>,
        dns: Option<&'a ConfiguredDnsResolver>,
        platform: &'a PlatformNetwork,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> ApiStreamDialFuture<'a> {
        Box::pin(async move {
            #[cfg(feature = "experimental-vless-raw-async")]
            let stream = {
                use crate::dial_detour::PlatformNetworkDetourExt as _;
                Box::pin(crate::wireguard::with_wireguard_detour_hub(
                    platform.detour_hub(),
                    dial_url_stream(
                        raw_url,
                        domain_resolver,
                        self.detour.as_deref(),
                        dns,
                        platform,
                        deadline,
                        cancel,
                    ),
                ))
                .await?
            };
            #[cfg(not(feature = "experimental-vless-raw-async"))]
            let stream = dial_url_stream(
                raw_url,
                domain_resolver,
                self.detour.as_deref(),
                dns,
                platform,
                deadline,
                cancel,
            )
            .await?;
            Ok(Box::new(stream) as weneed_api::api_hooks::BoxedApiStream)
        })
    }
}

pub(crate) fn build_api_ui_network(
    config: &CoreConfigPlan,
    platform: &PlatformNetwork,
    client: Option<&CoreVlessClientConfig>,
    dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    outbound_groups: Option<&Arc<OutboundGroupRegistry>>,
) -> Result<Option<ApiUiNetworkContext>, String> {
    let api = config.api();
    let Some(ui) = api.ui.as_ref() else {
        return Ok(None);
    };
    if !api.enabled || ui.download_url.is_none() {
        return Ok(None);
    }
    let group_slot = Arc::new(OnceLock::new());
    if let Some(groups) = outbound_groups {
        let _ = group_slot.set(Arc::clone(groups));
    }
    let detour = if let Some(idx) = ui.detour_index {
        let map = prepare_detours_map(
            config,
            [idx],
            platform,
            client,
            dns_slot.as_ref(),
            &group_slot,
        )
        .map_err(|err| format!("failed preparing general.api.ui detour: {err}"))?;
        map.get(&idx).cloned()
    } else {
        None
    };
    let dialer: Arc<dyn ApiUiStreamDialer> = Arc::new(RuntimeDetourUiStreamDialer { detour });
    Ok(Some(ApiUiNetworkContext {
        platform: build_internal_escape_platform(config, platform),
        dialer: Some(dialer),
        dns_slot,
        user_agent: config.user_agent().into(),
        trust: config.trust().clone(),
    }))
}
