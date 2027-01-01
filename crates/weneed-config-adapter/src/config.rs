// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

use crate::{
    ConfigError, ConfigWarning, DnsPlan, InboundHandlerPlan, NativeDnsInboundPlan,
    NativeRuleRuntimePlan, NativeStatsPlan, NativeTunPlan, OutboundHandlerPlan, RoutingPlan,
};

/// Side-effect-free configuration plan for Weneed Core.
#[derive(Debug)]
pub struct CoreConfigPlan {
    inbounds: Vec<InboundHandlerPlan>,
    outbounds: Vec<OutboundHandlerPlan>,
    routing: Option<RoutingPlan>,
    dns: Option<DnsPlan>,
    warnings: Vec<ConfigWarning>,
    tuns: Box<[NativeTunPlan]>,
    dns_inbounds: Vec<NativeDnsInboundPlan>,
    rule_sets: Option<NativeRuleRuntimePlan>,
    stats: NativeStatsPlan,
    trust: crate::native::NativeTrustPlan,
    lifecycle: crate::native::NativeLifecyclePlan,
    user_agent: String,
    state: Option<crate::NativeStatePlan>,
    ntp: crate::native::NativeNtpPlan,
    connection_policy: crate::native::NativeConnectionPolicyPlan,
    log: crate::native::NativeLogPlan,
    route_modes: Option<Arc<weneed_routing_core::RouteModeState>>,
    api: crate::native::NativeApiPlan,
    quic: crate::native::NativeQuicGeneralPlan,
    network_namespaces: Box<[crate::native::NativeNetworkNamespacePlan]>,
    system_proxy: Option<crate::native::NativeSystemProxyPlan>,
    certificate_providers: Box<[crate::native::NativeCertificateProviderPlan]>,
    endpoints: Box<[crate::native::NativeEndpointPlan]>,
    limits: GeneralLimits,
    default_outbound_escape: crate::OutboundDialOptions,
}

/// Global QUIC connection buffer budget and RFC 9000 flow-control caps (`general.limits.quic`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GeneralQuicLimits {
    pub max_memory_bytes: u64,
    pub receive_window_bytes: u64,
    pub send_window_bytes: u64,
    pub stream_receive_window_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GeneralLimits {
    pub max_streams: u32,
    pub max_streams_per_connection: u32,
    pub max_outbound_connections: u32,
    pub max_connections: u32,
    pub max_inbound_connections: u32,
    pub max_connections_per_ip: u32,
    pub max_udp_sessions: u32,
    /// In-flight routed echo tasks shared by the entire Core instance.
    pub max_icmp_echo_tasks: crate::IcmpEchoLimit,
    pub max_udp_destinations_per_session: u32,
    /// Independent management receipt bounds. A zero value always selects the bounded default.
    pub management_operations: ManagementOperationLimits,
    /// Retired generations that may drain alongside the active instance (0 selects the default).
    pub max_draining_generations: u8,
    /// Host-wide management event history. Zero selects the default.
    pub max_management_events: u16,
    pub max_memory_bytes: u64,
    pub quic: GeneralQuicLimits,
}

/// Per-host capacity for management writes. Receipt expiry and concurrent
/// device work are controlled separately from these retention budgets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ManagementOperationLimits {
    /// Total unexpired identities, including pending operations and reservations.
    pub registrations: u32,
    /// Count of completed operations retaining their full details.
    pub details: u32,
    /// Bytes retained to replay successful operations, excluding index metadata.
    pub replay_bytes: u32,
}

impl ManagementOperationLimits {
    pub const DEFAULTS: Self = Self {
        registrations: 8_192,
        details: 1_024,
        replay_bytes: 8 * 1024 * 1024,
    };

    pub const MAX_REGISTRATIONS: u32 = 65_536;
    pub const MAX_DETAILS: u32 = 16_384;
    pub const MAX_REPLAY_BYTES: u32 = 64 * 1024 * 1024;

    /// Clamp programmatic inputs as well. Native JSON rejects excessive values.
    #[must_use]
    pub const fn effective(self) -> Self {
        const fn bound(raw: u32, default: u32, max: u32) -> u32 {
            match raw {
                0 => default,
                n if n > max => max,
                n => n,
            }
        }
        Self {
            registrations: bound(self.registrations, Self::DEFAULTS.registrations, Self::MAX_REGISTRATIONS),
            details: bound(self.details, Self::DEFAULTS.details, Self::MAX_DETAILS),
            replay_bytes: bound(self.replay_bytes, Self::DEFAULTS.replay_bytes, Self::MAX_REPLAY_BYTES),
        }
    }
}

impl GeneralLimits {
    pub const DEFAULT_MANAGEMENT_EVENTS: usize = 512;
    pub const MAX_MANAGEMENT_EVENTS: u16 = 32_768;

    /// Independent of log retention, operation receipts and connection budgets.
    #[must_use]
    pub fn management_event_limit(self) -> usize {
        match self.max_management_events {
            0 => Self::DEFAULT_MANAGEMENT_EVENTS,
            limit => usize::from(limit.min(Self::MAX_MANAGEMENT_EVENTS)),
        }
    }

    /// Each host has its own limit. The active generation is never charged against this limit.
    #[must_use]
    pub fn draining_generation_limit(self) -> usize {
        match self.max_draining_generations {
            0 => 2,
            limit => usize::from(limit),
        }
    }
}

impl CoreConfigPlan {
    pub(crate) fn native(
        inbounds: Vec<InboundHandlerPlan>,
        outbounds: Vec<OutboundHandlerPlan>,
        routing: Option<RoutingPlan>,
        dns: DnsPlan,
        warnings: Vec<ConfigWarning>,
        tun: Option<NativeTunPlan>,
        limits: GeneralLimits,
    ) -> Self {
        Self {
            inbounds,
            outbounds,
            routing,
            dns: Some(dns),
            warnings,
            tuns: tun.into_iter().collect::<Vec<_>>().into_boxed_slice(),
            dns_inbounds: Vec::new(),
            rule_sets: None,
            stats: NativeStatsPlan::default(),
            trust: crate::native::NativeTrustPlan::default(),
            lifecycle: crate::native::NativeLifecyclePlan::default(),
            user_agent: crate::native::default_user_agent(),
            state: None,
            ntp: crate::native::NativeNtpPlan::default(),
            connection_policy: crate::native::NativeConnectionPolicyPlan::default(),
            log: crate::native::NativeLogPlan::default(),
            route_modes: None,
            api: crate::native::NativeApiPlan::default(),
            quic: crate::native::NativeQuicGeneralPlan::default(),
            network_namespaces: Box::new([]),
            system_proxy: None,
            certificate_providers: Box::new([]),
            endpoints: Box::new([]),
            limits,
            default_outbound_escape: crate::OutboundDialOptions::default(),
        }
    }

    pub(crate) fn with_default_outbound_escape(
        mut self,
        escape: crate::OutboundDialOptions,
    ) -> Self {
        self.default_outbound_escape = escape;
        self
    }

    /// Category-1 anti-loop escape defaults (`general.defaults.outbound`) for internal direct dials.
    #[must_use]
    pub const fn default_outbound_escape(&self) -> &crate::OutboundDialOptions {
        &self.default_outbound_escape
    }

    pub(crate) fn with_endpoints(
        mut self,
        endpoints: Vec<crate::native::NativeEndpointPlan>,
    ) -> Self {
        self.endpoints = endpoints.into_boxed_slice();
        self
    }

    /// Validated top-level `endpoints` runtime plans.
    #[must_use]
    pub fn endpoints(&self) -> &[crate::native::NativeEndpointPlan] {
        &self.endpoints
    }

    /// Validated `endpoints[type = "wireguard"]` plans.
    pub fn wireguard_endpoints(&self) -> impl Iterator<Item = &Arc<crate::native::NativeWireguardEndpointPlan>> {
        self.endpoints.iter().map(|ep| match ep {
            crate::native::NativeEndpointPlan::Wireguard(plan) => plan,
        })
    }

    pub(crate) fn with_ntp(mut self, ntp: crate::native::NativeNtpPlan) -> Self {
        self.ntp = ntp;
        self
    }

    pub(crate) fn with_connection_policy(
        mut self,
        connection_policy: crate::native::NativeConnectionPolicyPlan,
    ) -> Self {
        self.connection_policy = connection_policy;
        self
    }

    pub(crate) fn with_log(mut self, log: crate::native::NativeLogPlan) -> Self {
        self.log = log;
        self
    }

    pub(crate) fn with_route_modes(
        mut self,
        route_modes: Option<Arc<weneed_routing_core::RouteModeState>>,
    ) -> Self {
        self.route_modes = route_modes;
        self
    }

    pub(crate) fn with_api(mut self, api: crate::native::NativeApiPlan) -> Self {
        self.api = api;
        self
    }

    pub(crate) fn with_quic(mut self, quic: crate::native::NativeQuicGeneralPlan) -> Self {
        self.quic = quic;
        self
    }

    pub(crate) fn with_system_proxy(
        mut self,
        system_proxy: Option<crate::native::NativeSystemProxyPlan>,
    ) -> Self {
        self.system_proxy = system_proxy;
        self
    }

    pub(crate) fn with_certificate_providers(
        mut self,
        providers: Box<[crate::native::NativeCertificateProviderPlan]>,
    ) -> Self {
        self.certificate_providers = providers;
        self
    }

    /// Validated `certificates` provider plans (static, localCa, cloudflareOriginCa, acme).
    #[must_use]
    pub fn certificate_providers(&self) -> &[crate::native::NativeCertificateProviderPlan] {
        &self.certificate_providers
    }

    /// Validated `general.quic` UDP GSO/ECN settings.
    #[must_use]
    pub const fn quic(&self) -> crate::native::NativeQuicGeneralPlan {
        self.quic
    }

    /// Validated `general.limits.quic` global QUIC buffer and window caps.
    #[must_use]
    pub const fn quic_limits(&self) -> GeneralQuicLimits {
        self.limits.quic
    }

    /// Validated `general.systemProxy` plan when enabled.
    #[must_use]
    pub const fn system_proxy(&self) -> Option<&crate::native::NativeSystemProxyPlan> {
        self.system_proxy.as_ref()
    }

    /// Validated `general.api` management plane plan.
    #[must_use]
    pub const fn api(&self) -> &crate::native::NativeApiPlan {
        &self.api
    }

    /// Validated `general.ntp` `SNTPv4` clock synchronization plan.
    #[must_use]
    pub const fn ntp(&self) -> &crate::native::NativeNtpPlan {
        &self.ntp
    }

    /// Validated `general.connectionPolicy` timeouts, limits, and named profiles.
    #[must_use]
    pub const fn connection_policy(&self) -> &crate::native::NativeConnectionPolicyPlan {
        &self.connection_policy
    }

    /// Validated `general.log` channels, masking policies, and outputs.
    #[must_use]
    pub const fn log(&self) -> &crate::native::NativeLogPlan {
        &self.log
    }

    /// Runtime `route.modes` selector state, when configured.
    #[must_use]
    pub const fn route_modes(&self) -> Option<&Arc<weneed_routing_core::RouteModeState>> {
        self.route_modes.as_ref()
    }

    pub(crate) fn with_lifecycle(
        mut self,
        lifecycle: crate::native::NativeLifecyclePlan,
    ) -> Self {
        self.lifecycle = lifecycle;
        self
    }

    pub(crate) fn with_user_agent(mut self, user_agent: String) -> Self {
        self.user_agent = user_agent;
        self
    }

    pub(crate) fn with_state(mut self, state: Option<crate::NativeStatePlan>) -> Self {
        self.state = state;
        self
    }

    /// Validated `general.lifecycle` startup and drain timeouts.
    #[must_use]
    pub const fn lifecycle(&self) -> crate::native::NativeLifecyclePlan {
        self.lifecycle
    }

    /// Validated default `User-Agent` header for Core internal HTTP requests.
    #[must_use]
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Validated `general.state` configuration, if persistence is enabled.
    #[must_use]
    pub const fn state(&self) -> Option<&crate::NativeStatePlan> {
        self.state.as_ref()
    }

    pub(crate) fn with_trust(mut self, trust: crate::native::NativeTrustPlan) -> Self {
        self.trust = trust;
        self
    }

    /// Validated `general.trust` default root CA store configuration.
    #[must_use]
    pub const fn trust(&self) -> &crate::native::NativeTrustPlan {
        &self.trust
    }

    pub(crate) fn with_dns_inbounds(mut self, listeners: Vec<NativeDnsInboundPlan>) -> Self {
        self.dns_inbounds = listeners;
        self
    }

    pub(crate) fn with_rule_sets(mut self, rule_sets: Option<NativeRuleRuntimePlan>) -> Self {
        self.rule_sets = rule_sets;
        self
    }

    pub(crate) fn with_stats(mut self, stats: NativeStatsPlan) -> Self {
        self.stats = stats;
        self
    }

    /// Validated `general.stats` metrics/accounting configuration plan.
    #[must_use]
    pub const fn stats(&self) -> &NativeStatsPlan {
        &self.stats
    }

    /// Plain DNS listener plans that submit questions directly to the DNS engine.
    #[must_use]
    pub fn dns_inbounds(&self) -> &[NativeDnsInboundPlan] {
        &self.dns_inbounds
    }

    /// Side-effect-free runtime plans for `local.autoReload` and `remote` rule sets.
    #[must_use]
    pub const fn rule_sets(&self) -> Option<&NativeRuleRuntimePlan> {
        self.rule_sets.as_ref()
    }

    #[must_use]
    pub fn inbounds(&self) -> &[InboundHandlerPlan] {
        &self.inbounds
    }

    #[must_use]
    pub fn outbounds(&self) -> &[OutboundHandlerPlan] {
        &self.outbounds
    }

    #[must_use]
    pub const fn routing(&self) -> Option<&RoutingPlan> {
        self.routing.as_ref()
    }

    #[must_use]
    pub const fn dns(&self) -> Option<&DnsPlan> {
        self.dns.as_ref()
    }

    #[must_use]
    pub fn warnings(&self) -> &[ConfigWarning] {
        &self.warnings
    }

    pub(crate) fn with_tuns(mut self, tuns: Vec<NativeTunPlan>) -> Self {
        self.tuns = tuns.into_boxed_slice();
        self
    }

    pub(crate) fn with_network_namespaces(
        mut self,
        network_namespaces: Vec<crate::native::NativeNetworkNamespacePlan>,
    ) -> Self {
        self.network_namespaces = network_namespaces.into_boxed_slice();
        self
    }

    #[must_use]
    pub fn network_namespaces(&self) -> &[crate::native::NativeNetworkNamespacePlan] {
        &self.network_namespaces
    }

    #[must_use]
    pub const fn tun(&self) -> Option<&NativeTunPlan> {
        self.tuns.first()
    }

    #[must_use]
    pub const fn tuns(&self) -> &[NativeTunPlan] {
        &self.tuns
    }

    #[must_use]
    pub const fn max_streams_per_connection(&self) -> u32 {
        self.limits.max_streams_per_connection
    }

    /// The instance-wide concurrent application stream limit. Zero is unlimited.
    #[must_use]
    pub const fn max_streams(&self) -> u32 {
        self.limits.max_streams
    }

    #[must_use]
    pub const fn max_outbound_connections(&self) -> u32 {
        self.limits.max_outbound_connections
    }

    #[must_use]
    pub const fn limits(&self) -> GeneralLimits {
        self.limits
    }

    #[must_use]
    pub const fn max_connections(&self) -> u32 {
        self.limits.max_connections
    }

    #[must_use]
    pub const fn max_inbound_connections(&self) -> u32 {
        self.limits.max_inbound_connections
    }

    #[must_use]
    pub const fn max_connections_per_ip(&self) -> u32 {
        self.limits.max_connections_per_ip
    }

    #[must_use]
    pub const fn max_udp_sessions(&self) -> u32 {
        self.limits.max_udp_sessions
    }

    #[must_use]
    pub const fn max_udp_destinations_per_session(&self) -> u32 {
        self.limits.max_udp_destinations_per_session
    }

    #[must_use]
    pub const fn max_memory_bytes(&self) -> u64 {
        self.limits.max_memory_bytes
    }
}

/// Loads Weneed native JSON configuration used by the CLI.
///
/// # Errors
///
/// Returns a path-aware diagnostic for malformed, unknown, or unsupported
/// configuration.
pub fn load_core_config_json(input: &str) -> Result<CoreConfigPlan, ConfigError> {
    load_core_config(input, None)
}

/// Loads a native CLI document with file-backed rule sets relative to its directory.
///
/// # Errors
///
/// Returns path-aware diagnostics for unreadable rule sets or invalid
/// configuration.
pub fn load_core_config_json_at(
    input: &str,
    directory: &Path,
) -> Result<CoreConfigPlan, ConfigError> {
    load_core_config(input, Some(directory))
}

fn load_core_config(input: &str, directory: Option<&Path>) -> Result<CoreConfigPlan, ConfigError> {
    let (root, duplicate) = crate::native::strict_json::parse(input)?;
    crate::native::compile(root, duplicate, directory)
}

/// Returns `true` when `source` JSON declares at least one `general.networkNamespaces`
/// entry with `"type": "unshare"` so CLI hosts can bootstrap `CLONE_NEWUSER` before spawning threads.
#[must_use]
pub fn config_declares_unshare_netns(source: &str) -> bool {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(source) else {
        return false;
    };
    let Some(Value::Object(general)) = root.get("general") else {
        return false;
    };
    let Some(Value::Array(entries)) = general.get("networkNamespaces") else {
        return false;
    };
    entries.iter().any(|entry| {
        entry
            .as_object()
            .and_then(|obj| obj.get("type"))
            .and_then(Value::as_str)
            == Some("unshare")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConfigErrorKind, parse_native_config_json};

    #[test]
    fn load_core_config_rejects_unsupported_root_fields_and_incomplete_documents_uniformly() {
        for (source, expected_path, expected_field) in [
            (
                r#"{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":1080}],"outbounds":[{"protocol":"direct","tag":"direct"}]}"#,
                "$.inbounds",
                "inbounds",
            ),
            (
                r#"{"outbounds":[{"protocol":"direct","tag":"direct"}]}"#,
                "$.outbounds",
                "outbounds",
            ),
            (r#"{"routing":{"rules":[]}}"#, "$.routing", "routing"),
            (r#"{"transport":{}}"#, "$.transport", "transport"),
            (r#"{"Inbound":[]}"#, "$.Inbound", "Inbound"),
            (r#"{"unknownRoot":true}"#, "$.unknownRoot", "unknownRoot"),
        ] {
            let err = load_core_config_json(source).unwrap_err();
            assert_eq!(err.path(), expected_path, "source={source}");
            assert!(
                matches!(err.kind(), ConfigErrorKind::UnsupportedField { field } if field == expected_field),
                "unexpected error kind for {source}: {err:?}"
            );
            assert_eq!(
                load_core_config_json_at(source, Path::new(".")).unwrap_err(),
                err
            );
            assert_eq!(parse_native_config_json(source).unwrap_err(), err);
        }

        for source in ["{}", r#"{"dns":{"servers":["1.1.1.1"]}}"#] {
            let err = load_core_config_json(source).unwrap_err();
            assert_eq!(
                load_core_config_json_at(source, Path::new(".")).unwrap_err(),
                err
            );
            assert_eq!(parse_native_config_json(source).unwrap_err(), err);
        }

        let native = r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let plan = load_core_config_json(native).expect("native JSON must still load");
        assert!(plan.dns().is_some_and(|dns| !dns.is_explicit_config()));
        assert_eq!(plan.inbounds().len(), 1);
    }

    #[test]
    fn load_core_config_and_unshare_detection_accept_leading_utf8_bom() {
        let bom_native = "\u{feff}{\
            \"general\": {\"schema\": {\"major\": 1, \"minor\": 0}},\
            \"inbound\": [{\"tag\": \"socks-in\", \"protocol\": \"socks\", \"listen\": {\"address\": \"127.0.0.1\", \"port\": 1080}, \"settings\": {\"versions\": [\"5\"], \"udpRelay\": false}}],\
            \"outbound\": [{\"tag\": \"direct\", \"protocol\": \"direct\"}],\
            \"route\": {\"final\": \"direct\"}\
        }";
        let plan = load_core_config_json(bom_native).expect("leading UTF-8 BOM should be accepted");
        assert!(plan.dns().is_some_and(|dns| !dns.is_explicit_config()));
        assert_eq!(plan.inbounds().len(), 1);

        let bom_unshare = "\u{feff}{\"general\":{\"networkNamespaces\":[{\"type\":\"unshare\"}]}}";
        assert!(config_declares_unshare_netns(bom_unshare));
    }
}
