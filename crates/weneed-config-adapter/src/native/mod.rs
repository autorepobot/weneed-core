// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::Network;

use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigErrorKind, ConfigWarning, CoreConfigPlan, DnsPlan, InboundHandlerPlan,
    InboundProtocolPlan, OutboundHandlerPlan,
};

mod access_control;
mod dial;
mod general;
mod icmp_echo;
mod inbound_link;
mod inbounds;
mod listen;
mod outbounds;
mod platform_validation;
mod proxy_inbound;
mod anytls;
pub mod api;
mod bootstrap_graph;
pub mod cert_wire_json;
mod certificates;
mod connection_policy;
mod direct_inbound;
mod dns;
mod dns_inbound;
mod dns_client_auth;
mod dns_query_type;
mod dns_predefined;
mod dns_svcb;
mod egress;
mod encryption;
mod group;
mod hysteria2;
mod hysteria_realm;
mod lifecycle;
mod log;
mod nowhere;
mod nowhere_egress;
mod ntp;
mod proxy_outbound;
mod quic;
mod route;
mod rules;
mod security;
mod server_plan;
mod shadowsocks;
mod sni_router;
mod state;
mod stats;
pub(crate) mod strict_json;
mod system_proxy;
#[cfg(test)]
mod security_and_flow_config_tests;
#[cfg(test)]
mod udp_nat_config_tests;
#[cfg(test)]
mod tls_alpn_fingerprint_config_tests;
#[cfg(test)]
mod server_ech_ktls_config_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod cross_layer_validation_tests;
mod transparent_inbound;
pub(crate) mod transport;
mod trojan;
mod trust;
mod tuic;
mod tun;
mod version;
mod vless;
mod vless_reverse;
mod vmess;
pub mod wireguard;
mod xhttp;
mod xhttp_download;
mod xhttp_headers;
mod xhttp_placement;
pub use xhttp_download::NativeXhttpDownloadPlan;
pub use icmp_echo::IcmpEchoLimit;

pub use access_control::{InboundAccessControl, SourceList};
pub(crate) use connection_policy::sha256_bytes;
pub use api::{
    ApiInboundAuthModeRequest, ApiNullableUpdate, ApiReloadRequest, ApiSecret,
    ApiUserCreateRequest, ApiUserDeleteRequest, ApiUserKickRequest, ApiUserPatchRequest,
    NativeApiCorsPlan, NativeApiListenEndpoint, NativeApiListenPlan, NativeApiPlan,
    NativeApiProtocol, NativeApiUiPlan, parse_api_group_select_request,
    parse_api_inbound_auth_mode_request, parse_api_mode_request, parse_api_reload_request,
    parse_api_user_create_request, parse_api_user_delete_request, parse_api_user_kick_request,
    parse_api_user_patch_request, parse_api_ws_ticket_request, parse_clash_configs_patch_request,
    parse_clash_proxy_select_request,
};
pub use vless::{
    VlessLiveUserInput, VlessLiveUserValidated, validate_vless_live_user,
    validate_vless_live_user_name_and_flow,
};
pub use vmess::{
    DEFAULT_VMESS_MAX_REPLAYS, NativeVmessInboundPlan, NativeVmessInboundUser,
    NativeVmessOutboundPlan, VmessAuthLengthPlan, VmessInboundCipherPolicy, VmessLiveUserInput,
    VmessLiveUserValidated, VmessOutboundCipher, validate_vmess_live_user,
    validate_vmess_live_user_name,
};
pub use connection_policy::{
    MergedSessionPolicy, NativeAccountControl, NativeConnectionPolicyPlan, NativeIpLimitAction,
    NativeIpLimitPlan, NativePolicyProfile, NativePolicyValues, NativeRateLimitPlan,
    parse_rfc3339_unix_ms, vless_account_id, vmess_account_id,
};
pub use log::{
    NativeAccessLogPlan, NativeDnsQueryLogPlan, NativeDomainMask, NativeIpMask, NativeLogFormat,
    NativeLogLevel, NativeLogOutputPlan, NativeLogOutputTarget, NativeLogPlan,
    NativeLogRotationPlan, NativeRuntimeLogPlan,
};
pub use ntp::NativeNtpPlan;
pub use quic::{
    CHROME_PARROT_CONN_RECEIVE_WINDOW, CHROME_PARROT_STREAM_RECEIVE_WINDOW,
    DEFAULT_HY2_CONN_RECEIVE_WINDOW, DEFAULT_HY2_STREAM_RECEIVE_WINDOW,
    DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
    DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
    DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW,
    DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW, DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW,
    DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW, DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW,
    DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW,
    DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW,
    DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
    DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
    DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW, DEFAULT_XHTTP_H3_CONN_RECEIVE_WINDOW,
    DEFAULT_XHTTP_H3_STREAM_RECEIVE_WINDOW, EffectiveQuicWindows, NativeBbrProfile,
    NativeQuicCongestion, NativeQuicHoppingPlan, NativeQuicHoppingTargetIp, NativeQuicWindowPlan,
    NativeXhttpQuicPlan,
};
pub use dns::{
    DnsClientSubnet, LiveHostsTable, NativeBindSourceMode, NativeDhcpDnsPlan,
    NativeDnsCacheExpiry, NativeDnsGroupPlan,
    NativeDnsGroupStrategy, NativeDnsHttpMethod, NativeDnsHttpPlan, NativeDnsHttpsPlan,
    NativeDnsIpStrategy, NativeDnsPlan, NativeDnsQueryPolicy, NativeDnsResolverKind,
    NativeDnsResolverPath, NativeDnsSelection, NativeDnsServer, NativeFakeIpPlan,
    NativeHostEntry, NativeLocalDnsDialPlan, NativeMdnsPlan, NativeResolvedDnsPlan,
    DnsRule as NativeDnsRule, DnsRuleAction as NativeDnsRuleAction,
    QueryOptions as NativeDnsQueryOptions, is_ddr_query,
};
pub use trust::{NativeTrustPlan, NativeTrustStore};
pub use group::{
    NativeGroupUi, NativeHealthCheckMethod, NativeHealthCheckPlan, NativeLoadBalanceHashKey,
    NativeLoadBalanceStrategy, NativeOutboundGroupKind, NativeOutboundGroupPlan,
    NativeOutboundGroupVariant, NativePublicSuffixScope, NativeStatusRange,
    outbound_supports_icmp, outbound_supports_tcp, outbound_supports_udp,
};
pub use lifecycle::NativeLifecyclePlan;
pub(crate) use lifecycle::default_user_agent;
pub use dns_inbound::{NativeDnsInboundPlan, NativeDnsInboundTransport, NativeDohInboundPlan};
pub use dns_predefined::{NativeDnsPredefined, NativeDnsRecord};
pub use dns_svcb::DnsSvcbRecord;
pub use rules::TunRouteRuleSetSource;
pub use rules::remote::{
    NativeLocalReloadPlan, NativeRemoteDeclarationPlan, NativeRemoteGroupPlan,
    NativeRemoteTlsPlan, NativeRuleRuntimePlan, NativeRuleSetFormatPlan, ParsedRuleSetPayload,
    RedactedHeaders, RemoteOrigin,
};
pub use state::NativeStatePlan;
pub use stats::{NativeStatsPlan, NativeStatsScopePlan, NativeUserStatsPlan};
pub use tun::{
    NativeTunAutoRedirectPlan, NativeTunDarwinPlan, NativeTunDnsMode, NativeTunDnsPlan,
    NativeTunFilterPlan, NativeTunFilterRange, NativeTunFreeBsdEscapeMode, NativeTunFreeBsdPlan,
    NativeTunIcmpPlan, NativeTunLinuxRules, NativeTunPlan, NativeTunRoutePlan, NativeTunStack,
    NativeTunUdpNatPlan, NativeTunUdpNatPolicy, NativeWfpBlockLeakRule, TunHostPlatform,
    UdpAssociationMode, WfpBlockLeakProtocol,
};
pub use anytls::{
    ANYTLS_DEFAULT_PADDING_SCHEME, AnyTlsFallbackDest, AnyTlsFallbackPlan, AnyTlsLiveUserInput,
    AnyTlsLiveUserValidated, AnyTlsUdpEncoding, NativeAnyTlsInboundPlan,
    NativeAnyTlsInboundUser, NativeAnyTlsOutboundPlan, NativeAnyTlsSessionPoolPlan,
    anytls_account_id, anytls_password_sha256, match_fallback, validate_anytls_live_password,
    validate_anytls_live_user,
};
pub use hysteria2::{
    Hysteria2LiveUserInput, Hysteria2LiveUserValidated, Hysteria2Masquerade,
    Hysteria2MasqueradeProxyPlan, Hysteria2MasqueradeProxyTarget, Hysteria2Obfs,
    Hysteria2QuicPlan, Hysteria2RealmIpMode,
    Hysteria2RealmPortMappingPlan, Hysteria2RealmStunServer, Hysteria2ServerEndpoint,
    NativeHysteria2InboundPlan, NativeHysteria2InboundUser, NativeHysteria2OutboundPlan,
    NativeHysteria2RealmPlan, hysteria2_account_id, mbps_to_bps, validate_hysteria2_live_password,
    validate_hysteria2_live_user,
};
pub use tuic::{
    NativeTuicInboundPlan, NativeTuicInboundUser, NativeTuicOutboundPlan, TuicInboundQuicPlan,
    TuicLiveUserInput, TuicLiveUserValidated, TuicOutboundQuicPlan, TuicServerEndpoint,
    TuicUdpEncoding, format_canonical_tuic_uuid, tuic_account_id, validate_tuic_live_name,
    validate_tuic_live_user,
};
pub use nowhere::{
    DEFAULT_NOWHERE_QUIC_KEEP_ALIVE_SECS, DEFAULT_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS,
    DEFAULT_NOWHERE_QUIC_MAX_INCOMING_STREAMS, DEFAULT_NOWHERE_UDP_QUEUE_BYTES,
    MAX_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS, MAX_NOWHERE_UDP_QUEUE_BYTES,
    MIN_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS, MIN_NOWHERE_QUIC_MAX_INCOMING_STREAMS,
    MIN_NOWHERE_UDP_QUEUE_BYTES, NOWHERE_ALPN, NativeNowhereInboundPlan,
    NativeNowhereOutboundPlan, NowhereCarrier, NowhereInboundMorphPlan, NowhereInboundQuicPlan,
    NowhereMorphCipher, NowhereMorphGrade, NowhereMorphPrelude, NowhereOutboundMorphPlan,
    NowhereOutboundQuicPlan, NowhereServerEndpoint, nowhere_account_id,
    nowhere_derived_handshake_timeout,
};
pub use hysteria_realm::{
    HysteriaRealmLiveUserInput, HysteriaRealmLiveUserValidated, NativeHysteriaRealmInboundPlan,
    NativeHysteriaRealmInboundUser, hysteria_realm_account_id, validate_hysteria_realm_live_token,
    validate_hysteria_realm_live_user, validate_realm_id,
};
pub use direct_inbound::{DirectInboundPlan, DirectTarget};
pub use proxy_outbound::{
    HttpBasicCredentials, HttpOutboundPlan, HttpProxyVersion, SocksOutboundPlan,
    SocksOutboundVersion, SocksUdpEncoding,
};
pub use sni_router::{
    SniPattern, SniRouterDest, SniRouterDestTarget, SniRouterInboundPlan, SniRouterRule,
    SniRouterTarget,
};
pub use cert_wire_json::{
    AcmeAccountWire, AcmeAuthorizationWire, AcmeChallengeWire, AcmeDirectoryMetaWire,
    AcmeDirectoryWire, AcmeDnsUpdateResponseWire, AcmeIdentifierWire, AcmeOrderWire,
    AcmeProblemWire, AcmeRenewalInfoWire, AcmeSuggestedWindowWire,
    AlidnsDescribeDomainRecordsWire, AlidnsRecordMutationWire, AlidnsRecordWire,
    CloudflareApiErrorWire, CloudflareDnsRecordCreateResponseWire, CloudflareDnsRecordWire,
    CloudflareGenericResponseWire, CloudflareOriginCaResponseWire, CloudflareOriginCaResultWire,
    CloudflareZoneWire, CloudflareZonesResponseWire, PersistedAcmeAccountWire,
    PersistedCertMetadataWire, ZeroSslEabWire, parse_acme_account_json,
    parse_acme_authorization_json, parse_acme_directory_json, parse_acme_dns_update_json,
    parse_acme_order_json, parse_acme_problem_json, parse_acme_renewal_info_json,
    parse_alidns_describe_domain_records_json, parse_alidns_record_mutation_json,
    parse_cloudflare_dns_record_create_json, parse_cloudflare_generic_json,
    parse_cloudflare_origin_ca_json, parse_cloudflare_zones_json,
    parse_persisted_acme_account_json, parse_persisted_cert_metadata_json, parse_zerossl_eab_json,
    serialize_persisted_acme_account_json, serialize_persisted_cert_metadata_json,
};
pub use certificates::{
    AcmeCaPlan, AcmeChallengePlan, AcmeDns01Plan, AcmeDns01ProviderPlan, AcmeEabPlan,
    AcmeIdentifierPlan, CertKeyType, CloudflareAuthPlan, DomainPatternPlan, NativeAcmePlan,
    NativeCertificateProviderKind, NativeCertificateProviderPlan, NativeCloudflareOriginCaPlan,
    NativeLocalCaPlan, RedactedSecret, ip_to_acme_arpa,
};
pub use system_proxy::{
    NativeNetworkNamespaceKind, NativeNetworkNamespacePlan, NativeQuicGeneralPlan,
    NativeSystemProxyPlan, NativeSystemProxyProtocol, NativeSystemProxyTargetKind,
    parse_network_namespaces_for_os, resolve_linux_netns_path,
};
pub use transparent_inbound::{RedirectInboundPlan, TproxyInboundPlan};
pub use trojan::{
    NativeTrojanInboundPlan, NativeTrojanInboundUser, NativeTrojanOutboundPlan,
    TrojanLiveUserInput, TrojanLiveUserValidated, TrojanShadowsocksCipher,
    TrojanShadowsocksPlan, trojan_account_id, trojan_password_sha224_hex,
    trojan_vision_sync_marker, validate_trojan_live_flow, validate_trojan_live_password,
    validate_trojan_live_user,
};
pub use shadowsocks::{
    NativeShadowsocksInboundMode, NativeShadowsocksInboundPlan, NativeShadowsocksInboundUser,
    NativeShadowsocksOutboundPlan, NativeShadowsocksRelayDestination, ShadowsocksLiveUserInput,
    ShadowsocksLiveUserValidated, ShadowsocksMethod, ShadowsocksReplayLimits,
    ShadowsocksUdpEncoding, validate_shadowsocks_live_password,
    validate_shadowsocks_live_user,
};
pub use wireguard::{
    NativeEndpointPlan, NativeWireguardDialPlan, NativeWireguardEndpointPlan,
    WireguardAmneziaHeadersPlan, WireguardAmneziaJunkPlan, WireguardAmneziaPaddingsPlan,
    WireguardAmneziaPlan, WireguardAmneziaTimingsPlan, WireguardCpsToken,
    WireguardInclusiveRange, WireguardListenPlan, WireguardPeerEndpointPlan, WireguardPeerPlan,
    WireguardSecret32, WireguardSettingsPlan, WireguardSignaturePacketPlan,
    WireguardTcpCongestion, derive_x25519_public_key, validate_wireguard_live_peer_create,
    validate_wireguard_live_peer_patch, validate_x25519_public_key, wireguard_account_id,
};
pub use xhttp::{
    NativeXhttpHeaderLimits, NativeXhttpInboundLimits, NativeXhttpPlan, NativeXmuxCapacity,
    NativeXmuxPlan, NativeXmuxRange, XhttpHttpVersion, XhttpVersions,
};
pub use nowhere_egress::{
    DEFAULT_NOWHERE_EGRESS_MAX_PENDING_TLS, DEFAULT_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
    DEFAULT_NOWHERE_EGRESS_TLS_POOL_MAX, DEFAULT_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
    MAX_NOWHERE_EGRESS_MAX_PENDING_TLS, MAX_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
    MAX_NOWHERE_EGRESS_TLS_POOL_MAX, MAX_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
    MIN_NOWHERE_EGRESS_MAX_PENDING_TLS, MIN_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
    MIN_NOWHERE_EGRESS_TLS_POOL_MAX, MIN_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
    NativeNowhereEgressInboundPlan, NativeNowhereEgressOutboundPlan,
};
pub use vless_reverse::{NativeVlessReverseInboundPlan, NativeVlessReverseOutboundPlan};

use dial::{
    OutboundDialExplicit, extract_escape_defaults, merge_outbound_dial_options, parse_no_security,
    parse_outbound_dial, parse_outbound_dial_raw, parse_protect_path_opt,
};
use general::{compute_outbound_digests, compute_resolver_digests, parse_general};
#[cfg(test)]
use inbound_link::inbound_detour_source_l4;
use inbounds::{
    ParseInboundsCtx, ParseInboundsOptions, ParsedInbounds, PhysicalListenerEntry, parse_inbounds,
};
use outbounds::{
    OutboundCompileCtx, OutboundCompileDefaults, OutboundTagRefs,
    emit_detour_plaintext_l17_warnings, link_all_dial_detours, parse_outbounds,
    validate_dial_detours_post_groups,
};
use platform_validation::{
    validate_freebsd_escape_routing_table, validate_override_android_vpn_global,
    validate_tun_auto_redirect_marks,
};

/// Current native configuration schema accepted by the version validator.
pub const SCHEMA_VERSION: (u64, u64) = (1, 0);
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const ROOT_FIELDS: [&str; 9] = [
    "$schema",
    "general",
    "certificates",
    "ruleSets",
    "endpoints",
    "inbound",
    "outbound",
    "dns",
    "route",
];

/// Validates a native Weneed document and compiles the implemented runtime plans.
///
/// # Errors
///
/// Rejects duplicate keys, unknown or unsupported fields, invalid values, and
/// unresolved references before any listener or outbound is started.
pub fn parse_native_config_json(input: &str) -> Result<CoreConfigPlan, ConfigError> {
    let (root, duplicate) = strict_json::parse(input)?;
    compile(root, duplicate, None)
}

/// Validates a native Weneed document for an explicit TUN host platform.
///
/// # Errors
///
/// Rejects duplicate keys, unknown or unsupported fields, invalid values, and
/// unresolved references before any listener or outbound is started.
pub fn parse_native_config_json_for_platform(
    input: &str,
    config_directory: Option<&Path>,
    platform: TunHostPlatform,
) -> Result<CoreConfigPlan, ConfigError> {
    let (root, duplicate) = strict_json::parse(input)?;
    compile_for_platform(root, duplicate, config_directory, platform)
}

pub(crate) fn compile(
    root: JsonObject,
    duplicate: Option<String>,
    config_directory: Option<&Path>,
) -> Result<CoreConfigPlan, ConfigError> {
    compile_for_platform(root, duplicate, config_directory, TunHostPlatform::current())
}

#[allow(
    clippy::too_many_lines,
    reason = "orchestrates full native JSON compilation across general, certificates, ruleSets, inbound, endpoints, dns, outbound, and route phases"
)]
pub(crate) fn compile_for_platform(
    mut root: JsonObject,
    duplicate: Option<String>,
    config_directory: Option<&Path>,
    tun_platform: TunHostPlatform,
) -> Result<CoreConfigPlan, ConfigError> {
    if let Some(path) = duplicate {
        return Err(ConfigError::new(path, ConfigErrorKind::DuplicateField));
    }
    root.validate_allowed_fields(&ROOT_FIELDS)?;
    let reverse_identities = vless_reverse::identity::Inputs::collect(&root);
    let nowhere_egress_identities = nowhere_egress::identity::Inputs::collect(&root);
    let mut warnings = Vec::new();
    optional_string(&mut root, "$schema")?;
    let general = parse_general(
        take_object(&mut root, "general")?,
        config_directory,
        tun_platform,
        &mut warnings,
    )?;
    let mut certificates = certificates::Certificates::parse(
        take_array(&mut root, "certificates")?,
        config_directory,
        general.state.as_ref(),
        tun_platform,
        &mut warnings,
    )?;
    let mut rule_sets = rules::RuleSets::parse(
        take_array(&mut root, "ruleSets")?,
        config_directory,
        &mut certificates,
        general.state.as_ref(),
        &general.user_agent,
        &general.api,
        &mut warnings,
    )?;
    let default_access_control = general
        .default_inbound_access_control
        .map(|object| access_control::parse(object, &mut rule_sets, &mut warnings))
        .transpose()?
        .flatten();
    let default_trusted_proxies = general.default_trusted_proxies
        .map(|(value, path)| access_control::trusted_proxies(value, &path, &mut rule_sets, &mut warnings))
        .transpose()?
        .flatten();
    let startup_now_ms = connection_policy::current_system_unix_ms();
    let mut policy_refs = connection_policy::PolicyReferences::from_plan(&general.connection_policy);
    let endpoints_values = take_array(&mut root, "endpoints")?;
    let endpoint_digest_values = endpoints_values.clone();
    let api_unix_keys = general.api.unix_socket_keys();
    let ParsedInbounds {
        sockets: mut inbounds,
        tuns,
        dns: dns_inbounds,
        tcp_sockets,
        listeners,
    } = parse_inbounds(
        take_array(&mut root, "inbound")?,
        &ParseInboundsOptions {
            limits: general.limits,
            general_quic: general.quic,
            connection_policy: &general.connection_policy,
            default_access_control: default_access_control.as_ref(),
            default_trusted_proxies: default_trusted_proxies.as_ref(),
            default_inbound_options: &general.default_inbound_options,
            default_inbound_udp_nat: general.default_inbound_udp_nat,
            api_unix_keys: &api_unix_keys,
            startup_now_ms,
            allow_empty: general.api.is_enabled() || !endpoints_values.is_empty(),
            tun_platform,
        },
        &mut ParseInboundsCtx {
            certificates: &mut certificates,
            rule_sets: &mut rule_sets,
            policy_refs: &mut policy_refs,
            warnings: &mut warnings,
        },
    )?;
    let inbound_only_tags: HashSet<String> = inbounds
        .iter()
        .map(InboundHandlerPlan::tag)
        .chain(tuns.iter().map(NativeTunPlan::tag))
        .chain(dns_inbounds.iter().map(NativeDnsInboundPlan::tag))
        .map(str::to_owned)
        .collect();
    let pending_endpoints = wireguard::parse_endpoints_prelim(
        endpoints_values,
        &inbound_only_tags,
        &listeners,
        &mut wireguard::WireguardParseCtx {
            rule_sets: &mut rule_sets,
            policy_refs: &mut policy_refs,
            startup_now_ms,
            tun_platform,
            default_udp_nat: general.default_inbound_udp_nat.map(|(plan, _)| plan),
            warnings: &mut warnings,
        },
    )?;
    validate_freebsd_escape_routing_table(&tuns, &general.default_outbound_dial_options, tun_platform)?;
    tun::validate_group(&tuns, tun_platform, &general.network_namespaces)
        .map_err(|reason| invalid("$.inbound", reason))?;
    let reverse_bound_outbound_tags: HashSet<String> = inbounds
        .iter()
        .filter_map(|inbound| inbound.vless_reverse().map(|rev| rev.outbound_tag().to_owned()))
        .collect();
    let nowhere_egress_bound_tags: HashSet<String> = inbounds
        .iter()
        .filter_map(|inbound| {
            inbound
                .nowhere_egress()
                .map(|eg| eg.outbound_tag().to_owned())
        })
        .collect();
    certificates.apply_sni_router_acme_ip_mappings(&mut inbounds, &dns_inbounds);
    let has_route_consuming_inbound = tuns.iter().any(|tun| tun.detour().is_none())
        || pending_endpoints.iter().any(|ep| ep.settings.accept_inbound)
        || inbounds.iter().any(|inbound| {
            if inbound.detour().is_some()
                || inbound
                    .vless_reverse()
                    .is_some_and(|r| r.detour_tag().is_some())
                || inbound
                    .nowhere_egress()
                    .is_some_and(|eg| eg.detour_tag().is_some())
            {
                return false;
            }
            !matches!(
                inbound.protocol(),
                InboundProtocolPlan::HysteriaRealm(_) | InboundProtocolPlan::SniRouter(_)
            )
        });
    let mut route = take_object(&mut root, "route")?;
    if has_route_consuming_inbound && route.is_none() {
        return Err(missing(&root, "route"));
    }
    let route_modes = route::parse_route_modes(&mut route)?;
    let inbound_rule_tags: Vec<String> = inbounds
        .iter()
        .map(InboundHandlerPlan::tag)
        .chain(tuns.iter().map(NativeTunPlan::tag))
        .chain(dns_inbounds.iter().map(NativeDnsInboundPlan::tag))
        .chain(pending_endpoints.iter().map(|ep| ep.tag.as_ref()))
        .map(str::to_owned)
        .collect();
    let inbound_tag_refs: Vec<&str> = inbound_rule_tags.iter().map(String::as_str).collect();
    let disabled_inbound_tags: Vec<String> = pending_endpoints
        .iter()
        .filter(|ep| !ep.settings.accept_inbound)
        .map(|ep| ep.tag.as_ref().to_owned())
        .collect();
    let disabled_tag_refs: Vec<&str> = disabled_inbound_tags.iter().map(String::as_str).collect();
    let non_terminal_inbound_tags: Vec<String> = inbounds
        .iter()
        .filter(|inb| {
            inb.detour().is_some()
                || inb
                    .vless_reverse()
                    .is_some_and(|r| r.detour_tag().is_some())
                || inb
                    .nowhere_egress()
                    .is_some_and(|eg| eg.detour_tag().is_some())
                || matches!(inb.protocol(), InboundProtocolPlan::SniRouter(_))
        })
        .map(|inb| inb.tag().to_owned())
        .chain(
            tuns.iter()
                .filter(|tun| tun.detour().is_some())
                .map(|tun| tun.tag().to_owned()),
        )
        .collect();
    let non_terminal_tag_refs: Vec<&str> = non_terminal_inbound_tags
        .iter()
        .map(String::as_str)
        .collect();
    let inbound_rules = rules::InboundRuleContext {
        tags: &inbound_tag_refs,
        disabled_inbound_tags: &disabled_tag_refs,
        non_terminal_inbound_tags: &non_terminal_tag_refs,
        route_id_enabled: inbounds.iter().any(|inbound| {
            inbound
                .vless()
                .is_some_and(crate::VlessInboundPlan::route_id_from_uuid)
        }),
        route_modes: route_modes.as_ref(),
        preferred_by_resolvers: &[],
    };
    let default_outbound_escape = extract_escape_defaults(&general.default_outbound_dial_options);
    let dns_object = take_object(&mut root, "dns")?;
    let resolver_digests = compute_resolver_digests(dns_object.as_ref());
    let (mut dns, mut dns_references) = dns::parse(
        dns_object,
        dns::DnsParseEnv {
            directory: config_directory,
            inbounds: inbound_rules,
            state: general.state.clone(),
            default_escape: &default_outbound_escape,
            tun_platform,
        },
        &mut dns::DnsParseCtx {
            certificates: &mut certificates,
            sets: &mut rule_sets,
            warnings: &mut warnings,
        },
    )?;
    dns.validate_tun_overlap(&tuns)?;
    let mut local_dns_endpoints = Vec::new();
    let push_dns_ep = |list: &mut Vec<SocketAddr>, ep: SocketAddr| {
        if !list.contains(&ep) {
            list.push(ep);
        }
        if ep.ip().is_unspecified() {
            let lo = if ep.ip().is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            };
            let lo_ep = SocketAddr::new(lo, ep.port());
            if !list.contains(&lo_ep) {
                list.push(lo_ep);
            }
        }
    };
    for dns_in in &dns_inbounds {
        for sock in dns_in.tcp().iter().chain(dns_in.udp().iter()) {
            push_dns_ep(&mut local_dns_endpoints, sock.address);
        }
    }
    for inbound in &inbounds {
        let Some(sr) = inbound.sni_router() else {
            continue;
        };
        let mut routes_to_dns = false;
        sr.for_each_dns_inbound_index(|_| routes_to_dns = true);
        if !routes_to_dns {
            continue;
        }
        if inbound.has_listener()
            && !inbound.primary_is_udp_only()
            && let Some(port) = inbound.ports().first().map(|p| p.from())
        {
            let ip = match inbound.listen() {
                crate::InboundListenPlan::Ip(ip) => *ip,
                crate::InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
                crate::InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            };
            push_dns_ep(&mut local_dns_endpoints, SocketAddr::new(ip, port));
        }
        for sock in inbound.additional_tcp_listeners() {
            push_dns_ep(&mut local_dns_endpoints, sock.address);
        }
    }
    for tun_plan in &tuns {
        for &ip in tun_plan.published_dns_ips() {
            let ep = SocketAddr::new(ip, 53);
            if !local_dns_endpoints.contains(&ep) {
                local_dns_endpoints.push(ep);
            }
        }
        if matches!(tun_plan.dns(), NativeTunDnsPlan::HijackAll) {
            for &(addr, prefix_len) in tun_plan.ipv4_addresses() {
                let ep = SocketAddr::new(IpAddr::V4(addr), 53);
                if !local_dns_endpoints.contains(&ep) {
                    local_dns_endpoints.push(ep);
                }
                if prefix_len <= 30 {
                    let gw = Ipv4Addr::from(u32::from(addr).saturating_add(1));
                    let ep_gw = SocketAddr::new(IpAddr::V4(gw), 53);
                    if !local_dns_endpoints.contains(&ep_gw) {
                        local_dns_endpoints.push(ep_gw);
                    }
                }
            }
            for &(addr6, prefix_len) in tun_plan.ipv6_addresses() {
                let ep = SocketAddr::new(IpAddr::V6(addr6), 53);
                if !local_dns_endpoints.contains(&ep) {
                    local_dns_endpoints.push(ep);
                }
                if prefix_len <= 126 {
                    let gw6 = Ipv6Addr::from(u128::from(addr6).saturating_add(1));
                    let ep_gw = SocketAddr::new(IpAddr::V6(gw6), 53);
                    if !local_dns_endpoints.contains(&ep_gw) {
                        local_dns_endpoints.push(ep_gw);
                    }
                }
            }
        }
    }
    dns.set_local_dns_ingress_endpoints(local_dns_endpoints.into_boxed_slice());
    let default_resolver = general
        .default_domain_resolver
        .as_deref()
        .map(|tag| dns_references.link(tag, "$.general.defaults.outbound.domainResolver"))
        .transpose()?;
    let outbound_values = take_array(&mut root, "outbound")?;
    let mut outbound_digests = compute_outbound_digests(
        &outbound_values,
        &resolver_digests,
        general.default_domain_resolver.as_deref(),
        general.default_dial_sources,
        &general.default_outbound_dial_options,
        general.default_outbound_fingerprint,
    );
    if !endpoint_digest_values.is_empty() {
        let mut combined_for_digests = outbound_values.clone();
        combined_for_digests.extend(endpoint_digest_values);
        outbound_digests = compute_outbound_digests(
            &combined_for_digests,
            &resolver_digests,
            general.default_domain_resolver.as_deref(),
            general.default_dial_sources,
            &general.default_outbound_dial_options,
            general.default_outbound_fingerprint,
        );
    }
    let default_dial_tuple = (
        default_resolver,
        general.default_dial_sources,
        general.default_outbound_dial_options.clone(),
    );
    let mut outbounds = if (!has_route_consuming_inbound && outbound_values.is_empty())
        || (!pending_endpoints.is_empty() && outbound_values.is_empty())
    {
        Vec::new()
    } else {
        parse_outbounds(
            outbound_values,
            &OutboundTagRefs {
                inbound_only: &inbound_only_tags,
                vless_reverse_bound: &reverse_bound_outbound_tags,
                nowhere_egress_bound: &nowhere_egress_bound_tags,
            },
            &OutboundCompileDefaults {
                limits: general.limits,
                general_quic: general.quic,
                connection_policy: &general.connection_policy,
                default_dial: &default_dial_tuple,
                default_fingerprint: general.default_outbound_fingerprint,
                tun_platform,
            },
            &mut OutboundCompileCtx {
                certificates: &mut certificates,
                rule_sets: &mut rule_sets,
                dns: &mut dns_references,
                policy_refs: &mut policy_refs,
                warnings: &mut warnings,
            },
        )?
    };
    let explicit_outbound_tags: HashSet<String> = outbounds
        .iter()
        .map(|o| o.tag().to_owned())
        .collect();
    let explicit_outbound_tag_refs: HashSet<&str> =
        explicit_outbound_tags.iter().map(String::as_str).collect();
    let mut wg_plans = wireguard::finalize_endpoints(
        pending_endpoints,
        &explicit_outbound_tag_refs,
        &mut dns_references,
        &default_dial_tuple,
    )?;
    link_all_dial_detours(
        &mut outbounds,
        &mut wg_plans,
        &mut dns,
        &reverse_bound_outbound_tags,
        &nowhere_egress_bound_tags,
    )?;
    let mut endpoints = Vec::with_capacity(wg_plans.len());
    for (wg_plan, connect_timeout_secs) in wg_plans {
        let tag = wg_plan.tag.as_ref().to_owned();
        let name = wg_plan.name.clone();
        let policy = wg_plan.policy.clone();
        let dial_options = wg_plan.dial.options.clone();
        let shared = Arc::new(wg_plan);
        endpoints.push(wireguard::NativeEndpointPlan::Wireguard(Arc::clone(&shared)));
        let ob = OutboundHandlerPlan::native_wireguard(tag, shared)
            .with_name(name)
            .with_dial_options(dial_options)
            .with_policy(policy)
            .with_connect_timeout_secs(connect_timeout_secs);
        outbounds.push(ob);
    }
    hysteria2::resolve_realm_detours(&mut inbounds, &mut outbounds)?;
    security::resolve_reality_server_detours(&mut inbounds, &outbounds)?;
    group::resolve_and_validate_groups(&mut outbounds, &mut warnings)?;
    validate_dial_detours_post_groups(&outbounds, &dns, &mut warnings)?;
    emit_detour_plaintext_l17_warnings(&outbounds, &mut warnings);
    wireguard::validate_endpoints_post_groups(&endpoints, &outbounds, &dns)?;
    hysteria2::validate_realm_post_compile(&mut inbounds, &outbounds, &dns, &mut dns_references)?;
    security::validate_reality_server_post_compile(&mut inbounds, &outbounds, &dns, &mut dns_references)?;
    let ntp = general
        .ntp
        .finish(&outbounds, &mut dns_references, &mut warnings)?;
    let tcp_listener_pairs: Vec<(SocketAddr, bool)> = listeners
        .iter()
        .filter_map(|entry| {
            (entry.network == Network::Tcp).then_some((entry.address, entry.dual_stack))
        })
        .collect();
    let api = general.api.finish_with_tcp_listeners(
        &mut certificates,
        &tcp_listener_pairs,
        &dns,
        &outbounds,
        &mut dns_references,
        &mut warnings,
    )?;
    let system_proxy = general.system_proxy.finish_for_host(
        &inbounds,
        tuns.iter().any(NativeTunPlan::platform_http_proxy_enabled),
        tun_platform == TunHostPlatform::Windows,
        &mut warnings,
    )?;
    validate_tun_auto_redirect_marks(
        &tuns,
        &general.default_outbound_dial_options,
        &inbounds,
        &dns_inbounds,
        &outbounds,
        &dns,
        &api,
    )?;
    validate_override_android_vpn_global(
        general.default_outbound_dial_options.override_android_vpn,
        &tuns,
        &outbounds,
        &dns,
        tun_platform,
        &mut warnings,
    );
    let certificate_providers = certificates.finish(
        &certificates::CertificateFinishCtx {
            inbounds: &inbounds,
            dns_inbounds: &dns_inbounds,
            api: &api,
            outbounds: &outbounds,
            tcp_sockets: &tcp_sockets,
            dns_plan: &dns,
        },
        &mut dns_references,
        &mut warnings,
    )?;
    root.finish()?;
    let dns_uses_process = dns.uses_process_predicate();
    let mut routing = route
        .map(|route| {
            route::parse(
                route,
                &route::RouteParseInputs {
                    outbounds: &outbounds,
                    tuns: &tuns,
                    inbounds: inbound_rules,
                    business_routes: has_route_consuming_inbound,
                    dns_uses_process,
                },
                &mut rule_sets,
                &mut dns_references,
                &mut warnings,
            )
        })
        .transpose()?;
    let find_process = routing
        .as_ref()
        .map_or(crate::FindProcessMode::Auto, crate::RoutingPlan::find_process);
    let combined_static = dns.uses_static_process_predicate()
        || routing
            .as_ref()
            .is_some_and(crate::RoutingPlan::uses_static_process_predicate);
    let mut combined_live_sets = dns.live_rule_sets();
    if let Some(routing_plan) = &routing {
        for live in routing_plan.live_rule_sets() {
            if !combined_live_sets
                .iter()
                .any(|existing| Arc::ptr_eq(existing, &live))
            {
                combined_live_sets.push(live);
            }
        }
    }
    dns.set_process_gate(find_process, combined_static, combined_live_sets.clone());
    if let Some(routing_plan) = routing.as_mut() {
        routing_plan.set_process_gate(find_process, combined_static, combined_live_sets);
    }
    let routing_hijacks_dns = routing.as_ref().is_some_and(crate::RoutingPlan::hijacks_dns);
    if routing_hijacks_dns {
        let mut extra_dns_endpoints = Vec::new();
        let hijack_indices: HashSet<usize> = inbounds
            .iter()
            .enumerate()
            .filter_map(|(idx, inbound)| {
                matches!(
                    inbound.protocol(),
                    InboundProtocolPlan::Direct(_)
                        | InboundProtocolPlan::Redirect(_)
                        | InboundProtocolPlan::Tproxy(_)
                )
                .then_some(idx)
            })
            .collect();
        for inbound in &inbounds {
            let is_direct_hijack = matches!(
                inbound.protocol(),
                InboundProtocolPlan::Direct(_)
                    | InboundProtocolPlan::Redirect(_)
                    | InboundProtocolPlan::Tproxy(_)
            );
            let is_sni_to_hijack = inbound.sni_router().is_some_and(|sr| {
                let mut found = false;
                sr.for_each_inbound_index(|target_idx| {
                    if hijack_indices.contains(&target_idx) {
                        found = true;
                    }
                });
                found
            });
            if !is_direct_hijack && !is_sni_to_hijack {
                continue;
            }
            if inbound.has_listener()
                && let Some(port) = inbound.ports().first().map(|p| p.from())
            {
                let ip = match inbound.listen() {
                    crate::InboundListenPlan::Ip(ip) => *ip,
                    crate::InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    crate::InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                };
                extra_dns_endpoints.push(SocketAddr::new(ip, port));
                if ip.is_unspecified() {
                    let lo = if ip.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    };
                    extra_dns_endpoints.push(SocketAddr::new(lo, port));
                }
            }
            for sock in inbound
                .additional_tcp_listeners()
                .iter()
                .chain(inbound.additional_udp_listeners().iter())
            {
                extra_dns_endpoints.push(sock.address);
                if sock.address.ip().is_unspecified() {
                    let lo = if sock.address.ip().is_ipv4() {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    } else {
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    };
                    extra_dns_endpoints.push(SocketAddr::new(lo, sock.address.port()));
                }
            }
        }
        dns.extend_local_dns_ingress_endpoints(&extra_dns_endpoints);
    }
    dns.set_structured_local_dns_ingress_entries(
        dns::peer::collect_structured_local_dns_ingress(
            &dns_inbounds,
            &inbounds,
            &tuns,
            routing_hijacks_dns,
        ),
    );
    let mut referenced_netns = HashSet::<&str>::new();
    for inbound in &inbounds {
        if let Some(ns) = inbound.socket_options().netns.as_deref() {
            referenced_netns.insert(ns);
        }
        for sock in inbound
            .additional_tcp_listeners()
            .iter()
            .chain(inbound.additional_udp_listeners().iter())
        {
            if let Some(ns) = sock.options.netns.as_deref() {
                referenced_netns.insert(ns);
            }
        }
        for unix in inbound.unix_listeners() {
            if let Some(ns) = unix.options.netns.as_deref() {
                referenced_netns.insert(ns);
            }
        }
        for hs in inbound.host_selections() {
            if let Some(ns) = hs.options.netns.as_deref() {
                referenced_netns.insert(ns);
            }
        }
    }
    for dns_in in &dns_inbounds {
        for sock in dns_in.tcp().iter().chain(dns_in.udp().iter()) {
            if let Some(ns) = sock.options.netns.as_deref() {
                referenced_netns.insert(ns);
            }
        }
        for unix in dns_in.unix_listeners() {
            if let Some(ns) = unix.options.netns.as_deref() {
                referenced_netns.insert(ns);
            }
        }
        for hs in dns_in.host_selections() {
            if let Some(ns) = hs.options.netns.as_deref() {
                referenced_netns.insert(ns);
            }
        }
    }
    for resolver in dns.resolvers() {
        if let Some(ns) = resolver.server().and_then(dns::NativeDnsServer::netns) {
            referenced_netns.insert(ns);
        }
    }
    for tun in &tuns {
        if let Some(ns) = tun.netns() {
            referenced_netns.insert(ns);
        }
    }
    for ep in &endpoints {
        let wireguard::NativeEndpointPlan::Wireguard(wg) = ep;
        if let Some(ns) = wg.dial.options.netns.as_deref() {
            referenced_netns.insert(ns);
        }
    }
    for outbound in &outbounds {
        if let Some(ns) = outbound.dial_options().netns.as_deref() {
            referenced_netns.insert(ns);
        }
        if let Some(dl) = outbound
            .stream()
            .and_then(crate::StreamPlan::xhttp_download)
            && let Some(ns) = dl.dial_options.netns.as_deref()
        {
            referenced_netns.insert(ns);
        }
    }
    for (ns, tag_path) in general
        .network_namespaces
        .iter()
        .zip(&general.network_namespace_paths)
    {
        if !referenced_netns.contains(ns.tag.as_ref()) {
            warnings.push(ConfigWarning {
                path: tag_path.clone(),
                message: format!(
                    "networkNamespaces entry {:?} is not referenced by any socket",
                    ns.tag
                )
                .into(),
            });
        }
    }
    let safety_refs = rule_sets.safety_refs_snapshot();
    let runtime_rule_sets = rule_sets.finish_and_build_runtime_plan(
        rules::RuleRuntimeBuildInputs {
            outbounds: &outbounds,
            outbound_digests: &outbound_digests,
            resolver_digests: &resolver_digests,
            general_trust: &general.trust,
            state: general.state.clone(),
        },
        &mut dns_references,
        &mut warnings,
    )?;
    dns_references.refresh_and_validate_local_dns_ingress(
        &dns_inbounds,
        &inbounds,
        &tuns,
        routing_hijacks_dns,
    )?;
    vless_reverse::finalize_and_validate(
        &mut inbounds,
        &mut outbounds,
        &vless_reverse::ReverseValidationContext {
            peer_inputs: &reverse_identities,
            outbound_digests: &outbound_digests,
            routing: routing.as_ref(),
            dns: &dns,
            ntp: &ntp,
            api: &api,
            certificates: &certificate_providers,
            rule_sets: runtime_rule_sets.as_ref(),
            limits: general.limits,
        },
        &mut warnings,
    )?;
    nowhere_egress::finalize_and_validate(
        &mut inbounds,
        &mut outbounds,
        &nowhere_egress::NowhereEgressValidationContext {
            peer_inputs: &nowhere_egress_identities,
            outbound_digests: &outbound_digests,
            routing: routing.as_ref(),
            dns: &dns,
            ntp: &ntp,
            api: &api,
            certificates: &certificate_providers,
            rule_sets: runtime_rule_sets.as_ref(),
        },
        &mut warnings,
    )?;
    bootstrap_graph::validate(&bootstrap_graph::BootstrapGraphInputs {
        dns: &dns,
        inbounds: &inbounds,
        outbounds: &outbounds,
        runtime_rule_sets: runtime_rule_sets.as_ref(),
        safety_refs: &safety_refs,
        certificates: &certificate_providers,
        ntp: &ntp,
        api: &api,
    })?;
    dns.include_caller_timeouts(&dns_references);
    dns.set_user_agent(&general.user_agent);
    policy_refs.warn_unused(&mut warnings);
    dns_references.warn_unused(&mut warnings);
    let outbound_tags = outbounds
        .iter()
        .map(OutboundHandlerPlan::tag)
        .collect::<Vec<_>>();
    let stats = general.stats.validate_tags(&inbound_tag_refs, &outbound_tags)?;
    Ok(CoreConfigPlan::native(
        inbounds,
        outbounds,
        routing,
        DnsPlan::from_native(dns),
        warnings,
        None,
        general.limits,
    )
    .with_tuns(tuns)
    .with_endpoints(endpoints)
    .with_network_namespaces(general.network_namespaces)
    .with_dns_inbounds(dns_inbounds)
    .with_rule_sets(runtime_rule_sets)
    .with_stats(stats)
    .with_trust(general.trust)
    .with_lifecycle(general.lifecycle)
    .with_user_agent(general.user_agent)
    .with_state(general.state)
    .with_ntp(ntp)
    .with_connection_policy(general.connection_policy)
    .with_log(general.log)
    .with_route_modes(route_modes)
    .with_api(api)
    .with_quic(general.quic)
    .with_system_proxy(system_proxy)
    .with_certificate_providers(certificate_providers)
    .with_default_outbound_escape(default_outbound_escape))
}

fn empty_object(path: String) -> JsonObject {
    JsonObject::empty(path)
}

fn unique_tag(object: &mut JsonObject, tags: &mut HashSet<String>) -> Result<String, ConfigError> {
    let tag = required_string(object, "tag")?;
    if !tags.insert(tag.clone()) {
        return Err(invalid(object.field_path("tag"), "duplicate tag"));
    }
    Ok(tag)
}

fn take_object(object: &mut JsonObject, field: &str) -> Result<Option<JsonObject>, ConfigError> {
    object
        .take_exact(field)
        .map(|value| JsonObject::from_value(value, object.field_path(field)))
        .transpose()
}

fn take_array(object: &mut JsonObject, field: &str) -> Result<Vec<Value>, ConfigError> {
    match object.take_exact(field) {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => Ok(values),
        Some(_) => Err(wrong_type(object.field_path(field), "array")),
    }
}

fn optional_string(object: &mut JsonObject, field: &str) -> Result<Option<String>, ConfigError> {
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(wrong_type(object.field_path(field), "string")),
    }
}

fn optional_name(object: &mut JsonObject) -> Result<Option<Box<str>>, ConfigError> {
    let Some(value) = optional_string(object, "name")? else {
        return Ok(None);
    };
    if value.is_empty() {
        return Err(invalid(object.field_path("name"), "name cannot be empty"));
    }
    Ok(Some(value.into_boxed_str()))
}

fn optional_bool(object: &mut JsonObject, field: &str) -> Result<Option<bool>, ConfigError> {
    match object.take_exact(field) {
        None => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(value)),
        Some(_) => Err(wrong_type(object.field_path(field), "boolean")),
    }
}

fn required_string(object: &mut JsonObject, field: &str) -> Result<String, ConfigError> {
    let value = optional_string(object, field)?.ok_or_else(|| missing(object, field))?;
    if value.is_empty() {
        return Err(invalid(
            object.field_path(field),
            "expected a non-empty string",
        ));
    }
    Ok(value)
}

fn required(object: &mut JsonObject, field: &str) -> Result<Value, ConfigError> {
    object
        .take_exact(field)
        .ok_or_else(|| missing(object, field))
}

pub(crate) fn integer(path: &str, value: &Value) -> Result<u64, ConfigError> {
    value
        .as_u64()
        .filter(|number| *number <= MAX_SAFE_INTEGER)
        .ok_or_else(|| {
            invalid(
                path,
                "expected a non-negative decimal integer no greater than 2^53 - 1",
            )
        })
}

fn missing(object: &JsonObject, field: &str) -> ConfigError {
    ConfigError::new(
        object.field_path(field),
        ConfigErrorKind::MissingField {
            field: field.to_owned(),
        },
    )
}

fn wrong_type(path: impl Into<String>, expected: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::WrongType { expected })
}

fn invalid(path: impl Into<String>, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}
