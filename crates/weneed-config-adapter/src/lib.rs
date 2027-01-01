#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Native JSON configuration adapter for validated Rust runtime plans.
//!
//! This crate is deliberately separate from the frozen protocol and transport
//! state machines. JSON spelling, omission, aliases, and unsupported-feature
//! reporting end here; later crates consume only validated typed plans.

mod capabilities;
pub mod creation;
mod config;
mod dns;
mod error;
mod fingerprint;
mod grpc;
mod handler;
mod http_inbound;
mod http_upgrade;
mod json;
mod legacy_http;
mod legacy_sha1;
mod mkcp;
mod native;

/// Private on-disk layout shared by the bootstrap hint and provider store.
/// A file's presence never establishes that its contents are usable.
#[doc(hidden)]
pub const ISSUED_CERTIFICATE_DIRECTORY: &str = ".weneed-issued";
mod outbound_server;
mod quic;
mod quic_buffers;
mod quic_capacity;
pub use quic_buffers::{DEFAULT_QUIC_PROXY_SEND_WINDOW, QuicDatagrams, quic_window_bytes};
mod range;
mod reality;
mod routing;
mod sha224;
mod shadowsocks_kdf;
mod socks;
mod stream;
mod tcp_header;
mod tls;
mod vless;
mod ws;
mod xhttp;

pub use outbound_server::{OutboundServerEndpointPlan, StreamServer};
pub use config::{
    CoreConfigPlan, GeneralLimits, GeneralQuicLimits, ManagementOperationLimits, config_declares_unshare_netns,
    load_core_config_json, load_core_config_json_at,
};
pub use dns::{
    DnsDomainKind, DnsDomainRulePlan, DnsHostMappingPlan, DnsIpRulePlan, DnsNameServerPlan,
    DnsPlan, DnsQueryStrategy,
};
pub use capabilities::{InboundDescriptor, OutboundDescriptor, RelayCapabilities};
pub use error::{ConfigError, ConfigErrorKind, ConfigWarning};
pub use fingerprint::BrowserFingerprint;
pub use grpc::{GrpcMode, GrpcPlan, GrpcPoolPlan};
pub use handler::{
    DirectDialSources, DomainStrategyPlan, FreedomOutboundPlan, InboundDetourPlan,
    InboundHandlerPlan, InboundHostSelectionPlan, InboundHostSelectionTerm, InboundListenPlan,
    InboundProtocolPlan, InboundSocketOptions, InboundSocketPlan, InboundUnixSocketPlan,
    OutboundDialOptions, OutboundHandlerPlan, OutboundProtocolPlan,
    PortRangePlan, SendThroughAddressPlan, SendThroughPlan, ServerDiscoveryOverride,
    ServerDiscoveryPlan, ServerDiscoveryType, SessionMuxPlan, SniffingPlan, SniffingProtocol,
};
pub use http_inbound::{HttpInboundPlan, MixedInboundPlan};
pub use http_upgrade::{HttpUpgradeEarlyData, HttpUpgradeEarlyDataPlacement, HttpUpgradePlan};
pub use legacy_http::{LegacyHttpPlan, LegacyHttpVersions};
pub use mkcp::{MkcpMode, MkcpObfsPlan, MkcpPlan};
pub use native::SCHEMA_VERSION as NATIVE_SCHEMA_VERSION;
pub use native::IcmpEchoLimit;
pub use native::{parse_native_config_json, parse_native_config_json_for_platform};
pub use native::{
    DnsSvcbRecord, InboundAccessControl, NativeDnsInboundPlan, NativeDnsInboundTransport,
    NativeDohInboundPlan, NativeDnsPredefined, NativeDnsRecord, NativeLocalReloadPlan,
    NativeRemoteDeclarationPlan, NativeRemoteGroupPlan, NativeRemoteTlsPlan,
    NativeRuleRuntimePlan, NativeRuleSetFormatPlan, NativeStatePlan, NativeStatsPlan,
    NativeStatsScopePlan, NativeTunAutoRedirectPlan, NativeTunDarwinPlan, NativeTunDnsMode,
    NativeTunDnsPlan, NativeTunFilterPlan, NativeTunFilterRange, NativeTunFreeBsdEscapeMode,
    NativeTunFreeBsdPlan, NativeTunIcmpPlan, NativeTunLinuxRules, NativeTunPlan, NativeTunRoutePlan,
    NativeTunStack, NativeTunUdpNatPlan, NativeTunUdpNatPolicy, NativeUserStatsPlan,
    NativeWfpBlockLeakRule,
    ParsedRuleSetPayload, RedactedHeaders, RemoteOrigin, SourceList, TunHostPlatform,
    TunRouteRuleSetSource, UdpAssociationMode, WfpBlockLeakProtocol,
};
pub use native::{
    ApiInboundAuthModeRequest, ApiNullableUpdate, ApiReloadRequest, ApiSecret,
    ApiUserCreateRequest, ApiUserDeleteRequest, ApiUserKickRequest, ApiUserPatchRequest,
    NativeApiCorsPlan, NativeApiListenEndpoint, NativeApiListenPlan, NativeApiPlan,
    NativeApiProtocol, NativeApiUiPlan, parse_api_group_select_request,
    parse_api_inbound_auth_mode_request, parse_api_mode_request, parse_api_reload_request,
    parse_api_user_create_request, parse_api_user_delete_request, parse_api_user_kick_request,
    parse_api_user_patch_request, parse_api_ws_ticket_request, parse_clash_configs_patch_request,
    parse_clash_proxy_select_request,
};
pub use native::{
    VlessLiveUserInput, VlessLiveUserValidated, validate_vless_live_user,
    validate_vless_live_user_name_and_flow,
};
pub use native::{
    DEFAULT_VMESS_MAX_REPLAYS, NativeVmessInboundPlan, NativeVmessInboundUser,
    NativeVmessOutboundPlan, VmessAuthLengthPlan, VmessInboundCipherPolicy, VmessLiveUserInput,
    VmessLiveUserValidated, VmessOutboundCipher, validate_vmess_live_user,
    validate_vmess_live_user_name, vmess_account_id,
};
pub use native::{
    DnsClientSubnet, LiveHostsTable, MergedSessionPolicy, NativeAccessLogPlan,
    NativeAccountControl, NativeBindSourceMode, NativeConnectionPolicyPlan, NativeDhcpDnsPlan,
    NativeDnsCacheExpiry,
    NativeDnsGroupPlan, NativeDnsGroupStrategy, NativeDnsHttpMethod, NativeDnsHttpPlan,
    NativeDnsHttpsPlan, NativeDnsIpStrategy, NativeDnsPlan, NativeDnsQueryLogPlan,
    NativeDnsQueryOptions, NativeDnsQueryPolicy, NativeDnsResolverKind, NativeDnsResolverPath,
    NativeDnsRule, NativeDnsRuleAction, NativeDnsSelection, NativeDnsServer, NativeDomainMask,
    NativeFakeIpPlan, NativeGroupUi, NativeHealthCheckMethod, NativeHealthCheckPlan,
    NativeHostEntry, NativeIpLimitAction, NativeIpLimitPlan, NativeIpMask, NativeLifecyclePlan,
    NativeLoadBalanceHashKey, NativeLoadBalanceStrategy, NativeLocalDnsDialPlan,
    NativeLogFormat, NativeLogLevel, NativeLogOutputPlan, NativeLogOutputTarget, NativeLogPlan,
    NativeLogRotationPlan, NativeMdnsPlan, NativeNtpPlan, NativeOutboundGroupKind,
    NativeOutboundGroupPlan, NativeOutboundGroupVariant, NativePolicyProfile, NativePolicyValues,
    NativePublicSuffixScope, NativeRateLimitPlan, NativeResolvedDnsPlan, NativeRuntimeLogPlan,
    NativeStatusRange,
    NativeTrustPlan, NativeTrustStore, is_ddr_query, outbound_supports_icmp, outbound_supports_tcp,
    outbound_supports_udp,
    parse_rfc3339_unix_ms, vless_account_id,
};
pub use native::{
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
    NativeXhttpDownloadPlan, NativeXhttpHeaderLimits, NativeXhttpInboundLimits, NativeXhttpPlan,
    NativeXhttpQuicPlan, NativeXmuxCapacity, NativeXmuxPlan, NativeXmuxRange, XhttpHttpVersion,
    XhttpVersions,
};
pub use native::{
    DEFAULT_NOWHERE_EGRESS_MAX_PENDING_TLS, DEFAULT_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
    DEFAULT_NOWHERE_EGRESS_TLS_POOL_MAX, DEFAULT_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
    MAX_NOWHERE_EGRESS_MAX_PENDING_TLS, MAX_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
    MAX_NOWHERE_EGRESS_TLS_POOL_MAX, MAX_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
    MIN_NOWHERE_EGRESS_MAX_PENDING_TLS, MIN_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
    MIN_NOWHERE_EGRESS_TLS_POOL_MAX, MIN_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
    NativeNowhereEgressInboundPlan, NativeNowhereEgressOutboundPlan,
};
pub use native::{NativeVlessReverseInboundPlan, NativeVlessReverseOutboundPlan};
pub use native::{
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
pub use native::{
    AcmeCaPlan, AcmeChallengePlan, AcmeDns01Plan, AcmeDns01ProviderPlan, AcmeEabPlan,
    AcmeIdentifierPlan, AnyTlsFallbackDest, AnyTlsFallbackPlan, AnyTlsLiveUserInput,
    AnyTlsLiveUserValidated, AnyTlsUdpEncoding, CertKeyType,
    CloudflareAuthPlan, DirectInboundPlan, DirectTarget, DomainPatternPlan, HttpBasicCredentials,
    HttpOutboundPlan, HttpProxyVersion, NativeAcmePlan, NativeAnyTlsInboundPlan,
    NativeAnyTlsInboundUser, NativeAnyTlsOutboundPlan, NativeAnyTlsSessionPoolPlan,
    NativeCertificateProviderKind, NativeCertificateProviderPlan, NativeCloudflareOriginCaPlan,
    NativeLocalCaPlan, NativeNetworkNamespaceKind, NativeNetworkNamespacePlan,
    NativeQuicGeneralPlan, NativeSystemProxyPlan, NativeSystemProxyProtocol,
    NativeSystemProxyTargetKind, RedactedSecret, RedirectInboundPlan, SniPattern, SniRouterDest,
    SniRouterDestTarget, SniRouterInboundPlan, SniRouterRule, SniRouterTarget, SocksOutboundPlan,
    SocksOutboundVersion,
    SocksUdpEncoding, TproxyInboundPlan, ANYTLS_DEFAULT_PADDING_SCHEME, anytls_account_id,
    anytls_password_sha256, ip_to_acme_arpa, match_fallback, parse_network_namespaces_for_os,
    resolve_linux_netns_path, validate_anytls_live_password, validate_anytls_live_user,
};
pub use native::{
    Hysteria2LiveUserInput, Hysteria2LiveUserValidated, Hysteria2Masquerade,
    Hysteria2MasqueradeProxyPlan, Hysteria2MasqueradeProxyTarget, Hysteria2Obfs,
    Hysteria2QuicPlan, Hysteria2RealmIpMode,
    Hysteria2RealmPortMappingPlan, Hysteria2RealmStunServer, Hysteria2ServerEndpoint,
    NativeHysteria2InboundPlan, NativeHysteria2InboundUser, NativeHysteria2OutboundPlan,
    NativeHysteria2RealmPlan, hysteria2_account_id, mbps_to_bps, validate_hysteria2_live_password,
    validate_hysteria2_live_user,
};
pub use native::{
    NativeTuicInboundPlan, NativeTuicInboundUser, NativeTuicOutboundPlan, TuicInboundQuicPlan,
    TuicLiveUserInput, TuicLiveUserValidated, TuicOutboundQuicPlan, TuicServerEndpoint,
    TuicUdpEncoding, format_canonical_tuic_uuid, tuic_account_id, validate_tuic_live_name,
    validate_tuic_live_user,
};
pub use native::{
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
pub use native::{
    HysteriaRealmLiveUserInput, HysteriaRealmLiveUserValidated, NativeHysteriaRealmInboundPlan,
    NativeHysteriaRealmInboundUser, hysteria_realm_account_id, validate_hysteria_realm_live_token,
    validate_hysteria_realm_live_user, validate_realm_id,
};
pub use native::{
    NativeTrojanInboundPlan, NativeTrojanInboundUser, NativeTrojanOutboundPlan,
    TrojanLiveUserInput, TrojanLiveUserValidated, TrojanShadowsocksCipher,
    TrojanShadowsocksPlan, trojan_account_id, trojan_password_sha224_hex,
    trojan_vision_sync_marker, validate_trojan_live_flow, validate_trojan_live_password,
    validate_trojan_live_user,
};
pub use native::{
    NativeShadowsocksInboundMode, NativeShadowsocksInboundPlan, NativeShadowsocksInboundUser,
    NativeShadowsocksOutboundPlan, NativeShadowsocksRelayDestination, ShadowsocksLiveUserInput,
    ShadowsocksLiveUserValidated, ShadowsocksMethod, ShadowsocksReplayLimits,
    ShadowsocksUdpEncoding, validate_shadowsocks_live_password,
    validate_shadowsocks_live_user,
};
pub use shadowsocks_kdf::{
    blake3_derive_key, blake3_eih_id, blake3_hash, evp_bytes_to_key, parse_ss2022_psk_chain,
    shadowsocks_account_id,
};
pub use native::{
    NativeEndpointPlan, NativeWireguardDialPlan, NativeWireguardEndpointPlan,
    WireguardAmneziaHeadersPlan, WireguardAmneziaJunkPlan, WireguardAmneziaPaddingsPlan,
    WireguardAmneziaPlan, WireguardAmneziaTimingsPlan, WireguardCpsToken,
    WireguardInclusiveRange, WireguardListenPlan, WireguardPeerEndpointPlan, WireguardPeerPlan,
    WireguardSecret32, WireguardSettingsPlan, WireguardSignaturePacketPlan,
    WireguardTcpCongestion, derive_x25519_public_key, validate_wireguard_live_peer_create,
    validate_wireguard_live_peer_patch, validate_x25519_public_key, wireguard_account_id,
};
pub use quic::{QuicPacketSecurity, QuicPlan, UdpFakeHeaderPlan};
pub use range::Int32Range;
pub use reality::{
    RealityClientPlan, RealityDirectionLimit, RealityFallbackLimits, RealityFingerprint,
    RealityPlan, RealityServerPlan, RealityTargetPlan,
};
pub use routing::{
    FindProcessMode, RoutingDomainKind, RoutingDomainPlan, RoutingDomainStrategy, RoutingIpPlan,
    RoutingNetwork, RoutingPlan, RoutingPortPlan, RoutingRulePlan,
};
pub use socks::{
    ConnectReplyMode, ProxyAccountDeleteOutcome, ProxyAccountError, ProxyAccountMutationOutcome,
    ProxyProtocolKind, ProxyUserStore, ProxyUserView, SocksAuthPlan, SocksAuthenticatedAccount,
    SocksBindPlan, SocksInboundPlan, SocksVersions,
};
pub use stream::{StreamNetwork, StreamPlan, StreamSecurityPlan};
pub use tcp_header::{TcpHttpHeaderPlan, TcpHttpHeaderRequest, TcpHttpHeaderResponse};
#[cfg(feature = "experimental-h3")]
pub use tls::H3OutboundSkeleton;
pub use tls::{
    AlpnCapability, ClientEchOuterAlpn, ClientEchPlan, ClientEchSource, KtlsPlan, RawTlsClientPlan,
    RawTlsOptions, RawTlsServerPlan, RemoteTlsTrustExpr, ServerCertEntryPlan, ServerEchKeyEntry,
    ServerEchPlan, ServerEchSource, StaticTlsMaterial, Tls12CipherSuite, TlsClientAuthPlan,
    TlsClientTrust, TlsKeyExchangeGroup, TlsKeyExchangePreference, TlsMaterial, TlsPlan,
    TlsVersions, decode_ech_config_list_text, decode_server_ech_keys_text,
    parse_ech_config_list_public_names,
};
pub use vless::{
    AddressPlan, NativeBrutalPlan, NativeInboundMultiplexPlan, NativeMultiplexProtocol,
    NativeOutboundMultiplexPlan, VlessFlow, VlessInboundDecryptionPlan, VlessInboundPlan,
    VlessInboundUserPlan, VlessOutboundEncryptionPlan, VlessOutboundPlan, VlessOutboundUserPlan,
    VlessPaddingPlan, VlessPaddingRange, VlessPublicKey, VlessRoundTrip, VlessSecretKey,
    VlessTicketLimits, VlessUdpEncoding, VlessXorMode, VlessXudpMuxPlan, VisionPaddingPlan,
    format_canonical_vless_uuid,
};
pub use ws::{WS_MAX_EARLY_DATA, WsPlan};
pub use xhttp::{
    MetadataFieldPlan, MetadataPlacement, PaddingMethod, PaddingPlacement, PaddingPlan,
    StreamUpPlan, UplinkDataPlacement, UplinkPlan, XhttpMetadataPlan, XhttpMode, XhttpPlan,
    XhttpRequestHeaders, XhttpResponseHeaders,
};
