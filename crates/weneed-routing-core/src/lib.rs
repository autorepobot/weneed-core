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

//! Runtime-independent destination, routing, DNS, and outbound contracts.

mod destination;
mod detour;
mod dial_overrides;
mod dns;
mod dns_record;
mod domain_trie;
mod egress;
mod inbound;
mod ip_scope;
mod ip_set;
mod live_rule_set;
mod mmdb;
mod native;
mod neighbor;
mod outbound;
mod route;
mod sniff;
mod tz;

pub use destination::{Destination, DestinationError, DomainName, Host, Network};
pub use detour::{DetourGroupError, DetourGroups, DetourSelection, DetourSelector};
pub use dial_overrides::{
    HostNetworkType, InclusiveRangeU64, InclusiveRangeU8, NetworkSelectionPlan,
    NetworkSelectionStrategy, TcpFragmentMode, TcpFragmentPlan, TlsSpoofMethod, TlsSpoofPlan,
    UdpNoiseApplyTo, UdpNoisePacketPlan, UdpNoisePayloadKind, UdpNoisePlan,
};
pub use dns::{DnsClientSubnet, DnsIpStrategy, DnsQueryOptions, DnsResolverId, ResolveError, ResolveQuery, Resolver};
pub use dns_record::{DnsRecordSection, DnsResourceRecord};
pub use domain_trie::{DomainTrie, DomainTrieKind};
pub use egress::{EgressDecision, EgressFilter, EgressRule};
pub use ip_scope::{Nat64Prefix, is_non_global, is_non_global_egress};
pub use ip_set::{IpSet, IpSetDiffSummary};
pub use live_rule_set::{
    LiveIpSet, LiveIpSetCommit, LiveIpSetReject, LiveRuleSet, SafetyIpPolicy, SafetyRejectDetail,
};
pub use mmdb::{MmdbDatabase, MmdbSelection};
pub use inbound::{
    AccountProtocol, AuthenticatedUser, InboundIdentity, InboundPrincipal, InboundProtocol, InboundUser,
    InboundUserRule, OwnedInboundUser,
};
pub use native::{
    Condition, DnsResponseMatch, DomainRegex, DscpRange, HttpAttrRule, IngressContext, InterfaceAddressRule,
    IpInterval, MatchTarget, NativeRouteAction, NativeRouteRule, NetworkInterfaceAddressRule,
    RejectMethod, RouteModeMatcher, RouteModeState, RouteNetwork, RouteOptions, RouteRuleExt,
    Truth, UdpNatOverride, UdpNatPolicy, UidRange, current_local_os,
};
pub use neighbor::{
    FindNeighborMode, HostInterfaceSnapshot, HostNetworkEnvProvider, HostNetworkRead, HostNetworkSnapshot,
    NeighborEntry, NeighborResolver, SharedRouteEnv, StaticRouteEnvGates, canonicalize_ip,
    format_mac_address, parse_mac_address,
};
pub use outbound::{
    AddressSelector, DialError, Dialer, FirstAddress, FreedomConnection, FreedomStrategy,
    OutboundError, OutboundHandler, OutboundOutcome, OutboundPreparation, ResolutionReport,
    dispatch, prepare_outbound,
};
pub use route::{
    AutoRedirectDecision, DomainPattern, IpPrefix, PortRange, RouteConditions, RouteDecision,
    RouteError, RouteResolution, RouteRule, RouteStepDriver, RouteStepOutcome, Router,
    RoutingStrategy, evaluate_auto_redirect_prematch,
};
pub use sniff::{
    HttpRequestAttrs, SniffOutcome, SniffProtocol, SniffProtocolMask, SniffResult, SniffRulePlan,
    is_plaintext_server_first_port, parse_client_hello_sni, sanitize_sniffed_domain,
    sniff_tcp_bytes, sniff_udp_datagram,
};
pub use tz::{
    CompiledTimeZone, LocalTimeZone, RouteTime, TimeWindowRule, TimeZoneDatabase, TimeZoneSpec,
    Weekday, read_local_time_zone,
};
