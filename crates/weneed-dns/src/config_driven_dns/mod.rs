// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded configuration-driven classic DNS and TCP ownership.
//!
//! This module is deliberately an execution adapter.  The public JSON
//! vocabulary remains owned by `weneed-config-adapter`, while routing and
//! Freedom policy remain owned by `weneed-routing-core`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak, mpsc as std_mpsc};
use std::task::Poll;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use weneed_reality_server_flight::CancellationToken;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
#[cfg(test)]
use tokio::io::AsyncReadExt;
#[cfg(test)]
use tokio::net::TcpStream as TokioTcpStream;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use weneed_config_adapter::{
    AddressPlan, DnsDomainKind, DnsHostMappingPlan, DnsIpRulePlan, DnsPlan, DnsQueryStrategy,
    NativeDnsCacheExpiry, NativeDnsIpStrategy, NativeDnsQueryPolicy, NativeDnsResolverKind,
    OutboundHandlerPlan, OutboundProtocolPlan, RealityTargetPlan, RoutingPlan,
};
use weneed_routing_core::{
    Destination, DialError, Dialer, DnsQueryOptions, DnsResolverId, DomainName, FirstAddress, FreedomStrategy,
    Host, InboundIdentity, Network, OutboundHandler, OutboundPreparation, ResolveError, ResolveQuery, Resolver,
    Router, prepare_outbound,
};

use crate::configured_doh::{
    DohConnectionPool, DohEndpointRetry, DohFailure, DohPoolBuildError, DohRetirementHistory,
    DohTrustIdentity, DohUriError, MAX_DOH_RESPONSE_BYTES, PreparedDohEndpoint,
    prepare_doh_endpoint,
};
use crate::map_freedom_strategy;
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};


const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(4);
const CANCELLATION_BOUND: Duration = Duration::from_millis(100);
const COMMAND_QUEUE_CAPACITY: usize = 32;
const CACHE_CAPACITY: usize = 256;
const CACHE_TTL_CAP: Duration = Duration::from_hours(24);
const MAX_HOST_MAPPINGS: usize = 256;
const MAX_HOST_ADDRESSES_PER_MAPPING: usize = 64;
const MAX_HOST_ADDRESSES_TOTAL: usize = 1_024;
const MAX_HOST_RULE_BYTES: usize = 255;
const MAX_ALIAS_DEPTH: usize = 5;
const MAX_DNS_MESSAGE_BYTES: usize = 8_192;
const MAX_DNS_RECORDS: usize = 128;
const MAX_DNS_ANSWERS: usize = 64;
const MAX_CNAME_DEPTH: usize = 16;
const MAX_IGNORED_RESPONSES: usize = 8;
const MAX_DNS_SERVERS: usize = 1024;
const MAX_DOMAIN_RULES_PER_SERVER: usize = 256;
const MAX_IP_RULES_PER_SERVER: usize = 256;
const MAX_POLICY_RULES_TOTAL: usize = 4_096;
const MAX_DOMAIN_RULE_BYTES: usize = 255;
const MAX_BOOTSTRAP_ADDRESSES: usize = 64;
const MAX_BOOTSTRAP_EDGES: usize = MAX_DNS_SERVERS * MAX_DNS_SERVERS;
const MAX_DNS_COMMAND_TIMEOUT: Duration = Duration::from_mins(1);
const OWNER_THREAD_NAME: &str = "weneed-r7o-configured-network";

const REQUEST_PENDING: u8 = 0;
const REQUEST_COMPLETED: u8 = 1;
const REQUEST_ABANDONED: u8 = 2;

#[must_use]
pub const fn configured_network_cancellation_bound() -> Duration {
    CANCELLATION_BOUND
}

/// Builds a `DoT` (`alpn = ["dot"]`) TLS [`rustls::ClientConfig`] wired with [`LiveReloadRegistry`]
/// NTP time validation and dynamic trust root verification when a registry is available.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_resolved_dot_tls_config(
    live_reload: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
    fallback_roots: &Arc<rustls::RootCertStore>,
) -> Option<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = if let Some(reg) = live_reload {
        let builder =
            rustls::ClientConfig::builder_with_details(Arc::clone(&provider), reg.time_provider())
                .with_safe_default_protocol_versions()
                .ok()?;
        if let Ok(verifier) = reg.default_trust_verifier(&provider) {
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        } else {
            builder
                .with_root_certificates(Arc::clone(fallback_roots))
                .with_no_client_auth()
        }
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(Arc::clone(fallback_roots))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"dot".to_vec()];
    if let Some(reg) = live_reload {
        cfg.resumption = Arc::new(
            crate::live_reload::GenerationClientSessionStore::new(reg.tls_auth_gen_handle(), None),
        )
        .into_resumption();
    }
    Some(Arc::new(cfg))
}


pub mod dhcp;
mod disk_cache;
pub mod fake_ip;
mod health;
pub mod loop_guard;
pub mod mdns;
mod native;
mod record_cache;
#[cfg(target_os = "linux")]
pub mod resolved;
#[cfg(any(target_os = "linux", test))]
pub mod resolved_dbus;
pub mod reverse_mapping;
mod singleflight;
pub mod state_store;
pub mod system;
pub mod wire_records;
mod tcp;

// Modularized internal submodules (Commit 3b)
mod cache;
mod execution;
mod owner_loop;
mod owner_state;
mod detours;
mod plan_builder;
mod plan_types;
mod query_pipeline;
mod resolver_api;
mod transport_wire;
mod types_and_handles;

use cache::{
    AnswerCache, BootstrapCache, BootstrapCacheAction, BootstrapCacheCommit,
    BootstrapSourceIdentity, CacheAction, CacheEntry, CacheKey, CacheQuestion, CacheServerIdentity,
    ConfiguredDohPool, DialOutcome, DohBootstrapSource, DohConnectionKey, DohEndpointQueryContext,
    DohEndpointSourceIdentity, DohPublicationScope, DohQueryContext, EdnsCapabilityRegistry,
    EffectiveEdnsCapability, EndpointGeneration, LookupOutcome, apply_server_filters,
    apply_server_filters_counted, doh_bootstrap_sources, select_server_candidates,
};
use execution::{
    CacheRefresh, DynamicRefreshFn, DynamicRefreshWork, FamilyWork, ParallelKind, QueryCacheWork,
    QuestionWork, RecordWork, RefreshQuestion, ServerDialExtra, ServerQueryFuture,
    bootstrap_socket_endpoints, endpoint_attempt_deadline, execute_application_candidate,
    execute_server_work, prepare_record_question, prepare_resolved_server_work,
    prepare_transport_dns_query, select_parallel_outcome, server_attempt_deadline,
    server_attempt_deadline_at,
};
use owner_loop::{
    DnsQuery, DnsQueryKind, FamilyResult, HostResolution, OwnerLoopArgs, cancel_or_timeout,
    canonical_domain, combine_family_results, connect_socket, host_rule_matches,
    map_platform_failure, normalize_query_domain, record_terminal_failure, request_failure,
    request_network_failure, request_network_scope, resolve_static_hosts, run_owner,
    static_frontend_aliases,
};
use owner_state::{
    ApplicationCandidateWork, CacheIdentitySeed, ExecutionView, OwnerState, ResolvedServer,
    platform_with_local_dns_dial, platform_with_native_server_dial,
};
use plan_builder::PreparedDnsFlags;
use plan_types::{
    FamilyMask, PreparedBootstrapPlan, PreparedDnsTransport, PreparedDomainRule, PreparedHost,
    PreparedIpRule, PreparedRemoteDispatcher, PreparedServer, PreparedServerAddress,
    PreparedServerFlags, QueryFamily, RemoteDnsDispatchContext, RemoteDnsProtocol,
    RemoteRouteBinding,
};
use query_pipeline::{
    DynamicQueryParams, DynamicResolverIdentity, ParsedDnsResponse, build_dns_query, cache_server,
    dynamic_cache_question, encode_name, execute_dynamic_with_cache, execute_family_query,
    execute_record_question, query_classic_endpoint, record_cache_hit,
};
use resolver_api::{dns_log_qtype, emit_legacy_dns_log, failure_for_rcode, lock_recover};
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use transport_wire::parse_dns_response_with_edns;
use transport_wire::{
    DirectQueryNet, EndpointQueryIo, EndpointQueryTransport, ResponseEdns,
    connect_dns_tcp_transport, map_doh_failure,
    parse_dns_response_details_bounded, parse_doh_response_with_deadline, parse_response_options,
    query_server_endpoint, query_tcp, query_udp, with_dns_path_admission,
};
use types_and_handles::{
    DialResponse, FrontendDnsMetadata, FrontendRequestGuard, LookupContext, LookupResponse,
    LookupRoute, OwnerCommand, RequestState, SharedCounters, SharedOwner, saturating_add,
    saturating_increment,
};
#[cfg(test)]
use {
    cache::DohExecutionIdentity,
    execution::{EndpointFailover, enforce_domain_doh_replay_boundary},
    plan_types::RemoteFreedomStrategy,
    transport_wire::{map_domain_doh_failure, parse_dns_response, parse_dns_response_bounded},
    types_and_handles::PublicationTestHook,
};

pub use plan_types::{ConfigDrivenDnsCapabilityError, PreparedDnsPlan};
pub use plan_builder::{prepare_dns_plan, prepare_dns_plan_with_remote, prepare_dns_plan_with_remote_and_quic, prepare_dns_plan_with_remote_and_quic_limits};
pub use types_and_handles::{ConfiguredNetworkSpawnError, ConfiguredNetworkOwnerFailure, ConfiguredNetworkReport, LookupFailure, DiscoveryRecordLookup, FrontendCname, FrontendDnsSource, FrontendDnsAnswer, DnsIngress};
pub use resolver_api::ConfiguredNetworkStartup;
pub use resolver_api::{ConfiguredDnsResolver, FrontendDnsPolicy, ConfiguredTcpDialer, ConfiguredRealityTargetError, ConfiguredNetworkOwner, ConfiguredNetworkObserver, ConfiguredNetworkOwnerSnapshot, ConfiguredNetworkCancellation, ConfiguredNetworkParts, spawn_configured_network, spawn_configured_network_with_platform};
pub use transport_wire::DnsTcpTransportStream;
pub(crate) use transport_wire::{DnsTcpConnectArgs, connect_dns_tcp_with_network_selection};

#[cfg(test)]
#[path = "../unit_tests/config_driven_dns_frontend_tests.rs"]
mod frontend_tests;

#[cfg(test)]
#[path = "../unit_tests/inline/config_driven_dns_tests.rs"]
mod tests;

#[cfg(test)]
mod extended_resolver_tests;

#[cfg(all(test, any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
#[path = "../unit_tests/quic_happy_eyeballs_tests.rs"]
mod quic_happy_eyeballs_tests;
