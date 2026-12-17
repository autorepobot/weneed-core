// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

/// Stable category for an owner-thread startup failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfiguredNetworkSpawnError {
    InactivePlan,
    OwnerThread,
    StartupChannelClosed,
    StartupTimedOut,
    Runtime,
    DohTlsProfile,
    RemoteDispatcherUnavailable,
    DetourUnavailable,
    StateDirectory,
    StateLock,
    StateBusy,
    StateCache,
    ResolvedDbus,
    PlatformCoverage(PlatformNetworkError),
}

impl fmt::Display for ConfiguredNetworkSpawnError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InactivePlan => "configured DNS plan is not effective",
            Self::OwnerThread => "configured network owner thread could not be started",
            Self::StartupChannelClosed => {
                "configured network owner exited before publishing startup"
            }
            Self::StartupTimedOut => "configured network owner startup exceeded its bound",
            Self::Runtime => "configured network owner runtime could not be constructed",
            Self::DohTlsProfile => "configured DNS-over-HTTPS TLS profile could not be constructed",
            Self::RemoteDispatcherUnavailable => {
                "remote configured-DNS dispatcher was not compiled before startup"
            }
            Self::DetourUnavailable => "configured DNS TCP detour or its live group is unavailable",
            Self::StateDirectory => "Core state directory is unavailable",
            Self::StateLock => "Core state lock is unavailable",
            Self::StateBusy => "Core state profile is already in use",
            Self::StateCache => "Core DNS cache state could not be opened",
            Self::ResolvedDbus => "systemd-resolved D-Bus takeover failed",
            Self::PlatformCoverage(_) => "configured network platform coverage is incomplete",
        })
    }
}

impl Error for ConfiguredNetworkSpawnError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PlatformCoverage(error) => Some(error),
            Self::InactivePlan
            | Self::OwnerThread
            | Self::StartupChannelClosed
            | Self::StartupTimedOut
            | Self::Runtime
            | Self::DohTlsProfile
            | Self::StateDirectory
            | Self::StateLock
            | Self::StateBusy
            | Self::StateCache
            | Self::ResolvedDbus
            | Self::DetourUnavailable
            | Self::RemoteDispatcherUnavailable => None,
        }
    }
}

/// Stable category returned by explicit owner joining.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfiguredNetworkOwnerFailure {
    OwnerPanicked,
}

impl fmt::Display for ConfiguredNetworkOwnerFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("configured network owner panicked")
    }
}

impl Error for ConfiguredNetworkOwnerFailure {}

/// Bounded, non-sensitive aggregate for one configured-network owner.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConfiguredNetworkReport {
    pub(super) detour_cleanup_failed: bool,
    pub(super) quic_drain: Option<crate::hooks::DnsQuicDrain>,
    pub(super) commands_admitted: usize,
    pub(super) commands_rejected: usize,
    pub(super) lookups_succeeded: usize,
    pub(super) lookups_failed: usize,
    pub(super) dials_succeeded: usize,
    pub(super) dials_failed: usize,
    pub(super) cache_hits: usize,
    pub(super) cache_inserts: usize,
    pub(super) udp_queries: usize,
    pub(super) tcp_fallbacks: usize,
    pub(super) configured_tcp_queries: usize,
    pub(super) configured_tcp_connects: usize,
    pub(super) configured_tcp_failures: usize,
    pub(super) remote_tcp_dispatches: usize,
    pub(super) remote_tcp_dispatch_failures: usize,
    pub(super) remote_tcp_blocked: usize,
    pub(super) server_attempts: usize,
    pub(super) policy_fallbacks: usize,
    pub(super) parallel_lookups: usize,
    pub(super) filtered_answers: usize,
    pub(super) bootstrap_lookups: usize,
    pub(super) bootstrap_root_attempts: usize,
    pub(super) bootstrap_policy_fallbacks: usize,
    pub(super) bootstrap_parallel_lookups: usize,
    pub(super) bootstrap_cache_hits: usize,
    pub(super) bootstrap_cache_inserts: usize,
    pub(super) bootstrap_filtered_answers: usize,
    pub(super) endpoint_failovers: usize,
    pub(super) endpoint_rebinds: usize,
    pub(super) bootstrap_failures: usize,
    pub(super) cancelled: usize,
    pub(super) timeouts: usize,
    pub(super) queue_saturation: usize,
}

macro_rules! report_getter {
    ($name:ident) => {
        #[must_use]
        pub const fn $name(&self) -> usize {
            self.$name
        }
    };
}

impl ConfiguredNetworkReport {
    #[must_use]
    pub const fn detour_cleanup_failed(&self) -> bool {
        self.detour_cleanup_failed
    }

    #[must_use]
    pub const fn quic_drain(&self) -> Option<crate::hooks::DnsQuicDrain> {
        self.quic_drain
    }

    report_getter!(commands_admitted);
    report_getter!(commands_rejected);
    report_getter!(lookups_succeeded);
    report_getter!(lookups_failed);
    report_getter!(dials_succeeded);
    report_getter!(dials_failed);
    report_getter!(cache_hits);
    report_getter!(cache_inserts);
    report_getter!(udp_queries);
    report_getter!(tcp_fallbacks);
    report_getter!(configured_tcp_queries);
    report_getter!(configured_tcp_connects);
    report_getter!(configured_tcp_failures);
    report_getter!(remote_tcp_dispatches);
    report_getter!(remote_tcp_dispatch_failures);
    report_getter!(remote_tcp_blocked);
    report_getter!(server_attempts);
    report_getter!(policy_fallbacks);
    report_getter!(parallel_lookups);
    report_getter!(filtered_answers);
    report_getter!(bootstrap_lookups);
    report_getter!(bootstrap_root_attempts);
    report_getter!(bootstrap_policy_fallbacks);
    report_getter!(bootstrap_parallel_lookups);
    report_getter!(bootstrap_cache_hits);
    report_getter!(bootstrap_cache_inserts);
    report_getter!(bootstrap_filtered_answers);
    report_getter!(endpoint_failovers);
    report_getter!(endpoint_rebinds);
    report_getter!(bootstrap_failures);
    report_getter!(cancelled);
    report_getter!(timeouts);
    report_getter!(queue_saturation);
}

#[derive(Default)]
pub(super) struct SharedCounters {
    pub(super) quic_drain: std::sync::OnceLock<crate::hooks::DnsQuicDrain>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(super) quic_deadline: std::sync::OnceLock<Instant>,
    pub(super) answer_cache_retained_entries: AtomicUsize,
    pub(super) bootstrap_cache_retained_entries: AtomicUsize,
    pub(super) bootstrap_last_endpoint_sets: AtomicUsize,
    pub(super) commands_admitted: AtomicUsize,
    pub(super) commands_rejected: AtomicUsize,
    pub(super) lookups_succeeded: AtomicUsize,
    pub(super) lookups_failed: AtomicUsize,
    pub(super) dials_succeeded: AtomicUsize,
    pub(super) dials_failed: AtomicUsize,
    pub(super) cache_hits: AtomicUsize,
    pub(super) cache_inserts: AtomicUsize,
    pub(super) udp_queries: AtomicUsize,
    pub(super) tcp_fallbacks: AtomicUsize,
    pub(super) configured_tcp_queries: AtomicUsize,
    pub(super) configured_tcp_connects: AtomicUsize,
    pub(super) configured_tcp_failures: AtomicUsize,
    pub(super) remote_tcp_dispatches: AtomicUsize,
    pub(super) remote_tcp_dispatch_failures: AtomicUsize,
    pub(super) remote_tcp_blocked: AtomicUsize,
    pub(super) server_attempts: AtomicUsize,
    pub(super) policy_fallbacks: AtomicUsize,
    pub(super) parallel_lookups: AtomicUsize,
    pub(super) filtered_answers: AtomicUsize,
    pub(super) bootstrap_lookups: AtomicUsize,
    pub(super) bootstrap_root_attempts: AtomicUsize,
    pub(super) bootstrap_policy_fallbacks: AtomicUsize,
    pub(super) bootstrap_parallel_lookups: AtomicUsize,
    pub(super) bootstrap_cache_hits: AtomicUsize,
    pub(super) bootstrap_cache_inserts: AtomicUsize,
    pub(super) bootstrap_filtered_answers: AtomicUsize,
    pub(super) endpoint_failovers: AtomicUsize,
    pub(super) endpoint_rebinds: AtomicUsize,
    pub(super) bootstrap_failures: AtomicUsize,
    pub(super) cancelled: AtomicUsize,
    pub(super) timeouts: AtomicUsize,
    pub(super) queue_saturation: AtomicUsize,
}

impl SharedCounters {
    pub(super) fn snapshot(&self) -> ConfiguredNetworkReport {
        ConfiguredNetworkReport {
            detour_cleanup_failed: false,
            quic_drain: self.quic_drain.get().copied(),
            commands_admitted: self.commands_admitted.load(Ordering::Relaxed),
            commands_rejected: self.commands_rejected.load(Ordering::Relaxed),
            lookups_succeeded: self.lookups_succeeded.load(Ordering::Relaxed),
            lookups_failed: self.lookups_failed.load(Ordering::Relaxed),
            dials_succeeded: self.dials_succeeded.load(Ordering::Relaxed),
            dials_failed: self.dials_failed.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_inserts: self.cache_inserts.load(Ordering::Relaxed),
            udp_queries: self.udp_queries.load(Ordering::Relaxed),
            tcp_fallbacks: self.tcp_fallbacks.load(Ordering::Relaxed),
            configured_tcp_queries: self.configured_tcp_queries.load(Ordering::Relaxed),
            configured_tcp_connects: self.configured_tcp_connects.load(Ordering::Relaxed),
            configured_tcp_failures: self.configured_tcp_failures.load(Ordering::Relaxed),
            remote_tcp_dispatches: self.remote_tcp_dispatches.load(Ordering::Relaxed),
            remote_tcp_dispatch_failures: self.remote_tcp_dispatch_failures.load(Ordering::Relaxed),
            remote_tcp_blocked: self.remote_tcp_blocked.load(Ordering::Relaxed),
            server_attempts: self.server_attempts.load(Ordering::Relaxed),
            policy_fallbacks: self.policy_fallbacks.load(Ordering::Relaxed),
            parallel_lookups: self.parallel_lookups.load(Ordering::Relaxed),
            filtered_answers: self.filtered_answers.load(Ordering::Relaxed),
            bootstrap_lookups: self.bootstrap_lookups.load(Ordering::Relaxed),
            bootstrap_root_attempts: self.bootstrap_root_attempts.load(Ordering::Relaxed),
            bootstrap_policy_fallbacks: self.bootstrap_policy_fallbacks.load(Ordering::Relaxed),
            bootstrap_parallel_lookups: self.bootstrap_parallel_lookups.load(Ordering::Relaxed),
            bootstrap_cache_hits: self.bootstrap_cache_hits.load(Ordering::Relaxed),
            bootstrap_cache_inserts: self.bootstrap_cache_inserts.load(Ordering::Relaxed),
            bootstrap_filtered_answers: self.bootstrap_filtered_answers.load(Ordering::Relaxed),
            endpoint_failovers: self.endpoint_failovers.load(Ordering::Relaxed),
            endpoint_rebinds: self.endpoint_rebinds.load(Ordering::Relaxed),
            bootstrap_failures: self.bootstrap_failures.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            queue_saturation: self.queue_saturation.load(Ordering::Relaxed),
        }
    }
}

pub(super) fn saturating_increment(counter: &AtomicUsize) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}

pub(super) fn saturating_add(counter: &AtomicUsize, amount: usize) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(amount))
    });
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LookupFailure {
    Cancelled,
    DeadlineExceeded,
    QueueFull,
    OwnerClosed,
    InvalidDomain,
    UnknownResolver,
    ResolverCooling,
    PolicyDiscarded,
    EmptyFamilyIntersection,
    HostAliasCycle,
    HostAliasDepth,
    HostAliasAmbiguous,
    NoUpstream,
    BootstrapExhausted,
    BootstrapResourceLimit,
    BootstrapInvariant,
    GenerationExhausted,
    Entropy,
    RemoteAuthorityNoAddress,
    RemoteOutbound,
    RemoteBlocked,
    RemoteDispatchInvariant,
    DohRetiredGenerations { first: u64, last: u64 },
    DohDomainPreBodyRetirement { first: u64, last: u64 },
    DohGenerationMismatch,
    DohAlternateEndpoint,
    DohReplayUnsafe,
    Network,
    NetworkScope,
    MalformedResponse,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    DoqKeepalive,
    ResponseCode(u8),
    ExtendedResponseCode(u16),
    SelfLoop,
    EmptyResponse,
}

impl LookupFailure {
    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "configured DNS lookup was cancelled",
            Self::DeadlineExceeded => "configured DNS lookup exceeded its deadline",
            Self::QueueFull => "configured network queue is full",
            Self::OwnerClosed => "configured network owner is unavailable",
            Self::InvalidDomain => "configured DNS received an invalid wire domain",
            Self::UnknownResolver => "the linked DNS resolver is unavailable",
            Self::ResolverCooling => "DNS resolver path is cooling down",
            Self::PolicyDiscarded => "DNS policy discarded the query",
            Self::EmptyFamilyIntersection => {
                "configured DNS policy excludes every requested address family"
            }
            Self::HostAliasCycle => "configured DNS hosts alias cycle detected",
            Self::HostAliasDepth => "configured DNS hosts alias depth exceeded",
            Self::HostAliasAmbiguous => "configured DNS hosts aliases are ambiguous",
            Self::NoUpstream => "configured DNS hosts-only plan has no matching answer",
            Self::BootstrapExhausted => {
                "configured DNS nameserver bootstrap exhausted its explicit roots"
            }
            Self::BootstrapResourceLimit => {
                "configured DNS nameserver bootstrap exceeded its address bound"
            }
            Self::BootstrapInvariant => {
                "configured DNS nameserver bootstrap violated its compiled invariant"
            }
            Self::GenerationExhausted => {
                "configured DNS nameserver endpoint generation was exhausted"
            }
            Self::Entropy => "configured DNS query identifier generation failed",
            Self::RemoteAuthorityNoAddress => {
                "remote configured DNS authority has no address allowed by the selected outbound"
            }
            Self::RemoteOutbound => "remote configured DNS outbound preparation failed",
            Self::RemoteBlocked => "remote configured DNS was blocked by routing policy",
            Self::RemoteDispatchInvariant => {
                "remote configured DNS dispatcher invariant was violated"
            }
            Self::DohRetiredGenerations { .. } => {
                "remote DNS-over-HTTPS connection generation was retired"
            }
            Self::DohDomainPreBodyRetirement { .. } => {
                "remote domain DNS-over-HTTPS retired a generation before committing a body"
            }
            Self::DohGenerationMismatch => {
                "remote DNS-over-HTTPS family results crossed connection generations"
            }
            Self::DohAlternateEndpoint => {
                "remote DNS-over-HTTPS may try another endpoint before committing a request body"
            }
            Self::DohReplayUnsafe => {
                "remote DNS-over-HTTPS cannot safely replay the request at another endpoint"
            }
            Self::Network => "configured DNS network operation failed",
            Self::NetworkScope => "configured DNS resolver scope is no longer current",
            Self::MalformedResponse => "configured DNS rejected a malformed response",
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Self::DoqKeepalive => "DNS over QUIC received an EDNS TCP keepalive option",
            Self::ResponseCode(_) | Self::ExtendedResponseCode(_) => {
                "configured DNS server returned a failure response code"
            }
            Self::SelfLoop => "configured DNS query detected an active local self-loop",
            Self::EmptyResponse => "configured DNS returned no usable addresses",
        }
    }

    pub(super) fn resolve_error(self) -> ResolveError {
        if self == Self::EmptyResponse {
            ResolveError::EmptyResponse
        } else {
            ResolveError::failed(self.message())
        }
    }

    pub(super) fn dial_error(self) -> DialError {
        DialError::new(self.message())
    }

    pub(super) fn scoped_resolve_error(self) -> ResolveError {
        if self == Self::Cancelled {
            ResolveError::Cancelled
        } else {
            self.resolve_error()
        }
    }

    pub(super) fn scoped_dial_error(self) -> DialError {
        if self == Self::Cancelled {
            DialError::cancelled()
        } else {
            self.dial_error()
        }
    }
}

#[derive(Clone)]
pub(super) struct LookupContext {
    pub(super) deadline: Instant,
    pub(super) cancellation: CancellationToken,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

impl LookupContext {
    pub(super) fn failure(&self) -> Option<LookupFailure> {
        if self.cancellation.is_cancelled() {
            Some(LookupFailure::Cancelled)
        } else if Instant::now() >= self.deadline {
            Some(LookupFailure::DeadlineExceeded)
        } else {
            None
        }
    }
}

#[derive(Clone)]
pub(super) struct DeliveredDnsLogMeta {
    pub(super) source: FrontendDnsSource,
    pub(super) server: Option<SocketAddr>,
    pub(super) rcode: u8,
}

pub(super) struct RequestState {
    pub(super) status: AtomicU8,
    pub(super) context: Option<LookupContext>,
    pub(super) log_meta: Mutex<Option<DeliveredDnsLogMeta>>,
}

impl RequestState {
    pub(super) fn new(context: Option<LookupContext>) -> Self {
        Self {
            status: AtomicU8::new(REQUEST_PENDING),
            context,
            log_meta: Mutex::new(None),
        }
    }

    pub(super) fn record_delivery(&self, source: FrontendDnsSource, server: Option<SocketAddr>, rcode: u8) {
        *lock_recover(&self.log_meta) = Some(DeliveredDnsLogMeta {
            source,
            server,
            rcode,
        });
    }

    pub(super) fn take_delivery(&self) -> Option<DeliveredDnsLogMeta> {
        lock_recover(&self.log_meta).take()
    }

    pub(super) fn context_failure(&self) -> Option<LookupFailure> {
        self.context.as_ref().and_then(LookupContext::failure)
    }

    // Only the winner of this transition owns terminal accounting. Whether
    // the response can still be delivered is a separate publication decision.
    fn finish(&self, status: u8, failure: Option<LookupFailure>, counters: &SharedCounters) -> bool {
        if self.status.compare_exchange(
            REQUEST_PENDING, status, Ordering::AcqRel, Ordering::Acquire,
        ).is_err() {
            return false;
        }
        record_terminal_failure(failure, counters);
        true
    }

    pub(super) fn abandon(&self, failure: LookupFailure, counters: &SharedCounters) -> bool {
        self.finish(REQUEST_ABANDONED, Some(failure), counters)
    }

    pub(super) fn complete(&self, failure: Option<LookupFailure>, counters: &SharedCounters) -> bool {
        self.finish(REQUEST_COMPLETED, failure, counters)
    }

    pub(super) fn completed(&self) -> bool {
        self.status.load(Ordering::Acquire) == REQUEST_COMPLETED
    }
}

pub struct DiscoveryRecordLookup {
    pub rcode: u16,
    pub records: Option<Arc<wire_records::RecordResponse>>,
}

pub(super) struct RecordLookupOutcome {
    pub(super) rcode: u16,
    pub(super) records: Option<Arc<wire_records::RecordResponse>>,
}

pub(super) enum LookupResponse {
    Legacy(std_mpsc::SyncSender<Result<Vec<IpAddr>, LookupFailure>>),
    Frontend {
        sender: mpsc::Sender<Result<FrontendDnsAnswer, LookupFailure>>,
        downstream_edns: bool,
    },
    Record {
        sender: std_mpsc::SyncSender<Result<RecordLookupOutcome, LookupFailure>>,
        downstream_edns: bool,
    },
}

/// Validated CNAME identity from the upstream answer section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrontendCname {
    pub owner: String,
    pub target: String,
    pub ttl: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FrontendDnsSource {
    #[default]
    StaticHosts,
    Upstream,
    Cache,
    Policy,
}

#[derive(Clone, Debug, Default)]
pub(super) struct FrontendDnsMetadata {
    pub(super) cnames: Vec<FrontendCname>,
    pub(super) records: Option<Arc<wire_records::RecordResponse>>,
    pub(super) rewrite_ttl: Option<u32>,
    pub(super) ip_strategy: NativeDnsIpStrategy,
    pub(super) source: FrontendDnsSource,
    pub(super) server: Option<SocketAddr>,
    pub(super) raw_observed_expiry: Option<Instant>,
    pub(super) stale_hit: bool,
    pub(super) reverse_leaf: Option<(Box<str>, [u8; 32], u64)>,
    pub(super) dependency_failure: bool,
    pub(super) tls_auth_gen: Option<u64>,
    pub(super) evaluations: Vec<Arc<native::EvaluationTasks>>,
}

#[derive(Clone, Debug)]
pub struct FrontendDnsAnswer {
    pub addresses: Vec<IpAddr>,
    pub cnames: Vec<FrontendCname>,
    pub records: Option<Arc<wire_records::RecordResponse>>,
    pub rewrite_ttl: Option<u32>,
    pub ip_strategy: NativeDnsIpStrategy,
    /// None is an immutable static-host answer; upstream zero TTL expires now.
    pub valid_until: Option<Instant>,
    pub source: FrontendDnsSource,
    pub server: Option<SocketAddr>,
    pub rcode: u8,
    pub resolver_scope: crate::ResolverScope,
}

impl LookupResponse {
    pub(super) fn deliver(
        &self,
        result: Result<Vec<IpAddr>, LookupFailure>,
        metadata: FrontendDnsMetadata,
        valid_until: Option<Instant>,
        scope: Option<crate::ResolverScope>,
    ) -> bool {
        match self {
            Self::Legacy(response) => response.try_send(result).is_ok(),
            Self::Frontend {
                sender: response,
                downstream_edns,
            } => Self::deliver_frontend(response, *downstream_edns, result, metadata, valid_until, scope),
            Self::Record {
                sender: response,
                downstream_edns,
            } => Self::deliver_record(response, *downstream_edns, &result, metadata),
        }
    }

    fn deliver_frontend(
        response: &mpsc::Sender<Result<FrontendDnsAnswer, LookupFailure>>,
        downstream_edns: bool,
        result: Result<Vec<IpAddr>, LookupFailure>,
        mut metadata: FrontendDnsMetadata,
        valid_until: Option<Instant>,
        scope: Option<crate::ResolverScope>,
    ) -> bool {
        let Some(resolver_scope) = scope else {
            return false;
        };
        if result == Err(LookupFailure::EmptyFamilyIntersection) {
            metadata.source = FrontendDnsSource::Policy;
        }
        if !downstream_edns
            && let Some(rec) = metadata.records.as_mut()
            && rec.rcode > 15
        {
            let mut cloned = (**rec).clone();
            cloned.rcode = 2;
            *rec = Arc::new(cloned);
        }
        let result = match result {
            Ok(addresses) => Ok((addresses, 0)),
            Err(error) if metadata.dependency_failure => Err(error),
            Err(LookupFailure::ResponseCode(code)) => Ok((Vec::new(), code)),
            Err(LookupFailure::ExtendedResponseCode(_) | LookupFailure::SelfLoop) => {
                Ok((Vec::new(), 2))
            }
            Err(LookupFailure::EmptyResponse | LookupFailure::EmptyFamilyIntersection) => {
                Ok((Vec::new(), 0))
            }
            Err(error) => Err(error),
        };
        let result = result.map(|(addresses, rcode)| {
            let remaining = valid_until.map(|expires| {
                u32::try_from(expires.saturating_duration_since(Instant::now()).as_secs())
                    .unwrap_or(u32::MAX)
            });
            let mut cnames = metadata.cnames;
            for cname in &mut cnames {
                if let Some(remaining) = remaining {
                    cname.ttl = cname.ttl.min(remaining);
                }
            }
            FrontendDnsAnswer {
                addresses,
                cnames,
                records: metadata.records,
                rewrite_ttl: metadata.rewrite_ttl,
                ip_strategy: metadata.ip_strategy,
                valid_until,
                source: metadata.source,
                server: metadata.server,
                rcode,
                resolver_scope,
            }
        });
        response.try_send(result).is_ok()
    }

    fn deliver_record(
        response: &std_mpsc::SyncSender<Result<RecordLookupOutcome, LookupFailure>>,
        downstream_edns: bool,
        result: &Result<Vec<IpAddr>, LookupFailure>,
        mut metadata: FrontendDnsMetadata,
    ) -> bool {
        let payload = match result {
            Ok(_) => {
                let mut code = metadata.records.as_ref().map_or(0, |r| r.rcode);
                if !downstream_edns && code > 15 {
                    code = 2;
                    if let Some(rec) = metadata.records.as_mut() {
                        let mut cloned = (**rec).clone();
                        cloned.rcode = 2;
                        *rec = Arc::new(cloned);
                    }
                }
                Ok(RecordLookupOutcome {
                    rcode: code,
                    records: metadata.records,
                })
            }
            Err(LookupFailure::EmptyResponse | LookupFailure::EmptyFamilyIntersection) => {
                Ok(RecordLookupOutcome {
                    rcode: 0,
                    records: None,
                })
            }
            Err(LookupFailure::ResponseCode(code)) => Ok(RecordLookupOutcome {
                rcode: u16::from(*code),
                records: metadata.records,
            }),
            Err(LookupFailure::ExtendedResponseCode(code)) => {
                if downstream_edns {
                    Ok(RecordLookupOutcome {
                        rcode: *code,
                        records: metadata.records,
                    })
                } else {
                    Ok(RecordLookupOutcome {
                        rcode: 2,
                        records: None,
                    })
                }
            }
            Err(LookupFailure::SelfLoop) => Ok(RecordLookupOutcome {
                rcode: 2,
                records: None,
            }),
            Err(other) => Err(*other),
        };
        response.try_send(payload).is_ok()
    }
}

pub(super) struct FrontendRequestGuard {
    pub(super) state: Arc<RequestState>,
    pub(super) counters: Arc<SharedCounters>,
    pub(super) cancellation: CancellationToken,
}

impl FrontendRequestGuard {
    pub(super) fn fail(&self, failure: LookupFailure) -> LookupFailure {
        self.state.abandon(failure, &self.counters);
        failure
    }
}

impl Drop for FrontendRequestGuard {
    fn drop(&mut self) {
        // This token belongs to this command, never the Core/caller's shared
        // token. Dropping a frontend future also wakes its real owner I/O.
        self.cancellation.cancel();
        self.state.abandon(LookupFailure::Cancelled, &self.counters);
    }
}
pub(super) type DialResponse = std_mpsc::SyncSender<Result<TcpStream, LookupFailure>>;

#[derive(Clone)]
pub struct DnsIngress {
    pub source: Option<SocketAddr>,
    pub target_port: Option<u16>,
    pub network: Network,
    pub inbound: Option<Arc<InboundIdentity>>,
    pub client_subnet: Option<weneed_routing_core::IpPrefix>,
    pub dnssec_requested: bool,
    pub record: Option<wire_records::RecordQuestion>,
    pub source_rewritten: bool,
    pub process_owner:
        Arc<std::sync::OnceLock<Option<weneed_network_source::SocketProcessOwner>>>,
    pub inbound_user: Option<weneed_routing_core::OwnedInboundUser>,
    pub inbound_route_id: Option<u16>,
    pub sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    pub capture_domain: Option<Box<str>>,
}

#[derive(Default)]
pub(super) struct LookupRoute {
    pub(super) resolver: Option<DnsResolverId>,
    pub(super) options: DnsQueryOptions,
    pub(super) ingress: Option<DnsIngress>,
    pub(super) is_external_client_query: bool,
    pub(super) record: Option<wire_records::RecordQuestion>,
    pub(super) selected: Option<weneed_config_adapter::NativeDnsResolverPath>,
    pub(super) sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
}

pub(super) type ReverseLeafMap = HashMap<Box<str>, ([u8; 32], u64)>;

pub(super) enum OwnerCommand {
    Lookup {
        domain: Box<str>,
        query: ResolveQuery,
        route: Box<LookupRoute>,
        deadline: Instant,
        state: Arc<RequestState>,
        response: LookupResponse,
    },
    #[cfg(test)]
    Drain { drained: std_mpsc::SyncSender<()> },
    Dial {
        target: Destination,
        deadline: Instant,
        state: Arc<RequestState>,
        response: DialResponse,
    },
}

#[cfg(test)]
pub(super) struct PublicationTestHook {
    pub(super) reached: std_mpsc::SyncSender<()>,
    pub(super) release: Mutex<std_mpsc::Receiver<()>>,
}

pub(super) struct SharedOwner {
    pub(super) commands: mpsc::Sender<OwnerCommand>,
    pub(super) cancelled: AtomicBool,
    pub(super) cancellation: watch::Sender<bool>,
    pub(super) network_cancellation: CancellationToken,
    pub(super) publication: Mutex<()>,
    pub(super) doh_reconcile_dirty: AtomicBool,
    pub(super) doh_reconcile_notify: tokio::sync::Notify,
    #[cfg(test)]
    pub(super) publication_test_hook: Mutex<Option<Arc<PublicationTestHook>>>,
    pub(super) timeout: Duration,
    pub(super) counters: Arc<SharedCounters>,
    pub(super) log_runtime: std::sync::OnceLock<Arc<crate::LogRuntime>>,
    pub(super) local_ingress: Arc<loop_guard::LocalDnsIngressRegistry>,
    pub(super) active_reverse_leaves: Mutex<ReverseLeafMap>,
}

impl SharedOwner {
    pub(super) fn cancel(&self) {
        if self.is_cancelled() {
            return;
        }
        // This short gate is also held while an owner commits a completed
        // result, response and cache action. Once cancel returns, no result
        // that was still unpublished can cross that boundary.
        let _publication = lock_recover(&self.publication);
        if !self.is_cancelled() {
            // Publish the async wake before the atomic fast-path proof. Any
            // caller that observes `cancelled == true` may therefore return
            // knowing active I/O has already received the sticky signal.
            self.network_cancellation.cancel();
            self.cancellation.send_replace(true);
            self.cancelled.store(true, Ordering::Release);
        }
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    // Cancellation wakes the owner before the fast-path proof is stored.
    // Observers of a disconnected channel may run in that interval.
    pub(super) fn cancellation_requested(&self) -> bool {
        self.is_cancelled() || *self.cancellation.borrow()
    }

    #[cfg(test)]
    pub(super) fn pause_before_publication_for_test(&self) {
        let hook = lock_recover(&self.publication_test_hook).clone();
        if let Some(hook) = hook {
            hook.reached.send(()).unwrap();
            lock_recover(&hook.release).recv().unwrap();
        }
    }

    pub(super) fn reconcile_doh_scope(&self) {
        // This is a merged demand to re-read the current authority view, not a
        // caller-scope slot that a late request can overwrite. Notify stores a
        // permit while the owner is busy and wakes it when it is idle.
        self.doh_reconcile_dirty.store(true, Ordering::Release);
        self.doh_reconcile_notify.notify_one();
    }

    pub(super) fn admit_scoped(
        &self,
        command: OwnerCommand,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> Result<(), LookupFailure> {
        let result = self.admit(command);
        if resolver_scope.is_some() && matches!(&result, Err(LookupFailure::QueueFull)) {
            self.reconcile_doh_scope();
        }
        result
    }
    pub(super) fn submit_lookup(
        &self,
        domain: Box<str>,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, LookupFailure> {
        self.submit_lookup_with_context(domain, query, LookupRoute::default(), None)
    }

    pub(super) fn submit_lookup_with_context(
        &self,
        domain: Box<str>,
        query: ResolveQuery,
        route: LookupRoute,
        context: Option<LookupContext>,
    ) -> Result<Vec<IpAddr>, LookupFailure> {
        let started = Instant::now();
        let source_ip = route.ingress.as_ref().and_then(|i| i.source.map(|s| s.ip()));
        let qtype = dns_log_qtype(query, route.ingress.as_ref().and_then(|i| i.record.as_ref()));
        let log_domain = domain.clone();
        let mut state_for_log: Option<Arc<RequestState>> = None;
        let result = (|| {
            if self.is_cancelled() {
                saturating_increment(&self.counters.commands_rejected);
                saturating_increment(&self.counters.cancelled);
                return Err(LookupFailure::Cancelled);
            }
            if let Some(failure) = context.as_ref().and_then(LookupContext::failure) {
                if context
                    .as_ref()
                    .is_some_and(|context| context.resolver_scope.is_some())
                {
                    self.reconcile_doh_scope();
                }
                saturating_increment(&self.counters.commands_rejected);
                record_terminal_failure(Some(failure), &self.counters);
                return Err(failure);
            }
            let timeout = route.options.timeout.map_or(self.timeout, |value| value.max(self.timeout));
            let configured_deadline = Instant::now()
                .checked_add(timeout.min(MAX_DNS_COMMAND_TIMEOUT))
                .ok_or(LookupFailure::DeadlineExceeded)?;
            let deadline = context.as_ref().map_or(configured_deadline, |scope| {
                configured_deadline.min(scope.deadline)
            });
            let resolver_scope = context.as_ref().and_then(|context| context.resolver_scope);
            let state = Arc::new(RequestState::new(context));
            state_for_log = Some(Arc::clone(&state));
            let (response, receiver) = std_mpsc::sync_channel(1);
            let command = OwnerCommand::Lookup {
                domain,
                query,
                route: Box::new(route),
                deadline,
                state: Arc::clone(&state),
                response: LookupResponse::Legacy(response),
            };
            self.admit_scoped(command, resolver_scope)?;
            receive_until(&receiver, &state, deadline, self)
        })();
        if let Some(log) = self.log_runtime.get().filter(|l| l.dns_query_enabled()) {
            emit_legacy_dns_log(
                log,
                source_ip,
                &log_domain,
                qtype,
                state_for_log.as_deref(),
                &result,
                started.elapsed(),
            );
        }
        result
    }

    pub(super) fn submit_record_lookup(
        &self,
        domain: Box<str>,
        question: wire_records::RecordQuestion,
        resolver: Option<DnsResolverId>,
        context_deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> Result<RecordLookupOutcome, LookupFailure> {
        if self.is_cancelled() {
            return Err(LookupFailure::Cancelled);
        }
        let configured_deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(LookupFailure::DeadlineExceeded)?;
        let deadline = configured_deadline.min(context_deadline);
        let state = Arc::new(RequestState::new(Some(LookupContext {
            deadline,
            cancellation: cancellation.clone(),
            resolver_scope,
        })));
        let (response, receiver) = std_mpsc::sync_channel(1);
        let downstream_edns = question.edns;
        let command = OwnerCommand::Lookup {
            domain,
            query: ResolveQuery::BOTH,
            route: Box::new(LookupRoute {
                resolver,
                options: DnsQueryOptions::default(),
                ingress: None,
                is_external_client_query: false,
                record: Some(question),
                selected: None,
                sniff_protocol: None,
            }),
            deadline,
            state: Arc::clone(&state),
            response: LookupResponse::Record {
                sender: response,
                downstream_edns,
            },
        };
        self.admit_scoped(command, resolver_scope)?;
        receive_until(&receiver, &state, deadline, self)
    }

    pub(super) fn submit_dial(&self, target: Destination) -> Result<TcpStream, LookupFailure> {
        self.submit_dial_with_context(target, None)
    }

    pub(super) fn submit_dial_with_context(
        &self,
        target: Destination,
        context: Option<LookupContext>,
    ) -> Result<TcpStream, LookupFailure> {
        if self.is_cancelled() {
            saturating_increment(&self.counters.commands_rejected);
            saturating_increment(&self.counters.cancelled);
            return Err(LookupFailure::Cancelled);
        }
        if let Some(failure) = context.as_ref().and_then(LookupContext::failure) {
            if context
                .as_ref()
                .is_some_and(|context| context.resolver_scope.is_some())
            {
                self.reconcile_doh_scope();
            }
            saturating_increment(&self.counters.commands_rejected);
            record_terminal_failure(Some(failure), &self.counters);
            return Err(failure);
        }
        let configured_deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or(LookupFailure::DeadlineExceeded)?;
        let deadline = context.as_ref().map_or(configured_deadline, |scope| {
            configured_deadline.min(scope.deadline)
        });
        let resolver_scope = context.as_ref().and_then(|context| context.resolver_scope);
        let state = Arc::new(RequestState::new(context));
        let (response, receiver) = std_mpsc::sync_channel(1);
        let command = OwnerCommand::Dial {
            target,
            deadline,
            state: Arc::clone(&state),
            response,
        };
        self.admit_scoped(command, resolver_scope)?;
        receive_until(&receiver, &state, deadline, self)
    }

    pub(super) fn admit(&self, command: OwnerCommand) -> Result<(), LookupFailure> {
        match self.commands.try_send(command) {
            Ok(()) => {
                saturating_increment(&self.counters.commands_admitted);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                saturating_increment(&self.counters.commands_rejected);
                saturating_increment(&self.counters.queue_saturation);
                Err(LookupFailure::QueueFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                saturating_increment(&self.counters.commands_rejected);
                if self.cancellation_requested() {
                    saturating_increment(&self.counters.cancelled);
                    Err(LookupFailure::Cancelled)
                } else {
                    Err(LookupFailure::OwnerClosed)
                }
            }
        }
    }
}

pub(super) fn receive_until<T>(
    receiver: &std_mpsc::Receiver<Result<T, LookupFailure>>,
    state: &RequestState,
    deadline: Instant,
    shared: &SharedOwner,
) -> Result<T, LookupFailure> {
    // Network work owns `deadline`. The extra fixed interval is only a bounded
    // cross-thread publication grace so an owner that resolves the A/AAAA
    // deadline race can publish a valid partial result without extending any
    // socket operation.
    let publication_deadline = deadline.checked_add(CANCELLATION_BOUND).unwrap_or(deadline);
    loop {
        if let Some(failure) = request_failure(shared, state)
            && state.abandon(failure, &shared.counters)
        {
            return Err(failure);
        }
        let now = Instant::now();
        if now >= publication_deadline {
            let failure = request_failure(shared, state).unwrap_or(LookupFailure::DeadlineExceeded);
            if state.abandon(failure, &shared.counters) {
                return Err(failure);
            }
            if state.completed() {
                return receiver
                    .recv_timeout(CANCELLATION_BOUND)
                    .unwrap_or(Err(LookupFailure::OwnerClosed));
            }
            return Err(request_failure(shared, state).unwrap_or(LookupFailure::OwnerClosed));
        }
        let phase_deadline = if now < deadline {
            deadline
        } else {
            publication_deadline
        };
        let remaining = phase_deadline.saturating_duration_since(now);
        let wait = remaining.min(Duration::from_millis(10));
        match receiver.recv_timeout(wait) {
            Ok(result) => return result,
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                if state.completed() {
                    match receiver.recv_timeout(CANCELLATION_BOUND) {
                        Ok(result) => return result,
                        Err(_) => return Err(LookupFailure::OwnerClosed),
                    }
                }
            }
            Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                let failure = request_failure(shared, state).unwrap_or(LookupFailure::OwnerClosed);
                state.abandon(failure, &shared.counters);
                return Err(failure);
            }
        }
    }
}

