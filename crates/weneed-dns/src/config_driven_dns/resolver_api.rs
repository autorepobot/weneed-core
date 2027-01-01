// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

/// Synchronous resolver handle backed only by the configured owner.
#[derive(Clone)]
pub struct ConfiguredDnsResolver {
    pub(super) shared: Arc<SharedOwner>,
    pub(super) native: Option<Arc<native::PreparedNativeDns>>,
}

pub enum FrontendDnsPolicy<'a> {
    Rcode(u8),
    Drop,
    Predefined(&'a weneed_config_adapter::NativeDnsPredefined, NativeDnsQueryPolicy),
    Resolver(weneed_config_adapter::NativeDnsResolverPath),
    EvaluateRules,
}

struct FrontendLookupRoute {
    ingress: Option<DnsIngress>,
    is_external_client_query: bool,
    selected: Option<weneed_config_adapter::NativeDnsResolverPath>,
}

impl ConfiguredDnsResolver {
    pub fn set_log_runtime(&self, log_runtime: Arc<crate::LogRuntime>) {
        let _ = self.shared.log_runtime.set(log_runtime);
    }

    #[must_use]
    pub fn fake_ip_registry(&self) -> Option<&Arc<fake_ip::FakeIpRegistry>> {
        self.native.as_deref().and_then(|n| n.fake_ip.as_ref())
    }

    #[must_use]
    pub fn shared_route_env(&self) -> Option<&Arc<weneed_routing_core::SharedRouteEnv>> {
        self.native.as_deref().map(|n| n.plan.shared_route_env())
    }

    pub fn register_dynamic_local_ingress(&self, addrs: &[SocketAddr]) {
        for &addr in addrs {
            self.shared.local_ingress.register_dynamic_ingress(addr);
        }
    }

    #[must_use]
    pub fn local_ingress_registry(&self) -> &Arc<loop_guard::LocalDnsIngressRegistry> {
        &self.shared.local_ingress
    }

    #[must_use]
    pub fn capture_domain_for_inbound(&self, inbound_tag: &str) -> Option<Box<str>> {
        self.shared.local_ingress.capture_domain_for_inbound(inbound_tag)
    }

    #[must_use]
    pub fn is_reverse_leaf_active(
        &self,
        tag: &str,
        digest: Option<[u8; 32]>,
        leaf_gen: u64,
        current_scope: Option<crate::ResolverScope>,
    ) -> bool {
        let Some(prepared) = self.native.as_deref() else {
            return false;
        };
        let found = prepared
            .plan
            .resolvers()
            .enumerate()
            .find(|(idx, _)| prepared.plan.resolver_tag(*idx) == tag);
        let expected_digest = if let Some((idx, kind)) = found {
            let exp_digest = prepared.plan.resolver_identity_digest(idx).unwrap_or([0; 32]);
            if digest.is_some_and(|d| d != exp_digest) {
                return false;
            }
            let unix_path = match kind {
                NativeDnsResolverKind::Tcp { server, .. }
                | NativeDnsResolverKind::Tls { server, .. }
                | NativeDnsResolverKind::Udp { server, .. }
                | NativeDnsResolverKind::Quic { server, .. } => server.unix_path(),
                NativeDnsResolverKind::Http(h) | NativeDnsResolverKind::Http2c(h) => {
                    h.server.unix_path()
                }
                NativeDnsResolverKind::Https(h) | NativeDnsResolverKind::Http3(h) => {
                    h.http.server.unix_path()
                }
                _ => None,
            };
            if let Some(path) = unix_path
                && self.shared.local_ingress.unix_peer_generation(path) != leaf_gen
            {
                return false;
            }
            #[cfg(target_os = "linux")]
            if matches!(kind, NativeDnsResolverKind::Resolved(_))
                && let Some(state) = prepared
                    .resolved_states
                    .get(idx)
                    .and_then(Option::as_ref)
                && let Some(scope) = current_scope
            {
                let scope_gen = scope.resolver_version() ^ scope.path_version();
                if (scope_gen ^ state.current_generation()) != leaf_gen {
                    return false;
                }
            }
            if matches!(
                kind,
                NativeDnsResolverKind::System(_) | NativeDnsResolverKind::Mdns(_)
            ) && let Some(scope) = current_scope
                && (scope.resolver_version() ^ scope.path_version()) != leaf_gen
            {
                return false;
            }
            if let NativeDnsResolverKind::Hosts(table) = kind
                && table.generation() != leaf_gen
            {
                return false;
            }
            exp_digest
        } else if tag == "system" && digest == Some([0; 32]) && prepared.plan.resolvers().next().is_none() {
            if let Some(scope) = current_scope
                && (scope.resolver_version() ^ scope.path_version()) != leaf_gen
            {
                return false;
            }
            [0; 32]
        } else {
            return false;
        };

        let guard = lock_recover(&self.shared.active_reverse_leaves);
        if let Some(&(active_digest, active_gen)) = guard.get(tag) {
            active_digest == expected_digest && active_gen == leaf_gen
        } else {
            true
        }
    }

    #[must_use]
    pub fn frontend_policy(
        &self,
        domain: &DomainName,
        ingress: &DnsIngress,
        query_type: u16,
    ) -> Option<FrontendDnsPolicy<'_>> {
        Some(self.native.as_ref()?.frontend_policy(domain, ingress, query_type))
    }

    pub(crate) async fn frontend_policy_before(
        &self,
        domain: &DomainName,
        ingress: &DnsIngress,
        query_type: u16,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Option<FrontendDnsPolicy<'_>>, LookupFailure> {
        let Some(native) = &self.native else {
            return Ok(None);
        };
        if native.plan.evaluates_responses()
            && !weneed_config_adapter::is_ddr_query(domain.as_str(), query_type)
        {
            return Ok(Some(FrontendDnsPolicy::EvaluateRules));
        }
        if cancel.is_cancelled() {
            return Err(LookupFailure::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(LookupFailure::DeadlineExceeded);
        }
        let host = match native.plan.shared_route_env().begin_dns_host_read() {
            None => None,
            Some(weneed_routing_core::HostNetworkRead::Ready(view)) => Some(view),
            Some(weneed_routing_core::HostNetworkRead::Pending(wait)) => {
                let value = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(LookupFailure::Cancelled),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(LookupFailure::DeadlineExceeded),
                    value = wait => value,
                };
                Some(value)
            }
        };
        Ok(Some(native.frontend_with_host(domain, ingress, query_type, host.as_deref())))
    }

    /// Nonblocking DNS frontend request on the same bounded configured owner.
    /// Dropping this future abandons publication without detaching legacy work.
    ///
    /// # Errors
    ///
    /// Returns [`LookupFailure`] when cancelled, expired, rejected by admission bounds,
    /// or when the owner closes before delivering an answer.
    #[allow(
        clippy::too_many_arguments,
        reason = "public async frontend lookup API preserves stable signature for runtime and TUN callers"
    )]
    pub async fn lookup_frontend_with_context(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: crate::ResolverScope,
        ingress: Option<DnsIngress>,
        selected: Option<weneed_config_adapter::NativeDnsResolverPath>,
    ) -> Result<FrontendDnsAnswer, LookupFailure> {
        let is_external_client_query = ingress.is_some();
        self.lookup_frontend_internal(
            domain,
            query,
            deadline,
            cancellation,
            resolver_scope,
            FrontendLookupRoute {
                ingress,
                is_external_client_query,
                selected,
            },
        )
        .await
    }

    /// Nonblocking DNS frontend request explicitly marked as an external client query (`externalClientQuery = true`).
    ///
    /// # Errors
    ///
    /// Returns [`LookupFailure`] when cancelled, expired, rejected by admission bounds,
    /// or when the owner closes before delivering an answer.
    #[allow(
        clippy::too_many_arguments,
        reason = "public async frontend lookup API preserves explicit external client query context"
    )]
    pub async fn lookup_frontend_external_with_context(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: crate::ResolverScope,
        ingress: DnsIngress,
        selected: Option<weneed_config_adapter::NativeDnsResolverPath>,
    ) -> Result<FrontendDnsAnswer, LookupFailure> {
        self.lookup_frontend_internal(
            domain,
            query,
            deadline,
            cancellation,
            resolver_scope,
            FrontendLookupRoute {
                ingress: Some(ingress),
                is_external_client_query: true,
                selected,
            },
        )
        .await
    }

    async fn lookup_frontend_internal(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: crate::ResolverScope,
        route: FrontendLookupRoute,
    ) -> Result<FrontendDnsAnswer, LookupFailure> {
        let FrontendLookupRoute {
            ingress,
            is_external_client_query,
            selected,
        } = route;
        let started = Instant::now();
        let source_ip = ingress.as_ref().and_then(|i| i.source.map(|s| s.ip()));
        let qtype = dns_log_qtype(query, ingress.as_ref().and_then(|i| i.record.as_ref()));
        let result: Result<FrontendDnsAnswer, LookupFailure> = async {
            if self.shared.is_cancelled() || cancellation.is_cancelled() {
                saturating_increment(&self.shared.counters.commands_rejected);
                saturating_increment(&self.shared.counters.cancelled);
                return Err(LookupFailure::Cancelled);
            }
            let deadline = deadline.min(
                Instant::now()
                    .checked_add(self.shared.timeout)
                    .unwrap_or(deadline),
            );
            if Instant::now() >= deadline {
                saturating_increment(&self.shared.counters.commands_rejected);
                saturating_increment(&self.shared.counters.timeouts);
                return Err(LookupFailure::DeadlineExceeded);
            }
            let request_cancellation = CancellationToken::new();
            let state = Arc::new(RequestState::new(Some(LookupContext {
                deadline,
                cancellation: request_cancellation.clone(),
                resolver_scope: Some(resolver_scope),
            })));
            let (response, mut receiver) = mpsc::channel(1);
            let downstream_edns = ingress
                .as_ref()
                .and_then(|item| item.record.as_ref())
                .is_some_and(|record| record.edns);
            self.shared.admit_scoped(
                OwnerCommand::Lookup {
                    domain: domain.as_str().into(),
                    query,
                    route: Box::new(LookupRoute {
                        resolver: None,
                        options: DnsQueryOptions::default(),
                        sniff_protocol: ingress.as_ref().and_then(|i| i.sniff_protocol),
                        ingress,
                        is_external_client_query,
                        record: None,
                        selected,
                    }),
                    deadline,
                    state: Arc::clone(&state),
                    response: LookupResponse::Frontend {
                        sender: response,
                        downstream_edns,
                    },
                },
                Some(resolver_scope),
            )?;
            let guard = FrontendRequestGuard {
                state,
                counters: Arc::clone(&self.shared.counters),
                cancellation: request_cancellation,
            };
            let mut owner_cancellation = self.shared.cancellation.subscribe();
            if *owner_cancellation.borrow() {
                return Err(guard.fail(LookupFailure::Cancelled));
            }
            tokio::select! {
                biased;
                result = receiver.recv() => result.unwrap_or_else(|| {
                    // A response, if present, wins. A closed channel alone
                    // must not hide a simultaneous caller or owner cancellation.
                    let failure = if cancellation.is_cancelled() {
                        LookupFailure::Cancelled
                    } else {
                        request_failure(&self.shared, &guard.state).unwrap_or(LookupFailure::OwnerClosed)
                    };
                    Err(guard.fail(failure))
                }),
                () = cancellation.cancelled() => Err(guard.fail(LookupFailure::Cancelled)),
                _ = owner_cancellation.changed() => Err(guard.fail(LookupFailure::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => Err(guard.fail(LookupFailure::DeadlineExceeded)),
            }
        }
        .await;
        if let Some(log) = self.shared.log_runtime.get().filter(|l| l.dns_query_enabled()) {
            emit_frontend_dns_log(log, source_ip, domain.as_str(), qtype, &result, started.elapsed());
        }
        result
    }
    /// Resolves with one caller deadline and cancellation scope on the existing owner.
    ///
    /// The earlier caller/configured deadline governs I/O. Cancelling this call
    /// never cancels other requests or the shared owner. A request abandoned
    /// before publication cannot deliver a result or update DNS caches.
    ///
    /// # Errors
    /// Returns the existing stable DNS failures, including caller cancellation,
    /// deadline expiry, or bounded admission failure.
    pub fn lookup_with_context(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_context_scoped(domain, query, deadline, cancellation, None)
    }

    /// Resolves with caller context and an optional resolver scope.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on cancellation, deadline expiry, admission failure, or upstream error.
    pub fn lookup_with_context_scoped(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_context_selected(
            domain, query, None, deadline, cancellation, resolver_scope,
        )
    }

    /// Resolves with caller context, an optional explicit resolver, and an optional resolver scope.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on cancellation, deadline expiry, admission failure, or upstream error.
    pub fn lookup_with_context_selected(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        resolver: Option<DnsResolverId>,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_query_options(domain, query, resolver, DnsQueryOptions::default(), deadline, cancellation, resolver_scope)
    }

    /// Resolves with explicit query options, caller context, and optional resolver scope.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on cancellation, deadline expiry, admission failure, or upstream error.
    #[allow(
        clippy::too_many_arguments,
        reason = "public DNS lookup API with explicit query options preserves stable signature"
    )]
    pub fn lookup_with_query_options(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        resolver: Option<DnsResolverId>,
        options: DnsQueryOptions,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_query_options_and_ingress(
            domain,
            query,
            resolver,
            options,
            None,
            deadline,
            cancellation,
            resolver_scope,
        )
    }

    /// Resolves with explicit query options, optional source ingress context (for `dns.rules[].when.*`),
    /// caller context, and optional resolver scope. Always sets `is_external_client_query = false`.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on cancellation, deadline expiry, admission failure, or upstream error.
    #[allow(
        clippy::too_many_arguments,
        reason = "public DNS lookup API with explicit query options and source ingress preserves stable signature"
    )]
    pub fn lookup_with_query_options_and_ingress(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        resolver: Option<DnsResolverId>,
        options: DnsQueryOptions,
        ingress: Option<DnsIngress>,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        let sniff_protocol = ingress.as_ref().and_then(|i| i.sniff_protocol);
        self.shared
            .submit_lookup_with_context(
                domain.as_str().into(),
                query,
                LookupRoute {
                    resolver,
                    options,
                    ingress,
                    is_external_client_query: false,
                    sniff_protocol,
                    ..LookupRoute::default()
                },
                Some(LookupContext {
                    deadline,
                    cancellation: cancellation.clone(),
                    resolver_scope,
                }),
            )
            .map_err(LookupFailure::scoped_resolve_error)
    }

    /// Resolves a domain for remote rule-set bootstrap: unloaded
    /// dynamic rule sets evaluate to `Truth::Unknown`, and any future `fakeIp`
    /// action is skipped on this path.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on cancellation, deadline expiry, admission failure, or upstream error.
    pub fn lookup_bootstrap(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
        resolver: Option<DnsResolverId>,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_query_options(
            domain,
            query,
            resolver,
            DnsQueryOptions::default(),
            deadline,
            cancellation,
            None,
        )
    }

    /// Queries internal `TYPE=65` `HTTPS` RRs for client ECH without enabling `fakeIp`.
    pub fn lookup_https_ech_records(
        &self,
        domain: &DomainName,
        resolver: Option<DnsResolverId>,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> crate::live_reload::HttpsEchLookupOutcome {
        if self.native.is_none() {
            return crate::live_reload::HttpsEchLookupOutcome::Failed;
        }
        let canonical = normalize_query_domain(domain.as_str());
        let mut name = Vec::new();
        if encode_name(&canonical, &mut name).is_err() {
            return crate::live_reload::HttpsEchLookupOutcome::Failed;
        }
        let question = wire_records::RecordQuestion {
            name: name.into_boxed_slice(),
            kind: 65,
            class: 1,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data_requested: false,
            edns: true,
            dnssec_ok: false,
            client_subnet: None,
            non_simple: false,
            edns_options: None,
        };
        match self.shared.submit_record_lookup(
            canonical.into_boxed_str(),
            question,
            resolver,
            deadline,
            cancellation,
            resolver_scope,
        ) {
            Ok(outcome) => match outcome.rcode {
                0 => {
                    let configs = outcome
                        .records
                        .as_deref()
                        .map_or_else(Vec::new, parse_https_ech_configs);
                    if configs.is_empty() {
                        crate::live_reload::HttpsEchLookupOutcome::NoRecord
                    } else {
                        crate::live_reload::HttpsEchLookupOutcome::Configs(configs)
                    }
                }
                3 => crate::live_reload::HttpsEchLookupOutcome::NoRecord,
                _ => crate::live_reload::HttpsEchLookupOutcome::Failed,
            },
            Err(LookupFailure::EmptyResponse | LookupFailure::ResponseCode(0 | 3)) => {
                crate::live_reload::HttpsEchLookupOutcome::NoRecord
            }
            Err(_) => crate::live_reload::HttpsEchLookupOutcome::Failed,
        }
    }

    /// Queries raw resource records (`SRV` / `TXT` / `AAAA`) for `outbound[].server.discovery`
    /// via `domainResolver` or built-in DNS without enabling `fakeIp`.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] on cancellation, deadline expiry, missing native DNS engine,
    /// invalid query domain, empty response, or upstream lookup failure.
    pub fn lookup_discovery_records(
        &self,
        domain: &DomainName,
        qtype: u16,
        resolver: Option<DnsResolverId>,
        deadline: Instant,
        cancellation: &CancellationToken,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> Result<DiscoveryRecordLookup, ResolveError> {
        if cancellation.is_cancelled() {
            return Err(ResolveError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(ResolveError::failed(
                "server discovery lookup exceeded its deadline",
            ));
        }
        if self.native.is_none() {
            return Err(ResolveError::failed(
                "configured native DNS engine is required for server discovery",
            ));
        }
        let canonical = normalize_query_domain(domain.as_str());
        let mut name = Vec::new();
        if encode_name(&canonical, &mut name).is_err() {
            return Err(ResolveError::failed("invalid discovery recordName"));
        }
        let question = wire_records::RecordQuestion {
            name: name.into_boxed_slice(),
            kind: qtype,
            class: 1,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data_requested: false,
            edns: true,
            dnssec_ok: false,
            client_subnet: None,
            non_simple: false,
            edns_options: None,
        };
        match self.shared.submit_record_lookup(
            canonical.into_boxed_str(),
            question,
            resolver,
            deadline,
            cancellation,
            resolver_scope,
        ) {
            Ok(outcome) => Ok(DiscoveryRecordLookup {
                rcode: outcome.rcode,
                records: outcome.records,
            }),
            Err(LookupFailure::ResponseCode(rcode)) => Ok(DiscoveryRecordLookup {
                rcode: u16::from(rcode),
                records: None,
            }),
            Err(LookupFailure::EmptyResponse) => Err(ResolveError::EmptyResponse),
            Err(LookupFailure::Cancelled) => Err(ResolveError::Cancelled),
            Err(other) => Err(ResolveError::failed(format!(
                "server discovery lookup failed: {other:?}"
            ))),
        }
    }
}

pub(super) fn parse_https_ech_configs(records: &wire_records::RecordResponse) -> Vec<Vec<u8>> {
    let mut candidates: Vec<(u16, Vec<u8>)> = Vec::new();
    for rr in &records.sections[0] {
        if rr.kind != 65 || rr.class != 1 || rr.rdata.len() < 3 {
            continue;
        }
        let rdata = &rr.rdata;
        let Some(prio_bytes) = rdata.first_chunk::<2>() else {
            continue;
        };
        let priority = u16::from_be_bytes(*prio_bytes);
        if priority == 0 {
            continue;
        }
        let mut pos = 2usize;
        let valid_target = loop {
            let Some(&label_len) = rdata.get(pos) else {
                break false;
            };
            pos += 1;
            if label_len == 0 {
                break true;
            }
            if label_len > 63 || pos.saturating_add(usize::from(label_len)) > rdata.len() {
                break false;
            }
            pos += usize::from(label_len);
        };
        if !valid_target {
            continue;
        }
        while let Some(header) = pos
            .checked_add(4)
            .and_then(|end| rdata.get(pos..end))
            .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        {
            let key = u16::from_be_bytes([header[0], header[1]]);
            let val_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
            pos += 4;
            let Some(val) = pos.checked_add(val_len).and_then(|end| rdata.get(pos..end)) else {
                break;
            };
            pos += val_len;
            if key == 5 && weneed_config_adapter::parse_ech_config_list_public_names(val).is_ok() {
                candidates.push((priority, val.to_vec()));
            }
        }
    }
    candidates.sort_by_key(|(priority, _)| *priority);
    candidates.into_iter().map(|(_, bytes)| bytes).collect()
}

impl crate::live_reload::DnsEchLookupBackend for ConfiguredDnsResolver {
    fn lookup_https_ech_configs(
        &self,
        domain: &DomainName,
        resolver: Option<DnsResolverId>,
        deadline: Instant,
        resolver_scope: Option<crate::ResolverScope>,
    ) -> crate::live_reload::HttpsEchLookupOutcome {
        let cancellation = CancellationToken::new();
        self.lookup_https_ech_records(domain, resolver, deadline, &cancellation, resolver_scope)
    }
}

impl fmt::Debug for ConfiguredDnsResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConfiguredDnsResolver")
    }
}

impl Resolver for ConfiguredDnsResolver {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.shared
            .submit_lookup(domain.as_str().into(), query)
            .map_err(LookupFailure::resolve_error)
    }

    fn lookup_named(
        &self,
        resolver: DnsResolverId,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.lookup_with_options(Some(resolver), domain, query, DnsQueryOptions::default())
    }

    fn lookup_with_options(
        &self, resolver: Option<DnsResolverId>, domain: &DomainName, query: ResolveQuery, options: DnsQueryOptions,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.shared
            .submit_lookup_with_context(
                domain.as_str().into(), query, LookupRoute { resolver, options, ..LookupRoute::default() }, None,
            )
            .map_err(LookupFailure::scoped_resolve_error)
    }
}

impl ConfiguredDnsResolver {
    /// Cancels the underlying configured network owner (used by runtime trait bridges).
    pub fn cancel_owner(&self) {
        self.shared.cancel();
    }
}

/// Synchronous TCP dialer that never delegates domains to the operating system.
#[derive(Clone)]
pub struct ConfiguredTcpDialer {
    pub(super) shared: Arc<SharedOwner>,
}

impl ConfiguredTcpDialer {
    /// Resolves and connects under one caller deadline and cancellation scope.
    ///
    /// # Errors
    /// Returns a stable configured dial failure. Cancellation that wins before
    /// publication discards the result socket without delivering it to the caller.
    pub fn dial_with_context(
        &self,
        target: &Destination,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<TcpStream, DialError> {
        self.shared
            .submit_dial_with_context(
                target.clone(),
                Some(LookupContext {
                    deadline,
                    cancellation: cancellation.clone(),
                    resolver_scope: None,
                }),
            )
            .map_err(LookupFailure::scoped_dial_error)
    }
}

impl fmt::Debug for ConfiguredTcpDialer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConfiguredTcpDialer")
    }
}

impl Dialer for ConfiguredTcpDialer {
    type Connection = TcpStream;

    fn dial(&self, target: &Destination) -> Result<Self::Connection, DialError> {
        self.shared
            .submit_dial(target.clone())
            .map_err(LookupFailure::dial_error)
    }
}

impl ConfiguredTcpDialer {
    /// Cancels the underlying configured network owner (used by runtime trait bridges).
    pub fn cancel_owner(&self) {
        self.shared.cancel();
    }
}

/// Stable failure resolving a Reality target through the same configured plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfiguredRealityTargetError {
    InvalidTarget,
    Cancelled,
    DeadlineExceeded,
    NoUpstream,
    Resolution,
    EmptyResponse,
}

impl fmt::Display for ConfiguredRealityTargetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidTarget => "Reality target is not a bounded TCP destination",
            Self::Cancelled => "Reality target resolution was cancelled",
            Self::DeadlineExceeded => "Reality target resolution exceeded its deadline",
            Self::NoUpstream => "Reality target has no configured resolution source",
            Self::Resolution => "Reality target configured-DNS resolution failed",
            Self::EmptyResponse => "Reality target configured-DNS resolution was empty",
        })
    }
}

impl Error for ConfiguredRealityTargetError {}

pub(super) enum FinishState {
    Running(Option<JoinHandle<ConfiguredNetworkReport>>),
    Joining,
    Done(Box<Result<ConfiguredNetworkReport, ConfiguredNetworkOwnerFailure>>),
}

pub(super) struct OwnerControl {
    pub(super) shared: Arc<SharedOwner>,
    pub(super) finish: Mutex<FinishState>,
    pub(super) finished: Condvar,
}

impl Drop for OwnerControl {
    fn drop(&mut self) {
        self.shared.cancel();
        let state = self
            .finish
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let FinishState::Running(join) = state
            && let Some(join) = join.take()
        {
            let _ = join.join();
        }
    }
}

/// Cloneable cancellation and explicit-join handle for the owner thread.
#[derive(Clone)]
pub struct ConfiguredNetworkOwner {
    pub(super) control: Arc<OwnerControl>,
}

/// Read-only owner observation. A retained observer cannot keep its worker alive.
#[derive(Clone)]
pub struct ConfiguredNetworkObserver {
    pub(super) control: Weak<OwnerControl>,
}

/// One bounded configured DNS owner; counters are observations, not I/O ACKs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfiguredNetworkOwnerSnapshot {
    pub queued_commands: usize,
    pub queue_capacity: usize,
    pub cancelled: bool,
    /// Unknown while another caller owns the join operation.
    pub worker_running: Option<bool>,
    pub worker_finished: Option<bool>,
    pub worker_joined: bool,
    pub worker_panicked: bool,
    /// Central owner storage, including lazily retained expired entries.
    pub answer_cache_retained_entries: usize,
    pub bootstrap_cache_retained_entries: usize,
    /// Endpoint history is retained separately from valid bootstrap entries.
    pub bootstrap_last_endpoint_sets: usize,
    pub report: ConfiguredNetworkReport,
}

impl ConfiguredNetworkObserver {
    #[must_use]
    pub fn snapshot(&self) -> Option<ConfiguredNetworkOwnerSnapshot> {
        let control = self.control.upgrade()?;
        let (running, finished, joined, panicked) = match &*lock_recover(&control.finish) {
            FinishState::Running(Some(worker)) => {
                let finished = worker.is_finished();
                (Some(!finished), Some(finished), false, false)
            }
            FinishState::Running(None) | FinishState::Joining => (None, None, false, false),
            FinishState::Done(result) => (Some(false), Some(true), true, result.is_err()),
        };
        let queue_capacity = control.shared.commands.max_capacity();
        Some(ConfiguredNetworkOwnerSnapshot {
            queued_commands: queue_capacity.saturating_sub(control.shared.commands.capacity()),
            queue_capacity,
            cancelled: control.shared.is_cancelled(),
            worker_running: running,
            worker_finished: finished,
            worker_joined: joined,
            worker_panicked: panicked,
            answer_cache_retained_entries: if joined {
                0
            } else {
                control
                    .shared
                    .counters
                    .answer_cache_retained_entries
                    .load(Ordering::Acquire)
            },
            bootstrap_cache_retained_entries: if joined {
                0
            } else {
                control
                    .shared
                    .counters
                    .bootstrap_cache_retained_entries
                    .load(Ordering::Acquire)
            },
            bootstrap_last_endpoint_sets: if joined {
                0
            } else {
                control
                    .shared
                    .counters
                    .bootstrap_last_endpoint_sets
                    .load(Ordering::Acquire)
            },
            report: control.shared.counters.snapshot(),
        })
    }
}

#[derive(Clone)]
pub struct ConfiguredNetworkCancellation {
    pub(super) shared: Weak<SharedOwner>,
}

impl ConfiguredNetworkCancellation {
    pub fn cancel(&self) {
        self.cancel_with_deadline(None);
    }

    /// Publish the first host deadline before waking the DNS owner. The
    /// owner can begin retiring its transports before anyone joins it.
    pub fn cancel_with_deadline(&self, deadline: Option<Instant>) {
        if let Some(shared) = self.shared.upgrade() {
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            if let Some(end) = deadline {
                let _ = shared.counters.quic_deadline.set(end);
            }
            #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
            let _ = deadline;
            shared.cancel();
        }
    }
}

impl fmt::Debug for ConfiguredNetworkOwner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConfiguredNetworkOwner")
    }
}

impl ConfiguredNetworkOwner {
    /// Cap DNS transport retirement by the host's remaining shutdown time.
    pub fn cancel_with_budget(&self, remaining: Duration) {
        self.cancellation_handle()
            .cancel_with_deadline(Instant::now().checked_add(remaining));
    }

    pub fn set_log_runtime(&self, log_runtime: Arc<crate::LogRuntime>) {
        let _ = self.control.shared.log_runtime.set(log_runtime);
    }

    #[must_use]
    pub fn observer(&self) -> ConfiguredNetworkObserver {
        ConfiguredNetworkObserver {
            control: Arc::downgrade(&self.control),
        }
    }

    #[must_use]
    pub fn cancellation_handle(&self) -> ConfiguredNetworkCancellation {
        ConfiguredNetworkCancellation {
            shared: Arc::downgrade(&self.control.shared),
        }
    }

    /// Sends one sticky, prompt, concurrent-idempotent cancellation signal.
    pub fn cancel(&self) {
        self.control.shared.cancel();
    }

    /// Cancels and joins exactly once. Concurrent callers receive the same result.
    ///
    /// # Errors
    ///
    /// Returns a stable category when the owner panicked.
    pub fn finish(&self) -> Result<ConfiguredNetworkReport, ConfiguredNetworkOwnerFailure> {
        self.cancel();
        let join = loop {
            let mut state = lock_recover(&self.control.finish);
            match &mut *state {
                FinishState::Running(join) => {
                    let join = join.take();
                    *state = FinishState::Joining;
                    break join;
                }
                FinishState::Joining => {
                    state = self
                        .control
                        .finished
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    drop(state);
                }
                FinishState::Done(result) => return result.as_ref().clone(),
            }
        };

        let result = join.map_or(Err(ConfiguredNetworkOwnerFailure::OwnerPanicked), |join| {
            join.join()
                .map(|_| self.control.shared.counters.snapshot())
                .map_err(|_| ConfiguredNetworkOwnerFailure::OwnerPanicked)
        });
        let mut state = lock_recover(&self.control.finish);
        *state = FinishState::Done(Box::new(result.clone()));
        self.control.finished.notify_all();
        result
    }
}

/// Concrete dependencies returned by [`spawn_configured_network`].
pub struct ConfiguredNetworkParts {
    pub resolver: ConfiguredDnsResolver,
    pub dialer: ConfiguredTcpDialer,
    pub owner: ConfiguredNetworkOwner,
    pub state_store: Option<Arc<state_store::StateStore>>,
}

impl fmt::Debug for ConfiguredNetworkParts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConfiguredNetworkParts")
    }
}

impl ConfiguredNetworkParts {
    /// Resolves a Reality target using these exact configured dependencies.
    ///
    /// # Errors
    ///
    /// Returns only a stable target or resolution category.
    pub fn resolve_reality_target(
        &self,
        target: &RealityTargetPlan,
    ) -> Result<SocketAddr, ConfiguredRealityTargetError> {
        resolve_reality_target(&self.resolver.shared, target)
    }
}

pub(super) fn resolve_reality_target(
    shared: &Arc<SharedOwner>,
    target: &RealityTargetPlan,
) -> Result<SocketAddr, ConfiguredRealityTargetError> {
    let RealityTargetPlan::Tcp { host, port } = target else {
        return Err(ConfiguredRealityTargetError::InvalidTarget);
    };
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(address, *port));
    }
    let domain =
        DomainName::new(host.clone()).map_err(|_| ConfiguredRealityTargetError::InvalidTarget)?;
    let addresses = shared
        .submit_lookup(domain.as_str().into(), ResolveQuery::BOTH)
        .map_err(|error| match error {
            LookupFailure::Cancelled => ConfiguredRealityTargetError::Cancelled,
            LookupFailure::DeadlineExceeded => ConfiguredRealityTargetError::DeadlineExceeded,
            LookupFailure::NoUpstream => ConfiguredRealityTargetError::NoUpstream,
            LookupFailure::EmptyResponse => ConfiguredRealityTargetError::EmptyResponse,
            _ => ConfiguredRealityTargetError::Resolution,
        })?;
    addresses
        .first()
        .copied()
        .map(|address| SocketAddr::new(address, *port))
        .ok_or(ConfiguredRealityTargetError::EmptyResponse)
}

/// Starts one named thread and current-thread Tokio owner for an effective plan.
///
/// # Errors
///
/// The function joins every partially started thread before returning failure.
pub fn spawn_configured_network(
    plan: &PreparedDnsPlan,
) -> Result<ConfiguredNetworkParts, ConfiguredNetworkSpawnError> {
    spawn_configured_network_with_platform(plan, PlatformNetwork::default())
}

/// Starts one configured-network owner with an explicit instance socket policy.
///
/// # Errors
///
/// Rejects missing DNS socket-purpose coverage before constructing a TLS
/// profile, owner thread, runtime, channel, or socket, then returns the same
/// bounded startup failures as [`spawn_configured_network`].
pub fn spawn_configured_network_with_platform(
    plan: &PreparedDnsPlan,
    platform: PlatformNetwork,
) -> Result<ConfiguredNetworkParts, ConfiguredNetworkSpawnError> {
    ConfiguredNetworkStartup::prepare(plan, platform)?.start()
}

/// Open the configured profile before the host activates any consumer of
/// persisted routing choices. No owner thread is running at this point.
pub struct ConfiguredNetworkStartup {
    plan: PreparedDnsPlan,
    doh_pool: Option<ConfiguredDohPool>,
    platform: PlatformNetwork,
    network_cancellation: CancellationToken,
    state: Option<Arc<state_store::StateStore>>,
    disk_cache: Option<disk_cache::DiskCache>,
}

impl ConfiguredNetworkStartup {
    /// # Errors
    /// Returns the validation, TLS, or profile failure before starting the owner.
    pub fn prepare(
        plan: &PreparedDnsPlan,
        platform: PlatformNetwork,
    ) -> Result<Self, ConfiguredNetworkSpawnError> {
        validate_configured_network_start(plan, &platform)?;
        let network_cancellation = CancellationToken::new();
        let live_reload = crate::live_reload::current_registry().or_else(|| plan.live_reload.clone());
        let doh_pool = plan
            .requires_doh_pool()
            .then(|| match &plan.doh_roots {
                Some(roots) => ConfiguredDohPool::from_roots_with_live_reload(
                    roots.as_ref().clone(),
                    DohTrustIdentity::ConfiguredPemRoots,
                    live_reload.as_ref(),
                    platform.clone(),
                    network_cancellation.clone(),
                ),
                None => ConfiguredDohPool::public_webpki_with_live_reload(
                    live_reload.as_ref(),
                    platform.clone(),
                    network_cancellation.clone(),
                ),
            })
            .transpose()
            .map_err(|_: DohPoolBuildError| ConfiguredNetworkSpawnError::DohTlsProfile)?;
        let (state, disk_cache) = open_native_state_and_cache(plan)?;
        Ok(Self {
            plan: plan.clone(),
            doh_pool,
            platform,
            network_cancellation,
            state,
            disk_cache,
        })
    }

    #[must_use]
    pub fn state_store(&self) -> Option<&Arc<state_store::StateStore>> {
        self.state.as_ref()
    }

    /// # Errors
    /// Returns the owner startup failure after joining a partially started thread.
    pub fn start(self) -> Result<ConfiguredNetworkParts, ConfiguredNetworkSpawnError> {
        spawn_configured_network_owned(self)
    }
}

pub(super) fn validate_configured_network_start(
    plan: &PreparedDnsPlan,
    platform: &PlatformNetwork,
) -> Result<(), ConfiguredNetworkSpawnError> {
    if !plan.is_effective() {
        return Err(ConfiguredNetworkSpawnError::InactivePlan);
    }
    if plan.requires_remote_dispatcher() && !plan.has_remote_dispatcher() {
        return Err(ConfiguredNetworkSpawnError::RemoteDispatcherUnavailable);
    }
    if !plan.detours_ready() {
        return Err(ConfiguredNetworkSpawnError::DetourUnavailable);
    }
    platform
        .validate_coverage(&plan.required_platform_purposes())
        .map_err(ConfiguredNetworkSpawnError::PlatformCoverage)
}

fn open_native_state_and_cache(
    plan: &PreparedDnsPlan,
) -> Result<(Option<Arc<state_store::StateStore>>, Option<disk_cache::DiskCache>), ConfiguredNetworkSpawnError> {
    let (state, disk_cache) = if let Some(native) = plan.native.as_deref()
        && let Some(settings) = native.state()
    {
        let state = state_store::open_or_reuse(settings)?;
        let disk_cache = settings
            .store_dns_cache()
            .then(|| {
                disk_cache::DiskCache::open(
                    state.directory(),
                    native.persistent_resolvers(&plan.servers),
                )
            })
            .transpose()
            .map_err(|_| ConfiguredNetworkSpawnError::StateCache)?
            .flatten();
        (Some(state), disk_cache)
    } else {
        (None, None)
    };
    if let Some(fake_ip) = plan.fake_ip_registry() {
        fake_ip.inherit_from_handoff();
        if let (Some(st), Some(settings)) =
            (state.as_ref(), plan.native.as_deref().and_then(|n| n.state()))
            && settings.store_fake_ip()
        {
            fake_ip.attach_disk_store(st.directory());
        }
    }
    Ok((state, disk_cache))
}

fn wait_owner_startup(
    startup_receiver: &std_mpsc::Receiver<Result<(), ConfiguredNetworkSpawnError>>,
    shared: &SharedOwner,
    join: JoinHandle<ConfiguredNetworkReport>,
) -> Result<JoinHandle<ConfiguredNetworkReport>, ConfiguredNetworkSpawnError> {
    match startup_receiver.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(())) => Ok(join),
        Ok(Err(error)) => {
            shared.cancel();
            let _ = join.join();
            Err(error)
        }
        Err(std_mpsc::RecvTimeoutError::Disconnected) => {
            shared.cancel();
            let _ = join.join();
            Err(ConfiguredNetworkSpawnError::StartupChannelClosed)
        }
        Err(std_mpsc::RecvTimeoutError::Timeout) => {
            shared.cancel();
            let _ = join.join();
            Err(ConfiguredNetworkSpawnError::StartupTimedOut)
        }
    }
}

fn spawn_configured_network_owned(
    startup: ConfiguredNetworkStartup,
) -> Result<ConfiguredNetworkParts, ConfiguredNetworkSpawnError> {
    let ConfiguredNetworkStartup {
        plan, doh_pool, platform, network_cancellation, state, disk_cache,
    } = startup;
    let (commands, command_receiver) = mpsc::channel(COMMAND_QUEUE_CAPACITY);
    let (cancellation, cancellation_receiver) = watch::channel(false);
    let counters = Arc::new(SharedCounters::default());
    let local_ingress = Arc::new(plan.native.as_deref().map_or_else(
        loop_guard::LocalDnsIngressRegistry::empty,
        |n| loop_guard::LocalDnsIngressRegistry::from_plan(&n.plan),
    ));
    loop_guard::register_active_ingress_registry(&local_ingress);
    let shared = Arc::new(SharedOwner {
        commands,
        cancelled: AtomicBool::new(false),
        cancellation,
        network_cancellation: network_cancellation.clone(),
        publication: Mutex::new(()),
        doh_reconcile_dirty: AtomicBool::new(false),
        doh_reconcile_notify: tokio::sync::Notify::new(),
        #[cfg(test)]
        publication_test_hook: Mutex::new(None),
        timeout: plan.query_timeout(),
        counters: Arc::clone(&counters),
        log_runtime: std::sync::OnceLock::new(),
        local_ingress,
        active_reverse_leaves: Mutex::new(HashMap::new()),
    });
    let owner_shared = Arc::clone(&shared);
    let state_for_thread = state.clone();
    let native = plan.native.clone();
    let prepared = plan;
    let (startup, startup_receiver) = std_mpsc::sync_channel(1);
    let join = thread::Builder::new()
        .name(OWNER_THREAD_NAME.to_owned())
        .spawn(move || {
            let _state = state_for_thread;
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            else {
                let _ = startup.send(Err(ConfiguredNetworkSpawnError::Runtime));
                return counters.snapshot();
            };
            #[cfg(target_os = "linux")]
            let resolved_dbus = if let Some(resolved_state) = prepared
                .native
                .as_deref()
                .and_then(native::PreparedNativeDns::active_resolved_state)
            {
                if let Ok(svc) = runtime.block_on(resolved_dbus::start_service(
                    resolved_state,
                    Arc::clone(&owner_shared),
                )) {
                    Some(svc)
                } else {
                    let _ = startup.send(Err(ConfiguredNetworkSpawnError::ResolvedDbus));
                    return counters.snapshot();
                }
            } else {
                None
            };
            if startup.send(Ok(())).is_err() {
                return counters.snapshot();
            }
            runtime.block_on(run_owner(OwnerLoopArgs {
                plan: prepared,
                commands: command_receiver,
                cancellation: cancellation_receiver,
                shared: owner_shared,
                doh_pool,
                platform,
                network_cancellation,
                disk_cache,
                #[cfg(target_os = "linux")]
                resolved_dbus,
            }))
        })
        .map_err(|_| ConfiguredNetworkSpawnError::OwnerThread)?;

    let join = wait_owner_startup(&startup_receiver, &shared, join)?;

    let owner = ConfiguredNetworkOwner {
        control: Arc::new(OwnerControl {
            shared: Arc::clone(&shared),
            finish: Mutex::new(FinishState::Running(Some(join))),
            finished: Condvar::new(),
        }),
    };
    Ok(ConfiguredNetworkParts {
        resolver: ConfiguredDnsResolver {
            shared: Arc::clone(&shared),
            native,
        },
        dialer: ConfiguredTcpDialer { shared },
        owner,
        state_store: state,
    })
}

pub(super) fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn dns_log_qtype(query: ResolveQuery, record: Option<&wire_records::RecordQuestion>) -> &'static str {
    if let Some(record) = record {
        return match record.kind {
            1 => "A",
            2 => "NS",
            5 => "CNAME",
            6 => "SOA",
            12 => "PTR",
            15 => "MX",
            16 => "TXT",
            28 => "AAAA",
            33 => "SRV",
            64 => "SVCB",
            65 => "HTTPS",
            255 => "ANY",
            _ => "OTHER",
        };
    }
    match (query.wants_ipv4(), query.wants_ipv6()) {
        (true, true) => "A+AAAA",
        (true, false) => "A",
        (false, true) => "AAAA",
        (false, false) => "NONE",
    }
}

pub(super) fn failure_for_rcode(code: u16) -> LookupFailure {
    if let Ok(short) = u8::try_from(code)
        && short <= 15
    {
        LookupFailure::ResponseCode(short)
    } else {
        LookupFailure::ExtendedResponseCode(code)
    }
}

pub(super) fn dns_rcode_label(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "RCODE",
    }
}

pub(super) fn lookup_failure_rcode(failure: &LookupFailure) -> &'static str {
    match failure {
        LookupFailure::ResponseCode(code) => dns_rcode_label(*code),
        LookupFailure::ExtendedResponseCode(16) => "BADVERS",
        LookupFailure::ExtendedResponseCode(_) => "EXTENDED",
        LookupFailure::SelfLoop => "SERVFAIL",
        LookupFailure::EmptyResponse | LookupFailure::EmptyFamilyIntersection => "NOERROR",
        LookupFailure::Cancelled => "CANCELLED",
        LookupFailure::DeadlineExceeded => "TIMEOUT",
        _ => "ERROR",
    }
}

pub(super) fn format_dns_upstream(source: FrontendDnsSource, server: Option<SocketAddr>) -> String {
    match source {
        FrontendDnsSource::StaticHosts => "hosts".to_owned(),
        FrontendDnsSource::Policy => "policy".to_owned(),
        FrontendDnsSource::Cache => server.map_or_else(|| "cache".to_owned(), |s| s.to_string()),
        FrontendDnsSource::Upstream => server.map_or_else(|| "upstream".to_owned(), |s| s.to_string()),
    }
}

pub(super) fn emit_frontend_dns_log(
    log: &crate::LogRuntime,
    source_ip: Option<IpAddr>,
    domain: &str,
    qtype: &str,
    result: &Result<FrontendDnsAnswer, LookupFailure>,
    elapsed: Duration,
) {
    match result {
        Ok(answer) => {
            let upstream = format_dns_upstream(answer.source, answer.server);
            let rcode = dns_rcode_label(answer.rcode);
            log.emit_dns_query(&crate::DnsQueryLogRecord {
                source_ip,
                domain,
                qtype,
                upstream: &upstream,
                rcode,
                cached: answer.source == FrontendDnsSource::Cache,
                elapsed,
            });
        }
        Err(err) => {
            log.emit_dns_query(&crate::DnsQueryLogRecord {
                source_ip,
                domain,
                qtype,
                upstream: "none",
                rcode: lookup_failure_rcode(err),
                cached: false,
                elapsed,
            });
        }
    }
}

pub(super) fn emit_legacy_dns_log(
    log: &crate::LogRuntime,
    source_ip: Option<IpAddr>,
    domain: &str,
    qtype: &str,
    state: Option<&RequestState>,
    result: &Result<Vec<IpAddr>, LookupFailure>,
    elapsed: Duration,
) {
    let meta = state.and_then(RequestState::take_delivery);
    let (cached, upstream, meta_rcode) = match meta {
        Some(meta) => (
            meta.source == FrontendDnsSource::Cache,
            format_dns_upstream(meta.source, meta.server),
            Some(meta.rcode),
        ),
        None => (false, "none".to_owned(), None),
    };
    let rcode = match result {
        Ok(_) => dns_rcode_label(meta_rcode.unwrap_or(0)),
        Err(err) => lookup_failure_rcode(err),
    };
    log.emit_dns_query(&crate::DnsQueryLogRecord {
        source_ip,
        domain,
        qtype,
        upstream: &upstream,
        rcode,
        cached,
        elapsed,
    });
}

