// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[derive(Clone, Copy)]
pub(super) enum EndpointQueryTransport<'a> {
    Classic,
    TcpLocal,
    TcpNative(&'a Arc<tcp::Client>),
    Http2Native(&'a native::https::Client),
    Http1Native(&'a native::http1::Client),
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    DoqNative(&'a native::doq::Client),
    #[cfg(feature = "transport-xhttp-h3")]
    Doh3Native(&'a native::doh3::Client),
    TcpRemote {
        dispatcher: &'a PreparedRemoteDispatcher,
        binding: Option<&'a RemoteRouteBinding>,
    },
    DohRemote {
        binding: &'a RemoteRouteBinding,
        context: &'a DohEndpointQueryContext,
    },
}

#[derive(Clone)]
pub(super) struct EndpointQueryIo<'a> {
    pub(super) deadline: Instant,
    pub(super) cancellation: watch::Receiver<bool>,
    pub(super) counters: Arc<SharedCounters>,
    pub(super) platform: &'a PlatformNetwork,
    pub(super) network_cancellation: &'a CancellationToken,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
    pub(super) extra: Option<&'a ServerDialExtra>,
}

pub enum DnsTcpTransportStream {
    Tcp(weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    Detour(Box<dyn crate::hooks::DnsAsyncStream>),
}

impl DnsTcpTransportStream {
    pub(super) fn local_tcp_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(stream) => stream
                .local_addr()
                .ok()
                .map(loop_guard::canonicalize_socket_addr),
            #[cfg(unix)]
            Self::Unix(_) => None,
            Self::Detour(_) => None,
        }
    }

    #[cfg(all(test, windows))]
    pub(super) fn used_tfo_syn_data(&self) -> bool {
        match self {
            Self::Tcp(stream) => stream.used_tfo_syn_data(),
            #[cfg(unix)]
            Self::Unix(_) => false,
            Self::Detour(_) => false,
        }
    }
}

impl tokio::io::AsyncRead for DnsTcpTransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            Self::Detour(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for DnsTcpTransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            Self::Detour(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            Self::Detour(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Self::Detour(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

type DnsTcpConnectOutput = (
    weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream,
    Option<crate::connection_budget::ConnectionPermit>,
    Option<crate::PathLease>,
);

struct SingleDnsTcpAttempt {
    platform: PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    endpoint: SocketAddr,
    bind_ip: Option<IpAddr>,
    deadline: Instant,
    network_cancellation: CancellationToken,
    cancellation: watch::Receiver<bool>,
    scope: Option<crate::ResolverScope>,
    is_fallback: bool,
}

struct NetworkSelectionTcpTarget {
    purpose: PlatformNetworkPurpose,
    endpoint: SocketAddr,
    bind_ip: Option<IpAddr>,
    deadline: Instant,
    network_cancellation: CancellationToken,
    cancellation: watch::Receiver<bool>,
    scope: Option<crate::ResolverScope>,
}

impl NetworkSelectionTcpTarget {
    fn attempt(&self, platform: PlatformNetwork, is_fallback: bool) -> SingleDnsTcpAttempt {
        SingleDnsTcpAttempt {
            platform,
            purpose: self.purpose,
            endpoint: self.endpoint,
            bind_ip: self.bind_ip,
            deadline: self.deadline,
            network_cancellation: self.network_cancellation.clone(),
            cancellation: self.cancellation.clone(),
            scope: self.scope,
            is_fallback,
        }
    }
}

async fn connect_single_dns_tcp_attempt(
    req: SingleDnsTcpAttempt,
) -> Result<(DnsTcpConnectOutput, bool), PlatformNetworkError> {
    let reservation = req.platform.reserve_outbound_socket()?;
    let anti_dpi = req.platform.effective_tcp_anti_dpi(false, None, None);
    let (socket, path_lease) = req
        .platform
        .connect_tcp_platform_for_query_scoped(
            req.purpose,
            req.endpoint,
            req.bind_ip,
            req.deadline,
            &req.network_cancellation,
            req.cancellation,
            req.scope,
            anti_dpi.is_some(),
        )
        .await?;
    let wrapped =
        weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream::wrap_platform(socket, anti_dpi);
    Ok(((wrapped, reservation, path_lease), req.is_fallback))
}

fn build_network_selection_plan(
    platform: &PlatformNetwork,
    primary: &[Box<str>],
    fallback: &[Box<str>],
    strategy: weneed_routing_core::NetworkSelectionStrategy,
    he_delay_ms: u64,
    fallback_delay_ms: u64,
) -> std::collections::VecDeque<(PlatformNetwork, bool, u64)> {
    use weneed_routing_core::NetworkSelectionStrategy;

    let mut plan = std::collections::VecDeque::with_capacity(primary.len() + fallback.len());
    for iface in primary {
        let stagger = if plan.is_empty() { 0 } else { he_delay_ms };
        plan.push_back((platform.with_interface_override(iface), false, stagger));
    }
    match strategy {
        NetworkSelectionStrategy::Hybrid | NetworkSelectionStrategy::Default => {
            for iface in fallback {
                let stagger = if plan.is_empty() { 0 } else { he_delay_ms };
                plan.push_back((platform.with_interface_override(iface), true, stagger));
            }
        }
        NetworkSelectionStrategy::Fallback => {
            for (fb_idx, iface) in fallback.iter().enumerate() {
                let stagger = if plan.is_empty() {
                    0
                } else if fb_idx == 0 {
                    fallback_delay_ms
                } else {
                    he_delay_ms
                };
                plan.push_back((platform.with_interface_override(iface), true, stagger));
            }
        }
    }
    plan
}

async fn race_network_selection_tcp(
    platform: &PlatformNetwork,
    mut queue: std::collections::VecDeque<(PlatformNetwork, bool, u64)>,
    target: &NetworkSelectionTcpTarget,
    strategy: weneed_routing_core::NetworkSelectionStrategy,
    max_concurrent: usize,
) -> Result<DnsTcpConnectOutput, PlatformNetworkError> {
    use weneed_routing_core::NetworkSelectionStrategy;

    let mut jobs = tokio::task::JoinSet::new();
    let mut first_err: Option<PlatformNetworkError> = None;
    let mut next_launch_at: Option<Instant> = None;

    loop {
        while jobs.len() < max_concurrent {
            let Some(front) = queue.front() else {
                break;
            };
            if jobs.is_empty() || front.2 == 0 {
                let Some((cand_platform, is_fb, _)) = queue.pop_front() else {
                    break;
                };
                jobs.spawn(connect_single_dns_tcp_attempt(
                    target.attempt(cand_platform, is_fb),
                ));
                next_launch_at = queue
                    .front()
                    .map(|next| Instant::now() + Duration::from_millis(next.2.max(1)));
            } else {
                if next_launch_at.is_none() {
                    next_launch_at =
                        Some(Instant::now() + Duration::from_millis(front.2.max(1)));
                }
                break;
            }
        }

        if jobs.is_empty() {
            break;
        }

        let sleep_until =
            next_launch_at.filter(|_| !queue.is_empty() && jobs.len() < max_concurrent);
        tokio::select! {
            biased;
            joined = jobs.join_next() => {
                match joined {
                    Some(Ok(Ok((output, is_fb)))) => {
                        jobs.shutdown().await;
                        if strategy == NetworkSelectionStrategy::Fallback {
                            platform.record_network_selection_fallback(is_fb);
                        }
                        return Ok(output);
                    }
                    Some(Ok(Err(err))) => {
                        if matches!(err, PlatformNetworkError::Cancelled) {
                            jobs.shutdown().await;
                            return Err(err);
                        }
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        // Accelerate next candidate launch immediately on failure.
                        if let Some((cand_platform, is_fb, _)) = queue.pop_front() {
                            jobs.spawn(connect_single_dns_tcp_attempt(
                                target.attempt(cand_platform, is_fb),
                            ));
                            next_launch_at = queue
                                .front()
                                .map(|next| Instant::now() + Duration::from_millis(next.2.max(1)));
                        }
                    }
                    Some(Err(_)) => {
                        if first_err.is_none() {
                            first_err = Some(PlatformNetworkError::Cancelled);
                        }
                    }
                    None => break,
                }
            }
            () = async {
                if let Some(at) = sleep_until {
                    tokio::time::sleep_until(at.into()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                next_launch_at = None;
                if jobs.len() < max_concurrent
                    && let Some((cand_platform, is_fb, _)) = queue.pop_front()
                {
                    jobs.spawn(connect_single_dns_tcp_attempt(
                        target.attempt(cand_platform, is_fb),
                    ));
                    next_launch_at = queue
                        .front()
                        .map(|next| Instant::now() + Duration::from_millis(next.2.max(1)));
                }
            }
        }
    }
    jobs.shutdown().await;
    Err(first_err.unwrap_or(PlatformNetworkError::PolicyDenied {
        reason: weneed_platform_net::PlatformPolicyError::InterfaceUnavailable,
    }))
}

/// Clamps a dial deadline to `platform.connect_timeout()` when configured.
pub(crate) fn effective_connect_deadline(
    deadline: Instant,
    platform: &PlatformNetwork,
) -> Instant {
    match platform.connect_timeout() {
        Some(timeout) => Instant::now()
            .checked_add(timeout)
            .map_or(deadline, |ct| deadline.min(ct)),
        None => deadline,
    }
}

pub(crate) struct DnsTcpConnectArgs<'a> {
    pub(crate) endpoint: SocketAddr,
    pub(crate) bind_ip: Option<IpAddr>,
    pub(crate) deadline: Instant,
    pub(crate) network_cancellation: &'a CancellationToken,
    pub(crate) cancellation: watch::Receiver<bool>,
    pub(crate) scope: Option<crate::ResolverScope>,
}

/// Connects a DNS TCP socket honoring resolver `dial.networkSelection` and TCP anti-DPI
/// (`tcpFragment`, `tlsSpoof`).
pub(crate) async fn connect_dns_tcp_with_network_selection(
    platform: &PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    args: DnsTcpConnectArgs<'_>,
) -> Result<DnsTcpConnectOutput, PlatformNetworkError> {
    use weneed_platform_net::platform_network::NetworkSelectionCandidates;
    use weneed_routing_core::NetworkSelectionStrategy;

    let DnsTcpConnectArgs {
        endpoint,
        bind_ip,
        deadline,
        network_cancellation,
        cancellation,
        scope,
    } = args;

    let connect_deadline = effective_connect_deadline(deadline, platform);
    let target = NetworkSelectionTcpTarget {
        purpose,
        endpoint,
        bind_ip,
        deadline: connect_deadline,
        network_cancellation: network_cancellation.clone(),
        cancellation,
        scope,
    };
    let candidates = platform.resolve_network_selection_interfaces(None, endpoint.ip());
    match candidates {
        NetworkSelectionCandidates::NoMatchingInterface => Err(PlatformNetworkError::PolicyDenied {
            reason: weneed_platform_net::PlatformPolicyError::InterfaceUnavailable,
        }),
        NetworkSelectionCandidates::NoneNeeded => {
            let (output, _) =
                connect_single_dns_tcp_attempt(target.attempt(platform.clone(), false)).await?;
            Ok(output)
        }
        NetworkSelectionCandidates::Ordered {
            primary,
            fallback,
            strategy,
            fallback_delay_ms,
        } => {
            let (_, he_delay_ms, _, max_concurrent) = platform.happy_eyeballs_settings();
            let max_concurrent = max_concurrent.max(1);
            if strategy == NetworkSelectionStrategy::Default {
                let chosen = primary.first().or_else(|| fallback.first());
                let chosen_platform = chosen.map_or_else(
                    || platform.clone(),
                    |iface| platform.with_interface_override(iface),
                );
                let (output, _) =
                    connect_single_dns_tcp_attempt(target.attempt(chosen_platform, false)).await?;
                return Ok(output);
            }
            let mut queue = build_network_selection_plan(
                platform,
                &primary,
                &fallback,
                strategy,
                he_delay_ms,
                fallback_delay_ms,
            );
            if queue.is_empty() {
                return Err(PlatformNetworkError::PolicyDenied {
                    reason: weneed_platform_net::PlatformPolicyError::InterfaceUnavailable,
                });
            }
            if queue.len() == 1
                && let Some((chosen_platform, is_fb, _)) = queue.pop_front()
            {
                let (output, _) =
                    connect_single_dns_tcp_attempt(target.attempt(chosen_platform, is_fb)).await?;
                if strategy == NetworkSelectionStrategy::Fallback {
                    platform.record_network_selection_fallback(is_fb);
                }
                return Ok(output);
            }
            race_network_selection_tcp(platform, queue, &target, strategy, max_concurrent).await
        }
    }
}

async fn open_prepared_detour(
    detour: &dyn crate::hooks::DnsDetourClient,
    domain: Option<&(Box<str>, u16)>,
    endpoint: SocketAddr,
    io: &EndpointQueryIo<'_>,
) -> Result<DnsTcpTransportStream, LookupFailure> {
    let literal;
    let (host, port) = if let Some((host, port)) = domain {
        (host.as_ref(), *port)
    } else {
        literal = endpoint.ip().to_canonical().to_string();
        (literal.as_str(), endpoint.port())
    };
    let deadline = effective_connect_deadline(io.deadline, io.platform);
    let dial = detour.dial_host_tcp(host, port, io.platform, deadline, io.network_cancellation);
    let stream = cancel_or_timeout(dial, deadline, &mut io.cancellation.clone())
        .await?
        .map_err(|_| LookupFailure::Network)?;
    Ok(DnsTcpTransportStream::Detour(stream))
}

pub(super) async fn connect_dns_tcp_transport(
    purpose: PlatformNetworkPurpose,
    endpoint: SocketAddr,
    io: &EndpointQueryIo<'_>,
    scope: Option<crate::ResolverScope>,
) -> Result<
    (
        DnsTcpTransportStream,
        Option<crate::connection_budget::ConnectionPermit>,
        Option<crate::PathLease>,
        u64,
        bool,
    ),
    LookupFailure,
> {
    if let Some(extra) = io.extra {
        if let Some(unix_path) = extra.unix_path.as_deref() {
            if let Some(ingress) = extra.local_ingress.as_ref()
                && ingress.screen_unix_upstream(unix_path) == loop_guard::EscapeProof::ProvenLocal
            {
                return Err(LookupFailure::SelfLoop);
            }
            #[cfg(unix)]
            {
                let connect_deadline = effective_connect_deadline(io.deadline, io.platform);
                let mut cancellation = io.cancellation.clone();
                let stream = cancel_or_timeout(
                    tokio::net::UnixStream::connect(unix_path),
                    connect_deadline,
                    &mut cancellation,
                )
                .await?
                .map_err(|_| LookupFailure::Network)?;
                let (unix_gen, trusted_peer_authenticated) =
                    if let Some((uid, gid, digest)) = extra.trusted_peer {
                        let ingress = extra
                            .local_ingress
                            .as_ref()
                            .ok_or(LookupFailure::RemoteBlocked)?;
                        let peer_gen = ingress
                            .verify_unix_trusted_peer(unix_path, &stream, uid, gid, digest)
                            .map_err(|_| LookupFailure::RemoteBlocked)?;
                        (peer_gen, true)
                    } else {
                        let peer_gen = extra
                            .local_ingress
                            .as_ref()
                            .map_or(0, |r| r.unix_peer_generation(unix_path));
                        (peer_gen, false)
                    };
                saturating_increment(&io.counters.configured_tcp_connects);
                return Ok((
                    DnsTcpTransportStream::Unix(stream),
                    None,
                    None,
                    unix_gen,
                    trusted_peer_authenticated,
                ));
            }
            #[cfg(not(unix))]
            {
                let _ = unix_path;
                return Err(LookupFailure::Network);
            }
        }
        if let Some(detour) = extra.detour_client.as_deref() {
            // Record the epoch before dialing. An in-flight change must never
            // return an old connection to the new selector's idle pool.
            let generation = detour.selection_epoch();
            let stream = open_prepared_detour(
                detour,
                extra.detour_domain.as_ref(),
                endpoint,
                io,
            )
            .await?;
            saturating_increment(&io.counters.configured_tcp_connects);
            return Ok((stream, None, None, generation, false));
        }
        if extra.detour_domain.is_some() {
            return Err(LookupFailure::RemoteBlocked);
        }
    }
    if io.platform.detour_index().is_some() && io.platform.tcp_detour_dialer().is_none() {
        return Err(LookupFailure::RemoteBlocked);
    }
    let bind_ip = io
        .extra
        .and_then(|e| e.bind_sources.for_address(endpoint.ip()));
    let connect_args = DnsTcpConnectArgs {
        endpoint, bind_ip, deadline: io.deadline,
        network_cancellation: io.network_cancellation, cancellation: io.cancellation.clone(), scope,
    };
    let (socket, reservation, path_lease) =
        connect_dns_tcp_with_network_selection(io.platform, purpose, connect_args)
            .await
            .map_err(map_platform_failure)?;
    saturating_increment(&io.counters.configured_tcp_connects);
    Ok((
        DnsTcpTransportStream::Tcp(socket),
        reservation,
        path_lease,
        0,
        false,
    ))
}

impl<'a> EndpointQueryTransport<'a> {
    pub(super) fn uses_authenticated_tls(self) -> bool {
        match self {
            Self::Classic | Self::TcpLocal | Self::TcpRemote { .. } => false,
            Self::TcpNative(client) => client.uses_authenticated_tls(),
            Self::Http2Native(client) => client.uses_authenticated_tls(),
            Self::Http1Native(client) => client.uses_authenticated_tls(),
            Self::DohRemote { .. } => true,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Self::DoqNative(client) => client.uses_authenticated_tls(),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Doh3Native(client) => client.uses_authenticated_tls(),
        }
    }

    pub(super) fn prepare(
        transport: PreparedDnsTransport,
        dispatcher: Option<&'a PreparedRemoteDispatcher>,
        binding: Option<&'a RemoteRouteBinding>,
        doh: Option<&'a DohEndpointQueryContext>,
    ) -> Result<Self, LookupFailure> {
        Ok(match transport {
            PreparedDnsTransport::Classic => Self::Classic,
            PreparedDnsTransport::TcpLocal => Self::TcpLocal,
            PreparedDnsTransport::DohLocal => return Err(LookupFailure::RemoteDispatchInvariant),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            PreparedDnsTransport::Doq => return Err(LookupFailure::RemoteDispatchInvariant),
            #[cfg(feature = "transport-xhttp-h3")]
            PreparedDnsTransport::Doh3 => return Err(LookupFailure::RemoteDispatchInvariant),
            PreparedDnsTransport::TcpRemote => Self::TcpRemote {
                dispatcher: dispatcher.ok_or(LookupFailure::RemoteDispatchInvariant)?,
                binding,
            },
            PreparedDnsTransport::DohRemote => {
                dispatcher.ok_or(LookupFailure::RemoteDispatchInvariant)?;
                Self::DohRemote {
                    binding: binding.ok_or(LookupFailure::RemoteDispatchInvariant)?,
                    context: doh.ok_or(LookupFailure::RemoteDispatchInvariant)?,
                }
            }
        })
    }
}

pub(super) async fn query_server_endpoint(
    transport: EndpointQueryTransport<'_>,
    query: &DnsQuery,
    endpoint: SocketAddr,
    io: EndpointQueryIo<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    match transport {
        EndpointQueryTransport::Classic => query_classic_endpoint(query, endpoint, &io).await,
        EndpointQueryTransport::TcpLocal => {
            query_configured_tcp_endpoint(query, endpoint, &io, None).await
        }
        EndpointQueryTransport::TcpNative(client) => {
            query_configured_tcp_endpoint(query, endpoint, &io, Some(client)).await
        }
        EndpointQueryTransport::Http2Native(client) => Box::pin(client.query(query, endpoint, &io)).await,
        EndpointQueryTransport::Http1Native(client) => Box::pin(client.query(query, endpoint, &io)).await,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        EndpointQueryTransport::DoqNative(client) => Box::pin(client.query(query, endpoint, &io)).await,
        #[cfg(feature = "transport-xhttp-h3")]
        EndpointQueryTransport::Doh3Native(client) => Box::pin(client.query(query, endpoint, &io)).await,
        EndpointQueryTransport::TcpRemote {
            dispatcher,
            binding,
        } => query_remote_tcp_endpoint(query, endpoint, dispatcher, binding, &io).await,
        EndpointQueryTransport::DohRemote { binding, context } => {
            Box::pin(query_remote_doh_endpoint(query, endpoint, binding, context, &io)).await
        }
    }
}

pub(super) async fn query_remote_doh_endpoint(
    query: &DnsQuery,
    endpoint: SocketAddr,
    binding: &RemoteRouteBinding,
    context: &DohEndpointQueryContext,
    io: &EndpointQueryIo<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let domain_endpoint = context.execution.endpoint.domain().is_some();
    if query.id != 0
        || context.execution.selected_endpoint != endpoint
        || context.execution.remote_binding != *binding
    {
        return Err(LookupFailure::RemoteDispatchInvariant);
    }
    let routed_endpoint = context.execution.routed_endpoint;
    saturating_increment(&io.counters.configured_tcp_queries);
    let key = DohConnectionKey {
        execution: context.execution.clone(),
        policy_id: context.policy_id,
        resolver_scope: context.resolver_scope,
    };
    let result = Box::pin(context.pool.query_scoped(
        key,
        &context.execution.endpoint,
        routed_endpoint,
        &query.bytes,
        io.deadline,
        io.cancellation.clone(),
        context.resolver_scope,
    ))
    .await;
    match result {
        Ok(result) => {
            saturating_add(&io.counters.configured_tcp_connects, result.new_connections);
            let mut parsed = match parse_doh_response_with_deadline(
                &result.body,
                query,
                io.deadline,
                Instant::now,
            ) {
                Ok(parsed) => parsed,
                Err(error) => {
                    saturating_increment(&io.counters.configured_tcp_failures);
                    return Err(if domain_endpoint {
                        map_domain_doh_failure(error, DohEndpointRetry::Never, None)
                    } else {
                        error
                    });
                }
            };
            parsed.doh_generation = Some(result.connection_generation);
            if let Some(records) = parsed.records.as_mut() {
                records.set_http_age(result.age);
            }
            Ok(parsed)
        }
        Err(error) => {
            saturating_add(&io.counters.configured_tcp_connects, error.new_connections);
            saturating_increment(&io.counters.configured_tcp_failures);
            let mapped = map_doh_failure(error.failure);
            if domain_endpoint {
                return Err(map_domain_doh_failure(
                    mapped,
                    error.endpoint_retry,
                    error.retirements,
                ));
            }
            if let Some(retirements) = error.retirements {
                Err(LookupFailure::DohRetiredGenerations {
                    first: retirements.first,
                    last: retirements.last,
                })
            } else {
                Err(mapped)
            }
        }
    }
}

pub(super) fn parse_doh_response_with_deadline(
    body: &[u8],
    query: &DnsQuery,
    deadline: Instant,
    mut now: impl FnMut() -> Instant,
) -> Result<ParsedDnsResponse, LookupFailure> {
    if now() >= deadline {
        return Err(LookupFailure::DeadlineExceeded);
    }
    let parsed = parse_dns_response_details_bounded(body, query, MAX_DOH_RESPONSE_BYTES);
    if now() >= deadline {
        return Err(LookupFailure::DeadlineExceeded);
    }
    let parsed = parsed?;
    if parsed.truncated {
        return Err(LookupFailure::MalformedResponse);
    }
    Ok(parsed)
}

pub(super) const fn map_doh_failure(error: DohFailure) -> LookupFailure {
    match error {
        DohFailure::Cancelled => LookupFailure::Cancelled,
        DohFailure::NetworkScope => LookupFailure::NetworkScope,
        DohFailure::DeadlineExceeded => LookupFailure::DeadlineExceeded,
        DohFailure::PoolClosed => LookupFailure::OwnerClosed,
        DohFailure::SocketLimit => LookupFailure::QueueFull,
        DohFailure::HttpStatus(_) => LookupFailure::ResponseCode(2),
        DohFailure::ContentType
        | DohFailure::ContentEncoding
        | DohFailure::ContentLength
        | DohFailure::BodyTooLarge
        | DohFailure::MalformedHttp
        | DohFailure::LocalConstruction => LookupFailure::MalformedResponse,
        DohFailure::GenerationExhausted => LookupFailure::GenerationExhausted,
        DohFailure::Tcp
        | DohFailure::Tls
        | DohFailure::Alpn
        | DohFailure::H2Settings
        | DohFailure::H2GoAway
        | DohFailure::H2StreamReset
        | DohFailure::H2PeerEof
        | DohFailure::H2 => LookupFailure::Network,
    }
}

pub(super) fn map_domain_doh_failure(
    failure: LookupFailure,
    endpoint_retry: DohEndpointRetry,
    retirements: Option<DohRetirementHistory>,
) -> LookupFailure {
    if matches!(failure, LookupFailure::Cancelled | LookupFailure::QueueFull) {
        failure
    } else if endpoint_retry == DohEndpointRetry::AlternateEndpointPreBody {
        if let Some(retirements) = retirements {
            LookupFailure::DohDomainPreBodyRetirement {
                first: retirements.first,
                last: retirements.last,
            }
        } else {
            LookupFailure::DohAlternateEndpoint
        }
    } else {
        LookupFailure::DohReplayUnsafe
    }
}

pub(super) async fn query_remote_tcp_endpoint(
    query: &DnsQuery,
    endpoint: SocketAddr,
    dispatcher: &PreparedRemoteDispatcher,
    remote_binding: Option<&RemoteRouteBinding>,
    io: &EndpointQueryIo<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    saturating_increment(&io.counters.configured_tcp_queries);
    if remote_binding.is_none() {
        saturating_increment(&io.counters.remote_tcp_dispatches);
    }
    let routed_endpoint = match remote_binding.map_or_else(
        || dispatcher.dispatch(&RemoteDnsDispatchContext::for_endpoint(endpoint)),
        |binding| dispatcher.dispatch_bound(binding, endpoint),
    ) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            saturating_increment(&io.counters.remote_tcp_dispatch_failures);
            if error == LookupFailure::RemoteBlocked {
                saturating_increment(&io.counters.remote_tcp_blocked);
            }
            saturating_increment(&io.counters.configured_tcp_failures);
            return Err(error);
        }
    };
    let result = match query_tcp(
        query,
        routed_endpoint,
        Some(&io.counters.configured_tcp_connects),
        DirectQueryNet {
            deadline: io.deadline,
            cancellation: io.cancellation.clone(),
            platform: io.platform,
            network_cancellation: io.network_cancellation,
            scope: io.resolver_scope,
        },
    )
    .await
    {
        Ok(parsed) if !parsed.truncated => Ok(parsed),
        Ok(_) => Err(LookupFailure::MalformedResponse),
        Err(error) => Err(error),
    };
    if result.is_err() {
        saturating_increment(&io.counters.configured_tcp_failures);
    }
    result
}

pub(super) async fn query_configured_tcp_endpoint(
    query: &DnsQuery,
    endpoint: SocketAddr,
    io: &EndpointQueryIo<'_>,
    client: Option<&Arc<tcp::Client>>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    saturating_increment(&io.counters.configured_tcp_queries);
    let result = if let Some(client) = client {
        client.query(query, endpoint, io).await
    } else {
        query_tcp(
            query,
            endpoint,
            Some(&io.counters.configured_tcp_connects),
            DirectQueryNet {
                deadline: io.deadline,
                cancellation: io.cancellation.clone(),
                platform: io.platform,
                network_cancellation: io.network_cancellation,
                scope: io.resolver_scope,
            },
        )
        .await
    };
    let result = match result {
        Ok(parsed) if !parsed.truncated => Ok(parsed),
        Ok(_) => Err(LookupFailure::MalformedResponse),
        Err(error) => Err(error),
    };
    if result.is_err() {
        saturating_increment(&io.counters.configured_tcp_failures);
    }
    result
}

pub(super) async fn with_dns_path_admission<T>(
    platform: &PlatformNetwork,
    lease: Option<&crate::PathLease>,
    scope: Option<crate::ResolverScope>,
    future: impl std::future::Future<Output = Result<T, LookupFailure>>,
) -> Result<T, LookupFailure> {
    tokio::pin!(future);
    std::future::poll_fn(|context| {
        platform
            .network_authority()
            .with_establishment_admission(lease, scope, || future.as_mut().poll(context))
            .unwrap_or_else(|error| {
                std::task::Poll::Ready(Err(map_platform_failure(
                    PlatformNetworkError::NetworkAdmission(error),
                )))
            })
    })
    .await
}

#[cfg(feature = "udp-relay")]
async fn try_query_udp_detour(
    query: &DnsQuery,
    server: SocketAddr,
    detour_domain: Option<&(Box<str>, u16)>,
    deadline: Instant,
    cancellation: &mut watch::Receiver<bool>,
    platform: &PlatformNetwork,
    network_cancellation: &CancellationToken,
) -> Option<Result<ParsedDnsResponse, LookupFailure>> {
    let opener = crate::hooks::dns_udp_detour_opener()?;
    let target = if let Some((host, port)) = detour_domain {
        let Ok(domain) = DomainName::from_hostname(host) else {
            return Some(Err(LookupFailure::InvalidDomain));
        };
        weneed_routing_core::Destination::new(
            weneed_routing_core::Network::Udp,
            weneed_routing_core::Host::Domain(domain),
            *port,
        )
    } else {
        weneed_routing_core::Destination::new(
            weneed_routing_core::Network::Udp,
            weneed_routing_core::Host::Ip(server.ip()),
            server.port(),
        )
    };
    let connect_deadline = effective_connect_deadline(deadline, platform);
    let detour_cancel = network_cancellation.clone();
    let open_fut = opener.open_udp(platform, target, connect_deadline, detour_cancel)?;
    let mut session = match cancel_or_timeout(open_fut, connect_deadline, cancellation).await {
        Ok(Ok(Some(session))) => session,
        Ok(Ok(None)) => return Some(Err(LookupFailure::Network)),
        Ok(Err(error)) => return Some(Err(map_platform_failure(error))),
        Err(error) => return Some(Err(error)),
    };
    if let Err(error) = cancel_or_timeout(session.send(&query.bytes), deadline, cancellation)
        .await
        .and_then(|res| res.map_err(|_| LookupFailure::Network))
    {
        session.close().await;
        return Some(Err(error));
    }
    let mut ignored = 0_usize;
    let parsed = loop {
        let reply = match cancel_or_timeout(session.recv(), deadline, cancellation)
            .await
            .and_then(|res| res.map_err(|_| LookupFailure::Network))
        {
            Ok(reply) => reply,
            Err(error) => {
                session.close().await;
                return Some(Err(error));
            }
        };
        let Some(reply_id) = reply.first_chunk::<2>().copied().map(u16::from_be_bytes) else {
            session.close().await;
            return Some(Err(LookupFailure::MalformedResponse));
        };
        if reply_id != query.id {
            ignored = ignored.saturating_add(1);
            if ignored > MAX_IGNORED_RESPONSES {
                session.close().await;
                return Some(Err(LookupFailure::MalformedResponse));
            }
            continue;
        }
        if reply.len() >= MAX_DNS_MESSAGE_BYTES {
            session.close().await;
            return Some(Err(LookupFailure::MalformedResponse));
        }
        break parse_dns_response_details_bounded(&reply, query, MAX_DNS_MESSAGE_BYTES);
    };
    session.close().await;
    Some(parsed)
}

fn resolve_udp_platform(
    platform: &PlatformNetwork,
    server: SocketAddr,
) -> Result<Option<PlatformNetwork>, LookupFailure> {
    use weneed_platform_net::platform_network::NetworkSelectionCandidates;

    let loopback_udp_platform = if server.ip().to_canonical().is_loopback() {
        let clear_outbound = platform
            .outbound_dial()
            .is_some_and(|cfg| cfg.bind_interface.is_none() && cfg.auto_detect_interface);
        #[cfg(target_os = "linux")]
        let clear_linux = platform
            .linux_dial()
            .is_some_and(|cfg| cfg.bind_interface.is_none() && cfg.auto_detect_interface);
        #[cfg(not(target_os = "linux"))]
        let clear_linux = false;
        if clear_outbound || clear_linux {
            let mut adjusted = platform.clone();
            if clear_outbound
                && let Some(mut cfg) = adjusted.outbound_dial().cloned()
            {
                cfg.auto_detect_interface = false;
                adjusted = adjusted.with_outbound_dial(cfg);
            }
            #[cfg(target_os = "linux")]
            if clear_linux
                && let Some(mut cfg) = adjusted.linux_dial().cloned()
            {
                cfg.auto_detect_interface = false;
                adjusted = adjusted.with_linux_dial(cfg);
            }
            Some(adjusted)
        } else {
            None
        }
    } else {
        None
    };
    let udp_platform = loopback_udp_platform.as_ref().unwrap_or(platform);
    let ns_platform = match udp_platform.resolve_network_selection_interfaces(None, server.ip()) {
        NetworkSelectionCandidates::NoMatchingInterface => return Err(LookupFailure::Network),
        NetworkSelectionCandidates::NoneNeeded => None,
        other @ NetworkSelectionCandidates::Ordered { .. } => other
            .single_best_interface()
            .map(|iface| udp_platform.with_interface_override(iface)),
    };
    Ok(ns_platform.or(loopback_udp_platform))
}

async fn exchange_udp_datagrams(
    socket: &UdpSocket,
    query: &DnsQuery,
    server: SocketAddr,
    deadline: Instant,
    cancellation: &mut watch::Receiver<bool>,
    udp_noise_plan: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    if let Some(noise_plan) = udp_noise_plan {
        let mut noise_sender = weneed_platform_net::anti_dpi::UdpNoiseSender::new(noise_plan);
        let noise_fut = noise_sender.send_noise_if_needed(server.ip(), |payload| async move {
            socket.send_to(&payload, server).await.map(|_| ())
        });
        cancel_or_timeout(noise_fut, deadline, cancellation)
            .await?
            .map_err(|_| LookupFailure::Network)?;
    }
    let sent = cancel_or_timeout(socket.send_to(&query.bytes, server), deadline, cancellation)
        .await?
        .map_err(|_| LookupFailure::Network)?;
    if sent != query.bytes.len() {
        return Err(LookupFailure::Network);
    }
    let mut response = vec![0_u8; MAX_DNS_MESSAGE_BYTES];
    let mut ignored = 0_usize;
    loop {
        let (length, source) =
            cancel_or_timeout(socket.recv_from(&mut response), deadline, cancellation)
                .await?
                .map_err(|_| LookupFailure::Network)?;
        if source != server {
            ignored = ignored.saturating_add(1);
            if ignored > MAX_IGNORED_RESPONSES {
                return Err(LookupFailure::MalformedResponse);
            }
            continue;
        }
        let Some(packet) = response.get(..length) else {
            return Err(LookupFailure::MalformedResponse);
        };
        let Some(reply_id) = packet.first_chunk::<2>().copied().map(u16::from_be_bytes) else {
            return Err(LookupFailure::MalformedResponse);
        };
        if reply_id != query.id {
            ignored = ignored.saturating_add(1);
            if ignored > MAX_IGNORED_RESPONSES {
                return Err(LookupFailure::MalformedResponse);
            }
            continue;
        }
        if length == MAX_DNS_MESSAGE_BYTES {
            return Err(LookupFailure::MalformedResponse);
        }
        return parse_dns_response_details_bounded(packet, query, MAX_DNS_MESSAGE_BYTES);
    }
}

fn udp_bind_address(server: SocketAddr, extra: Option<&ServerDialExtra>) -> SocketAddr {
    extra
        .and_then(|e| e.bind_sources.for_address(server.ip()))
        .map_or_else(
            || {
                if server.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0_u16; 8], 0))
                }
            },
            |ip| SocketAddr::new(ip, 0),
        )
}

fn register_udp_loop_guard(
    socket: &UdpSocket,
    query: &DnsQuery,
    server: SocketAddr,
    extra: Option<&ServerDialExtra>,
) -> Option<loop_guard::InFlightFourTupleGuard> {
    socket
        .local_addr()
        .ok()
        .zip(extra.and_then(|e| e.local_ingress.as_ref()))
        .map(|(local_addr, ingress)| {
            if let Some((tag, scope_gen)) = extra.and_then(|e| e.dynamic_quarantine.as_ref()) {
                ingress.register_in_flight_for_dynamic(
                    query.domain.as_str(),
                    true,
                    local_addr,
                    server,
                    tag,
                    *scope_gen,
                )
            } else {
                ingress.register_in_flight(query.domain.as_str(), true, local_addr, server)
            }
        })
}

pub(super) struct DirectQueryNet<'a> {
    pub(super) deadline: Instant,
    pub(super) cancellation: watch::Receiver<bool>,
    pub(super) platform: &'a PlatformNetwork,
    pub(super) network_cancellation: &'a CancellationToken,
    pub(super) scope: Option<crate::ResolverScope>,
}

pub(super) async fn query_udp(
    query: &DnsQuery,
    server: SocketAddr,
    net: DirectQueryNet<'_>,
    extra: Option<&ServerDialExtra>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let DirectQueryNet {
        deadline,
        mut cancellation,
        platform,
        network_cancellation,
        scope,
    } = net;
    let deadline = effective_connect_deadline(deadline, platform);
    let bind_address = udp_bind_address(server, extra);
    if *cancellation.borrow() {
        return Err(LookupFailure::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(LookupFailure::DeadlineExceeded);
    }
    let detour_domain = extra.and_then(|e| e.detour_domain.as_ref());
    #[cfg(feature = "udp-relay")]
    if let Some(outcome) = try_query_udp_detour(
        query,
        server,
        detour_domain,
        deadline,
        &mut cancellation,
        platform,
        network_cancellation,
    )
    .await
    {
        return outcome;
    }
    if detour_domain.is_some() {
        return Err(LookupFailure::RemoteBlocked);
    }
    let adjusted_platform = resolve_udp_platform(platform, server)?;
    let udp_platform = adjusted_platform.as_ref().unwrap_or(platform);
    let _socket = udp_platform
        .reserve_outbound_socket()
        .map_err(map_platform_failure)?;
    let (socket, path_lease) = udp_platform
        .create_bound_udp_for_query_scoped(
            PlatformNetworkPurpose::DnsClassicUdp,
            bind_address,
            deadline,
            network_cancellation,
            scope,
        )
        .map_err(map_platform_failure)?;
    let socket = UdpSocket::from_std(socket).map_err(|_| LookupFailure::Network)?;
    let loop_guard = register_udp_loop_guard(&socket, query, server, extra);
    let udp_noise_plan = udp_platform.effective_udp_noise(false, None);
    let query_io = exchange_udp_datagrams(
        &socket,
        query,
        server,
        deadline,
        &mut cancellation,
        udp_noise_plan,
    );
    let path_cancelled = async {
        if let Some(lease) = &path_lease {
            lease.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    let result = tokio::select! {
        biased;
        () = path_cancelled => Err(LookupFailure::NetworkScope),
        result = with_dns_path_admission(platform, path_lease.as_ref(), scope, query_io) => {
            if result.is_ok() && path_lease.as_ref().is_some_and(crate::PathLease::is_revoked) {
                Err(LookupFailure::NetworkScope)
            } else {
                result
            }
        }
    };
    if loop_guard
        .as_ref()
        .is_some_and(loop_guard::InFlightFourTupleGuard::was_loop_detected)
    {
        return Err(LookupFailure::SelfLoop);
    }
    result
}

pub(super) async fn query_tcp(
    query: &DnsQuery,
    server: SocketAddr,
    connected: Option<&AtomicUsize>,
    net: DirectQueryNet<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let DirectQueryNet {
        deadline,
        cancellation,
        platform,
        network_cancellation,
        scope,
    } = net;
    let mut connection = tcp::Connection::connect(
        platform, server, deadline, network_cancellation, cancellation.clone(), scope,
    ).await?;
    if let Some(counter) = connected {
        saturating_increment(counter);
    }
    connection.exchange(query, deadline, cancellation, platform, scope).await
}

pub(super) struct AddressRecord {
    pub(super) owner: String,
    pub(super) address: IpAddr,
    pub(super) ttl: u32,
}

pub(super) struct ParsedAnswerRecords {
    pub(super) addresses: Vec<AddressRecord>,
    pub(super) cnames: Vec<(String, String, u32)>,
    pub(super) authority_soa: Vec<(String, u32)>,
    pub(super) invalid_authority_soa: bool,
    pub(super) extended_rcode: Option<u8>,
}

#[cfg(test)]
pub(super) fn parse_dns_response(
    message: &[u8],
    query: &DnsQuery,
) -> Result<ParsedDnsResponse, LookupFailure> {
    parse_dns_response_bounded(message, query, MAX_DNS_MESSAGE_BYTES)
}

#[cfg(test)]
pub(super) fn parse_dns_response_bounded(
    message: &[u8],
    query: &DnsQuery,
    maximum: usize,
) -> Result<ParsedDnsResponse, LookupFailure> {
    parse_dns_response_details_bounded(message, query, maximum)?.addresses_required()
}

pub(super) fn parse_dns_response_details_bounded(
    message: &[u8],
    query: &DnsQuery,
    maximum: usize,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let edns = if query.bytes.get(10..12) == Some(&[0, 1]) {
        ResponseEdns::Allowed
    } else {
        ResponseEdns::Absent
    };
    parse_dns_response_with_edns(message, query, maximum, edns)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ResponseEdns {
    Absent,
    Allowed,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Doq,
}

pub(super) fn parse_dns_response_with_edns(
    message: &[u8],
    query: &DnsQuery,
    maximum: usize,
    edns: ResponseEdns,
) -> Result<ParsedDnsResponse, LookupFailure> {
    if message.len() < 12 || message.len() > maximum {
        return Err(LookupFailure::MalformedResponse);
    }
    let family = match &query.kind {
        DnsQueryKind::Address(family) => *family,
        DnsQueryKind::Record(question) => {
            let result = wire_records::parse(message, query, question, edns)?;
            let (truncated, records) = match result {
                wire_records::RecordExchange::Truncated => (true, None),
                wire_records::RecordExchange::Complete(records) => (false, Some(records)),
            };
            let rcode = records.as_ref().map_or(0, |record| record.rcode);
            return Ok(ParsedDnsResponse {
                truncated, records, addresses: Vec::new(), ttl: Duration::ZERO, negative_ttl: None,
                doh_generation: None, cnames: Vec::new(), rcode,
            });
        }
    };
    let id = read_u16(message, 0)?;
    let flags = read_u16(message, 2)?;
    let questions = usize::from(read_u16(message, 4)?);
    let answers = usize::from(read_u16(message, 6)?);
    let authorities = usize::from(read_u16(message, 8)?);
    let additionals = usize::from(read_u16(message, 10)?);
    if id != query.id
        || flags & 0x8000 == 0
        || flags & 0x7800 != 0
        || questions != 1
        || answers > MAX_DNS_ANSWERS
        || answers
            .saturating_add(authorities)
            .saturating_add(additionals)
            > MAX_DNS_RECORDS
    {
        return Err(LookupFailure::MalformedResponse);
    }
    let mut cursor = 12;
    let question_name = parse_name(message, &mut cursor)?;
    let question_type = take_u16(message, &mut cursor)?;
    let question_class = take_u16(message, &mut cursor)?;
    if question_name != query.domain || question_type != family.qtype() || question_class != 1
    {
        return Err(LookupFailure::MalformedResponse);
    }
    let header_rcode = flags & 0x000f;
    let read_records = |cursor| parse_dns_answer_records(
        message, family, answers, authorities, answers + authorities + additionals,
        cursor, edns,
    );
    if flags & 0x0200 != 0 {
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if edns == ResponseEdns::Doq {
            read_records(&mut cursor)?;
        }
        return Ok(ParsedDnsResponse {
            truncated: true,
            addresses: Vec::new(),
            ttl: Duration::ZERO,
            negative_ttl: None,
            doh_generation: None,
            cnames: Vec::new(),
            rcode: header_rcode,
            records: None,
        });
    }

    let records = read_records(&mut cursor)?;
    let rcode = records
        .extended_rcode
        .map_or(header_rcode, |ext| (u16::from(ext) << 4) | header_rcode);
    build_parsed_address_response(&query.domain, family, rcode, records)
}

fn build_parsed_address_response(
    domain: &str,
    family: QueryFamily,
    rcode: u16,
    records: ParsedAnswerRecords,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let cname_map = validated_cname_map(records.cnames)?;
    let mut reachable = HashSet::new();
    let mut current = domain.to_owned();
    let mut minimum_ttl = u32::MAX;
    let mut chain = Vec::new();
    reachable.insert(current.clone());
    for _ in 0..MAX_CNAME_DEPTH {
        let Some((target, ttl)) = cname_map.get(&current) else {
            break;
        };
        minimum_ttl = minimum_ttl.min(*ttl);
        chain.push(FrontendCname {
            owner: current.clone(),
            target: target.clone(),
            ttl: *ttl,
        });
        if !reachable.insert(target.clone()) {
            return Err(LookupFailure::MalformedResponse);
        }
        current.clone_from(target);
    }
    if cname_map.contains_key(&current) {
        return Err(LookupFailure::MalformedResponse);
    }

    let mut usable = Vec::new();
    for record in records.addresses {
        if reachable.contains(&record.owner) && record.owner != current {
            // A CNAME owner cannot simultaneously contribute terminal address
            // data. Accepting it would let answer order select an address from
            // before the canonical target.
            return Err(LookupFailure::MalformedResponse);
        }
        if record.owner == current && family.accepts(record.address) {
            minimum_ttl = minimum_ttl.min(record.ttl);
            if !usable.contains(&record.address) {
                usable.push(record.address);
            }
        }
    }
    let negative_ttl = if matches!(rcode, 0 | 3) && usable.is_empty() && !records.invalid_authority_soa {
        records
            .authority_soa
            .iter()
            .filter(|(owner, _)| {
                owner.is_empty()
                    || owner == &current
                    || current
                        .strip_suffix(owner.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
            .map(|(_, ttl)| *ttl)
            .min()
            .map(|ttl| Duration::from_secs(u64::from(ttl.min(minimum_ttl))))
    } else {
        None
    };
    if rcode != 0 {
        usable.clear();
    }
    if minimum_ttl == u32::MAX && chain.is_empty() && usable.is_empty() {
        minimum_ttl = 0;
    }
    Ok(ParsedDnsResponse {
        truncated: false,
        addresses: usable,
        ttl: Duration::from_secs(u64::from(minimum_ttl)),
        negative_ttl,
        doh_generation: None,
        cnames: chain,
        rcode,
        records: None,
    })
}

pub(super) fn validated_cname_map(
    cnames: Vec<(String, String, u32)>,
) -> Result<HashMap<String, (String, u32)>, LookupFailure> {
    let mut cname_map = HashMap::<String, (String, u32)>::new();
    for (owner, target, ttl) in cnames {
        match cname_map.get_mut(&owner) {
            Some((existing, existing_ttl)) if existing == &target => {
                *existing_ttl = (*existing_ttl).min(ttl);
            }
            Some(_) => return Err(LookupFailure::MalformedResponse),
            None => {
                cname_map.insert(owner, (target, ttl));
            }
        }
    }
    Ok(cname_map)
}

fn parse_opt_answer_record(
    opt_data: &[u8],
    wire_ttl: u32,
    edns: ResponseEdns,
    valid_position: bool,
) -> Result<u8, LookupFailure> {
    // RFC 6891 §6.1.3: upper byte is EXTENDED-RCODE, second byte is VERSION (must be 0).
    if !valid_position || (wire_ttl >> 16) & 0xff != 0 {
        return Err(LookupFailure::MalformedResponse);
    }
    if parse_response_options(opt_data, edns, &[])?.client_subnet.is_some() {
        return Err(LookupFailure::MalformedResponse);
    }
    let [ext_rcode, _, _, _] = wire_ttl.to_be_bytes();
    Ok(ext_rcode)
}

pub(super) fn parse_dns_answer_records(
    message: &[u8],
    family: QueryFamily,
    answers: usize,
    authorities: usize,
    total: usize,
    cursor: &mut usize,
    edns: ResponseEdns,
) -> Result<ParsedAnswerRecords, LookupFailure> {
    let mut addresses = Vec::new();
    let mut cnames = Vec::new();
    let mut authority_soa = Vec::new();
    let mut invalid_authority_soa = false;
    let mut seen_opt = false;
    let mut extended_rcode = None;
    for record_index in 0..total {
        let owner_start = *cursor;
        let owner = parse_name_impl(message, cursor, true)?;
        let uncompressed_root = owner.is_empty() && *cursor == owner_start + 1;
        let record_type = take_u16(message, cursor)?;
        let class = take_u16(message, cursor)?;
        let wire_ttl = take_u32(message, cursor)?;
        // RFC 2181 section 8: the TTL is a positive 31-bit quantity; a
        // received TTL with the sign bit set is treated as zero, not capped.
        let ttl = if wire_ttl & 0x8000_0000 == 0 {
            wire_ttl
        } else {
            0
        };
        let data_length = usize::from(take_u16(message, cursor)?);
        let data_end = cursor
            .checked_add(data_length)
            .filter(|end| *end <= message.len())
            .ok_or(LookupFailure::MalformedResponse)?;
        if record_type == 41 && edns != ResponseEdns::Absent {
            let opt_data = message
                .get(*cursor..data_end)
                .ok_or(LookupFailure::MalformedResponse)?;
            let valid_position = !seen_opt && record_index >= answers + authorities && uncompressed_root;
            extended_rcode = Some(parse_opt_answer_record(opt_data, wire_ttl, edns, valid_position)?);
            seen_opt = true;
            *cursor = data_end;
            continue;
        }
        if class != 1 {
            return Err(LookupFailure::MalformedResponse);
        }
        let in_answer = record_index < answers;
        if in_answer && record_type == 5 {
            let target = parse_name(message, cursor)?;
            if *cursor != data_end {
                return Err(LookupFailure::MalformedResponse);
            }
            cnames.push((owner, target, ttl));
        } else if in_answer && record_type == 1 {
            if family != QueryFamily::Ipv4 || data_length != 4 {
                return Err(LookupFailure::MalformedResponse);
            }
            let octets = message
                .get(*cursor..data_end)
                .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
                .ok_or(LookupFailure::MalformedResponse)?;
            *cursor = data_end;
            addresses.push(AddressRecord {
                owner,
                address: IpAddr::V4(Ipv4Addr::from(octets)),
                ttl,
            });
        } else if in_answer && record_type == 28 {
            if family != QueryFamily::Ipv6 || data_length != 16 {
                return Err(LookupFailure::MalformedResponse);
            }
            let octets = message
                .get(*cursor..data_end)
                .and_then(|slice| <[u8; 16]>::try_from(slice).ok())
                .ok_or(LookupFailure::MalformedResponse)?;
            *cursor = data_end;
            addresses.push(AddressRecord {
                owner,
                address: IpAddr::V6(Ipv6Addr::from(octets)),
                ttl,
            });
        } else if (answers..answers + authorities).contains(&record_index) && record_type == 6 {
            if let Some(minimum) = soa_minimum(message, *cursor, data_end) {
                authority_soa.push((owner, ttl.min(minimum)));
            } else {
                invalid_authority_soa = true;
            }
            *cursor = data_end;
        } else {
            *cursor = data_end;
        }
    }
    if *cursor != message.len() {
        return Err(LookupFailure::MalformedResponse);
    }
    Ok(ParsedAnswerRecords {
        addresses,
        cnames,
        authority_soa,
        invalid_authority_soa,
        extended_rcode,
    })
}

pub(super) fn soa_minimum(message: &[u8], mut cursor: usize, end: usize) -> Option<u32> {
    parse_name(message, &mut cursor).ok()?;
    parse_name(message, &mut cursor).ok()?;
    if end.checked_sub(cursor) != Some(20) {
        return None;
    }
    let mut minimum_offset = end - 4;
    take_u32(message, &mut minimum_offset).ok()
}

#[derive(Default)]
pub(super) struct ResponseOptions {
    pub(super) client_subnet: Option<crate::dns_edns::ClientSubnet>,
    pub(super) forwarded: Vec<crate::dns_edns::EdnsOption>,
}

pub(super) fn parse_response_options(
    mut data: &[u8],
    edns: ResponseEdns,
    requested: &[crate::dns_edns::EdnsOption],
) -> Result<ResponseOptions, LookupFailure> {
    use crate::dns_edns::{CLIENT_SUBNET, ClientSubnet, EdnsOption, take_option};
    let mut options = ResponseOptions::default();
    let requested = requested.iter().map(|option| option.code).collect::<HashSet<_>>();
    while !data.is_empty() {
        let (code, value) = take_option(&mut data).map_err(|_| LookupFailure::MalformedResponse)?;
        match (edns, code) {
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            (ResponseEdns::Doq, 11) => return Err(LookupFailure::DoqKeepalive),
            (_, CLIENT_SUBNET) => {
                let subnet = ClientSubnet::decode(value).map_err(|_| LookupFailure::MalformedResponse)?;
                if options.client_subnet.replace(subnet).is_some() {
                    return Err(LookupFailure::MalformedResponse);
                }
            }
            (_, code) if requested.contains(&code) => {
                options.forwarded.push(EdnsOption { code, value: value.into() });
            }
            _ => {}
        }
    }
    Ok(options)
}

pub(super) fn parse_name(message: &[u8], cursor: &mut usize) -> Result<String, LookupFailure> {
    parse_name_impl(message, cursor, false)
}

pub(super) fn parse_name_impl(message: &[u8], cursor: &mut usize, allow_root: bool) -> Result<String, LookupFailure> {
    let mut position = *cursor;
    let mut jumped = false;
    let mut labels = Vec::new();
    let mut bound = message.len();
    let mut expanded = 1usize;
    // Pointers refer to prior occurrences (RFC 1035 section 4.1.4).
    // Narrow the readable prefix on every jump to exclude cycles.
    while position < bound {
        let length = *message
            .get(position)
            .ok_or(LookupFailure::MalformedResponse)?;
        if length & 0xc0 == 0xc0 {
            let second = *message
                .get(position + 1)
                .ok_or(LookupFailure::MalformedResponse)?;
            let pointer = usize::from(u16::from(length & 0x3f) << 8 | u16::from(second));
            if pointer < 12 || pointer >= position || position + 2 > bound {
                return Err(LookupFailure::MalformedResponse);
            }
            if !jumped {
                *cursor = position + 2;
                jumped = true;
            }
            bound = position;
            position = pointer;
            continue;
        }
        if length & 0xc0 != 0 || length > 63 {
            return Err(LookupFailure::MalformedResponse);
        }
        position += 1;
        if length == 0 {
            if !jumped {
                *cursor = position;
            }
            let name = labels.join(".");
            if allow_root && name.is_empty() {
                return Ok(name);
            }
            return canonical_domain(&name).map_err(|_| LookupFailure::MalformedResponse);
        }
        let end = position
            .checked_add(usize::from(length))
            .filter(|end| *end <= message.len())
            .ok_or(LookupFailure::MalformedResponse)?;
        let label_bytes = message
            .get(position..end)
            .ok_or(LookupFailure::MalformedResponse)?;
        let label = std::str::from_utf8(label_bytes)
            .ok()
            .filter(|label| label.is_ascii())
            .ok_or(LookupFailure::MalformedResponse)?;
        expanded += 1 + label.len();
        if expanded > 255 {
            return Err(LookupFailure::MalformedResponse);
        }
        labels.push(label.to_ascii_lowercase());
        position = end;
        if !jumped {
            *cursor = position;
        }
    }
    Err(LookupFailure::MalformedResponse)
}

pub(super) fn read_u16(message: &[u8], offset: usize) -> Result<u16, LookupFailure> {
    let end = offset.checked_add(2).ok_or(LookupFailure::MalformedResponse)?;
    let bytes = message
        .get(offset..end)
        .and_then(|slice| <[u8; 2]>::try_from(slice).ok())
        .ok_or(LookupFailure::MalformedResponse)?;
    Ok(u16::from_be_bytes(bytes))
}

pub(super) fn take_u16(message: &[u8], cursor: &mut usize) -> Result<u16, LookupFailure> {
    let value = read_u16(message, *cursor)?;
    *cursor += 2;
    Ok(value)
}

pub(super) fn take_u32(message: &[u8], cursor: &mut usize) -> Result<u32, LookupFailure> {
    let end = cursor.checked_add(4).ok_or(LookupFailure::MalformedResponse)?;
    let bytes = message
        .get(*cursor..end)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .ok_or(LookupFailure::MalformedResponse)?;
    *cursor = end;
    Ok(u32::from_be_bytes(bytes))
}

#[cfg(test)]
#[path = "../unit_tests/transport_name_pointer_chain_tests.rs"]
mod transport_name_pointer_chain_tests;
