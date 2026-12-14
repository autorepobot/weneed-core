// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordinary physical TCP & scoped server-target resolution helpers shared by
//! native protocol clients (`VLESS`, `VMess`, `Trojan`, `AnyTLS`, `Hysteria Realm`,
//! `SNI router`, `Reality fallback`).
//!
//! When `dial.networkSelection` is configured, delegates Happy Eyeballs racing to
//! the runtime hook registered by `weneed-runtime::protocols_runtime_bridge`.

#![cfg(feature = "experimental-vless-raw-async")]

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

use crate::connection_budget::ConnectionPermit;
use crate::server_resolution::ResolvedServerTarget;
use crate::vless_raw_native::PhysicalServer;
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use crate::{
    PathLease, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, ResolverScope,
    TcpDispatchError,
};

#[must_use]
pub fn map_dispatch_error_to_vless(error: TcpDispatchError) -> VlessRawFailure {
    match error {
        TcpDispatchError::Cancelled => VlessRawFailure::new(Phase::Connect, Kind::Cancelled),
        TcpDispatchError::DeadlineExceeded => VlessRawFailure::new(Phase::Connect, Kind::Deadline),
        TcpDispatchError::Platform(error) => {
            VlessRawFailure::new(Phase::Connect, Kind::Platform(error))
        }
        TcpDispatchError::InvalidDestination | TcpDispatchError::DnsContract => {
            VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::InvalidInput))
        }
        TcpDispatchError::DnsNoAddress | TcpDispatchError::DnsFailure => {
            VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
        }
        _ => VlessRawFailure::new(Phase::Connect, Kind::Internal),
    }
}

/// Resolves the physical server target while checking admission and cancellation deadlines.
///
/// # Errors
///
/// Returns [`VlessRawFailure`] on cancellation, deadline expiry, admission failure, or DNS failure.
pub async fn resolve_server_target(
    server: &PhysicalServer,
    platform: &PlatformNetwork,
    deadline: Instant,
    cancel: &CancellationToken,
    expected_scope: Option<ResolverScope>,
) -> Result<ResolvedServerTarget, VlessRawFailure> {
    if cancel.is_cancelled() {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
    }
    if Instant::now() >= deadline {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
    }
    let _ = platform
        .network_authority()
        .begin_candidate_scoped(expected_scope)
        .map_err(|error| {
            VlessRawFailure::new(
                Phase::Connect,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            )
        })?;
    match server {
        PhysicalServer::Startup(server) => {
            let addr = server
                .get()
                .copied()
                .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
            Ok(ResolvedServerTarget::single_socket(addr, expected_scope))
        }
        PhysicalServer::Scoped(scoped_resolver) => {
            let (candidates, scope) = scoped_resolver
                .resolve_candidates_async_scoped(deadline, cancel, expected_scope)
                .await
                .map_err(map_dispatch_error_to_vless)?;
            let Some(&addr) = candidates.first() else {
                return Err(VlessRawFailure::new(
                    Phase::Connect,
                    Kind::Io(io::ErrorKind::HostUnreachable),
                ));
            };
            Ok(ResolvedServerTarget::Socket {
                addr,
                candidates,
                effective_host: weneed_routing_core::Host::Ip(addr.ip().to_canonical()),
                scope: Some(scope),
            })
        }
        PhysicalServer::Endpoint(resolver) => resolver
            .resolve_target(deadline, cancel, expected_scope)
            .await
            .map_err(map_dispatch_error_to_vless),
        PhysicalServer::Unix(_) => Err(VlessRawFailure::new(Phase::Connect, Kind::Internal)),
    }
}

/// Resolves the physical server and checks route/path admission without allocating a socket.
///
/// # Errors
///
/// Returns [`VlessRawFailure`] if resolution fails or yields a detour-domain target.
pub async fn resolve_server(
    server: &PhysicalServer,
    platform: &PlatformNetwork,
    deadline: Instant,
    cancel: &CancellationToken,
    expected_scope: Option<ResolverScope>,
) -> Result<(SocketAddr, Option<ResolverScope>), VlessRawFailure> {
    match resolve_server_target(server, platform, deadline, cancel, expected_scope).await? {
        ResolvedServerTarget::Socket { addr, scope, .. } => Ok((addr, scope)),
        ResolvedServerTarget::DetourDomain { .. } => {
            Err(VlessRawFailure::new(Phase::Connect, Kind::Internal))
        }
    }
}

/// Computes the effective TCP connect deadline without imposing a hardcoded 10s ceiling.
#[must_use]
pub fn effective_connect_deadline(platform: &PlatformNetwork, deadline: Instant) -> Instant {
    match platform.connect_timeout() {
        Some(timeout) => Instant::now()
            .checked_add(timeout)
            .map_or(deadline, |capped| deadline.min(capped)),
        None => deadline,
    }
}

/// Dials an outbound destination through `dial.detour`, retaining the exact admitted
/// `PathLease`, `ConnectionPermit` (`None`, because the detour target owns physical socket
/// accounting), and selected detour leaf `outbound_index`.
///
/// # Errors
///
/// Returns [`VlessRawFailure`] if detour dialing is cancelled, times out, or fails.
pub async fn connect_detour_plain_tcp(
    platform: &PlatformNetwork,
    target: weneed_routing_core::Destination,
    deadline: Instant,
    scope: Option<ResolverScope>,
    cancel: &CancellationToken,
    facts: &RawSessionFacts,
) -> Result<(tokio::net::TcpStream, PathLease, Option<ConnectionPermit>, usize), VlessRawFailure> {
    let limit = effective_connect_deadline(platform, deadline);
    let (socket, lease, member) = platform
        .connect_tcp_destination_with_lease_scoped(
            target,
            limit,
            || {
                if cancel.is_cancelled() {
                    Err(PlatformNetworkError::Cancelled)
                } else if Instant::now() >= limit {
                    Err(PlatformNetworkError::DeadlineExceeded)
                } else {
                    Ok(())
                }
            },
            cancel.cancelled(),
            scope,
        )
        .await
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    facts.update(|state| state.tcp_connected_at = Some(Instant::now()));
    Ok((socket, lease, None, member))
}

/// Creates one ordinary physical TCP connection by racing ordered candidate
/// addresses per RFC 8305 Happy Eyeballs (or dialing sequentially when disabled),
/// retaining the winning connection's admitted path lease and socket permit.
///
/// # Errors
///
/// Returns [`VlessRawFailure`] if `candidates` is empty or every connection attempt fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Public candidate TCP dialer accepts platform, purpose, candidate slice, deadline, scope, cancellation, and facts"
)]
pub async fn connect_plain_tcp_candidates(
    platform: &PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    candidates: &[(SocketAddr, Option<IpAddr>)],
    deadline: Instant,
    scope: Option<ResolverScope>,
    cancel: &CancellationToken,
    facts: &RawSessionFacts,
) -> Result<(tokio::net::TcpStream, PathLease, Option<ConnectionPermit>), VlessRawFailure> {
    if candidates.is_empty() {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::HostUnreachable),
        ));
    }
    let limit = effective_connect_deadline(platform, deadline);
    let needs_runtime_he = candidates.len() > 1
        || platform
            .outbound_dial()
            .and_then(|c| c.network_selection.as_ref())
            .is_some();
    if needs_runtime_he
        && let Some(hooks) = crate::hooks::runtime_dial_hooks()
    {
        let (socket, lease, reservation) = hooks
            .connect_plain_tcp_happy_eyeballs(
                platform, purpose, candidates, limit, scope, cancel,
            )
            .await?;
        facts.update(|state| state.tcp_connected_at = Some(Instant::now()));
        return Ok((socket, lease, reservation));
    }
    if candidates.len() > 1 {
        let (socket, lease, reservation) = connect_plain_tcp_multi_fallback(
            platform, purpose, candidates, limit, scope, cancel,
        )
        .await?;
        facts.update(|state| state.tcp_connected_at = Some(Instant::now()));
        return Ok((socket, lease, reservation));
    }
    let Some(&(server, source)) = candidates.first() else {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::HostUnreachable),
        ));
    };
    connect_plain_tcp_single(platform, purpose, server, source, limit, scope, cancel, facts).await
}

/// Creates one platform TCP connection (using deferred TFO `SYN`-with-data when eligible on a
/// single non-racing candidate without anti-DPI, or eager RFC 8305 Happy Eyeballs / sequential
/// fallback when multiple candidates or multi-NIC racing are active), retaining the winning
/// connection's admitted path lease and socket permit.
///
/// # Errors
///
/// Returns [`VlessRawFailure`] if `candidates` is empty or every connection attempt fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Public platform candidate TCP dialer accepts platform, purpose, candidate slice, deadline, scope, cancellation, facts, and anti-DPI state"
)]
pub async fn connect_plain_tcp_platform_candidates(
    platform: &PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    candidates: &[(SocketAddr, Option<IpAddr>)],
    deadline: Instant,
    scope: Option<ResolverScope>,
    cancel: &CancellationToken,
    facts: &RawSessionFacts,
    anti_dpi_active: bool,
) -> Result<
    (
        weneed_platform_net::PlatformTcpStream,
        PathLease,
        Option<ConnectionPermit>,
    ),
    VlessRawFailure,
> {
    if candidates.is_empty() {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::HostUnreachable),
        ));
    }
    let limit = effective_connect_deadline(platform, deadline);
    let needs_runtime_he = candidates.len() > 1
        || platform
            .outbound_dial()
            .and_then(|c| c.network_selection.as_ref())
            .is_some();
    if needs_runtime_he
        && let Some(hooks) = crate::hooks::runtime_dial_hooks()
    {
        let (socket, lease, reservation) = hooks
            .connect_plain_tcp_platform_happy_eyeballs(
                platform,
                purpose,
                candidates,
                limit,
                scope,
                cancel,
                &facts.cancellation,
                anti_dpi_active,
            )
            .await?;
        facts.update(|state| state.tcp_connected_at = Some(Instant::now()));
        return Ok((socket, lease, reservation));
    }
    if candidates.len() > 1 {
        let (_, _, he_interleave, _) = platform.happy_eyeballs_settings();
        let ip_strategy = platform.outbound_dial().and_then(|c| c.ip_strategy);
        let ordered = order_candidates_rfc8305(candidates, ip_strategy, he_interleave);
        if ordered.is_empty() {
            return Err(VlessRawFailure::new(
                Phase::Connect,
                Kind::Io(io::ErrorKind::HostUnreachable),
            ));
        }
        if ordered.len() == 1
            && let Some(&(server, source)) = ordered.first()
        {
            return connect_plain_tcp_platform_single(
                platform,
                purpose,
                server,
                source,
                limit,
                scope,
                cancel,
                facts,
                anti_dpi_active,
            )
            .await;
        }
        let (socket, lease, reservation) = connect_plain_tcp_multi_fallback(
            platform, purpose, candidates, limit, scope, cancel,
        )
        .await?;
        facts.update(|state| state.tcp_connected_at = Some(Instant::now()));
        return Ok((
            weneed_platform_net::PlatformTcpStream::Connected(socket),
            lease,
            reservation,
        ));
    }
    let Some(&(server, source)) = candidates.first() else {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::HostUnreachable),
        ));
    };
    connect_plain_tcp_platform_single(
        platform,
        purpose,
        server,
        source,
        limit,
        scope,
        cancel,
        facts,
        anti_dpi_active,
    )
    .await
}

/// Creates exactly one platform TCP connection (deferred TFO when eligible) and retains its
/// exact admitted path lease. TLS/Reality, when applicable, remains above this seam.
///
/// # Errors
///
/// Returns [`VlessRawFailure`] if socket reservation or TCP connect fails or is cancelled.
#[allow(
    clippy::too_many_arguments,
    reason = "Public single-address platform TCP dialer accepts platform, purpose, target, source bind, deadline, scope, cancellation, facts, and anti-DPI state"
)]
pub async fn connect_plain_tcp_platform(
    platform: &PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    server: SocketAddr,
    source: Option<IpAddr>,
    deadline: Instant,
    scope: Option<ResolverScope>,
    cancel: &CancellationToken,
    facts: &RawSessionFacts,
    anti_dpi_active: bool,
) -> Result<
    (
        weneed_platform_net::PlatformTcpStream,
        PathLease,
        Option<ConnectionPermit>,
    ),
    VlessRawFailure,
> {
    connect_plain_tcp_platform_candidates(
        platform,
        purpose,
        &[(server, source)],
        deadline,
        scope,
        cancel,
        facts,
        anti_dpi_active,
    )
    .await
}

/// Creates exactly one ordinary physical TCP connection and retains its exact
/// admitted path lease. TLS/Reality, when applicable, remains above this seam.
///
/// # Errors
///
/// Returns [`VlessRawFailure`] if socket reservation or TCP connect fails or is cancelled.
#[allow(
    clippy::too_many_arguments,
    reason = "Public single-address TCP dialer accepts platform, purpose, target, source bind, deadline, scope, cancellation, and facts"
)]
pub async fn connect_plain_tcp(
    platform: &PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    server: SocketAddr,
    source: Option<IpAddr>,
    deadline: Instant,
    scope: Option<ResolverScope>,
    cancel: &CancellationToken,
    facts: &RawSessionFacts,
) -> Result<(tokio::net::TcpStream, PathLease, Option<ConnectionPermit>), VlessRawFailure> {
    connect_plain_tcp_candidates(
        platform,
        purpose,
        &[(server, source)],
        deadline,
        scope,
        cancel,
        facts,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Internal single-target TCP dial helper forwards platform, purpose, target, bind IP, deadline, scope, cancellation, and facts"
)]
async fn connect_plain_tcp_single(
    platform: &PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    server: SocketAddr,
    source: Option<IpAddr>,
    limit: Instant,
    scope: Option<ResolverScope>,
    cancel: &CancellationToken,
    facts: &RawSessionFacts,
) -> Result<(tokio::net::TcpStream, PathLease, Option<ConnectionPermit>), VlessRawFailure> {
    let reservation = platform
        .reserve_outbound_socket()
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    let (socket, lease) = platform
        .connect_tcp_tokio_event_with_lease_scoped(
            purpose,
            server,
            source,
            limit,
            || {
                if cancel.is_cancelled() {
                    Err(PlatformNetworkError::Cancelled)
                } else if Instant::now() >= limit {
                    Err(PlatformNetworkError::DeadlineExceeded)
                } else {
                    Ok(())
                }
            },
            cancel.cancelled(),
            scope,
        )
        .await
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    facts.update(|state| state.tcp_connected_at = Some(Instant::now()));
    Ok((socket, lease, reservation))
}

#[allow(
    clippy::too_many_arguments,
    reason = "Internal single-target platform TCP dial helper forwards platform, purpose, target, bind IP, deadline, scope, cancellation, facts, and anti-DPI state"
)]
async fn connect_plain_tcp_platform_single(
    platform: &PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    server: SocketAddr,
    source: Option<IpAddr>,
    limit: Instant,
    scope: Option<ResolverScope>,
    cancel: &CancellationToken,
    facts: &RawSessionFacts,
    anti_dpi_active: bool,
) -> Result<
    (
        weneed_platform_net::PlatformTcpStream,
        PathLease,
        Option<ConnectionPermit>,
    ),
    VlessRawFailure,
> {
    let reservation = platform
        .reserve_outbound_socket()
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    let cancel_set = weneed_platform_net::PlatformCancellationSet::from_tokens([
        cancel.clone(),
        facts.cancellation.clone(),
    ]);
    let (socket, lease) = platform
        .connect_tcp_platform_event_with_lease_scoped(
            purpose,
            server,
            source,
            limit,
            &cancel_set,
            scope,
            anti_dpi_active,
            false,
        )
        .await
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    facts.update(|state| state.tcp_connected_at = Some(Instant::now()));
    Ok((socket, lease, reservation))
}

/// Deduplicates canonical IP addresses while preserving the leading address
/// family first and interleaving IPv4/IPv6 candidates one-by-one (RFC 8305).
#[must_use]
pub fn interleave_ip_families(addrs: &[IpAddr]) -> Vec<IpAddr> {
    use std::collections::VecDeque;

    let mut v4s = VecDeque::new();
    let mut v6s = VecDeque::new();
    let mut first_is_v6 = None;
    for raw in addrs {
        let ip = raw.to_canonical();
        if first_is_v6.is_none() {
            first_is_v6 = Some(ip.is_ipv6());
        }
        if ip.is_ipv6() {
            if !v6s.contains(&ip) {
                v6s.push_back(ip);
            }
        } else if !v4s.contains(&ip) {
            v4s.push_back(ip);
        }
    }
    let (mut primary, mut secondary) = if first_is_v6.unwrap_or(false) {
        (v6s, v4s)
    } else {
        (v4s, v6s)
    };
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    while !primary.is_empty() || !secondary.is_empty() {
        if let Some(ip) = primary.pop_front() {
            out.push(ip);
        }
        if let Some(ip) = secondary.pop_front() {
            out.push(ip);
        }
    }
    out
}

/// Orders socket address candidates according to RFC 8305 family strategy and interleave factor.
#[must_use]
pub fn order_socket_addrs_rfc8305(
    candidates: &[SocketAddr],
    strategy: Option<weneed_routing_core::DnsIpStrategy>,
    interleave: usize,
) -> Vec<SocketAddr> {
    let paired: Vec<(SocketAddr, Option<IpAddr>)> =
        candidates.iter().map(|&addr| (addr, None)).collect();
    order_candidates_rfc8305(&paired, strategy, interleave)
        .into_iter()
        .map(|(addr, _)| addr)
        .collect()
}

fn order_candidates_rfc8305(
    candidates: &[(SocketAddr, Option<IpAddr>)],
    strategy: Option<weneed_routing_core::DnsIpStrategy>,
    interleave: usize,
) -> Vec<(SocketAddr, Option<IpAddr>)> {
    use std::collections::VecDeque;
    use weneed_routing_core::DnsIpStrategy;

    let mut deduped: Vec<(SocketAddr, Option<IpAddr>)> = Vec::with_capacity(candidates.len());
    for &(addr, src) in candidates {
        if !deduped.iter().any(|(existing, _)| *existing == addr) {
            deduped.push((addr, src));
        }
    }
    match strategy {
        Some(DnsIpStrategy::Ipv4Only) => {
            deduped.retain(|(addr, _)| addr.ip().to_canonical().is_ipv4());
            return deduped;
        }
        Some(DnsIpStrategy::Ipv6Only) => {
            deduped.retain(|(addr, _)| addr.ip().to_canonical().is_ipv6());
            return deduped;
        }
        _ => {}
    }
    let mut v4s = VecDeque::new();
    let mut v6s = VecDeque::new();
    for item in deduped {
        if item.0.ip().to_canonical().is_ipv6() {
            v6s.push_back(item);
        } else {
            v4s.push_back(item);
        }
    }
    let prefer_v6 = match strategy {
        Some(DnsIpStrategy::PreferIpv4) => false,
        Some(DnsIpStrategy::PreferIpv6) => true,
        Some(DnsIpStrategy::Dual) | None => candidates
            .first()
            .is_some_and(|(first, _)| first.ip().to_canonical().is_ipv6()),
        Some(DnsIpStrategy::Ipv4Only | DnsIpStrategy::Ipv6Only) => unreachable!(),
    };
    let (mut primary, mut secondary) = if prefer_v6 { (v6s, v4s) } else { (v4s, v6s) };
    if interleave == 0 {
        let mut out = Vec::with_capacity(primary.len() + secondary.len());
        out.extend(primary);
        out.extend(secondary);
        return out;
    }
    let step = interleave.max(1);
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    while !primary.is_empty() || !secondary.is_empty() {
        for _ in 0..step {
            if let Some(item) = primary.pop_front() {
                out.push(item);
            } else {
                break;
            }
        }
        if let Some(item) = secondary.pop_front() {
            out.push(item);
        }
    }
    out
}

async fn dial_one_candidate(
    platform: PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    addr: SocketAddr,
    source: Option<IpAddr>,
    limit: Instant,
    scope: Option<ResolverScope>,
    attempt_cancel: CancellationToken,
) -> Result<(tokio::net::TcpStream, PathLease, Option<ConnectionPermit>), VlessRawFailure> {
    let reservation = platform
        .reserve_outbound_socket()
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    let (socket, lease) = platform
        .connect_tcp_tokio_event_with_lease_scoped(
            purpose,
            addr,
            source,
            limit,
            || {
                if attempt_cancel.is_cancelled() {
                    Err(PlatformNetworkError::Cancelled)
                } else if Instant::now() >= limit {
                    Err(PlatformNetworkError::DeadlineExceeded)
                } else {
                    Ok(())
                }
            },
            attempt_cancel.cancelled(),
            scope,
        )
        .await
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    Ok((socket, lease, reservation))
}

type TcpDialAttemptResult =
    Result<(tokio::net::TcpStream, PathLease, Option<ConnectionPermit>), VlessRawFailure>;

#[allow(
    clippy::too_many_lines,
    reason = "RFC 8305 fallback keeps sequential mode and staggered Happy Eyeballs JoinSet racing in one self-contained function"
)]
async fn connect_plain_tcp_multi_fallback(
    platform: &PlatformNetwork,
    purpose: PlatformNetworkPurpose,
    candidates: &[(SocketAddr, Option<IpAddr>)],
    limit: Instant,
    scope: Option<ResolverScope>,
    cancel: &CancellationToken,
) -> TcpDialAttemptResult {
    use std::collections::VecDeque;

    let (he_enabled, he_delay_ms, he_interleave, he_max_concurrent) =
        platform.happy_eyeballs_settings();
    let ip_strategy = platform.outbound_dial().and_then(|c| c.ip_strategy);
    let ordered = order_candidates_rfc8305(candidates, ip_strategy, he_interleave);
    if ordered.is_empty() {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::HostUnreachable),
        ));
    }

    if !he_enabled || ordered.len() == 1 || he_max_concurrent <= 1 {
        let mut last_err = None;
        for (addr, source) in ordered {
            if cancel.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            if Instant::now() >= limit {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
            }
            match dial_one_candidate(
                platform.clone(),
                purpose,
                addr,
                source,
                limit,
                scope,
                cancel.clone(),
            )
            .await
            {
                Ok(win) => return Ok(win),
                Err(err) => {
                    if matches!(err.kind, Kind::Cancelled | Kind::Deadline) {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| {
            VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
        }));
    }

    let race_cancel = CancellationToken::new();
    let max_concurrent = he_max_concurrent.max(1);
    let mut pending: VecDeque<(SocketAddr, Option<IpAddr>)> = ordered.into();
    let mut join_set = tokio::task::JoinSet::new();
    let mut last_err: Option<VlessRawFailure> = None;

    let spawn_attempt =
        |set: &mut tokio::task::JoinSet<TcpDialAttemptResult>,
         addr: SocketAddr,
         source: Option<IpAddr>| {
            let child = race_cancel.clone();
            let outer = cancel.clone();
            let plat = platform.clone();
            set.spawn(async move {
                tokio::select! {
                    biased;
                    () = outer.cancelled() => Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled)),
                    () = child.cancelled() => Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled)),
                    res = dial_one_candidate(plat, purpose, addr, source, limit, scope, child.clone()) => res,
                }
            });
        };

    if let Some((addr, source)) = pending.pop_front() {
        spawn_attempt(&mut join_set, addr, source);
    }

    let delay = Duration::from_millis(he_delay_ms);
    let mut next_spawn_at: Option<Instant> = (!pending.is_empty()).then(|| Instant::now() + delay);

    loop {
        if join_set.is_empty() {
            if let Some((addr, source)) = pending.pop_front() {
                spawn_attempt(&mut join_set, addr, source);
                next_spawn_at = (!pending.is_empty()).then(|| Instant::now() + delay);
            } else {
                break;
            }
        }
        let can_spawn = !pending.is_empty() && join_set.len() < max_concurrent;
        let stagger_sleep = async {
            if let (true, Some(when)) = (can_spawn, next_spawn_at) {
                tokio::time::sleep_until(when.into()).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                race_cancel.cancel();
                join_set.abort_all();
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            () = tokio::time::sleep_until(limit.into()) => {
                race_cancel.cancel();
                join_set.abort_all();
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
            }
            Some(joined) = join_set.join_next() => {
                match joined {
                    Ok(Ok(win)) => {
                        race_cancel.cancel();
                        join_set.abort_all();
                        return Ok(win);
                    }
                    Ok(Err(err)) => {
                        last_err = Some(err);
                        if !pending.is_empty() && join_set.len() < max_concurrent {
                            if let Some((addr, source)) = pending.pop_front() {
                                spawn_attempt(&mut join_set, addr, source);
                            }
                            next_spawn_at = (!pending.is_empty()).then(|| Instant::now() + delay);
                        }
                    }
                    Err(_) => {}
                }
            }
            () = stagger_sleep => {
                if let Some((addr, source)) = pending.pop_front() {
                    spawn_attempt(&mut join_set, addr, source);
                }
                next_spawn_at = (!pending.is_empty()).then(|| Instant::now() + delay);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
    }))
}

/// Connects an outbound Unix domain stream via registered runtime dial hooks.
///
/// # Errors
///
/// Returns [`VlessRawFailure`] if runtime dial hooks are unregistered or Unix dialing fails.
#[cfg(unix)]
pub async fn connect_outbound_unix_stream(
    platform: &PlatformNetwork,
    path: &str,
    buffers: crate::policy_types::UnixDialBuffers,
    deadline: Instant,
    cancel: &CancellationToken,
    expected_scope: Option<ResolverScope>,
) -> Result<(tokio::net::UnixStream, PathLease), VlessRawFailure> {
    let Some(hooks) = crate::hooks::runtime_dial_hooks() else {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
    };
    hooks
        .connect_outbound_unix_stream(platform, path, buffers, deadline, cancel, expected_scope)
        .await
}

#[cfg(test)]
mod multi_ip_happy_eyeballs_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rfc8305_ordering_interleaves_and_filters_candidates() {
        let v4_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let v4_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443);
        let v6_1 = SocketAddr::new("::1".parse().unwrap(), 443);
        let v6_2 = SocketAddr::new("::2".parse().unwrap(), 443);
        let raw = [(v4_1, None), (v4_2, None), (v6_1, None), (v6_2, None)];

        let ordered = order_candidates_rfc8305(
            &raw,
            Some(weneed_routing_core::DnsIpStrategy::PreferIpv6),
            1,
        );
        let addrs: Vec<SocketAddr> = ordered.into_iter().map(|(a, _)| a).collect();
        assert_eq!(addrs, vec![v6_1, v4_1, v6_2, v4_2]);

        let v4_only = order_candidates_rfc8305(
            &raw,
            Some(weneed_routing_core::DnsIpStrategy::Ipv4Only),
            1,
        );
        assert_eq!(
            v4_only.into_iter().map(|(a, _)| a).collect::<Vec<_>>(),
            vec![v4_1, v4_2]
        );
    }

    #[tokio::test]
    async fn connect_plain_tcp_candidates_races_past_refused_primary_to_live_secondary() {
        let live = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let live_addr = live.local_addr().unwrap();
        let dead = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let platform = PlatformNetwork::new(
            std::sync::Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
        );
        let cancel = CancellationToken::new();
        let facts = RawSessionFacts::new();

        // Positive: dead candidate 0 followed by live candidate 1 succeeds via multi-IP fallback/race.
        let (stream, _lease, _permit) = connect_plain_tcp_candidates(
            &platform,
            PlatformNetworkPurpose::VlessRawTcp,
            &[(dead_addr, None), (live_addr, None)],
            Instant::now() + Duration::from_secs(5),
            None,
            &cancel,
            &facts,
        )
        .await
        .expect("multi-IP Happy Eyeballs must connect to live secondary");
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        drop(stream);

        // Negative: all candidates refused returns Err.
        let refused_secondary = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let refused_secondary_addr = refused_secondary.local_addr().unwrap();
        drop(refused_secondary);
        let err = connect_plain_tcp_candidates(
            &platform,
            PlatformNetworkPurpose::VlessRawTcp,
            &[(dead_addr, None), (refused_secondary_addr, None)],
            Instant::now() + Duration::from_secs(3),
            None,
            &cancel,
            &facts,
        )
        .await;
        assert!(err.is_err(), "all dead candidates must fail");
    }

    #[test]
    fn connect_timeout_above_ten_seconds_is_not_capped_at_10s() {
        let base = PlatformNetwork::new(
            std::sync::Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
        );
        let now = Instant::now();
        let caller_deadline = now + Duration::from_secs(60);

        // Positive: connectTimeoutSecs = 25s must NOT be capped to 10s.
        let p25 = base.clone().with_phase_timeouts(
            Some(Duration::from_secs(25)),
            Some(Duration::from_secs(5)),
        );
        let eff25 = effective_connect_deadline(&p25, caller_deadline);
        let remaining25 = eff25.saturating_duration_since(now);
        assert!(
            remaining25 >= Duration::from_secs(24),
            "25s connect timeout must not be clamped to 10s; got {remaining25:?}"
        );
        assert!(
            remaining25 <= Duration::from_secs(26),
            "25s connect timeout should still cap a 60s caller deadline; got {remaining25:?}"
        );

        // Positive: no explicit connect timeout uses caller deadline without a 10s cap.
        let eff_none = effective_connect_deadline(&base, caller_deadline);
        assert_eq!(eff_none, caller_deadline);

        // Negative: a shorter caller deadline still bounds the connect phase.
        let short_caller = now + Duration::from_secs(3);
        let eff_short = effective_connect_deadline(&p25, short_caller);
        assert_eq!(eff_short, short_caller);

        // Negative: handshake_timeout does NOT shorten connect_timeout.
        let p_short_hs = base.with_phase_timeouts(
            Some(Duration::from_secs(20)),
            Some(Duration::from_secs(2)),
        );
        let eff_short_hs = effective_connect_deadline(&p_short_hs, caller_deadline);
        assert!(
            eff_short_hs.saturating_duration_since(now) >= Duration::from_secs(19),
            "handshakeTimeoutSecs=2 must not shrink connectTimeoutSecs=20"
        );
    }

    fn tfo_test_platform() -> PlatformNetwork {
        let dial_cfg = weneed_platform_net::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..weneed_platform_net::platform_network::OutboundDialConfig::default()
        };
        PlatformNetwork::new(
            std::sync::Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
        )
        .with_outbound_dial(dial_cfg)
    }

    #[tokio::test]
    async fn connect_plain_tcp_platform_tfo_echo_and_banner() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let platform = tfo_test_platform();
        let cancel = CancellationToken::new();
        let facts = RawSessionFacts::new();

        // 1. Single candidate, client-speaks-first echo roundtrip with TFO enabled.
        let echo_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut srv, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = srv.read(&mut buf).await.unwrap();
            srv.write_all(&buf[..n]).await.unwrap();
            srv.flush().await.unwrap();
        });

        let (stream, _lease, _permit) = connect_plain_tcp_platform(
            &platform,
            PlatformNetworkPurpose::VlessRawTcp,
            echo_addr,
            None,
            Instant::now() + Duration::from_secs(5),
            None,
            &cancel,
            &facts,
            false,
        )
        .await
        .expect("single-candidate platform TFO dial must succeed");
        #[cfg(any(windows, target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        assert!(
            matches!(stream, weneed_platform_net::PlatformTcpStream::DeferredTfo(_)),
            "expected DeferredTfo for single candidate without anti-DPI"
        );

        let mut io = crate::vless_raw_io::RawIo::from_platform_tcp(stream, None);
        let payload = b"d5e-plain-tfo-syn-payload";
        io.write_all(payload).await.unwrap();
        io.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        io.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        assert!(io.tcp_stream_ref().is_some());
        #[cfg(windows)]
        assert!(
            io.used_tfo_syn_data(),
            "Windows ConnectEx client-speaks-first must transmit initial payload via TFO SYN+data"
        );
        echo_task.await.unwrap();
        drop(io);

        // 2. Single candidate, server-speaks-first banner protocol (read before write, zero deadlock).
        let banner_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let banner_addr = banner_listener.local_addr().unwrap();
        let banner_bytes = b"220 D5E-TFO-BANNER\r\n";
        let banner_task = tokio::spawn(async move {
            let (mut srv, _) = banner_listener.accept().await.unwrap();
            srv.write_all(banner_bytes).await.unwrap();
            srv.flush().await.unwrap();
            let mut reply = [0u8; 6];
            srv.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"QUIT\r\n");
            srv.write_all(b"221 OK\r\n").await.unwrap();
            srv.flush().await.unwrap();
        });

        let (banner_stream, _lease, _permit) = connect_plain_tcp_platform(
            &platform,
            PlatformNetworkPurpose::VlessRawTcp,
            banner_addr,
            None,
            Instant::now() + Duration::from_secs(5),
            None,
            &cancel,
            &facts,
            false,
        )
        .await
        .expect("banner platform TFO dial must succeed");
        let mut banner_io = crate::vless_raw_io::RawIo::from_platform_tcp(banner_stream, None);
        let mut got_banner = vec![0u8; banner_bytes.len()];
        tokio::time::timeout(Duration::from_secs(3), banner_io.read_exact(&mut got_banner))
            .await
            .expect("server-speaks-first banner must not deadlock")
            .unwrap();
        assert_eq!(got_banner, banner_bytes);
        banner_io.write_all(b"QUIT\r\n").await.unwrap();
        banner_io.flush().await.unwrap();
        let mut bye = [0u8; 8];
        banner_io.read_exact(&mut bye).await.unwrap();
        assert_eq!(&bye, b"221 OK\r\n");
        banner_task.await.unwrap();
    }

    #[tokio::test]
    async fn connect_plain_tcp_platform_suppresses_tfo_for_antidpi_and_multi_ip() {
        let platform = tfo_test_platform();
        let cancel = CancellationToken::new();
        let facts = RawSessionFacts::new();

        // 1. Anti-DPI active suppresses deferred TFO and connects eagerly.
        let anti_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let anti_addr = anti_listener.local_addr().unwrap();
        let (anti_stream, _lease, _permit) = connect_plain_tcp_platform(
            &platform,
            PlatformNetworkPurpose::VlessRawTcp,
            anti_addr,
            None,
            Instant::now() + Duration::from_secs(5),
            None,
            &cancel,
            &facts,
            true,
        )
        .await
        .expect("anti-DPI eager dial must succeed");
        assert!(
            matches!(anti_stream, weneed_platform_net::PlatformTcpStream::Connected(_)),
            "anti-DPI must suppress deferred TFO"
        );
        drop(anti_stream);

        // 2. Multi-IP candidate list with TFO enabled suppresses deferred TFO so Happy Eyeballs
        //    races past dead primary to live secondary.
        let dead = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let live = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let live_addr = live.local_addr().unwrap();
        let (he_stream, _lease, _permit) = connect_plain_tcp_platform_candidates(
            &platform,
            PlatformNetworkPurpose::VlessRawTcp,
            &[(dead_addr, None), (live_addr, None)],
            Instant::now() + Duration::from_secs(5),
            None,
            &cancel,
            &facts,
            false,
        )
        .await
        .expect("multi-IP Happy Eyeballs with TFO enabled must connect to live secondary");
        assert!(
            matches!(he_stream, weneed_platform_net::PlatformTcpStream::Connected(_)),
            "multi-candidate race must suppress deferred TFO"
        );
        assert_eq!(he_stream.peer_addr().unwrap(), live_addr);
    }
}
