// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 8305 Happy Eyeballs v2 candidate ordering and staggered concurrent TCP dialing.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use weneed_platform_net::PlatformIoErrorKind;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DnsIpStrategy;
use weneed_routing_core::{NetworkSelectionPlan, NetworkSelectionStrategy};

use crate::connection_budget::ConnectionPermit;
use crate::platform_network::{
    NetworkSelectionCandidates, PlatformNetwork, current_inbound_source_context,
    with_inbound_source_context,
};
use crate::tcp_dispatcher::DirectSocketTarget;
use crate::{PathLease, PlatformNetworkError, PlatformNetworkPurpose, ResolverScope, TcpDispatchError};

/// Orders candidate socket addresses per RFC 8305 §4 interleaving and `dial.ipStrategy`.
#[must_use]
pub(crate) fn order_candidates(
    addrs: &[SocketAddr],
    strategy: Option<DnsIpStrategy>,
    interleave: usize,
) -> Vec<SocketAddr> {
    let mut deduped = Vec::with_capacity(addrs.len());
    for &addr in addrs {
        if !deduped.contains(&addr) {
            deduped.push(addr);
        }
    }
    match strategy {
        Some(DnsIpStrategy::Ipv4Only) => {
            deduped.retain(|addr| addr.ip().to_canonical().is_ipv4());
            return deduped;
        }
        Some(DnsIpStrategy::Ipv6Only) => {
            deduped.retain(|addr| addr.ip().to_canonical().is_ipv6());
            return deduped;
        }
        _ => {}
    }

    let mut v4s = VecDeque::new();
    let mut v6s = VecDeque::new();
    for addr in deduped {
        if addr.ip().to_canonical().is_ipv6() {
            v6s.push_back(addr);
        } else {
            v4s.push_back(addr);
        }
    }

    let prefer_v6 = match strategy {
        Some(DnsIpStrategy::PreferIpv4 | DnsIpStrategy::Ipv4Only) => false,
        Some(DnsIpStrategy::PreferIpv6 | DnsIpStrategy::Ipv6Only) => true,
        Some(DnsIpStrategy::Dual) | None => addrs
            .first()
            .is_some_and(|first| first.ip().to_canonical().is_ipv6()),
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
            if let Some(addr) = primary.pop_front() {
                out.push(addr);
            } else {
                break;
            }
        }
        if let Some(addr) = secondary.pop_front() {
            out.push(addr);
        }
    }
    out
}

#[derive(Clone)]
pub(crate) struct HappyEyeballsAttempt {
    pub(crate) target: DirectSocketTarget,
    pub(crate) platform: PlatformNetwork,
    pub(crate) is_fallback: bool,
    /// Delay before Fallback may race, measured once per connection.
    fallback_after_ms: Option<u64>,
    pub(crate) stagger_before_ms: u64,
}

pub(crate) struct HappyEyeballsWin {
    pub(crate) socket: tokio::net::TcpStream,
    pub(crate) lease: PathLease,
    pub(crate) reservation: Option<ConnectionPermit>,
    pub(crate) target: DirectSocketTarget,
    pub(crate) platform: PlatformNetwork,
    pub(crate) is_fallback: bool,
}

pub(crate) struct PlatformHappyEyeballsWin {
    pub(crate) socket: weneed_platform_net::PlatformTcpStream,
    pub(crate) lease: PathLease,
    pub(crate) reservation: Option<ConnectionPermit>,
    pub(crate) target: DirectSocketTarget,
    pub(crate) platform: PlatformNetwork,
    pub(crate) is_fallback: bool,
}

/// Expands each direct target with its own `networkSelection` candidate interfaces.
pub(crate) fn build_direct_attempts(
    base_platform: &PlatformNetwork,
    targets: &[DirectSocketTarget],
    route_network_selection: Option<&NetworkSelectionPlan>,
    delay_ms: u64,
) -> Result<Vec<HappyEyeballsAttempt>, TcpDispatchError> {
    if targets.is_empty() {
        return Err(TcpDispatchError::DnsNoAddress);
    }
    let selections = base_platform.resolve_network_selection_interfaces_for_targets(
        route_network_selection,
        targets.iter().map(|target| target.address.ip()),
    );
    build_selected_attempts(
        base_platform,
        targets.iter().copied().zip(selections),
        delay_ms,
    )
}

fn build_selected_attempts(
    base_platform: &PlatformNetwork,
    candidates: impl IntoIterator<Item = (DirectSocketTarget, NetworkSelectionCandidates)>,
    delay_ms: u64,
) -> Result<Vec<HappyEyeballsAttempt>, TcpDispatchError> {
    let mut attempts = Vec::new();
    for (target, selection) in candidates {
        let mut push = |platform, is_fallback, fallback_after_ms| {
            let stagger_before_ms = if attempts.is_empty() { 0 } else { delay_ms };
            attempts.push(HappyEyeballsAttempt {
                target,
                platform,
                is_fallback,
                fallback_after_ms,
                stagger_before_ms,
            });
        };
        match selection {
            NetworkSelectionCandidates::NoMatchingInterface => {}
            NetworkSelectionCandidates::NoneNeeded => push(base_platform.clone(), false, None),
            NetworkSelectionCandidates::Ordered {
                primary,
                fallback,
                strategy,
                fallback_delay_ms,
            } => match strategy {
                NetworkSelectionStrategy::Default => {
                    if let Some(iface) = primary.first().or_else(|| fallback.first()) {
                        push(base_platform.with_interface_override(iface), false, None);
                    }
                }
                NetworkSelectionStrategy::Hybrid | NetworkSelectionStrategy::Fallback => {
                    for iface in primary {
                        push(base_platform.with_interface_override(&iface), false, None);
                    }
                    let gate = matches!(strategy, NetworkSelectionStrategy::Fallback)
                        .then_some(fallback_delay_ms);
                    for iface in fallback {
                        push(base_platform.with_interface_override(&iface), true, gate);
                    }
                }
            },
        }
    }
    if attempts.is_empty() {
        return Err(TcpDispatchError::RouteRejected);
    }
    Ok(attempts)
}

async fn attempt_connect(
    attempt: HappyEyeballsAttempt,
    purpose: PlatformNetworkPurpose,
    deadline: Instant,
    cancel: CancellationToken,
    resolver_scope: Option<ResolverScope>,
) -> Result<HappyEyeballsWin, TcpDispatchError> {
    let reservation = attempt
        .platform
        .reserve_outbound_socket()
        .map_err(TcpDispatchError::Platform)?;
    let (socket, lease) = attempt
        .platform
        .connect_tcp_tokio_event_with_lease_scoped(
            purpose,
            attempt.target.address,
            attempt.target.source,
            deadline,
            || {
                if cancel.is_cancelled() {
                    Err(PlatformNetworkError::Cancelled)
                } else if Instant::now() >= deadline {
                    Err(PlatformNetworkError::DeadlineExceeded)
                } else {
                    Ok(())
                }
            },
            cancel.cancelled(),
            resolver_scope,
        )
        .await
        .map_err(|error| match error {
            PlatformNetworkError::Cancelled => TcpDispatchError::Cancelled,
            PlatformNetworkError::DeadlineExceeded => TcpDispatchError::DeadlineExceeded,
            error => TcpDispatchError::Platform(error),
        })?;
    Ok(HappyEyeballsWin {
        socket,
        lease,
        reservation,
        target: attempt.target,
        platform: attempt.platform,
        is_fallback: attempt.is_fallback,
    })
}

fn target_supports_source_family(
    platform: &PlatformNetwork,
    target: &DirectSocketTarget,
) -> bool {
    if platform.tcp_detour_dialer().is_some() {
        return true;
    }
    let target_is_ipv4 = target.address.is_ipv4();
    if target
        .source
        .is_some_and(|src| src.is_ipv4() != target_is_ipv4)
    {
        return false;
    }
    platform.default_path_supports_family(target_is_ipv4)
}

fn attempt_supports_source_family(attempt: &HappyEyeballsAttempt) -> bool {
    target_supports_source_family(&attempt.platform, &attempt.target)
}

/// Drops attempts guaranteed to fail with `SourceFamilyMismatch` whenever at least one
/// family-compatible candidate exists; if all candidates are incompatible, preserves them
/// so the real `SourceFamilyMismatch` surfaces cleanly.
fn prefilter_source_family(mut attempts: Vec<HappyEyeballsAttempt>) -> Vec<HappyEyeballsAttempt> {
    let has_compatible = attempts.iter().any(attempt_supports_source_family);
    let has_incompatible = attempts
        .iter()
        .any(|attempt| !attempt_supports_source_family(attempt));
    if has_compatible && has_incompatible {
        let original_first_kept = attempts
            .first()
            .is_some_and(attempt_supports_source_family);
        attempts.retain(attempt_supports_source_family);
        if !original_first_kept
            && let Some(first) = attempts.first_mut()
        {
            first.stagger_before_ms = 0;
        }
    }
    attempts
}

const fn error_priority(err: TcpDispatchError) -> u8 {
    match err {
        TcpDispatchError::Platform(PlatformNetworkError::SourceFamilyMismatch) => 1,
        TcpDispatchError::Platform(PlatformNetworkError::Connect {
            kind:
                PlatformIoErrorKind::NetworkUnreachable | PlatformIoErrorKind::HostUnreachable,
        }) => 2,
        TcpDispatchError::Cancelled
        | TcpDispatchError::Platform(PlatformNetworkError::Cancelled) => 4,
        _ => 3,
    }
}

fn record_best_error(best: &mut Option<TcpDispatchError>, candidate: TcpDispatchError) {
    let should_replace = best
        .is_none_or(|current| error_priority(candidate) >= error_priority(current));
    if should_replace {
        *best = Some(candidate);
    }
}

async fn race_sequential(
    mut filtered: Vec<HappyEyeballsAttempt>,
    purpose: PlatformNetworkPurpose,
    deadline: Instant,
    cancel: &CancellationToken,
    resolver_scope: Option<ResolverScope>,
) -> Result<HappyEyeballsWin, TcpDispatchError> {
    // Sequential dialing fails over only after all preferred attempts have failed.
    if filtered
        .iter()
        .any(|attempt| attempt.fallback_after_ms.is_some())
    {
        filtered.sort_by_key(|attempt| attempt.fallback_after_ms.is_some());
    }
    let count = filtered.len();
    let mut best_err: Option<TcpDispatchError> = None;
    for (idx, attempt) in filtered.into_iter().enumerate() {
        if cancel.is_cancelled() {
            return Err(TcpDispatchError::Cancelled);
        }
        if Instant::now() >= deadline {
            let deadline_err = TcpDispatchError::DeadlineExceeded;
            return Err(best_err
                .filter(|&prev| error_priority(prev) >= error_priority(deadline_err))
                .unwrap_or(deadline_err));
        }
        let attempt_deadline =
            crate::tcp_dispatcher::address_attempt_deadline(deadline, count - idx);
        match attempt_connect(
            attempt,
            purpose,
            attempt_deadline,
            cancel.clone(),
            resolver_scope,
        )
        .await
        {
            Ok(win) => return Ok(win),
            Err(TcpDispatchError::Cancelled) if cancel.is_cancelled() => {
                return Err(TcpDispatchError::Cancelled);
            }
            Err(err) => record_best_error(&mut best_err, err),
        }
    }
    Err(best_err.unwrap_or(TcpDispatchError::DnsNoAddress))
}

/// Shared RFC 8305 Happy Eyeballs dialing policy and lifetime inputs.
pub(crate) struct HappyEyeballsRaceOptions<'a> {
    pub(crate) purpose: PlatformNetworkPurpose,
    pub(crate) enabled: bool,
    pub(crate) max_concurrent_try: usize,
    pub(crate) deadline: Instant,
    pub(crate) cancel: &'a CancellationToken,
    pub(crate) resolver_scope: Option<ResolverScope>,
}

/// Dials ordered attempts either strictly sequentially (`!enabled`) or via staggered Happy Eyeballs
/// concurrent racing (`delay_ms`, `max_concurrent_try`), returning the first connected socket and
/// cancelling all remaining attempts.
pub(crate) async fn race_happy_eyeballs<V>(
    attempts: Vec<HappyEyeballsAttempt>,
    options: &HappyEyeballsRaceOptions<'_>,
    mut validate_attempt: V,
) -> Result<HappyEyeballsWin, TcpDispatchError>
where
    V: FnMut(&DirectSocketTarget) -> Result<(), TcpDispatchError>,
{
    if attempts.is_empty() {
        return Err(TcpDispatchError::DnsNoAddress);
    }

    let mut filtered = Vec::with_capacity(attempts.len());
    let mut last_pre_err = None;
    for attempt in attempts {
        match validate_attempt(&attempt.target) {
            Ok(()) => filtered.push(attempt),
            Err(err) => last_pre_err = Some(err),
        }
    }
    if filtered.is_empty() {
        return Err(last_pre_err.unwrap_or(TcpDispatchError::RouteRejected));
    }
    let filtered = prefilter_source_family(filtered);

    race_happy_eyeballs_filtered(
        filtered,
        options.purpose,
        options.enabled,
        options.max_concurrent_try,
        options.deadline,
        options.cancel,
        options.resolver_scope,
    )
    .await
}

/// Platform-aware variant of [`race_happy_eyeballs`]: uses deferred TFO `SYN`-with-data when
/// exactly one validated candidate/interface attempt exists and deferred TFO is eligible;
/// otherwise races eagerly via [`race_happy_eyeballs`] so unreachable primaries fail fast.
pub(crate) async fn race_happy_eyeballs_platform<V>(
    attempts: Vec<HappyEyeballsAttempt>,
    options: &HappyEyeballsRaceOptions<'_>,
    session_cancel: Option<&CancellationToken>,
    anti_dpi_active: bool,
    mut validate_attempt: V,
) -> Result<PlatformHappyEyeballsWin, TcpDispatchError>
where
    V: FnMut(&DirectSocketTarget) -> Result<(), TcpDispatchError>,
{
    let HappyEyeballsRaceOptions {
        purpose,
        enabled,
        max_concurrent_try,
        deadline,
        cancel,
        resolver_scope,
    } = *options;
    if attempts.is_empty() {
        return Err(TcpDispatchError::DnsNoAddress);
    }

    let mut filtered = Vec::with_capacity(attempts.len());
    let mut last_pre_err = None;
    for attempt in attempts {
        match validate_attempt(&attempt.target) {
            Ok(()) => filtered.push(attempt),
            Err(err) => last_pre_err = Some(err),
        }
    }
    if filtered.is_empty() {
        return Err(last_pre_err.unwrap_or(TcpDispatchError::RouteRejected));
    }
    let mut filtered = prefilter_source_family(filtered);

    if filtered.len() == 1
        && filtered
            .first()
            .is_some_and(|a| a.platform.should_use_deferred_tfo(anti_dpi_active, false))
        && let Some(attempt) = filtered.pop()
    {
        if cancel.is_cancelled() {
            return Err(TcpDispatchError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(TcpDispatchError::DeadlineExceeded);
        }
        let reservation = attempt
            .platform
            .reserve_outbound_socket()
            .map_err(TcpDispatchError::Platform)?;
        let cancel_set = match session_cancel {
            Some(extra) => weneed_platform_net::PlatformCancellationSet::from_tokens([
                cancel.clone(),
                extra.clone(),
            ]),
            None => weneed_platform_net::PlatformCancellationSet::single(cancel.clone()),
        };
        let (socket, lease) = attempt
            .platform
            .connect_tcp_platform_event_with_lease_scoped(
                purpose,
                attempt.target.address,
                attempt.target.source,
                deadline,
                &cancel_set,
                resolver_scope,
                anti_dpi_active,
                false,
            )
            .await
            .map_err(|error| match error {
                PlatformNetworkError::Cancelled => TcpDispatchError::Cancelled,
                PlatformNetworkError::DeadlineExceeded => TcpDispatchError::DeadlineExceeded,
                error => TcpDispatchError::Platform(error),
            })?;
        return Ok(PlatformHappyEyeballsWin {
            socket,
            lease,
            reservation,
            target: attempt.target,
            platform: attempt.platform,
            is_fallback: attempt.is_fallback,
        });
    }

    let win = race_happy_eyeballs_filtered(
        filtered,
        purpose,
        enabled,
        max_concurrent_try,
        deadline,
        cancel,
        resolver_scope,
    )
    .await?;
    Ok(PlatformHappyEyeballsWin {
        socket: weneed_platform_net::PlatformTcpStream::Connected(win.socket),
        lease: win.lease,
        reservation: win.reservation,
        target: win.target,
        platform: win.platform,
        is_fallback: win.is_fallback,
    })
}

/// Starts a preferred attempt immediately, with a single absolute fallback gate.
fn first_attempt(
    pending: &VecDeque<HappyEyeballsAttempt>,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> (usize, Option<tokio::time::Instant>) {
    let primary = pending.iter().position(|a| a.fallback_after_ms.is_none());
    let gate = primary
        .and_then(|_| pending.iter().find_map(|a| a.fallback_after_ms))
        .map(|ms| {
            now.checked_add(Duration::from_millis(ms))
                .unwrap_or(deadline)
                .min(deadline)
        });
    (primary.unwrap_or(0), gate)
}

/// Selects the next eligible attempt without changing the ordinary HE queue order.
/// A failed attempt clears `last_launch`, accelerating the next ordinary attempt.
fn next_attempt(
    pending: &VecDeque<HappyEyeballsAttempt>,
    fallback_at: Option<tokio::time::Instant>,
    active: usize,
    max_concurrent: usize,
    now: tokio::time::Instant,
    last_launch: Option<tokio::time::Instant>,
    deadline: tokio::time::Instant,
) -> Option<(usize, tokio::time::Instant)> {
    let ordinary_at = |attempt: &HappyEyeballsAttempt| {
        last_launch.map_or(now, |started| {
            started
                .checked_add(Duration::from_millis(attempt.stagger_before_ms.max(1)))
                .unwrap_or(deadline)
                .min(deadline)
        })
    };
    let first = pending.front()?;
    if let Some(gate) = fallback_at
        && let Some(fallback_index) = pending.iter().position(|a| a.fallback_after_ms.is_some())
    {
        let primary_index = pending.iter().position(|a| a.fallback_after_ms.is_none());
        if now >= gate || (active == 0 && primary_index.is_none()) {
            return Some((fallback_index, now));
        }
        // The global deadline wins ties. Only reserve a slot when the
        // fallback can actually use it before the operation expires.
        if let Some(index) = primary_index
            && (gate >= deadline || active < max_concurrent - 1)
        {
            let at = ordinary_at(&pending[index]);
            if at < gate {
                return Some((index, at));
            }
        }
        return Some((fallback_index, gate));
    }
    Some((0, ordinary_at(first)))
}

async fn race_happy_eyeballs_filtered(
    filtered: Vec<HappyEyeballsAttempt>,
    purpose: PlatformNetworkPurpose,
    enabled: bool,
    max_concurrent_try: usize,
    deadline: Instant,
    cancel: &CancellationToken,
    resolver_scope: Option<ResolverScope>,
) -> Result<HappyEyeballsWin, TcpDispatchError> {
    let max_concurrent = max_concurrent_try.max(1);
    if !enabled || filtered.len() == 1 || max_concurrent == 1 {
        return race_sequential(filtered, purpose, deadline, cancel, resolver_scope).await;
    }

    let inbound_ctx = current_inbound_source_context().unwrap_or_default();
    let mut pending: VecDeque<HappyEyeballsAttempt> = filtered.into();
    let mut join_set: JoinSet<(usize, Result<HappyEyeballsWin, TcpDispatchError>)> = JoinSet::new();
    let attempt_cancel = CancellationToken::new();
    let mut next_id = 0_usize;
    let mut best_err: Option<TcpDispatchError> = None;

    let spawn_next = |index: usize,
                      queue: &mut VecDeque<HappyEyeballsAttempt>,
                      set: &mut JoinSet<(usize, Result<HappyEyeballsWin, TcpDispatchError>)>,
                      id_counter: &mut usize| {
        if let Some(attempt) = queue.remove(index) {
            let id = *id_counter;
            *id_counter += 1;
            let token = attempt_cancel.clone();
            set.spawn(with_inbound_source_context(inbound_ctx, async move {
                let res = attempt_connect(attempt, purpose, deadline, token, resolver_scope).await;
                (id, res)
            }));
        }
    };

    let deadline_at = tokio::time::Instant::from_std(deadline);
    let started = tokio::time::Instant::now();
    let (first_index, mut fallback_at) = first_attempt(&pending, started, deadline_at);
    spawn_next(first_index, &mut pending, &mut join_set, &mut next_id);

    let mut last_launch = Some(started);
    let stagger = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(stagger);
    let global_deadline = tokio::time::sleep_until(deadline_at);
    tokio::pin!(global_deadline);

    while !join_set.is_empty() || !pending.is_empty() {
        let now = tokio::time::Instant::now();
        let next = next_attempt(
            &pending,
            fallback_at,
            join_set.len(),
            max_concurrent,
            now,
            last_launch,
            deadline_at,
        );
        let can_launch = next.is_some() && join_set.len() < max_concurrent;
        let (index, launch_at) = next.unwrap_or((0, deadline_at));
        stagger.as_mut().reset(launch_at);
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                attempt_cancel.cancel();
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                return Err(TcpDispatchError::Cancelled);
            }
            () = &mut global_deadline => {
                attempt_cancel.cancel();
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                let deadline_err = TcpDispatchError::DeadlineExceeded;
                let err = best_err
                    .filter(|&prev| error_priority(prev) >= error_priority(deadline_err))
                    .unwrap_or(deadline_err);
                return Err(err);
            }
            res = join_set.join_next(), if !join_set.is_empty() => {
                match res {
                    Some(Ok((_id, Ok(win)))) => {
                        attempt_cancel.cancel();
                        join_set.abort_all();
                        while join_set.join_next().await.is_some() {}
                        return Ok(win);
                    }
                    Some(Ok((_id, Err(err)))) => {
                        record_best_error(&mut best_err, err);
                        last_launch = None;
                    }
                    Some(Err(_join_err)) => {
                        record_best_error(&mut best_err, TcpDispatchError::Internal);
                        last_launch = None;
                    }
                    None => {}
                }
            }
            () = async {
                if launch_at > now {
                    stagger.as_mut().await;
                }
            }, if can_launch => {
                if pending[index].fallback_after_ms.is_some() {
                    fallback_at = None;
                }
                spawn_next(index, &mut pending, &mut join_set, &mut next_id);
                last_launch = Some(tokio::time::Instant::now());
            }
        }
    }

    attempt_cancel.cancel();
    Err(best_err.unwrap_or(TcpDispatchError::DnsNoAddress))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn v4(last: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), port)
    }

    fn v6(last: u16, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)), port)
    }

    fn selection_target(address: SocketAddr) -> DirectSocketTarget {
        DirectSocketTarget {
            address,
            source: None,
            verify_connected_peer: false,
        }
    }

    fn ordered_selection(
        strategy: NetworkSelectionStrategy,
        primary: &[&str],
        fallback: &[&str],
    ) -> NetworkSelectionCandidates {
        NetworkSelectionCandidates::Ordered {
            primary: primary.iter().copied().map(Box::from).collect(),
            fallback: fallback.iter().copied().map(Box::from).collect(),
            strategy,
            fallback_delay_ms: 700,
        }
    }

    fn attempt_bind_interface(attempt: &HappyEyeballsAttempt) -> Option<&str> {
        attempt
            .platform
            .outbound_dial()
            .and_then(|dial| dial.bind_interface.as_deref())
    }

    #[test]
    fn direct_attempts_skip_rejected_address_in_either_family() {
        use weneed_network_source::HostInterfaceKind;
        use weneed_network_source::host_routes::{
            HostInterfaceRouteInfo, HostPrefixAddress, HostRoutingSnapshot, RouteSelectionPolicy,
        };
        use weneed_platform_net::platform_network::resolve_network_selection_from_snapshot;
        use weneed_routing_core::HostNetworkType;

        let platform = PlatformNetwork::default();
        let iface = |name: &str, index, kind, addresses| HostInterfaceRouteInfo {
            index,
            ipv6_index: index,
            name: name.to_owned(),
            friendly_name: None,
            is_up: true,
            is_loopback: false,
            is_tunnel: false,
            kind,
            ipv4_metric: index,
            ipv6_metric: index,
            addresses,
        };
        let prefix = |addr: IpAddr| HostPrefixAddress {
            addr,
            prefix_len: if addr.is_ipv4() { 24 } else { 64 },
        };
        let plan = NetworkSelectionPlan {
            strategy: NetworkSelectionStrategy::Default,
            types: Some(Box::new([HostNetworkType::Wifi])),
            fallback_types: None,
            fallback_delay_ms: 700,
        };
        for (rejected, accepted) in [(v6(1, 443), v4(1, 443)), (v4(1, 443), v6(1, 443))] {
            let wifi_source = if accepted.is_ipv4() {
                v4(201, 0).ip()
            } else {
                v6(201, 0).ip()
            };
            let snapshot = HostRoutingSnapshot {
                routes_define_on_link: [false; 2],
                interfaces: vec![
                    iface(
                        "ethernet",
                        1,
                        HostInterfaceKind::Ethernet,
                        vec![prefix(v4(200, 0).ip()), prefix(v6(200, 0).ip())],
                    ),
                    iface(
                        "wifi",
                        2,
                        HostInterfaceKind::Wifi,
                        vec![prefix(wifi_source)],
                    ),
                ],
                routes: Vec::new(),
            };
            let candidates = [rejected, accepted].map(|address| {
                (
                    selection_target(address),
                    resolve_network_selection_from_snapshot(
                        &snapshot,
                        Some(address.ip()),
                        address.is_ipv6(),
                        &plan,
                        &RouteSelectionPolicy::default(),
                        None,
                    ),
                )
            });
            assert_eq!(
                candidates[0].1,
                NetworkSelectionCandidates::NoMatchingInterface
            );
            let attempts = build_selected_attempts(&platform, candidates, 300).expect("remaining eligible family");
            assert_eq!(attempts.len(), 1);
            assert_eq!(attempts[0].target.address, accepted);
            assert_eq!(attempt_bind_interface(&attempts[0]), Some("wifi"));
            assert_eq!(attempts[0].stagger_before_ms, 0);
        }
    }

    #[test]
    fn direct_attempts_keep_each_selection_and_rejection_local() {
        let platform = PlatformNetwork::default();
        let addresses = [v4(1, 443), v4(2, 443), v6(1, 443)];
        for strategy in [
            NetworkSelectionStrategy::Default,
            NetworkSelectionStrategy::Hybrid,
            NetworkSelectionStrategy::Fallback,
        ] {
            let attempts = build_selected_attempts(
                &platform,
                [
                    (
                        selection_target(addresses[0]),
                        NetworkSelectionCandidates::NoneNeeded,
                    ),
                    (
                        selection_target(addresses[1]),
                        ordered_selection(strategy, &["wifi"], &[]),
                    ),
                    (
                        selection_target(addresses[2]),
                        ordered_selection(strategy, &["ethernet"], &["cellular"]),
                    ),
                ],
                300,
            )
            .expect("eligible adapters for each address");
            assert_eq!(attempt_bind_interface(&attempts[0]), None);
            assert_eq!(attempt_bind_interface(&attempts[1]), Some("wifi"));
            assert_eq!(attempt_bind_interface(&attempts[2]), Some("ethernet"));
            assert_eq!(attempts[0].stagger_before_ms, 0);
            assert_eq!(attempts[1].stagger_before_ms, 300);
            if strategy == NetworkSelectionStrategy::Default {
                assert_eq!(attempts.len(), 3);
            } else {
                assert_eq!(attempts.len(), 4);
                assert_eq!(attempt_bind_interface(&attempts[3]), Some("cellular"));
                assert_eq!(
                    attempts[3].fallback_after_ms,
                    (strategy == NetworkSelectionStrategy::Fallback).then_some(700)
                );
            }
        }
        assert_eq!(
            build_selected_attempts(
                &platform,
                addresses.map(|addr| (
                    selection_target(addr),
                    NetworkSelectionCandidates::NoMatchingInterface,
                )),
                300,
            )
            .err(),
            Some(TcpDispatchError::RouteRejected)
        );
        let targets = addresses.map(selection_target);
        let unselected = build_direct_attempts(&platform, &targets, None, 300).expect("unconstrained direct candidates");
        assert_eq!(
            unselected
                .iter()
                .map(|a| a.target.address)
                .collect::<Vec<_>>(),
            addresses,
        );
        assert_eq!(
            build_direct_attempts(&platform, &[], None, 300).err(),
            Some(TcpDispatchError::DnsNoAddress)
        );
    }

    #[test]
    fn order_candidates_applies_rfc8305_interleaving_and_deduplication() {
        let input = vec![
            v4(1, 443),
            v4(2, 443),
            v4(1, 443),
            v6(1, 443),
            v6(2, 443),
            v6(3, 443),
        ];

        assert_eq!(
            order_candidates(&input, Some(DnsIpStrategy::PreferIpv6), 1),
            vec![v6(1, 443), v4(1, 443), v6(2, 443), v4(2, 443), v6(3, 443)]
        );
        assert_eq!(
            order_candidates(&input, Some(DnsIpStrategy::Dual), 2),
            vec![v4(1, 443), v4(2, 443), v6(1, 443), v6(2, 443), v6(3, 443)]
        );
        assert_eq!(
            order_candidates(&input, Some(DnsIpStrategy::PreferIpv6), 2),
            vec![v6(1, 443), v6(2, 443), v4(1, 443), v6(3, 443), v4(2, 443)]
        );
        assert_eq!(
            order_candidates(&input, Some(DnsIpStrategy::PreferIpv4), 1),
            vec![v4(1, 443), v6(1, 443), v4(2, 443), v6(2, 443), v6(3, 443)]
        );
        assert_eq!(
            order_candidates(&input, Some(DnsIpStrategy::Ipv4Only), 1),
            vec![v4(1, 443), v4(2, 443)]
        );
        assert_eq!(
            order_candidates(&input, Some(DnsIpStrategy::Ipv6Only), 1),
            vec![v6(1, 443), v6(2, 443), v6(3, 443)]
        );
    }

    #[tokio::test]
    async fn race_happy_eyeballs_falls_back_over_loopback_and_propagates_inbound_context() {
        let dead = weneed_platform_net::test_support::ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
        let dead_addr = dead.addr();

        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (_stream, peer) = live.accept().await.unwrap();
            peer
        });

        let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(crate::PathId(1)),
            paths: vec![
                crate::NetworkPath::new(crate::PathId(1), Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            ],
            resolver_view: 0,
        })
        .unwrap();
        let dial_cfg = crate::platform_network::OutboundDialConfig {
            bind_source_mode: Some(weneed_config_adapter::NativeBindSourceMode::InboundLocal),
            ..crate::platform_network::OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default()
            .with_network_authority(authority.clone())
            .with_outbound_dial(dial_cfg);

        let attempts = vec![
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: dead_addr,
                    source: None,
                    verify_connected_peer: false,
                },
                platform: platform.clone(),
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 0,
            },
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: live_addr,
                    source: None,
                    verify_connected_peer: false,
                },
                platform,
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 15,
            },
        ];

        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        let ctx = crate::platform_network::InboundSourceContext {
            client_peer_ip: None,
            inbound_local_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        };
        let win = with_inbound_source_context(
            ctx,
            race_happy_eyeballs(
                attempts,
                &HappyEyeballsRaceOptions {
                    purpose: PlatformNetworkPurpose::FreedomTcp,
                    enabled: true,
                    max_concurrent_try: 2,
                    deadline,
                    cancel: &cancel,
                    resolver_scope: None,
                },
                |_| Ok(()),
            ),
        )
        .await
        .unwrap();

        assert_eq!(win.target.address, live_addr);
        assert_eq!(win.socket.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
        let peer_seen = accept_task.await.unwrap();
        assert_eq!(peer_seen.ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(authority.snapshot().active_leases, 1);
        drop(win);
        assert_eq!(authority.snapshot().active_leases, 0);
    }

    #[tokio::test]
    async fn race_happy_eyeballs_platform_tfo_single_candidate() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dial_cfg = crate::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..crate::platform_network::OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default().with_outbound_dial(dial_cfg);

        let single_live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let single_addr = single_live.local_addr().unwrap();
        let single_task = tokio::spawn(async move {
            let (mut srv, _) = single_live.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = srv.read(&mut buf).await.unwrap();
            srv.write_all(&buf[..n]).await.unwrap();
            srv.flush().await.unwrap();
        });

        let single_attempt = vec![HappyEyeballsAttempt {
            target: DirectSocketTarget {
                address: single_addr,
                source: None,
                verify_connected_peer: true,
            },
            platform,
            is_fallback: false,
            fallback_after_ms: None,
            stagger_before_ms: 0,
        }];
        let cancel = CancellationToken::new();
        let mut single_win = race_happy_eyeballs_platform(
            single_attempt,
            &HappyEyeballsRaceOptions {
                purpose: PlatformNetworkPurpose::FreedomTcp,
                enabled: true,
                max_concurrent_try: 2,
                deadline: Instant::now() + Duration::from_secs(5),
                cancel: &cancel,
                resolver_scope: None,
            },
            None,
            false,
            |_| Ok(()),
        )
        .await
        .unwrap();
        #[cfg(any(windows, target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        assert!(matches!(
            single_win.socket,
            weneed_platform_net::PlatformTcpStream::DeferredTfo(_)
        ));
        assert_eq!(single_win.socket.peer_addr().unwrap(), single_addr);
        single_win.socket.write_all(b"he-tfo-ping").await.unwrap();
        single_win.socket.flush().await.unwrap();
        let mut out = [0u8; 11];
        single_win.socket.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"he-tfo-ping");
        #[cfg(windows)]
        assert!(single_win.socket.used_tfo_syn_data());
        single_task.await.unwrap();
    }

    #[tokio::test]
    async fn race_happy_eyeballs_platform_tfo_multi_candidate_races_past_dead() {
        let dial_cfg = crate::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..crate::platform_network::OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default().with_outbound_dial(dial_cfg);

        let dead = weneed_platform_net::test_support::ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
        let dead_addr = dead.addr();
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let multi_attempts = vec![
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: dead_addr,
                    source: None,
                    verify_connected_peer: false,
                },
                platform: platform.clone(),
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 0,
            },
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: live_addr,
                    source: None,
                    verify_connected_peer: false,
                },
                platform,
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 15,
            },
        ];
        let cancel = CancellationToken::new();
        let multi_win = race_happy_eyeballs_platform(
            multi_attempts,
            &HappyEyeballsRaceOptions {
                purpose: PlatformNetworkPurpose::FreedomTcp,
                enabled: true,
                max_concurrent_try: 2,
                deadline: Instant::now() + Duration::from_secs(5),
                cancel: &cancel,
                resolver_scope: None,
            },
            None,
            false,
            |_| Ok(()),
        )
        .await
        .unwrap();
        assert!(matches!(
            multi_win.socket,
            weneed_platform_net::PlatformTcpStream::Connected(_)
        ));
        assert_eq!(multi_win.target.address, live_addr);
        assert_eq!(multi_win.socket.peer_addr().unwrap(), live_addr);
    }

    #[derive(Clone, Copy, Debug)]
    enum MockDetourBehavior {
        ImmediateError(PlatformNetworkError),
        DelayedError(Duration, PlatformNetworkError),
        Deadline,
        Hang,
    }

    #[derive(Debug)]
    struct MockDetourHub {
        v4: MockDetourBehavior,
        v6: MockDetourBehavior,
        started: Option<tokio::sync::mpsc::UnboundedSender<(SocketAddr, tokio::time::Instant)>>,
    }

    impl weneed_platform_net::PlatformDetourHub for MockDetourHub {
        fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
            self
        }

        fn as_any_arc(
            self: std::sync::Arc<Self>,
        ) -> std::sync::Arc<dyn std::any::Any + Send + Sync> {
            self
        }

        fn connect_tcp<'a>(
            &'a self,
            _outbound_index: usize,
            target: SocketAddr,
            deadline: Instant,
            _cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<tokio::net::TcpStream, PlatformNetworkError>,
                    > + Send
                    + 'a,
            >,
        > {
            let behavior = if target.is_ipv4() { self.v4 } else { self.v6 };
            if let Some(started) = &self.started {
                started.send((target, tokio::time::Instant::now())).expect("attempt observer");
            }
            Box::pin(async move {
                match behavior {
                    MockDetourBehavior::ImmediateError(err) => Err(err),
                    MockDetourBehavior::DelayedError(delay, err) => {
                        tokio::time::sleep(delay).await;
                        Err(err)
                    }
                    MockDetourBehavior::Deadline => {
                        tokio::time::sleep_until(deadline.into()).await;
                        Err(PlatformNetworkError::DeadlineExceeded)
                    }
                    MockDetourBehavior::Hang => std::future::pending().await,
                }
            })
        }

        fn connect_tcp_destination_locked(
            &self,
            _outbound_index: usize,
            _target: weneed_routing_core::Destination,
            _deadline: Instant,
            _cancel: CancellationToken,
        ) -> weneed_platform_net::hooks::LockedDestinationConnectFuture<'_> {
            Box::pin(async { Err(PlatformNetworkError::Cancelled) })
        }
    }

    fn ipv4_only_loopback_platform() -> PlatformNetwork {
        let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(crate::PathId(1)),
            paths: vec![crate::NetworkPath::new(
                crate::PathId(1),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            )],
            resolver_view: 0,
        })
        .unwrap();
        PlatformNetwork::default().with_network_authority(authority)
    }

    fn detour_platform(v4: MockDetourBehavior, v6: MockDetourBehavior) -> PlatformNetwork {
        PlatformNetwork::default()
            .with_platform_detour_hub(Some(std::sync::Arc::new(MockDetourHub {
                v4,
                v6,
                started: None,
            })))
            .with_detour_index(Some(0))
    }

    fn make_attempt(
        address: SocketAddr,
        platform: PlatformNetwork,
        stagger_before_ms: u64,
    ) -> HappyEyeballsAttempt {
        HappyEyeballsAttempt {
            target: DirectSocketTarget {
                address,
                source: None,
                verify_connected_peer: false,
            },
            platform,
            is_fallback: false,
            fallback_after_ms: None,
            stagger_before_ms,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn race_fallback_keeps_delay_and_reserves_concurrent_slot() {
        for cap in [2, 3] {
            let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
            let platform = PlatformNetwork::default()
                .with_platform_detour_hub(Some(std::sync::Arc::new(MockDetourHub {
                    v4: if cap == 2 {
                        MockDetourBehavior::Hang
                    } else {
                        MockDetourBehavior::ImmediateError(PlatformNetworkError::Connect {
                            kind: PlatformIoErrorKind::ConnectionRefused,
                        })
                    },
                    v6: MockDetourBehavior::Hang,
                    started: Some(started),
                })))
                .with_detour_index(Some(0));
            let fallback = v4(2, 443);
            let primary = v6(1, 443);
            let other = v4(1, 443);
            let strategy = NetworkSelectionStrategy::Fallback;
            // Even if the first DNS candidate is fallback-only, prefer Wi-Fi first.
            let attempts = build_selected_attempts(
                &platform,
                [
                    (
                        selection_target(fallback),
                        ordered_selection(strategy, &[], &["cellular"]),
                    ),
                    (
                        selection_target(primary),
                        ordered_selection(strategy, &["wifi"], &[]),
                    ),
                    (
                        selection_target(other),
                        ordered_selection(strategy, &["wifi"], &[]),
                    ),
                ],
                300,
            )
            .expect("preferred and fallback adapters");
            let cancel = CancellationToken::new();
            let race_cancel = cancel.clone();
            let task = tokio::spawn(async move {
                race_happy_eyeballs(
                    attempts,
                    &HappyEyeballsRaceOptions {
                        purpose: PlatformNetworkPurpose::FreedomTcp,
                        enabled: true,
                        max_concurrent_try: cap,
                        deadline: Instant::now() + Duration::from_secs(5),
                        cancel: &race_cancel,
                        resolver_scope: None,
                    },
                    |_| Ok(()),
                )
                .await
            });
            let first = tokio::time::timeout(Duration::from_secs(2), observed.recv())
                .await
                .expect("first attempt did not start")
                .expect("first attempt observer closed");
            assert_eq!(first.0, primary);
            if cap == 3 {
                let second = tokio::time::timeout(Duration::from_secs(2), observed.recv())
                    .await
                    .expect("second preferred attempt did not start")
                    .expect("second preferred observer closed");
                assert_eq!(second.0, other);
                assert!(second.1.duration_since(first.1) >= Duration::from_millis(300));
            }
            let backup = tokio::time::timeout(Duration::from_secs(2), observed.recv())
                .await
                .expect("fallback did not start")
                .expect("fallback observer closed");
            assert_eq!(backup.0, fallback);
            assert!(backup.1.duration_since(first.1) >= Duration::from_millis(700));
            assert!(backup.1.duration_since(first.1) < Duration::from_millis(1_000));
            if cap == 2 {
                // The hanging primary and fallback occupy both slots.
                assert!(tokio::time::timeout(Duration::from_millis(500), observed.recv())
                    .await
                    .is_err());
            }
            cancel.cancel();
            assert_eq!(task.await.expect("cancelled race task").err(), Some(TcpDispatchError::Cancelled));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn race_fallback_single_slot_leaves_time_for_backup() {
        let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let refused = PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::ConnectionRefused,
        };
        let platform = PlatformNetwork::default()
            .with_platform_detour_hub(Some(std::sync::Arc::new(MockDetourHub {
                v4: MockDetourBehavior::ImmediateError(refused),
                v6: MockDetourBehavior::Deadline,
                started: Some(started),
            })))
            .with_detour_index(Some(0));
        let primary = v6(1, 443);
        let fallback = v4(1, 443);
        let strategy = NetworkSelectionStrategy::Fallback;
        let attempts = build_selected_attempts(
            &platform,
            [
                (
                    selection_target(fallback),
                    ordered_selection(strategy, &[], &["cellular"]),
                ),
                (
                    selection_target(primary),
                    ordered_selection(strategy, &["wifi"], &[]),
                ),
            ],
            300,
        )
        .expect("sequential preferred and backup addresses");
        let cancel = CancellationToken::new();
        let result = race_happy_eyeballs(
            attempts,
            &HappyEyeballsRaceOptions {
                purpose: PlatformNetworkPurpose::FreedomTcp,
                enabled: true,
                max_concurrent_try: 1,
                deadline: Instant::now() + Duration::from_secs(4),
                cancel: &cancel,
                resolver_scope: None,
            },
            |_| Ok(()),
        )
        .await;
        assert_eq!(result.err(), Some(TcpDispatchError::Platform(refused)));
        let first = observed.try_recv().expect("sequential primary attempt");
        let second = observed.try_recv().expect("sequential fallback attempt");
        assert_eq!(first.0, primary);
        assert_eq!(second.0, fallback);
        assert!(second.1.duration_since(first.1) < Duration::from_secs(4));
    }

    #[test]
    fn unreachable_fallback_gate_cannot_starve_the_second_address_family() {
        let platform = PlatformNetwork::default();
        let selection =
            ordered_selection(NetworkSelectionStrategy::Fallback, &["wifi"], &["cellular"]);
        let mut pending = VecDeque::from(
            build_selected_attempts(
                &platform,
                [
                    (selection_target(v6(1, 443)), selection.clone()),
                    (selection_target(v4(1, 443)), selection),
                ],
                300,
            )
            .expect("both families have a primary interface"),
        );
        let now = tokio::time::Instant::now();
        let deadline = now + Duration::from_millis(600);
        let (first, gate) = first_attempt(&pending, now, deadline);
        assert_eq!(gate, Some(deadline));
        let first = pending.remove(first).expect("primary attempt");
        assert!(first.target.address.is_ipv6());
        assert!(!first.is_fallback);
        let (index, at) = next_attempt(&pending, gate, 1, 2, now, Some(now), deadline)
            .expect("one slot remains before the deadline");
        assert_eq!(at, now + Duration::from_millis(300));
        assert!(pending[index].target.address.is_ipv4());
        assert!(!pending[index].is_fallback);
        pending.remove(index).expect("second primary attempt");
        // Fast failure of both preferred paths may still release the fallback early.
        assert_eq!(
            next_attempt(&pending, gate, 0, 2, now, None, deadline),
            Some((0, now))
        );
    }

    #[test]
    fn fallback_eligibility_reserves_slot_and_allows_early_exhaustion() {
        let platform = PlatformNetwork::default();
        let strategy = NetworkSelectionStrategy::Fallback;
        let mut pending = VecDeque::from(
            build_selected_attempts(
                &platform,
                [
                    (
                        selection_target(v6(1, 443)),
                        ordered_selection(strategy, &["wifi"], &[]),
                    ),
                    (
                        selection_target(v4(1, 443)),
                        ordered_selection(strategy, &[], &["cellular"]),
                    ),
                ],
                300,
            )
            .expect("ranked attempt queue"),
        );
        let now = tokio::time::Instant::now();
        let gate = now + Duration::from_millis(700);
        let deadline = now + Duration::from_secs(5);
        // After the first launch, all ordinary queued candidates have the HE stagger.
        pending[0].stagger_before_ms = 300;
        assert_eq!(first_attempt(&pending, now, deadline), (0, Some(gate)));
        assert_eq!(
            next_attempt(&pending, Some(gate), 1, 3, now, Some(now), deadline),
            Some((0, now + Duration::from_millis(300)))
        );
        assert_eq!(
            next_attempt(&pending, Some(gate), 1, 2, now, Some(now), deadline),
            Some((1, gate))
        );
        assert!(pending.pop_front().is_some());
        assert_eq!(
            next_attempt(&pending, Some(gate), 1, 2, now, None, deadline),
            Some((0, gate))
        );
        assert_eq!(
            next_attempt(&pending, Some(gate), 0, 2, now, None, deadline),
            Some((0, now))
        );
        assert_eq!(first_attempt(&pending, now, deadline), (0, None));
    }

    #[test]
    fn error_priority_orders_family_mismatch_unreachable_real_errors_and_cancel() {
        let p_mismatch = error_priority(TcpDispatchError::Platform(
            PlatformNetworkError::SourceFamilyMismatch,
        ));
        let p_net_unreach = error_priority(TcpDispatchError::Platform(
            PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::NetworkUnreachable,
            },
        ));
        let p_host_unreach = error_priority(TcpDispatchError::Platform(
            PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::HostUnreachable,
            },
        ));
        let p_refused = error_priority(TcpDispatchError::Platform(
            PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::ConnectionRefused,
            },
        ));
        let p_timed_out = error_priority(TcpDispatchError::Platform(
            PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::TimedOut,
            },
        ));
        let p_deadline = error_priority(TcpDispatchError::DeadlineExceeded);
        let p_cancelled = error_priority(TcpDispatchError::Cancelled);

        assert!(p_mismatch < p_net_unreach);
        assert_eq!(p_net_unreach, p_host_unreach);
        assert!(p_net_unreach < p_refused);
        assert_eq!(p_refused, p_timed_out);
        assert_eq!(p_refused, p_deadline);
        assert!(p_deadline < p_cancelled);
    }

    #[test]
    fn prefilter_source_family_drops_incompatible_and_resets_first_stagger() {
        let platform = ipv4_only_loopback_platform();
        let filtered = prefilter_source_family(vec![
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: v6(1, 443),
                    source: None,
                    verify_connected_peer: false,
                },
                platform: platform.clone(),
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 0,
            },
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: v4(1, 443),
                    source: None,
                    verify_connected_peer: false,
                },
                platform: platform.clone(),
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 300,
            },
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: v4(2, 443),
                    source: None,
                    verify_connected_peer: false,
                },
                platform: platform.clone(),
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 300,
            },
        ]);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].target.address, v4(1, 443));
        assert_eq!(filtered[0].stagger_before_ms, 0);
        assert_eq!(filtered[1].target.address, v4(2, 443));
        assert_eq!(filtered[1].stagger_before_ms, 300);

        // Explicit source family mismatch is also filtered out when a compatible attempt exists.
        let unconstrained = PlatformNetwork::default();
        let explicit_filtered = prefilter_source_family(vec![
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: v6(2, 443),
                    source: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    verify_connected_peer: false,
                },
                platform: unconstrained.clone(),
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 0,
            },
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: v4(3, 443),
                    source: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    verify_connected_peer: false,
                },
                platform: unconstrained,
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 250,
            },
        ]);
        assert_eq!(explicit_filtered.len(), 1);
        assert_eq!(explicit_filtered[0].target.address, v4(3, 443));
        assert_eq!(explicit_filtered[0].stagger_before_ms, 0);

        // All-incompatible input is preserved so SourceFamilyMismatch is still reported.
        let all_v6 = prefilter_source_family(vec![HappyEyeballsAttempt {
            target: DirectSocketTarget {
                address: v6(1, 443),
                source: None,
                verify_connected_peer: false,
            },
            platform,
            is_fallback: false,
            fallback_after_ms: None,
            stagger_before_ms: 0,
        }]);
        assert_eq!(all_v6.len(), 1);
        assert_eq!(all_v6[0].target.address, v6(1, 443));
    }

    #[tokio::test]
    async fn race_happy_eyeballs_ipv4_only_path_prefilters_v6_and_dials_v4_immediately() {
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { live.accept().await.unwrap() });

        let platform = ipv4_only_loopback_platform();
        let attempts = vec![
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: v6(1, 443),
                    source: None,
                    verify_connected_peer: false,
                },
                platform: platform.clone(),
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 0,
            },
            HappyEyeballsAttempt {
                target: DirectSocketTarget {
                    address: live_addr,
                    source: None,
                    verify_connected_peer: false,
                },
                platform: platform.clone(),
                is_fallback: false,
                fallback_after_ms: None,
                stagger_before_ms: 5_000,
            },
        ];

        let cancel = CancellationToken::new();
        let started = Instant::now();
        let win = race_happy_eyeballs(
            attempts,
            &HappyEyeballsRaceOptions {
                purpose: PlatformNetworkPurpose::FreedomTcp,
                enabled: true,
                max_concurrent_try: 2,
                deadline: Instant::now() + Duration::from_secs(2),
                cancel: &cancel,
                resolver_scope: None,
            },
            |_| Ok(()),
        )
        .await
        .unwrap();

        assert_eq!(win.target.address, live_addr);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(platform.report().failures(), 0);
        let _ = accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn race_happy_eyeballs_ipv4_only_path_v6_only_returns_source_family_mismatch() {
        let platform = ipv4_only_loopback_platform();
        let attempts = vec![HappyEyeballsAttempt {
            target: DirectSocketTarget {
                address: v6(1, 443),
                source: None,
                verify_connected_peer: false,
            },
            platform,
            is_fallback: false,
            fallback_after_ms: None,
            stagger_before_ms: 0,
        }];

        let cancel = CancellationToken::new();
        let err = race_happy_eyeballs(
            attempts,
            &HappyEyeballsRaceOptions {
                purpose: PlatformNetworkPurpose::FreedomTcp,
                enabled: true,
                max_concurrent_try: 2,
                deadline: Instant::now() + Duration::from_secs(2),
                cancel: &cancel,
                resolver_scope: None,
            },
            |_| Ok(()),
        )
        .await
        .err()
        .expect("v6-only attempt on IPv4-only path must fail");

        assert_eq!(
            err,
            TcpDispatchError::Platform(PlatformNetworkError::SourceFamilyMismatch)
        );
    }

    #[tokio::test]
    async fn race_happy_eyeballs_global_deadline_not_masked_by_source_family_mismatch_or_unreachable()
    {
        for early_err in [
            PlatformNetworkError::SourceFamilyMismatch,
            PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::NetworkUnreachable,
            },
        ] {
            let platform = detour_platform(
                MockDetourBehavior::Hang,
                MockDetourBehavior::ImmediateError(early_err),
            );
            let attempts = vec![
                HappyEyeballsAttempt {
                    target: DirectSocketTarget {
                        address: v6(1, 443),
                        source: None,
                        verify_connected_peer: false,
                    },
                    platform: platform.clone(),
                    is_fallback: false,
                    fallback_after_ms: None,
                    stagger_before_ms: 0,
                },
                HappyEyeballsAttempt {
                    target: DirectSocketTarget {
                        address: v4(1, 443),
                        source: None,
                        verify_connected_peer: false,
                    },
                    platform,
                    is_fallback: false,
                    fallback_after_ms: None,
                    stagger_before_ms: 5,
                },
            ];

            let cancel = CancellationToken::new();
            let err = race_happy_eyeballs(
                attempts,
                &HappyEyeballsRaceOptions {
                    purpose: PlatformNetworkPurpose::FreedomTcp,
                    enabled: true,
                    max_concurrent_try: 2,
                    deadline: Instant::now() + Duration::from_millis(80),
                    cancel: &cancel,
                    resolver_scope: None,
                },
                |_| Ok(()),
            )
            .await
            .err()
            .expect("hanging v4 must hit global deadline");

            assert_eq!(err, TcpDispatchError::DeadlineExceeded);
        }
    }

    #[tokio::test]
    async fn race_happy_eyeballs_error_priority_prefers_connection_refused_over_unreachable() {
        let expected = TcpDispatchError::Platform(PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::ConnectionRefused,
        });
        let refused = PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::ConnectionRefused,
        };
        let unreachable = PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::NetworkUnreachable,
        };

        for enabled in [true, false] {
            let cancel = CancellationToken::new();
            let opts = HappyEyeballsRaceOptions {
                purpose: PlatformNetworkPurpose::FreedomTcp,
                enabled,
                max_concurrent_try: 2,
                deadline: Instant::now() + Duration::from_secs(2),
                cancel: &cancel,
                resolver_scope: None,
            };

            // v6 fails immediately with NetworkUnreachable, v4 fails later with ConnectionRefused.
            let platform = detour_platform(
                MockDetourBehavior::DelayedError(Duration::from_millis(20), refused),
                MockDetourBehavior::ImmediateError(unreachable),
            );
            let attempts = vec![
                make_attempt(v6(1, 443), platform.clone(), 0),
                make_attempt(v4(1, 443), platform, 5),
            ];
            let err = race_happy_eyeballs(attempts, &opts, |_| Ok(()))
                .await
                .err()
                .expect("both attempts must fail");
            assert_eq!(err, expected);

            // Reverse timing: v4 fails first with ConnectionRefused, v6 fails later with NetworkUnreachable.
            let reverse_platform = detour_platform(
                MockDetourBehavior::ImmediateError(refused),
                MockDetourBehavior::DelayedError(Duration::from_millis(20), unreachable),
            );
            let reverse_attempts = vec![
                make_attempt(v4(1, 443), reverse_platform.clone(), 0),
                make_attempt(v6(1, 443), reverse_platform, 5),
            ];
            let reverse_err = race_happy_eyeballs(reverse_attempts, &opts, |_| Ok(()))
                .await
                .err()
                .expect("both attempts must fail");
            assert_eq!(reverse_err, expected);
        }
    }
}
