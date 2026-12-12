// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 8305 Happy Eyeballs v2 candidate ordering and staggered concurrent TCP dialing (`Spec L1214`).

use std::collections::VecDeque;
use std::net::SocketAddr;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use std::time::{Duration, Instant};

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use tokio::task::JoinSet;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use weneed_platform_net::PlatformIoErrorKind;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DnsIpStrategy;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use weneed_routing_core::{NetworkSelectionPlan, NetworkSelectionStrategy};

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use crate::connection_budget::ConnectionPermit;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use crate::platform_network::{
    NetworkSelectionCandidates, PlatformNetwork, current_inbound_source_context,
    with_inbound_source_context,
};
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use crate::tcp_dispatcher::DirectSocketTarget;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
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

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
#[derive(Clone)]
pub(crate) struct HappyEyeballsAttempt {
    pub(crate) target: DirectSocketTarget,
    pub(crate) platform: PlatformNetwork,
    pub(crate) is_fallback: bool,
    pub(crate) stagger_before_ms: u64,
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
pub(crate) struct HappyEyeballsWin {
    pub(crate) socket: tokio::net::TcpStream,
    pub(crate) lease: PathLease,
    pub(crate) reservation: Option<ConnectionPermit>,
    pub(crate) target: DirectSocketTarget,
    pub(crate) platform: PlatformNetwork,
    pub(crate) is_fallback: bool,
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
pub(crate) struct PlatformHappyEyeballsWin {
    pub(crate) socket: weneed_platform_net::PlatformTcpStream,
    pub(crate) lease: PathLease,
    pub(crate) reservation: Option<ConnectionPermit>,
    pub(crate) target: DirectSocketTarget,
    pub(crate) platform: PlatformNetwork,
    pub(crate) is_fallback: bool,
}

/// Expands direct targets with `networkSelection` candidate interfaces (`Spec L1192`, `L1949`).
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
pub(crate) fn build_direct_attempts(
    base_platform: &PlatformNetwork,
    targets: &[DirectSocketTarget],
    route_network_selection: Option<&NetworkSelectionPlan>,
    delay_ms: u64,
) -> Result<Vec<HappyEyeballsAttempt>, TcpDispatchError> {
    let Some(first_target) = targets
        .iter()
        .find(|target| target_supports_source_family(base_platform, target))
        .or_else(|| targets.first())
    else {
        return Err(TcpDispatchError::DnsNoAddress);
    };
    let selection = base_platform
        .resolve_network_selection_interfaces(route_network_selection, first_target.address.ip());
    match selection {
        NetworkSelectionCandidates::NoMatchingInterface => {
            Err(TcpDispatchError::RouteRejected)
        }
        NetworkSelectionCandidates::NoneNeeded => Ok(targets
            .iter()
            .enumerate()
            .map(|(idx, &target)| HappyEyeballsAttempt {
                target,
                platform: base_platform.clone(),
                is_fallback: false,
                stagger_before_ms: if idx == 0 { 0 } else { delay_ms },
            })
            .collect()),
        NetworkSelectionCandidates::Ordered {
            primary,
            fallback,
            strategy,
            fallback_delay_ms,
        } => {
            let mut attempts = Vec::new();
            match strategy {
                NetworkSelectionStrategy::Default => {
                    let chosen = primary.first().or_else(|| fallback.first());
                    let platform = chosen.map_or_else(
                        || base_platform.clone(),
                        |iface| base_platform.with_interface_override(iface),
                    );
                    for (idx, &target) in targets.iter().enumerate() {
                        attempts.push(HappyEyeballsAttempt {
                            target,
                            platform: platform.clone(),
                            is_fallback: false,
                            stagger_before_ms: if idx == 0 { 0 } else { delay_ms },
                        });
                    }
                }
                NetworkSelectionStrategy::Hybrid => {
                    let mut nics: Vec<(Box<str>, bool)> =
                        primary.into_iter().map(|n| (n, false)).collect();
                    nics.extend(fallback.into_iter().map(|n| (n, true)));
                    for &target in targets {
                        for (iface, is_fb) in &nics {
                            let idx = attempts.len();
                            attempts.push(HappyEyeballsAttempt {
                                target,
                                platform: base_platform.with_interface_override(iface),
                                is_fallback: *is_fb,
                                stagger_before_ms: if idx == 0 { 0 } else { delay_ms },
                            });
                        }
                    }
                }
                NetworkSelectionStrategy::Fallback => push_fallback_attempts(
                    &mut attempts,
                    base_platform,
                    targets,
                    &primary,
                    &fallback,
                    delay_ms,
                    fallback_delay_ms,
                ),
            }
            if attempts.is_empty() {
                return Err(TcpDispatchError::RouteRejected);
            }
            Ok(attempts)
        }
    }
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
fn push_fallback_attempts(
    attempts: &mut Vec<HappyEyeballsAttempt>,
    base_platform: &PlatformNetwork,
    targets: &[DirectSocketTarget],
    primary: &[Box<str>],
    fallback: &[Box<str>],
    delay_ms: u64,
    fallback_delay_ms: u64,
) {
    for (t_idx, &target) in targets.iter().enumerate() {
        for iface in primary {
            let idx = attempts.len();
            attempts.push(HappyEyeballsAttempt {
                target,
                platform: base_platform.with_interface_override(iface),
                is_fallback: false,
                stagger_before_ms: if idx == 0 { 0 } else { delay_ms },
            });
        }
        for (fb_idx, iface) in fallback.iter().enumerate() {
            let stagger_before_ms = if t_idx == 0 && fb_idx == 0 {
                fallback_delay_ms
            } else {
                delay_ms
            };
            attempts.push(HappyEyeballsAttempt {
                target,
                platform: base_platform.with_interface_override(iface),
                is_fallback: true,
                stagger_before_ms,
            });
        }
    }
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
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

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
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

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
fn attempt_supports_source_family(attempt: &HappyEyeballsAttempt) -> bool {
    target_supports_source_family(&attempt.platform, &attempt.target)
}

/// Drops attempts guaranteed to fail with `SourceFamilyMismatch` whenever at least one
/// family-compatible candidate exists; if all candidates are incompatible, preserves them
/// so the real `SourceFamilyMismatch` surfaces cleanly.
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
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

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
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

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
fn record_best_error(best: &mut Option<TcpDispatchError>, candidate: TcpDispatchError) {
    let should_replace = best
        .is_none_or(|current| error_priority(candidate) >= error_priority(current));
    if should_replace {
        *best = Some(candidate);
    }
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
async fn race_sequential(
    filtered: Vec<HappyEyeballsAttempt>,
    purpose: PlatformNetworkPurpose,
    deadline: Instant,
    cancel: &CancellationToken,
    resolver_scope: Option<ResolverScope>,
) -> Result<HappyEyeballsWin, TcpDispatchError> {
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
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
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
/// cancelling all remaining attempts (`Spec L1214`).
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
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
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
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

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
async fn race_happy_eyeballs_filtered(
    filtered: Vec<HappyEyeballsAttempt>,
    purpose: PlatformNetworkPurpose,
    enabled: bool,
    max_concurrent_try: usize,
    deadline: Instant,
    cancel: &CancellationToken,
    resolver_scope: Option<ResolverScope>,
) -> Result<HappyEyeballsWin, TcpDispatchError> {
    if !enabled || filtered.len() == 1 {
        return race_sequential(filtered, purpose, deadline, cancel, resolver_scope).await;
    }

    let max_concurrent = max_concurrent_try.max(1);
    let inbound_ctx = current_inbound_source_context().unwrap_or_default();
    let mut pending: VecDeque<HappyEyeballsAttempt> = filtered.into();
    let mut join_set: JoinSet<(usize, Result<HappyEyeballsWin, TcpDispatchError>)> = JoinSet::new();
    let attempt_cancel = CancellationToken::new();
    let mut next_id = 0_usize;
    let mut best_err: Option<TcpDispatchError> = None;

    let spawn_next = |queue: &mut VecDeque<HappyEyeballsAttempt>,
                      set: &mut JoinSet<(usize, Result<HappyEyeballsWin, TcpDispatchError>)>,
                      id_counter: &mut usize| {
        if let Some(attempt) = queue.pop_front() {
            let id = *id_counter;
            *id_counter += 1;
            let token = attempt_cancel.clone();
            set.spawn(with_inbound_source_context(inbound_ctx, async move {
                let res = attempt_connect(attempt, purpose, deadline, token, resolver_scope).await;
                (id, res)
            }));
        }
    };

    spawn_next(&mut pending, &mut join_set, &mut next_id);

    let next_delay = |queue: &VecDeque<HappyEyeballsAttempt>| {
        queue
            .front()
            .map_or(Duration::from_millis(300), |a| Duration::from_millis(a.stagger_before_ms.max(1)))
    };
    let stagger = tokio::time::sleep(next_delay(&pending));
    tokio::pin!(stagger);
    let global_deadline = tokio::time::sleep_until(deadline.into());
    tokio::pin!(global_deadline);

    while !join_set.is_empty() || !pending.is_empty() {
        let can_launch = !pending.is_empty() && join_set.len() < max_concurrent;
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
                        if !pending.is_empty() && join_set.len() < max_concurrent {
                            spawn_next(&mut pending, &mut join_set, &mut next_id);
                            stagger.as_mut().reset(tokio::time::Instant::now() + next_delay(&pending));
                        }
                    }
                    Some(Err(_join_err)) => {
                        record_best_error(&mut best_err, TcpDispatchError::Internal);
                        if !pending.is_empty() && join_set.len() < max_concurrent {
                            spawn_next(&mut pending, &mut join_set, &mut next_id);
                            stagger.as_mut().reset(tokio::time::Instant::now() + next_delay(&pending));
                        }
                    }
                    None => {}
                }
            }
            () = &mut stagger, if can_launch => {
                spawn_next(&mut pending, &mut join_set, &mut next_id);
                stagger.as_mut().reset(tokio::time::Instant::now() + next_delay(&pending));
            }
        }
    }

    attempt_cancel.cancel();
    Err(best_err.unwrap_or(TcpDispatchError::DnsNoAddress))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};

    use super::*;

    fn v4(last: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), port)
    }

    fn v6(last: u16, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)), port)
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
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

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
    async fn d5e_race_happy_eyeballs_platform_tfo_single_candidate() {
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
    async fn d5e_race_happy_eyeballs_platform_tfo_multi_candidate_races_past_dead() {
        let dial_cfg = crate::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..crate::platform_network::OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default().with_outbound_dial(dial_cfg);

        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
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
        Hang,
    }

    #[derive(Debug)]
    struct MockDetourHub {
        v4: MockDetourBehavior,
        v6: MockDetourBehavior,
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
            _deadline: Instant,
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
            Box::pin(async move {
                match behavior {
                    MockDetourBehavior::ImmediateError(err) => Err(err),
                    MockDetourBehavior::DelayedError(delay, err) => {
                        tokio::time::sleep(delay).await;
                        Err(err)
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
            .with_platform_detour_hub(Some(std::sync::Arc::new(MockDetourHub { v4, v6 })))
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
            stagger_before_ms,
        }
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
