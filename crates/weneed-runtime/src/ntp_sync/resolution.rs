// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Candidate lookup under the same deadline as the subsequent NTP attempts.

use super::{
    CancellationToken, DnsResolverId, DomainName, Instant, IpAddr, PreparedNtpSync, ResolveQuery,
    SocketAddr, io,
};
use std::collections::HashSet;
use weneed_routing_core::ResolveError;

/// Each query owns its cancellation signal, never the whole clock manager's.
struct LookupGuard(CancellationToken);

impl Drop for LookupGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub(super) async fn resolve_ntp_addrs(
    prepared: &PreparedNtpSync,
    resolver: Option<DnsResolverId>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<Vec<SocketAddr>> {
    let end = tokio::time::Instant::from_std(deadline);
    if cancel.is_cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    if tokio::time::Instant::now() >= end {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let host = &prepared.plan.server;
    let port = prepared.plan.port;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]);
    }

    let domain = DomainName::from_hostname(host).map_err(io::Error::other)?;
    let attempt = LookupGuard(CancellationToken::new());
    let mut addrs = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
        () = tokio::time::sleep_until(end) => return Err(io::ErrorKind::TimedOut.into()),
        ips = query(prepared, domain, resolver, deadline, &attempt.0) => ips?,
    };
    // Keep the resolver's preference order. A mapped IPv4 address must not
    // count as a second chance at the same destination.
    let mut seen = HashSet::new();
    addrs.retain_mut(|addr| {
        if let IpAddr::V4(ip) = addr.ip().to_canonical() {
            *addr = SocketAddr::from((ip, port));
        }
        seen.insert(*addr)
    });
    if addrs.is_empty() {
        return Err(io::Error::other("NTP hostname resolved to no addresses"));
    }
    Ok(addrs)
}

async fn query(
    prepared: &PreparedNtpSync,
    domain: DomainName,
    resolver: Option<DnsResolverId>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<Vec<SocketAddr>> {
    let port = prepared.plan.port;
    let addresses = |ips: Vec<IpAddr>| {
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect()
    };
    if let Some(dns) = prepared.dns_slot.as_ref().and_then(|s| s.get()).cloned() {
        let stop = cancel.clone();
        let name = domain.clone();
        let result = tokio::task::spawn_blocking(move || {
            dns.lookup_bootstrap(&name, ResolveQuery::BOTH, resolver, deadline, &stop)
        })
        .await
        .map_err(io::Error::other)?;
        if let Some(ips) = usable(result, resolver)? {
            return Ok(addresses(ips));
        }
    }
    if let Some(backend) = prepared.fallback_resolver.clone() {
        if tokio::time::Instant::now().into_std() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let stop = cancel.clone();
        let result = tokio::task::spawn_blocking(move || {
            if stop.is_cancelled() {
                return Err(ResolveError::Cancelled);
            }
            match resolver {
                Some(id) => backend.lookup_named(id, &domain, ResolveQuery::BOTH),
                None => backend.lookup(&domain, ResolveQuery::BOTH),
            }
        })
        .await
        .map_err(io::Error::other)?;
        if let Some(ips) = usable(result, resolver)? {
            return Ok(addresses(ips));
        }
    }
    if resolver.is_some() {
        return Err(io::Error::other("NTP named resolver is unavailable"));
    }
    if tokio::time::Instant::now().into_std() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let host = prepared.plan.server.as_ref();
    let answers = tokio::net::lookup_host((host, port)).await?;
    Ok(answers.collect())
}

// A configured resolver is authoritative even when it returns no records.
fn usable(
    answers: Result<Vec<IpAddr>, ResolveError>,
    resolver: Option<DnsResolverId>,
) -> io::Result<Option<Vec<IpAddr>>> {
    match answers {
        Ok(ips) if !ips.is_empty() => Ok(Some(ips)),
        Err(ResolveError::Cancelled) => Err(io::ErrorKind::Interrupted.into()),
        Err(error) if resolver.is_some() => Err(io::Error::other(error)),
        Ok(_) if resolver.is_some() => Err(io::Error::other(ResolveError::EmptyResponse)),
        _ => Ok(None),
    }
}
