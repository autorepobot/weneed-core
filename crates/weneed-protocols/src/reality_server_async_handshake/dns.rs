// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

/// TTL for cached dynamic DNS answers on REALITY domain `dest` targets.
pub const REALITY_TARGET_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Minimum interval between forced DNS cache invalidations triggered by `dest`
/// dial failures, preventing DNS lookup storms when `dest` is genuinely down.
pub const REALITY_TARGET_DNS_REQUERY_DEBOUNCE: Duration = Duration::from_secs(2);

type SharedResolution = Result<Vec<IpAddr>, String>;

#[derive(Debug)]
struct InFlightResolution {
    id: u64,
    sender: watch::Sender<Option<SharedResolution>>,
}

#[derive(Debug, Default)]
pub struct RealityTargetDnsCache {
    resolved_at: Option<Instant>,
    last_invalidated_at: Option<Instant>,
    addrs: Vec<IpAddr>,
    next_flight_id: u64,
    in_flight: Option<InFlightResolution>,
}

impl RealityTargetDnsCache {
    pub(super) fn cached_addrs_at(&self, now: Instant, ttl: Duration) -> Option<Vec<IpAddr>> {
        if self.addrs.is_empty() {
            return None;
        }
        let resolved_at = self.resolved_at?;
        (now.saturating_duration_since(resolved_at) < ttl).then(|| self.addrs.clone())
    }

    pub(super) fn store_at(&mut self, now: Instant, addrs: Vec<IpAddr>) {
        if !addrs.is_empty() {
            self.resolved_at = Some(now);
            self.addrs = addrs;
        }
    }

    pub(super) fn invalidate_on_dial_failure_at(&mut self, now: Instant, debounce: Duration) -> bool {
        if self
            .last_invalidated_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < debounce)
        {
            return false;
        }
        self.resolved_at = None;
        self.last_invalidated_at = Some(now);
        true
    }

    pub(super) fn promote_addr(&mut self, winner: IpAddr) {
        let canonical = winner.to_canonical();
        if let Some(pos) = self.addrs.iter().position(|&ip| ip == canonical)
            && pos > 0
        {
            self.addrs.remove(pos);
            self.addrs.insert(0, canonical);
        }
    }

    fn begin_resolution(&mut self, now: Instant) -> CacheResolution {
        if let Some(cached) = self.cached_addrs_at(now, REALITY_TARGET_DNS_CACHE_TTL) {
            return CacheResolution::Cached(cached);
        }
        if let Some(in_flight) = &self.in_flight {
            return CacheResolution::Wait(in_flight.sender.subscribe());
        }
        self.next_flight_id = self.next_flight_id.wrapping_add(1);
        let id = self.next_flight_id;
        let (sender, _) = watch::channel(None);
        self.in_flight = Some(InFlightResolution { id, sender });
        CacheResolution::Leader(id)
    }

    fn finish_resolution(&mut self, id: u64, result: SharedResolution, now: Instant) {
        if self.in_flight.as_ref().is_none_or(|flight| flight.id != id) {
            return;
        }
        if let Ok(addrs) = &result {
            self.store_at(now, addrs.clone());
        }
        if let Some(flight) = self.in_flight.take() {
            // A send error only means every waiter dropped; cache completion is already final.
            drop(flight.sender.send(Some(result)));
        }
    }
}

enum CacheResolution {
    Cached(Vec<IpAddr>),
    Leader(u64),
    Wait(watch::Receiver<Option<SharedResolution>>),
}

struct ResolutionLeader<'a> {
    cache: &'a Mutex<RealityTargetDnsCache>,
    id: u64,
    completed: bool,
}

impl ResolutionLeader<'_> {
    fn complete(mut self, result: &io::Result<Vec<IpAddr>>) {
        let shared = match result {
            Ok(addrs) => Ok(addrs.clone()),
            Err(error) => Err(error.to_string()),
        };
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .finish_resolution(self.id, shared, Instant::now());
        self.completed = true;
    }
}

impl Drop for ResolutionLeader<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let mut cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.in_flight.as_ref().is_some_and(|flight| flight.id == self.id) {
            // Closing without a result lets live waiters elect a new leader.
            cache.in_flight = None;
        }
    }
}

pub(super) async fn resolve_cached_reality_domain_with<Resolve, ResolutionFuture>(
    dns_cache: &Mutex<RealityTargetDnsCache>,
    deadline: Instant,
    cancellation: &CancellationToken,
    resolve: Resolve,
) -> io::Result<(Vec<IpAddr>, bool)>
where
    Resolve: FnOnce() -> ResolutionFuture,
    ResolutionFuture: Future<Output = io::Result<Vec<IpAddr>>>,
{
    loop {
        if cancellation.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "REALITY target DNS wait cancelled"));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "REALITY target DNS wait timed out"));
        }
        let begin = dns_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .begin_resolution(Instant::now());
        match begin {
            CacheResolution::Cached(addrs) => return Ok((addrs, true)),
            CacheResolution::Leader(id) => {
                let leader = ResolutionLeader { cache: dns_cache, id, completed: false };
                let result = resolve().await;
                // A connection's own cancellation or deadline is not a DNS failure.
                if result.is_ok() || (!cancellation.is_cancelled() && Instant::now() < deadline) {
                    leader.complete(&result);
                }
                return result.map(|addrs| (addrs, false));
            }
            CacheResolution::Wait(mut receiver) => {
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "REALITY target DNS wait cancelled"));
                    }
                    () = tokio::time::sleep_until(deadline.into()) => {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "REALITY target DNS wait timed out"));
                    }
                    changed = receiver.changed() => {
                        if changed.is_ok() && let Some(result) = receiver.borrow().clone() {
                            return result.map(|addrs| (addrs, false)).map_err(io::Error::other);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Notify;

    use super::*;

    #[tokio::test]
    async fn concurrent_cache_misses_share_one_successful_resolution() {
        let cache = Mutex::new(RealityTargetDnsCache::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());
        let cancellation = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let leader_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let leader = resolve_cached_reality_domain_with(&cache, deadline, &cancellation, || {
            let calls = Arc::clone(&calls);
            let gate = Arc::clone(&gate);
            async move {
                calls.fetch_add(1, Ordering::AcqRel);
                gate.notified().await;
                Ok(vec![leader_ip])
            }
        });
        let waiter_a = resolve_cached_reality_domain_with(&cache, deadline, &cancellation, || {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::AcqRel);
                Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))])
            }
        });
        let waiter_b = resolve_cached_reality_domain_with(&cache, deadline, &cancellation, || {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::AcqRel);
                Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))])
            }
        });
        let release = async {
            gate.notify_waiters();
        };
        let (leader, waiter_a, waiter_b, ()) = tokio::join!(biased; leader, waiter_a, waiter_b, release);
        for result in [leader, waiter_a, waiter_b] {
            let (addrs, from_cache) = result.expect("shared resolution must succeed");
            assert_eq!(addrs, vec![leader_ip]);
            assert!(!from_cache);
        }
        assert_eq!(calls.load(Ordering::Acquire), 1);

        let (cached, from_cache) = resolve_cached_reality_domain_with(
            &cache,
            deadline,
            &cancellation,
            || async { Err(io::Error::other("cached answer must not requery")) },
        )
        .await
        .expect("fresh cached answer must succeed");
        assert_eq!(cached, vec![leader_ip]);
        assert!(from_cache);
        assert_eq!(calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn shared_failure_wakes_waiters_without_blocking_a_later_retry() {
        let cache = Mutex::new(RealityTargetDnsCache::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());
        let cancellation = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        let leader = resolve_cached_reality_domain_with(&cache, deadline, &cancellation, || {
            let calls = Arc::clone(&calls);
            let gate = Arc::clone(&gate);
            async move {
                calls.fetch_add(1, Ordering::AcqRel);
                gate.notified().await;
                Err(io::Error::other("shared DNS failure"))
            }
        });
        let waiter = resolve_cached_reality_domain_with(&cache, deadline, &cancellation, || {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::AcqRel);
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            }
        });
        let release = async {
            gate.notify_waiters();
        };
        let (leader, waiter, ()) = tokio::join!(biased; leader, waiter, release);
        for result in [leader, waiter] {
            assert!(result.expect_err("shared DNS failure must be returned").to_string().contains("shared DNS failure"));
        }
        assert_eq!(calls.load(Ordering::Acquire), 1);

        let retry_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let (addrs, from_cache) = resolve_cached_reality_domain_with(
            &cache,
            deadline,
            &cancellation,
            || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::AcqRel);
                    Ok(vec![retry_ip])
                }
            },
        )
        .await
        .expect("later retry must not inherit the completed failure");
        assert_eq!(addrs, vec![retry_ip]);
        assert!(!from_cache);
        assert_eq!(calls.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn waiter_cancellation_does_not_cancel_the_shared_leader() {
        let cache = Mutex::new(RealityTargetDnsCache::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());
        let leader_cancel = CancellationToken::new();
        let waiter_cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let leader_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let leader = resolve_cached_reality_domain_with(&cache, deadline, &leader_cancel, || {
            let calls = Arc::clone(&calls);
            let gate = Arc::clone(&gate);
            async move {
                calls.fetch_add(1, Ordering::AcqRel);
                gate.notified().await;
                Ok(vec![leader_ip])
            }
        });
        let waiter = resolve_cached_reality_domain_with(&cache, deadline, &waiter_cancel, || {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::AcqRel);
                Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))])
            }
        });
        let release = async {
            // Biased join polls both lookups before cancelling the subscribed waiter.
            waiter_cancel.cancel();
            gate.notify_waiters();
        };
        let (leader, waiter, ()) = tokio::join!(biased; leader, waiter, release);
        assert_eq!(leader.expect("leader must finish").0, vec![leader_ip]);
        assert_eq!(waiter.expect_err("waiter cancelled").kind(), io::ErrorKind::Interrupted);
        assert_eq!(calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn dropping_the_leader_allows_a_live_waiter_to_take_over() {
        let cache = Mutex::new(RealityTargetDnsCache::default());
        let cancellation = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut leader = Box::pin(resolve_cached_reality_domain_with(&cache, deadline, &cancellation, || async {
            std::future::pending::<()>().await;
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }));
        let mut waiter = Box::pin(resolve_cached_reality_domain_with(&cache, deadline, &cancellation, || async {
            Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4))])
        }));
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        assert!(std::future::Future::poll(leader.as_mut(), &mut context).is_pending());
        assert!(std::future::Future::poll(waiter.as_mut(), &mut context).is_pending());

        drop(leader);
        let (addrs, cached) = waiter.await.expect("live waiter must take over");
        assert!(!cached);
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4))]);
    }

    #[tokio::test]
    async fn cancelled_leader_does_not_share_its_error_with_live_waiters() {
        let cache = Mutex::new(RealityTargetDnsCache::default());
        let cancelled = CancellationToken::new();
        let live = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let leader = resolve_cached_reality_domain_with(&cache, deadline, &cancelled, || async {
            cancelled.cancelled().await;
            Err(io::Error::other("lookup cancelled"))
        });
        let expected = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let waiter = resolve_cached_reality_domain_with(&cache, deadline, &live, || async {
            Ok(vec![expected])
        });
        let (first, second, ()) = tokio::join!(biased; leader, waiter, async { cancelled.cancel() });
        assert_eq!(first.expect_err("leader cancelled").to_string(), "lookup cancelled");
        assert_eq!(second.expect("waiter should resolve independently"), (vec![expected], false));
    }
}
