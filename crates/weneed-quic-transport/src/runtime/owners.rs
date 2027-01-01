// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A generation binds all of its native pools at once. Read-only snapshots
//! hold weak counter references and cannot revive the transport or its tasks.

use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio::sync::watch;

use super::{Counters, STOP_BUDGET, SessionError, SessionPool, Tasks};
use crate::QuicTransportSnapshot;

type Runtime = watch::Receiver<Option<Handle>>;

trait Managed: Send + Sync {
    fn release_unused(&self) -> Option<(Weak<Counters>, usize)>;
    fn bind(&self, runtime: &Runtime);
    fn signal(&self, deadline: Instant);
    fn finish(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    fn snapshot(&self) -> QuicTransportSnapshot;
}

impl<S: Send + Sync + 'static> Managed for SessionPool<S> {
    fn release_unused(&self) -> Option<(Weak<Counters>, usize)> {
        self.release_parked()
    }

    fn bind(&self, runtime: &Runtime) {
        self.bind_owner(runtime.clone());
    }

    fn signal(&self, deadline: Instant) {
        self.request_stop(deadline);
    }

    fn finish(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(self.shutdown(deadline))
    }

    fn snapshot(&self) -> QuicTransportSnapshot {
        Self::snapshot(self)
    }
}

/// A read-only view of disjoint sources. Dropped sources no longer contribute.
#[derive(Clone, Default)]
pub struct Monitor {
    sources: Vec<Weak<Counters>>,
}

impl Monitor {
    pub fn observe(&mut self, tasks: &Tasks) {
        self.sources.push(Arc::downgrade(tasks.counters()));
    }

    #[must_use]
    pub fn snapshot(&self) -> Option<QuicTransportSnapshot> {
        let mut total: Option<QuicTransportSnapshot> = None;
        for counters in self.sources.iter().filter_map(Weak::upgrade) {
            total
                .get_or_insert_default()
                .include_pool(counters.snapshot());
        }
        total
    }
}

/// A weak idle drain cannot close admission, abort work or wait for a
/// supervisor to join. The transport owner retains exclusive shutdown rights.
pub struct IdleSweep {
    pools: Vec<Weak<dyn Managed>>,
}

impl IdleSweep {
    #[must_use]
    pub fn begin(&self) -> IdleRetirement {
        IdleRetirement {
            sources: self.pools.iter().filter_map(Weak::upgrade)
                .filter_map(|pool| pool.release_unused()).collect(),
        }
    }
}

#[derive(Default)]
pub struct IdleRetirement {
    sources: Vec<(Weak<Counters>, usize)>,
}

impl IdleRetirement {
    /// Only a hint to keep the existing grace period open. A later dial must
    /// not make this courtesy wait track a new generation of sockets.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.sources.iter().any(|(source, opened)| {
            let Some(counters) = source.upgrade() else { return false; };
            let view = counters.snapshot();
            view.streams == 0 && view.sockets_opened == *opened && view.sockets_closed < *opened
        })
    }
}

/// Exclusive shutdown rights for the native QUIC pools in one generation.
#[derive(Default)]
pub struct SessionOwners {
    pools: Vec<Arc<dyn Managed>>,
    monitor: Monitor,
}

impl SessionOwners {
    #[must_use]
    pub fn idle_sweep(&self) -> IdleSweep {
        IdleSweep { pools: self.pools.iter().map(Arc::downgrade).collect() }
    }

    /// A pool belongs to one generation for its entire lifetime.
    ///
    /// # Errors
    /// Rejects repeated registration and registration after the pool has stopped.
    pub fn register<S: Send + Sync + 'static>(
        &mut self,
        pool: &Arc<SessionPool<S>>,
    ) -> Result<(), SessionError> {
        self.monitor.observe(pool.claim_owner()?);
        self.pools.push(pool.clone());
        Ok(())
    }

    #[must_use]
    pub fn monitor(&self) -> Monitor {
        self.monitor.clone()
    }

    pub fn bind_owner(&self, runtime: &Runtime) {
        for pool in &self.pools {
            pool.bind(runtime);
        }
    }

    pub fn include_snapshot(&self, total: &mut Option<QuicTransportSnapshot>) {
        for pool in &self.pools {
            total.get_or_insert_default().include_pool(pool.snapshot());
        }
    }

    fn signal(&self, deadline: Instant) {
        for pool in &self.pools {
            pool.signal(deadline);
        }
    }

    /// Close admission everywhere before waiting for the first supervisor.
    pub async fn shutdown(&self, remaining: Duration) {
        let deadline = Instant::now() + remaining.min(STOP_BUDGET);
        self.signal(deadline);
        for pool in &self.pools {
            pool.finish(deadline).await;
        }
    }
}

impl Drop for SessionOwners {
    fn drop(&mut self) {
        // Covers rollback before an I/O owner was published.
        self.signal(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::SessionError;

    #[tokio::test]
    async fn monitor_cannot_keep_a_pool_or_its_counters_alive() {
        let mut generation = SessionOwners::default();
        let a = SessionPool::<()>::new();
        let b = SessionPool::<u64>::new();
        generation.register(&a).expect("first pool");
        generation.register(&b).expect("second pool");
        let mut other = SessionOwners::default();
        assert_eq!(other.register(&a), Err(SessionError::InvalidState));
        let borrowed = generation.monitor();
        let parent = Arc::new(());
        let observer = Arc::downgrade(&parent);
        let guard = Arc::new(a.retain_stream(parent));
        let reader = Arc::clone(&guard);
        let second = b.retain_stream(Arc::new(12));
        assert_eq!(*second.session(), 12);
        let current = borrowed.snapshot().expect("both sources");
        assert_eq!((current.streams_opened, current.streams), (2, 2));
        drop((guard, second));
        assert_eq!(
            borrowed
                .snapshot()
                .expect("reader retains one stream")
                .streams,
            1
        );
        assert!(observer.upgrade().is_some());
        drop(reader);
        assert!(observer.upgrade().is_none());
        let ((), ()) = tokio::join!(
            generation.shutdown(STOP_BUDGET),
            generation.shutdown(STOP_BUDGET)
        );
        assert!(a.stop_signal().is_cancelled() && b.stop_signal().is_cancelled());
        let mut receipts = None;
        generation.include_snapshot(&mut receipts);
        assert_eq!(borrowed.snapshot(), receipts);
        assert!(receipts.expect("terminal counters").clean());
        drop((generation, a, b));
        assert!(borrowed.snapshot().is_none());
    }

    #[test]
    fn registration_rollback_halts_only_its_own_generation() {
        let pool = SessionPool::<()>::new();
        let unrelated = SessionPool::<()>::new();
        let mut generation = SessionOwners::default();
        generation.register(&pool).expect("bind to generation");
        drop(generation);
        assert!(pool.stop_signal().is_cancelled());
        assert!(!unrelated.stop_signal().is_cancelled());
    }
}
