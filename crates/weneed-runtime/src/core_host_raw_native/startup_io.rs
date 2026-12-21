// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Provision the generation's I/O executor before any cold-start consumer can
//! launch a shared endpoint. The same executor moves to the listener owner.

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::runtime::Runtime;

use super::{CoreNativeRawSocksObserver, PreparedNativeRawCore};
use crate::tcp_outbound::raw::TransportOwner;

/// The host holds this rollback guard until the native owner takes both parts.
pub(crate) struct StartupIo {
    pub(super) observer: Arc<CoreNativeRawSocksObserver>,
    pending: Option<(Runtime, TransportOwner)>,
    limit: Duration,
}

impl PreparedNativeRawCore {
    #[cfg(feature = "transport-anytls")]
    pub(super) fn idle_pools(&self, startup: Option<&StartupIo>) -> crate::anytls_client::IdleDrain {
        startup
            .and_then(|io| io.pending.as_ref().map(|(_, owner)| owner))
            .or_else(|| self.bundle.transports())
            .map_or_default(TransportOwner::idle_pools)
    }

    pub(super) fn observer(&self) -> Arc<CoreNativeRawSocksObserver> {
        Arc::new(CoreNativeRawSocksObserver::new(
            self.policy,
            &self.bundle,
            #[cfg(test)]
            self.test_fault,
        ))
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) fn blocking_limit(&self) -> Option<usize> {
        self.mixed_xhttp_tcp
            .then(|| 512 + self.policy.listener().max_active_sessions().min(512))
    }

    pub(super) fn build_io_runtime(
        observer: &CoreNativeRawSocksObserver,
        #[cfg(feature = "transport-xhttp")] blocking_limit: Option<usize>,
    ) -> io::Result<Runtime> {
        let started = Arc::clone(&observer.workers);
        let stopped = Arc::clone(&observer.workers);
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        #[cfg(feature = "transport-xhttp")]
        if let Some(limit) = blocking_limit {
            builder.max_blocking_threads(limit);
        }
        builder
            .worker_threads(2)
            .thread_name("weneed-raw-io")
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .on_thread_start(move || {
                started.fetch_add(1, Ordering::AcqRel);
            })
            .on_thread_stop(move || {
                stopped.fetch_sub(1, Ordering::AcqRel);
            })
            .build()
    }

    pub(crate) fn prepare_endpoint_io(&mut self) -> io::Result<Option<StartupIo>> {
        if self
            .bundle
            .transports()
            .is_none_or(|owner| owner.endpoints().is_empty())
        {
            return Ok(None);
        }
        let observer = self.observer();
        let owner = self
            .bundle
            .take_transports()
            .ok_or_else(|| io::Error::other("missing endpoint owner"))?;
        let runtime = Self::build_io_runtime(
            &observer,
            #[cfg(feature = "transport-xhttp")]
            self.blocking_limit(),
        )?;
        let startup = StartupIo {
            observer,
            pending: Some((runtime, owner)),
            limit: self.policy.shutdown_timeout(),
        };
        if let Some((runtime, transports)) = &startup.pending {
            // Publish to lazy endpoints only. Probes still wait for normal startup.
            transports.bind_endpoints(runtime.handle())?;
        }
        Ok(Some(startup))
    }
}

impl StartupIo {
    pub(super) fn claim(mut self) -> Option<(Runtime, TransportOwner)> {
        self.pending.take()
    }

    pub(crate) fn rollback(&mut self) -> bool {
        if self.pending.is_none() {
            return true;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return self.release();
        }
        // A synchronous embedded host can start inside another Tokio runtime.
        // Joining an independent runtime there must not nest block_on or Drop.
        let released = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("weneed-startup-rollback".into())
                .spawn_scoped(scope, || self.release())
                .is_ok_and(|thread| matches!(thread.join(), Ok(true)))
        });
        if let Some((runtime, _owner)) = self.pending.take() {
            // Thread creation failed. Do not block the caller's runtime.
            runtime.shutdown_background();
            return false;
        }
        released
    }

    fn release(&mut self) -> bool {
        let Some((runtime, transports)) = self.pending.take() else {
            return true;
        };
        let report = runtime.block_on(transports.shutdown(Instant::now(), self.limit));
        drop(runtime);
        report.tasks_clean() && self.observer.workers.load(Ordering::Acquire) == 0
    }
}

impl Drop for StartupIo {
    fn drop(&mut self) {
        if !self.rollback() {
            eprintln!("native I/O rollback did not complete cleanly");
        }
    }
}
