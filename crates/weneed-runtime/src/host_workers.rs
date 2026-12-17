// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One owner per generation for the workers that borrow transport, DNS or state.
//! No worker owns the service it borrows. Signal all before joining in reverse
//! startup order so a partial start can use the same shutdown path as a live host.

use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::CoreCleanupFailure;
use crate::cert_manager::CertificateRuntimeManager;
use crate::live_reload::ResourceReloadManager;
use crate::local_timezone::LocalTimeWorker;
use crate::ntp_sync::NtpSyncManager;
use crate::outbound_group::HealthCheckManager;
use crate::rule_set_manager::RuleSetManager;

pub(crate) enum Worker {
    Rules(RuleSetManager),
    Certificates(CertificateRuntimeManager),
    Resources(ResourceReloadManager),
    Probes(HealthCheckManager),
    Clock(NtpSyncManager),
    TimeZone(LocalTimeWorker),
    #[cfg(test)]
    Test(tests::Probe),
}

impl Worker {
    fn cancel(&self) {
        match self {
            Self::Rules(owner) => owner.cancel(),
            Self::Certificates(owner) => owner.cancel(),
            Self::Resources(owner) => owner.cancel(),
            Self::Probes(owner) => owner.cancel(),
            Self::Clock(owner) => owner.cancel(),
            Self::TimeZone(owner) => owner.cancel(),
            #[cfg(test)]
            Self::Test(probe) => probe.cancel(),
        }
    }

    fn join(self) -> Option<CoreCleanupFailure> {
        use CoreCleanupFailure as Failure;

        let (failure, joined) = match self {
            Self::Rules(owner) => match owner.finish() {
                Err(_) => return Some(Failure::RuleSetsPanicked),
                Ok(snapshot) => {
                    return if snapshot.detour_cleanup_failed {
                        Some(Failure::RuleSetDetourDrain)
                    } else {
                        (snapshot.watch_cleanup_failures != 0).then_some(Failure::RuleSetNotifications)
                    };
                }
            },
            Self::Certificates(owner) => (Failure::CertificatesPanicked, owner.finish()),
            Self::Resources(owner) => (Failure::ResourceReloadPanicked, owner.finish()),
            Self::Probes(owner) => (Failure::HealthCheckPanicked, owner.finish().is_ok()),
            Self::Clock(owner) => (Failure::NtpSyncPanicked, owner.finish().is_ok()),
            Self::TimeZone(owner) => (Failure::LocalTimeZonePanicked, owner.finish().is_ok()),
            #[cfg(test)]
            Self::Test(probe) => (Failure::HealthCheckPanicked, probe.join()),
        };
        (!joined).then_some(failure)
    }
}

#[derive(Default)]
pub(crate) struct HostWorkers {
    started: Vec<Worker>,
}

impl HostWorkers {
    pub(crate) fn adopt(&mut self, worker: Worker) {
        self.started.push(worker);
    }

    pub(crate) fn cancel(&self) {
        for worker in self.started.iter().rev() {
            worker.cancel();
        }
    }

    /// The caller owns the I/O runtime until all joins have completed.
    #[must_use]
    pub(crate) fn finish(&mut self) -> Vec<CoreCleanupFailure> {
        self.cancel();
        let mut failures = Vec::new();
        while let Some(worker) = self.started.pop() {
            match catch_unwind(AssertUnwindSafe(|| worker.join())) {
                Ok(None) => {}
                Ok(Some(failure)) => failures.push(failure),
                Err(_) => failures.push(CoreCleanupFailure::WorkerShutdownPanicked),
            }
        }
        failures
    }

    #[cfg(feature = "tun-tcp")]
    pub(crate) async fn finish_async(mut self) -> bool {
        // The caller may be the only thread able to drive a pending probe.
        match tokio::task::spawn_blocking(move || self.finish()).await {
            Ok(failures) if failures.is_empty() => true,
            Ok(failures) => {
                eprintln!("TUN background worker cleanup failed: {failures:?}");
                false
            }
            Err(error) => {
                eprintln!("TUN background join failed: {error}");
                false
            }
        }
    }

    #[cfg(all(test, feature = "tun-tcp"))]
    pub(crate) fn has_time_zone(&self) -> bool {
        self.started
            .iter()
            .any(|w| matches!(w, Worker::TimeZone(_)))
    }
}

impl Drop for HostWorkers {
    fn drop(&mut self) {
        // A dropped startup future never reaches finish. Each guard then uses its
        // own cancellation-safe rollback, including the probe scheduler's abort.
        self.cancel();
        while let Some(worker) = self.started.pop() {
            if catch_unwind(AssertUnwindSafe(|| drop(worker))).is_err() {
                eprintln!("background worker cleanup panicked during rollback");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CoreCleanupFailure, HostWorkers, Worker};
    use std::sync::{Arc, Mutex};

    type Log = Arc<Mutex<Vec<(&'static str, u8)>>>;

    pub(crate) struct Probe(pub u8, pub Log);

    impl Probe {
        pub(super) fn cancel(&self) {
            self.1.lock().expect("signal log").push(("cancel", self.0));
        }

        pub(super) fn join(self) -> bool {
            self.1.lock().expect("join log").push(("join", self.0));
            self.0 != 1
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            self.1
                .lock()
                .expect("release log")
                .push(("release", self.0));
        }
    }

    fn started(log: &Log) -> HostWorkers {
        let mut set = HostWorkers::default();
        for i in 0..3 {
            set.adopt(Worker::Test(Probe(i, Arc::clone(log))));
        }
        set
    }

    #[test]
    fn joins_every_consumer_once_even_after_a_failed_join() {
        let log = Log::default();
        let mut set = started(&log);
        assert_eq!(set.finish(), [CoreCleanupFailure::HealthCheckPanicked]);
        assert_eq!(set.finish(), Vec::<CoreCleanupFailure>::new());
        drop(set);
        assert_eq!(
            *log.lock().expect("joined"),
            [
                ("cancel", 2),
                ("cancel", 1),
                ("cancel", 0),
                ("join", 2),
                ("release", 2),
                ("join", 1),
                ("release", 1),
                ("join", 0),
                ("release", 0),
            ]
        );
    }

    #[test]
    fn interrupted_startup_signals_every_consumer_before_reverse_release() {
        let log = Log::default();
        drop(started(&log));
        assert_eq!(
            *log.lock().expect("rollback"),
            [
                ("cancel", 2),
                ("cancel", 1),
                ("cancel", 0),
                ("release", 2),
                ("release", 1),
                ("release", 0),
            ]
        );
    }
}
