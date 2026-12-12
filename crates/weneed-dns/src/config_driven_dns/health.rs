// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::LookupFailure;

#[derive(Default)]
pub(super) struct PathHealth {
    state: Mutex<HealthState>,
    changed: tokio::sync::Notify,
}

#[derive(Default)]
struct HealthState {
    scope: Option<crate::ResolverScope>,
    paths: HashMap<usize, Cooling>,
    next_probe: u64,
}

struct Cooling {
    failures: u8,
    until: Instant,
    probe: Option<u64>,
}

pub(super) enum Admission {
    Ready(Attempt),
    Cooling,
    Busy,
    Stale,
}

pub(super) struct Attempt {
    owner: Arc<PathHealth>,
    scope: crate::ResolverScope,
    index: usize,
    probe: Option<u64>,
}

#[derive(Clone, Copy)]
pub(super) enum ResultEvidence {
    ValidReply,
    TransportFailure,
    Undetermined,
}

impl PathHealth {
    pub(super) fn begin(
        self: &Arc<Self>,
        scope: crate::ResolverScope,
        index: usize,
        now: Instant,
        force_probe: bool,
    ) -> Admission {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = &mut *guard;
        if state.scope.is_some_and(|current| scope < current) {
            return Admission::Stale;
        }
        if state.scope != Some(scope) {
            state.scope = Some(scope);
            state.paths.clear();
            self.changed.notify_waiters();
        }
        let mut probe = None;
        if let Some(cooling) = state.paths.get_mut(&index) {
            if cooling.probe.is_some() {
                return Admission::Busy;
            }
            if !force_probe && now < cooling.until {
                return Admission::Cooling;
            }
            let next = state.next_probe;
            state.next_probe = next.wrapping_add(1);
            cooling.probe = Some(next);
            probe = Some(next);
        }
        Admission::Ready(Attempt {
            owner: Arc::clone(self),
            scope,
            index,
            probe,
        })
    }

    pub(super) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.changed.notified()
    }
}

impl Attempt {
    pub(super) fn finish(self, evidence: ResultEvidence, now: Instant) {
        let mut state = self
            .owner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.scope != Some(self.scope) {
            return;
        }
        match evidence {
            ResultEvidence::ValidReply => {
                state.paths.remove(&self.index);
                self.owner.changed.notify_waiters();
            }
            ResultEvidence::TransportFailure => {
                let failures = match (self.probe, state.paths.get(&self.index)) {
                    (Some(probe), Some(cooling)) if cooling.probe == Some(probe) => {
                        (cooling.failures + 1).min(4)
                    }
                    (None, None) => 1,
                    _ => return,
                };
                let delay = Duration::from_secs((5_u64 << (failures - 1)).min(30));
                state.paths.insert(
                    self.index,
                    Cooling {
                        failures,
                        until: now + delay,
                        probe: None,
                    },
                );
                self.owner.changed.notify_waiters();
            }
            ResultEvidence::Undetermined => {}
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let Some(probe) = self.probe else { return };
        let mut state = self
            .owner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.scope == Some(self.scope)
            && let Some(cooling) = state.paths.get_mut(&self.index)
            && cooling.probe == Some(probe)
        {
            cooling.probe = None;
            self.owner.changed.notify_waiters();
        }
    }
}

/// Records what actually happened below the resolution and cache layers.
#[derive(Default)]
pub(super) struct PathEvidence(AtomicU8);

impl PathEvidence {
    const STARTED: u8 = 1;
    const FAILED: u8 = 2;
    const RESPONDED: u8 = 3;

    pub(super) fn started(&self) {
        self.0.fetch_max(Self::STARTED, Ordering::Relaxed);
    }

    pub(super) fn has_started(&self) -> bool {
        self.0.load(Ordering::Relaxed) >= Self::STARTED
    }

    pub(super) fn completed(&self, result: Result<(), LookupFailure>) {
        let evidence = match result {
            Ok(()) => Self::RESPONDED,
            Err(LookupFailure::Network | LookupFailure::MalformedResponse) => Self::FAILED,
            Err(_) => return,
        };
        self.0.fetch_max(evidence, Ordering::Relaxed);
    }

    pub(super) fn classify(&self, leaf_timed_out: bool) -> ResultEvidence {
        match self.0.load(Ordering::Relaxed) {
            Self::RESPONDED => ResultEvidence::ValidReply,
            Self::FAILED => ResultEvidence::TransportFailure,
            Self::STARTED if leaf_timed_out => ResultEvidence::TransportFailure,
            _ => ResultEvidence::Undetermined,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_path_health_admits_one_probe_and_discards_an_old_scope_result() {
        let health = Arc::new(PathHealth::default());
        let scope = crate::NetworkAuthority::default().resolver_scope();
        let start = Instant::now();
        let Admission::Ready(first) = health.begin(scope, 0, start, false) else {
            panic!("new path")
        };
        first.finish(ResultEvidence::TransportFailure, start);
        assert!(matches!(
            health.begin(scope, 0, start + Duration::from_secs(4), false),
            Admission::Cooling
        ));

        let probe_at = start + Duration::from_secs(5);
        let Admission::Ready(probe) = health.begin(scope, 0, probe_at, false) else {
            panic!("probe")
        };
        assert!(matches!(
            health.begin(scope, 0, probe_at, true),
            Admission::Busy
        ));
        drop(probe);
        let Admission::Ready(probe) = health.begin(scope, 0, probe_at, true) else {
            panic!("released probe")
        };
        probe.finish(ResultEvidence::TransportFailure, probe_at);
        assert!(matches!(
            health.begin(scope, 0, start + Duration::from_secs(14), false),
            Admission::Cooling
        ));

        let Admission::Ready(old) = health.begin(scope, 0, start + Duration::from_secs(15), false)
        else {
            panic!("second probe")
        };
        let updated_scope = crate::NetworkAuthority::default().resolver_scope();
        let Admission::Ready(fresh) = health.begin(updated_scope, 0, probe_at, false) else {
            panic!("new scope")
        };
        old.finish(ResultEvidence::TransportFailure, probe_at);
        fresh.finish(ResultEvidence::ValidReply, probe_at);
        assert!(matches!(
            health.begin(scope, 0, probe_at, true),
            Admission::Stale
        ));
        assert!(matches!(
            health.begin(updated_scope, 0, probe_at, false),
            Admission::Ready(_)
        ));
    }
}
