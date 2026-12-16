// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-generation local timezone lifecycle. Each owner serializes platform
//! probes with immediate, versioned host notifications.
//! The initial sample is ready before listeners start. No executor is required
//! for routing, and no owner or timer is created for named/fixed-only rules.

use std::io;
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_config_adapter::{CoreConfigPlan, NativeLogLevel};
use weneed_platform_net::local_timezone::{
    TimeZoneSubscription, TimeZoneUpdate, probe_local_time_zone,
};
use weneed_routing_core::{CompiledTimeZone, NativeRouteRule};

use crate::ntp_sync::{NtpClock, system_now_unix_ms};
use crate::{CancellationToken, LogRuntime};

const REFRESH: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(10);

fn next_refresh(failure: Option<&str>) -> Instant {
    Instant::now() + if failure.is_some() { RETRY } else { REFRESH }
}

pub(crate) struct PreparedLocalTime {
    subscription: TimeZoneSubscription,
    refresh_at: Instant,
    failure: Option<String>,
}

impl PreparedLocalTime {
    pub(crate) fn prepare(config: &CoreConfigPlan) -> Option<Self> {
        let env = NativeRouteRule::find_shared_route_env(config.routing()?.native_rules()?)?;
        let slot = Arc::clone(env.local_time()?);
        Some(Self::prewarm(TimeZoneSubscription::new(slot), || {
            probe_local_time_zone(system_now_unix_ms())
        }))
    }

    fn prewarm(
        mut subscription: TimeZoneSubscription,
        probe: impl FnOnce() -> Result<CompiledTimeZone, String>,
    ) -> Self {
        let failure = subscription.refresh(probe).and_then(Result::err);
        Self {
            subscription,
            refresh_at: next_refresh(failure.as_deref()),
            failure,
        }
    }

    pub(crate) fn start(
        self,
        parent: CancellationToken,
        clock: Option<Arc<NtpClock>>,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<LocalTimeWorker> {
        self.spawn(parent, log, move || {
            let now = clock
                .as_ref()
                .map_or_else(system_now_unix_ms, |clock| clock.now_unix_ms());
            probe_local_time_zone(now)
        })
    }

    fn spawn(
        self,
        parent: CancellationToken,
        log: Option<Arc<LogRuntime>>,
        probe: impl Fn() -> Result<CompiledTimeZone, String> + Send + 'static,
    ) -> io::Result<LocalTimeWorker> {
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let (ready, started) = mpsc::sync_channel(1);
        let handle = thread::Builder::new()
            .name("weneed-local-time".into())
            .spawn(move || {
                let timer = match tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                {
                    Ok(timer) => timer,
                    Err(error) => {
                        if ready.send(Err(error)).is_err() {
                            warn(log.as_deref(), "local time worker startup receiver closed");
                        }
                        return;
                    }
                };
                if ready.send(Ok(())).is_err() {
                    return;
                }
                self.run(&timer, &parent, &cancel, log.as_deref(), probe);
            })?;
        let worker = LocalTimeWorker {
            stop,
            handle: Some(handle),
        };
        started
            .recv()
            .map_err(|_| io::Error::other("timezone worker failed before ready"))??;
        Ok(worker)
    }

    fn run(
        mut self,
        timer: &tokio::runtime::Runtime,
        parent: &CancellationToken,
        stop: &CancellationToken,
        log: Option<&LogRuntime>,
        probe: impl Fn() -> Result<CompiledTimeZone, String>,
    ) {
        let mut warned: Option<Instant> = None;
        while !stop.is_cancelled() && !parent.is_cancelled() {
            if let Some(reason) = &self.failure
                && warned.is_none_or(|at| at.elapsed() >= REFRESH)
            {
                let status = if self.subscription.slot().snapshot().is_some() {
                    "retaining the last good timezone"
                } else {
                    "local time windows are UNKNOWN"
                };
                warn(
                    log,
                    &format!("Local timezone unavailable ({reason}), {status}"),
                );
                warned = Some(Instant::now());
            }
            let delay = self.refresh_at.saturating_duration_since(Instant::now());
            let update = timer.block_on(async {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => None,
                    () = parent.cancelled() => None,
                    change = self.subscription.changed() => Some(change),
                    () = tokio::time::sleep(delay) => Some(Ok(TimeZoneUpdate::Probe)),
                }
            });
            match update {
                None => break,
                Some(Err(_)) => {
                    warn(log, "timezone notification channel closed");
                    break;
                }
                Some(Ok(TimeZoneUpdate::Published)) => {
                    // The setter already published this zone to every slot.
                    self.failure = None;
                    self.refresh_at = next_refresh(None);
                    continue;
                }
                Some(Ok(TimeZoneUpdate::Probe)) => {}
            }
            // Synchronous OS work stays on this private thread outside block_on.
            let outcome = self.subscription.refresh(|| {
                let result = probe();
                if stop.is_cancelled() || parent.is_cancelled() {
                    return Err("timezone refresh cancelled".into());
                }
                result
            });
            if stop.is_cancelled() || parent.is_cancelled() {
                break;
            }
            if let Some(result) = outcome {
                self.failure = result.err();
                self.refresh_at = next_refresh(self.failure.as_deref());
            } else {
                self.failure = None;
            }
        }
    }
}

fn warn(log: Option<&LogRuntime>, text: &str) {
    if let Some(log) = log {
        log.emit_runtime(NativeLogLevel::Warn, "route.timezone", text);
    } else {
        crate::log_runtime::emit_global_runtime_warn("route.timezone", text);
    }
}

pub(crate) struct LocalTimeWorker {
    stop: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl LocalTimeWorker {
    pub(crate) fn cancel(&self) {
        self.stop.cancel();
    }

    pub(crate) fn finish(mut self) -> thread::Result<()> {
        self.join()
    }

    fn join(&mut self) -> thread::Result<()> {
        self.cancel();
        self.handle.take().map_or(Ok(()), JoinHandle::join)
    }
}

impl Drop for LocalTimeWorker {
    fn drop(&mut self) {
        if self.join().is_err() {
            warn(None, "timezone worker panicked during rollback");
        }
    }
}

#[cfg(test)]
mod tests;
