// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One rule-set service per host generation. Local file checks and remote
//! fetches share publication policy but do not wait on the same timer or queue.

use std::sync::{Arc, mpsc as std_mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::SharedRouteEnv;

use crate::PlatformNetwork;
use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::config_driven_dns::state_store::{self, HmacKey, RuleSetKeyError, StateStore};

use super::control::{Controls, Directory};
use super::detour_backend::PreparedRuleSets;
use super::{
    RuleSetEventSink, RuleSetManagerSnapshot, RuleSetRuntimeEvent, RuleSetStartupError,
    TunExcludeDnsMonitor, check_tun_dns_encroachment, emit_event,
};

mod cache;
mod cold;
mod local;
mod publish;
mod remote;

pub(crate) struct RuleSetManager {
    pub(super) stop: CancellationToken,
    pub(super) join: Option<JoinHandle<RuleSetManagerSnapshot>>,
    pub(super) state_store: Option<Arc<StateStore>>,
}

impl RuleSetManager {
    pub(crate) fn start(
        prepared: PreparedRuleSets,
        shared_state_store: Option<Arc<StateStore>>,
        parent_cancel: CancellationToken,
    ) -> Result<(Self, Vec<String>), RuleSetStartupError> {
        if !prepared.detour_groups.is_ready() {
            return Err(RuleSetStartupError::DetourUnavailable);
        }
        let state_store = match (shared_state_store, prepared.runtime.state.as_ref()) {
            (Some(existing), _) => Some(existing),
            (None, Some(state_plan)) => Some(state_store::open_or_reuse(state_plan).map_err(
                |err| match err {
                    crate::ConfiguredNetworkSpawnError::StateBusy => RuleSetStartupError::StateBusy,
                    crate::ConfiguredNetworkSpawnError::StateLock => RuleSetStartupError::StateLock,
                    _ => RuleSetStartupError::StateDirectory,
                },
            )?),
            (None, None) => None,
        };
        let owned_state_store = state_store.clone();
        let hmac_key = match state_store.as_ref() {
            Some(store) => HmacKey::load_or_create(store.directory()).map_err(|err| match err {
                RuleSetKeyError::InsecurePermissions | RuleSetKeyError::Redirected => {
                    RuleSetStartupError::KeyPermissions
                }
                RuleSetKeyError::Io => RuleSetStartupError::StateDirectory,
            })?,
            None => HmacKey::ephemeral().map_err(|_| RuleSetStartupError::StateDirectory)?,
        };

        let stop = prepared.updates.worker_stop();
        let worker_stop = stop.clone();
        let live_reload = prepared.live_reload.clone();
        let (startup_tx, startup_rx) = std_mpsc::sync_channel(1);
        let join = thread::Builder::new()
            .name("weneed-ruleset-mgr".to_owned())
            .spawn(move || {
                let _live_scope = live_reload
                    .as_ref()
                    .map(crate::live_reload::enter_prepare_scope);
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    drop(startup_tx.send(Err(RuleSetStartupError::Runtime)));
                    return RuleSetManagerSnapshot::default();
                };
                let detours = prepared.detours.values()
                    .find_map(|detour| detour.transport_owners().cloned());
                runtime.block_on(async move {
                    let mut report = run_worker(
                        prepared, state_store, hmac_key, worker_stop, parent_cancel, startup_tx,
                    ).await;
                    if let Some(detours) = detours {
                        report.detour_cleanup_failed =
                            !detours.shutdown(Instant::now() + Duration::from_secs(5)).await;
                    }
                    report
                })
            })
            .map_err(|_| RuleSetStartupError::WorkerThread)?;

        match startup_rx.recv() {
            Ok(Ok(warnings)) => Ok((
                Self {
                    stop,
                    join: Some(join),
                    state_store: owned_state_store,
                },
                warnings,
            )),
            Ok(Err(err)) => {
                stop.cancel();
                if join.join().is_err() {
                    eprintln!("rule set worker panicked during startup rollback");
                }
                Err(err)
            }
            Err(_) => {
                stop.cancel();
                if join.join().is_err() {
                    return Err(RuleSetStartupError::Runtime);
                }
                Err(RuleSetStartupError::StartupChannelClosed)
            }
        }
    }

    pub(crate) fn state_store(&self) -> Option<Arc<StateStore>> {
        self.state_store.clone()
    }

    pub(crate) fn cancel(&self) {
        self.stop.cancel();
    }

    pub(crate) fn finish(mut self) -> thread::Result<RuleSetManagerSnapshot> {
        self.join()
    }

    fn join(&mut self) -> thread::Result<RuleSetManagerSnapshot> {
        self.cancel();
        self.state_store = None;
        self.join
            .take()
            .map_or_else(|| Ok(RuleSetManagerSnapshot::default()), JoinHandle::join)
    }
}

impl Drop for RuleSetManager {
    fn drop(&mut self) {
        if self.join().is_err() {
            eprintln!("rule set worker panicked during rollback");
        }
    }
}

struct WorkerContext<'a> {
    records: &'a Directory,
    updates: &'a super::UpdateLease,
    parent: &'a CancellationToken,
    dns: Option<&'a ConfiguredDnsResolver>,
    platform: &'a PlatformNetwork,
    state_store: Option<&'a Arc<StateStore>>,
    hmac_key: &'a HmacKey,
    shared_route_env: &'a Arc<SharedRouteEnv>,
    tun_dns_monitor: &'a TunExcludeDnsMonitor,
    event_sink: Option<&'a dyn RuleSetEventSink>,
    tls_auth_gen: Option<Arc<std::sync::atomic::AtomicU64>>,
    stop: &'a CancellationToken,
}

impl WorkerContext<'_> {
    fn cancelled(&self) -> bool {
        self.stop.is_cancelled() || self.parent.is_cancelled()
    }

    fn current_tls_auth_gen(&self) -> Option<u64> {
        self.tls_auth_gen
            .as_ref()
            .map(|g| g.load(std::sync::atomic::Ordering::Acquire))
    }
}

async fn wait_due(deadline: Option<Instant>) {
    match deadline {
        Some(due) => tokio::time::sleep_until(due.into()).await,
        None => std::future::pending().await,
    }
}

pub(super) async fn run_worker(
    prepared: PreparedRuleSets,
    state_store: Option<Arc<StateStore>>,
    hmac_key: HmacKey,
    stop: CancellationToken,
    parent_cancel: CancellationToken,
    startup_tx: std_mpsc::SyncSender<Result<Vec<String>, RuleSetStartupError>>,
) -> RuleSetManagerSnapshot {
    let mut snapshot = RuleSetManagerSnapshot::default();
    let mut startup_warnings = Vec::new();
    let dns = prepared
        .dns_slot
        .as_ref()
        .and_then(|slot| slot.get().cloned());
    let tls_auth_gen = prepared
        .live_reload
        .as_ref()
        .map(|reg| reg.tls_auth_gen_handle());
    let Controls {
        records,
        mut local,
        mut remote,
    } = prepared.controls;
    let ctx = WorkerContext {
        records: &records,
        updates: &prepared.updates,
        parent: &parent_cancel,
        dns: dns.as_ref(),
        platform: &prepared.platform,
        state_store: state_store.as_ref(),
        hmac_key: &hmac_key,
        shared_route_env: &prepared.runtime.shared_route_env,
        tun_dns_monitor: &prepared.tun_dns_monitor,
        event_sink: prepared.event_sink.as_deref(),
        tls_auth_gen,
        stop: &stop,
    };

    let mut groups = Vec::with_capacity(prepared.runtime.remote_groups.len());
    for group in &prepared.runtime.remote_groups {
        let detour = group
            .detour_outbound_index
            .and_then(|idx| prepared.detours.get(&idx).cloned());
        let state = tokio::select! {
            biased;
            () = stop.cancelled() => return snapshot,
            () = parent_cancel.cancelled() => return snapshot,
            state = cold::cold_start_group(
                &ctx, group, detour.as_deref(), &mut snapshot, &mut startup_warnings,
            ) => state,
        };
        match state {
            Ok(cold) => groups.push(remote::Group::new(group, detour, cold, &ctx)),
            Err(err) => {
                snapshot.warning_count += startup_warnings.len();
                drop(startup_tx.send(Err(err)));
                return snapshot;
            }
        }
    }

    let mut files = match local::LocalFiles::new(&prepared.runtime.local_reloads, &ctx) {
        Ok(files) => files,
        Err(error) => {
            drop(startup_tx.send(Err(error)));
            return snapshot;
        }
    };
    // Recheck after configuration parsing and before acknowledging readiness.
    files.verify_startup(&ctx, &mut snapshot).await;
    snapshot.warning_count += startup_warnings.len();
    if ctx.cancelled() || startup_tx.send(Ok(startup_warnings)).is_err() {
        #[cfg(feature = "native-file-watch")]
        {
            snapshot.watch_cleanup_failures = files.close().await;
        }
        return snapshot;
    }
    let mut file_stats = RuleSetManagerSnapshot::default();
    tokio::select! {
        biased;
        () = stop.cancelled() => {},
        () = parent_cancel.cancelled() => {},
        () = async {
            tokio::join!(
                files.run(&ctx, &mut local, &mut file_stats),
                remote::run(&ctx, &mut groups, &mut remote, &mut snapshot)
            );
        } => {},
    }
    #[cfg(feature = "native-file-watch")]
    {
        snapshot.watch_cleanup_failures = files.close().await;
    }
    snapshot.local_reloads += file_stats.local_reloads;
    snapshot.warning_count += file_stats.warning_count;
    snapshot.safety_rejects += file_stats.safety_rejects;
    snapshot.reload_failures += file_stats.reload_failures;
    snapshot
}
