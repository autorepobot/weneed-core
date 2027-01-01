// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A single provider's renewal clock, issuance permit and conflict recovery.
//! A pending replacement is resolved before any further order is attempted.
use std::time::Duration;

use weneed_config_adapter::{AcmeDirectoryWire, PersistedCertMetadataWire as Metadata};

use super::{
    ARI_DEFAULT_POLL_SECS, AcmeOrderContext, AcmeOrderOutcome, CERT_HTTP_TIMEOUT,
    LiveReloadRegistry, ManagedSigningKey, NativeLogLevel, emit_cert_log, fetch_acme_directory,
    parse_acme_renewal_info_json, parse_retry_after_secs, parse_rfc3339_secs, pick_uniform_window,
    run_single_acme_order, unreplaced_ari_cert_id,
};
use crate::cert_manager::generation::{Epoch, Fault, Snapshot, Store};
use crate::live_reload::{Replaced, ReplacementScope};

const INITIAL: Duration = Duration::from_secs(2);

struct State {
    directory: Option<AcmeDirectoryWire>,
    account: Option<(ManagedSigningKey, String)>,
    retry: Duration,
    ari_retry: u64,
    unsaved: Option<Epoch>,
}

impl State {
    fn backoff(&mut self, limit: Duration) -> Duration {
        let delay = self.retry.min(limit);
        self.retry = (delay * 2).min(limit);
        delay
    }
    fn reset(&mut self) {
        self.retry = INITIAL;
        self.ari_retry = 60;
        self.unsaved = None;
    }
}

struct Provider<'a> {
    ctx: AcmeOrderContext<'a>,
    live: &'a LiveReloadRegistry,
    store: Store<'a>,
    scope: ReplacementScope,
}

pub(super) async fn run(ctx: AcmeOrderContext<'_>, live: &LiveReloadRegistry) {
    let provider = Provider {
        ctx,
        live,
        store: Store::acme(&ctx.acme.plan, ctx.fp)
            .for_registry(live)
            .with_log(ctx.log.map(std::sync::Arc::as_ref)),
        scope: ReplacementScope::new(&ctx.acme.plan.data_dir, ctx.fp),
    };
    let mut state = State {
        directory: None,
        account: None,
        retry: INITIAL,
        ari_retry: 60,
        unsaved: None,
    };
    while !ctx.stop.is_cancelled() {
        let delay = match provider.cycle(&mut state).await {
            Ok(delay) => delay,
            Err(Fault::Cancelled) => break,
            Err(error) => {
                // Repeated contention is observable once the ordinary
                // storage retry interval reaches its cap. Never steal a lease.
                if error != Fault::Busy || state.retry >= Duration::from_secs(30) {
                    emit_cert_log(
                        ctx.log,
                        NativeLogLevel::Warn,
                        &format!("ACME storage for '{}': {error}", ctx.acme.tag),
                    );
                }
                state.backoff(Duration::from_secs(30))
            }
        };
        if !delay.is_zero() {
            tokio::select! {
                biased;
                ()=ctx.stop.cancelled()=>break,
                ()=tokio::time::sleep(delay)=>{}
            }
        }
    }
}

pub(super) fn renew_at(m: &Metadata) -> u64 {
    let lifetime = m.expires_at_unix.saturating_sub(m.issued_at_unix);
    let nominal = m
        .issued_at_unix
        .saturating_add(lifetime.saturating_mul(2) / 3);
    m.ari_selected_renew_unix
        .map_or(nominal, |time| time.min(nominal))
}

impl Provider<'_> {
    fn now(&self) -> u64 {
        self.live.ntp_clock().now_unix_secs()
    }

    fn adoption(&self, disk: &mut Snapshot, state: &mut State) -> Result<bool, Fault> {
        let slot = &self.ctx.acme.slot;
        if state.unsaved.is_some() && state.unsaved != disk.epoch {
            state.unsaved = None;
        }
        if state.unsaved.is_none()
            && let Some(selected) = disk.active.as_ref()
            && slot
                .current()
                .is_some_and(|current| current.cert == selected.key.cert)
            && slot.metadata().as_ref() != Some(&selected.meta)
        {
            // A peer may already have deferred renewal of the same leaf.
            // Refresh its schedule without evicting sessions.
            slot.update_metadata(selected.meta.clone());
        }
        if slot.adopt_snapshot(disk, self.live, self.ctx.stop)? {
            state.reset();
            emit_cert_log(
                self.ctx.log,
                NativeLogLevel::Info,
                "ACME adopted a verified shared certificate",
            );
            return Ok(true);
        }
        Ok(false)
    }

    fn resolve(&self, state: &mut State, known: &Replaced, now: u64) -> Result<Duration, Fault> {
        // A successor can have warmed the old leaf before the conflict was
        // observed. Mark only that exact identity and keep all other fields.
        if let Some(mut resident) = self.ctx.acme.slot.metadata()
            && resident.ari_cert_id.as_ref() == Some(&known.id)
            && resident.ari_last_replaced_cert_id.as_ref() != Some(&known.id)
        {
            resident.ari_last_replaced_cert_id = Some(known.id.clone());
            self.ctx.acme.slot.update_metadata(resident);
        }
        let mut disk =
            self.store
                .remember_replaced(&known.id, known.expires, now, self.ctx.stop)?;
        // Store identity and the previous leaf both matter. A new epoch
        // containing the same replaced certificate is not a replacement.
        if let Some(active) = disk.active.as_ref()
            && (active.meta.ari_cert_id.as_deref() == Some(known.id.as_str())
                || self
                    .ctx
                    .acme
                    .slot
                    .current()
                    .is_some_and(|old| old.cert.first() == active.key.cert.first()))
        {
            disk.active = None;
        }
        self.live.issuance.persisted(&self.scope, &known.id);
        if self.adoption(&mut disk, state)? {
            return Ok(Duration::ZERO);
        }
        Ok(state.backoff(Duration::from_mins(5)))
    }

    async fn cycle(&self, state: &mut State) -> Result<Duration, Fault> {
        let now = self.now();
        if let Some(known) = self.live.issuance.pending(&self.scope) {
            return self.resolve(state, &known, now);
        }
        let mut disk = self.store.reconcile(now, self.ctx.stop)?;
        self.adoption(&mut disk, state)?;
        let now = self.now();
        if let Some(meta) = self.ctx.acme.slot.metadata()
            && now < renew_at(&meta)
        {
            return Ok(self.maintain(state, meta, disk.epoch, now).await);
        }
        // Issue only after an exclusive lease and a second inspection.
        let mut lease = self.store.acquire(now, self.ctx.stop)?;
        if self.adoption(&mut lease.snapshot, state)? {
            return Ok(Duration::ZERO);
        }
        let meta = self.ctx.acme.slot.metadata();
        if meta.as_ref().is_some_and(|m| self.now() < renew_at(m)) {
            return Ok(Duration::ZERO);
        }
        let replaces = meta.as_ref().and_then(unreplaced_ari_cert_id);
        let ctx = AcmeOrderContext {
            replaces_cert_id: replaces.as_deref(),
            ..self.ctx
        };
        match run_single_acme_order(&ctx, &lease, &mut state.directory, &mut state.account).await {
            Ok(AcmeOrderOutcome::Issued(output)) => {
                state.reset();
                let label = if output.adopted { "adopted" } else { "issued" };
                self.ctx
                    .acme
                    .slot
                    .publish(output.active, self.live, self.ctx.stop)?;
                emit_cert_log(
                    ctx.log,
                    NativeLogLevel::Info,
                    &format!("{label} ACME certificate for provider '{}'", ctx.acme.tag),
                );
                Ok(Duration::ZERO)
            }
            Ok(AcmeOrderOutcome::Deferred) => {
                if self.ctx.stop.is_cancelled() || self.live.issuance.permission().is_none() {
                    return Err(Fault::Cancelled);
                }
                Ok(Duration::ZERO)
            }
            Ok(AcmeOrderOutcome::ConfirmationPending) => Err(Fault::Unconfirmed),
            Ok(AcmeOrderOutcome::AlreadyReplaced(id)) => {
                let marked = meta.ok_or(Fault::Changed)?;
                if marked.ari_cert_id.as_deref() != Some(id.as_str()) {
                    return Err(Fault::Changed);
                }
                let known = Replaced {
                    id,
                    expires: marked.expires_at_unix,
                };
                if !self.live.issuance.observe(&self.scope, &known) {
                    return Err(Fault::Cancelled);
                }
                emit_cert_log(
                    ctx.log,
                    NativeLogLevel::Warn,
                    "ACME alreadyReplaced: checking the shared certificate generation",
                );
                // Keep the issuance lease until the first durable attempt.
                self.resolve(state, &known, self.now())
            }
            Err(error) => {
                emit_cert_log(
                    ctx.log,
                    NativeLogLevel::Warn,
                    &format!(
                        "ACME issuance failed for provider '{}': {error}",
                        ctx.acme.tag
                    ),
                );
                Ok(state.backoff(Duration::from_hours(1)))
            }
        }
    }

    async fn maintain(
        &self,
        state: &mut State,
        mut meta: Metadata,
        epoch: Option<Epoch>,
        now: u64,
    ) -> Duration {
        if now < meta.expires_at_unix
            && now >= meta.ari_next_check_unix.unwrap_or(0)
            && let Some(id) = unreplaced_ari_cert_id(&meta)
        {
            let progressed = self.poll(state, &mut meta, &id, now).await;
            if !progressed {
                meta.ari_next_check_unix = Some(now.saturating_add(state.ari_retry));
                state.ari_retry = (state.ari_retry * 2).min(3600);
            }
            match self.store.save_schedule(epoch, &meta, self.ctx.stop) {
                Ok(()) => state.unsaved = None,
                Err(Fault::Changed) if epoch.is_some() => return Duration::ZERO,
                Err(_) => {
                    state.unsaved = epoch;
                    emit_cert_log(
                        self.ctx.log,
                        NativeLogLevel::Warn,
                        "ACME renewal metadata could not be saved; keeping the in-memory schedule",
                    );
                }
            }
            self.ctx.acme.slot.update_metadata(meta.clone());
            #[cfg(test)]
            if !progressed {
                super::acme_renewal_backoff_tests::observe_backoff(now, state.directory.as_ref());
            }
        }
        let mut wake = renew_at(&meta);
        if unreplaced_ari_cert_id(&meta).is_some()
            && let Some(time) = meta.ari_next_check_unix
        {
            wake = wake.min(time);
        }
        Duration::from_secs(wake.saturating_sub(now).min(60))
    }

    async fn poll(&self, state: &mut State, meta: &mut Metadata, id: &str, now: u64) -> bool {
        let ctx = self.ctx;
        if state.directory.is_none() {
            state.directory =
                fetch_acme_directory(ctx.http, ctx.acme.plan.ca.directory_url(), ctx.stop)
                    .await
                    .ok();
        }
        let Some(base) = state
            .directory
            .as_ref()
            .and_then(|d| d.renewal_info.as_ref())
        else {
            return false;
        };
        let url = format!("{}/{id}", base.trim_end_matches('/'));
        let Ok(response) = ctx
            .http
            .request(
                "GET",
                &url,
                &[("Accept", "application/json")],
                None,
                CERT_HTTP_TIMEOUT,
                ctx.stop,
            )
            .await
        else {
            return false;
        };
        if response.status != 200 {
            return false;
        }
        let Some(ari) = response
            .body_str()
            .ok()
            .and_then(|body| parse_acme_renewal_info_json(body).ok())
        else {
            return false;
        };
        let (Ok(start), Ok(end)) = (
            parse_rfc3339_secs(&ari.suggested_window.start),
            parse_rfc3339_secs(&ari.suggested_window.end),
        ) else {
            return false;
        };
        let retry = response
            .header_first("retry-after")
            .and_then(|v| parse_retry_after_secs(v, now))
            .unwrap_or(ARI_DEFAULT_POLL_SECS)
            .clamp(5, 86_400);
        state.ari_retry = 60;
        meta.ari_window_start_unix = Some(start);
        meta.ari_window_end_unix = Some(end);
        meta.ari_selected_renew_unix = Some(pick_uniform_window(start, end));
        meta.ari_next_check_unix = Some(now.saturating_add(retry));
        true
    }
}
