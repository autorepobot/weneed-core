// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One legacy import, independent of the rotating standby. The selection
//! contains the migration record so that a rename cannot detach the proof.

mod evidence;
#[cfg(windows)]
mod windows;

use serde::{Deserialize, Serialize};
use weneed_platform_net::log_runtime::emit_owner_warning;
use weneed_reality_server_flight::CancellationToken;

use super::{
    Epoch, Fault, Result, Store, authorized, files, material::Legacy, publication::Receipt, usable,
};
use evidence::Originals;

const KEEP_MS: u64 = 72 * 60 * 60 * 1000;

pub(super) struct Import {
    originals: Option<Box<Originals>>,
}

pub(super) fn import(store: &Store<'_>, now: u64) -> Result<Option<(Legacy, Option<Import>)>> {
    if store.owner.kind != "acme" {
        return Ok(Legacy::read(store.directory, &store.owner, now)?.map(|old| (old, None)));
    }
    if !files::regular(&store.directory.join("cert.meta.json"))? {
        return Ok(None);
    }
    #[cfg(windows)]
    if let Ok(pinned) = windows::Capture::open(store) {
        return pinned.load(store, now);
    }
    // Identity collection is not an additional admission requirement. A
    // verifiable bundle can still migrate, but its originals are preserved.
    Ok(Legacy::read(store.directory, &store.owner, now)?
        .map(|legacy| (legacy, Some(Import { originals: None }))))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Migration {
    source: Epoch,
    provider: String,
    originals: Option<Box<Originals>>,
    window: Option<Window>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Window {
    verified_ms: u64,
    deadline_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notified_ms: Option<u64>,
    state: Progress,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Progress {
    AwaitingNotice,
    Scheduled,
    Removing(Part),
    Preserved,
    Removed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Part {
    Metadata,
    Key,
    Chain,
}

#[cfg(windows)]
impl Part {
    const fn name(self) -> &'static str {
        match self {
            Self::Metadata => "cert.meta.json",
            Self::Key => "cert.key",
            Self::Chain => "cert.pem",
        }
    }
}

impl Import {
    pub(super) fn bind(self, receipt: &Receipt) -> Migration {
        Migration {
            source: receipt.id,
            provider: receipt.initial.domains_fingerprint.clone(),
            originals: self.originals,
            window: None,
        }
    }
}

struct Maintenance<'a> {
    store: &'a Store<'a>,
    stop: &'a CancellationToken,
    active: &'a Receipt,
    activated: u64,
}

impl Maintenance<'_> {
    fn warn(&self, message: &str) -> bool {
        emit_owner_warning(self.store.log, "certificates", message)
    }

    fn now(&self) -> Result<u64> {
        authorized(self.stop)?;
        let live = self.store.registry.ok_or(Fault::Cancelled)?;
        let ms =
            u64::try_from(live.ntp_clock().now_unix_ms()).map_err(|_| Fault::ValidityChanged)?;
        if !usable(&self.active.initial, ms / 1000) {
            return Err(Fault::ValidityChanged);
        }
        Ok(ms)
    }
}

impl Migration {
    /// Called only on a re-read and verified selection under both the
    /// activated owner's permit and the exclusive storage lock.
    pub(super) fn maintain(
        &self,
        store: &Store<'_>,
        active: &Receipt,
        activated: u64,
        stop: &CancellationToken,
        persist: impl Fn(&Self) -> Result<()>,
    ) {
        if store.registry.is_none()
            || self.window.is_some_and(|window| {
                matches!(window.state, Progress::Removed | Progress::Preserved)
            })
        {
            return;
        }
        let ctx = Maintenance {
            store,
            stop,
            active,
            activated,
        };
        if let Err(error) = self.advance(&ctx, persist)
            && !matches!(error, Fault::Cancelled)
        {
            ctx.warn(&format!(
                "Legacy ACME cleanup deferred. Originals not confirmed as removed: {error}"
            ));
        }
    }

    fn advance(&self, ctx: &Maintenance<'_>, persist: impl Fn(&Self) -> Result<()>) -> Result<()> {
        if ctx.store.owner.kind != "acme" || self.provider != ctx.store.owner.fingerprint {
            return Err(Fault::Foreign);
        }
        let now = ctx.now()?;
        if self
            .window
            .is_some_and(|w| w.state == Progress::Scheduled && now < w.deadline_ms)
        {
            return Ok(());
        }
        files::sync_parent(&ctx.store.root.join("current"))?;
        let mut entry = self.clone();
        let mut window = if let Some(window) = self.window {
            if window.verified_ms.checked_add(KEEP_MS) != Some(window.deadline_ms) {
                return Err(Fault::Damaged);
            }
            window
        } else {
            // A later issuance is not evidence that a failed import was ever readable.
            if self.source != ctx.active.id {
                return Err(Fault::Changed);
            }
            let verified_ms = ctx.now()?.max(
                ctx.activated
                    .checked_mul(1000)
                    .ok_or(Fault::ValidityChanged)?,
            );
            let deadline_ms = verified_ms
                .checked_add(KEEP_MS)
                .ok_or(Fault::ValidityChanged)?;
            let first = Window {
                verified_ms,
                deadline_ms,
                notified_ms: None,
                state: Progress::AwaitingNotice,
            };
            entry.window = Some(first);
            persist(&entry)?;
            #[cfg(test)]
            super::tests::checkpoint("legacy-window");
            first
        };
        if window.state == Progress::AwaitingNotice {
            let safe = cfg!(windows) && self.originals.is_some() && ctx.now()? < window.deadline_ms;
            let action = if safe {
                "Earliest eligible cleanup"
            } else {
                "Originals retained because automatic cleanup is not confirmed. Retention deadline"
            };
            let deadline = std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_millis(window.deadline_ms))
                .map_or_else(
                    || {
                        format!(
                            "Unix time {}.{:03} UTC",
                            window.deadline_ms / 1000,
                            window.deadline_ms % 1000
                        )
                    },
                    weneed_platform_net::log_runtime::format_rfc3339_utc,
                );
            let message = format!(
                "Legacy ACME files cert.pem, cert.key and cert.meta.json no longer receive updates. External readers must use configured export paths. {action} at {deadline} (72 hours after verified migration)."
            );
            if !ctx.warn(&message) {
                return Ok(());
            }
            #[cfg(test)]
            super::tests::checkpoint("legacy-warning");
            let emitted = ctx.now()?;
            window.state = if safe && (window.verified_ms..window.deadline_ms).contains(&emitted) {
                window.notified_ms = Some(emitted);
                Progress::Scheduled
            } else {
                Progress::Preserved
            };
            entry.window = Some(window);
            return persist(&entry);
        }
        if ctx.now()? < window.deadline_ms {
            return Ok(());
        }
        let transition = |state| {
            authorized(ctx.stop)?;
            entry.window = Some(Window { state, ..window });
            persist(&entry)
        };
        self.retire(ctx, window, transition)
    }

    fn retire(
        &self,
        ctx: &Maintenance<'_>,
        window: Window,
        mut persist: impl FnMut(Progress) -> Result<()>,
    ) -> Result<()> {
        if self.window.is_none()
            || !matches!(window.state, Progress::Scheduled | Progress::Removing(_))
        {
            return Err(Fault::Damaged);
        }
        // An old status without a recorded, timely warning cannot authorize
        // deletion, including when resuming a previously interrupted action.
        if !window
            .notified_ms
            .is_some_and(|at| (window.verified_ms..window.deadline_ms).contains(&at))
        {
            ctx.warn(
                "Legacy ACME originals retained because no timely advance warning is recorded.",
            );
            return persist(Progress::Preserved);
        }
        #[cfg(windows)]
        if let Some(evidence) = self.originals.as_deref() {
            match windows::retire(ctx, window, evidence, &mut persist) {
                Ok(()) => return Ok(()),
                Err(Fault::Changed | Fault::Foreign | Fault::Unrecognized) => {}
                Err(e) => return Err(e),
            }
        }
        ctx.warn("Legacy ACME files retained. File identity, unchanged content or safe removal could not be confirmed. Review the old paths manually.");
        persist(Progress::Preserved)
    }
}
