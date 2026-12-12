// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded env-gated diagnostic observation (first-error attribution).
//! Enabled only by `WENEED_H2_DIAG_OBSERVE=1`.
//! When disabled, each probe is one cached boolean branch with zero allocation.
//! When enabled, events go to a bounded in-memory table; there is no runtime
//! log I/O. Snapshots are emitted by the embedding role at its existing
//! shutdown report points only. This module observes; it never changes any
//! behavior, timing, budget, or retry/retire semantics.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

const MAX_FIRST_EVENTS: usize = 1024;
const MAX_FIRST_EVENTS_PER_LINE: usize = 16;
const MAX_SERVER_EVENTS: usize = 512;

#[derive(Default)]
struct State {
    failure_kinds: BTreeMap<&'static str, u64>,
    session_error_kinds: BTreeMap<String, u64>,
    lifecycle_event_counts: BTreeMap<&'static str, u64>,
    lifecycle_events: Vec<String>,
    retire_flagged: u64,
    retire_activated: u64,
    wiped_total: u64,
    wipe_events: u64,
    retry_exhausted: u64,
    retry_exhausted_causes: BTreeMap<&'static str, u64>,
    first_events: Vec<String>,
    truncated: u64,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static START: OnceLock<Instant> = OnceLock::new();
static ENABLED: OnceLock<bool> = OnceLock::new();
static EVENT_SEQ: AtomicU64 = AtomicU64::new(0);

/// One cached branch; true only when the embedding process opted in.
pub fn enabled() -> bool {
    *ENABLED.get_or_init(|| matches!(std::env::var("WENEED_H2_DIAG_OBSERVE"), Ok(value) if value == "1"))
}

fn state() -> MutexGuard<'static, State> {
    STATE
        .get_or_init(|| Mutex::new(State::default()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn millis() -> u64 {
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn push_event(state: &mut State, event: String) {
    if state.first_events.len() < MAX_FIRST_EVENTS {
        state.first_events.push(event);
    } else {
        state.truncated += 1;
    }
}

/// A request-level failure observed at a retire decision point.
/// `kind` is a fixed classifier label; `retire` is the decision actually taken.
pub fn note_failure(kind: &'static str, retire: bool) {
    if !enabled() {
        return;
    }
    let at = millis();
    let seq = EVENT_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let mut state = state();
    *state.failure_kinds.entry(kind).or_insert(0) += 1;
    if retire {
        state.retire_flagged += 1;
    }
    // Round-end drain cancellations are routine noise; they stay counted in
    // failure_kinds but must not fill the bounded first-error timeline.
    if kind == "stream_open:cancelled" && !retire {
        return;
    }
    push_event(&mut state, format!("seq={seq};t={at};failure={kind};retire={}", u8::from(retire)));
}

/// A terminal session error recorded at the Core's per-session report point
/// (the same counter the `NATIVE_BOUNDARY` `session_errors` field reports).
/// `label` is a bounded variant/category label computed by the caller.
pub fn note_session_error(label: String) {
    if !enabled() {
        return;
    }
    let at = millis();
    let seq = EVENT_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let mut state = state();
    let event = format!("seq={seq};t={at};session_error={label}");
    *state.session_error_kinds.entry(label).or_insert(0) += 1;
    push_event(&mut state, event);
}

/// A lifecycle event (server connection / client pool) (accept error, graceful shutdown
/// entry, abrupt shutdown). `detail` lazily formats the bounded counter snapshot
/// only when observation is enabled and this event is retained.
/// The formatter runs under the observation lock; it must not reenter these
/// diagnostics or acquire business-state locks.
pub fn note_lifecycle_event(kind: &'static str, detail: impl FnOnce() -> String) {
    if !enabled() {
        return;
    }
    let at = millis();
    let seq = EVENT_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let mut state = state();
    *state.lifecycle_event_counts.entry(kind).or_insert(0) += 1;
    // Saturation storms are counted but never flood the bounded event log.
    if kind == "xmux:overload_capfull" || kind == "xmux:wait_capacity" {
        return;
    }
    if state.lifecycle_events.len() < MAX_SERVER_EVENTS {
        let detail = detail();
        state.lifecycle_events.push(format!("seq={seq};t={at};{kind}|{detail}"));
    } else {
        state.truncated += 1;
    }
}

/// A parent retirement activation (any trigger source).
pub fn note_retire() {
    if !enabled() {
        return;
    }
    let at = millis();
    let seq = EVENT_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let mut state = state();
    state.retire_activated += 1;
    push_event(&mut state, format!("seq={seq};t={at};retire_activated=1"));
}

/// `reject_queued` wiped `wiped` never-on-wire commands from a retiring parent.
pub fn note_wiped(wiped: u64) {
    if !enabled() {
        return;
    }
    let at = millis();
    let seq = EVENT_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let mut state = state();
    state.wiped_total += wiped;
    state.wipe_events += 1;
    push_event(&mut state, format!("seq={seq};t={at};wiped={wiped}"));
}

/// The packet retry state machine exhausted its registered attempt budget.
pub fn note_retry_exhausted(cause: &'static str) {
    if !enabled() {
        return;
    }
    let at = millis();
    let seq = EVENT_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let mut state = state();
    state.retry_exhausted += 1;
    *state.retry_exhausted_causes.entry(cause).or_insert(0) += 1;
    push_event(&mut state, format!("seq={seq};t={at};retry_exhausted={cause}"));
}

fn counts_line(prefix: &str, map: &BTreeMap<&'static str, u64>) -> String {
    let body = map
        .iter()
        .map(|(kind, count)| format!("{kind}:{count}"))
        .collect::<Vec<_>>()
        .join(",");
    format!("{prefix}={}", if body.is_empty() { "none".to_string() } else { body })
}

/// Bounded report lines for the embedding role's existing shutdown report
/// point. Empty when the gate is off; callers must not invent other emission
/// times (runtime I/O during the observed window would throttle the race).
#[must_use]
pub fn report_lines() -> Vec<String> {
    if !enabled() {
        return Vec::new();
    }
    let state = state();
    let total_failures: u64 = state.failure_kinds.values().sum();
    let session_errors: u64 = state.session_error_kinds.values().sum();
    let mut lines = vec![
        format!(
            "scope=first_error|failures={}|session_errors={}|retire_flagged={}|retire_activated={}|wiped_total={}|wipe_events={}|retry_exhausted={}|truncated={}",
            total_failures,
            session_errors,
            state.retire_flagged,
            state.retire_activated,
            state.wiped_total,
            state.wipe_events,
            state.retry_exhausted,
            state.truncated
        ),
        counts_line("failure_kinds", &state.failure_kinds),
        format!(
            "session_error_kinds={}",
            state
                .session_error_kinds
                .iter()
                .map(|(kind, count)| format!("{}:{count}", report_value(kind)))
                .collect::<Vec<_>>()
                .join(",")
        ),
        counts_line("retry_exhausted_causes", &state.retry_exhausted_causes),
        counts_line("lifecycle_event_counts", &state.lifecycle_event_counts),
    ];
    for chunk in state.first_events.chunks(MAX_FIRST_EVENTS_PER_LINE) {
        lines.push(format!("first_events={}", report_value(&chunk.join(","))));
    }
    for chunk in state.lifecycle_events.chunks(MAX_FIRST_EVENTS_PER_LINE) {
        lines.push(format!("lifecycle_events={}", report_value(&chunk.join(","))));
    }
    lines
}

// Keep nested diagnostic data inside one field of the existing role protocol.
// Percent is escaped first so readers can decode the original value once.
fn report_value(value: &str) -> String {
    value.replace('%', "%25").replace('|', "%7C").replace('\r', "%0D").replace('\n', "%0A")
}
