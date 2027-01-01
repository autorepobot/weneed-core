// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Each receipt shrinks permanently. A failed setter followed by a failed
//! observation leaves two possible values, not permission to publish either.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Evidence {
    Written,
    // A live-target setter and its immediate observation both failed.
    Uncertain,
    // A terminal setter also failed without a conclusive observation.
    // Only the original write is eligible to be reversed on a later pass.
    TerminalProbe,
    // The previous value was confirmed and must be retired before refresh.
    Previous,
}

pub(super) struct Write<K, V> {
    key: K,
    written: V,
    previous: V,
    terminal: V,
    evidence: Evidence,
}

impl<K, V: PartialEq> Write<K, V> {
    pub(super) fn new(key: K, written: V, previous: V, terminal: V) -> Self {
        Self {
            key,
            written,
            previous,
            terminal,
            evidence: Evidence::Written,
        }
    }

    fn owns(&self, current: &V) -> bool {
        match self.evidence {
            Evidence::Written | Evidence::TerminalProbe => current == &self.written,
            Evidence::Uncertain => current == &self.written || current == &self.previous,
            Evidence::Previous => current == &self.previous,
        }
    }
}

// A newer unsettled write already carries its own exact user baseline.
// Its predecessor must not independently reclaim the same key.
pub(super) fn cede<K: PartialEq, V>(older: &mut Vec<Write<K, V>>, newer: &[Write<K, V>]) {
    older.retain(|item| !newer.iter().any(|write| item.key == write.key));
}

pub(super) fn blocked<K, V>(entries: &[Write<K, V>]) -> bool {
    entries
        .iter()
        .any(|record| record.evidence != Evidence::Written)
}

pub(super) enum Refresh<'a> {
    IfChanged,
    Required,
    Withhold,
    Collect(&'a mut bool),
}

pub(super) trait Store {
    type Key;
    type Value: PartialEq;

    fn read(&self, key: &Self::Key) -> io::Result<Self::Value>;
    fn replace(
        &self,
        key: &Self::Key,
        expected: &Self::Value,
        value: &Self::Value,
    ) -> io::Result<()>;
    fn external(&self, key: &Self::Key);
    fn describe(&self, key: &Self::Key, error: &io::Error) -> String;
    fn refresh(&self);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Complete,
    Pending,
    Reverted,
}

struct Pass<'a, S: Store> {
    store: &'a S,
    failures: Vec<String>,
    refresh_due: bool,
}

fn live(stopped: Option<&AtomicBool>) -> bool {
    stopped.is_some_and(|stop| !stop.load(Ordering::Acquire))
}

impl<S: Store> Pass<'_, S> {
    fn reverse(
        &mut self,
        record: &mut Write<S::Key, S::Value>,
        stopped: Option<&AtomicBool>,
    ) -> io::Result<Outcome> {
        let current = self.store.read(&record.key)?;
        if !record.owns(&current) {
            if current != record.terminal {
                self.store.external(&record.key);
            }
            return Ok(Outcome::Complete);
        }
        // The stop may have completed during the read. A previous value
        // observed after an inconclusive call is now a confirmed inverse.
        if record.evidence == Evidence::Uncertain && current == record.previous {
            record.evidence = Evidence::Previous;
        }
        let previous = live(stopped);
        let target = if previous {
            &record.previous
        } else {
            &record.terminal
        };
        if current != *target {
            if let Err(error) = self.store.replace(&record.key, &current, target) {
                self.failures.push(self.store.describe(&record.key, &error));
                match self.store.read(&record.key) {
                    Ok(after) if after == current => return Ok(Outcome::Pending),
                    Ok(after) if after != *target => {
                        self.store.external(&record.key);
                        return Ok(Outcome::Complete);
                    }
                    Ok(_) => {}
                    Err(probe) => {
                        if previous && record.previous != record.terminal {
                            record.evidence = Evidence::Uncertain;
                        } else if record.evidence == Evidence::Written {
                            record.evidence = Evidence::TerminalProbe;
                        }
                        return Err(probe);
                    }
                }
            }
            self.refresh_due = true;
        }
        if previous && record.previous != record.terminal {
            record.evidence = Evidence::Previous;
            return Ok(Outcome::Reverted);
        }
        Ok(Outcome::Complete)
    }

    fn attempt(
        &mut self,
        record: &mut Write<S::Key, S::Value>,
        stopped: Option<&AtomicBool>,
    ) -> Outcome {
        match self.reverse(record, stopped) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.failures.push(self.store.describe(&record.key, &error));
                Outcome::Pending
            }
        }
    }
}

/// A receipt keeps only the unresolved keys. When retirement wins, check
/// both successful previous writes and new ambiguous writes one more time
/// before any refresh. Persistent uncertainty blocks both owner journals.
pub(super) fn replay<S: Store>(
    store: &S,
    entries: &mut Vec<Write<S::Key, S::Value>>,
    stopped: Option<&AtomicBool>,
    refresh: Refresh<'_>,
) -> io::Result<()> {
    let mut pass = Pass {
        store,
        failures: Vec::new(),
        refresh_due: matches!(refresh, Refresh::Required) || blocked(entries),
    };
    let mut previous = Vec::new();
    for mut record in std::mem::take(entries).into_iter().rev() {
        let original = record.evidence;
        match pass.attempt(&mut record, stopped) {
            Outcome::Complete => {}
            Outcome::Pending
                if original == Evidence::Written && record.evidence == Evidence::Uncertain =>
            {
                previous.push(record);
            }
            Outcome::Pending => entries.push(record),
            Outcome::Reverted => previous.push(record),
        }
    }
    entries.reverse();
    if live(stopped) {
        entries.extend(
            previous
                .into_iter()
                .filter(|record| record.evidence == Evidence::Uncertain),
        );
    } else {
        for mut record in previous {
            if pass.attempt(&mut record, None) == Outcome::Pending {
                entries.push(record);
            }
        }
    }
    match refresh {
        Refresh::Collect(dirty) => *dirty |= pass.refresh_due,
        Refresh::Withhold => {}
        Refresh::IfChanged | Refresh::Required => {
            if pass.refresh_due && !blocked(entries) {
                store.refresh();
            }
        }
    }
    if pass.failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(pass.failures.join("; ")))
    }
}
