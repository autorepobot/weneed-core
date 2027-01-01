// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Track macOS proxy changes by global service ID, independent of the current location.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Result};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(test)]
mod group_tests;
mod publication;
mod undo;
#[doc(hidden)]
pub use undo::Undo;
#[cfg(test)]
mod publication_tests;
#[cfg(test)]
mod tests;

#[cfg(target_os = "macos")]
mod preferences;
#[cfg(target_os = "macos")]
mod properties;
#[cfg(target_os = "macos")]
pub use preferences::{apply, restore, rollback};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Endpoint(Option<i32>, Option<String>, Option<i32>),
    Bypass(Option<Vec<String>>),
}
type Key = (String, &'static str);
type Values = BTreeMap<Key, Value>;
type Failures<'a> = Option<&'a mut Vec<String>>;

/// In-memory, per-group receipts. A proxy endpoint and its enable bit move together.
#[derive(Clone, Default)]
pub struct Changes {
    edits: BTreeMap<Key, Edit>,
    #[cfg(target_os = "macos")]
    warnings: Vec<String>,
}

impl Changes {
    /// Report cleanup errors without losing ownership of a successful write.
    #[cfg(target_os = "macos")]
    pub fn take_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.warnings)
    }

    /// True if releasing this receipt would not need to visit any service.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }
}

#[derive(Clone)]
struct Edit {
    before: Value,
    written: Value,
}
struct Field<'a> {
    id: &'a str,
    group: &'static str,
    value: &'a Value,
}

// A failed install must not republish an owner that stopped during the OS
// call. Only inherit that owner's original value for a matching service
// and group whose immediately preceding value was still owned.
fn rollback_target(
    previous: Option<(&Changes, &AtomicBool)>,
    id: &str,
    group: &'static str,
    observed: Value,
) -> Value {
    if let Some((changes, stopped)) = previous
        && stopped.load(Ordering::Acquire)
        && let Some(prior) = changes.edits.get(&(id.to_owned(), group))
        && prior.written == observed
    {
        return prior.before.clone();
    }
    observed
}

// Check the entire membership, including disabled entries. Filtering first
// would let a duplicate disabled ID hide a missing enabled member.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && !id.contains('/') && !id.chars().any(char::is_control)
}

fn selected_services(
    expected: usize,
    services: impl IntoIterator<Item = Result<(String, bool)>>,
) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut enabled = Vec::new();
    for entry in services {
        let (id, eligible) = entry?;
        if !valid_id(&id) || !seen.insert(id.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid network service identity",
            ));
        }
        if eligible {
            enabled.push(id);
        }
    }
    if seen.len() != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete network service set",
        ));
    }
    Ok(enabled)
}

fn targets(
    ids: impl IntoIterator<Item = String>,
    endpoint: SocketAddr,
    socks: bool,
    bypass: Vec<String>,
) -> Values {
    let proxy = Value::Endpoint(
        Some(1),
        Some(endpoint.ip().to_canonical().to_string()),
        Some(endpoint.port().into()),
    );
    let exceptions = Value::Bypass((!bypass.is_empty()).then_some(bypass));
    let groups: &[&str] = if socks {
        &["SOCKS"]
    } else {
        &["HTTP", "HTTPS"]
    };
    let fields = groups
        .iter()
        .map(|&name| (name, &proxy))
        .chain([("ExceptionsList", &exceptions)]);
    ids.into_iter()
        .flat_map(|id| std::iter::repeat_n(id, groups.len() + 1).zip(fields.clone()))
        .map(|(id, (group, value))| ((id, group), value.clone()))
        .collect()
}

// A missing error list means this operation must abort on the first failure.
fn checked<T>(
    result: Result<T>,
    errors: Failures<'_>,
    key: impl std::fmt::Display,
) -> Result<Option<T>> {
    match (result, errors) {
        (Ok(value), _) => Ok(Some(value)),
        (Err(err), None) => Err(err),
        (Err(err), Some(list)) => {
            list.push(format!("{key}: {err}"));
            Ok(None)
        }
    }
}

// Keep the original baseline for shutdown and the immediate predecessor for rollback.
fn update_services(
    previous: &Changes,
    target: Option<Values>,
    mut read: impl FnMut(&Key) -> Result<Option<Value>>,
    write: impl FnOnce(&Changes, Failures<'_>) -> Result<()>,
) -> Result<(Changes, Changes)> {
    // Only restore tolerates failures. Applying even an empty target is strict.
    let mut errors = Vec::new();
    let mut failures = target.is_none().then_some(&mut errors);
    let target = target.unwrap_or_default();
    let (mut next, mut undo) = (Changes::default(), Changes::default());
    for (key @ (_, group), old) in &previous.edits {
        if target.contains_key(key) {
            continue;
        }
        if checked(read(key), failures.as_deref_mut(), group)?
            .flatten()
            .as_ref()
            != Some(&old.written)
        {
            continue;
        }
        undo.edits.insert(
            key.clone(),
            Edit {
                before: old.written.clone(),
                written: old.before.clone(),
            },
        );
    }
    for (key, desired) in target {
        let current = read(&key)?.ok_or(io::ErrorKind::NotFound)?;
        let baseline = previous
            .edits
            .get(&key)
            .filter(|old| old.written == current)
            .map_or(&current, |old| &old.before);
        if *baseline != desired {
            next.edits.insert(
                key.clone(),
                Edit {
                    before: baseline.clone(),
                    written: desired.clone(),
                },
            );
        }
        if current != desired {
            undo.edits.insert(
                key,
                Edit {
                    before: current,
                    written: desired,
                },
            );
        }
    }
    let result = write(&undo, failures);
    if errors.is_empty() {
        return result.map(|()| (next, undo));
    }
    errors.extend(result.err().map(|err| err.to_string()));
    Err(io::Error::other(errors.join("; ")))
}

// The receipt is sorted by (service ID, group), so each service occupies one slice.
fn stage_services<T>(
    changes: &Changes,
    mut failures: Failures<'_>,
    mut stage: impl FnMut(&str, &[Field]) -> Result<T>,
) -> Result<Vec<T>> {
    let fields: Vec<_> = changes
        .edits
        .iter()
        .map(|((id, group), edit)| Field {
            id,
            group,
            value: &edit.written,
        })
        .collect();
    fields
        .chunk_by(|a, b| a.id == b.id)
        .filter_map(|batch| {
            let id = batch.first()?.id;
            checked(stage(id, batch), failures.as_deref_mut(), "service").transpose()
        })
        .collect()
}

fn lock_with_retry(
    mut attempt: impl FnMut() -> Result<()>,
    mut backoff: impl FnMut(Duration),
) -> Result<()> {
    for ms in [10, 20, 40, 80, 100] {
        let result = attempt();
        if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
            return result;
        }
        backoff(Duration::from_millis(ms));
    }
    attempt()
}
