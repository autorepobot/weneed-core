// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Key/value proxy transactions. Only this module interprets desktop entries.
use super::recovery::{self, Refresh, Write};
use crate::LogRuntime;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::AtomicBool;
use weneed_config_adapter::NativeSystemProxyPlan;

use super::emit_system_proxy_warning;

pub(super) type Entries = BTreeMap<String, Option<String>>;

pub trait DesktopKvBackend: Send + Sync {
    /// Stable storage identity across wrapper instances. No backend I/O is permitted.
    #[doc(hidden)]
    fn store_identity(&self) -> super::ProxyStore<'_> {
        super::ProxyStore::instance(self)
    }

    fn backend_tag(&self) -> &'static str;
    fn target_entries(&self, plan: &NativeSystemProxyPlan) -> BTreeMap<String, Option<String>>;
    /// Reads current desktop proxy entries corresponding to `keys_of_interest`.
    ///
    /// # Errors
    /// Returns an `io::Error` if invoking the desktop configuration backend fails.
    fn read_entries(
        &self,
        keys_of_interest: &BTreeMap<String, Option<String>>,
    ) -> io::Result<BTreeMap<String, Option<String>>>;
    /// Writes or clears a single desktop proxy entry.
    ///
    /// # Errors
    /// Returns an `io::Error` if updating the desktop configuration backend fails.
    fn write_entry(&self, key: &str, value: Option<&str>) -> io::Result<()>;
    /// Returns the value written, including any components preserved by the backend.
    /// Backends that re-read the entry must still match the supplied observation.
    ///
    /// # Errors
    /// Returns an error on a conflicting observation or failed update.
    fn write_observed_entry(
        &self,
        key: &str,
        _observed: Option<&str>,
        value: Option<&str>,
    ) -> io::Result<Option<String>> {
        self.write_entry(key, value)?;
        Ok(value.map(str::to_owned))
    }

    /// Release only an observed setting. A backend with multi-command
    /// installs must not compensate a release by reviving a retired proxy.
    ///
    /// # Errors
    /// Reports a conflict or failed release even if the command changed state.
    #[doc(hidden)]
    fn restore_observed_entry(
        &self,
        key: &str,
        observed: Option<&str>,
        previous: Option<&str>,
    ) -> io::Result<()> {
        self.write_observed_entry(key, observed, previous).map(drop)
    }

    fn finish_mutation(&self) {}
}

#[derive(Default)]
pub(super) struct Undo(Vec<Write<String, Option<String>>>);
impl Undo {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(super) fn cede_to(&mut self, newer: &Self) {
        recovery::cede(&mut self.0, &newer.0);
    }
    pub(super) fn blocked(&self) -> bool {
        recovery::blocked(&self.0)
    }
}

pub(super) struct Applied {
    pub(super) baseline: Entries,
    pub(super) written: Entries,
}

fn label(key: &str) -> &str {
    // Service names are local identifiers, not diagnostic labels.
    key.strip_prefix("svc:")
        .and_then(|name| name.rsplit_once(':'))
        .map_or(key, |(_, attribute)| attribute)
}

fn external_change(log: Option<&LogRuntime>, key: &str) {
    emit_system_proxy_warning(
        log,
        &format!(
            "systemProxy attribute {} changed externally, preserving the external value",
            label(key)
        ),
    );
}

/// An omitted key is not an observation of a missing setting.
fn read_entry(backend: &dyn DesktopKvBackend, key: &str) -> io::Result<Option<String>> {
    let keys = Entries::from([(key.to_owned(), None)]);
    backend
        .read_entries(&keys)?
        .remove(key)
        .ok_or_else(|| io::Error::other("incomplete system proxy observation"))
}

fn write_checked(
    backend: &dyn DesktopKvBackend,
    undo: &mut Undo,
    original: Option<&Option<String>>,
    key: &str,
    previous: Option<&str>,
    desired: Option<&str>,
) -> io::Result<Option<String>> {
    // Earlier commands can allow an external change to this key.
    if read_entry(backend, key)?.as_deref() != previous {
        return Err(io::Error::other("system proxy changed before update"));
    }
    let expected = backend.write_observed_entry(key, previous, desired)?;
    // An interrupted readback can roll back only a value that still
    // matches our own write, never an arbitrary observed change.
    // An old-only protocol was already released by this write. Its
    // effective disabled value is the terminal state, including any
    // dormant address retained by the platform.
    undo.0.push(Write::new(
        key.to_owned(),
        expected.clone(),
        previous.map(str::to_owned),
        original.unwrap_or(&expected).clone(),
    ));
    if read_entry(backend, key)? != expected {
        return Err(io::Error::other("system proxy changed during update"));
    }
    Ok(expected)
}

pub(super) fn apply(
    plan: &NativeSystemProxyPlan,
    backend: &dyn DesktopKvBackend,
    previous: Option<(Entries, Entries)>,
    stopped: Option<&AtomicBool>,
    undo: &mut Undo,
    log: Option<&LogRuntime>,
) -> io::Result<Applied> {
    let target = backend.target_entries(plan);
    let (old_baseline, old_writes) = previous.unwrap_or_default();
    // The backend reads only the requested keys. A protocol switch can
    // remove a key just as easily as it can introduce one.
    let mut interest = old_writes.clone();
    interest.extend(target.clone());
    let current = backend.read_entries(&interest)?;
    if target.keys().any(|key| !current.contains_key(key)) {
        return Err(io::Error::other("incomplete desktop system proxy snapshot"));
    }
    let mut baseline = Entries::new();
    let mut written = Entries::new();
    let write_result: io::Result<()> = (|| {
        for (key, value) in &old_writes {
            if target.contains_key(key) {
                continue;
            }
            if current.get(key) != Some(value) {
                external_change(log, key);
                continue;
            }
            let restore = old_baseline.get(key).cloned().flatten();
            write_checked(
                backend,
                undo,
                None,
                key,
                value.as_deref(),
                restore.as_deref(),
            )?;
        }
        for (k, target_val) in &target {
            let rollback_val = current.get(k).cloned().flatten();
            // Rollback restores the observed value. A successful takeover
            // inherits the original baseline only for still-owned settings.
            let original = if old_writes.get(k) == Some(&rollback_val) {
                old_baseline.get(k).cloned().flatten()
            } else {
                rollback_val.clone()
            };
            baseline.insert(k.clone(), original);
            let effective = write_checked(
                backend,
                undo,
                baseline.get(k),
                k,
                rollback_val.as_deref(),
                target_val.as_deref(),
            )?;
            written.insert(k.clone(), effective);
        }
        Ok(())
    })();

    if let Err(err) = write_result {
        if !undo.is_empty()
            && let Err(failure) = recovery::replay(
                &Desktop { backend, log },
                &mut undo.0,
                stopped,
                Refresh::Required,
            )
        {
            return Err(io::Error::new(
                err.kind(),
                format!("{err}; desktop rollback failed: {failure}"),
            ));
        }
        return Err(err);
    }
    backend.finish_mutation();
    Ok(Applied { baseline, written })
}

pub(super) fn terminal(mut baseline: Entries, written: Entries) -> Undo {
    let entries = written
        .into_iter()
        .rev()
        .map(|(key, value)| {
            let target = baseline.remove(&key).flatten();
            Write::new(key, value, target.clone(), target)
        })
        .collect();
    Undo(entries)
}
pub(super) fn revert(
    backend: &dyn DesktopKvBackend,
    undo: &mut Undo,
    stopped: Option<&AtomicBool>,
    log: Option<&LogRuntime>,
    refresh: Refresh<'_>,
) -> io::Result<()> {
    recovery::replay(&Desktop { backend, log }, &mut undo.0, stopped, refresh)
}

struct Desktop<'a> {
    backend: &'a dyn DesktopKvBackend,
    log: Option<&'a LogRuntime>,
}
impl recovery::Store for Desktop<'_> {
    type Key = String;
    type Value = Option<String>;
    fn read(&self, key: &String) -> io::Result<Self::Value> {
        read_entry(self.backend, key)
    }
    fn replace(&self, key: &String, expected: &Self::Value, value: &Self::Value) -> io::Result<()> {
        self.backend
            .restore_observed_entry(key, expected.as_deref(), value.as_deref())
    }
    fn external(&self, key: &String) {
        external_change(self.log, key);
    }
    fn describe(&self, key: &String, error: &io::Error) -> String {
        format!("{}: {:?}", label(key), error.kind())
    }
    fn refresh(&self) {
        self.backend.finish_mutation();
    }
}
