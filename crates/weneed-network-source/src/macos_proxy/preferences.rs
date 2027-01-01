// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolve the current location once, then restore by global service ID.
//! All reads, writes, verification and compensation share one preferences lock.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io::{self, Result};
use std::net::SocketAddr;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use objc2_core_foundation::CFRetained;
use objc2_security::{
    AuthorizationCreate, AuthorizationFlags, AuthorizationFree, AuthorizationRef,
};
use objc2_system_configuration::{
    SCError, SCNetworkProtocol, SCNetworkService, SCNetworkSet, SCPreferences, kSCStatusNoKey,
    kSCStatusPrefsBusy,
};

use super::properties::{
    Dict, Properties, cf, child, config, copy_dictionary, failure, invalid, proxies, replace, root,
    snapshot, string,
};
use super::publication::{Intent, Store, Update, publish};
use super::{
    Changes, Failures, Key, Undo, Values, lock_with_retry, selected_services, stage_services,
    targets, update_services, valid_id,
};

#[derive(Default)]
struct Cleanup {
    unlock: Cell<Option<i32>>,
    free: Cell<Option<i32>>,
}

struct Authorization<'a>(AuthorizationRef, &'a Cleanup);

impl Drop for Authorization<'_> {
    fn drop(&mut self) {
        // SAFETY: a successful create returns one owned reference. The
        // preferences session is released before this local guard.
        let code = unsafe { AuthorizationFree(self.0, AuthorizationFlags::Defaults) };
        if code != 0 {
            self.1.free.set(Some(code));
        }
    }
}

fn authorization(cleanup: &Cleanup) -> Result<Option<Authorization<'_>>> {
    // SAFETY: geteuid takes no arguments and has no pointer preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(None);
    }
    let mut auth = ptr::null();
    // SAFETY: empty rights and environment with a valid out pointer.
    let status = unsafe {
        AuthorizationCreate(
            ptr::null(),
            ptr::null(),
            AuthorizationFlags::Defaults,
            &raw mut auth,
        )
    };
    if status != 0 || auth.is_null() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(Some(Authorization(auth, cleanup)))
}

struct Unlock<'a>(&'a SCPreferences, &'a Cleanup);

impl Drop for Unlock<'_> {
    fn drop(&mut self) {
        if !self.0.unlock() {
            self.1.unlock.set(Some(SCError()));
        }
    }
}

fn locked<T>(cleanup: &Cleanup, run: impl FnOnce(&SCPreferences) -> Result<T>) -> Result<T> {
    let auth = authorization(cleanup)?;
    let name = cf("weneed-core");
    let prefs = match &auth {
        None => SCPreferences::new(None, &name, None),
        // SAFETY: auth outlives prefs, including on lock or read failure.
        Some(a) => unsafe { SCPreferences::with_authorization(None, &name, None, a.0) },
    }
    .ok_or_else(failure)?;
    lock_with_retry(
        || {
            if prefs.lock(false) {
                return Ok(());
            }
            let code = SCError();
            if u32::try_from(code) == Ok(kSCStatusPrefsBusy) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Err(io::Error::other(format!(
                "SCPreferencesLock failed: {code}"
            )))
        },
        std::thread::sleep,
    )?;
    let _lock = Unlock(&prefs, cleanup);
    run(&prefs)
}

fn enabled_services(prefs: &SCPreferences) -> Result<Vec<String>> {
    let Some(set) = SCNetworkSet::current(prefs) else {
        return if u32::try_from(SCError()) == Ok(kSCStatusNoKey) {
            Ok(Vec::new())
        } else {
            Err(failure())
        };
    };
    let id = string(set.set_id().ok_or_else(invalid)?.as_ref())?;
    if !valid_id(&id) {
        return Err(invalid());
    }
    let location = child(root(prefs, "Sets")?.as_ref(), &id)?.ok_or_else(invalid)?;
    let members = child(&location, "Network")?
        .map_or(Ok(None), |network| child(&network, "Service"))?
        .unwrap_or_else(Properties::empty);
    let services = set.services().ok_or_else(failure)?;
    // CopyServices may silently omit a broken link. Never accept a partial set.
    if services.len() != members.len() {
        return Err(invalid());
    }
    if services.is_empty() {
        return Ok(Vec::new());
    }
    let all = root(prefs, "NetworkServices")?;
    // SAFETY: SCNetworkSetCopyServices returns an array of SCNetworkService objects.
    let services = unsafe { services.cast_unchecked::<SCNetworkService>() };
    let inactive = cf("__INACTIVE__");
    selected_services(
        members.len(),
        services.iter().map(|service| {
            let id = service.service_id().ok_or_else(invalid)?;
            if !members.contains_key(&id) {
                return Err(invalid());
            }
            let id = string(&id)?;
            let entry = child(&all, &id)?.ok_or_else(invalid)?;
            if entry.contains_key(&inactive) || !service.enabled() {
                return Ok((id, false));
            }
            let Some(proxy) = child(&entry, "Proxies")? else {
                return Ok((id, false));
            };
            let enabled = !proxy.contains_key(&inactive)
                && service
                    .protocol(&cf("Proxies"))
                    .ok_or_else(failure)?
                    .enabled();
            Ok((id, enabled))
        }),
    )
}

fn protocol(prefs: &SCPreferences, id: &str) -> Result<CFRetained<SCNetworkProtocol>> {
    let service = SCNetworkService::copy(prefs, &cf(id)).ok_or_else(failure)?;
    if string(service.service_id().ok_or_else(invalid)?.as_ref())? != id {
        return Err(invalid());
    }
    service.protocol(&cf("Proxies")).ok_or_else(failure)
}

struct ServiceStore<'a> {
    prefs: &'a SCPreferences,
    previous: Option<(&'a Changes, &'a AtomicBool)>,
    confirmed: RefCell<BTreeSet<Key>>,
    settled: RefCell<BTreeSet<Key>>,
}

impl Store for ServiceStore<'_> {
    type Image = Dict;
    type Group = super::Value;

    fn group(image: &Dict, name: &str) -> Result<Self::Group> {
        snapshot(image, name)
    }

    fn merge(image: &Dict, edits: &[(&str, Self::Group)]) -> Result<Dict> {
        let copy = config(image)?;
        for (group, value) in edits {
            replace(&copy, group, value);
        }
        copy_dictionary(&copy)
    }

    fn rollback_target(&self, id: &str, group: &'static str, before: Self::Group) -> Self::Group {
        super::rollback_target(self.previous, id, group, before)
    }

    fn retiring(&self) -> bool {
        self.previous
            .is_some_and(|(_, flag)| flag.load(Ordering::Acquire))
    }

    fn confirmed(&self, id: &str, group: &'static str) {
        self.confirmed.borrow_mut().insert((id.to_owned(), group));
    }

    fn released(&self, id: &str, group: &'static str) {
        self.settled.borrow_mut().insert((id.to_owned(), group));
    }

    fn current(&self, id: &str) -> Result<Dict> {
        let all = root(self.prefs, "NetworkServices")?;
        proxies(&all, id)?.ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn stage(&self, id: &str, image: &Dict) -> Result<()> {
        let protocol = protocol(self.prefs, id)?;
        // SAFETY: the dictionary is a copy of the same service's Proxies
        // property list with only typed string, integer and array edits.
        unsafe { protocol.set_configuration(Some(image.as_opaque())) }
            .then_some(())
            .ok_or_else(failure)
    }

    fn commit(&self) -> Result<()> {
        self.prefs
            .commit_changes()
            .then_some(())
            .ok_or_else(|| io::Error::other(format!("commit: {}", failure())))
    }

    fn synchronize(&self) {
        self.prefs.synchronize();
    }

    fn apply(&self) -> Result<()> {
        self.prefs
            .apply_changes()
            .then_some(())
            .ok_or_else(|| io::Error::other(format!("apply: {}", failure())))
    }
}

fn write(
    store: &ServiceStore<'_>,
    all: &Properties,
    changes: &Changes,
    failures: Failures<'_>,
) -> Result<()> {
    let intent = if failures.is_some() {
        Intent::Release
    } else {
        Intent::Install
    };
    let updates = stage_services(changes, failures, |id, groups| {
        let raw = proxies(all, id)?.ok_or(io::ErrorKind::NotFound)?;
        let before = copy_dictionary(&raw)?;
        let copy = config(&before)?;
        for field in groups {
            replace(&copy, field.group, field.value);
        }
        let update = Update {
            id: id.to_owned(),
            before,
            requested: copy_dictionary(&copy)?,
            groups: groups.iter().map(|field| field.group).collect(),
        };
        store.stage(id, &update.requested)?;
        Ok(update)
    })?;
    publish(store, updates, intent)
}

fn transaction(
    previous: &Changes,
    owner: Option<(&Changes, &AtomicBool)>,
    recovery: &mut Undo,
    resolve: impl FnOnce(&SCPreferences) -> Result<Option<Values>>,
) -> Result<(Changes, Changes)> {
    let cleanup = Cleanup::default();
    let result = locked(&cleanup, |prefs| {
        let target = resolve(prefs)?;
        if target.as_ref().is_none_or(Values::is_empty) && previous.is_empty() {
            return Ok(Default::default());
        }
        let all = root(prefs, "NetworkServices")?;
        let store = ServiceStore {
            prefs,
            previous: owner,
            confirmed: RefCell::default(),
            settled: RefCell::default(),
        };
        let installing = target.is_some();
        let observe = |(id, group): &Key| snapshot(store.current(id)?.as_ref(), group);
        let outcome = update_services(
            previous,
            target,
            |key @ (id, group)| {
                let observed = proxies(&all, id)?
                    .map(|dict| snapshot(&dict, group))
                    .transpose()?;
                if !installing
                    && previous
                        .edits
                        .get(key)
                        .is_some_and(|edit| observed.as_ref() != Some(&edit.written))
                {
                    // A removed or externally changed group permanently leaves
                    // our receipt even if a later read happens to match again.
                    store.released(id, group);
                }
                Ok(observed)
            },
            |changes, failures| {
                let result = write(&store, &all, changes, failures);
                if installing && result.is_err() && !store.confirmed.borrow().is_empty() {
                    store.synchronize();
                    *recovery = Undo::failed(previous, changes, store.confirmed.take(), observe);
                }
                result
            },
        );
        if !installing && !recovery.is_empty() {
            if outcome.is_ok() {
                *recovery = Undo::default();
            } else {
                let settled = store.settled.take();
                recovery.retire(|key| settled.contains(key));
                store.synchronize();
                recovery.retain_matching(observe);
            }
        }
        outcome
    });
    let mut warnings = Vec::new();
    if let Some(code) = cleanup.unlock.get() {
        warnings.push(format!("SCPreferencesUnlock failed: {code}"));
    }
    if let Some(code) = cleanup.free.get() {
        warnings.push(format!("AuthorizationFree failed: {code}"));
    }
    match result {
        Ok((mut current, undo)) => {
            current.warnings = warnings;
            Ok((current, undo))
        }
        Err(error) if warnings.is_empty() => Err(error),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("{error}; {}", warnings.join("; ")),
        )),
    }
}

/// Apply under one lock. Keep confirmed rollback obligations even when the
/// operation fails before returning a shutdown receipt.
///
/// # Errors
/// Fails on authorization, lock, discovery, read, staging or publication errors.
pub fn apply(
    endpoint: SocketAddr,
    socks: bool,
    bypass: Vec<String>,
    previous: Option<(&Changes, &AtomicBool)>,
    undo: &mut Undo,
) -> Result<Changes> {
    let empty = Changes::default();
    let prior = previous.map_or(&empty, |(changes, _)| changes);
    let (changes, immediate) = transaction(prior, previous, undo, |prefs| {
        Ok(Some(targets(
            enabled_services(prefs)?,
            endpoint,
            socks,
            bypass,
        )))
    })?;
    *undo = Undo::installed(prior, immediate);
    Ok(changes)
}

/// Undo provisional groups under the same lock and respect retirement
/// through the final publication check.
///
/// # Errors
/// Returns any native failure and keeps only unsettled, confirmed groups.
pub fn rollback(undo: &mut Undo, stopped: Option<&AtomicBool>) -> Result<()> {
    if undo.is_empty() {
        return Ok(());
    }
    let retired = AtomicBool::new(true);
    let current = undo.clone();
    let owner = (!current.inherited.is_empty())
        .then_some((&current.inherited, stopped.unwrap_or(&retired)));
    let (released, _) = transaction(&current.writes, owner, undo, |_| Ok(None))?;
    release_status(&released)
}

/// Restore only groups that still match the exact committed value.
/// Keep only unresolved groups in the caller's receipt for a later retry.
///
/// # Errors
/// Reports failures after visiting all readable groups.
pub fn restore(changes: &mut Changes) -> Result<()> {
    let mut pending = Undo::terminal(std::mem::take(changes));
    let result = rollback(&mut pending, None);
    *changes = pending.writes;
    result
}

fn release_status(current: &Changes) -> Result<()> {
    if current.warnings.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(current.warnings.join("; ")))
    }
}
