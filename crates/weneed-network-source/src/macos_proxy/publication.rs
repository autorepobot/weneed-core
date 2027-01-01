// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify each staged service under the preferences lock. A failed takeover
//! can compensate its own writes. A release must never republish a retired proxy.

use std::io::{self, Result};

pub(super) trait Store {
    type Image;
    type Group: PartialEq;

    fn group(image: &Self::Image, name: &str) -> Result<Self::Group>;
    fn merge(image: &Self::Image, edits: &[(&str, Self::Group)]) -> Result<Self::Image>;

    fn rollback_target(&self, _id: &str, _group: &'static str, before: Self::Group) -> Self::Group {
        before
    }

    fn retiring(&self) -> bool {
        false
    }
    fn confirmed(&self, _id: &str, _group: &'static str) {}
    fn released(&self, _id: &str, _group: &'static str) {}

    fn current(&self, id: &str) -> Result<Self::Image>;
    fn stage(&self, id: &str, image: &Self::Image) -> Result<()>;
    fn commit(&self) -> Result<()>;
    fn synchronize(&self);
    fn apply(&self) -> Result<()>;
}

pub(super) struct Update<T> {
    pub(super) id: String,
    pub(super) before: T,
    pub(super) requested: T,
    pub(super) groups: Vec<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Intent {
    Install,
    Release,
}

fn verify<S: Store>(
    store: &S,
    updates: &[Update<S::Image>],
    confirmation: Option<Intent>,
) -> Result<()> {
    for update in updates {
        let current = store.current(&update.id)?;
        for &name in &update.groups {
            if S::group(&current, name)? != S::group(&update.requested, name)? {
                return Err(io::Error::other("macOS proxy verification mismatch"));
            }
            match confirmation {
                Some(Intent::Install) => store.confirmed(&update.id, name),
                Some(Intent::Release) => store.released(&update.id, name),
                None => {}
            }
        }
    }
    Ok(())
}

fn persist<S: Store>(store: &S, updates: &[Update<S::Image>], intent: Intent) -> Result<()> {
    store.commit()?;
    // Only synchronized values can establish ownership for a failed install.
    store.synchronize();
    verify(store, updates, Some(intent))
}

// A supervisor can stop during a staged read or even during the commit.
// Rebuild the matching inverse groups from the fresh image before making
// them live. Retirement is monotonic, so at most one extra commit is needed.
fn retarget<S: Store>(store: &S, updates: &mut [Update<S::Image>]) -> Result<bool> {
    let mut changed = false;
    for update in updates {
        let current = store.current(&update.id)?;
        let mut edits = Vec::new();
        for &group in &update.groups {
            let expected = S::group(&update.requested, group)?;
            let observed = S::group(&current, group)?;
            if observed != expected {
                return Err(io::Error::other("macOS proxy changed before retirement"));
            }
            let target = store.rollback_target(&update.id, group, observed);
            if target != expected {
                edits.push((group, target));
            }
        }
        if !edits.is_empty() {
            let image = S::merge(&current, &edits)?;
            for (group, target) in &edits {
                if S::group(&image, group)? != *target {
                    return Err(io::Error::other("macOS retirement merge mismatch"));
                }
            }
            store.stage(&update.id, &image)?;
            update.requested = image;
            changed = true;
        }
    }
    Ok(changed)
}

fn commit<S: Store>(store: &S, updates: &mut [Update<S::Image>], intent: Intent) -> Result<()> {
    let retiring = intent == Intent::Release && store.retiring();
    if retiring && retarget(store, updates)? {
        verify(store, updates, None)?;
    }
    persist(store, updates, intent)?;
    if intent == Intent::Release && !retiring && store.retiring() && retarget(store, updates)? {
        verify(store, updates, None)?;
        persist(store, updates, intent)?;
    }
    store.apply()
}

fn inverse<S: Store>(
    store: &S,
    update: &Update<S::Image>,
    current: &S::Image,
    group: &'static str,
) -> Result<Option<S::Group>> {
    let live = S::group(current, group)?;
    let before = S::group(&update.before, group)?;
    if live != before {
        if live != S::group(&update.requested, group)? {
            return Err(io::Error::other("macOS proxy changed before rollback"));
        }
        // A failed commit can still have persisted a confirmed prefix.
        store.confirmed(&update.id, group);
    }
    let target = store.rollback_target(&update.id, group, before);
    Ok((live != target).then_some(target))
}

fn stage_inverse<S: Store>(
    store: &S,
    update: &mut Update<S::Image>,
    failures: &mut Vec<String>,
) -> Result<bool> {
    let current = store.current(&update.id)?;
    let mut edits = Vec::new();
    for &group in &update.groups {
        match inverse(store, update, &current, group) {
            Ok(Some(before)) => edits.push((group, before)),
            Ok(None) => {}
            Err(error) => failures.push(format!("{group}: {error}")),
        }
    }
    if edits.is_empty() {
        return Ok(false);
    }
    // Copy the current dictionary, including unrelated and externally changed
    // entries. Only successfully reversed groups belong to this second commit.
    let merged = S::merge(&current, &edits)?;
    for (name, expected) in &edits {
        if S::group(&merged, name)? != *expected {
            return Err(io::Error::other("macOS proxy rollback merge mismatch"));
        }
    }
    store.stage(&update.id, &merged)?;
    update.requested = merged;
    update.groups = edits.into_iter().map(|(group, _)| group).collect();
    Ok(true)
}

fn compensate<S: Store>(store: &S, mut updates: Vec<Update<S::Image>>) -> Result<()> {
    // A failed commit may have replaced the file before reporting failure.
    // Discard unsaved staged changes before comparing the actual values.
    store.synchronize();
    let mut failures = Vec::new();
    updates.retain_mut(|update| match stage_inverse(store, update, &mut failures) {
        Ok(staged) => staged,
        Err(error) => {
            failures.push(error.to_string());
            false
        }
    });
    if !updates.is_empty()
        && let Err(error) = verify(store, &updates, None)
            .and_then(|()| commit(store, &mut updates, Intent::Release))
    {
        failures.push(error.to_string());
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(failures.join("; ")))
    }
}

pub(super) fn publish<S: Store>(
    store: &S,
    mut updates: Vec<Update<S::Image>>,
    intent: Intent,
) -> Result<()> {
    if updates.is_empty() {
        return Ok(());
    }
    // No commit was attempted if staging verification fails.
    verify(store, &updates, None)?;
    match commit(store, &mut updates, intent) {
        Err(error) if intent == Intent::Install => match compensate(store, updates) {
            Ok(()) => Err(error),
            Err(rollback) => Err(io::Error::new(
                error.kind(),
                format!("{error}; macOS proxy rollback failed: {rollback}"),
            )),
        },
        outcome => outcome,
    }
}
