// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission for streaming H1 through logical XMUX entries.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use super::reuse::Window;

use weneed_config_adapter::{NativeXmuxCapacity, NativeXmuxPlan};

use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
use weneed_xhttp::xhttp_client_request::sample_native_xmux;

pub(super) struct Entries {
    items: Mutex<Vec<Arc<Mutex<Entry>>>>,
    limit: usize,
    max_connections: u32,
    scale_up: u32,
    lifetime: NativeXmuxPlan,
}

impl Entries {
    pub(super) fn prepare(xmux: NativeXmuxPlan) -> Result<Self, VlessRawPrepareError> {
        let NativeXmuxCapacity::H1 {
            max_entries,
            max_connections_per_entry,
        } = xmux.capacity
        else {
            return Err(VlessRawPrepareError::Configuration(
                "H1 XMUX entries required",
            ));
        };
        let sample = |range| {
            sample_native_xmux(range)
                .map_err(|_| VlessRawPrepareError::Configuration("cannot sample H1 XMUX capacity"))
        };
        Ok(Self {
            items: Mutex::new(Vec::new()),
            limit: sample(max_entries)? as usize,
            max_connections: max_connections_per_entry,
            scale_up: sample(xmux.scale_up_streams)?,
            lifetime: xmux,
        })
    }

    pub(super) fn reserve(&self, connections: u32) -> Result<H1StreamLease, VlessRawFailure> {
        let mut entries = locked(&self.items);
        let now = Instant::now();
        entries.retain(|entry| {
            let state = locked(entry);
            state.connections != 0 || (state.window.used() && state.window.accepts(now, connections))
        });
        let reusable = entries
            .iter()
            .filter_map(|entry| {
                let state = locked(entry);
                if state.window.accepts(now, connections)
                    && state.has_room(connections, self.max_connections)
                {
                    Some((entry, state.flows))
                } else {
                    None
                }
            })
            .min_by_key(|(_, flows)| *flows);
        let can_create = self.limit == 0 || entries.len() < self.limit;
        let prefer_new =
            reusable.is_none_or(|(_, flows)| self.scale_up != 0 && flows >= self.scale_up);
        let entry = if can_create && prefer_new {
            let entry = Arc::new(Mutex::new(Entry::new(self.lifetime, now)?));
            entries.push(Arc::clone(&entry));
            entry
        } else if let Some((entry, _)) = reusable {
            Arc::clone(entry)
        } else {
            // Renew a spent allowance in place. The old streams keep
            // exactly the same physical charges until their leases drop.
            let entry = entries.iter().filter_map(|entry| {
                let state = locked(entry);
                (state.has_room(connections, self.max_connections)
                    && state.window.can_rotate(now, connections)).then_some((entry, state.flows))
            }).min_by_key(|(_, flows)| *flows).map(|(entry, _)| entry).ok_or_else(full)?;
            locked(entry).window = Window::new(self.lifetime, now, true)?;
            Arc::clone(entry)
        };
        let mut state = locked(&entry);
        if !state.window.accepts(now, connections)
            || !state.has_room(connections, self.max_connections)
        {
            return Err(full());
        }
        state.connections += connections;
        state.flows += 1;
        state.window.reserve(connections);
        drop(state);
        Ok(H1StreamLease {
            entry,
            connections,
            unsubmitted: connections,
        })
    }
}

struct Entry {
    window: Window,
    connections: u32,
    flows: u32,
}

impl Entry {
    fn new(xmux: NativeXmuxPlan, now: Instant) -> Result<Self, VlessRawFailure> {
        Ok(Self {
            window: Window::new(xmux, now, true)?,
            connections: 0,
            flows: 0,
        })
    }

    fn has_room(&self, needed: u32, max: u32) -> bool {
        needed != 0 && self.connections.checked_add(needed)
            .is_some_and(|sum| max == 0 || sum <= max)
    }
}

pub struct H1StreamLease {
    entry: Arc<Mutex<Entry>>,
    connections: u32,
    unsubmitted: u32,
}

impl H1StreamLease {
    pub(crate) fn observe_parent(&self, facts: &crate::vless_raw_state::RawSessionFacts) {
        facts.observe_parent(|| {
            let parent = Arc::downgrade(&self.entry);
            let generation = Arc::clone(locked(&self.entry).window.identity());
            let requests = self.connections;
            move || {
                parent.upgrade().is_some_and(|entry| {
                    let state = locked(&entry);
                    Arc::ptr_eq(&generation, state.window.identity())
                        && state.window.accepts(Instant::now(), requests)
                })
            }
        });
    }

    pub(super) fn submit(&mut self) {
        debug_assert!(self.unsubmitted != 0);
        self.unsubmitted -= 1;
        if self.unsubmitted == 0 {
            locked(&self.entry).window.settle(true, 0);
        }
    }
}

impl Drop for H1StreamLease {
    fn drop(&mut self) {
        let mut entry = locked(&self.entry);
        entry.connections -= self.connections;
        entry.flows -= 1;
        if self.unsubmitted != 0 {
            entry.window.settle(self.unsubmitted < self.connections, self.unsubmitted);
        }
    }
}

fn locked<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

fn full() -> VlessRawFailure {
    VlessRawFailure::new(
        VlessRawPhase::Connect,
        VlessRawFailureKind::Io(io::ErrorKind::WouldBlock),
    )
}

#[cfg(test)]
#[path = "unit_tests/xhttp_h1_rotation.rs"]
mod rotation_tests;
