// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission for streaming H1 through logical XMUX entries.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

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
        let now = Instant::now();
        let mut entries = locked(&self.items);
        entries.retain(|entry| {
            let state = locked(entry);
            state.connections != 0 || (state.used && state.available(now, 1))
        });
        let reusable = entries
            .iter()
            .filter_map(|entry| {
                let state = locked(entry);
                if state.available(now, connections)
                    && (self.max_connections == 0
                        || state.connections.saturating_add(connections) <= self.max_connections)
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
        } else {
            Arc::clone(reusable.map(|(entry, _)| entry).ok_or_else(full)?)
        };
        let mut state = locked(&entry);
        if !state.available(now, connections)
            || (self.max_connections != 0
                && state.connections.saturating_add(connections) > self.max_connections)
        {
            return Err(full());
        }
        state.connections += connections;
        state.flows += 1;
        if let Some(requests) = &mut state.requests {
            *requests -= connections;
        }
        if let Some(uses) = &mut state.uses {
            *uses -= 1;
        }
        drop(state);
        Ok(H1StreamLease {
            entry,
            connections,
            unsubmitted: connections,
        })
    }
}

struct Entry {
    requests: Option<u32>,
    uses: Option<u32>,
    reusable_until: Option<Instant>,
    connections: u32,
    flows: u32,
    used: bool,
}

impl Entry {
    fn new(xmux: NativeXmuxPlan, now: Instant) -> Result<Self, VlessRawFailure> {
        let sample = |range| {
            sample_native_xmux(range).map_err(|_| {
                VlessRawFailure::new(VlessRawPhase::Connect, VlessRawFailureKind::Internal)
            })
        };
        let requests = sample(xmux.max_requests)?;
        let uses = sample(xmux.max_reuse_times)?;
        let seconds = sample(xmux.max_reusable_secs)?;
        let reusable_until = if seconds == 0 {
            None
        } else {
            Some(
                now.checked_add(Duration::from_secs(u64::from(seconds)))
                    .ok_or_else(|| {
                        VlessRawFailure::new(VlessRawPhase::Connect, VlessRawFailureKind::Internal)
                    })?,
            )
        };
        Ok(Self {
            requests: (requests != 0).then_some(requests),
            uses: (uses != 0).then_some(uses),
            reusable_until,
            connections: 0,
            flows: 0,
            used: false,
        })
    }

    fn available(&self, now: Instant, needed: u32) -> bool {
        self.uses != Some(0)
            && self.requests.is_none_or(|requests| requests >= needed)
            && self.reusable_until.is_none_or(|expiry| now < expiry)
    }
}

pub struct H1StreamLease {
    entry: Arc<Mutex<Entry>>,
    connections: u32,
    unsubmitted: u32,
}

impl H1StreamLease {
    pub(super) fn submit(&mut self) {
        debug_assert!(self.unsubmitted != 0);
        self.unsubmitted -= 1;
        locked(&self.entry).used = true;
    }
}

impl Drop for H1StreamLease {
    fn drop(&mut self) {
        let mut entry = locked(&self.entry);
        entry.connections -= self.connections;
        entry.flows -= 1;
        if let Some(requests) = &mut entry.requests {
            *requests += self.unsubmitted;
        }
        if self.unsubmitted == self.connections
            && let Some(uses) = &mut entry.uses
        {
            *uses += 1;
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
