// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Tracks the local UDP ports owned by a single QUIC peer during interop tests.

use super::Parent;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, Weak};

type Observed = BTreeSet<u16>;

type Peers = BTreeMap<SocketAddr, Weak<Mutex<Observed>>>;
static PEERS: OnceLock<Mutex<Peers>> = OnceLock::new();

pub struct PeerProbe {
    remote: SocketAddr,
    observed: Arc<Mutex<Observed>>,
}

impl PeerProbe {
    /// # Errors
    /// Returns an error if another fixture already owns the same peer.
    pub fn watch(remote: SocketAddr) -> io::Result<Self> {
        let mut peers = PEERS
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if peers.get(&remote).and_then(Weak::upgrade).is_some() {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let observed = Arc::new(Mutex::new(Observed::default()));
        peers.insert(remote, Arc::downgrade(&observed));
        Ok(Self { remote, observed })
    }

    pub fn local_ports(&self) -> Vec<u16> {
        self.observed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .collect()
    }
}

impl Drop for PeerProbe {
    fn drop(&mut self) {
        if let Some(peers) = PEERS.get() {
            peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.remote);
        }
    }
}

pub(super) fn published(parent: &Parent) {
    let Some(peers) = PEERS.get() else { return };
    let observed = peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&parent.remote)
        .and_then(Weak::upgrade);
    if let Some(observed) = observed {
        observed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(parent.local_port);
    }
}
