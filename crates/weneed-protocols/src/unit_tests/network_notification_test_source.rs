// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic facts enter through the same registered worker used by Windows.
use crate::{
    NetworkAuthority, NetworkChangeNotifier, NetworkChangeSource, NetworkCompleteness,
    NetworkFactReducer, NetworkFactScope, NetworkMonitor, NetworkObservation, NetworkScopeSnapshot,
    NetworkSource, NetworkSourceError, NetworkSourceSnapshot,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Updates {
    facts: Mutex<NetworkSourceSnapshot>,
    notifier: Mutex<Option<NetworkChangeNotifier>>,
    reducer: Mutex<NetworkFactReducer>,
}

/// Express symbolic loopback fixtures in the exact collector fact schema.
/// Normalization, rather than the fixture, chooses paths/default/resolver hash.
#[must_use]
pub fn observation(facts: &NetworkSourceSnapshot) -> NetworkObservation {
    let mut interfaces = BTreeMap::new();
    let mut addresses = BTreeMap::new();
    for path in &facts.paths {
        let luid = format!("{:016x}", path.id.0);
        interfaces.insert(
            format!("luid:{luid}"),
            BTreeMap::from([
                (
                    "oper_status".into(),
                    if path.available { "1" } else { "2" }.into(),
                ),
                ("ipv4_metric".into(), "0".into()),
            ]),
        );
        let selected = path
            .local_address
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        for address in
            std::iter::once(selected).chain(path.additional_local_addresses().iter().copied())
        {
            addresses.insert(
                format!("address:{luid}:{address}"),
                BTreeMap::from([
                    ("luid".into(), luid.clone()),
                    ("family".into(), "2".into()),
                    ("dad_state".into(), "4".into()),
                    ("address".into(), address.to_string()),
                ]),
            );
        }
    }
    let routes = facts.default_ipv4.map_or_else(BTreeMap::new, |path| {
        BTreeMap::from([(
            "default-v4".into(),
            BTreeMap::from([
                ("luid".into(), format!("{:016x}", path.0)),
                ("destination".into(), "0.0.0.0".into()),
                ("destination_prefix_length".into(), "0".into()),
                ("metric".into(), "10".into()),
            ]),
        )])
    });
    let dns_address = format!("192.0.2.{}", facts.resolver_view);
    let resolvers = facts
        .paths
        .iter()
        .map(|path| {
            let luid = format!("{:016x}", path.id.0);
            (
                format!("luid:{luid}:{dns_address}:s0"),
                BTreeMap::from([
                    ("if_index".into(), path.id.0.to_string()),
                    ("luid".into(), luid),
                    ("family".into(), "2".into()),
                    ("address".into(), dns_address.clone()),
                    ("scope_id".into(), "0".into()),
                ]),
            )
        })
        .collect();
    let scopes = [
        (NetworkFactScope::Interface, interfaces),
        (NetworkFactScope::Address, addresses),
        (NetworkFactScope::Route, routes),
        (NetworkFactScope::Resolver, resolvers),
    ]
    .into_iter()
    .map(|(scope, facts)| NetworkScopeSnapshot {
        scope,
        completeness: NetworkCompleteness::Complete,
        facts,
        query_scope: "injected loopback enumeration".into(),
    })
    .collect();
    NetworkObservation {
        epoch: facts.source_epoch,
        sequence: facts.accepted_sequence,
        scopes,
    }
}

impl Updates {
    /// Starts a production [`NetworkMonitor`] backed by this deterministic test source.
    ///
    /// # Panics
    ///
    /// Panics if [`NetworkMonitor::start`] fails.
    #[must_use]
    pub fn start(
        initial: NetworkSourceSnapshot,
    ) -> (NetworkMonitor, Arc<Self>, NetworkAuthority) {
        let source = Arc::new(Self {
            facts: Mutex::new(initial),
            notifier: Mutex::new(None),
            reducer: Mutex::new(NetworkFactReducer::default()),
        });
        let monitor = NetworkMonitor::start(source.clone()).unwrap();
        let authority = monitor.authority();
        (monitor, source, authority)
    }

    /// Publishes an updated snapshot and waits until the monitor authority observes it.
    ///
    /// # Panics
    ///
    /// Panics if the notifier has not been registered or the authority does not observe the
    /// snapshot before the 3-second test timeout.
    pub fn publish(&self, snapshot: NetworkSourceSnapshot, authority: &NetworkAuthority) {
        let expected = snapshot.accepted_sequence;
        *self.facts.lock().unwrap() = snapshot;
        self.notifier.lock().unwrap().as_ref().unwrap().notify();
        let bound = Instant::now() + Duration::from_secs(3);
        while authority.snapshot().accepted_sequence < expected {
            assert!(
                Instant::now() < bound,
                "production worker did not publish facts: {:?}",
                authority.snapshot()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl NetworkSource for Updates {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        self.reconcile(false)
    }
}

impl NetworkChangeSource for Updates {
    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
        *self.notifier.lock().unwrap() = Some(notifier);
        Ok(())
    }
    fn reconcile(
        &self,
        require_complete: bool,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        let observation = observation(&self.facts.lock().unwrap());
        self.reducer
            .lock()
            .unwrap()
            .apply(observation, require_complete)
    }
}
