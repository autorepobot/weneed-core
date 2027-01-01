// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Scope the kernel's returned device name to the namespace actually entered.
use super::TunDuplicateDeviceTracker;
use std::collections::BTreeMap;
use std::io;

type NamespaceId = (u64, u64);

pub(crate) struct LinuxTunDeviceTracker {
    compare_namespaces: bool,
    domains: BTreeMap<Option<NamespaceId>, TunDuplicateDeviceTracker>,
}

impl LinuxTunDeviceTracker {
    pub(crate) fn new<'a>(mut labels: impl Iterator<Item = Option<&'a str>>) -> Self {
        // A single reference covers one group even without a mounted /proc.
        // Distinct spellings are never evidence of isolation.
        let compare_namespaces = labels
            .next()
            .is_some_and(|first| labels.any(|label| label != first));
        Self {
            compare_namespaces,
            domains: BTreeMap::new(),
        }
    }

    pub(crate) fn register(
        &mut self,
        name: &str,
        descriptor: Option<(u64, u64)>,
        namespace: impl FnOnce() -> io::Result<NamespaceId>,
    ) -> io::Result<()> {
        let id = self.compare_namespaces.then(namespace).transpose()?;
        self.domains
            .entry(id)
            .or_default()
            .register("Linux", None, name, descriptor)
    }
}
