// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Different namespace names can point to the same network namespace.

use std::collections::BTreeMap;
use weneed_config_adapter::{NativeTunPlan, TunHostPlatform};

#[cfg(test)]
mod tests;

fn validate_resolved_domains<'a, K: Ord>(
    devices: impl IntoIterator<Item = &'a NativeTunPlan>,
    mut identity: impl FnMut(Option<&str>) -> Result<K, &'static str>,
) -> Result<(), &'static str> {
    let mut by_name = BTreeMap::new();
    for device in devices {
        by_name
            .entry(device.netns())
            .or_insert_with(Vec::new)
            .push(device);
    }
    if by_name.len() <= 1 {
        return TunHostPlatform::Linux.validate_tun_domain(by_name.into_values().flatten());
    }

    // Resolve each spelling once. Never assume a failed lookup is a new domain.
    let mut domains = BTreeMap::new();
    for (name, group) in by_name {
        domains
            .entry(identity(name)?)
            .or_insert_with(Vec::new)
            .extend(group);
    }
    for group in domains.into_values() {
        TunHostPlatform::Linux.validate_tun_domain(group)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::sync::PoisonError;

    use super::{NativeTunPlan, validate_resolved_domains};
    use crate::netns_runtime::{
        LinuxLiveRegistry, LinuxNetnsHandle, LinuxNetnsHandleKind, LinuxNetnsMap,
        LinuxNetnsMapError, UnsharePlatformOps, current_linux_netns_id,
    };

    #[derive(Eq, Ord, PartialEq, PartialOrd)]
    enum Identity {
        Bound((u64, u64)),
        Pending(Box<str>),
    }

    fn opened_namespace(fd: &OwnedFd) -> std::io::Result<(u64, u64)> {
        let meta = File::from(fd.try_clone()?).metadata()?;
        Ok((meta.dev(), meta.ino()))
    }

    fn bound_namespace(fd: &OwnedFd) -> Result<Identity, &'static str> {
        opened_namespace(fd)
            .map(Identity::Bound)
            .map_err(|_| "cannot identify an opened Linux TUN network namespace")
    }

    impl LinuxNetnsHandle {
        /// Identify the current or materialized namespace after opening a TUN.
        /// This lookup never adopts a previous holder or creates a new one.
        ///
        /// # Errors
        /// Fails if the current namespace or pinned descriptor cannot be identified.
        #[doc(hidden)]
        pub fn opened_tun_namespace(handle: Option<&Self>) -> std::io::Result<(u64, u64)> {
            use std::io::Error;
            let Some(handle) = handle else {
                return current_linux_netns_id().ok_or_else(|| {
                    Error::other("cannot identify the current Linux TUN network namespace")
                });
            };
            match &handle.kind {
                LinuxNetnsHandleKind::Existing(fd) => opened_namespace(fd),
                LinuxNetnsHandleKind::Unshare { slot, .. } => {
                    let live = slot
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                        .ok_or_else(|| Error::other("missing Linux TUN namespace slot"))?;
                    let guard = live.lock().unwrap_or_else(PoisonError::into_inner);
                    let owner = guard
                        .as_ref()
                        .ok_or_else(|| Error::other("missing Linux TUN namespace owner"))?;
                    opened_namespace(&owner.netns)
                }
            }
        }
    }

    fn retained_namespace(
        registry: &LinuxLiveRegistry,
        tag: &str,
    ) -> Result<Option<Identity>, &'static str> {
        let Some(slot) = registry.get_slot(tag) else {
            return Ok(None);
        };
        let guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(owner) = guard.as_ref()
            && let Some(holder) = &owner.holder
            && owner
                .ops
                .is_holder_alive(&owner.netns, holder, owner.holder_pid)
        {
            return bound_namespace(&owner.netns).map(Some);
        }
        Ok(None)
    }

    impl LinuxNetnsMap {
        // Read the pinned descriptors without switching namespaces or
        // materializing a new holder during candidate preparation.
        fn tun_identity(&self, spec: Option<&str>) -> Result<Identity, &'static str> {
            let Some(spec) = spec else {
                let (dev, ino) = current_linux_netns_id()
                    .ok_or("cannot identify the current Linux TUN network namespace")?;
                return Ok(Identity::Bound((dev, ino)));
            };
            let handle = self.resolve(spec).map_err(|error| error.0)?;
            match &handle.kind {
                LinuxNetnsHandleKind::Existing(fd) => bound_namespace(fd),
                LinuxNetnsHandleKind::Unshare {
                    tag,
                    registry,
                    handoff_prev,
                    ..
                } => {
                    if let Some(found) = retained_namespace(registry, tag)? {
                        return Ok(found);
                    }
                    let previous = handoff_prev
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    if let Some(previous) = previous
                        && let Some(found) = retained_namespace(&previous, tag)?
                    {
                        return Ok(found);
                    }
                    Ok(Identity::Pending(tag.clone()))
                }
            }
        }

        /// Recheck TUN ownership using the namespaces this generation would enter.
        /// Call before dry-run preparation and after materializing new namespaces.
        ///
        /// # Errors
        /// Returns an error if isolation cannot be established or an alias
        /// combines incompatible devices in the same routing environment.
        pub fn validate_tun_domains<'a>(
            &self,
            tuns: impl IntoIterator<Item = &'a NativeTunPlan>,
        ) -> Result<(), LinuxNetnsMapError> {
            validate_resolved_domains(tuns, |name| self.tun_identity(name))
                .map_err(LinuxNetnsMapError)
        }
    }
}
