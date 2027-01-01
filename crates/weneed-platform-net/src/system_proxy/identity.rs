// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Identity is borrowed only while comparing the two live backend owners.
//! Resolving it must not read, write, or connect to any system service.

use std::ptr::NonNull;

#[derive(Clone, Copy)]
enum Key<'a> {
    Object(NonNull<()>),
    Registry(&'a str),
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    DesktopSession,
}

/// Logical destination of a proxy backend. A wrapper delegates to its
/// underlying store. Injected stores are distinct by default.
#[derive(Clone, Copy)]
pub struct ProxyStore<'a>(Key<'a>);

impl<'a> ProxyStore<'a> {
    /// Scope an opaque identity to the lifetime of its live backing object.
    /// The token is compared by address only and is never dereferenced.
    #[must_use]
    pub fn instance<T: ?Sized>(store: &'a T) -> Self {
        Self(Key::Object(NonNull::from(store).cast()))
    }

    pub(super) fn registry(path: &'a str) -> Self {
        Self(Key::Registry(path.trim_end_matches('\\')))
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub(super) const fn desktop_session() -> Self {
        Self(Key::DesktopSession)
    }
}

impl PartialEq for ProxyStore<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (Key::Object(left), Key::Object(right)) => left == right,
            (Key::Registry(left), Key::Registry(right)) => left.eq_ignore_ascii_case(right),
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            (Key::DesktopSession, Key::DesktopSession) => true,
            _ => false,
        }
    }
}

impl Eq for ProxyStore<'_> {}

#[cfg(test)]
mod tests {
    use super::super::{SystemProxyBackend, WindowsRegistryProxyBackend};

    #[test]
    fn registry_identity_compares_paths_without_accessing_the_registry() {
        let registry =
            |path: &str| WindowsRegistryProxyBackend::for_key(path).expect("synthetic key");
        let first = registry(r"HKCU\Software\ProxyFixture\One");
        let same = registry(r"HKCU\SOFTWARE\proxyfixture\one");
        let other = registry(r"HKCU\Software\ProxyFixture\Two");
        assert!(first.store_identity() == same.store_identity());
        assert!(first.store_identity() != other.store_identity());
    }
}
