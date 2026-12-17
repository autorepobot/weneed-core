// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-plan outbound selection for prepared TCP detours.

use std::fmt;
use std::sync::{Arc, OnceLock};

use crate::Destination;

/// The part of a generation's routing state needed by DNS and download clients.
pub trait DetourSelector: Send + Sync {
    fn select_leaf(&self, group: usize, destination: &Destination) -> Option<usize>;
    fn selection_epoch(&self) -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetourGroupError {
    Missing,
    AlreadyBound,
}

impl fmt::Display for DetourGroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "outbound detour requires an instance group selector",
            Self::AlreadyBound => "outbound detour already belongs to another selector",
        })
    }
}

impl std::error::Error for DetourGroupError {}

/// A preparation may encounter a group anywhere in the detour chain.
/// Allocate one shared binding only on the first such dependency.
#[derive(Default, Clone)]
pub struct DetourGroups {
    required: Option<Arc<DetourSelection>>,
}

impl DetourGroups {
    #[must_use]
    pub fn require(&mut self) -> Arc<DetourSelection> {
        Arc::clone(self.required.get_or_insert_with(Arc::default))
    }

    /// Finish preparing the detour chain with its owning selector.
    ///
    /// # Errors
    /// A required selector cannot be omitted or changed after installation.
    pub fn bind(&self, selector: Option<Arc<dyn DetourSelector>>) -> Result<(), DetourGroupError> {
        let Some(binding) = &self.required else {
            return Ok(());
        };
        let selector = selector.ok_or(DetourGroupError::Missing)?;
        match binding.source.set(selector) {
            Ok(()) => Ok(()),
            Err(other) if binding.source.get().is_some_and(|s| Arc::ptr_eq(s, &other)) => Ok(()),
            Err(_) => Err(DetourGroupError::AlreadyBound),
        }
    }

    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.required
            .as_ref()
            .is_none_or(|binding| binding.source.get().is_some())
    }

    /// Pool keys also track selector changes in nested detours.
    #[must_use]
    pub fn selection_epoch(&self) -> u64 {
        self.required.as_deref().map_or(0, DetourSelection::selection_epoch)
    }
}

/// A required dependency held by a prepared dynamic group.
#[derive(Default)]
pub struct DetourSelection {
    source: OnceLock<Arc<dyn DetourSelector>>,
}

impl DetourSelection {
    #[must_use]
    pub fn selection_epoch(&self) -> u64 {
        self.source.get().map_or(0, |selector| selector.selection_epoch())
    }

    #[must_use]
    pub fn select_leaf(&self, group: usize, destination: &Destination) -> Option<usize> {
        self.source.get()?.select_leaf(group, destination)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    struct Selector(u64);

    impl DetourSelector for Selector {
        fn selection_epoch(&self) -> u64 {
            self.0
        }

        fn select_leaf(&self, _: usize, _: &Destination) -> Option<usize> {
            Some(7)
        }
    }

    #[test]
    fn no_groups_require_no_binding_or_ownership() {
        let groups = DetourGroups::default();
        let selector = Arc::new(Selector(1));
        assert!(groups.is_ready());
        assert!(groups.bind(None).is_ok());
        assert!(groups.bind(Some(selector.clone())).is_ok());
        assert_eq!(Arc::strong_count(&selector), 1);
        assert_eq!(groups.selection_epoch(), 0);
    }

    #[test]
    fn concurrent_owners_cannot_replace_the_winning_selector() {
        let mut groups = DetourGroups::default();
        let first = groups.require();
        assert!(Arc::ptr_eq(&first, &groups.require()));
        assert!(!groups.is_ready());
        assert_eq!(groups.bind(None), Err(DetourGroupError::Missing));
        let barrier = Barrier::new(2);
        let results = thread::scope(|scope| {
            [1, 2]
                .map(|epoch| {
                    let barrier = &barrier;
                    let view = groups.clone();
                    scope.spawn(move || {
                        let selector = Arc::new(Selector(epoch));
                        barrier.wait();
                        let result = view.bind(Some(selector.clone()));
                        (selector, result)
                    })
                })
                .map(|handle| handle.join().expect("selector installer"))
        });
        assert!(groups.is_ready());
        assert_eq!(
            results.iter().filter(|(_, result)| result.is_ok()).count(),
            1
        );
        for (selector, result) in results {
            if result.is_ok() {
                assert_eq!(groups.selection_epoch(), selector.0);
            } else {
                assert_eq!(result, Err(DetourGroupError::AlreadyBound));
            }
            assert_eq!(groups.bind(Some(selector)), result);
        }
    }
}
