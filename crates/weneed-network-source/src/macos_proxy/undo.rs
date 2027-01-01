// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A failed install may leave some, but not all, proposed groups on disk.
//! Keep only durable, matching writes and their own predecessor baselines.

use super::{Changes, Key, Value};
use std::collections::BTreeSet;
use std::io;

#[derive(Clone, Default)]
pub struct Undo {
    pub(super) writes: Changes,
    pub(super) inherited: Changes,
}

impl Undo {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty()
    }

    /// Consume the active snapshot once. A repeated release reuses this
    /// journal and cannot reacquire a field already returned to the user.
    #[doc(hidden)]
    #[must_use]
    pub fn terminal(mut writes: Changes) -> Self {
        writes.edits.retain(|_, edit| edit.written != edit.before);
        Self {
            writes,
            inherited: Changes::default(),
        }
    }

    /// A later pending inverse already carries this group's user baseline.
    #[doc(hidden)]
    pub fn cede_to(&mut self, newer: &Self) {
        self.retire(|key| newer.writes.edits.contains_key(key));
    }

    pub(super) fn retire(&mut self, settled: impl Fn(&Key) -> bool) {
        self.writes.edits.retain(|key, _| !settled(key));
        self.inherited
            .edits
            .retain(|key, _| self.writes.edits.contains_key(key));
    }

    pub(super) fn installed(previous: &Changes, writes: Changes) -> Self {
        let mut inherited = Changes::default();
        for (key, edit) in &writes.edits {
            if let Some(prior) = previous.edits.get(key)
                && prior.written == edit.before
            {
                inherited.edits.insert(key.clone(), prior.clone());
            }
        }
        Self { writes, inherited }
    }

    pub(super) fn failed(
        previous: &Changes,
        proposed: &Changes,
        confirmed: BTreeSet<Key>,
        read: impl FnMut(&Key) -> io::Result<Value>,
    ) -> Self {
        let mut matching = Changes::default();
        for key in confirmed {
            if let Some(edit) = proposed.edits.get(&key) {
                matching.edits.insert(key, edit.clone());
            }
        }
        let mut undo = Self::installed(previous, matching);
        undo.retain_matching(read);
        undo
    }

    pub(super) fn retain_matching(&mut self, mut read: impl FnMut(&Key) -> io::Result<Value>) {
        self.writes.edits.retain(|key, edit| match read(key) {
            Ok(observed) => edit.written == observed,
            // A removed service is never recreated. An unreadable confirmed
            // group is only a receipt to recheck, never permission to write.
            Err(error) => error.kind() != io::ErrorKind::NotFound,
        });
        self.inherited
            .edits
            .retain(|key, _| self.writes.edits.contains_key(key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macos_proxy::Edit;

    fn endpoint(port: i32) -> Value {
        Value::Endpoint(Some(1), Some("localhost".into()), Some(port))
    }

    #[test]
    fn terminal_retry_cannot_recapture_a_released_or_superseded_service_group() {
        let mut written = Changes::default();
        for group in ["HTTP", "HTTPS", "SOCKS"] {
            written.edits.insert(
                ("wifi".into(), group),
                Edit {
                    before: endpoint(3128),
                    written: endpoint(18080),
                },
            );
        }
        written.edits.insert(
            ("wifi".into(), "ExceptionsList"),
            Edit {
                before: Value::Bypass(None),
                written: Value::Bypass(Some(vec!["localhost".into()])),
            },
        );
        let mut latest = Changes::default();
        let superseded = ("wifi".to_owned(), "HTTP");
        latest.edits.insert(
            superseded,
            Edit {
                before: endpoint(18080),
                written: endpoint(18081),
            },
        );
        let mut release = Undo::terminal(written);
        release.cede_to(&Undo::terminal(latest));
        release.retire(|(_, group)| *group == "HTTPS");
        release.retain_matching(|(_, group)| match *group {
            "SOCKS" => Err(io::ErrorKind::PermissionDenied.into()),
            "ExceptionsList" => Ok(Value::Bypass(Some(vec!["manual".into()]))),
            _ => Ok(endpoint(18080)),
        });
        // A new manual edit may exactly match an earlier managed value.
        // Only the still-unreadable group is eligible for another check.
        assert_eq!(release.writes.edits.len(), 1);
        release.retain_matching(|(_, group)| {
            assert_eq!(*group, "SOCKS");
            Ok(endpoint(3128))
        });
        assert!(release.is_empty());
    }

    #[test]
    fn native_partial_recovery_excludes_unconfirmed_reverted_and_edited_groups() {
        let mut old = Changes::default();
        let mut proposed = Changes::default();
        let mut confirmed = BTreeSet::new();
        for id in [
            "pending",
            "unconfirmed",
            "reverted",
            "edited",
            "removed",
            "unknown",
        ] {
            let key = (id.to_owned(), "HTTP");
            old.edits.insert(
                key.clone(),
                Edit {
                    before: endpoint(3128),
                    written: endpoint(18080),
                },
            );
            proposed.edits.insert(
                key.clone(),
                Edit {
                    before: endpoint(18080),
                    written: endpoint(18081),
                },
            );
            if id != "unconfirmed" {
                confirmed.insert(key);
            }
        }
        let mut undo = Undo::failed(&old, &proposed, confirmed, |(id, _)| match id.as_str() {
            "pending" => Ok(endpoint(18081)),
            "reverted" => Ok(endpoint(18080)),
            "edited" => Ok(endpoint(9021)),
            "removed" => Err(io::ErrorKind::NotFound.into()),
            "unknown" => Err(io::ErrorKind::PermissionDenied.into()),
            _ => Err(io::Error::other(
                "unconfirmed write must never be inspected",
            )),
        });
        let key = ("pending".into(), "HTTP");
        assert_eq!(undo.writes.edits.len(), 2);
        assert_eq!(undo.inherited.edits.len(), 2);
        assert_eq!(undo.writes.edits[&key].before, endpoint(18080));
        assert_eq!(undo.inherited.edits[&key].before, endpoint(3128));
        undo.retain_matching(|_| Ok(endpoint(9021)));
        assert!(undo.is_empty() && undo.inherited.is_empty());
    }
}
