// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One bounded slot per configured source. Unrelated directory traffic
//! cannot queue work or touch a rule set.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use notify::event::{AccessKind, AccessMode, MetadataKind, ModifyKind};
use notify::{Event, EventKind};
use tokio::sync::Notify;

use super::routes::Interests;
use super::{Hint, Hints};

const QUIET: Duration = Duration::from_millis(50);
const MAX_DELAY: Duration = Duration::from_millis(250);

struct Dirty {
    first: Instant,
    due: Instant,
    hint: Hint,
}

#[derive(Default)]
struct Pending {
    items: BTreeMap<usize, Dirty>,
    lost: bool,
    closed: bool,
}

impl Pending {
    fn mark(&mut self, id: usize, hint: Hint, now: Instant) {
        let item = self.items.entry(id).or_insert(Dirty {
            first: now,
            due: now,
            hint,
        });
        item.hint = item.hint.max(hint);
        item.due = (now + QUIET).min(item.first + MAX_DELAY);
    }

    fn take(&mut self, now: Instant) -> Hints {
        let mut ready = Hints::new();
        self.items.retain(|id, item| {
            if self.closed || now >= item.due {
                ready.insert(*id, item.hint);
                false
            } else {
                true
            }
        });
        ready
    }
}

#[derive(Default)]
pub(super) struct Inbox {
    wake: Notify,
    pending: Mutex<Pending>,
}

impl Inbox {
    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn fail(&self) {
        let mut pending = self.lock();
        if !pending.closed && !pending.lost {
            pending.lost = true;
            self.wake.notify_one();
        }
    }

    pub(super) fn record(&self, interests: &Interests, event: &Event) {
        if event.need_rescan() {
            self.fail();
            return;
        }
        let replaced = match event.kind {
            EventKind::Access(AccessKind::Close(AccessMode::Write)) => false,
            EventKind::Access(_)
            | EventKind::Modify(ModifyKind::Metadata(MetadataKind::AccessTime)) => return,
            EventKind::Modify(ModifyKind::Name(_))
            | EventKind::Remove(_)
            | EventKind::Create(_) => true,
            _ => false,
        };
        if event.paths.is_empty() {
            self.fail();
            return;
        }
        let now = Instant::now();
        let mut pending = self.lock();
        if pending.closed || pending.lost {
            return;
        }
        let len = pending.items.len();
        for path in &event.paths {
            interests.visit(path, |id, hint| {
                pending.mark(
                    id,
                    if replaced && hint == Hint::Content {
                        Hint::Replaced
                    } else {
                        hint
                    },
                    now,
                );
            });
        }
        if pending.items.len() > len {
            self.wake.notify_one();
        }
    }

    pub(super) fn close(&self) -> Hints {
        let mut pending = self.lock();
        pending.closed = true;
        pending.take(Instant::now())
    }

    pub(super) async fn changed(self: &Arc<Self>) -> Option<Hints> {
        loop {
            let due = {
                let mut pending = self.lock();
                if pending.lost || pending.closed {
                    return None;
                }
                let ready = pending.take(Instant::now());
                if !ready.is_empty() {
                    return Some(ready);
                }
                pending.items.values().map(|i| i.due).min()
            };
            if let Some(deadline) = due {
                tokio::select! {
                    () = self.wake.notified() => {},
                    () = tokio::time::sleep_until(deadline.into()) => {},
                }
            } else {
                self.wake.notified().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuous_changes_cannot_postpone_a_check_forever() {
        let start = Instant::now();
        let mut queue = Pending::default();
        for i in 0..25 {
            queue.mark(0, Hint::Metadata, start + Duration::from_millis(10 * i));
        }
        queue.mark(0, Hint::Content, start + Duration::from_millis(241));
        queue.mark(1, Hint::Content, start + Duration::from_millis(241));
        assert!(queue.take(start + Duration::from_millis(249)).is_empty());
        assert_eq!(
            queue.take(start + MAX_DELAY),
            Hints::from([(0, Hint::Content)])
        );
        assert_eq!(
            queue.take(start + Duration::from_secs(1)),
            Hints::from([(1, Hint::Content)])
        );
    }
}
