// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A watcher owns only its immutable path filters and an inbox. Shut it down
//! before discarding that inbox and confirm the final callback has been released.

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use notify::{
    Config, Event, EventHandler, RecommendedWatcher, RecursiveMode, Watcher, WatcherKind,
};

use super::Hints;
use super::inbox::Inbox;
use super::routes::Interests;

struct Handler {
    inbox: Arc<Inbox>,
    filters: Arc<Interests>,
    done: mpsc::SyncSender<()>,
}

impl EventHandler for Handler {
    fn handle_event(&mut self, event: notify::Result<Event>) {
        match event {
            Ok(event) => self.inbox.record(&self.filters, &event),
            Err(_) => self.inbox.fail(),
        }
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        self.inbox.fail();
        if self.done.send(()).is_err() {
            eprintln!("file notification callback released after host shutdown");
        }
    }
}

pub(super) struct Session {
    watcher: Option<RecommendedWatcher>,
    done: Option<mpsc::Receiver<()>>,
    pub(super) inbox: Arc<Inbox>,
}

impl Session {
    pub(super) fn watch_file() -> bool {
        matches!(RecommendedWatcher::kind(), WatcherKind::Kqueue)
    }

    pub(super) fn open(filters: Interests) -> Result<(Self, BTreeSet<usize>), &'static str> {
        if matches!(
            RecommendedWatcher::kind(),
            WatcherKind::PollWatcher | WatcherKind::NullWatcher
        ) {
            return Err("nativeUnsupported");
        }
        let filters = Arc::new(filters);
        let inbox = Arc::new(Inbox::default());
        let (done, receipt) = mpsc::sync_channel(1);
        let handler = Handler {
            inbox: Arc::clone(&inbox),
            filters: Arc::clone(&filters),
            done,
        };
        let config = Config::default().with_follow_symlinks(false);
        let watcher = catch_unwind(AssertUnwindSafe(|| {
            RecommendedWatcher::new(handler, config)
        }))
        .ok()
        .and_then(Result::ok)
        .ok_or("startFailed")?;
        let mut session = Self {
            watcher: Some(watcher),
            done: Some(receipt),
            inbox,
        };
        let registrations = filters.registrations();
        let mut failed = BTreeSet::new();
        if let Some(watcher) = session.watcher.as_mut() {
            for (path, ids) in registrations {
                // Some native backends report a worker exit by panicking on
                // a disconnected registration channel. Fall back as for I/O errors.
                match catch_unwind(AssertUnwindSafe(|| {
                    watcher.watch(path, RecursiveMode::NonRecursive)
                })) {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => failed.extend(ids.iter().copied()),
                    Err(_) => {
                        session.inbox.fail();
                        break;
                    }
                }
            }
        }
        Ok((session, failed))
    }

    pub(super) fn retire(&mut self) -> (Hints, Option<ClosingSession>) {
        let pending = self.inbox.close();
        let closing = self.watcher.take().map(|watcher| ClosingSession {
            watcher,
            done: self.done.take(),
        });
        (pending, closing)
    }
}

pub(super) struct ClosingSession {
    watcher: RecommendedWatcher,
    done: Option<mpsc::Receiver<()>>,
}

impl ClosingSession {
    pub(super) fn finish(self) -> bool {
        let stopped = catch_unwind(AssertUnwindSafe(|| drop(self.watcher))).is_ok();
        let released = self.done.is_some_and(|done| done.recv_timeout(Duration::from_secs(5)).is_ok());
        stopped && released
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let (_, Some(closing)) = self.retire() {
            let finish = move || {
                if !closing.finish() {
                    eprintln!("file notification handler cleanup was not acknowledged");
                }
            };
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                // Normal owners explicitly join via Monitor::close.
                drop(runtime.spawn_blocking(finish));
            } else {
                finish();
            }
        }
    }
}
