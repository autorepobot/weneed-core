// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Non-recursive native detection with per-source polling fallback.
//! A replacement starts observing before the previous callback is retired.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

mod inbox;
mod routes;
mod session;
#[cfg(test)]
mod tests;

use routes::{Interests, Route};
use session::Session;

use super::Check;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialOrd, PartialEq)]
enum Hint {
    Metadata,
    Content,
    Replaced,
}

type Hints = BTreeMap<usize, Hint>;

#[derive(Default)]
pub(crate) struct Changes {
    hints: Hints,
    pub(crate) reconfigured: bool,
}

impl Changes {
    pub(crate) fn check(&self, index: usize, scheduled: Option<Check>) -> Option<Check> {
        match self.hints.get(&index) {
            Some(Hint::Content | Hint::Replaced) => Some(Check::Requested),
            Some(Hint::Metadata) => scheduled.or(Some(Check::Metadata)),
            None => scheduled,
        }
    }
}

const INITIAL_RETRY: Duration = Duration::from_secs(2);
const MAX_RETRY: Duration = Duration::from_secs(60);

pub(crate) struct Monitor {
    names: BTreeMap<usize, PathBuf>,
    covered: BTreeMap<usize, Route>,
    degraded: BTreeMap<usize, &'static str>,
    session: Option<Session>,
    retry: Option<Instant>,
    backoff: Duration,
    cleanup_failures: usize,
    retiring: tokio::task::JoinSet<bool>,
}

impl Monitor {
    pub(crate) fn start(names: impl IntoIterator<Item = (usize, PathBuf)>) -> Self {
        let mut this = Self {
            names: names.into_iter().collect(),
            covered: BTreeMap::new(),
            degraded: BTreeMap::new(),
            session: None,
            retry: None,
            backoff: INITIAL_RETRY,
            cleanup_failures: 0,
            retiring: tokio::task::JoinSet::new(),
        };
        // Startup always verifies each source after registering the watcher.
        this.rebuild();
        this
    }

    pub(crate) fn degradation(&self, index: usize) -> Option<&'static str> {
        self.degraded.get(&index).copied()
    }

    pub(crate) async fn close(&mut self) -> usize {
        self.retire();
        while let Some(joined) = self.retiring.join_next().await {
            self.record_retirement(matches!(joined, Ok(true)));
        }
        self.cleanup_failures
    }

    fn record_retirement(&mut self, clean: bool) {
        if !clean {
            self.cleanup_failures += 1;
            eprintln!("file notification handler cleanup was not acknowledged");
        }
    }

    fn retire(&mut self) -> Hints {
        while let Some(joined) = self.retiring.try_join_next() {
            self.record_retirement(matches!(joined, Ok(true)));
        }
        let Some(mut previous) = self.session.take() else {
            return Hints::new();
        };
        let (pending, closing) = previous.retire();
        if let Some(closing) = closing {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                self.retiring.spawn_blocking_on(move || closing.finish(), &runtime);
            } else {
                self.record_retirement(closing.finish());
            }
        }
        pending
    }

    fn retry_later(&mut self) {
        self.retry = Some(Instant::now() + self.backoff);
        self.backoff = (self.backoff * 2).min(MAX_RETRY);
    }

    fn rebuild(&mut self) -> Changes {
        let mut routes = BTreeMap::new();
        let mut filters = Interests::default();
        let mut failed = BTreeMap::new();
        for (&id, path) in &self.names {
            if let Some(route) = Route::resolve(path) {
                filters.add(id, &route, Session::watch_file());
                routes.insert(id, route);
            } else {
                failed.insert(id, "unresolvedPath");
            }
        }
        let next = if routes.is_empty() {
            None
        } else {
            match Session::open(filters) {
                Ok((session, unwatched)) => {
                    for id in unwatched {
                        routes.remove(&id);
                        failed.insert(id, "registrationFailed");
                    }
                    Some(session)
                }
                Err(reason) => {
                    failed.extend(routes.keys().map(|id| (*id, reason)));
                    routes.clear();
                    None
                }
            }
        };
        let mut hints = self.retire();
        for &id in self.names.keys() {
            if self.covered.get(&id) != routes.get(&id) {
                hints.insert(id, Hint::Content);
            }
        }
        self.covered = routes;
        self.degraded = failed;
        self.session = next;
        if self.covered.is_empty() && self.session.is_some() {
            hints.extend(self.retire());
        }
        if self.degraded.is_empty() {
            self.retry = None;
            self.backoff = INITIAL_RETRY;
        } else {
            self.retry_later();
        }
        Changes {
            hints,
            reconfigured: true,
        }
    }

    fn lost(&mut self) -> Changes {
        let mut hints = self.retire();
        for id in self.covered.keys() {
            hints.insert(*id, Hint::Content);
            self.degraded.insert(*id, "eventLoss");
        }
        self.covered.clear();
        self.retry_later();
        Changes {
            hints,
            reconfigured: true,
        }
    }

    pub(crate) fn reconcile(&mut self, index: usize, changes: &Changes) {
        let Some(known) = self.covered.get(&index) else {
            return;
        };
        let watch_file = Session::watch_file();
        if (watch_file && changes.hints.get(&index) == Some(&Hint::Replaced))
            || self.names.get(&index)
                .and_then(|path| Route::resolve(path))
                .is_none_or(|resolved| !known.same_registration(&resolved, watch_file))
        {
            self.retry = Some(Instant::now());
        }
    }

    pub(crate) async fn next(&mut self) -> Changes {
        let wait = async {
            if let Some(session) = &self.session {
                session.inbox.changed().await
            } else {
                std::future::pending().await
            }
        };
        let retry = async {
            if let Some(when) = self.retry {
                tokio::time::sleep_until(when.into()).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            () = retry => self.rebuild(),
            hints = wait => match hints {
                Some(hints) => Changes { hints, reconfigured: false },
                None => self.lost(),
            },
        }
    }
}
