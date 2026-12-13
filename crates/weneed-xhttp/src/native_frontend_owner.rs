// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded Core frontend tasks on an existing native driver, with explicit joins.

use std::future::Future;
use std::io;

use tokio::runtime::Handle;
use tokio::task::{JoinError, JoinSet};

type JoinObserver = Box<dyn FnOnce(Option<&JoinError>) + Send + Sync>;

pub struct NativeFrontendTaskOwner<T: Send + 'static> {
    observed: std::collections::HashMap<tokio::task::Id, JoinObserver>,
    runtime: Handle,
    tasks: JoinSet<T>,
    capacity: usize,
}

impl<T: Send + 'static> NativeFrontendTaskOwner<T> {
    #[must_use]
    pub fn new(runtime: Handle, capacity: usize) -> Self {
        Self {
            runtime,
            tasks: JoinSet::new(),
            observed: std::collections::HashMap::new(),
            capacity,
        }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn spawn<F>(&mut self, future: F) -> io::Result<()>
    where
        F: Future<Output = T> + Send + 'static,
    {
        self.spawn_observed(future, None)
    }

    /// Associate optional per-inbound accounting with the actual task join,
    /// including tasks aborted before their first poll.
    ///
    /// # Errors
    /// Returns a capacity error before spawning if the frontend is full.
    pub fn spawn_observed<F>(&mut self, future: F, observer: Option<JoinObserver>) -> io::Result<()>
    where
        F: Future<Output = T> + Send + 'static,
    {
        if self.tasks.len() >= self.capacity {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "native frontend task capacity exhausted",
            ));
        }
        let task = self.tasks.spawn_on(future, &self.runtime);
        if let Some(observer) = observer {
            self.observed.insert(task.id(), observer);
        }
        Ok(())
    }

    pub async fn join_next(&mut self) -> Option<Result<T, JoinError>> {
        let (id, result) = match self.tasks.join_next_with_id().await? {
            Ok((id, value)) => (id, Ok(value)),
            Err(error) => (error.id(), Err(error)),
        };
        if let Some(observer) = self.observed.remove(&id) {
            observer(result.as_ref().err());
        }
        Some(result)
    }

    pub fn abort_all(&mut self) {
        self.tasks.abort_all();
    }
    #[must_use]
    pub fn len(&self) -> usize {
        self.tasks.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }
}
