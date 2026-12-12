// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded Core frontend tasks on an existing native driver, with explicit joins.

use std::future::Future;
use std::io;

use tokio::runtime::Handle;
use tokio::task::{JoinError, JoinSet};

pub struct NativeFrontendTaskOwner<T: Send + 'static> {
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
        if self.tasks.len() >= self.capacity {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "native frontend task capacity exhausted",
            ));
        }
        self.tasks.spawn_on(future, &self.runtime);
        Ok(())
    }

    pub async fn join_next(&mut self) -> Option<Result<T, JoinError>> {
        self.tasks.join_next().await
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
