// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only ownership of loopback socket workers.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

/// Own a polling socket worker even when the test exits by unwinding.
/// Workers must check the supplied stop flag and bound any blocking I/O.
pub struct SocketWorker<T = ()> {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<T>>,
}

impl<T: Send + 'static> SocketWorker<T> {
    /// Start a worker with an explicit shutdown signal.
    ///
    /// # Panics
    /// Panics if the test thread cannot be created.
    pub fn spawn(name: &str, run: impl FnOnce(&AtomicBool) -> T + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || run(&signal))
            .expect("spawn socket fixture");
        Self {
            stop,
            worker: Some(worker),
        }
    }
}

impl<T> SocketWorker<T> {
    fn stop(&mut self) -> Option<thread::Result<T>> {
        let worker = self.worker.take()?;
        self.stop.store(true, Ordering::Release);
        worker.thread().unpark();
        Some(worker.join())
    }

    /// Stop the worker and return its terminal evidence.
    ///
    /// # Errors
    /// Returns the worker's panic payload if it did not finish normally.
    ///
    /// # Panics
    /// Panics if the worker handle is missing before the owner is consumed.
    pub fn finish(mut self) -> thread::Result<T> {
        self.stop().expect("socket worker already joined")
    }
}

impl<T> Drop for SocketWorker<T> {
    fn drop(&mut self) {
        if let Some(Err(error)) = self.stop()
            && !thread::panicking()
        {
            std::panic::resume_unwind(error);
        }
    }
}
