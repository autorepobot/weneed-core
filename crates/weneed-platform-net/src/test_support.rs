// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only ownership of loopback socket workers.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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
    /// Detect a failed worker while the client is still waiting for a reply.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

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

// Windows can lose a datagram at the end of a timed receive. Keep the
// application deadline separate from the helper's wakeup interval.
const UDP_POLL: Duration = Duration::from_millis(1);

/// Poll a nonblocking socket once. Check the stop flag before polling again.
///
/// # Errors
/// Propagates unexpected receive errors, including connected-port resets.
pub fn poll_datagram(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr)>> {
    match socket.recv_from(buffer) {
        Ok(packet) => Ok(Some(packet)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            thread::park_timeout(UDP_POLL);
            Ok(None)
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(None),
        Err(error) => Err(error),
    }
}

/// Send exactly one datagram on a nonblocking fixture socket.
///
/// # Errors
/// Rejects short sends and bounds retries of transient errors to one second.
pub fn send_datagram(socket: &UdpSocket, data: &[u8], peer: SocketAddr) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match socket.send_to(data, peer) {
            Ok(written) if written == data.len() => return Ok(()),
            Ok(written) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("UDP short send to {peer}: {written}/{} bytes", data.len()),
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) && Instant::now() < deadline =>
            {
                thread::park_timeout(UDP_POLL);
            }
            Err(error) => return Err(error),
        }
    }
}
