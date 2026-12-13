// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::util::err;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const ACCEPT_POLL: Duration = Duration::from_millis(10);
const READ_POLL: Duration = Duration::from_millis(200);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EchoStats {
    pub(crate) accepted: usize,
    pub(crate) echoed_bytes: usize,
}

pub(crate) struct EchoServer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    accepted: Arc<AtomicUsize>,
    echoed_bytes: Arc<AtomicUsize>,
    errors: Arc<Mutex<Vec<String>>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl EchoServer {
    pub(crate) fn start(address: SocketAddr) -> Result<Self, String> {
        let listener = TcpListener::bind(address).map_err(err)?;
        let address = listener.local_addr().map_err(err)?;
        listener.set_nonblocking(true).map_err(err)?;
        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let echoed_bytes = Arc::new(AtomicUsize::new(0));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let accept_thread = {
            let stop = Arc::clone(&stop);
            let accepted = Arc::clone(&accepted);
            let echoed_bytes = Arc::clone(&echoed_bytes);
            let errors = Arc::clone(&errors);
            thread::Builder::new()
                .name(format!("anytls-echo-accept-{}", address.port()))
                .spawn(move || {
                    accept_loop(listener, stop, accepted, echoed_bytes, errors);
                })
                .map_err(err)?
        };
        Ok(Self {
            address,
            stop,
            accepted,
            echoed_bytes,
            errors,
            accept_thread: Some(accept_thread),
        })
    }

    pub(crate) fn localhost_v4() -> Result<Self, String> {
        Self::start("127.0.0.1:0".parse().map_err(err)?)
    }

    pub(crate) fn localhost_v6() -> Result<Self, String> {
        Self::start("[::1]:0".parse().map_err(err)?)
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) fn stats(&self) -> EchoStats {
        EchoStats {
            accepted: self.accepted.load(Ordering::Acquire),
            echoed_bytes: self.echoed_bytes.load(Ordering::Acquire),
        }
    }

    pub(crate) fn finish(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.accept_thread.take() {
            let _ = TcpStream::connect_timeout(&self.address, Duration::from_millis(200));
            thread
                .join()
                .map_err(|_| "echo accept thread panicked".to_owned())?;
        }
        let errors = self
            .errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!("echo workers failed: {}", errors.join(" | ")))
        }
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "thread entry owns its listener and shared shutdown state"
)]
fn accept_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    accepted: Arc<AtomicUsize>,
    echoed_bytes: Arc<AtomicUsize>,
    errors: Arc<Mutex<Vec<String>>>,
) {
    let mut workers = Vec::new();
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((socket, peer)) => {
                if stop.load(Ordering::Acquire) {
                    drop(socket);
                    break;
                }
                accepted.fetch_add(1, Ordering::AcqRel);
                let worker_stop = Arc::clone(&stop);
                let worker_bytes = Arc::clone(&echoed_bytes);
                match thread::Builder::new()
                    .name(format!("anytls-echo-{peer}"))
                    .spawn(move || echo_connection(socket, worker_stop, worker_bytes))
                {
                    Ok(worker) => workers.push(worker),
                    Err(error) => push_error(&errors, format!("cannot spawn echo worker: {error}")),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL);
            }
            Err(error) => {
                push_error(&errors, format!("echo accept failed: {error}"));
                break;
            }
        }
    }
    for worker in workers {
        match worker.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => push_error(&errors, error),
            Err(_) => push_error(&errors, "echo connection worker panicked".to_owned()),
        }
    }
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "thread entry owns its socket and shared shutdown state"
)]
fn echo_connection(
    mut socket: TcpStream,
    stop: Arc<AtomicBool>,
    echoed_bytes: Arc<AtomicUsize>,
) -> Result<(), String> {
    socket.set_nonblocking(false).map_err(err)?;
    socket.set_read_timeout(Some(READ_POLL)).map_err(err)?;
    socket.set_write_timeout(Some(WRITE_TIMEOUT)).map_err(err)?;
    let started = Instant::now();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        if stop.load(Ordering::Acquire) {
            let _ = socket.shutdown(Shutdown::Both);
            return Ok(());
        }
        if started.elapsed() >= CONNECTION_TIMEOUT {
            return Err(format!("echo connection exceeded {CONNECTION_TIMEOUT:?}"));
        }
        match socket.read(&mut buffer) {
            Ok(0) => {
                socket.shutdown(Shutdown::Write).map_err(err)?;
                return Ok(());
            }
            Ok(count) => {
                socket.write_all(&buffer[..count]).map_err(err)?;
                echoed_bytes.fetch_add(count, Ordering::AcqRel);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(format!("echo read failed: {error}")),
        }
    }
}

fn push_error(errors: &Mutex<Vec<String>>, error: String) {
    errors
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(error);
}
