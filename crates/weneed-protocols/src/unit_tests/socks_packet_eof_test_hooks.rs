// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only gate on the selected relay's actual final target-handle release.
//! Values only: the probe never acquires a session, parent, or socket owner.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::Instant;

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub natural_eof: Option<Instant>,
    pub stop_join_started: Option<Instant>,
    pub stop_join_waiting: Option<Instant>,
    pub stop_join_finished: Option<Instant>,
    pub initial_prefix_bytes: Option<usize>,
    pub initial_prefix_write_calls: usize,
    pub held_buffer: Option<BeforeWritePoint>,
    pub held_buffer_bytes: usize,
    pub buffer_held_at: Option<Instant>,
    pub write_released_at: Option<Instant>,
    pub unsubmitted_prefix_bytes: usize,
    pub unsubmitted_socket_bytes: usize,
    pub unsubmitted_at: Option<Instant>,
    pub directions_joined: Option<Instant>,
    pub target_release_entered: Option<Instant>,
    pub target_released: Option<Instant>,
    pub target_handle_address: Option<usize>,
    pub upload_started: Option<Instant>,
    pub upload_completed: Option<Instant>,
    pub upload_calls: usize,
    pub upload_bytes_completed: usize,
    pub upload_error: Option<io::ErrorKind>,
    pub upload_caller_cancelled: Option<bool>,
    pub gate_timed_out: bool,
}

#[derive(Clone, Copy)]
pub enum Point {
    NaturalEof,
    TargetRelease,
    StopJoinWaiting,
    BeforeWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BeforeWritePoint {
    InitialPrefix,
    SocketBuffer,
}

struct State {
    snapshot: Snapshot,
    released: bool,
    write_released: bool,
}

pub struct Probe {
    peer: SocketAddr,
    hold_target: bool,
    before_write: Option<BeforeWritePoint>,
    deadline: Instant,
    state: Mutex<State>,
    changed: Condvar,
}

type Registry = Vec<(SocketAddr, Weak<Probe>)>;
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

pub struct Registration {
    probe: Arc<Probe>,
}

/// Installs a packet EOF probe for `peer`.
///
/// # Errors
///
/// Returns an error if the probe registry is full or already contains `peer`.
pub fn install(
    peer: SocketAddr,
    hold_target: bool,
    deadline: Instant,
) -> io::Result<Registration> {
    install_gated(peer, hold_target, None, deadline)
}

/// Installs a before-write packet EOF probe for `peer`.
///
/// # Errors
///
/// Returns an error if the probe registry is full or already contains `peer`.
pub fn install_before_write(
    peer: SocketAddr,
    point: BeforeWritePoint,
    deadline: Instant,
) -> io::Result<Registration> {
    install_gated(peer, false, Some(point), deadline)
}

fn install_gated(
    peer: SocketAddr,
    hold_target: bool,
    before_write: Option<BeforeWritePoint>,
    deadline: Instant,
) -> io::Result<Registration> {
    let registry = REGISTRY.get_or_init(|| Mutex::new(Vec::new()));
    let mut entries = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    entries.retain(|(_, probe)| probe.strong_count() > 0);
    if entries.len() >= 8 || entries.iter().any(|(registered, _)| *registered == peer) {
        return Err(io::Error::other(
            "packet EOF gate already registered or full",
        ));
    }
    let probe = Arc::new(Probe {
        peer,
        hold_target,
        before_write,
        deadline,
        state: Mutex::new(State {
            snapshot: Snapshot::default(),
            released: false,
            write_released: false,
        }),
        changed: Condvar::new(),
    });
    entries.push((peer, Arc::downgrade(&probe)));
    Ok(Registration { probe })
}

pub fn find(peer: SocketAddr) -> Option<Arc<Probe>> {
    REGISTRY
        .get()?
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(registered, _)| *registered == peer)
        .and_then(|(_, probe)| probe.upgrade())
}

impl Registration {
    #[must_use]
    pub fn probe(&self) -> Arc<Probe> {
        Arc::clone(&self.probe)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.probe.release();
        if let Some(registry) = REGISTRY.get() {
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|(peer, _)| *peer != self.probe.peer);
        }
    }
}

impl Probe {
    pub fn snapshot(&self) -> Snapshot {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .clone()
    }

    pub fn release(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.released = true;
        state.write_released = true;
        self.changed.notify_all();
    }

    pub fn release_write(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.write_released = true;
        state.snapshot.write_released_at = Some(Instant::now());
        self.changed.notify_all();
    }

    /// Waits until the probe observes `point`, is released, or reaches its deadline.
    ///
    /// # Errors
    ///
    /// Returns `Interrupted` if released before `point` is reached, or `TimedOut` if the deadline expires.
    pub fn wait(&self, point: Point) -> io::Result<Snapshot> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let reached = match point {
                Point::NaturalEof => state.snapshot.natural_eof.is_some(),
                Point::TargetRelease => state.snapshot.target_release_entered.is_some(),
                Point::StopJoinWaiting => state.snapshot.stop_join_waiting.is_some(),
                Point::BeforeWrite => state.snapshot.buffer_held_at.is_some(),
            };
            if reached {
                return Ok(state.snapshot.clone());
            }
            if state.released {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "packet EOF gate released before its boundary",
                ));
            }
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "packet EOF gate not reached",
                ));
            }
            state = self
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    pub fn natural_eof(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .natural_eof
            .get_or_insert_with(Instant::now);
        self.changed.notify_all();
    }

    pub fn directions_joined(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .directions_joined = Some(Instant::now());
    }

    pub fn stop_join_started(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .stop_join_started = Some(Instant::now());
    }

    pub fn stop_join_waiting(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .stop_join_waiting
            .get_or_insert_with(Instant::now);
        self.changed.notify_all();
    }

    pub fn stop_join_finished(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .stop_join_finished = Some(Instant::now());
        self.changed.notify_all();
    }

    pub fn initial_prefix(&self, bytes: usize) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .initial_prefix_bytes = Some(bytes);
    }

    pub fn before_write(&self, point: BeforeWritePoint, bytes: usize) {
        if self.before_write != Some(point) || bytes == 0 {
            return;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.snapshot.buffer_held_at.is_some() {
            return;
        }
        state.snapshot.held_buffer = Some(point);
        state.snapshot.held_buffer_bytes = bytes;
        state.snapshot.buffer_held_at = Some(Instant::now());
        self.changed.notify_all();
        while !state.write_released && !state.released {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.snapshot.gate_timed_out = true;
                break;
            }
            state = self
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    pub fn unsubmitted(&self, point: BeforeWritePoint, bytes: usize) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match point {
            BeforeWritePoint::InitialPrefix => state.snapshot.unsubmitted_prefix_bytes += bytes,
            BeforeWritePoint::SocketBuffer => state.snapshot.unsubmitted_socket_bytes += bytes,
        }
        state.snapshot.unsubmitted_at = Some(Instant::now());
    }

    pub fn before_target_release(&self, target_handle_address: usize) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.snapshot.target_handle_address = Some(target_handle_address);
        state.snapshot.target_release_entered = Some(Instant::now());
        self.changed.notify_all();
        while self.hold_target && !state.released {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.snapshot.gate_timed_out = true;
                break;
            }
            state = self
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    #[allow(
        dead_code,
        reason = "RED instrumentation retains the same API but cannot observe original automatic target-field drop completion"
    )]
    pub fn target_released(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .target_released = Some(Instant::now());
        self.changed.notify_all();
    }

    pub fn upload_started(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.snapshot.upload_started = Some(Instant::now());
        state.snapshot.upload_completed = None;
        state.snapshot.upload_calls += 1;
    }

    pub fn initial_upload_started(&self) {
        self.upload_started();
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .initial_prefix_write_calls += 1;
    }

    pub fn upload_completed(&self, result: &io::Result<usize>, caller_cancelled: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.snapshot.upload_completed = Some(Instant::now());
        state.snapshot.upload_caller_cancelled = Some(caller_cancelled);
        match result {
            Ok(written) => state.snapshot.upload_bytes_completed += written,
            Err(error) => state.snapshot.upload_error = Some(error.kind()),
        }
    }
}
