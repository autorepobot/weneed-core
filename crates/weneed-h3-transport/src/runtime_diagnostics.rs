// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in, bounded metadata for the existing Quinn tasks and UDP calls.
//! Records never retain sockets, endpoints, connection handles, or packet bodies.

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io::{self, IoSliceMut, Write},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use quinn::{AsyncUdpSocket, UdpPoller, udp};

const TASK_LIMIT: usize = 4096;
const SOCKET_LIMIT: usize = 8;
const PEER_LIMIT: usize = 4096;
const IO_ERROR_LIMIT: usize = 64;
const UNOBSERVED: u64 = u64::MAX;
static NEXT_RUNTIME_ID: AtomicU64 = AtomicU64::new(1);
static CLOCK: OnceLock<DiagnosticClock> = OnceLock::new();

struct DiagnosticClock {
    origin: Instant,
    unix_origin_us: Option<u128>,
}

fn clock() -> &'static DiagnosticClock {
    CLOCK.get_or_init(|| DiagnosticClock {
        origin: Instant::now(),
        unix_origin_us: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_micros()),
    })
}

fn now_us() -> u64 {
    u64::try_from(clock().origin.elapsed().as_micros()).unwrap_or(UNOBSERVED - 1)
}

fn count_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn observed(value: &AtomicU64) -> Option<u64> {
    let value = value.load(Ordering::Relaxed);
    (value != UNOBSERVED).then_some(value)
}

fn lock_metadata<'a, T>(lock: &'a Mutex<T>, poisoned: &AtomicBool) -> MutexGuard<'a, T> {
    lock.lock().unwrap_or_else(|error| {
        poisoned.store(true, Ordering::Relaxed);
        error.into_inner()
    })
}

struct Events {
    count: AtomicU64,
    first_us: AtomicU64,
    last_us: AtomicU64,
    max_gap_us: AtomicU64,
}

impl Events {
    fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            first_us: AtomicU64::new(UNOBSERVED),
            last_us: AtomicU64::new(UNOBSERVED),
            max_gap_us: AtomicU64::new(0),
        }
    }

    fn record(&self, at_us: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        let _ =
            self.first_us
                .compare_exchange(UNOBSERVED, at_us, Ordering::Relaxed, Ordering::Relaxed);
        let previous = self.last_us.swap(at_us, Ordering::Relaxed);
        if previous != UNOBSERVED {
            self.max_gap_us
                .fetch_max(at_us.saturating_sub(previous), Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> EventSnapshot {
        let count = self.count.load(Ordering::Relaxed);
        EventSnapshot {
            count,
            first_us: observed(&self.first_us),
            last_us: observed(&self.last_us),
            max_gap_us: (count > 1).then(|| self.max_gap_us.load(Ordering::Relaxed)),
        }
    }
}

#[derive(Debug)]
struct EventSnapshot {
    count: u64,
    first_us: Option<u64>,
    last_us: Option<u64>,
    max_gap_us: Option<u64>,
}

/// A bounded copy of opt-in runtime metadata. No transport owners are retained.
///
/// Timestamps share one monotonic origin across all instrumented runtimes in this
/// process. Missing events remain absent, and record limits or poisoned metadata
/// locks are reported explicitly. A snapshot taken during I/O is not transactional.
#[derive(Debug)]
pub struct RuntimeDiagnosticsSnapshot {
    runtime_id: u64,
    unix_origin_us: Option<u128>,
    captured_at_us: u64,
    tasks_dropped: u64,
    sockets_dropped: u64,
    metadata_poisoned: bool,
    tasks: Vec<TaskSnapshot>,
    sockets: Vec<SocketSnapshot>,
}

pub(super) struct RuntimeDiagnostics {
    id: u64,
    tasks: Mutex<Vec<Arc<TaskTrace>>>,
    sockets: Mutex<Vec<Arc<SocketTrace>>>,
    tasks_dropped: AtomicU64,
    sockets_dropped: AtomicU64,
    metadata_poisoned: AtomicBool,
}

impl RuntimeDiagnostics {
    pub(super) fn from_environment() -> Option<Arc<Self>> {
        if std::env::var_os("WENEED_H3_RUNTIME_DIAGNOSTICS").is_none_or(|value| value != "1") {
            return None;
        }
        let _ = clock();
        Some(Arc::new(Self {
            id: NEXT_RUNTIME_ID.fetch_add(1, Ordering::Relaxed),
            tasks: Mutex::new(Vec::new()),
            sockets: Mutex::new(Vec::new()),
            tasks_dropped: AtomicU64::new(0),
            sockets_dropped: AtomicU64::new(0),
            metadata_poisoned: AtomicBool::new(false),
        }))
    }

    pub(super) fn observe_task(
        &self,
        future: Pin<Box<dyn Future<Output = ()> + Send>>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let trace = {
            let mut tasks = lock_metadata(&self.tasks, &self.metadata_poisoned);
            if tasks.len() == TASK_LIMIT {
                self.tasks_dropped.fetch_add(1, Ordering::Relaxed);
                return future;
            }
            let trace = Arc::new(TaskTrace {
                id: count_u64(tasks.len()) + 1,
                spawned_us: now_us(),
                polls: Events::new(),
                max_poll_duration_us: AtomicU64::new(0),
                completed_us: AtomicU64::new(UNOBSERVED),
                dropped_us: AtomicU64::new(UNOBSERVED),
            });
            tasks.push(Arc::clone(&trace));
            trace
        };
        // The wrapper is polled inside the original spawned task with its original
        // Context. It does not spawn, wake, yield, park, or keep an I/O owner.
        Box::pin(ObservedTask { future, trace })
    }

    pub(super) fn observe_socket(
        &self,
        socket: Arc<dyn AsyncUdpSocket>,
    ) -> Arc<dyn AsyncUdpSocket> {
        // A diagnostic address lookup must never turn a working socket into an error.
        let local = socket.local_addr().ok();
        let trace = {
            let mut sockets = lock_metadata(&self.sockets, &self.metadata_poisoned);
            if sockets.len() == SOCKET_LIMIT {
                self.sockets_dropped.fetch_add(1, Ordering::Relaxed);
                return socket;
            }
            let trace = Arc::new(SocketTrace::new(count_u64(sockets.len()) + 1, local));
            sockets.push(Arc::clone(&trace));
            trace
        };
        Arc::new(ObservedSocket { socket, trace })
    }

    pub(super) fn snapshot(&self) -> RuntimeDiagnosticsSnapshot {
        let tasks = lock_metadata(&self.tasks, &self.metadata_poisoned)
            .iter()
            .map(|trace| trace.snapshot())
            .collect();
        let sockets = lock_metadata(&self.sockets, &self.metadata_poisoned)
            .iter()
            .map(|trace| trace.snapshot())
            .collect();
        RuntimeDiagnosticsSnapshot {
            runtime_id: self.id,
            unix_origin_us: clock().unix_origin_us,
            captured_at_us: now_us(),
            tasks_dropped: self.tasks_dropped.load(Ordering::Relaxed),
            sockets_dropped: self.sockets_dropped.load(Ordering::Relaxed),
            metadata_poisoned: self.metadata_poisoned.load(Ordering::Relaxed),
            tasks,
            sockets,
        }
    }
}

struct TaskTrace {
    id: u64,
    spawned_us: u64,
    polls: Events,
    max_poll_duration_us: AtomicU64,
    completed_us: AtomicU64,
    dropped_us: AtomicU64,
}

impl TaskTrace {
    fn snapshot(&self) -> TaskSnapshot {
        let polls = self.polls.snapshot();
        TaskSnapshot {
            id: self.id,
            spawned_us: self.spawned_us,
            max_poll_duration_us: (polls.count != 0)
                .then(|| self.max_poll_duration_us.load(Ordering::Relaxed)),
            polls,
            completed_us: observed(&self.completed_us),
            dropped_us: observed(&self.dropped_us),
        }
    }
}

#[derive(Debug)]
struct TaskSnapshot {
    id: u64,
    spawned_us: u64,
    polls: EventSnapshot,
    max_poll_duration_us: Option<u64>,
    completed_us: Option<u64>,
    dropped_us: Option<u64>,
}

struct ObservedTask {
    future: Pin<Box<dyn Future<Output = ()> + Send>>,
    trace: Arc<TaskTrace>,
}

impl Future for ObservedTask {
    type Output = ();

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let started = now_us();
        this.trace.polls.record(started);
        let result = this.future.as_mut().poll(context);
        let finished = now_us();
        this.trace
            .max_poll_duration_us
            .fetch_max(finished.saturating_sub(started), Ordering::Relaxed);
        if result.is_ready() {
            this.trace.completed_us.store(finished, Ordering::Relaxed);
        }
        result
    }
}

impl Drop for ObservedTask {
    fn drop(&mut self) {
        self.trace.dropped_us.store(now_us(), Ordering::Relaxed);
    }
}

struct SocketTrace {
    id: u64,
    local: Option<SocketAddr>,
    created_us: u64,
    writable_polls: Events,
    writable_pending: Events,
    writable_ready: Events,
    writable_errors: Events,
    receive_polls: Events,
    receive_pending: Events,
    receive_ready: Events,
    receive_errors: Events,
    peers: Mutex<HashMap<SocketAddr, Arc<PeerTrace>>>,
    peer_events_dropped: AtomicU64,
    io_errors: Mutex<Vec<IoErrorSnapshot>>,
    io_errors_dropped: AtomicU64,
    receive_metadata_missing: AtomicU64,
    metadata_poisoned: AtomicBool,
}

impl SocketTrace {
    fn new(id: u64, local: Option<SocketAddr>) -> Self {
        Self {
            id,
            local,
            created_us: now_us(),
            writable_polls: Events::new(),
            writable_pending: Events::new(),
            writable_ready: Events::new(),
            writable_errors: Events::new(),
            receive_polls: Events::new(),
            receive_pending: Events::new(),
            receive_ready: Events::new(),
            receive_errors: Events::new(),
            peers: Mutex::new(HashMap::new()),
            peer_events_dropped: AtomicU64::new(0),
            io_errors: Mutex::new(Vec::new()),
            io_errors_dropped: AtomicU64::new(0),
            receive_metadata_missing: AtomicU64::new(0),
            metadata_poisoned: AtomicBool::new(false),
        }
    }

    fn peer(&self, remote: SocketAddr) -> Option<Arc<PeerTrace>> {
        let mut peers = lock_metadata(&self.peers, &self.metadata_poisoned);
        if let Some(peer) = peers.get(&remote) {
            return Some(Arc::clone(peer));
        }
        if peers.len() == PEER_LIMIT {
            self.peer_events_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let peer = Arc::new(PeerTrace::new(remote));
        peers.insert(remote, Arc::clone(&peer));
        Some(peer)
    }

    fn record_error(&self, operation: &'static str, remote: Option<SocketAddr>, error: &io::Error) {
        let mut errors = lock_metadata(&self.io_errors, &self.metadata_poisoned);
        if errors.len() == IO_ERROR_LIMIT {
            self.io_errors_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        errors.push(IoErrorSnapshot {
            at_us: now_us(),
            operation,
            remote,
            kind: error.kind(),
            raw_os_error: error.raw_os_error(),
        });
    }

    fn snapshot(&self) -> SocketSnapshot {
        let mut peers: Vec<_> = lock_metadata(&self.peers, &self.metadata_poisoned)
            .values()
            .map(|peer| peer.snapshot())
            .collect();
        peers.sort_unstable_by_key(|peer| peer.remote);
        let io_errors = lock_metadata(&self.io_errors, &self.metadata_poisoned).clone();
        SocketSnapshot {
            id: self.id,
            local: self.local,
            created_us: self.created_us,
            writable_polls: self.writable_polls.snapshot(),
            writable_pending: self.writable_pending.snapshot(),
            writable_ready: self.writable_ready.snapshot(),
            writable_errors: self.writable_errors.snapshot(),
            receive_polls: self.receive_polls.snapshot(),
            receive_pending: self.receive_pending.snapshot(),
            receive_ready: self.receive_ready.snapshot(),
            receive_errors: self.receive_errors.snapshot(),
            peer_events_dropped: self.peer_events_dropped.load(Ordering::Relaxed),
            io_errors_dropped: self.io_errors_dropped.load(Ordering::Relaxed),
            receive_metadata_missing: self.receive_metadata_missing.load(Ordering::Relaxed),
            metadata_poisoned: self.metadata_poisoned.load(Ordering::Relaxed),
            peers,
            io_errors,
        }
    }
}

#[derive(Debug)]
struct SocketSnapshot {
    id: u64,
    local: Option<SocketAddr>,
    created_us: u64,
    writable_polls: EventSnapshot,
    writable_pending: EventSnapshot,
    writable_ready: EventSnapshot,
    writable_errors: EventSnapshot,
    receive_polls: EventSnapshot,
    receive_pending: EventSnapshot,
    receive_ready: EventSnapshot,
    receive_errors: EventSnapshot,
    peers: Vec<PeerSnapshot>,
    peer_events_dropped: u64,
    io_errors: Vec<IoErrorSnapshot>,
    io_errors_dropped: u64,
    receive_metadata_missing: u64,
    metadata_poisoned: bool,
}

impl SocketSnapshot {
    fn complete(&self) -> bool {
        self.local.is_some()
            && self.peer_events_dropped == 0
            && self.io_errors_dropped == 0
            && self.receive_metadata_missing == 0
            && !self.metadata_poisoned
    }
}

#[derive(Clone, Debug)]
struct IoErrorSnapshot {
    at_us: u64,
    operation: &'static str,
    remote: Option<SocketAddr>,
    kind: io::ErrorKind,
    raw_os_error: Option<i32>,
}

struct PeerTrace {
    remote: SocketAddr,
    send_calls: Events,
    send_returned_ok: Events,
    send_would_block: Events,
    send_errors: Events,
    send_bytes_attempted: AtomicU64,
    send_bytes_returned_ok: AtomicU64,
    received: Events,
    received_bytes: AtomicU64,
}

impl PeerTrace {
    fn new(remote: SocketAddr) -> Self {
        Self {
            remote,
            send_calls: Events::new(),
            send_returned_ok: Events::new(),
            send_would_block: Events::new(),
            send_errors: Events::new(),
            send_bytes_attempted: AtomicU64::new(0),
            send_bytes_returned_ok: AtomicU64::new(0),
            received: Events::new(),
            received_bytes: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> PeerSnapshot {
        PeerSnapshot {
            remote: self.remote,
            send_calls: self.send_calls.snapshot(),
            send_returned_ok: self.send_returned_ok.snapshot(),
            send_would_block: self.send_would_block.snapshot(),
            send_errors: self.send_errors.snapshot(),
            send_bytes_attempted: self.send_bytes_attempted.load(Ordering::Relaxed),
            send_bytes_returned_ok: self.send_bytes_returned_ok.load(Ordering::Relaxed),
            received: self.received.snapshot(),
            received_bytes: self.received_bytes.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug)]
struct PeerSnapshot {
    remote: SocketAddr,
    send_calls: EventSnapshot,
    send_returned_ok: EventSnapshot,
    send_would_block: EventSnapshot,
    send_errors: EventSnapshot,
    send_bytes_attempted: u64,
    send_bytes_returned_ok: u64,
    received: EventSnapshot,
    received_bytes: u64,
}

struct ObservedSocket {
    socket: Arc<dyn AsyncUdpSocket>,
    trace: Arc<SocketTrace>,
}

impl fmt::Debug for ObservedSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObservedSocket")
            .field("local", &self.trace.local)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for ObservedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ObservedPoller {
            poller: Arc::clone(&self.socket).create_io_poller(),
            trace: Arc::clone(&self.trace),
        })
    }

    fn try_send(&self, transmit: &udp::Transmit<'_>) -> io::Result<()> {
        let peer = self.trace.peer(transmit.destination);
        let bytes = count_u64(transmit.contents.len());
        if let Some(peer) = &peer {
            peer.send_calls.record(now_us());
            peer.send_bytes_attempted
                .fetch_add(bytes, Ordering::Relaxed);
        }
        // Keep the exact existing argument, return value, and retry ownership.
        let result = self.socket.try_send(transmit);
        let finished = now_us();
        if let Some(peer) = &peer {
            match &result {
                Ok(()) => {
                    peer.send_returned_ok.record(finished);
                    peer.send_bytes_returned_ok
                        .fetch_add(bytes, Ordering::Relaxed);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    peer.send_would_block.record(finished);
                }
                Err(_) => peer.send_errors.record(finished),
            }
        }
        if let Err(error) = &result
            && error.kind() != io::ErrorKind::WouldBlock
        {
            self.trace
                .record_error("try_send", Some(transmit.destination), error);
        }
        result
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.trace.receive_polls.record(now_us());
        let result = self.socket.poll_recv(context, buffers, metadata);
        let finished = now_us();
        match &result {
            Poll::Pending => self.trace.receive_pending.record(finished),
            Poll::Ready(Err(error)) => {
                self.trace.receive_errors.record(finished);
                self.trace.record_error("poll_recv", None, error);
            }
            Poll::Ready(Ok(count)) => {
                self.trace.receive_ready.record(finished);
                self.trace.receive_metadata_missing.fetch_add(
                    count_u64(count.saturating_sub(metadata.len())),
                    Ordering::Relaxed,
                );
                // A RecvMeta item may contain GRO segments. Count metadata messages,
                // not guessed datagrams, and never inspect their payload buffers.
                for meta in metadata.iter().take(*count) {
                    if let Some(peer) = self.trace.peer(meta.addr) {
                        peer.received.record(finished);
                        peer.received_bytes
                            .fetch_add(count_u64(meta.len), Ordering::Relaxed);
                    }
                }
            }
        }
        result
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

struct ObservedPoller {
    poller: Pin<Box<dyn UdpPoller>>,
    trace: Arc<SocketTrace>,
}

impl fmt::Debug for ObservedPoller {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObservedPoller")
            .field("local", &self.trace.local)
            .finish_non_exhaustive()
    }
}

impl UdpPoller for ObservedPoller {
    fn poll_writable(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.trace.writable_polls.record(now_us());
        let result = this.poller.as_mut().poll_writable(context);
        let finished = now_us();
        match &result {
            Poll::Pending => this.trace.writable_pending.record(finished),
            Poll::Ready(Ok(())) => this.trace.writable_ready.record(finished),
            Poll::Ready(Err(error)) => {
                this.trace.writable_errors.record(finished);
                this.trace.record_error("poll_writable", None, error);
            }
        }
        result
    }
}

struct Optional<T>(Option<T>);

impl<T: fmt::Display> fmt::Display for Optional<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(value) => value.fmt(formatter),
            None => formatter.write_str("null"),
        }
    }
}

pub(super) fn print_snapshot(snapshot: &RuntimeDiagnosticsSnapshot, label: &str) {
    // Formatting and stderr locking happen only at an explicit failure/terminal
    // dump, after copying the bounded metadata. Packet processing never prints.
    let mut output = io::stderr().lock();
    let complete = snapshot.tasks_dropped == 0
        && snapshot.sockets_dropped == 0
        && !snapshot.metadata_poisoned
        && snapshot.sockets.iter().all(SocketSnapshot::complete);
    let _ = writeln!(
        output,
        "WENEED_H3_RUNTIME_DIAGNOSTICS|label={label:?}|runtime_id={}|available=true|clock=process_monotonic_us|origin_unix_us={}|origin_unix_available={}|captured_at_us={}|tasks={}|task_limit={TASK_LIMIT}|tasks_dropped={}|sockets={}|socket_limit={SOCKET_LIMIT}|sockets_dropped={}|metadata_poisoned={}|complete={complete}",
        snapshot.runtime_id,
        Optional(snapshot.unix_origin_us),
        snapshot.unix_origin_us.is_some(),
        snapshot.captured_at_us,
        snapshot.tasks.len(),
        snapshot.tasks_dropped,
        snapshot.sockets.len(),
        snapshot.sockets_dropped,
        snapshot.metadata_poisoned,
    );
    for task in &snapshot.tasks {
        print_task(&mut output, label, snapshot.runtime_id, task);
    }
    for socket in &snapshot.sockets {
        print_socket(&mut output, label, snapshot.runtime_id, socket);
    }
}

fn print_task(output: &mut impl Write, label: &str, runtime_id: u64, task: &TaskSnapshot) {
    let first_delay = task
        .polls
        .first_us
        .map(|first| first.saturating_sub(task.spawned_us));
    let _ = writeln!(
        output,
        "WENEED_H3_RUNTIME_TASK|label={label:?}|runtime_id={runtime_id}|task_id={}|spawned_us={}|polls={}|first_poll_available={}|first_poll_us={}|spawn_to_first_poll_us={}|last_poll_us={}|max_poll_start_gap_us={}|max_poll_duration_us={}|completed_us={}|dropped_us={}|dropped_without_completion={}",
        task.id,
        task.spawned_us,
        task.polls.count,
        task.polls.first_us.is_some(),
        Optional(task.polls.first_us),
        Optional(first_delay),
        Optional(task.polls.last_us),
        Optional(task.polls.max_gap_us),
        Optional(task.max_poll_duration_us),
        Optional(task.completed_us),
        Optional(task.dropped_us),
        task.dropped_us.is_some() && task.completed_us.is_none(),
    );
}

fn print_socket(output: &mut impl Write, label: &str, runtime_id: u64, socket: &SocketSnapshot) {
    let _ = writeln!(
        output,
        "WENEED_H3_RUNTIME_SOCKET|label={label:?}|runtime_id={runtime_id}|socket_id={}|local={}|local_available={}|created_us={}|writable_polls={}|writable_first_poll_us={}|writable_pending={}|writable_first_pending_us={}|writable_ready={}|writable_first_ready_us={}|writable_errors={}|recv_polls={}|recv_first_poll_us={}|recv_pending={}|recv_ready={}|recv_first_ready_us={}|recv_errors={}|peer_limit={PEER_LIMIT}|peers={}|peer_events_dropped={}|io_error_limit={IO_ERROR_LIMIT}|io_errors_dropped={}|recv_metadata_missing={}|metadata_poisoned={}|complete={}|kernel_send_success_available=false",
        socket.id,
        Optional(socket.local),
        socket.local.is_some(),
        socket.created_us,
        socket.writable_polls.count,
        Optional(socket.writable_polls.first_us),
        socket.writable_pending.count,
        Optional(socket.writable_pending.first_us),
        socket.writable_ready.count,
        Optional(socket.writable_ready.first_us),
        socket.writable_errors.count,
        socket.receive_polls.count,
        Optional(socket.receive_polls.first_us),
        socket.receive_pending.count,
        socket.receive_ready.count,
        Optional(socket.receive_ready.first_us),
        socket.receive_errors.count,
        socket.peers.len(),
        socket.peer_events_dropped,
        socket.io_errors_dropped,
        socket.receive_metadata_missing,
        socket.metadata_poisoned,
        socket.complete(),
    );
    for peer in &socket.peers {
        print_peer(output, label, runtime_id, socket, peer);
    }
    for error in &socket.io_errors {
        let _ = writeln!(
            output,
            "WENEED_H3_RUNTIME_IO_ERROR|label={label:?}|runtime_id={runtime_id}|socket_id={}|local={}|remote={}|remote_available={}|at_us={}|operation={:?}|kind={:?}|raw_os_error={}|raw_os_error_available={}",
            socket.id,
            Optional(socket.local),
            Optional(error.remote),
            error.remote.is_some(),
            error.at_us,
            error.operation,
            error.kind,
            Optional(error.raw_os_error),
            error.raw_os_error.is_some(),
        );
    }
}

fn print_peer(
    output: &mut impl Write,
    label: &str,
    runtime_id: u64,
    socket: &SocketSnapshot,
    peer: &PeerSnapshot,
) {
    let _ = writeln!(
        output,
        "WENEED_H3_RUNTIME_PEER|label={label:?}|runtime_id={runtime_id}|socket_id={}|local={}|remote={}|send_observed={}|first_try_send_us={}|last_try_send_us={}|max_send_start_gap_us={}|try_send_calls={}|send_bytes_attempted={}|send_returned_ok={}|first_send_returned_ok_us={}|send_bytes_returned_ok={}|send_would_block={}|first_send_would_block_us={}|send_errors={}|recv_observed={}|first_recv_us={}|last_recv_us={}|max_recv_gap_us={}|recv_messages={}|recv_bytes={}|kernel_send_success_available=false",
        socket.id,
        Optional(socket.local),
        peer.remote,
        peer.send_calls.first_us.is_some(),
        Optional(peer.send_calls.first_us),
        Optional(peer.send_calls.last_us),
        Optional(peer.send_calls.max_gap_us),
        peer.send_calls.count,
        peer.send_bytes_attempted,
        peer.send_returned_ok.count,
        Optional(peer.send_returned_ok.first_us),
        peer.send_bytes_returned_ok,
        peer.send_would_block.count,
        Optional(peer.send_would_block.first_us),
        peer.send_errors.count,
        peer.received.first_us.is_some(),
        Optional(peer.received.first_us),
        Optional(peer.received.last_us),
        Optional(peer.received.max_gap_us),
        peer.received.count,
        peer.received_bytes,
    );
}
