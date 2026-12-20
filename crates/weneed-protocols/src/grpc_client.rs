// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A Core outbound owns this bounded pool. Connection identity is the entire
//! prepared endpoint (security/authentication/platform), never just host:port.
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use weneed_reality_server_flight::CancellationToken;
#[cfg(test)]
use tokio::sync::oneshot;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use weneed_config_adapter::GrpcPlan;

use crate::grpc_transport::{GrpcStream, StreamLease};
use weneed_stream_transport::grpc_wire::{GrpcMode, StatusPolicy, encode_timeout};
use crate::vless_raw_io::RawIo;
use crate::{GrpcCorePolicy, GrpcResponsePolicy};

mod lazy;
mod parent;
pub use lazy::GrpcClientIo;
#[cfg(test)]
mod tests;

type ConnectFuture = Pin<
    Box<
        dyn Future<Output = io::Result<(RawIo, Arc<crate::vless_raw_state::RawSessionFacts>)>>
            + Send,
    >,
>;
pub type GrpcConnector =
    Arc<dyn Fn(Instant, CancellationToken) -> ConnectFuture + Send + Sync>;

#[derive(Clone)]
pub struct GrpcClientOptions {
    pub path: String,
    pub authority: String,
    pub scheme: &'static str,
    pub user_agent: String,
    pub mode: GrpcMode,
    pub window: u32,
    pub keepalive: Option<Duration>,
    pub ping_timeout: Duration,
    pub ping_without_stream: bool,
}
impl GrpcClientOptions {
    #[must_use]
    pub fn from_plan(plan: &GrpcPlan, host: &str, secure: bool) -> Self {
        let keepalive =
            (plan.idle_timeout() > 0).then(|| Duration::from_secs(u64::from(plan.idle_timeout())));
        // Native JSON `initialWindowBytes = 0` selects the data-plane client default window;
        // explicit positive values (validated up to `2^31 - 1`) are preserved unchanged.
        let window = match plan.initial_windows_size() {
            0 => crate::h2_receive_windows::DATA_PLANE_CLIENT_INITIAL_STREAM_WINDOW_BYTES,
            size => size,
        };
        Self {
            path: plan.path().to_owned(),
            authority: plan.authority().unwrap_or(host).to_owned(),
            scheme: if secure { "https" } else { "http" },
            user_agent: plan.user_agent().to_owned(),
            mode: match plan.mode() {
                weneed_config_adapter::GrpcMode::Tun => GrpcMode::Tun,
                weneed_config_adapter::GrpcMode::TunMulti => GrpcMode::TunMulti,
            },
            window,
            keepalive,
            ping_timeout: Duration::from_secs(u64::from(if plan.health_check_timeout() == 0 {
                20
            } else {
                plan.health_check_timeout()
            })),
            ping_without_stream: plan.permit_without_stream(),
        }
    }
}

/// These are physical parent/task and RPC observations, not byte ACKs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GrpcClientSnapshot {
    pub parent_task_panics: usize,
    pub pending_stream_reservations: usize,
    /// Bytes in RPC input/decoder/ready/output owners, excluding the bounded
    /// h2 driver's own send/receive buffers and allocator bookkeeping.
    pub buffered_wire_and_data_bytes: usize,
    pub buffered_wire_and_data_bytes_peak: usize,
    pub parent_tasks_started: usize,
    pub parent_tasks_finished: usize,
    pub parent_tasks_joined: usize,
    pub physical_connections: usize,
    pub physical_connections_peak: usize,
    pub h2_connections_created: usize,
    /// Locally allocated H2 RPC streams, including h2's pending-open queue.
    /// This does not prove peer HEADERS admission or receipt of any DATA.
    pub streams_opened: usize,
    /// Live local RPC stream owners. Remote accepted streams are observed on
    /// the server by actual parent/stream identity and separately sampled TCP.
    pub active_streams: usize,
    pub active_streams_peak: usize,
    pub pending_admission: usize,
    pub connection_errors: usize,
    /// Successful local PING submissions; this does not prove peer receipt.
    pub pings_sent: usize,
    /// Real PING ACKs returned by h2's `poll_pong`.
    pub pings_acknowledged: usize,
    /// Complete inbound frames observed by the connection keepalive owner.
    pub read_progress_frames: usize,
    pub keepalive_health_timeouts: usize,
    /// Later health checks which reused an already unacknowledged h2 PING.
    pub retained_probe_checks: usize,
}

impl GrpcClientSnapshot {
    /// All physical connections, outstanding stream reservations and parent jobs retired.
    #[must_use]
    pub const fn clean(self) -> bool {
        self.physical_connections == 0
            && self.active_streams == 0
            && self.pending_admission == 0
            && self.pending_stream_reservations == 0
            && self.buffered_wire_and_data_bytes == 0
            && self.parent_task_panics == 0
            && self.parent_tasks_started == self.parent_tasks_finished
            && self.parent_tasks_started == self.parent_tasks_joined
    }
}

#[derive(Default)]
struct CounterValues {
    panics: AtomicUsize,
    reservations: AtomicUsize,
    buffered: AtomicUsize,
    buffered_peak: AtomicUsize,
    started: AtomicUsize,
    finished: AtomicUsize,
    joined: AtomicUsize,
    physical: AtomicUsize,
    physical_peak: AtomicUsize,
    connections: AtomicUsize,
    streams: AtomicUsize,
    active: AtomicUsize,
    active_peak: AtomicUsize,
    waiting: AtomicUsize,
    errors: AtomicUsize,
    pings_sent: AtomicUsize,
    pings_acknowledged: AtomicUsize,
    read_progress_frames: AtomicUsize,
    keepalive_health_timeouts: AtomicUsize,
    retained_probe_checks: AtomicUsize,
}
impl CounterValues {
    fn snapshot(&self) -> GrpcClientSnapshot {
        let read = |n: &AtomicUsize| n.load(Ordering::Acquire);
        GrpcClientSnapshot {
            parent_task_panics: read(&self.panics),
            pending_stream_reservations: read(&self.reservations)
                .saturating_sub(read(&self.active)),
            buffered_wire_and_data_bytes: read(&self.buffered),
            buffered_wire_and_data_bytes_peak: read(&self.buffered_peak),
            parent_tasks_started: read(&self.started),
            parent_tasks_finished: read(&self.finished),
            parent_tasks_joined: read(&self.joined),
            physical_connections: read(&self.physical),
            physical_connections_peak: read(&self.physical_peak),
            h2_connections_created: read(&self.connections),
            streams_opened: read(&self.streams),
            active_streams: read(&self.active),
            active_streams_peak: read(&self.active_peak),
            pending_admission: read(&self.waiting),
            connection_errors: read(&self.errors),
            pings_sent: read(&self.pings_sent),
            pings_acknowledged: read(&self.pings_acknowledged),
            read_progress_frames: read(&self.read_progress_frames),
            keepalive_health_timeouts: read(&self.keepalive_health_timeouts),
            retained_probe_checks: read(&self.retained_probe_checks),
        }
    }
}

#[derive(Default)]
struct Counters(RwLock<Arc<CounterValues>>);

impl Counters {
    fn values(&self) -> Arc<CounterValues> {
        Arc::clone(
            &self
                .0
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn snapshot(&self) -> GrpcClientSnapshot {
        self.values().snapshot()
    }

    fn redirect(&self, target: &Self) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = target.values();
    }
}

struct Parent {
    generation: usize,
    facts: Arc<crate::vless_raw_state::RawSessionFacts>,
    sender: h2::client::SendRequest<Bytes>,
    accepting: AtomicBool,
    permits: Arc<Semaphore>,
    active: AtomicUsize,
    reservations: AtomicUsize,
    idle_since: Mutex<Instant>,
    changed: Notify,
    counters: Arc<CounterValues>,
    network_lease: Option<crate::PathLease>,
    tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
    max_h2_send_frame: Option<usize>,
}
struct Lease {
    parent: Arc<Parent>,
    _permit: OwnedSemaphorePermit,
    opened: bool,
    buffered: AtomicUsize,
}
impl StreamLease for Lease {
    fn network_lease(&self) -> Option<&crate::PathLease> {
        self.parent.network_lease.as_ref()
    }

    fn observe_buffer(&self, bytes: usize) {
        let before = self.buffered.swap(bytes, Ordering::AcqRel);
        if bytes >= before {
            let total = self
                .parent
                .counters
                .buffered
                .fetch_add(bytes - before, Ordering::AcqRel)
                + (bytes - before);
            self.parent
                .counters
                .buffered_peak
                .fetch_max(total, Ordering::AcqRel);
        } else {
            self.parent
                .counters
                .buffered
                .fetch_sub(before - bytes, Ordering::AcqRel);
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.observe_buffer(0);
        if self.opened {
            self.parent.counters.active.fetch_sub(1, Ordering::AcqRel);
            self.parent.active.fetch_sub(1, Ordering::AcqRel);
        }
        self.parent
            .counters
            .reservations
            .fetch_sub(1, Ordering::AcqRel);
        if self.parent.reservations.fetch_sub(1, Ordering::AcqRel) == 1 {
            *self
                .parent
                .idle_since
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        }
        self.parent.changed.notify_waiters();
    }
}

#[derive(Debug)]
struct ConnectFailure {
    kind: io::ErrorKind,
    error: io::Error,
}
impl fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}
impl std::error::Error for ConnectFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
type AttemptResult = Result<Arc<Parent>, Arc<ConnectFailure>>;
struct Attempt {
    result: Mutex<Option<AttemptResult>>,
    changed: Notify,
    cancellation: CancellationToken,
    waiters: AtomicUsize,
    completed: AtomicBool,
    scope: Option<crate::ResolverScope>,
}
struct Waiter(Arc<Attempt>);
impl Drop for Waiter {
    fn drop(&mut self) {
        if self.0.waiters.fetch_sub(1, Ordering::AcqRel) == 1
            && !self.0.completed.load(Ordering::Acquire)
        {
            self.0.cancellation.cancel();
        }
    }
}

struct AdmissionWaiter(Arc<CounterValues>);
impl Drop for AdmissionWaiter {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct State {
    closed: bool,
    parents: Vec<Arc<Parent>>,
    connecting: Option<Arc<Attempt>>,
    tasks: Vec<JoinHandle<()>>,
}

#[derive(Clone, Copy)]
struct NativeGrpcPoolConfig {
    has_pool: bool,
    max_active_parents: usize,
    physical_slots: usize,
    scale_up_streams: usize,
    max_streams_per_connection: u32,
}

struct PoolConfig {
    policy: GrpcCorePolicy,
    native_pool: Option<NativeGrpcPoolConfig>,
    physical_slots: Arc<Semaphore>,
}

struct PoolInner {
    options: GrpcClientOptions,
    config: RwLock<PoolConfig>,
    connector: GrpcConnector,
    state: Mutex<State>,
    stop: CancellationToken,
    counters: Arc<Counters>,
    authority: Option<crate::NetworkAuthority>,
    #[cfg(test)]
    admission_probe: Mutex<Option<AdmissionProbe>>,
}

impl PoolInner {
    fn has_multi_pool(&self) -> bool {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .native_pool
            .is_some_and(|np| np.has_pool)
    }

    fn max_active_parents(&self) -> usize {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .native_pool
            .map_or(1, |np| np.max_active_parents)
    }

    fn scale_up_streams(&self) -> usize {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .native_pool
            .map_or(usize::MAX, |np| np.scale_up_streams)
    }

    fn policy(&self) -> GrpcCorePolicy {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .policy
    }

    fn physical_slots(&self) -> Arc<Semaphore> {
        Arc::clone(
            &self
                .config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .physical_slots,
        )
    }
}

#[cfg(test)]
type AdmissionProbe = (
    NetworkAdmissionStage,
    oneshot::Sender<NetworkAdmissionStage>,
    oneshot::Receiver<()>,
);

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkAdmissionStage {
    AfterPermit,
    AfterReady,
    BeforeSend,
    AfterCandidate,
}
impl Drop for PoolInner {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
#[derive(Clone)]
pub struct GrpcClientPool(Arc<PoolInner>);

/// All gRPC endpoints in one Core share numeric observations, while retaining
/// separate authentication identities, stream limits and physical pools.
#[derive(Clone, Default)]
pub struct GrpcClientRegistry {
    pools: Vec<GrpcClientPool>,
    counters: Arc<Counters>,
}
/// A retained Core control observes counters without retaining pool tasks,
/// credential factories or Encryption ticket caches after Core shutdown.
#[derive(Clone)]
pub struct GrpcClientMonitor(Arc<Counters>);
impl GrpcClientMonitor {
    #[must_use]
    pub fn snapshot(&self) -> GrpcClientSnapshot {
        self.0.snapshot()
    }
}
impl GrpcClientRegistry {
    #[must_use]
    pub fn monitor(&self) -> GrpcClientMonitor {
        GrpcClientMonitor(Arc::clone(&self.counters))
    }
    pub fn register(&mut self, pool: &mut GrpcClientPool) {
        pool.0.counters.redirect(&self.counters);
        self.pools.push(pool.clone());
    }
    #[must_use]
    pub fn snapshot(&self) -> GrpcClientSnapshot {
        self.counters.snapshot()
    }
    pub async fn shutdown(&self) -> GrpcClientSnapshot {
        // Stop all parents before joining any one endpoint.
        for pool in &self.pools {
            pool.0.stop.cancel();
        }
        for pool in &self.pools {
            pool.shutdown().await;
        }
        self.snapshot()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pools.is_empty()
    }
}

impl GrpcClientPool {
    #[cfg(test)]
    pub fn new(
        options: GrpcClientOptions,
        policy: GrpcCorePolicy,
        connector: GrpcConnector,
    ) -> Self {
        Self::new_inner(options, policy, connector, None)
    }

    pub fn new_with_authority(
        options: GrpcClientOptions,
        policy: GrpcCorePolicy,
        connector: GrpcConnector,
        authority: crate::NetworkAuthority,
    ) -> Self {
        Self::new_inner(options, policy, connector, Some(authority))
    }

    fn new_inner(
        options: GrpcClientOptions,
        policy: GrpcCorePolicy,
        connector: GrpcConnector,
        authority: Option<crate::NetworkAuthority>,
    ) -> Self {
        Self(Arc::new(PoolInner {
            options,
            config: RwLock::new(PoolConfig {
                policy,
                native_pool: None,
                physical_slots: Arc::new(Semaphore::new(policy.max_connections)),
            }),
            connector,
            state: Mutex::new(State::default()),
            stop: CancellationToken::new(),
            counters: Arc::new(Counters::default()),
            authority,
            #[cfg(test)]
            admission_probe: Mutex::new(None),
        }))
    }

    /// Arms a test-only synchronization gate at the given admission stage.
    ///
    /// # Panics
    /// Panics if another admission probe is already armed on this pool.
    #[cfg(test)]
    pub fn arm_admission_probe(
        &self,
        stage: NetworkAdmissionStage,
    ) -> (
        oneshot::Receiver<NetworkAdmissionStage>,
        oneshot::Sender<()>,
    ) {
        let (reached, reached_rx) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let previous = self
            .0
            .admission_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace((stage, reached, release_rx));
        assert!(previous.is_none(), "one network admission probe per pool");
        (reached_rx, release)
    }

    #[cfg(test)]
    async fn wait_admission_probe(&self, stage: NetworkAdmissionStage) {
        let gate = self
            .0
            .admission_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_if(|(expected, _, _)| *expected == stage);
        if let Some((expected, reached, release)) = gate {
            debug_assert_eq!(expected, stage);
            let _ = reached.send(stage);
            let _ = release.await;
        }
    }

    fn admit_parent(&self, parent: &Arc<Parent>) -> io::Result<()> {
        if parent
            .tls_guard
            .as_ref()
            .is_some_and(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard::is_stale)
        {
            parent.accepting.store(false, Ordering::Release);
            parent.permits.close();
            parent.changed.notify_waiters();
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "gRPC parent TLS trust generation or certificate validity expired",
            ));
        }
        let Some(authority) = &self.0.authority else {
            return Ok(());
        };
        let lease = parent.network_lease.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "network-scoped parent has no path lease",
            )
        })?;
        authority.admit_follow_default(lease).map_err(|error| {
            parent.accepting.store(false, Ordering::Release);
            parent.permits.close();
            parent.changed.notify_waiters();
            io::Error::new(io::ErrorKind::ConnectionAborted, error)
        })
    }
    #[must_use]
    pub fn snapshot(&self) -> GrpcClientSnapshot {
        self.0.counters.snapshot()
    }
    pub fn configure_native_pool(&mut self, plan: &GrpcPlan) {
        let mut config = self
            .0
            .config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let np = if let Some(pool) = plan.pool() {
            let eff_conns = plan.effective_max_outbound_connections();
            let (max_active_parents, physical_slots) = if eff_conns == 0 {
                (usize::MAX, Semaphore::MAX_PERMITS)
            } else {
                let cap = (eff_conns as usize).max(1);
                (cap, cap)
            };
            NativeGrpcPoolConfig {
                has_pool: true,
                max_active_parents,
                physical_slots,
                scale_up_streams: (pool.scale_up_streams as usize).max(1),
                max_streams_per_connection: plan.effective_max_streams_per_connection(),
            }
        } else {
            NativeGrpcPoolConfig {
                has_pool: false,
                max_active_parents: 1,
                physical_slots: config.policy.max_connections.max(1),
                scale_up_streams: usize::MAX,
                max_streams_per_connection: plan.effective_max_streams_per_connection(),
            }
        };
        if np.max_streams_per_connection > 0 {
            config.policy.max_streams_per_connection = np.max_streams_per_connection as usize;
        }
        if np.has_pool {
            config.policy.max_connections = np.max_active_parents;
        }
        config.physical_slots = Arc::new(Semaphore::new(np.physical_slots));
        config.native_pool = Some(np);
    }

    pub fn configure_policy(&mut self, mut policy: GrpcCorePolicy) {
        let mut config = self
            .0
            .config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let phys = if let Some(np) = config.native_pool {
            if np.max_streams_per_connection > 0 {
                policy.max_streams_per_connection = np.max_streams_per_connection as usize;
            }
            if np.has_pool {
                policy.max_connections = np.max_active_parents;
                np.physical_slots
            } else {
                policy.max_connections
            }
        } else {
            policy.max_connections
        };
        config.policy = policy;
        config.physical_slots = Arc::new(Semaphore::new(phys));
    }

    async fn reap(&self) {
        let finished = {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut finished = Vec::new();
            let mut index = 0;
            while let Some(task) = state.tasks.get(index) {
                if task.is_finished() {
                    finished.push(state.tasks.swap_remove(index));
                } else {
                    index += 1;
                }
            }
            finished
        };
        let counters = self.0.counters.values();
        for task in finished {
            if task.await.is_err() {
                counters.panics.fetch_add(1, Ordering::AcqRel);
            }
            counters.joined.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn reserve_lease(&self, parent: &Arc<Parent>, permit: OwnedSemaphorePermit) -> Lease {
        // A live reservation protects its parent from idle retirement even
        // while remote SETTINGS/stream admission is pending.
        self.0
            .counters
            .values()
            .reservations
            .fetch_add(1, Ordering::AcqRel);
        parent.reservations.fetch_add(1, Ordering::AcqRel);
        parent.changed.notify_waiters();
        Lease {
            parent: Arc::clone(parent),
            _permit: permit,
            opened: false,
            buffered: AtomicUsize::new(0),
        }
    }

    fn enqueue_attempt_locked(
        &self,
        state: &mut State,
        deadline: Instant,
    ) -> Arc<Attempt> {
        let attempt = if let Some(attempt) = state.connecting.clone().filter(|attempt| {
            !attempt.cancellation.is_cancelled()
                && self.0.authority.as_ref().is_none_or(|authority| {
                    Some(authority.resolver_scope()) == attempt.scope
                })
        }) {
            attempt
        } else {
            if let Some(stale) = state.connecting.take() {
                stale.cancellation.cancel();
            }
            let attempt = Arc::new(Attempt {
                result: Mutex::new(None),
                changed: Notify::new(),
                cancellation: CancellationToken::new(),
                waiters: AtomicUsize::new(0),
                completed: AtomicBool::new(false),
                scope: self
                    .0
                    .authority
                    .as_ref()
                    .map(crate::NetworkAuthority::resolver_scope),
            });
            state.connecting = Some(Arc::clone(&attempt));
            let counters = self.0.counters.values();
            counters.started.fetch_add(1, Ordering::AcqRel);
            let task = parent::spawn(
                Arc::downgrade(&self.0),
                counters,
                Arc::clone(&attempt),
                deadline,
            );
            state.tasks.push(task);
            attempt
        };
        attempt.waiters.fetch_add(1, Ordering::AcqRel);
        attempt
    }

    async fn wait_attempt(
        &self,
        attempt: &Arc<Attempt>,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> io::Result<Arc<Parent>> {
        let _waiter = Waiter(Arc::clone(attempt));
        loop {
            let changed = attempt.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(result) = attempt
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
            {
                return result.map_err(|error| io::Error::new(error.kind, error));
            }
            tokio::select! { biased;
                () = cancellation.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                () = self.0.stop.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                () = tokio::time::sleep_until(deadline.into()) => return Err(io::ErrorKind::TimedOut.into()),
                () = &mut changed => {},
            }
        }
    }

    async fn parent(
        &self,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> io::Result<Arc<Parent>> {
        self.reap().await;
        let attempt = {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            state
                .parents
                .retain(|parent| parent.accepting.load(Ordering::Acquire) && self.admit_parent(parent).is_ok());
            if let Some(parent) = state.parents.first().cloned() {
                return Ok(parent);
            }
            self.enqueue_attempt_locked(&mut state, deadline)
        };
        let parent = self.wait_attempt(&attempt, deadline, cancellation).await?;
        self.admit_parent(&parent)?;
        Ok(parent)
    }

    async fn acquire_multi_pool_parent_and_lease(
        &self,
        deadline: Instant,
        waiter_deadline: Instant,
        cancellation: &CancellationToken,
    ) -> io::Result<(Arc<Parent>, Lease)> {
        enum PoolStep {
            Acquired(Arc<Parent>, Lease),
            Connecting(Arc<Attempt>),
            WaitParents(Vec<Arc<Parent>>),
        }

        loop {
            self.reap().await;
            let step = {
                let mut state = self
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.closed {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                state.parents.retain(|parent| {
                    parent.accepting.load(Ordering::Acquire) && self.admit_parent(parent).is_ok()
                });
                let mut best: Option<(Arc<Parent>, usize)> = None;
                for p in &state.parents {
                    if p.permits.available_permits() > 0 {
                        let res = p.reservations.load(Ordering::Acquire);
                        if best.as_ref().is_none_or(|(_, best_res)| res < *best_res) {
                            best = Some((Arc::clone(p), res));
                        }
                    }
                }
                if let Some((ref p, res)) = best
                    && res < self.0.scale_up_streams()
                    && let Ok(permit) = Arc::clone(&p.permits).try_acquire_owned()
                {
                    let lease = self.reserve_lease(p, permit);
                    PoolStep::Acquired(Arc::clone(p), lease)
                } else if state.parents.len() < self.0.max_active_parents() {
                    let attempt = self.enqueue_attempt_locked(&mut state, deadline);
                    PoolStep::Connecting(attempt)
                } else if let Some((p, _)) = best
                    && let Ok(permit) = Arc::clone(&p.permits).try_acquire_owned()
                {
                    let lease = self.reserve_lease(&p, permit);
                    PoolStep::Acquired(p, lease)
                } else {
                    PoolStep::WaitParents(state.parents.clone())
                }
            };
            match step {
                PoolStep::Acquired(parent, lease) => return Ok((parent, lease)),
                PoolStep::Connecting(attempt) => {
                    let _ = self.wait_attempt(&attempt, waiter_deadline, cancellation).await?;
                }
                PoolStep::WaitParents(parents) => {
                    if parents.is_empty() {
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                    let mut notifies: Vec<_> =
                        parents.iter().map(|p| Box::pin(p.changed.notified())).collect();
                    for n in &mut notifies {
                        n.as_mut().enable();
                    }
                    if !parents.iter().any(|p| {
                        p.permits.available_permits() > 0 || !p.accepting.load(Ordering::Acquire)
                    }) {
                        let wait_one = poll_fn(|cx| {
                            for n in &mut notifies {
                                if n.as_mut().poll(cx).is_ready() {
                                    return std::task::Poll::Ready(());
                                }
                            }
                            std::task::Poll::Pending
                        });
                        tokio::select! { biased;
                            () = cancellation.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                            () = self.0.stop.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                            () = tokio::time::sleep_until(waiter_deadline.into()) => return Err(io::ErrorKind::TimedOut.into()),
                            () = wait_one => {},
                        }
                    }
                }
            }
        }
    }

    /// HEADERS allocation completes here; response HEADERS are deliberately
    /// awaited by the read side, so the write side can trigger a lazy peer.
    ///
    /// # Errors
    /// Returns an error if parent establishment, stream admission, request construction,
    /// deadline enforcement, or cancellation fails.
    #[cfg(test)]
    pub async fn open(
        &self,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> io::Result<GrpcStream> {
        let rpc_deadline = self
            .0
            .policy()
            .rpc_timeout
            .and_then(|timeout| Instant::now().checked_add(timeout));
        self.open_at(deadline, rpc_deadline, cancellation).await
    }
    /// Opens a gRPC stream with an explicit optional RPC deadline.
    ///
    /// # Errors
    /// Returns an error if parent establishment, stream admission, request construction,
    /// deadline enforcement, or cancellation fails.
    #[cfg(test)]
    pub async fn open_at(
        &self,
        deadline: Instant,
        rpc_deadline: Option<Instant>,
        cancellation: &CancellationToken,
    ) -> io::Result<GrpcStream> {
        self.open_at_scoped(deadline, rpc_deadline, cancellation, None)
            .await
    }

    /// Opens a gRPC stream constrained to an optional resolver scope.
    ///
    /// # Errors
    /// Returns an error if parent establishment, path admission, stream admission,
    /// request construction, deadline enforcement, or cancellation fails.
    #[allow(
        clippy::too_many_lines,
        reason = "permit, readiness and final-send admission share one RPC owner"
    )]
    pub async fn open_at_scoped(
        &self,
        deadline: Instant,
        rpc_deadline: Option<Instant>,
        cancellation: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> io::Result<GrpcStream> {
        let counters = self.0.counters.values();
        let waiter_deadline = rpc_deadline.map_or(deadline, |rpc| deadline.min(rpc));
        let (parent, pre_lease) = if self.0.has_multi_pool() {
            counters.waiting.fetch_add(1, Ordering::AcqRel);
            let waiting = AdmissionWaiter(Arc::clone(&counters));
            let res = self
                .acquire_multi_pool_parent_and_lease(deadline, waiter_deadline, cancellation)
                .await;
            drop(waiting);
            let (parent, lease) = res?;
            (parent, Some(lease))
        } else {
            let parent = tokio::select! {biased;
                ()=tokio::time::sleep_until(waiter_deadline.into())=>return Err(io::ErrorKind::TimedOut.into()),
                result=self.parent(deadline,cancellation)=>result?,
            };
            (parent, None)
        };
        counters.waiting.fetch_add(1, Ordering::AcqRel);
        let _waiting = AdmissionWaiter(Arc::clone(&counters));
        let opening = async {
            self.admit_parent(&parent)?;
            let mut lease = if let Some(lease) = pre_lease {
                #[cfg(test)]
                self.wait_admission_probe(NetworkAdmissionStage::AfterPermit)
                    .await;
                self.admit_parent(&parent)?;
                lease
            } else {
                let permit = if let (Some(authority), Some(network_lease)) =
                    (&self.0.authority, &parent.network_lease)
                {
                    let acquire = Arc::clone(&parent.permits).acquire_owned();
                    tokio::pin!(acquire);
                    tokio::select! {biased;
                        result=&mut acquire=>result.map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?,
                        ()=network_lease.cancelled_by(crate::NetworkOwnerKind::GrpcStream)=>{
                            self.admit_parent(&parent)?;
                            return Err(io::ErrorKind::ConnectionAborted.into());
                        },
                        ()=authority.wait_for_scope_invalidation(network_lease.scope())=>{
                            self.admit_parent(&parent)?;
                            return Err(io::ErrorKind::ConnectionAborted.into());
                        },
                    }
                } else {
                    Arc::clone(&parent.permits)
                        .acquire_owned()
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?
                };
                #[cfg(test)]
                self.wait_admission_probe(NetworkAdmissionStage::AfterPermit)
                    .await;
                self.admit_parent(&parent)?;
                self.reserve_lease(&parent, permit)
            };
            let mut sender = parent.sender.clone();
            if let Err(error) = poll_fn(|cx| sender.poll_ready(cx)).await {
                parent.accepting.store(false, Ordering::Release);
                parent.changed.notify_waiters();
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, error));
            }
            #[cfg(test)]
            self.wait_admission_probe(NetworkAdmissionStage::AfterReady)
                .await;
            self.admit_parent(&parent)?;
            if !parent.accepting.load(Ordering::Acquire) {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            let options = &self.0.options;
            let uri = http::Uri::builder()
                .scheme(options.scheme)
                .authority(options.authority.as_str())
                .path_and_query(options.path.as_str())
                .build()
                .map_err(io::Error::other)?;
            let mut request = http::Request::builder()
                .method("POST")
                .version(http::Version::HTTP_2)
                .uri(uri)
                .header("content-type", "application/grpc")
                .header("te", "trailers");
            if !options.user_agent.is_empty() {
                request = request.header("user-agent", options.user_agent.as_str());
            }
            if let Some(at) = rpc_deadline {
                let remaining = at
                    .checked_duration_since(Instant::now())
                    .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
                request = request.header(
                    "grpc-timeout",
                    encode_timeout(remaining).map_err(io::Error::other)?,
                );
            }
            let request = request.body(()).map_err(io::Error::other)?;
            #[cfg(test)]
            self.wait_admission_probe(NetworkAdmissionStage::BeforeSend)
                .await;
            let send = || {
                sender.send_request(request, false).map_err(|error| {
                    parent.accepting.store(false, Ordering::Release);
                    io::Error::new(io::ErrorKind::ConnectionReset, error)
                })
            };
            let (response, send) = if let Some(authority) = &self.0.authority {
                let lease = parent.network_lease.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "network-scoped parent has no path lease",
                    )
                })?;
                authority
                    .with_follow_default_admission(lease, expected_scope, send)
                    .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))??
            } else {
                send()?
            };
            counters.streams.fetch_add(1, Ordering::AcqRel);
            let count = counters.active.fetch_add(1, Ordering::AcqRel) + 1;
            counters.active_peak.fetch_max(count, Ordering::AcqRel);
            parent.active.fetch_add(1, Ordering::AcqRel);
            lease.opened = true;
            let policy = match self.0.policy().response {
                GrpcResponsePolicy::Strict => StatusPolicy::Strict,
                GrpcResponsePolicy::TunLegacyMissingStatus => StatusPolicy::TunLegacyMissingStatus,
            };
            Ok(GrpcStream::client(
                response,
                send,
                options.mode,
                policy,
                rpc_deadline,
                Box::new(lease),
            )
            .with_max_h2_frame_size(parent.max_h2_send_frame)
            .with_parent_facts(parent.generation, Arc::clone(&parent.facts))
            .with_establishment_deadline(deadline))
        };
        tokio::select! {biased;
            ()=cancellation.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
            ()=self.0.stop.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
            ()=tokio::time::sleep_until(waiter_deadline.into())=>Err(io::ErrorKind::TimedOut.into()),
            result=opening=>result,
        }
    }

    pub async fn shutdown(&self) -> GrpcClientSnapshot {
        let tasks = {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed = true;
            state.parents.clear();
            self.0.stop.cancel();
            if let Some(attempt) = state.connecting.take() {
                attempt.cancellation.cancel();
            }
            std::mem::take(&mut state.tasks)
        };
        let counters = self.0.counters.values();
        for task in tasks {
            if task.await.is_err() {
                counters.panics.fetch_add(1, Ordering::AcqRel);
            }
            counters.joined.fetch_add(1, Ordering::AcqRel);
        }
        self.snapshot()
    }
}

fn publish_failure(attempt: &Attempt, error: io::Error) {
    *attempt
        .result
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Err(Arc::new(ConnectFailure {
        kind: error.kind(),
        error,
    })));
    attempt.completed.store(true, Ordering::Release);
    attempt.changed.notify_waiters();
}
