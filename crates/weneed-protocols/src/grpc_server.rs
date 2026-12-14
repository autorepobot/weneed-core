// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Owned HTTP/2 server connections and separately bounded tunnel RPC tasks.
//! Security authenticates the parent once; VLESS/Encryption remain per RPC.

use std::future::poll_fn;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::PlainVlessServerRunReport;
use crate::grpc_activity::{KeepaliveError, KeepaliveEvent};
use crate::grpc_wire::{GrpcMode, decode_timeout, validate_grpc_headers};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::raw_server_async_session::{
    RawSessionPermits, SessionTaskGuard, wait_optional_deadline,
};
use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use weneed_config_adapter::GrpcPlan;
use weneed_reality_server_flight::CancellationToken;

const IDENTITY_SAMPLE_LIMIT: usize = 64;
const SERVER_KEEPALIVE: Duration = Duration::from_hours(2);
const PING_TIMEOUT: Duration = Duration::from_secs(20);

/// Physical parents and logical sessions are deliberately reported separately.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GrpcServerRunReport {
    pub sessions: PlainVlessServerRunReport,
    pub parents_accepted: usize,
    pub parents_active: usize,
    pub parents_peak: usize,
    pub parent_handshakes_active: usize,
    pub parent_handshakes_peak: usize,
    pub parent_tasks_started: usize,
    pub parent_tasks_finished: usize,
    pub parent_tasks_joined: usize,
    pub parent_task_panics: usize,
    pub requests_received: usize,
    pub requests_rejected: usize,
    pub request_end_streams_received: usize,
    pub request_read_admissions_stopped: usize,
    /// Successful local queueing of final status trailers, not a peer ACK.
    pub response_trailers_queued: usize,
    pub queued_rpcs: usize,
    pub queued_rpcs_peak: usize,
    /// Successful local PING submissions; this does not prove peer receipt.
    pub pings_sent: usize,
    /// Real PING ACKs returned by h2's `poll_pong`.
    pub pings_acknowledged: usize,
    /// Complete inbound frames observed by the connection keepalive owner.
    pub read_progress_frames: usize,
    pub keepalive_health_timeouts: usize,
    /// Later health checks which reused an already unacknowledged h2 PING.
    pub retained_probe_checks: usize,
    /// Bounded samples of (physical parent generation, actual HTTP/2 stream ID).
    pub first_rpc_identities: Box<[(usize, u32)]>,
}

#[derive(Default)]
struct GrpcServerState {
    parents_accepted: AtomicUsize,
    parents_active: AtomicUsize,
    parents_peak: AtomicUsize,
    parent_handshakes_active: AtomicUsize,
    parent_handshakes_peak: AtomicUsize,
    parent_tasks_started: AtomicUsize,
    parent_tasks_finished: AtomicUsize,
    parent_tasks_joined: AtomicUsize,
    parent_task_panics: AtomicUsize,
    requests_received: AtomicUsize,
    requests_rejected: AtomicUsize,
    request_end_streams_received: AtomicUsize,
    request_read_admissions_stopped: AtomicUsize,
    response_trailers_queued: AtomicUsize,
    queued_rpcs: AtomicUsize,
    queued_rpcs_peak: AtomicUsize,
    rpc_tasks: AtomicUsize,
    pings_sent: AtomicUsize,
    pings_acknowledged: AtomicUsize,
    read_progress_frames: AtomicUsize,
    keepalive_health_timeouts: AtomicUsize,
    retained_probe_checks: AtomicUsize,
    identities: Mutex<Vec<(usize, u32)>>,
}

#[derive(Clone, Default)]
pub struct GrpcServerObserver(Arc<GrpcServerState>);

impl GrpcServerObserver {
    pub fn report(&self, raw: &RawServerAsyncObserver) -> GrpcServerRunReport {
        let state = &self.0;
        GrpcServerRunReport {
            sessions: PlainVlessServerRunReport::from_async_observer(raw),
            parents_accepted: state.parents_accepted.load(Ordering::Acquire),
            parents_active: state.parents_active.load(Ordering::Acquire),
            parents_peak: state.parents_peak.load(Ordering::Acquire),
            parent_handshakes_active: state.parent_handshakes_active.load(Ordering::Acquire),
            parent_handshakes_peak: state.parent_handshakes_peak.load(Ordering::Acquire),
            parent_tasks_started: state.parent_tasks_started.load(Ordering::Acquire),
            parent_tasks_finished: state.parent_tasks_finished.load(Ordering::Acquire),
            parent_tasks_joined: state.parent_tasks_joined.load(Ordering::Acquire),
            parent_task_panics: state.parent_task_panics.load(Ordering::Acquire),
            requests_received: state.requests_received.load(Ordering::Acquire),
            requests_rejected: state.requests_rejected.load(Ordering::Acquire),
            request_end_streams_received: state
                .request_end_streams_received
                .load(Ordering::Acquire),
            request_read_admissions_stopped: state
                .request_read_admissions_stopped
                .load(Ordering::Acquire),
            response_trailers_queued: state.response_trailers_queued.load(Ordering::Acquire),
            queued_rpcs: state.queued_rpcs.load(Ordering::Acquire),
            queued_rpcs_peak: state.queued_rpcs_peak.load(Ordering::Acquire),
            pings_sent: state.pings_sent.load(Ordering::Acquire),
            pings_acknowledged: state.pings_acknowledged.load(Ordering::Acquire),
            read_progress_frames: state.read_progress_frames.load(Ordering::Acquire),
            keepalive_health_timeouts: state.keepalive_health_timeouts.load(Ordering::Acquire),
            retained_probe_checks: state.retained_probe_checks.load(Ordering::Acquire),
            first_rpc_identities: state
                .identities
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .into_boxed_slice(),
        }
    }

    pub(crate) fn request(&self, parent: usize, stream: u32) {
        self.0.requests_received.fetch_add(1, Ordering::AcqRel);
        let mut samples = self
            .0
            .identities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if samples.len() < IDENTITY_SAMPLE_LIMIT {
            samples.push((parent, stream));
        }
    }

    pub(crate) fn rpc_started(&self, raw: &RawServerAsyncObserver) -> SessionTaskGuard {
        raw.connection_accepted();
        raw.task_started();
        raw.session_task_count(self.0.rpc_tasks.fetch_add(1, Ordering::AcqRel) + 1);
        SessionTaskGuard::new(raw)
    }

    pub(crate) fn rpc_joined(
        &self,
        result: Result<(), tokio::task::JoinError>,
        raw: &RawServerAsyncObserver,
    ) {
        raw.task_joined(result);
        raw.session_task_count(self.0.rpc_tasks.fetch_sub(1, Ordering::AcqRel) - 1);
    }

    pub(crate) fn parent_joined(&self, error: Option<&tokio::task::JoinError>) {
        self.0.parent_tasks_joined.fetch_add(1, Ordering::AcqRel);
        if error.is_some_and(tokio::task::JoinError::is_panic) {
            self.0.parent_task_panics.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub(crate) fn parent_started(&self) {
        let state = &self.0;
        state.parents_accepted.fetch_add(1, Ordering::AcqRel);
        let active = state.parents_active.fetch_add(1, Ordering::AcqRel) + 1;
        state.parents_peak.fetch_max(active, Ordering::AcqRel);
        let pending = state
            .parent_handshakes_active
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        state
            .parent_handshakes_peak
            .fetch_max(pending, Ordering::AcqRel);
        state.parent_tasks_started.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn handshake_finished(&self) {
        self.0
            .parent_handshakes_active
            .fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn parent_finished(&self) {
        self.0.parents_active.fetch_sub(1, Ordering::AcqRel);
        self.0.parent_tasks_finished.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn completed(&self, control: &crate::grpc_server_session::GrpcRpcControl) {
        // Successful server shutdown already queued its real trailers. Unfinished
        // error paths retain the stream's reset-on-drop behavior.
        if control.response_finished() {
            self.0
                .response_trailers_queued
                .fetch_add(1, Ordering::AcqRel);
        }
        let (request_end_received, read_admission_stopped) = control.request_read_completion();
        if request_end_received {
            self.0
                .request_end_streams_received
                .fetch_add(1, Ordering::AcqRel);
        }
        if read_admission_stopped {
            self.0
                .request_read_admissions_stopped
                .fetch_add(1, Ordering::AcqRel);
        }
    }

    pub(crate) fn keepalive(
        &self,
        event: Result<KeepaliveEvent, KeepaliveError>,
    ) -> Result<(), KeepaliveError> {
        match event {
            Ok(KeepaliveEvent::PingSent) => {
                self.0.pings_sent.fetch_add(1, Ordering::AcqRel);
            }
            Ok(KeepaliveEvent::PingAcknowledged) => {
                self.0.pings_acknowledged.fetch_add(1, Ordering::AcqRel);
            }
            Ok(KeepaliveEvent::ReadProgress { frames, .. }) => {
                self.0.read_progress_frames.fetch_add(
                    usize::try_from(frames).unwrap_or(usize::MAX),
                    Ordering::AcqRel,
                );
            }
            Ok(KeepaliveEvent::HealthCheckWithPendingPing) => {
                self.0.retained_probe_checks.fetch_add(1, Ordering::AcqRel);
            }
            Ok(KeepaliveEvent::Dormant) => {}
            Err(error) => {
                if matches!(error, KeepaliveError::HealthTimeout) {
                    self.0
                        .keepalive_health_timeouts
                        .fetch_add(1, Ordering::AcqRel);
                }
                return Err(error);
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct GrpcServerOptions {
    pub tun_path: Option<Box<str>>,
    pub tun_multi_path: Option<Box<str>>,
    pub max_streams_per_parent: u32,
    pub keepalive: Option<Duration>,
    pub ping_timeout: Duration,
    pub completion_budget: Duration,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
}

const DEFAULT_GRPC_MAX_STREAMS_PER_PARENT: u32 = 256;

impl GrpcServerOptions {
    pub fn from_plan(
        plan: &GrpcPlan,
        limits: PlainVlessServerPolicy,
        completion_budget: Duration,
    ) -> Self {
        Self {
            tun_path: plan.tun_path_opt().map(Into::into),
            tun_multi_path: plan.tun_multi_path_opt().map(Into::into),
            max_streams_per_parent: u32::try_from(limits.max_active_connections())
                .unwrap_or(u32::MAX)
                .min(DEFAULT_GRPC_MAX_STREAMS_PER_PARENT),
            keepalive: if plan.is_native() {
                (plan.idle_timeout() > 0)
                    .then(|| Duration::from_secs(u64::from(plan.idle_timeout())))
            } else if plan.idle_timeout() == 0 {
                Some(SERVER_KEEPALIVE)
            } else {
                Some(Duration::from_secs(u64::from(plan.idle_timeout())))
            },
            ping_timeout: if plan.health_check_timeout() == 0 {
                PING_TIMEOUT
            } else {
                Duration::from_secs(u64::from(plan.health_check_timeout()))
            },
            completion_budget,
            trusted_proxies: None,
        }
    }

    #[must_use]
    pub fn with_trusted_proxies(
        mut self,
        trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    #[must_use]
    pub fn mode(&self, path: &str) -> Option<GrpcMode> {
        // Later TunMulti registration wins an identical custom path (Xray gRPC interop rule).
        if self.tun_multi_path.as_deref() == Some(path) {
            Some(GrpcMode::TunMulti)
        } else if self.tun_path.as_deref() == Some(path) {
            Some(GrpcMode::Tun)
        } else {
            None
        }
    }
}

#[derive(Clone)]
pub(crate) struct RpcCapacity {
    active: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    queued: Arc<Semaphore>,
    orphans: OrphanRpcTrees,
}

impl RpcCapacity {
    pub(crate) fn new(limits: PlainVlessServerPolicy) -> Self {
        Self {
            orphans: OrphanRpcTrees::default(),
            active: Arc::new(Semaphore::new(limits.max_active_connections())),
            handshakes: Arc::new(Semaphore::new(limits.max_pending_handshakes())),
            // A HEADERS burst can occupy configured active slots before its new
            // tasks receive their first poll. Include those slots in this global
            // waiting bound while keeping the handshake semaphore independent.
            queued: Arc::new(Semaphore::new(
                limits
                    .max_active_connections()
                    .saturating_add(limits.max_pending_handshakes())
                    .min(Semaphore::MAX_PERMITS),
            )),
        }
    }
}

type OrphanRpcTrees = Arc<Mutex<Vec<JoinSet<()>>>>;

/// A forced parent abort still transfers its child task handles back to the
/// listener owner. Dropping a parent must never detach unjoined RPC tasks.
pub(crate) struct RpcTaskTree {
    tasks: JoinSet<()>,
    orphans: OrphanRpcTrees,
}
impl std::ops::Deref for RpcTaskTree {
    type Target = JoinSet<()>;
    fn deref(&self) -> &Self::Target {
        &self.tasks
    }
}
impl std::ops::DerefMut for RpcTaskTree {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.tasks
    }
}
impl Drop for RpcTaskTree {
    fn drop(&mut self) {
        if !self.tasks.is_empty() {
            self.tasks.abort_all();
            let tree = std::mem::replace(&mut self.tasks, JoinSet::new());
            self.orphans
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(tree);
        }
    }
}

impl RpcCapacity {
    pub(crate) fn tasks(&self) -> RpcTaskTree {
        RpcTaskTree {
            tasks: JoinSet::new(),
            orphans: Arc::clone(&self.orphans),
        }
    }

    pub(crate) fn queue(&self, grpc: &GrpcServerObserver) -> Option<QueuedRpc> {
        Arc::clone(&self.queued)
            .try_acquire_owned()
            .ok()
            .map(|permit| QueuedRpc::new(permit, grpc))
    }

    pub(crate) async fn drain_aborted(
        &self,
        grpc: &GrpcServerObserver,
        raw: &RawServerAsyncObserver,
    ) {
        let trees = std::mem::take(
            &mut *self
                .orphans
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for mut tree in trees {
            while let Some(joined) = tree.join_next().await {
                grpc.rpc_joined(joined, raw);
            }
        }
    }
}

pub(crate) struct QueuedRpc {
    permit: Option<OwnedSemaphorePermit>,
    observer: GrpcServerObserver,
}
impl QueuedRpc {
    fn new(permit: OwnedSemaphorePermit, observer: &GrpcServerObserver) -> Self {
        let queued = observer.0.queued_rpcs.fetch_add(1, Ordering::AcqRel) + 1;
        observer
            .0
            .queued_rpcs_peak
            .fetch_max(queued, Ordering::AcqRel);
        Self {
            permit: Some(permit),
            observer: observer.clone(),
        }
    }
}
impl Drop for QueuedRpc {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            self.observer.0.queued_rpcs.fetch_sub(1, Ordering::AcqRel);
            drop(permit);
        }
    }
}

struct ReservedRpcPermit {
    permit: Option<OwnedSemaphorePermit>,
    handshake: bool,
    observer: RawServerAsyncObserver,
}
impl ReservedRpcPermit {
    fn new(
        permit: OwnedSemaphorePermit,
        handshake: bool,
        observer: &RawServerAsyncObserver,
    ) -> Self {
        observer.permit_reserved(handshake);
        Self {
            permit: Some(permit),
            handshake,
            observer: observer.clone(),
        }
    }
    fn admit(mut self) -> Option<OwnedSemaphorePermit> {
        let permit = self.permit.take()?;
        self.observer.permit_admitted(self.handshake);
        Some(permit)
    }
}
impl Drop for ReservedRpcPermit {
    fn drop(&mut self) {
        if self.permit.is_some() {
            self.observer.permit_reservation_released(self.handshake);
        }
    }
}

/// Validates a gRPC request's method, path, headers, and optional `grpc-timeout`.
///
/// # Errors
/// Returns a numeric gRPC status code if the method, path, headers, or timeout is invalid.
pub fn request_specification(
    request: &http::Request<h2::RecvStream>,
    options: &GrpcServerOptions,
    now: Instant,
) -> Result<(GrpcMode, Option<Instant>), u16> {
    if request.method() != http::Method::POST || request.uri().query().is_some() {
        return Err(12);
    }
    let mode = options.mode(request.uri().path()).ok_or(12u16)?;
    validate_grpc_headers(request.headers()).map_err(|_| 3u16)?;
    let mut timeouts = request.headers().get_all("grpc-timeout").iter();
    let deadline = if let Some(value) = timeouts.next() {
        if timeouts.next().is_some() {
            return Err(3);
        }
        let duration = decode_timeout(value.as_bytes()).map_err(|_| 3u16)?;
        Some(now.checked_add(duration).ok_or(3u16)?)
    } else {
        None
    };
    Ok((mode, deadline))
}

pub fn send_grpc_rejection(response: &mut h2::server::SendResponse<Bytes>, status: u16) {
    let mut headers = http::Response::new(());
    headers.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    headers.headers_mut().insert(
        http::header::HeaderName::from_static("grpc-status"),
        http::HeaderValue::from(status),
    );
    if response.send_response(headers, true).is_err() {
        response.send_reset(h2::Reason::CANCEL);
    }
}

pub(crate) fn reject(
    response: &mut h2::server::SendResponse<Bytes>,
    status: u16,
    grpc: &GrpcServerObserver,
) {
    grpc.0.requests_rejected.fetch_add(1, Ordering::AcqRel);
    send_grpc_rejection(response, status);
}

async fn acquire_rpc_permits(
    capacity: &RpcCapacity,
    raw: &RawServerAsyncObserver,
) -> io::Result<RawSessionPermits> {
    let active = Arc::clone(&capacity.active)
        .acquire_owned()
        .await
        .map_err(|_| io::ErrorKind::Interrupted)?;
    let active = ReservedRpcPermit::new(active, false, raw);
    let handshake = Arc::clone(&capacity.handshakes)
        .acquire_owned()
        .await
        .map_err(|_| io::ErrorKind::Interrupted)?;
    let handshake = ReservedRpcPermit::new(handshake, true, raw);
    let (Some(active), Some(handshake)) = (active.admit(), handshake.admit()) else {
        return Err(io::Error::other("reserved RPC permit missing"));
    };
    Ok(RawSessionPermits::new(active, handshake, raw))
}

impl QueuedRpc {
    pub(crate) async fn admit(
        self,
        response: &mut h2::server::SendResponse<Bytes>,
        capacity: &RpcCapacity,
        raw: &RawServerAsyncObserver,
        deadline: Instant,
        stop: &CancellationToken,
    ) -> Option<RawSessionPermits> {
        tokio::select! {
            biased;
            reset = poll_fn(|cx| response.poll_reset(cx)) => {
                if let Err(error) = reset { raw.handshake_failure(error.to_string()); }
                else { raw.handshakes_cancelled(); }
                None
            }
            () = stop.cancelled() => { raw.handshakes_cancelled(); None }
            () = wait_optional_deadline(Some(deadline)) => { reject(response, 4, &self.observer); None }
            permits = acquire_rpc_permits(capacity, raw) => match permits {
                Ok(permits) => Some(permits),
                Err(error) => { raw.handshake_failure(error.to_string()); None }
            },
        }
    }
}
