// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Owned HTTP/2 server connections and separately bounded tunnel RPC tasks.
//! Security authenticates the parent once; VLESS/Encryption remain per RPC.

use std::future::poll_fn;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use weneed_config_adapter::GrpcPlan;
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{AuthenticatedRelayTermination, DeadlineError, RuntimeError};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::PlainVlessServerRunReport;
use crate::grpc_activity::{H2ActivityIo, H2Keepalive, H2ReadRole, KeepaliveError, KeepaliveEvent};
use crate::grpc_server_session::{GrpcRpcIo, run_grpc_rpc_session};
use crate::grpc_transport::GrpcStream;
use crate::grpc_wire::{GrpcMode, decode_timeout, validate_grpc_headers};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::{RawAsyncServeFatal, RawServerAsyncDriver};
use crate::raw_server_async_bridge::{RawServerEstablishBridge, RawServerEstablishHandle};
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_session::{
    RawSessionContext, RawSessionPermits, SessionTaskGuard, is_raw_async_cancellation,
    select_establishment, wait_optional_deadline,
};
use crate::reality_server_async_cpu::{RealityCpuHandle, RealityCpuOwner};
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, RealityAsyncTargetEndpoint,
    handshake,
};
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::tcp_inbound::{AcceptedTcp, TcpAdmission, TcpInboundListener};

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

    fn request(&self, parent: usize, stream: u32) {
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

    fn rpc_started(&self, raw: &RawServerAsyncObserver) -> SessionTaskGuard {
        raw.connection_accepted();
        raw.task_started();
        raw.session_task_count(self.0.rpc_tasks.fetch_add(1, Ordering::AcqRel) + 1);
        SessionTaskGuard::new(raw)
    }

    fn rpc_joined(&self, result: Result<(), tokio::task::JoinError>, raw: &RawServerAsyncObserver) {
        raw.task_joined(result);
        raw.session_task_count(self.0.rpc_tasks.fetch_sub(1, Ordering::AcqRel) - 1);
    }

    fn parent_joined(&self, result: Result<(), tokio::task::JoinError>) {
        self.0.parent_tasks_joined.fetch_add(1, Ordering::AcqRel);
        if result.is_err_and(|error| error.is_panic()) {
            self.0.parent_task_panics.fetch_add(1, Ordering::AcqRel);
        }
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
                .unwrap_or(u32::MAX),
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
pub enum GrpcServerSecurity {
    Plain,
    Tls(Arc<ServerConfig>),
    Reality {
        runtime: Arc<weneed_reality_server_runtime::RealityServerRuntime>,
        network: Arc<ServerNetwork>,
        target_endpoint: RealityAsyncTargetEndpoint,
    },
}

#[derive(Clone)]
struct RpcCapacity {
    active: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    queued: Arc<Semaphore>,
}

type OrphanRpcTrees = Arc<Mutex<Vec<JoinSet<()>>>>;

/// A forced parent abort still transfers its child task handles back to the
/// listener owner. Dropping a parent must never detach unjoined RPC tasks.
struct RpcTaskTree {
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

struct CancelOnDrop(CancellationToken);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct ParentLease {
    _active: OwnedSemaphorePermit,
    handshake: Option<OwnedSemaphorePermit>,
    _outer_permit: Option<crate::connection_budget::InboundSessionPermit>,
    observer: GrpcServerObserver,
}
impl ParentLease {
    fn new(
        active: OwnedSemaphorePermit,
        handshake: OwnedSemaphorePermit,
        outer_permit: Option<crate::connection_budget::InboundSessionPermit>,
        observer: &GrpcServerObserver,
    ) -> (usize, Self) {
        let state = &observer.0;
        let id = state.parents_accepted.fetch_add(1, Ordering::AcqRel) + 1;
        let active_now = state.parents_active.fetch_add(1, Ordering::AcqRel) + 1;
        state.parents_peak.fetch_max(active_now, Ordering::AcqRel);
        let pending = state
            .parent_handshakes_active
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        state
            .parent_handshakes_peak
            .fetch_max(pending, Ordering::AcqRel);
        state.parent_tasks_started.fetch_add(1, Ordering::AcqRel);
        (
            id,
            Self {
                _active: active,
                handshake: Some(handshake),
                _outer_permit: outer_permit,
                observer: observer.clone(),
            },
        )
    }
    fn release_handshake(&mut self) {
        if let Some(permit) = self.handshake.take() {
            self.observer
                .0
                .parent_handshakes_active
                .fetch_sub(1, Ordering::AcqRel);
            drop(permit);
        }
    }
}
impl Drop for ParentLease {
    fn drop(&mut self) {
        self.release_handshake();
        self.observer
            .0
            .parents_active
            .fetch_sub(1, Ordering::AcqRel);
        self.observer
            .0
            .parent_tasks_finished
            .fetch_add(1, Ordering::AcqRel);
    }
}

struct QueuedRpc {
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

/// The caller owns one runtime and one bridge; every connection owns a `JoinSet`
/// of RPC futures. No stream can close a sibling's socket or cancellation token.
///
/// # Errors
/// Returns a fatal error if listener setup, worker startup, or accepting connections fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Prepared owners transfer once to the server"
)]
pub fn serve_grpc_async<R, D, S>(
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    security: GrpcServerSecurity,
    options: GrpcServerOptions,
    limits: PlainVlessServerPolicy,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    grpc: &GrpcServerObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    listener
        .socket
        .set_nonblocking(true)
        .map_err(RawAsyncServeFatal::Listener)?;
    let mut bridge =
        RawServerEstablishBridge::start_with_inflight_limit(limits.max_pending_handshakes())
            .map_err(RawAsyncServeFatal::WorkerSpawn)?;
    observer.install_bridge(bridge.state());
    let mut driver = RawServerAsyncDriver::new().map_err(RawAsyncServeFatal::WorkerSpawn)?;
    let stop = CancelOnDrop(cancellation.clone());
    let reality = RealityServerAsyncObserver::default();
    let cpu = if matches!(&security, GrpcServerSecurity::Reality { .. }) {
        let cpu = RealityCpuOwner::start(limits.max_pending_handshakes(), cancellation.clone())
            .map_err(RawAsyncServeFatal::WorkerSpawn)?;
        reality.install_cpu(cpu.state());
        observer.install_reality(reality.clone());
        Some(cpu)
    } else {
        None
    };
    observer.owner_alive(true);
    observer.runtime_alive(true);
    observer.listener_alive(true);
    let result = driver.block_on(async {
        let listener = listener
            .into_async()
            .map_err(RawAsyncServeFatal::Listener)?;
        run_listener(
            listener,
            service,
            security,
            options,
            limits,
            drain_budget,
            cancellation.clone(),
            observer.clone(),
            grpc.clone(),
            bridge.handle(),
            cpu.as_ref().map(RealityCpuOwner::handle),
            reality,
        )
        .await
    });
    drop(stop);
    observer.listener_alive(false);
    observer.owner_alive(false);
    driver.shutdown();
    observer.runtime_alive(false);
    let _bridge_report = bridge.shutdown();
    if let Some(cpu) = cpu {
        cpu.shutdown().map_err(RawAsyncServeFatal::WorkerSpawn)?;
    }
    result
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One listener owns the complete bounded parent task tree"
)]
async fn run_listener<R, D, S>(
    listener: TcpInboundListener<tokio::net::TcpListener>,
    service: Arc<VlessTcpService<R, D, S>>,
    security: GrpcServerSecurity,
    options: GrpcServerOptions,
    limits: PlainVlessServerPolicy,
    drain_budget: Duration,
    cancellation: CancellationToken,
    raw: RawServerAsyncObserver,
    grpc: GrpcServerObserver,
    bridge: RawServerEstablishHandle,
    cpu: Option<RealityCpuHandle>,
    reality: RealityServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let parents = Arc::new(Semaphore::new(limits.max_active_connections()));
    let parent_handshakes = Arc::new(Semaphore::new(limits.max_pending_handshakes()));
    let mut admission = TcpAdmission::for_listener(&listener);
    let capacity = RpcCapacity {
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
    };
    let mut tasks = JoinSet::new();
    let orphans: OrphanRpcTrees = Arc::new(Mutex::new(Vec::new()));
    let mut fatal = None;
    loop {
        let reserve = async {
            let active = Arc::clone(&parents)
                .acquire_owned()
                .await
                .map_err(|_| io::ErrorKind::Interrupted)?;
            let handshake = Arc::clone(&parent_handshakes)
                .acquire_owned()
                .await
                .map_err(|_| io::ErrorKind::Interrupted)?;
            Ok((active, handshake))
        };
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(joined) = joined { grpc.parent_joined(joined); }
            }
            accepted = admission.next(listener.socket.accept(), reserve) => {
                let (AcceptedTcp { socket, accepted_at, peer, outer_permit }, (active, handshake)) = match accepted {
                    Ok(Some(value)) => value,
                    Ok(None) => continue,
                    Err(error) => { raw.accept_failed(); fatal = Some(error); break; }
                };
                let (id, lease) = ParentLease::new(active, handshake, outer_permit, &grpc);
                let service = Arc::clone(&service);
                let security = security.clone();
                let options = options.clone();
                let capacity = capacity.clone();
                let stop = cancellation.clone();
                let raw = raw.clone();
                let grpc = grpc.clone();
                let bridge = bridge.clone();
                let cpu = cpu.clone();
                let reality = reality.clone();
                let orphan_owner = Arc::clone(&orphans);
                tasks.spawn(async move {
                    let local = CancellationToken::new();
                    let _stop_on_drop = CancelOnDrop(local.clone());
                    let work = run_parent(socket, peer, service, security, options, limits,
                        drain_budget, accepted_at, id, lease, local.clone(), raw,
                        grpc, bridge, capacity, cpu, reality, orphan_owner);
                    tokio::pin!(work);
                    tokio::select! {
                        biased;
                        () = &mut work => {},
                        () = stop.cancelled() => { local.cancel(); work.await; },
                    }
                });
            }
        }
    }
    drop(admission);
    cancellation.cancel();
    raw.listener_alive(false);
    let drain = async {
        while let Some(joined) = tasks.join_next().await {
            grpc.parent_joined(joined);
        }
    };
    if tokio::time::timeout(drain_budget, drain).await.is_err() {
        raw.frontend_drain_timed_out();
        tasks.abort_all();
        while let Some(joined) = tasks.join_next().await {
            grpc.parent_joined(joined);
        }
    }
    let abandoned = std::mem::take(
        &mut *orphans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    for mut tree in abandoned {
        tree.abort_all();
        while let Some(joined) = tree.join_next().await {
            grpc.rpc_joined(joined, &raw);
        }
    }
    drop(listener);
    fatal.map_or(Ok(()), |error| Err(RawAsyncServeFatal::Listener(error)))
}

trait Carrier: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Carrier for T {}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "A parent uniquely owns security, the H2 driver, and all RPC tasks"
)]
async fn run_parent<R, D, S>(
    socket: tokio::net::TcpStream,
    peer: SocketAddr,
    service: Arc<VlessTcpService<R, D, S>>,
    security: GrpcServerSecurity,
    options: GrpcServerOptions,
    limits: PlainVlessServerPolicy,
    drain_budget: Duration,
    accepted_at: Instant,
    id: usize,
    mut lease: ParentLease,
    cancellation: CancellationToken,
    raw: RawServerAsyncObserver,
    grpc: GrpcServerObserver,
    bridge: RawServerEstablishHandle,
    capacity: RpcCapacity,
    cpu: Option<RealityCpuHandle>,
    reality: RealityServerAsyncObserver,
    orphans: OrphanRpcTrees,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let Some(deadline) = limits
        .handshake_timeout()
        .and_then(|value| accepted_at.checked_add(value))
    else {
        raw.handshake_failure("gRPC requires a finite establishment budget".into());
        return;
    };
    if let Err(error) = socket.set_nodelay(true) {
        raw.handshake_failure(error.to_string());
        return;
    }
    let conn_local_addr = socket.local_addr().ok().unwrap_or_else(|| {
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0)
    });
    let base_ep = crate::proxy_protocol::InboundEndpointContext::direct_tcp(conn_local_addr, peer);
    let carrier: Box<dyn Carrier> = match security {
        GrpcServerSecurity::Plain => Box::new(ObservedAsyncIo::client(socket, &raw)),
        GrpcServerSecurity::Tls(config) => {
            let local_addr = socket.local_addr().ok();
            let local_ip = local_addr.map(|a| a.ip());
            let peer_ip = socket.peer_addr().ok().map(|a| a.ip());
            let (socket, _) = ObservedAsyncIo::client_tls(socket, &raw);
            let outcome = match select_establishment(
                crate::raw_tls_config::accept_server_tls_for_config_async(
                    socket,
                    &config,
                    peer_ip,
                    local_ip,
                    local_addr,
                ),
                Some(deadline),
                &cancellation,
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    if is_raw_async_cancellation(&error) {
                        raw.tls_handshakes_cancelled();
                        raw.handshakes_cancelled();
                    } else {
                        raw.tls_handshake_failure();
                        raw.handshake_failure(error.to_string());
                    }
                    return;
                }
            };
            let tls = match outcome {
                crate::raw_tls_config::AcceptServerTlsOutcome::Established(tls) => tls,
                crate::raw_tls_config::AcceptServerTlsOutcome::AcmeChallengeServed => return,
            };
            if tls.negotiated_server_alpn() != Some(b"h2".as_slice()) {
                raw.tls_handshake_failure();
                raw.handshake_failure("gRPC requires TLS1.3 and h2 ALPN".into());
                return;
            }
            raw.tls_handshake_completed();
            raw.record_alpn(tls.negotiated_server_alpn());
            Box::new(tls)
        }
        GrpcServerSecurity::Reality {
            runtime,
            network,
            target_endpoint,
        } => {
            let Some(cpu) = cpu else {
                raw.handshake_failure("gRPC REALITY CPU owner missing".into());
                return;
            };
            let proxy_endpoints = socket.local_addr().ok().map(|local| (Some(peer), local));
            let context = RealityAsyncHandshakeContext::new(
                runtime,
                network,
                cpu,
                cancellation.clone(),
                raw.clone(),
                reality.buffers(),
            )
            .with_target_endpoint(target_endpoint)
            .with_proxy_endpoints(proxy_endpoints);
            let outcome = tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    raw.handshakes_cancelled();
                    return;
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    cancellation.cancel();
                    raw.handshake_failure("gRPC REALITY absolute establishment deadline expired".into());
                    return;
                }
                outcome = handshake(socket, accepted_at, context) => outcome,
            };
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. })) => {
                    raw.handshakes_cancelled();
                    return;
                }
                Err(error) => {
                    raw.handshake_failure(error.to_string());
                    return;
                }
            };
            match outcome {
                RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
                    let (stream, _, _proof, _boundary) = handoff.into_parts();
                    if !crate::grpc_policy::grpc_carrier_alpn_is_compatible(
                        crate::VlessRawSecurity::Reality,
                        stream.negotiated_server_alpn(),
                    ) {
                        raw.handshake_failure(
                            "authenticated gRPC REALITY selected an incompatible ALPN".into(),
                        );
                        return;
                    }
                    raw.record_alpn(stream.negotiated_server_alpn());
                    Box::new(stream)
                }
                RealityAsyncHandshakeOutcome::Fallback(handoff) => {
                    lease.release_handshake();
                    reality.started(true);
                    match crate::reality_server_async_session::relay_fallback(handoff, &reality)
                        .await
                    {
                        Ok(AuthenticatedRelayTermination::EndOfStream) => reality.completed(true),
                        Ok(AuthenticatedRelayTermination::Cancelled) => reality.cancelled(true),
                        Err(error) => reality.failed(true, &error.to_string()),
                    }
                    return;
                }
            }
        }
    };
    let (io, activity) = H2ActivityIo::new(carrier, H2ReadRole::Server);
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(options.max_streams_per_parent)
        .max_header_list_size(16 * 1024)
        .max_send_buffer_size(64 * 1024);
    let handshake = async {
        builder
            .handshake::<_, Bytes>(io)
            .await
            .map_err(io::Error::other)
    };
    let mut connection = match select_establishment(handshake, Some(deadline), &cancellation).await
    {
        Ok(connection) => connection,
        Err(error) => {
            raw.handshake_failure(error.to_string());
            return;
        }
    };
    lease.release_handshake();
    let Some(ping) = connection.ping_pong() else {
        raw.relay_failure("gRPC parent PING owner missing".into());
        return;
    };
    let mut keepalive = match H2Keepalive::new(
        ping,
        activity,
        options.keepalive,
        options.ping_timeout,
    ) {
        Ok(value) => value,
        Err(error) => {
            raw.relay_failure(error.to_string());
            return;
        }
    };
    let mut rpcs = RpcTaskTree {
        tasks: JoinSet::new(),
        orphans,
    };
    loop {
        tokio::select! {
            biased;
            joined = rpcs.join_next(), if !rpcs.is_empty() => {
                if let Some(joined) = joined { grpc.rpc_joined(joined, &raw); }
            }
            () = cancellation.cancelled() => { connection.graceful_shutdown(); break; }
            event = poll_fn(|cx| keepalive.poll_event(cx, true)) => {
                match event {
                    Ok(KeepaliveEvent::PingSent) => { grpc.0.pings_sent.fetch_add(1, Ordering::AcqRel); }
                    Ok(KeepaliveEvent::PingAcknowledged) => { grpc.0.pings_acknowledged.fetch_add(1, Ordering::AcqRel); }
                    Ok(KeepaliveEvent::ReadProgress { frames, .. }) => {
                        grpc.0.read_progress_frames.fetch_add(usize::try_from(frames).unwrap_or(usize::MAX), Ordering::AcqRel);
                    }
                    Ok(KeepaliveEvent::HealthCheckWithPendingPing) => { grpc.0.retained_probe_checks.fetch_add(1, Ordering::AcqRel); }
                    Ok(KeepaliveEvent::Dormant) => {}
                    Err(error) => {
                        if matches!(error, KeepaliveError::HealthTimeout) {
                            grpc.0.keepalive_health_timeouts.fetch_add(1, Ordering::AcqRel);
                        }
                        raw.relay_failure(error.to_string());
                        break;
                    }
                }
            }
            incoming = connection.accept() => {
                let (request, mut response) = match incoming {
                    Some(Ok(value)) => value,
                    Some(Err(error)) => { raw.relay_failure(error.to_string()); break; }
                    None => break,
                };
                grpc.request(id, request.body().stream_id().as_u32());
                let started = Instant::now();
                let specification = request_specification(&request, &options, started);
                let (mode, rpc_deadline) = match specification {
                    Ok(value) => value,
                    Err(status) => { reject(&mut response, status, &grpc); continue; }
                };
                let queued = if let Ok(permit) = Arc::clone(&capacity.queued).try_acquire_owned() {
                    QueuedRpc::new(permit, &grpc)
                } else {
                    reject(&mut response, 8, &grpc); continue;
                };
                let guard = grpc.rpc_started(&raw);
                let rpc_peer = base_ep
                    .with_resolved_header_map_xff(
                        options.trusted_proxies.as_deref(),
                        request.headers(),
                        None,
                    )
                    .verified_client();
                let service = Arc::clone(&service);
                let raw = raw.clone(); let grpc = grpc.clone();
                let bridge = bridge.clone(); let capacity = capacity.clone();
                let parent = cancellation.clone(); let options = options.clone();
                rpcs.spawn(async move {
                    let _guard = guard;
                    run_rpc(request, response, mode, rpc_deadline, started, rpc_peer, service,
                        limits, options, queued, capacity, parent, raw, grpc, bridge).await;
                });
            }
        }
    }
    cancellation.cancel();
    connection.graceful_shutdown();
    let drain = async {
        let mut closed = false;
        while !rpcs.is_empty() {
            tokio::select! {
                joined = rpcs.join_next() => { if let Some(joined) = joined { grpc.rpc_joined(joined, &raw); } }
                _ = poll_fn(|cx| connection.poll_closed(cx)), if !closed => { closed = true; }
            }
        }
    };
    if tokio::time::timeout(drain_budget, drain).await.is_err() {
        raw.frontend_drain_timed_out();
        rpcs.abort_all();
        while let Some(joined) = rpcs.join_next().await {
            grpc.rpc_joined(joined, &raw);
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

fn reject(response: &mut h2::server::SendResponse<Bytes>, status: u16, grpc: &GrpcServerObserver) {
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

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One RPC owns admission, cancellation, establishment and stream termination"
)]
async fn run_rpc<R, D, S>(
    request: http::Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    mode: GrpcMode,
    rpc_deadline: Option<Instant>,
    started: Instant,
    peer: Option<SocketAddr>,
    service: Arc<VlessTcpService<R, D, S>>,
    limits: PlainVlessServerPolicy,
    options: GrpcServerOptions,
    queued: QueuedRpc,
    capacity: RpcCapacity,
    parent: CancellationToken,
    raw: RawServerAsyncObserver,
    grpc: GrpcServerObserver,
    bridge: RawServerEstablishHandle,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let establishment = limits
        .handshake_timeout()
        .and_then(|value| started.checked_add(value));
    let establishment = match (establishment, rpc_deadline) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, right) => left.or(right),
    };
    let permits = tokio::select! {
        biased;
        reset = poll_fn(|cx| response.poll_reset(cx)) => {
            if let Err(error) = reset { raw.handshake_failure(error.to_string()); }
            else { raw.handshakes_cancelled(); }
            return;
        }
        () = parent.cancelled() => { raw.handshakes_cancelled(); return; }
        () = wait_optional_deadline(establishment) => { reject(&mut response, 4, &grpc); return; }
        permits = acquire_rpc_permits(&capacity, &raw) => match permits {
            Ok(permits) => permits,
            Err(error) => { raw.handshake_failure(error.to_string()); return; }
        },
    };
    drop(queued);
    let mut headers = http::Response::new(());
    headers.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    let send = match response.send_response(headers, false) {
        Ok(send) => send,
        Err(error) => {
            raw.handshake_failure(error.to_string());
            return;
        }
    };
    let stream = GrpcStream::server(request.into_body(), send, mode, rpc_deadline);
    let (io, control) = GrpcRpcIo::new(stream);
    let cancellation = CancellationToken::new();
    let _stop_on_drop = CancelOnDrop(cancellation.clone());
    let context = RawSessionContext {
        permits,
        accepted_at: started,
        peer,
        cancellation: cancellation.clone(),
        observer: raw.clone(),
        bridge,
    };
    let session = run_grpc_rpc_session(
        io,
        service,
        establishment,
        options.completion_budget,
        context,
    );
    tokio::pin!(session);
    tokio::select! {
        biased;
        () = &mut session => {},
        reset = poll_fn(|cx| control.poll_reset(cx)) => {
            // Preserve the peer's real reset/error; a later local cancellation
            // only wakes the owned bridge/relay and does not rename that cause.
            match reset {
                Ok(reason) => raw.relay_failure(format!("gRPC peer reset: {reason}")),
                Err(error) => raw.relay_failure(error.to_string()),
            }
            cancellation.cancel(); control.cancel(); session.await;
        }
        () = wait_optional_deadline(rpc_deadline) => {
            raw.relay_failure("gRPC total RPC deadline expired".into());
            cancellation.cancel(); control.cancel(); session.await;
        }
        () = parent.cancelled() => { cancellation.cancel(); control.cancel(); session.await; }
    }
    // Successful server shutdown already queued its real trailers. Unfinished
    // error paths retain the stream's reset-on-drop behavior.
    if control.response_finished() {
        grpc.0
            .response_trailers_queued
            .fetch_add(1, Ordering::AcqRel);
    }
    let (request_end_received, read_admission_stopped) = control.request_read_completion();
    if request_end_received {
        grpc.0
            .request_end_streams_received
            .fetch_add(1, Ordering::AcqRel);
    }
    if read_admission_stopped {
        grpc.0
            .request_read_admissions_stopped
            .fetch_add(1, Ordering::AcqRel);
    }
}
