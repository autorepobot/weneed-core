// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(any(feature = "udp-relay", feature = "transport-xhttp-h3"))]
use crate::dial_detour_hooks::PlatformNetworkDetourExt as _;
use std::collections::HashMap;
use std::io;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as SyncMutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{HandshakeData, QuicClientConfig};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, oneshot, watch};
#[cfg(feature = "transport-quic")]
use weneed_config_adapter::QuicPlan;
use weneed_config_adapter::RawTlsClientPlan;
use weneed_reality_server_flight::CancellationToken;

use super::prepare::Workers;
use weneed_quic_transport::runtime::{
    ConnectionGuard, Counters, Retirement, StreamGuard, Tasks, WindowHandoffs, WindowSource,
};
#[cfg(feature = "transport-xhttp-h3")]
use super::prepare::Queue;
#[cfg(feature = "transport-quic")]
use crate::quic_socket::PacketProtection;
use crate::quic_socket::{Socket, UdpClientCarrier};
#[cfg(feature = "transport-xhttp-h3")]
use crate::quic_socket::{PeerRegistration, SharedPeers};
use super::HANDSHAKE_TIMEOUT;
use weneed_quic_transport::QuicTransportSnapshot;
#[cfg(feature = "transport-quic")]
use super::Stream;
#[cfg(all(test, feature = "transport-quic"))]
use super::transport_config;

mod idle;
pub use idle::{IdleClientMonitor, RetiringClients};
#[cfg(all(test, feature = "transport-quic"))]
mod tests;
#[cfg(all(test, feature = "transport-xhttp-h3"))]
#[path = "client/xhttp_close_tests.rs"]
mod xhttp_close_tests;
use weneed_platform_net::network_causal::NetworkOwnerKind;
use weneed_platform_net::platform_network::PreparedUdpSocket;
#[cfg(feature = "transport-quic")]
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use crate::{
    NetworkAdmissionError, PathLease, PlatformNetwork, PlatformNetworkError,
    PlatformNetworkPurpose, RawTlsConfigError, ResolverScope,
};

#[cfg(feature = "transport-xhttp-h3")]
mod native_h3_xmux;
#[cfg(feature = "transport-xhttp-h3")]
mod parked_carriers;
#[cfg(feature = "transport-xhttp-h3")]
pub use native_h3_xmux::H3PacketWriter;

#[cfg(feature = "transport-xhttp-h3")]
type Http3Driver = weneed_h3_transport::h3::client::Connection<
    weneed_h3_transport::h3_quinn::Connection,
    bytes::Bytes,
>;

struct Handshake {
    conn: quinn::Connection,
    #[cfg(feature = "transport-xhttp-h3")]
    http3: Option<(Http3Driver, crate::xhttp_h3_outbound::Sender)>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Protocol {
    #[cfg(feature = "transport-quic")]
    Vless { automatic_keep_alive: bool },
    #[cfg(feature = "transport-xhttp-h3")]
    Http3,
    Doq,
    #[cfg(feature = "transport-xhttp-h3")]
    Doh3,
}

impl Protocol {
    const fn label(self) -> &'static str {
        match self {
            #[cfg(feature = "transport-quic")]
            Self::Vless { .. } => "quic",
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Http3 => "xhttp-h3",
            Self::Doq => "doq",
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Doh3 => "doh3",
        }
    }

    const fn close_code(self) -> u32 {
        match self {
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Http3 | Self::Doh3 => 0x100, // H3_NO_ERROR
            _ => 0,
        }
    }

    const fn is_dns(self) -> bool {
        match self {
            Self::Doq => true,
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Doh3 => true,
            _ => false,
        }
    }
}

pub const DOQ_PROTOCOL_ERROR: u32 = 2;

async fn authenticate(
    connecting: quinn::Connecting,
    protocol: Protocol,
) -> Result<Handshake, VlessRawFailure> {
    let conn = connecting
        .await
        .map_err(|error| quic_error(Phase::Authentication, error))?;
    if protocol == Protocol::Doq
        && conn
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok())
            .and_then(|data| data.protocol)
            .as_deref()
            != Some(b"doq")
    {
        conn.close(DOQ_PROTOCOL_ERROR.into(), b"doq ALPN required");
        return Err(failure(Phase::Authentication, Kind::Authentication));
    }
    #[cfg(feature = "transport-xhttp-h3")]
    let http3 = if matches!(protocol, Protocol::Http3 | Protocol::Doh3) {
        let (mut driver, sender) = weneed_h3_transport::client::start_http3(&conn)
            .await
            .map_err(|error| VlessRawFailure::io(Phase::Authentication, &io::Error::other(error)))?;
        if protocol == Protocol::Http3 {
            // The outer dial owns cancellation and the establishment deadline.
            // Publish the parent only after its peer budget is usable.
            std::future::poll_fn(|cx| {
                if sender.peer_max_field_section_size().is_some() {
                    return std::task::Poll::Ready(Ok(()));
                }
                match driver.poll_close(cx) {
                    std::task::Poll::Ready(error) => std::task::Poll::Ready(Err(error)),
                    std::task::Poll::Pending if sender.peer_max_field_section_size().is_some() => {
                        std::task::Poll::Ready(Ok(()))
                    }
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            }).await.map_err(|error| VlessRawFailure::io(Phase::Authentication, &io::Error::other(error)))?;
        }
        Some((driver, sender))
    } else {
        None
    };
    Ok(Handshake {
        conn,
        #[cfg(feature = "transport-xhttp-h3")]
        http3,
    })
}

async fn wait_for_unexpected_dns_stream(conn: &quinn::Connection, protocol: Protocol) {
    if protocol != Protocol::Doq {
        std::future::pending::<()>().await;
        return;
    }
    let opened = tokio::select! {
        result = conn.accept_bi() => result.is_ok(),
        result = conn.accept_uni() => result.is_ok(),
    };
    if opened {
        conn.close(DOQ_PROTOCOL_ERROR.into(), b"unexpected server stream");
    }
}

const IDLE_GRACE: Duration = Duration::from_secs(2);
#[cfg(feature = "transport-xhttp-h3")]
const H3_LOGICAL_SESSIONS_PER_PARENT: usize = 32;

#[cfg(all(feature = "transport-xhttp-h3", feature = "test-support"))]
#[doc(hidden)]
#[path = "client/peer_probe.rs"]
pub mod peer_probe;

struct SupervisorDone(watch::Sender<bool>);

impl Drop for SupervisorDone {
    fn drop(&mut self) {
        self.0.send_if_modified(|done| {
            if *done {
                false
            } else {
                *done = true;
                true
            }
        });
    }
}

struct RaceAttemptError {
    failure: VlessRawFailure,
    waiting: Option<OwnedSemaphorePermit>,
    wait_window: Option<oneshot::Receiver<()>>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    denied: Option<weneed_platform_net::quic_memory_budget::QuicMemoryDenial>,
}

fn canonical_socket_addr(raw: SocketAddr) -> SocketAddr {
    match raw {
        SocketAddr::V4(_) => raw,
        SocketAddr::V6(v6) => match v6.ip().to_canonical() {
            IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            IpAddr::V6(_) => SocketAddr::V6(v6),
        },
    }
}

#[cfg(feature = "transport-xhttp-h3")]
pub(crate) fn prioritize_winning_candidate(
    ordered: &[DialCandidate],
    winner: DialCandidate,
) -> Vec<DialCandidate> {
    let mut out = Vec::with_capacity(ordered.len().max(1));
    out.push(winner);
    for &cand in ordered {
        if cand != winner {
            out.push(cand);
        }
    }
    out
}

struct RegistryDrain {
    supervisors: tokio::task::JoinSet<()>,
    supervisor_deadline: Option<Instant>,
    workers: Option<Workers>,
}

// Both limits are the original registry size. Each retiring parent can
// admit one successor, but that successor cannot create a transport yet.
struct ParentCapacity {
    live: OwnedSemaphorePermit,
    transport: OwnedSemaphorePermit,
}

#[derive(Default)]
struct CapacityRequest {
    waiting: Option<OwnedSemaphorePermit>,
    granted: Option<ParentCapacity>,
    retry: Option<Box<weneed_tls_certs::ech_client::PreparedAttempt>>,
    previous: Option<oneshot::Receiver<()>>,
    wait_window: Option<oneshot::Receiver<()>>,
    denied: Option<weneed_platform_net::quic_memory_budget::QuicMemoryDenial>,
    tried_handoff: bool,
}

struct ParentFailure {
    error: VlessRawFailure,
    released: Option<oneshot::Receiver<()>>,
}

type ParentResult = Result<Arc<Parent>, ParentFailure>;

type ParentList<'a> = tokio::sync::MutexGuard<'a, Vec<Weak<Parent>>>;

pub struct ClientRegistry {
    tasks: Tasks,
    idle_clients: OnceLock<Arc<idle::Directory>>,
    shutdown: Mutex<Option<RegistryDrain>>,
    stop: CancellationToken,
    shutdown_deadline: Arc<OnceLock<Instant>>,
    live_capacity: Arc<Semaphore>,
    capacity: Arc<Semaphore>,
    prepare_capacity: usize,
    workers: SyncMutex<Option<Workers>>,
    #[cfg(feature = "transport-xhttp-h3")]
    shared_roots: Mutex<Vec<Weak<SharedUdpRoot>>>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    memory_budget: Arc<weneed_quic_transport::QuicMemoryBudget>,
}

#[cfg(feature = "transport-xhttp-h3")]
struct HoppingCloseGuard(Arc<weneed_quic_transport::HoppingUdpSocket>);

#[cfg(feature = "transport-xhttp-h3")]
impl Drop for HoppingCloseGuard {
    fn drop(&mut self) {
        self.0.mark_closed();
    }
}

struct ClientSocket {
    endpoint: quinn::Endpoint,
    socket: Option<Arc<Socket>>,
    lease: PathLease,
    port: u16,
    #[cfg(feature = "transport-xhttp-h3")]
    _hopping_guard: Option<HoppingCloseGuard>,
}

enum ParentTransport {
    Dedicated { socket: ClientSocket, drivers: Arc<Tasks> },
    #[cfg(feature = "transport-xhttp-h3")]
    Shared { root: Arc<SharedUdpRoot>, peer: PeerRegistration },
}

impl ParentTransport {
    fn socket(&self) -> &ClientSocket {
        match self {
            Self::Dedicated { socket, .. } => socket,
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Shared { root, .. } => &root.socket,
        }
    }
}

#[cfg(feature = "transport-xhttp-h3")]
struct SharedUdpRoot {
    socket: ClientSocket,
    peers: SharedPeers,
    ipv6: bool,
    source: Option<IpAddr>,
    retired: CancellationToken,
    closed: CancellationToken,
}

#[cfg(feature = "transport-xhttp-h3")]
impl SharedUdpRoot {
    fn transport(self: &Arc<Self>, remote: SocketAddr) -> ParentTransport {
        ParentTransport::Shared { root: Arc::clone(self), peer: self.peers.register(remote) }
    }
}

#[cfg(feature = "transport-xhttp-h3")]
impl Drop for SharedUdpRoot {
    fn drop(&mut self) {
        self.retired.cancel();
    }
}

#[cfg(feature = "transport-xhttp-h3")]
struct RootCleanup(CancellationToken);

#[cfg(feature = "transport-xhttp-h3")]
impl Drop for RootCleanup {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl ClientRegistry {
    #[must_use]
    pub fn new(max_connections: usize, max_preparing: usize) -> Self {
        Self {
            tasks: Tasks::new(Arc::new(Counters::default())),
            idle_clients: OnceLock::new(),
            shutdown: Mutex::new(None),
            stop: CancellationToken::new(),
            shutdown_deadline: Arc::new(OnceLock::new()),
            live_capacity: Arc::new(Semaphore::new(max_connections)),
            capacity: Arc::new(Semaphore::new(max_connections)),
            prepare_capacity: max_preparing,
            workers: SyncMutex::new(None),
            #[cfg(feature = "transport-xhttp-h3")]
            shared_roots: Mutex::new(Vec::new()),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            memory_budget: weneed_quic_transport::QuicMemoryBudget::new(0),
        }
    }

    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    #[must_use]
    pub fn with_memory_budget(mut self, max_memory_bytes: u64) -> Self {
        self.memory_budget = weneed_quic_transport::QuicMemoryBudget::new(max_memory_bytes);
        self
    }

    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    #[must_use]
    pub fn with_shared_memory_budget(
        mut self,
        memory_budget: Arc<weneed_quic_transport::QuicMemoryBudget>,
    ) -> Self {
        self.memory_budget = memory_budget;
        self
    }

    pub fn snapshot(&self) -> QuicTransportSnapshot {
        self.tasks.reap();
        self.tasks.counters().snapshot()
    }

    pub fn observe(&self, monitor: &mut weneed_quic_transport::runtime::Monitor) {
        monitor.observe(&self.tasks);
    }

    /// Counts GET attempts before any asynchronous write or server observation.
    #[cfg(all(feature = "transport-xhttp-h3", feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn h3_get_attempts(&self) -> usize {
        self.tasks.counters().h3_get_attempts()
    }

    pub fn bind_owner(&self, owner: watch::Receiver<Option<tokio::runtime::Handle>>) {
        self.tasks.bind_owner(owner);
    }

    /// Spawns a tracked HTTP/3 POST background task tied to this registry's shutdown token.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::Interrupted`] if the registry is already shutting down.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn spawn_h3_post(&self, work: impl Future<Output = ()> + Send + 'static) -> io::Result<()> {
        let _lifecycle = self.worker_lock();
        if self.stop.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            tokio::select! {
                biased;
                () = stop.cancelled() => {}
                () = work => {}
            }
        });
        Ok(())
    }

    pub async fn shutdown(&self, budget: Duration) {
        let mut drain = self.shutdown.lock().await;
        let deadline = *self.shutdown_deadline.get_or_init(|| Instant::now() + budget);
        let drain = drain.get_or_insert_with(|| {
            let mut admission = self.worker_lock();
            self.stop.cancel();
            let workers = admission.take();
            if let Some(owner) = &workers {
                owner.close();
            }
            RegistryDrain {
                supervisors: self.tasks.take_supervisors(),
                supervisor_deadline: Some(deadline),
                workers,
            }
        });
        // The registry retains the handles and original deadline even if the
        // caller stops waiting. All callers join the same physical cleanup.
        let supervisors = self.tasks.drain_supervisors(&mut drain.supervisors, &mut drain.supervisor_deadline);
        if let Some(workers) = &mut drain.workers {
            tokio::join!(supervisors, workers.join_with_budget(deadline));
            drain.workers = None;
        } else {
            supervisors.await;
        }
    }

    fn worker_lock(&self) -> MutexGuard<'_, Option<Workers>> {
        self.workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn start_candidates(
        &self,
        dial: &Dial<'_>,
        ordered: &[DialCandidate],
        client: &Client,
        wait_for_pool: bool,
        request: &mut CapacityRequest,
    ) -> Result<Arc<Parent>, VlessRawFailure> {
        if ordered.len() <= 1 {
            let candidate = ordered.first().copied().unwrap_or(DialCandidate {
                remote: dial.remote,
                source: dial.source,
            });
            let single_dial = Dial {
                platform: dial.platform,
                remote: candidate.remote,
                detour_domain: dial.detour_domain.clone(),
                source: candidate.source,
                deadline: dial.deadline,
                cancel: dial.cancel,
                scope: dial.scope,
            };
            return self
                .start(&single_dial, client, wait_for_pool, request)
                .await;
        }

        // Before launching a fresh multi-candidate race, preserve replacement
        // handoff if a closing parent for any candidate can transfer its window.
        if !self.has_window_room(client.memory_cost)
            && request.granted.is_none()
            && self.claim_replacement_candidates(client, dial, ordered, request)
        {
            return Err(failure(Phase::Connect, Kind::Io(io::ErrorKind::WouldBlock)));
        }

        let granted = SyncMutex::new(request.granted.take());
        let policy = crate::quic_happy_eyeballs::QuicHappyEyeballsPolicy::default();
        let outcome = crate::quic_happy_eyeballs::race_quic_candidates(
            ordered.to_vec(),
            policy,
            dial.deadline,
            dial.cancel,
            &self.stop,
            |candidate, attempt_cancel, is_staggered| {
                let pregranted = if is_staggered {
                    None
                } else {
                    granted
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                };
                self.run_race_attempt(
                    dial,
                    client,
                    candidate,
                    attempt_cancel,
                    wait_for_pool && !is_staggered,
                    is_staggered,
                    pregranted,
                )
            },
            |err: &RaceAttemptError| {
                crate::quic_happy_eyeballs::classify_vless_quic_failure(&err.failure)
            },
            |extra_parent: Arc<Parent>| async move {
                extra_parent
                    .abort_unpublished(client.protocol.close_code())
                    .await;
            },
        )
        .await;

        match outcome {
            Ok(parent) => Ok(parent),
            Err(crate::quic_happy_eyeballs::QuicRaceError::Cancelled) => {
                Err(failure(Phase::Connect, Kind::Cancelled))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::Deadline) => {
                Err(failure(Phase::Connect, Kind::Deadline))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::NoCandidates) => {
                Err(failure(Phase::Connect, Kind::Internal))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::Attempt(err)) => {
                request.waiting = err.waiting;
                request.wait_window = err.wait_window;
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                {
                    request.denied = err.denied;
                }
                Err(err.failure)
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "per-candidate race attempt takes dial context, client, candidate, cancel token, pool wait flag, staggered flag, and optional pregranted permit"
    )]
    async fn run_race_attempt(
        &self,
        dial: &Dial<'_>,
        client: &Client,
        candidate: DialCandidate,
        attempt_cancel: CancellationToken,
        wait_pool: bool,
        is_staggered: bool,
        pregranted: Option<ParentCapacity>,
    ) -> Result<Arc<Parent>, RaceAttemptError> {
        let attempt_dial = Dial {
            platform: dial.platform,
            remote: candidate.remote,
            detour_domain: dial.detour_domain.clone(),
            source: candidate.source,
            deadline: dial.deadline,
            cancel: &attempt_cancel,
            scope: dial.scope,
        };
        let mut attempt_request = CapacityRequest {
            granted: pregranted,
            ..CapacityRequest::default()
        };
        match self
            .start_for_race(
                &attempt_dial,
                client,
                wait_pool,
                is_staggered,
                &mut attempt_request,
            )
            .await
        {
            Ok(parent) => {
                if attempt_cancel.is_cancelled()
                    || dial.cancel.is_cancelled()
                    || self.stop.is_cancelled()
                {
                    parent.abort_unpublished(client.protocol.close_code()).await;
                    return Err(RaceAttemptError {
                        failure: failure(Phase::Authentication, Kind::Cancelled),
                        waiting: None,
                        wait_window: None,
                        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                        denied: None,
                    });
                }
                Ok(parent)
            }
            Err(err) => {
                if let Some(released) = attempt_request.previous.take() {
                    match released.await {
                        Ok(()) | Err(_) => {}
                    }
                }
                if is_staggered {
                    drop(attempt_request.waiting.take());
                    drop(attempt_request.wait_window.take());
                    Err(RaceAttemptError {
                        failure: err,
                        waiting: None,
                        wait_window: None,
                        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                        denied: None,
                    })
                } else {
                    Err(RaceAttemptError {
                        failure: err,
                        waiting: attempt_request.waiting.take(),
                        wait_window: attempt_request.wait_window.take(),
                        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                        denied: attempt_request.denied,
                    })
                }
            }
        }
    }

    async fn start_for_race(
        &self,
        dial: &Dial<'_>,
        client: &Client,
        wait_for_pool: bool,
        is_staggered: bool,
        request: &mut CapacityRequest,
    ) -> Result<Arc<Parent>, VlessRawFailure> {
        let mut capacity = self.try_capacity(request)?;
        let Some(ech) = &client.ech else {
            return self
                .start_with_config(
                    dial,
                    client,
                    wait_for_pool,
                    false,
                    &client.config,
                    capacity,
                    request,
                )
                .await;
        };
        let mut attempt = tokio::select! {
            biased;
            () = self.stop.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
            () = dial.cancel.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
            resolved = ech.prepared_ech.resolve_async(&ech.base_tls, dial.deadline) => {
                resolved.map_err(|err| VlessRawFailure::tls(Phase::Authentication, &err))?
            }
        };
        loop {
            let config = ech
                .build_quinn_config(Arc::clone(&attempt.config))
                .map_err(|_| failure(Phase::Authentication, Kind::Tls))?;
            let error = match self
                .start_with_config(dial, client, wait_for_pool, false, &config, capacity, request)
                .await
            {
                Ok(parent) => {
                    #[cfg(feature = "transport-xhttp-h3")]
                    if let Some(name) = attempt.public_name() {
                        match parent.ech_public_name.set(name.into()) {
                            Ok(()) | Err(_) => {}
                        }
                    }
                    attempt.mark_authenticated();
                    return Ok(parent);
                }
                Err(error) => error,
            };
            if let Some(released) = request.previous.take() {
                match released.await {
                    Ok(()) | Err(_) => {}
                }
            }
            if request.wait_window.is_some()
                || is_staggered
                || self.stop.is_cancelled()
                || dial.cancel.is_cancelled()
                || Instant::now() >= dial.deadline
            {
                return Err(error);
            }
            let Some(bytes) = attempt.take_retry_configs() else {
                return Err(error);
            };
            attempt = ech
                .prepared_ech
                .build_retry_attempt(&ech.base_tls, &bytes, dial.deadline)
                .map_err(|err| VlessRawFailure::tls(Phase::Authentication, &err))?;
            capacity = self.try_capacity(request)?;
        }
    }

    async fn start(
        &self,
        dial: &Dial<'_>,
        client: &Client,
        wait_for_pool: bool,
        request: &mut CapacityRequest,
    ) -> Result<Arc<Parent>, VlessRawFailure> {
        // A closed connection can still own the last logical slot before its
        // supervisor runs. Check for that exact replacement before admission.
        if !self.has_window_room(client.memory_cost)
            && request.granted.is_none()
            && self.claim_replacement(client, dial, request)
        {
            return Err(failure(Phase::Connect, Kind::Io(io::ErrorKind::WouldBlock)));
        }
        let mut capacity = self.try_capacity(request)?;
        let Some(ech) = &client.ech else {
            return self
                .start_with_config(
                    dial,
                    client,
                    wait_for_pool,
                    true,
                    &client.config,
                    capacity,
                    request,
                )
                .await;
        };
        let mut attempt = if let Some(retry) = request.retry.take() {
            *retry
        } else {
            ech.prepared_ech
                .resolve_async(&ech.base_tls, dial.deadline)
                .await
                .map_err(|err| VlessRawFailure::tls(Phase::Authentication, &err))?
        };
        loop {
            let config = ech
                .build_quinn_config(Arc::clone(&attempt.config))
                .map_err(|_| failure(Phase::Authentication, Kind::Tls))?;
            let error = match self
                .start_with_config(dial, client, wait_for_pool, true, &config, capacity, request)
                .await
            {
                Ok(parent) => {
                    #[cfg(feature = "transport-xhttp-h3")]
                    if let Some(name) = attempt.public_name() {
                        let _ = parent.ech_public_name.set(name.into());
                    }
                    attempt.mark_authenticated();
                    return Ok(parent);
                }
                Err(error) => error,
            };
            if request.wait_window.is_some() {
                request.retry = Some(Box::new(attempt));
                return Err(error);
            }
            if self.stop.is_cancelled()
                || dial.cancel.is_cancelled()
                || Instant::now() >= dial.deadline
            {
                return Err(error);
            }
            // A retry attempt has no retry slot. Build its main-identity
            // guard before dropping the previous guard, with no failed gap.
            let Some(bytes) = attempt.take_retry_configs() else {
                return Err(error);
            };
            attempt = ech
                .prepared_ech
                .build_retry_attempt(&ech.base_tls, &bytes, dial.deadline)
                .map_err(|err| VlessRawFailure::tls(Phase::Authentication, &err))?;
            capacity = match self.try_capacity(request) {
                Ok(permits) => permits,
                Err(error) => {
                    if request.waiting.is_some() {
                        request.retry = Some(Box::new(attempt));
                    }
                    return Err(error);
                }
            };
        }
    }

    fn ensure_prepare_queue(
        &self,
        dial: &Dial<'_>,
    ) -> Result<Arc<super::prepare::Queue>, VlessRawFailure> {
        let mut owner = self.worker_lock();
        self.check_lifetime(dial)?;
        if let Some(workers) = owner.as_ref() {
            return Ok(Arc::clone(&workers.queue));
        }
        let workers = Workers::start(self.prepare_capacity, Arc::clone(self.tasks.counters()))
            .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
        let queue = Arc::clone(&workers.queue);
        *owner = Some(workers);
        Ok(queue)
    }

    async fn prepare_transport_inputs<'a>(
        &self,
        dial: &Dial<'_>,
        client: &'a Client,
        queue: &Arc<super::prepare::Queue>,
        purpose: PlatformNetworkPurpose,
        allow_shared_udp: bool,
    ) -> Result<PreparedTransportInputs<'a>, VlessRawFailure> {
        #[cfg(not(any(feature = "udp-relay", feature = "transport-xhttp-h3")))]
        let _ = (client, allow_shared_udp);
        #[cfg(all(feature = "udp-relay", not(feature = "transport-xhttp-h3")))]
        let _ = allow_shared_udp;
        #[cfg(feature = "transport-xhttp-h3")]
        if allow_shared_udp
            && client.native_xmux.is_some()
            && !client.config.is_chrome_parrot()
            && client.hopping.is_none()
            && dial.platform.detour_dialer().is_none()
        {
            let transport = self.shared_transport(dial, client, queue, purpose).await?;
            let raw_sock = transport
                .socket()
                .socket
                .as_ref()
                .ok_or_else(|| failure(Phase::Connect, Kind::Internal))?;
            let sender = raw_sock
                .scoped_transmitter_with_udp_noise(
                    dial.remote,
                    dial.scope,
                    dial.platform.effective_udp_noise(false, None),
                )
                .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
            sender
                .emit_initial_udp_noise_async(dial.remote, dial.deadline, dial.cancel)
                .await
                .map_err(platform_error)?;
            return Ok(PreparedTransportInputs::Shared { transport, sender });
        }
        #[cfg(feature = "udp-relay")]
        if let Some(detour) = dial.platform.detour_dialer() {
            let authority = dial.platform.network_authority().clone();
            let open_deadline = if client.protocol.is_dns()
                && let Some(ct) = dial.platform.connect_timeout()
            {
                Instant::now()
                    .checked_add(ct)
                    .map_or(dial.deadline, |d| dial.deadline.min(d))
            } else {
                dial.deadline
            };
            let open = if let Some(domain) = &dial.detour_domain {
                let target = weneed_routing_core::Destination::new(
                    weneed_routing_core::Network::Udp,
                    weneed_routing_core::Host::Domain(domain.clone()),
                    dial.remote.port(),
                );
                detour
                    .open_quinn_udp_destination(
                        target,
                        dial.remote,
                        open_deadline,
                        dial.cancel,
                        authority,
                    )
                    .await
            } else {
                detour
                    .open_quinn_udp_socket(dial.remote, open_deadline, dial.cancel, authority)
                    .await
            };
            let (abstract_sock, lease) = open.map_err(platform_error)?;
            return Ok(PreparedTransportInputs::Detour {
                abstract_sock,
                lease,
            });
        }
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(hopping) = client.hopping.as_ref() {
            let initial_dest = weneed_quic_transport::sample_hop_destination(dial.remote, hopping)
                .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
            let mut prep = queue
                .prepare_target(dial, initial_dest, purpose, true)
                .await
                .map_err(platform_error)?;
            prep.emit_initial_udp_noise()
                .await
                .map_err(platform_error)?;
            return Ok(PreparedTransportInputs::Hopping {
                initial_dest,
                prep,
                hopping,
            });
        }
        let mut prep = queue
            .prepare(dial, purpose, false)
            .await
            .map_err(platform_error)?;
        prep.emit_initial_udp_noise()
            .await
            .map_err(platform_error)?;
        Ok(PreparedTransportInputs::Direct {
            prep,
            _marker: std::marker::PhantomData,
        })
    }

    fn try_capacity(
        &self,
        request: &mut CapacityRequest,
    ) -> Result<ParentCapacity, VlessRawFailure> {
        let busy = || failure(Phase::Connect, Kind::Io(io::ErrorKind::WouldBlock));
        if request.waiting.is_some() || request.wait_window.is_some() {
            return Err(busy());
        }
        if let Some(permits) = request.granted.take() {
            return Ok(permits);
        }
        let live = Arc::clone(&self.live_capacity)
            .try_acquire_owned()
            .map_err(|_| busy())?;
        let Ok(transport) = Arc::clone(&self.capacity).try_acquire_owned() else {
            request.waiting = Some(live);
            return Err(busy());
        };
        Ok(ParentCapacity { live, transport })
    }

    async fn wait_transport(
        &self,
        live: OwnedSemaphorePermit,
    ) -> Result<ParentCapacity, VlessRawFailure> {
        self.tasks.counters().record_retirement_wait();
        let transport = Arc::clone(&self.capacity)
            .acquire_owned()
            .await
            .map_err(|_| failure(Phase::Connect, Kind::Cancelled))?;
        Ok(ParentCapacity { live, transport })
    }

    #[cfg(all(test, feature = "transport-quic"))]
    async fn reserve_capacity(&self) -> Result<ParentCapacity, VlessRawFailure> {
        let mut request = CapacityRequest::default();
        let result = self.try_capacity(&mut request);
        if let Some(live) = request.waiting.take() {
            return self.wait_transport(live).await;
        }
        result
    }

    fn reserve_window(
        &self,
        cost: u64,
        request: &mut CapacityRequest,
    ) -> Result<weneed_quic_transport::QuicMemoryGuard, VlessRawFailure> {
        let previous = request.previous.take();
        let mut denial = match self.memory_budget.reserve(cost) {
            Ok(guard) => return Ok(guard),
            Err(denied) => denied,
        };
        // Only a retry of the same dial can own this receipt. The predecessor
        // reserved exactly the same allowance. Never queue behind other users
        // or wait for a limit increase after a live configuration change.
        if let Some(mut released) = previous {
            match released.try_recv() {
                Ok(()) => match self.memory_budget.reserve(cost) {
                    Ok(guard) => return Ok(guard),
                    Err(denied) => denial = denied,
                },
                Err(oneshot::error::TryRecvError::Empty)
                    if cost.max(1) <= self.memory_budget.limit_bytes()
                        && self.memory_budget.used_bytes() <= self.memory_budget.limit_bytes() =>
                {
                    request.wait_window = Some(released);
                }
                Err(_) => {}
            }
        }
        request.denied = Some(denial);
        Err(failure(Phase::Connect, Kind::Platform(PlatformNetworkError::QuicMemoryLimit)))
    }

    // A hint for choosing between reuse and opening a transport. The atomic
    // reservation remains mandatory after every wake, even after a match.
    fn has_window_room(&self, cost: u64) -> bool {
        let limit = self.memory_budget.limit_bytes();
        limit == 0 || cost.max(1) <= limit.saturating_sub(self.memory_budget.used_bytes())
    }

    fn claim_replacement(
        &self,
        client: &Client,
        dial: &Dial<'_>,
        request: &mut CapacityRequest,
    ) -> bool {
        // A replacement can follow one already closing parent. A failed ECH
        // attempt has its own exclusive receipt and never takes this path.
        if request.tried_handoff || request.retry.is_some() || request.previous.is_some() {
            return false;
        }
        request.tried_handoff = true;
        request.wait_window = client.windows.claim(
            &self.memory_budget,
            self.tasks.counters(),
            client.memory_cost,
            &ParentRoute::from(dial),
        );
        request.wait_window.is_some()
    }

    fn claim_replacement_candidates(
        &self,
        client: &Client,
        dial: &Dial<'_>,
        ordered: &[DialCandidate],
        request: &mut CapacityRequest,
    ) -> bool {
        if request.tried_handoff || request.retry.is_some() || request.previous.is_some() {
            return false;
        }
        request.tried_handoff = true;
        for &candidate in ordered {
            let route = ParentRoute {
                remote: candidate.remote,
                detour_domain: dial.detour_domain.clone(),
                source: candidate.source,
                scope: dial.scope,
            };
            if let Some(wait) = client.windows.claim(
                &self.memory_budget,
                self.tasks.counters(),
                client.memory_cost,
                &route,
            ) {
                request.wait_window = Some(wait);
                return true;
            }
        }
        false
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal launch helper takes dial, client, xmux wait mode, shared-UDP eligibility, TLS config, capacity permits, and capacity request"
    )]
    async fn start_with_config(
        &self,
        dial: &Dial<'_>,
        client: &Client,
        wait_for_pool: bool,
        allow_shared_udp: bool,
        quinn_config: &quinn::ClientConfig,
        capacity: ParentCapacity,
        request: &mut CapacityRequest,
    ) -> Result<Arc<Parent>, VlessRawFailure> {
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let _ = wait_for_pool;
        let runtime = self.tasks.owner().await.ok_or_else(|| failure(Phase::Connect, Kind::Cancelled))?;
        #[cfg(feature = "transport-xhttp-h3")]
        let xmux = if let Some(pool) = client.native_xmux.as_ref() {
            let reserved = tokio::select! {
                biased;
                () = self.stop.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
                () = dial.cancel.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
                res = pool.new_parent(wait_for_pool) => res?,
            };
            Some(reserved)
        } else {
            None
        };
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        let memory_guard = self.reserve_window(client.memory_cost, request)?;
        let queue = self.ensure_prepare_queue(dial)?;
        let purpose = if client.protocol.is_dns() {
            PlatformNetworkPurpose::DnsQuicUdp
        } else {
            PlatformNetworkPurpose::VlessQuicUdp
        };
        let inputs = tokio::select! {
            biased;
            () = self.stop.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
            () = dial.cancel.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
            prepared = self.prepare_transport_inputs(dial, client, &queue, purpose, allow_shared_udp) => prepared?,
        };
        let launched = {
            let _entered = runtime.enter();
            let _owner = self.worker_lock();
            self.check_lifetime(dial)?;
            #[cfg(feature = "transport-xhttp-h3")]
            let mut shared_sender = None;
            let carrier = match inputs {
                #[cfg(feature = "transport-xhttp-h3")]
                PreparedTransportInputs::Shared { transport, sender } => {
                    shared_sender = Some(sender);
                    transport
                }
                #[cfg(feature = "udp-relay")]
                PreparedTransportInputs::Detour {
                    abstract_sock,
                    lease,
                } => {
                    let (socket, drivers) =
                        self.register_detour_socket(client, abstract_sock, lease)?;
                    ParentTransport::Dedicated { socket, drivers }
                }
                #[cfg(feature = "transport-xhttp-h3")]
                PreparedTransportInputs::Hopping {
                    initial_dest,
                    prep,
                    hopping,
                } => {
                    let (socket, drivers) = self.register_hopping_socket(
                        dial,
                        client,
                        prep,
                        initial_dest,
                        hopping,
                        &queue,
                        purpose,
                    )?;
                    ParentTransport::Dedicated { socket, drivers }
                }
                PreparedTransportInputs::Direct { prep, .. } => {
                    let (socket, drivers) = self.register_socket(
                        dial,
                        client,
                        prep,
                        #[cfg(feature = "transport-xhttp-h3")]
                        None,
                    )?;
                    ParentTransport::Dedicated { socket, drivers }
                }
            };
            self.launch(ParentLaunchArgs {
                dial,
                client,
                quinn_config,
                transport: carrier,
                capacity,
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                memory_guard: Some(memory_guard),
                #[cfg(feature = "transport-xhttp-h3")]
                xmux,
                #[cfg(feature = "transport-xhttp-h3")]
                shared_sender,
            })?
        };
        launched.await.map_err(|_| failure(Phase::Authentication, Kind::Internal))?
            .map_err(|failed| {
                request.previous = failed.released;
                failed.error
            })
    }

    #[cfg(feature = "transport-xhttp-h3")]
    async fn shared_transport(
        &self,
        dial: &Dial<'_>,
        client: &Client,
        queue: &Queue,
        purpose: PlatformNetworkPurpose,
    ) -> Result<ParentTransport, VlessRawFailure> {
        let mut roots = self.shared_roots.lock().await;
        roots.retain(|root| root.strong_count() != 0);
        let authority = dial.platform.network_authority();
        let scope = dial.scope.unwrap_or_else(|| authority.resolver_scope());
        if dial.scope.is_some() {
            authority.publish_resolution(scope, ()).map_err(admission_error)?;
        }
        if let Some(root) = roots.iter().filter_map(Weak::upgrade).find(|root| {
            root.ipv6 == dial.remote.is_ipv6() && root.source == dial.source
                && root.socket.lease.scope() == scope && !root.retired.is_cancelled()
                && authority.admit_follow_default(&root.socket.lease).is_ok()
        }) {
            return Ok(root.transport(dial.remote));
        }
        let prepared = queue.prepare(dial, purpose, true).await.map_err(platform_error)?;
        let runtime = self.tasks.owner().await.ok_or_else(|| failure(Phase::Connect, Kind::Cancelled))?;
        let _entered = runtime.enter();
        let _owner = self.worker_lock();
        self.check_lifetime(dial)?;
        let peers = SharedPeers::default();
        let (socket, drivers) = self.register_socket(dial, client, prepared, Some(peers.clone()))?;
        let root = Arc::new(SharedUdpRoot {
            socket,
            peers,
            ipv6: dial.remote.is_ipv6(),
            source: dial.source,
            retired: CancellationToken::new(),
            closed: CancellationToken::new(),
        });
        roots.push(Arc::downgrade(&root));
        let endpoint = root.socket.endpoint.clone();
        let lease = root.socket.lease.clone();
        let retired = root.retired.clone();
        let closed = RootCleanup(root.closed.clone());
        let close_code = client.protocol.close_code();
        let stop = self.stop.clone();
        let shutdown_deadline = Arc::clone(&self.shutdown_deadline);
        self.tasks.spawn(async move {
            let graceful = tokio::select! {
                biased;
                () = lease.cancelled_by(NetworkOwnerKind::QuicParent) => false,
                () = stop.cancelled() => true,
                () = retired.cancelled() => true,
            };
            Retirement {
                stop: &stop,
                shutdown: &shutdown_deadline,
                lease: &lease,
                graceful,
                endpoint_kind: "shared",
                close_deadline: None,
            }
            .close(&drivers, endpoint, close_code)
            .await;
            drop(closed);
        });
        Ok(root.transport(dial.remote))
    }

    fn check_lifetime(&self, dial: &Dial<'_>) -> Result<(), VlessRawFailure> {
        if self.stop.is_cancelled() || dial.cancel.is_cancelled() {
            return Err(failure(Phase::Connect, Kind::Cancelled));
        }
        if Instant::now() >= dial.deadline {
            return Err(failure(Phase::Connect, Kind::Deadline));
        }
        Ok(())
    }

    fn register_socket(
        &self,
        dial: &Dial<'_>,
        client: &Client,
        prepared: PreparedUdpSocket,
        #[cfg(feature = "transport-xhttp-h3")] peers: Option<SharedPeers>,
    ) -> Result<(ClientSocket, Arc<Tasks>), VlessRawFailure> {
        let (socket, lease, udp_noise, _) = prepared
            .register()
            .map_err(platform_error)?
            .into_parts_with_sync_udp_noise();
        let port = socket
            .local_addr()
            .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?
            .port();
        let authority = dial.platform.network_authority().clone();
        #[cfg(feature = "transport-xhttp-h3")]
        let (carrier, sock_noise) = match peers {
            Some(peers) => (
                UdpClientCarrier::shared_receiver(peers, authority, lease.clone()),
                None,
            ),
            None => (
                UdpClientCarrier::new(dial.remote, authority, lease.clone(), dial.scope),
                udp_noise,
            ),
        };
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let (carrier, sock_noise) = (
            UdpClientCarrier::new(dial.remote, authority, lease.clone(), dial.scope),
            udp_noise,
        );
        let drivers = Arc::new(Tasks::new(Arc::clone(self.tasks.counters())));
        let socket = Socket::new_with_udp_noise(
            socket,
            #[cfg(feature = "transport-quic")]
            client.protection.clone(),
            Some(carrier),
            sock_noise,
            Some(drivers.socket_tracker().guard()),
        );
        let abstract_socket =
            crate::quic_socket::wrap_abstract_udp_socket(socket.clone(), client.quic_general);
        let endpoint_config = if client.config.is_chrome_parrot() {
            quinn::EndpointConfig::chrome_parrot()
        } else {
            quinn::EndpointConfig::default()
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            abstract_socket,
            drivers.clone(),
        )
        .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
        Ok((
            ClientSocket {
                endpoint,
                socket: Some(socket),
                lease,
                port,
                #[cfg(feature = "transport-xhttp-h3")]
                _hopping_guard: None,
            },
            drivers,
        ))
    }

    #[cfg(feature = "udp-relay")]
    fn register_detour_socket(
        &self,
        client: &Client,
        abstract_socket: Arc<dyn quinn::AsyncUdpSocket>,
        lease: PathLease,
    ) -> Result<(ClientSocket, Arc<Tasks>), VlessRawFailure> {
        let port = abstract_socket.local_addr().map_or(0, |addr| addr.port());
        #[cfg(feature = "transport-quic")]
        let abstract_socket = if client.protection.is_enabled() {
            crate::quic_socket::ProtectedAsyncUdpSocket::new(
                abstract_socket,
                client.protection.clone(),
            ) as Arc<dyn quinn::AsyncUdpSocket>
        } else {
            abstract_socket
        };
        let drivers = Arc::new(Tasks::new(Arc::clone(self.tasks.counters())));
        let wrapped = drivers.socket_tracker().track_udp_socket(
            crate::quic_socket::wrap_abstract_udp_socket(abstract_socket, client.quic_general),
        );
        let endpoint_config = if client.config.is_chrome_parrot() {
            quinn::EndpointConfig::chrome_parrot()
        } else {
            quinn::EndpointConfig::default()
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            wrapped,
            drivers.clone(),
        )
        .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
        Ok((
            ClientSocket {
                endpoint,
                socket: None,
                lease,
                port,
                #[cfg(feature = "transport-xhttp-h3")]
                _hopping_guard: None,
            },
            drivers,
        ))
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[allow(
        clippy::too_many_arguments,
        reason = "hopping socket registration requires dial, client, socket, target, hopping plan, queue, and purpose"
    )]
    fn register_hopping_socket(
        &self,
        dial: &Dial<'_>,
        client: &Client,
        prepared: PreparedUdpSocket,
        initial_dest: SocketAddr,
        hopping: &weneed_config_adapter::NativeQuicHoppingPlan,
        queue: &Arc<Queue>,
        purpose: PlatformNetworkPurpose,
    ) -> Result<(ClientSocket, Arc<Tasks>), VlessRawFailure> {
        let (udp, lease, udp_noise, _) = prepared
            .register()
            .map_err(platform_error)?
            .into_parts_with_sync_udp_noise();
        let port = udp
            .local_addr()
            .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?
            .port();
        let authority = dial.platform.network_authority().clone();
        let carrier = UdpClientCarrier::new_hopping(authority.clone(), lease.clone(), dial.scope, false);
        let drivers = Arc::new(Tasks::new(Arc::clone(self.tasks.counters())));
        let tracker = drivers.socket_tracker();
        let initial_sock = Socket::new_with_udp_noise(
            udp,
            #[cfg(feature = "transport-quic")]
            client.protection.clone(),
            Some(carrier),
            udp_noise,
            Some(tracker.guard()),
        );
        let initial_abstract =
            crate::quic_socket::wrap_abstract_udp_socket(initial_sock.clone(), client.quic_general);

        let queue_weak = Arc::downgrade(queue);
        let platform = dial.platform.clone();
        let source = dial.source;
        #[cfg(feature = "transport-quic")]
        let protection = client.protection.clone();
        let quic_general = client.quic_general;
        let dialer: weneed_quic_transport::HopDialFn = Arc::new(move |next_dest| {
            let queue_weak = Weak::clone(&queue_weak);
            let platform = platform.clone();
            #[cfg(feature = "transport-quic")]
            let protection = protection.clone();
            let authority = authority.clone();
            let tracker = tracker.clone();
            Box::pin(async move {
                let Some(queue) = queue_weak.upgrade() else {
                    return Err(io::Error::other("hopping socket queue dropped"));
                };
                let hop_timeout = platform.connect_timeout().unwrap_or(HANDSHAKE_TIMEOUT);
                let mut prepared = queue
                    .prepare_parts(
                        platform,
                        next_dest,
                        source,
                        Instant::now() + hop_timeout,
                        None,
                        purpose,
                        true,
                    )
                    .await
                    .map_err(io::Error::other)?;
                prepared
                    .emit_initial_udp_noise()
                    .await
                    .map_err(io::Error::other)?;
                let (udp, lease, udp_noise, _) = prepared
                    .register()
                    .map_err(io::Error::other)?
                    .into_parts_with_sync_udp_noise();
                let carrier = UdpClientCarrier::new_hopping(authority, lease, None, true);
                let sock = Socket::new_with_udp_noise(
                    udp,
                    #[cfg(feature = "transport-quic")]
                    protection,
                    Some(carrier),
                    udp_noise,
                    Some(tracker.guard()),
                );
                Ok(crate::quic_socket::wrap_abstract_udp_socket(sock, quic_general))
            })
        });

        let hopping_sock = weneed_quic_transport::HoppingUdpSocket::new(
            dial.remote,
            initial_dest,
            initial_abstract,
            hopping.clone(),
            dialer,
        );
        let endpoint_config = if client.config.is_chrome_parrot() {
            quinn::EndpointConfig::chrome_parrot()
        } else {
            quinn::EndpointConfig::default()
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            Arc::clone(&hopping_sock) as Arc<dyn quinn::AsyncUdpSocket>,
            drivers.clone(),
        )
        .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
        Ok((
            ClientSocket {
                endpoint,
                socket: Some(initial_sock),
                lease,
                port,
                _hopping_guard: Some(HoppingCloseGuard(hopping_sock)),
            },
            drivers,
        ))
    }

    fn launch(
        &self,
        args: ParentLaunchArgs<'_>,
    ) -> Result<oneshot::Receiver<ParentResult>, VlessRawFailure> {
        let ParentLaunchArgs {
            dial,
            client,
            quinn_config,
            transport,
            capacity,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            memory_guard,
            #[cfg(feature = "transport-xhttp-h3")]
            xmux,
            #[cfg(feature = "transport-xhttp-h3")]
            shared_sender,
        } = args;
        // The caller holds the worker lock through registration and publication.
        let root = transport.socket();
        let port = root.port;
        let lease = root.lease.clone();
        let authority = dial.platform.network_authority().clone();
        let (connecting, socket) = connect_parent_transport(
            &transport,
            dial,
            client,
            quinn_config,
            #[cfg(feature = "transport-xhttp-h3")]
            shared_sender,
        )?;
        #[cfg(feature = "transport-xhttp-h3")]
        let completion = if matches!(&transport, ParentTransport::Shared { .. }) {
            connecting
                .as_ref()
                .ok()
                .map(quinn::Connecting::driver_completion)
        } else {
            None
        };
        let hs_timeout = if client.protocol.is_dns() {
            dial.platform
                .connect_timeout()
                .or_else(|| dial.platform.handshake_timeout())
                .unwrap_or(HANDSHAKE_TIMEOUT)
        } else {
            dial.platform
                .handshake_timeout()
                .unwrap_or(HANDSHAKE_TIMEOUT)
        };
        let local_addr = root
            .endpoint
            .local_addr()
            .ok()
            .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()));
        let (send, ready) = oneshot::channel();
        let counters = Arc::clone(self.tasks.counters());
        counters.record_local_port(port);
        self.tasks.spawn(run_parent_supervisor(
            connecting,
            socket,
            send,
            ParentSupervisorContext {
                transport,
                capacity,
                window_source: client.windows.source(
                    &self.memory_budget,
                    &counters,
                    client.memory_cost,
                    || ParentRoute::from(dial),
                ),
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                memory_guard,
                #[cfg(feature = "transport-xhttp-h3")]
                xmux,
                #[cfg(feature = "transport-xhttp-h3")]
                completion,
                stop: self.stop.clone(),
                shutdown_deadline: Arc::clone(&self.shutdown_deadline),
                cancel: dial.cancel.clone(),
                deadline: weneed_stream_transport::deadline::constrain_deadline(
                    dial.deadline,
                    Instant::now(),
                    hs_timeout,
                ),
                authority,
                lease,
                port,
                remote: dial.remote,
                detour_domain: dial.detour_domain.clone(),
                source: dial.source,
                local_addr,
                scope: dial.scope,
                protocol: client.protocol,
                max_streams_per_connection: client.max_streams_per_connection,
                tls_meta: client.tls_meta.clone(),
                counters,
            },
        ));
        Ok(ready)
    }
}

type ParentConnectAttempt = (
    Result<quinn::Connecting, quinn::ConnectError>,
    Option<Arc<Socket>>,
);

#[cfg_attr(
    not(feature = "transport-xhttp-h3"),
    allow(
        clippy::unnecessary_wraps,
        reason = "returns Result when transport-xhttp-h3 shared-socket path is enabled"
    )
)]
fn connect_parent_transport(
    transport: &ParentTransport,
    dial: &Dial<'_>,
    client: &Client,
    quinn_config: &quinn::ClientConfig,
    #[cfg(feature = "transport-xhttp-h3")] shared_sender: Option<Arc<Socket>>,
) -> Result<ParentConnectAttempt, VlessRawFailure>
{
    let root = transport.socket();
    let quic_sni = if client.name.is_empty() {
        Some(dial.remote.ip().to_string())
    } else {
        None
    };
    let quic_server_name = quic_sni.as_deref().unwrap_or(&client.name);
    #[cfg(feature = "transport-xhttp-h3")]
    if matches!(transport, ParentTransport::Shared { .. }) {
        let raw_sock = root
            .socket
            .as_ref()
            .ok_or_else(|| failure(Phase::Connect, Kind::Internal))?;
        let sender = match shared_sender {
            Some(sender) => sender,
            None => raw_sock
                .scoped_transmitter_with_udp_noise(
                    dial.remote,
                    dial.scope,
                    dial.platform.effective_udp_noise(false, None),
                )
                .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?,
        };
        return Ok((
            root.endpoint.connect_with_transmit_socket(
                quinn_config.clone(),
                dial.remote,
                quic_server_name,
                sender.clone(),
            ),
            Some(sender),
        ));
    }
    Ok((
        root.endpoint
            .connect_with(quinn_config.clone(), dial.remote, quic_server_name),
        root.socket.clone(),
    ))
}

enum PreparedTransportInputs<'a> {
    #[cfg(feature = "transport-xhttp-h3")]
    Shared {
        transport: ParentTransport,
        sender: Arc<Socket>,
    },
    #[cfg(feature = "udp-relay")]
    Detour {
        abstract_sock: Arc<dyn quinn::AsyncUdpSocket>,
        lease: PathLease,
    },
    #[cfg(feature = "transport-xhttp-h3")]
    Hopping {
        initial_dest: SocketAddr,
        prep: PreparedUdpSocket,
        hopping: &'a weneed_config_adapter::NativeQuicHoppingPlan,
    },
    Direct {
        prep: PreparedUdpSocket,
        _marker: std::marker::PhantomData<&'a ()>,
    },
}

struct ParentLaunchArgs<'a> {
    dial: &'a Dial<'a>,
    client: &'a Client,
    quinn_config: &'a quinn::ClientConfig,
    transport: ParentTransport,
    capacity: ParentCapacity,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    memory_guard: Option<weneed_quic_transport::QuicMemoryGuard>,
    #[cfg(feature = "transport-xhttp-h3")]
    xmux: Option<(
        Option<weneed_platform_net::connection_budget::ConnectionPermit>,
        native_h3_xmux::ParentLimits,
    )>,
    #[cfg(feature = "transport-xhttp-h3")]
    shared_sender: Option<Arc<Socket>>,
}

struct ParentSupervisorContext {
    transport: ParentTransport,
    capacity: ParentCapacity,
    window_source: Option<WindowSource<ParentRoute>>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    memory_guard: Option<weneed_quic_transport::QuicMemoryGuard>,
    #[cfg(feature = "transport-xhttp-h3")]
    xmux: Option<(
        Option<weneed_platform_net::connection_budget::ConnectionPermit>,
        native_h3_xmux::ParentLimits,
    )>,
    #[cfg(feature = "transport-xhttp-h3")]
    completion: Option<quinn::ConnectionDriverCompletion>,
    stop: CancellationToken,
    shutdown_deadline: Arc<OnceLock<Instant>>,
    cancel: CancellationToken,
    deadline: Instant,
    authority: crate::NetworkAuthority,
    lease: PathLease,
    port: u16,
    remote: SocketAddr,
    detour_domain: Option<weneed_routing_core::DomainName>,
    source: Option<IpAddr>,
    local_addr: Option<SocketAddr>,
    scope: Option<ResolverScope>,
    protocol: Protocol,
    max_streams_per_connection: u32,
    tls_meta: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionTemplate>,
    counters: Arc<Counters>,
}

#[cfg(feature = "transport-xhttp-h3")]
fn is_unexpected_h3_driver_close(end: &weneed_h3_transport::h3::error::ConnectionError) -> bool {
    use weneed_h3_transport::h3::{error::ConnectionError, quic::ConnectionErrorIncoming};

    if end.is_h3_no_error() {
        return false;
    }
    // Shared UDP root retirement or registry shutdown closes the QUIC endpoint
    // with H3_NO_ERROR before the parent supervisor may observe `stop`.
    // h3-quinn surfaces that local QUIC close as `Remote(Undefined(LocallyClosed))`,
    // whereas local HTTP/3 protocol violations produce `ConnectionError::Local`.
    !matches!(
        end,
        ConnectionError::Remote {
            0: ConnectionErrorIncoming::Undefined(error),
            ..
        } if matches!(
            error.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::LocallyClosed)
        )
    )
}

async fn supervise_established_parent(
    parent: &Arc<Parent>,
    #[cfg(feature = "transport-xhttp-h3")] driver: Option<Http3Driver>,
    authority: &crate::NetworkAuthority,
    scope: Option<ResolverScope>,
    protocol: Protocol,
    stop: &CancellationToken,
) -> bool {
    let http3_failed = async move {
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(mut driver) = driver {
            let end = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            if matches!(end, weneed_h3_transport::h3::error::ConnectionError::Timeout { .. })
                && parent.idle_timeout_confirmed()
            {
                return false;
            }
            return is_unexpected_h3_driver_close(&end);
        }
        std::future::pending::<bool>().await
    };
    let (graceful, driver_failed) = tokio::select! {
        biased;
        () = parent.aborted.cancelled() => (false, false),
        () = parent.lease.cancelled_by(NetworkOwnerKind::QuicParent) => (false, false),
        () = wait_for_scope_change(authority, scope.filter(|_| protocol.is_dns())) => (false, false),
        () = stop.cancelled() => (true, false),
        failed = http3_failed => (true, failed),
        _ = parent.conn.closed() => (true, false),
        () = wait_for_unexpected_dns_stream(&parent.conn, protocol) => (true, false),
        () = parent.retire_idle() => (true, false),
    };
    // A denied socket read can end Quinn before the lease's cancellation
    // notification reaches this supervisor. Use the authority decision here.
    let graceful = graceful && !parent.aborted.is_cancelled();
    let revoked = parent.lease.is_revoked();
    #[cfg(feature = "transport-xhttp-h3")]
    let driver_failed = driver_failed && !stop.is_cancelled();
    #[cfg(feature = "transport-xhttp-h3")]
    if graceful && protocol == Protocol::Http3 {
        // The QUIC close and the HTTP/3 driver may become ready together.
        // A local retirement or a peer's no-error close is a normal release.
        let failed = match parent.conn.close_reason() {
            Some(quinn::ConnectionError::ApplicationClosed(close)) => {
                !matches!(close.error_code.into_inner(), 0 | 0x100)
            }
            Some(quinn::ConnectionError::ConnectionClosed(close)) => {
                close.error_code != quinn::TransportErrorCode::NO_ERROR
            }
            // The endpoint driver exits on a refused physical socket read.
            // A peer close or a local H3 violation remains independently fatal.
            Some(quinn::ConnectionError::TransportError(error))
                if error.code == quinn::TransportErrorCode::INTERNAL_ERROR && revoked => false,
            Some(quinn::ConnectionError::LocallyClosed) | None => driver_failed,
            Some(quinn::ConnectionError::TimedOut) => driver_failed || !parent.idle_timeout_confirmed(),
            Some(_) => true,
        };
        if failed {
            parent.observe_h3_failure(driver_failed);
            parent.counters.record_h3_driver_failure();
        }
    }
    #[cfg(not(feature = "transport-xhttp-h3"))]
    let _ = driver_failed;
    // Wake stream waiters before a revoked path aborts the drivers. They cannot rely on the async close event.
    if parent.conn.close_reason().is_none() {
        parent.conn.close(protocol.close_code().into(), b"");
    }
    graceful && !revoked
}

struct ParentAuthEnv<'a> {
    stop: &'a CancellationToken,
    cancel: &'a CancellationToken,
    lease: &'a PathLease,
    authority: &'a crate::NetworkAuthority,
    scope: Option<ResolverScope>,
    deadline: Instant,
    protocol: Protocol,
}

async fn authenticate_parent_connection(
    connecting: Result<quinn::Connecting, quinn::ConnectError>,
    socket: Option<&Socket>,
    env: &ParentAuthEnv<'_>,
) -> Result<Handshake, VlessRawFailure> {
    let result = match connecting {
        Ok(connecting) => tokio::select! {
            biased;
            () = env.stop.cancelled() => Err(failure(Phase::Authentication, Kind::Cancelled)),
            () = env.cancel.cancelled() => Err(failure(Phase::Authentication, Kind::Cancelled)),
            () = env.lease.cancelled_by(NetworkOwnerKind::QuicParent) => Err(failure(Phase::Authentication, Kind::Cancelled)),
            () = wait_for_scope_change(env.authority, env.scope) => Err(admission_error(NetworkAdmissionError::StaleResolverScope)),
            () = tokio::time::sleep_until(env.deadline.into()) => Err(failure(Phase::Authentication, Kind::Deadline)),
            result = authenticate(connecting, env.protocol) => result,
        },
        Err(error) => Err(VlessRawFailure::io(Phase::Connect, &io::Error::other(error))),
    };
    let conn = result?;
    if let Some(s) = socket {
        s.publish_lease().map_err(admission_error)?;
    }
    Ok(conn)
}

async fn retire_parent_transport(
    transport: ParentTransport,
    protocol: Protocol,
    retirement: Retirement<'_>,
    #[cfg(feature = "transport-xhttp-h3")] completion: Option<quinn::ConnectionDriverCompletion>,
) {
    match transport {
        ParentTransport::Dedicated { socket, drivers } => {
            let ClientSocket { endpoint, .. } = socket;
            retirement
                .close(&drivers, endpoint, protocol.close_code())
                .await;
        }
        #[cfg(feature = "transport-xhttp-h3")]
        ParentTransport::Shared { root, peer } => {
            if let Some(completion) = completion
                && !completion.wait().await
            {
                root.retired.cancel();
                root.closed.cancelled().await;
            }
            drop(peer);
        }
    }
}

#[cfg(feature = "transport-xhttp-h3")]
type EstablishedParent = (Arc<Parent>, Option<Http3Driver>);
#[cfg(not(feature = "transport-xhttp-h3"))]
type EstablishedParent = Arc<Parent>;

fn build_established_parent(
    connection: Handshake,
    ctx: &mut ParentSupervisorContext,
    supervisor_done: watch::Receiver<bool>,
    #[cfg(feature = "transport-xhttp-h3")] pool_limits: Option<native_h3_xmux::ParentLimits>,
) -> EstablishedParent {
    let connection_id = ctx.counters.connection_established();
    #[cfg(feature = "transport-quic")]
    if matches!(ctx.protocol, Protocol::Vless { automatic_keep_alive: true }) {
        super::adapt_keep_alive(&connection.conn);
    }
    #[cfg(not(feature = "transport-xhttp-h3"))]
    let _ = (connection_id, ctx.port);
    #[cfg(feature = "transport-xhttp-h3")]
    let (driver, sender) = connection.http3.unzip();
    let peer_certs = connection
        .conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().ok());
    let tls_guard = match (&ctx.tls_meta, peer_certs.as_deref().map(Vec::as_slice)) {
        (Some(meta), certs) => Some(meta.capture(certs)),
        (None, Some(certs)) => weneed_tls_certs::raw_tls_config::min_cert_chain_not_after_unix_secs(certs)
            .map(|not_after| weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard {
                tls_auth_gen: None,
                client_cert_gen: None,
                cert_not_after_unix_secs: Some(not_after),
                ntp_clock: None,
            }),
        (None, None) => None,
    };
    let parent = Arc::new(Parent {
        conn: connection.conn,
        idle_entry: OnceLock::new(),
        tls_guard,
        remote: ctx.remote,
        detour_domain: ctx.detour_domain.take(),
        source: ctx.source,
        local_addr: ctx.local_addr,
        scope: ctx.scope,
        doq_fin_faults: SyncMutex::default(),
        lease: ctx.lease.clone(),
        counters: Arc::clone(&ctx.counters),
        #[cfg(feature = "transport-xhttp-h3")]
        ech_public_name: OnceLock::new(),
        #[cfg(feature = "transport-xhttp-h3")]
        local_port: ctx.port,
        #[cfg(feature = "transport-xhttp-h3")]
        connection_id,
        #[cfg(feature = "transport-xhttp-h3")]
        http3: sender.map(SyncMutex::new),
        #[cfg(feature = "transport-xhttp-h3")]
        native_xmux: pool_limits,
        max_streams_per_connection: ctx.max_streams_per_connection,
        aborted: CancellationToken::new(),
        supervisor_done,
        activity: watch::Sender::new(Activity {
            streams: 0,
            idle_until: Instant::now() + IDLE_GRACE,
            retired: false,
            #[cfg(feature = "transport-xhttp-h3")]
            admitted: 0,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_requests: 0,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_packet_writers: 0,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_posts: 0,
            #[cfg(feature = "transport-xhttp-h3")]
            parked: parked_carriers::Parked::default(),
        }),
    });
    #[cfg(all(feature = "transport-xhttp-h3", feature = "test-support"))]
    if parent.http3.is_some() {
        peer_probe::published(&parent);
    }
    #[cfg(feature = "transport-xhttp-h3")]
    {
        (parent, driver)
    }
    #[cfg(not(feature = "transport-xhttp-h3"))]
    {
        parent
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "parent supervisor owns the atomic authentication, supervision, transport retirement, and deterministic release handoff sequence"
)]
async fn run_parent_supervisor(
    connecting: Result<quinn::Connecting, quinn::ConnectError>,
    socket: Option<Arc<Socket>>,
    send: oneshot::Sender<ParentResult>,
    mut ctx: ParentSupervisorContext,
) {
    // Declared first so Drop runs last, after transport retirement, memory guard,
    // transport permit, and retiring counter are all completely released.
    let (done_tx, done_rx) = watch::channel(false);
    let _done = SupervisorDone(done_tx);

    let active = ConnectionGuard::new(Arc::clone(&ctx.counters));
    #[cfg(feature = "transport-xhttp-h3")]
    let (pool_permit, pool_limits) = match ctx.xmux.take() {
        Some((permit, limits)) => (permit, Some(limits)),
        None => (None, None),
    };
    // No Quinn connection exists when connect_with failed synchronously.
    if connecting.is_err() {
        drop(ctx.memory_guard.take());
    }
    let result = authenticate_parent_connection(
        connecting,
        socket.as_deref(),
        &ParentAuthEnv {
            stop: &ctx.stop,
            cancel: &ctx.cancel,
            lease: &ctx.lease,
            authority: &ctx.authority,
            scope: ctx.scope,
            deadline: ctx.deadline,
            protocol: ctx.protocol,
        },
    )
    .await;
    drop(socket);
    let mut handoff = None;
    let (graceful, close_deadline, failed) = match result {
        Ok(connection) if ctx.cancel.is_cancelled() || ctx.stop.is_cancelled() => {
            if connection.conn.close_reason().is_none() {
                connection.conn.close(ctx.protocol.close_code().into(), b"");
            }
            (false, None, Some((send, failure(Phase::Authentication, Kind::Cancelled))))
        }
        Ok(connection) => {
            #[cfg(feature = "transport-xhttp-h3")]
            let (parent, driver) =
                build_established_parent(connection, &mut ctx, done_rx, pool_limits);
            #[cfg(not(feature = "transport-xhttp-h3"))]
            let parent = build_established_parent(connection, &mut ctx, done_rx);
            if send.send(Ok(Arc::clone(&parent))).is_ok() {
                handoff = ctx
                    .window_source
                    .take()
                    .map(|source| source.publish(&parent.conn));
                let graceful = supervise_established_parent(
                    &parent,
                    #[cfg(feature = "transport-xhttp-h3")]
                    driver,
                    &ctx.authority,
                    ctx.scope,
                    ctx.protocol,
                    &ctx.stop,
                )
                .await;
                if let Some(window) = &handoff {
                    window.retire();
                }
                (graceful, parent.conn.close_deadline(), None)
            } else {
                // Caller dropped its wait before receiving the parent; retire immediately
                // without lingering in IDLE_GRACE.
                if parent.conn.close_reason().is_none() {
                    parent.conn.close(ctx.protocol.close_code().into(), b"");
                }
                (false, None, None)
            }
        }
        Err(error) => (false, None, Some((send, error))),
    };
    // No new requests can use this parent. Keep the transport permit until
    // its driver exits, including on the shared UDP completion path.
    let transport_permit = ctx.capacity.transport;
    // Window ownership follows the actual connection driver, even after
    // publication fails or the last application reference disappears.
    let window = ctx.memory_guard.take();
    drop(ctx.capacity.live);
    #[cfg(feature = "transport-xhttp-h3")]
    drop(pool_permit);
    drop(ctx.tls_meta);
    drop(ctx.cancel);
    drop(ctx.authority);
    let retiring = active.retire();
    let release = failed.map(|(reply, error)| {
        let (send, rx) = oneshot::channel();
        match reply.send(Err(ParentFailure {
            error,
            released: Some(rx),
        })) {
            Ok(()) | Err(_) => {}
        }
        send
    });
    retire_parent_transport(
        ctx.transport,
        ctx.protocol,
        Retirement {
            stop: &ctx.stop,
            shutdown: &ctx.shutdown_deadline,
            lease: &ctx.lease,
            graceful,
            endpoint_kind: if ctx.protocol.is_dns() { "dns" } else { "dedicated" },
            close_deadline,
        },
        #[cfg(feature = "transport-xhttp-h3")]
        ctx.completion,
    )
    .await;
    drop(window);
    drop(transport_permit);
    drop(retiring);
    if let Some(handoff) = handoff {
        handoff.released();
    }
    if let Some(release) = release {
        match release.send(()) {
            Ok(()) | Err(()) => {}
        }
    }
}

#[derive(Clone, Copy)]
enum QuicEchMode {
    #[cfg(feature = "transport-quic")]
    Quic,
    #[cfg(feature = "transport-xhttp-h3")]
    H3,
    Doq,
    #[cfg(feature = "transport-xhttp-h3")]
    Doh3,
}

#[derive(Clone)]
pub struct QuicEchConfig {
    prepared_ech: weneed_tls_certs::ech_client::PreparedClientEch,
    base_tls: Arc<rustls::ClientConfig>,
    transport: Arc<quinn::TransportConfig>,
    mode: QuicEchMode,
}

impl QuicEchConfig {
    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn h3(
        prepared_ech: weneed_tls_certs::ech_client::PreparedClientEch,
        base_tls: Arc<rustls::ClientConfig>,
        transport: Arc<quinn::TransportConfig>,
    ) -> Self {
        Self {
            prepared_ech,
            base_tls,
            transport,
            mode: QuicEchMode::H3,
        }
    }

    fn build_quinn_config(
        &self,
        mut tls_cfg: Arc<rustls::ClientConfig>,
    ) -> Result<quinn::ClientConfig, RawTlsConfigError> {
        if tls_cfg.client_hello_profile() == Some(rustls::client::ClientHelloProfile::Chrome133) {
            let tls_mut = Arc::make_mut(&mut tls_cfg);
            tls_mut.resumption = rustls::client::Resumption::disabled();
            tls_mut.enable_early_data = false;
        }
        let mut cfg = match self.mode {
            #[cfg(feature = "transport-quic")]
            QuicEchMode::Quic => {
                let crypto = QuicClientConfig::try_from(tls_cfg)
                    .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
                quinn::ClientConfig::new(Arc::new(crypto))
            }
            QuicEchMode::Doq => {
                let crypto = QuicClientConfig::try_from(tls_cfg)
                    .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
                quinn::ClientConfig::new(Arc::new(crypto))
            }
            #[cfg(feature = "transport-xhttp-h3")]
            QuicEchMode::H3 | QuicEchMode::Doh3 => {
                weneed_h3_transport::tls::client_config_from_tls(Arc::unwrap_or_clone(tls_cfg))
                    .map_err(|_| RawTlsConfigError::TlsConfiguration)?
            }
        };
        cfg.transport_config(Arc::clone(&self.transport));
        Ok(cfg)
    }
}

#[derive(Default)]
struct DnsPoolState {
    endpoint_locks: SyncMutex<HashMap<SocketAddr, Weak<Mutex<()>>>>,
    parents: SyncMutex<Vec<Weak<Parent>>>,
}

impl DnsPoolState {
    fn endpoint_lock(&self, remote: SocketAddr) -> Arc<Mutex<()>> {
        let mut locks = self
            .endpoint_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        locks.retain(|_, entry| entry.strong_count() > 0);
        if let Some(existing) = locks.get(&remote).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(remote, Arc::downgrade(&lock));
        lock
    }
}

pub struct Client {
    config: quinn::ClientConfig,
    name: String,
    #[cfg(feature = "transport-quic")]
    protection: PacketProtection,
    parents: Mutex<Vec<Weak<Parent>>>,
    dns_pool: DnsPoolState,
    windows: Arc<WindowHandoffs<ParentRoute>>,
    protocol: Protocol,
    #[cfg(feature = "transport-xhttp-h3")]
    native_xmux: Option<native_h3_xmux::NativeXmux>,
    #[cfg(feature = "transport-xhttp-h3")]
    hopping: Option<weneed_config_adapter::NativeQuicHoppingPlan>,
    quic_general: weneed_config_adapter::NativeQuicGeneralPlan,
    max_streams_per_connection: u32,
    memory_cost: u64,
    ech: Option<QuicEchConfig>,
    tls_meta: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionTemplate>,
}

/// A resolved QUIC peer socket address paired with its family-matched local bind source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DialCandidate {
    pub remote: SocketAddr,
    pub source: Option<IpAddr>,
}

pub struct Dial<'a> {
    pub platform: &'a PlatformNetwork,
    pub remote: SocketAddr,
    pub detour_domain: Option<weneed_routing_core::DomainName>,
    pub source: Option<IpAddr>,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
    pub scope: Option<ResolverScope>,
}

impl Dial<'_> {
    fn order_candidates(&self, candidates: &[DialCandidate]) -> Vec<DialCandidate> {
        let primary = DialCandidate {
            remote: self.remote,
            source: self.source,
        };
        if self.detour_domain.is_some() || candidates.is_empty() {
            return vec![primary];
        }
        let raw_addrs: Vec<SocketAddr> = candidates.iter().map(|cand| cand.remote).collect();
        let ip_strategy = self
            .platform
            .outbound_dial()
            .and_then(|cfg| cfg.ip_strategy);
        let selected = crate::dial_failover::select_failover_socket_addrs_with_strategy(
            &raw_addrs,
            ip_strategy,
        );
        let mut ordered = Vec::with_capacity(selected.len());
        for addr in selected {
            let source = candidates
                .iter()
                .find(|cand| canonical_socket_addr(cand.remote) == addr)
                .and_then(|cand| cand.source);
            ordered.push(DialCandidate {
                remote: addr,
                source,
            });
        }
        if ordered.is_empty() {
            ordered.push(primary);
        }
        ordered
    }
}

#[derive(PartialEq)]
struct ParentRoute {
    remote: SocketAddr,
    detour_domain: Option<weneed_routing_core::DomainName>,
    source: Option<IpAddr>,
    scope: Option<ResolverScope>,
}

impl From<&Dial<'_>> for ParentRoute {
    fn from(dial: &Dial<'_>) -> Self {
        Self {
            remote: dial.remote,
            detour_domain: dial.detour_domain.clone(),
            source: dial.source,
            scope: dial.scope,
        }
    }
}

#[cfg(feature = "transport-quic")]
pub struct Established {
    pub stream: Stream,
    pub lease: PathLease,
    pub alpn: Option<String>,
    pub tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
}

impl Client {
    /// Prepares a VLESS QUIC client with default general QUIC settings.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if TLS, ECH, or packet protection setup fails.
    #[cfg(feature = "transport-quic")]
    pub fn prepare(
        plan: &QuicPlan,
        tls: &RawTlsClientPlan,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_quic(plan, tls, weneed_config_adapter::NativeQuicGeneralPlan::default())
    }

    /// Prepares a VLESS QUIC client with explicit general QUIC settings.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if TLS, ECH, or packet protection setup fails.
    #[cfg(feature = "transport-quic")]
    pub fn prepare_with_quic(
        plan: &QuicPlan,
        tls: &RawTlsClientPlan,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_quic_limits(
            plan,
            tls,
            quic,
            weneed_config_adapter::GeneralQuicLimits::default(),
        )
    }

    /// Prepares a VLESS QUIC client with explicit general QUIC settings and resource limits.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if TLS, ECH, or packet protection setup fails.
    #[cfg(feature = "transport-quic")]
    pub fn prepare_with_quic_limits(
        plan: &QuicPlan,
        tls: &RawTlsClientPlan,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        limits: weneed_config_adapter::GeneralQuicLimits,
    ) -> Result<Self, VlessRawPrepareError> {
        let tls_error = VlessRawPrepareError::TlsConfiguration;
        let protection = PacketProtection::new(plan);
        if !protection.is_valid() {
            return Err(VlessRawPrepareError::Unsupported(
                "invalid QUIC packet protection key",
            ));
        }
        let tls_prepared = weneed_tls_certs::raw_tls_config::prepared_client_meta(tls).map_err(tls_error)?;
        let tls_meta = Some(tls_prepared.session_template());
        let mut tls_config = tls_prepared.config;
        let chrome_parrot =
            tls.fingerprint() == Some(weneed_config_adapter::BrowserFingerprint::Chrome133);
        Arc::make_mut(&mut tls_config).resumption = rustls::client::Resumption::disabled();
        if chrome_parrot {
            Arc::make_mut(&mut tls_config).enable_early_data = false;
        }
        let ech = weneed_tls_certs::ech_client::PreparedClientEch::prepare_raw(tls, None, true, false)
            .map_err(tls_error)?;
        let effective_quic = weneed_config_adapter::NativeQuicGeneralPlan {
            gso: quic.gso && plan.gso(),
            ..quic
        };
        let (mut transport_cfg, window_cost) =
            super::transport_config_with_quic_plan(false, plan, effective_quic, limits, 0);
        transport_cfg.chrome_parrot(chrome_parrot);
        let transport = Arc::new(transport_cfg);
        let quic_ech = ech.map(|prepared_ech| QuicEchConfig {
            prepared_ech,
            base_tls: Arc::clone(&tls_config),
            transport: Arc::clone(&transport),
            mode: QuicEchMode::Quic,
        });
        let config = QuicClientConfig::try_from(tls_config)
            .map_err(|_| tls_error(RawTlsConfigError::TlsConfiguration))?;
        let mut config = quinn::ClientConfig::new(Arc::new(config));
        config.transport_config(transport);
        let memory_cost = if config.is_chrome_parrot() {
            plan.windows().proxy_windows(false, limits)
                .reservation(true, weneed_config_adapter::QuicDatagrams::Disabled)
        } else {
            window_cost
        };
        Ok(Self {
            config,
            name: tls.server_name().to_owned(),
            protection,
            parents: Mutex::new(Vec::new()),
            dns_pool: DnsPoolState::default(),
            windows: Arc::default(),
            protocol: Protocol::Vless { automatic_keep_alive: plan.automatic_keep_alive() },
            #[cfg(feature = "transport-xhttp-h3")]
            native_xmux: None,
            #[cfg(feature = "transport-xhttp-h3")]
            hopping: None,
            quic_general: effective_quic,
            max_streams_per_connection: plan.max_streams_per_connection(),
            memory_cost,
            ech: quic_ech,
            tls_meta,
        })
    }

    #[must_use]
    pub fn with_tls_meta(
        mut self,
        tls_meta: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionTemplate>,
    ) -> Self {
        self.tls_meta = tls_meta;
        self
    }

    #[must_use]
    pub fn with_quic_general(
        mut self,
        quic_general: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Self {
        self.quic_general = quic_general;
        self
    }

    #[must_use]
    pub fn with_memory_cost(mut self, memory_cost: u64) -> Self {
        self.memory_cost = memory_cost;
        self
    }

    #[cfg(all(
        test,
        feature = "transport-quic",
        feature = "transport-xhttp-h3",
        feature = "experimental-h3"
    ))]
    #[must_use]
    pub(crate) const fn memory_cost(&self) -> u64 {
        self.memory_cost
    }

    #[cfg(all(test, feature = "transport-quic"))]
    #[must_use]
    pub(crate) const fn quic_general(&self) -> weneed_config_adapter::NativeQuicGeneralPlan {
        self.quic_general
    }

    #[cfg(all(test, feature = "transport-quic"))]
    #[must_use]
    pub(crate) fn quinn_client_config(&self) -> &quinn::ClientConfig {
        &self.config
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn with_hopping(
        mut self,
        hopping: Option<weneed_config_adapter::NativeQuicHoppingPlan>,
    ) -> Self {
        self.hopping = hopping;
        self
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn h3_with_ech(
        config: quinn::ClientConfig,
        name: String,
        ech: Option<QuicEchConfig>,
    ) -> Self {
        Self {
            config,
            name,
            #[cfg(feature = "transport-quic")]
            protection: PacketProtection::unwrapped(),
            parents: Mutex::new(Vec::new()),
            dns_pool: DnsPoolState::default(),
            windows: Arc::default(),
            protocol: Protocol::Http3,
            native_xmux: None,
            hopping: None,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            max_streams_per_connection: 0,
            memory_cost: 0,
            ech,
            tls_meta: None,
        }
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn with_h3_xmux(
        mut self,
        config: weneed_config_adapter::NativeXmuxPlan,
        requests_per_flow: u32,
    ) -> Self {
        self.native_xmux = Some(native_h3_xmux::NativeXmux::new(config, requests_per_flow));
        self
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(crate) fn order_candidates(
        &self,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
    ) -> Vec<DialCandidate> {
        let uses_hopping_addresses = self
            .hopping
            .as_ref()
            .is_some_and(|hopping| !hopping.ips.is_empty());
        dial.order_candidates(if uses_hopping_addresses { &[] } else { candidates })
    }

    /// Dials or reuses a QUIC parent and opens a bidirectional stream for VLESS over QUIC.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if dialing, admission, or opening the bidirectional stream fails.
    #[cfg(feature = "transport-quic")]
    pub async fn dial(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
    ) -> Result<Established, VlessRawFailure> {
        self.dial_candidates(registry, dial, &[]).await
    }

    /// Dials or reuses a QUIC parent across family-interleaved candidates using QUIC Happy Eyeballs.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if dialing, admission, or opening the bidirectional stream fails.
    #[cfg(feature = "transport-quic")]
    pub async fn dial_candidates(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
    ) -> Result<Established, VlessRawFailure> {
        self.with_parent_candidates(registry, dial, candidates, Self::open)
            .await
    }

    /// Reserves a parent QUIC stream slot and invokes `open` within establishment deadlines.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if parent reservation, `open`, or establishment admission fails.
    pub async fn with_parent<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        open: impl AsyncFnOnce(StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        self.with_parent_mode_candidates(registry, dial, &[], false, open)
            .await
    }

    /// Reserves a parent QUIC stream slot for a secondary staggered Happy Eyeballs probe
    /// (e.g., `DoQ` / `DoH3` multi-IP racing) without recording a terminal `QuicMemoryBudget`
    /// rejection if memory admission fails while an earlier candidate is in flight.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if parent reservation, `open`, or establishment admission fails.
    pub async fn with_parent_staggered_probe<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        open: impl AsyncFnOnce(StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        self.with_parent_dns(registry, dial, true, open).await
    }

    /// Reserves a parent QUIC stream slot across candidates and invokes `open` within establishment deadlines.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if parent reservation, `open`, or establishment admission fails.
    pub async fn with_parent_candidates<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
        open: impl AsyncFnOnce(StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        self.with_parent_mode_candidates(registry, dial, candidates, false, open)
            .await
    }

    /// Reserves a parent QUIC stream slot in fixed or packet-flow mode and invokes `open`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if parent reservation, `open`, or establishment admission fails.
    pub async fn with_parent_mode<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        packet: bool,
        open: impl AsyncFnOnce(StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        self.with_parent_mode_candidates(registry, dial, &[], packet, open)
            .await
    }

    /// Reserves a parent QUIC stream slot across candidates in fixed or packet-flow mode and invokes `open`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if parent reservation, `open`, or establishment admission fails.
    pub async fn with_parent_mode_candidates<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
        packet: bool,
        open: impl AsyncFnOnce(StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        #[cfg(feature = "transport-xhttp-h3")]
        let ordered = self.order_candidates(dial, candidates);
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let ordered = dial.order_candidates(candidates);
        self.with_parent_mode_ordered(registry, dial, &ordered, packet, open)
            .await
    }

    pub(crate) async fn with_parent_mode_ordered<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        ordered: &[DialCandidate],
        packet: bool,
        open: impl AsyncFnOnce(StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        if self.protocol.is_dns() && !packet && ordered.len() <= 1 {
            return self.with_parent_dns(registry, dial, false, open).await;
        }
        // Cover cancellation before the first handshake, including the
        // parent table lock and a pending transport or window receipt.
        let _opening = self.ech.as_ref().and_then(|ech| ech.prepared_ech.begin_main_attempt());
        let admission = if packet { Admission::PacketFlow } else { Admission::Fixed };
        let authority = dial.platform.network_authority();
        let establish = async {
            let reservation = self
                .reserve_ordered(registry, dial, ordered, admission)
                .await?;
            let lease = reservation.parent.lease.clone();
            let stream = tokio::select! {
                biased;
                () = lease.cancelled_by(NetworkOwnerKind::QuicParent) => Err(failure(Phase::Connect, Kind::Cancelled)),
                result = open(reservation) => result,
            }?;
            // Quinn's driver takes its connection lock before the path guard.
            // Confirm admission separately from stream I/O.
            authority
                .with_establishment_admission(Some(&lease), dial.scope, || ())
                .map_err(admission_error)?;
            Ok(stream)
        };
        during_establishment(registry, dial, establish).await
    }

    /// Reserves paired upload/download HTTP/3 xmux reservations and invokes `open`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if native xmux is unconfigured, reserving either parent fails,
    /// `open` fails, or path admission fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub async fn with_h3_pair<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        packet: bool,
        open: impl AsyncFnOnce(StreamReservation, StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        self.with_h3_pair_candidates(registry, dial, &[], packet, open)
            .await
    }

    /// Reserves paired upload/download HTTP/3 xmux reservations across candidates and invokes `open`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if native xmux is unconfigured, reserving either parent fails,
    /// `open` fails, or path admission fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub async fn with_h3_pair_candidates<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
        packet: bool,
        open: impl AsyncFnOnce(StreamReservation, StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        let ordered = self.order_candidates(dial, candidates);
        let _opening = self.ech.as_ref().and_then(|ech| ech.prepared_ech.begin_main_attempt());
        let admission = if packet { Admission::PacketFlow } else { Admission::Fixed };
        let authority = dial.platform.network_authority();
        let establish = async {
            let xmux = self.native_xmux.as_ref().ok_or_else(|| failure(Phase::Connect, Kind::Internal))?;
            let (upload, download) = {
                // Keep the list locked across both admissions whenever a
                // second slot exists. A wait retains the upload reservation.
                let parents = xmux.parents.lock().await;
                let (upload, parents) = self
                    .reserve_locked(parents, registry, dial, &ordered, admission)
                    .await?;
                let download_ordered = prioritize_winning_candidate(&ordered, upload.candidate());
                let (download, _) = self
                    .reserve_locked(parents, registry, dial, &download_ordered, Admission::Fixed)
                    .await?;
                (upload, download)
            };
            let upload_path = upload.parent.lease.clone();
            let download_path = download.parent.lease.clone();
            let stream = tokio::select! {
                biased;
                () = upload_path.cancelled_by(NetworkOwnerKind::QuicParent) => Err(failure(Phase::Connect, Kind::Cancelled)),
                () = download_path.cancelled_by(NetworkOwnerKind::QuicParent) => Err(failure(Phase::Connect, Kind::Cancelled)),
                result = open(upload, download) => result,
            }?;
            for path in [&upload_path, &download_path] {
                authority.with_establishment_admission(Some(path), dial.scope, || ())
                    .map_err(admission_error)?;
            }
            Ok(stream)
        };
        during_establishment(registry, dial, establish).await
    }

    /// Reserves a continuation request slot on an HTTP/3 xmux parent.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if reservation or establishment admission fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub async fn reserve_h3_continuation(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
    ) -> Result<StreamReservation, VlessRawFailure> {
        self.reserve_h3_continuation_candidates(registry, dial, &[])
            .await
    }

    /// Reserves a continuation request slot on an HTTP/3 xmux parent across candidates.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if reservation or establishment admission fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub async fn reserve_h3_continuation_candidates(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        candidates: &[DialCandidate],
    ) -> Result<StreamReservation, VlessRawFailure> {
        let ordered = self.order_candidates(dial, candidates);
        self.reserve_h3_continuation_ordered(registry, dial, &ordered)
            .await
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(crate) async fn reserve_h3_continuation_ordered(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        ordered: &[DialCandidate],
    ) -> Result<StreamReservation, VlessRawFailure> {
        let _opening = self
            .ech
            .as_ref()
            .and_then(|ech| ech.prepared_ech.begin_main_attempt());
        during_establishment(registry, dial, async {
            let slot = self
                .reserve_ordered(registry, dial, ordered, Admission::PacketContinuation)
                .await?;
            dial.platform.network_authority()
                .with_establishment_admission(Some(&slot.parent.lease), dial.scope, || ())
                .map_err(admission_error)?;
            Ok(slot)
        }).await
    }

    async fn with_parent_dns<T>(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        is_staggered_probe: bool,
        open: impl AsyncFnOnce(StreamReservation) -> Result<T, VlessRawFailure>,
    ) -> Result<T, VlessRawFailure> {
        let _opening = self
            .ech
            .as_ref()
            .and_then(|ech| ech.prepared_ech.begin_main_attempt());
        let authority = dial.platform.network_authority();
        let establish = async {
            let reservation = self
                .reserve_dns(registry, dial, is_staggered_probe)
                .await?;
            let lease = reservation.parent.lease.clone();
            let stream = tokio::select! {
                biased;
                () = lease.cancelled_by(NetworkOwnerKind::QuicParent) => {
                    Err(failure(Phase::Connect, Kind::Cancelled))
                }
                result = open(reservation) => result,
            }?;
            authority
                .with_establishment_admission(Some(&lease), dial.scope, || ())
                .map_err(admission_error)?;
            Ok(stream)
        };
        during_establishment(registry, dial, establish).await
    }

    fn try_reuse_dns_parent(&self, dial: &Dial<'_>) -> Option<StreamReservation> {
        let authority = dial.platform.network_authority();
        let mut list = self
            .dns_pool
            .parents
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        list.retain(|entry| entry.strong_count() > 0);
        list.iter().filter_map(Weak::upgrade).find_map(|parent| {
            if parent.remote == dial.remote
                && parent.source == dial.source
                && parent.detour_domain == dial.detour_domain
                && parent.scope == dial.scope
                && parent.conn.close_reason().is_none()
                && !parent.retire_if_tls_stale()
                && authority.admit_follow_default(&parent.lease).is_ok()
            {
                parent.reserve(Admission::Fixed)
            } else {
                None
            }
        })
    }

    async fn reserve_dns(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        is_staggered_probe: bool,
    ) -> Result<StreamReservation, VlessRawFailure> {
        let ep_lock = self.dns_pool.endpoint_lock(dial.remote);
        let mut guard = ep_lock.lock().await;
        let mut request = CapacityRequest::default();
        loop {
            if let Some(slot) = self.try_reuse_dns_parent(dial) {
                return Ok(slot);
            }
            let result = if is_staggered_probe {
                registry
                    .start_for_race(dial, self, false, true, &mut request)
                    .await
            } else {
                registry.start(dial, self, false, &mut request).await
            };
            match result {
                Ok(parent) => {
                    let slot = parent
                        .reserve(Admission::Fixed)
                        .ok_or_else(|| failure(Phase::Connect, Kind::Cancelled))?;
                    let mut list = self
                        .dns_pool
                        .parents
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    list.retain(|entry| entry.strong_count() > 0);
                    list.push(Arc::downgrade(&parent));
                    return Ok(slot);
                }
                Err(error) => {
                    if !is_staggered_probe
                        && let Some(live) = request.waiting.take()
                    {
                        drop(guard);
                        request.granted = Some(registry.wait_transport(live).await?);
                        guard = ep_lock.lock().await;
                        continue;
                    }
                    if !is_staggered_probe
                        && let Some(released) = request.wait_window.take()
                    {
                        drop(guard);
                        registry.tasks.counters().record_retirement_wait();
                        registry.memory_budget.record_wait();
                        released
                            .await
                            .map_err(|_| failure(Phase::Connect, Kind::Cancelled))?;
                        guard = ep_lock.lock().await;
                        continue;
                    }
                    if let Some(released) = request.previous.take() {
                        match released.await {
                            Ok(()) | Err(_) => {}
                        }
                    }
                    if !is_staggered_probe
                        && error.kind == Kind::Platform(PlatformNetworkError::QuicMemoryLimit)
                        && let Some(denial) = request.denied
                    {
                        registry.memory_budget.record_rejection(
                            denial,
                            self.protocol.label(),
                            "client",
                            dial.platform.outbound_tag(),
                        );
                    }
                    return Err(error);
                }
            }
        }
    }

    async fn reserve_ordered(
        &self,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        ordered: &[DialCandidate],
        admission: Admission,
    ) -> Result<StreamReservation, VlessRawFailure> {
        let parents = self.parent_list().lock().await;
        let (slot, _) = self
            .reserve_locked(parents, registry, dial, ordered, admission)
            .await?;
        Ok(slot)
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(crate) fn check_parent_identity(
        &self,
        slot: &StreamReservation,
        main: Option<&StreamReservation>,
    ) -> Result<(), VlessRawFailure> {
        let name = slot.parent.ech_public_name.get().map(AsRef::as_ref);
        if let Some(gate) = self
            .ech
            .as_ref()
            .and_then(|ech| ech.prepared_ech.paired_identity())
            && (!gate.matches_authenticated(name)
                || main.is_some_and(|other| {
                    other.parent.ech_public_name.get().map(AsRef::as_ref) != name
                }))
        {
            return Err(VlessRawFailure::tls(
                Phase::Authentication,
                &io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "XHTTP pooled ECH identity changed",
                ),
            ));
        }
        Ok(())
    }

    fn parent_list(&self) -> &Mutex<Vec<Weak<Parent>>> {
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(xmux) = &self.native_xmux {
            return &xmux.parents;
        }
        &self.parents
    }

    async fn reserve_locked<'a>(
        &'a self,
        mut parents: ParentList<'a>,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        ordered: &[DialCandidate],
        admission: Admission,
    ) -> Result<(StreamReservation, ParentList<'a>), VlessRawFailure> {
        let mut request = CapacityRequest::default();
        loop {
            let result = self
                .try_reserve(&mut parents, registry, dial, ordered, admission, &mut request)
                .await;
            if let Some(live) = request.waiting.take()
                && result.is_err()
            {
                // A retiring transport may need several PTOs. Leave the list
                // available to healthy parents and repeat selection on wake.
                drop(parents);
                request.granted = Some(registry.wait_transport(live).await?);
                parents = self.parent_list().lock().await;
            } else if let Some(released) = request.wait_window.take()
                && result.is_err()
            {
                drop(parents);
                registry.tasks.counters().record_retirement_wait();
                registry.memory_budget.record_wait();
                // during_establishment bounds this wait by the original dial
                // deadline, cancellation, scope invalidation and shutdown.
                released
                    .await
                    .map_err(|_| failure(Phase::Connect, Kind::Cancelled))?;
                parents = self.parent_list().lock().await;
            } else {
                // A matching handoff, ECH retry or xmux fallback can recover a failed
                // reservation. Count only a terminal failure of this admission.
                if let Err(error) = &result
                    && error.kind == Kind::Platform(PlatformNetworkError::QuicMemoryLimit)
                    && let Some(denial) = request.denied
                {
                    registry.memory_budget.record_rejection(
                        denial, self.protocol.label(), "client", dial.platform.outbound_tag(),
                    );
                }
                return result.map(|slot| {
                    // Register only after a successful stream reservation. A dial
                    // awaiting its first grant cannot be retired as an idle parent.
                    registry.record_client(&slot.parent);
                    (slot, parents)
                });
            }
        }
    }

    async fn try_reserve(
        &self,
        parents: &mut Vec<Weak<Parent>>,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        ordered: &[DialCandidate],
        admission: Admission,
        request: &mut CapacityRequest,
    ) -> Result<StreamReservation, VlessRawFailure> {
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(xmux) = &self.native_xmux {
            return self
                .reserve_h3_parent(xmux, parents, registry, dial, ordered, admission, request)
                .await;
        }
        let authority = dial.platform.network_authority();
        parents.retain(|parent| parent.strong_count() > 0);
        let reusable = parents.iter().filter_map(Weak::upgrade).find_map(|parent| {
            if ordered
                .iter()
                .any(|cand| parent.remote == cand.remote && parent.source == cand.source)
                && parent.detour_domain == dial.detour_domain
                && (!self.protocol.is_dns() || parent.scope == dial.scope)
                && parent.conn.close_reason().is_none()
                && !parent.retire_if_tls_stale()
                && authority.admit_follow_default(&parent.lease).is_ok()
            {
                parent.reserve(admission)
            } else {
                None
            }
        });
        let reservation = if let Some(reservation) = reusable {
            reservation
        } else {
            let parent = registry
                .start_candidates(dial, ordered, self, false, request)
                .await?;
            let reservation = parent
                .reserve(admission)
                .ok_or_else(|| failure(Phase::Connect, Kind::Cancelled))?;
            parents.push(Arc::downgrade(&parent));
            reservation
        };
        Ok(reservation)
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[allow(
        clippy::too_many_arguments,
        reason = "HTTP/3 parent reservation requires xmux policy, parent list, registry, dial, ordered candidates, admission, and capacity request"
    )]
    async fn reserve_h3_parent(
        &self,
        xmux: &native_h3_xmux::NativeXmux,
        parents: &mut Vec<Weak<Parent>>,
        registry: &ClientRegistry,
        dial: &Dial<'_>,
        ordered: &[DialCandidate],
        admission: Admission,
        request: &mut CapacityRequest,
    ) -> Result<StreamReservation, VlessRawFailure> {
        parents.retain(|parent| parent.strong_count() > 0);
        let authority = dial.platform.network_authority();
        let mut reusable = parents
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|parent| {
                ordered
                    .iter()
                    .any(|cand| parent.remote == cand.remote && parent.source == cand.source)
                    && parent.detour_domain == dial.detour_domain
                    && parent.scope == dial.scope
                    && parent.conn.close_reason().is_none()
                    && !parent.retire_if_tls_stale()
                    && authority.admit_follow_default(&parent.lease).is_ok()
            })
            .filter_map(|parent| parent.available_flows(admission).map(|flows| (flows, parent)))
            .collect::<Vec<_>>();
        reusable.sort_by_key(|(flows, _)| *flows);
        if (reusable.is_empty()
            || (registry.capacity.available_permits() != 0
                && registry.has_window_room(self.memory_cost)))
            && xmux.prefer_new(reusable.first().map(|(flows, _)| *flows))?
        {
            match registry
                .start_candidates(dial, ordered, self, false, request)
                .await
            {
                Ok(parent) => return Self::publish_h3_parent(parents, &parent, admission),
                Err(error)
                    if matches!(error.kind, Kind::Io(io::ErrorKind::WouldBlock)
                        | Kind::Platform(PlatformNetworkError::OutboundSocketLimit
                            | PlatformNetworkError::QuicMemoryLimit))
                        && !reusable.is_empty() => {}
                Err(error) => return Err(error),
            }
        }
        for (_, parent) in reusable {
            if let Some(reservation) = parent.reserve(admission) {
                return Ok(reservation);
            }
        }
        let parent = registry
            .start_candidates(
                dial,
                ordered,
                self,
                admission == Admission::PacketContinuation,
                request,
            )
            .await?;
        Self::publish_h3_parent(parents, &parent, admission)
    }

    #[cfg(feature = "transport-xhttp-h3")]
    fn publish_h3_parent(
        parents: &mut Vec<Weak<Parent>>,
        parent: &Arc<Parent>,
        admission: Admission,
    ) -> Result<StreamReservation, VlessRawFailure> {
        parents.push(Arc::downgrade(parent));
        parent
            .reserve(admission)
            .ok_or_else(|| failure(Phase::Connect, Kind::Cancelled))
    }

    #[cfg(feature = "transport-quic")]
    async fn open(reservation: StreamReservation) -> Result<Established, VlessRawFailure> {
        let parent = &reservation.parent;
        let (send, recv) = parent
            .conn
            .open_bi()
            .await
            .map_err(|error| quic_error(Phase::Connect, error))?;
        let alpn = parent
            .conn
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok())
            .and_then(|data| {
                data.protocol
                    .map(|protocol| protocol.escape_ascii().to_string())
            });
        let lease = parent.lease.clone();
        let tls_guard = parent.tls_guard.clone();
        let stream = Stream {
            send,
            recv,
            _reservation: Some(reservation.opened()),
        };
        Ok(Established {
            stream,
            lease,
            alpn,
            tls_guard,
        })
    }
}

async fn during_establishment<T>(
    registry: &ClientRegistry,
    dial: &Dial<'_>,
    establish: impl Future<Output = Result<T, VlessRawFailure>>,
) -> Result<T, VlessRawFailure> {
    let authority = dial.platform.network_authority();
    tokio::select! {
        biased;
        () = registry.stop.cancelled() => Err(failure(Phase::Connect, Kind::Cancelled)),
        () = dial.cancel.cancelled() => Err(failure(Phase::Connect, Kind::Cancelled)),
        () = wait_for_scope_change(authority, dial.scope) => Err(admission_error(NetworkAdmissionError::StaleResolverScope)),
        () = tokio::time::sleep_until(dial.deadline.into()) => Err(failure(Phase::Connect, Kind::Deadline)),
        result = establish => result,
    }
}

pub struct PreparedDnsQuic {
    config: quinn::ClientConfig,
    name: String,
    protocol: Protocol,
    identity: [u8; 32],
    ech: Option<QuicEchConfig>,
    quic_general: weneed_config_adapter::NativeQuicGeneralPlan,
    memory_cost: u64,
    tls_meta: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionTemplate>,
}

impl PreparedDnsQuic {
    /// Prepares a DNS-over-QUIC client configuration with default QUIC settings.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if client TLS, ECH, or QUIC crypto configuration fails.
    pub fn doq(tls: &RawTlsClientPlan) -> Result<Self, RawTlsConfigError> {
        Self::doq_with_quic(tls, weneed_config_adapter::NativeQuicGeneralPlan::default())
    }

    /// Prepares a DNS-over-QUIC client configuration with explicit general QUIC settings.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if client TLS, ECH, or QUIC crypto configuration fails.
    pub fn doq_with_quic(
        tls: &RawTlsClientPlan,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, RawTlsConfigError> {
        Self::doq_with_quic_limits(
            tls,
            quic,
            weneed_config_adapter::GeneralQuicLimits::default(),
        )
    }

    /// Prepares a DNS-over-QUIC client configuration with explicit QUIC settings and resource limits.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if client TLS, ECH, or QUIC crypto configuration fails.
    pub fn doq_with_quic_limits(
        tls: &RawTlsClientPlan,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        limits: weneed_config_adapter::GeneralQuicLimits,
    ) -> Result<Self, RawTlsConfigError> {
        let (tls_prepared, identity) = weneed_tls_certs::raw_tls_config::prepared_dns_client_meta(tls)?;
        let tls_meta = Some(tls_prepared.session_template());
        let mut tls_config = tls_prepared.config;
        let chrome_parrot =
            tls.fingerprint() == Some(weneed_config_adapter::BrowserFingerprint::Chrome133);
        Arc::make_mut(&mut tls_config).enable_early_data = false;
        if chrome_parrot {
            Arc::make_mut(&mut tls_config).resumption = rustls::client::Resumption::disabled();
        }
        let ech = weneed_tls_certs::ech_client::PreparedClientEch::prepare_raw(tls, None, true, true)?;
        let resolved = weneed_config_adapter::EffectiveQuicWindows::dns(true, false, limits);
        let mut transport = quinn::TransportConfig::default();
        // One stream of each type lets the supervisor detect a peer protocol violation.
        transport
            .max_concurrent_bidi_streams(1u32.into())
            .max_concurrent_uni_streams(1u32.into());
        weneed_quic_transport::apply_windows(&mut transport, resolved)
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0)
            .enable_segmentation_offload(quic.gso);
        transport.chrome_parrot(chrome_parrot);
        let transport = Arc::new(transport);
        let quic_ech = ech.map(|prepared_ech| QuicEchConfig {
            prepared_ech,
            base_tls: Arc::clone(&tls_config),
            transport: Arc::clone(&transport),
            mode: QuicEchMode::Doq,
        });
        let config =
            QuicClientConfig::try_from(tls_config).map_err(|_| RawTlsConfigError::TlsConfiguration)?;
        let mut config = quinn::ClientConfig::new(Arc::new(config));
        config.transport_config(transport);
        let memory_cost = resolved.reservation(
            config.is_chrome_parrot(), weneed_config_adapter::QuicDatagrams::Disabled,
        );
        Ok(Self {
            config,
            name: tls.server_name().to_owned(),
            protocol: Protocol::Doq,
            identity,
            ech: quic_ech,
            quic_general: quic,
            memory_cost,
            tls_meta,
        })
    }

    /// Prepares a DNS-over-HTTP/3 client configuration with default QUIC settings.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if client TLS, ECH, or QUIC crypto configuration fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn doh3(tls: &RawTlsClientPlan) -> Result<Self, RawTlsConfigError> {
        Self::doh3_with_quic(tls, weneed_config_adapter::NativeQuicGeneralPlan::default())
    }

    /// Prepares a DNS-over-HTTP/3 client configuration with explicit general QUIC settings.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if client TLS, ECH, or QUIC crypto configuration fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn doh3_with_quic(
        tls: &RawTlsClientPlan,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, RawTlsConfigError> {
        Self::doh3_with_quic_limits(
            tls,
            quic,
            weneed_config_adapter::GeneralQuicLimits::default(),
        )
    }

    /// Prepares a DNS-over-HTTP/3 client configuration with explicit QUIC settings and resource limits.
    ///
    /// # Errors
    /// Returns [`RawTlsConfigError`] if client TLS, ECH, or QUIC crypto configuration fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn doh3_with_quic_limits(
        tls: &RawTlsClientPlan,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        limits: weneed_config_adapter::GeneralQuicLimits,
    ) -> Result<Self, RawTlsConfigError> {
        let (tls_prepared, identity) = weneed_tls_certs::raw_tls_config::prepared_dns_client_meta(tls)?;
        let tls_meta = Some(tls_prepared.session_template());
        let mut tls_config = tls_prepared.config;
        let chrome_parrot =
            tls.fingerprint() == Some(weneed_config_adapter::BrowserFingerprint::Chrome133);
        if chrome_parrot {
            let tls_mut = Arc::make_mut(&mut tls_config);
            tls_mut.resumption = rustls::client::Resumption::disabled();
            tls_mut.enable_early_data = false;
        }
        let ech = weneed_tls_certs::ech_client::PreparedClientEch::prepare_raw(tls, None, true, false)?;
        let resolved = weneed_config_adapter::EffectiveQuicWindows::dns(false, false, limits);
        let mut transport = quinn::TransportConfig::default();
        weneed_quic_transport::apply_windows(&mut transport, resolved)
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0)
            .enable_segmentation_offload(quic.gso);
        transport.chrome_parrot(chrome_parrot);
        let transport = Arc::new(transport);
        let quic_ech = ech.map(|prepared_ech| QuicEchConfig {
            prepared_ech,
            base_tls: Arc::clone(&tls_config),
            transport: Arc::clone(&transport),
            mode: QuicEchMode::Doh3,
        });
        let mut config =
            weneed_h3_transport::tls::client_config_from_tls(Arc::unwrap_or_clone(tls_config))
                .map_err(|_| RawTlsConfigError::TlsConfiguration)?;
        config.transport_config(transport);
        let memory_cost = resolved.reservation(
            config.is_chrome_parrot(), weneed_config_adapter::QuicDatagrams::Disabled,
        );
        Ok(Self {
            config,
            name: tls.server_name().to_owned(),
            protocol: Protocol::Doh3,
            identity,
            ech: quic_ech,
            quic_general: quic,
            memory_cost,
            tls_meta,
        })
    }

    #[must_use]
    pub const fn identity(&self) -> [u8; 32] {
        self.identity
    }

    #[cfg(all(
        test,
        feature = "transport-quic",
        feature = "transport-xhttp-h3",
        feature = "experimental-h3"
    ))]
    #[must_use]
    pub(crate) const fn memory_cost(&self) -> u64 {
        self.memory_cost
    }

    #[cfg(all(
        test,
        feature = "transport-quic",
        feature = "transport-xhttp-h3",
        feature = "experimental-h3"
    ))]
    #[must_use]
    pub(crate) fn quinn_client_config(&self) -> &quinn::ClientConfig {
        &self.config
    }

    #[must_use]
    pub fn client(&self) -> Client {
        Client {
            config: self.config.clone(),
            name: self.name.clone(),
            #[cfg(feature = "transport-quic")]
            protection: PacketProtection::unwrapped(),
            parents: Mutex::new(Vec::new()),
            dns_pool: DnsPoolState::default(),
            windows: Arc::default(),
            protocol: self.protocol,
            #[cfg(feature = "transport-xhttp-h3")]
            native_xmux: None,
            #[cfg(feature = "transport-xhttp-h3")]
            hopping: None,
            quic_general: self.quic_general,
            max_streams_per_connection: 0,
            memory_cost: self.memory_cost,
            ech: self.ech.clone(),
            tls_meta: self.tls_meta.clone(),
        }
    }
}

struct Parent {
    conn: quinn::Connection,
    idle_entry: OnceLock<idle::Entry<Parent>>,
    tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
    remote: SocketAddr,
    detour_domain: Option<weneed_routing_core::DomainName>,
    source: Option<IpAddr>,
    local_addr: Option<SocketAddr>,
    scope: Option<ResolverScope>,
    doq_fin_faults: SyncMutex<DoqFinFaults>,
    lease: PathLease,
    counters: Arc<Counters>,
    activity: watch::Sender<Activity>,
    #[cfg(feature = "transport-xhttp-h3")]
    ech_public_name: OnceLock<Box<str>>,
    #[cfg(feature = "transport-xhttp-h3")]
    local_port: u16,
    #[cfg(feature = "transport-xhttp-h3")]
    connection_id: usize,
    #[cfg(feature = "transport-xhttp-h3")]
    http3: Option<SyncMutex<crate::xhttp_h3_outbound::Sender>>,
    #[cfg(feature = "transport-xhttp-h3")]
    native_xmux: Option<native_h3_xmux::ParentLimits>,
    max_streams_per_connection: u32,
    aborted: CancellationToken,
    supervisor_done: watch::Receiver<bool>,
}

#[derive(Default)]
struct DoqFinFaults {
    consecutive: u8,
    total: u8,
}

#[derive(Clone, Copy)]
struct Activity {
    streams: usize,
    idle_until: Instant,
    retired: bool,
    #[cfg(feature = "transport-xhttp-h3")]
    admitted: u64,
    #[cfg(feature = "transport-xhttp-h3")]
    h3_requests: usize,
    #[cfg(feature = "transport-xhttp-h3")]
    h3_packet_writers: usize,
    #[cfg(feature = "transport-xhttp-h3")]
    h3_posts: usize,
    #[cfg(feature = "transport-xhttp-h3")]
    parked: parked_carriers::Parked,
}

impl Activity {
    fn idle(self) -> bool {
        let idle = self.streams == 0;
        #[cfg(feature = "transport-xhttp-h3")]
        let idle = idle && self.h3_requests == 0;
        idle
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    Fixed,
    PacketFlow,
    #[cfg(feature = "transport-xhttp-h3")]
    PacketContinuation,
}

impl Admission {
    #[cfg(feature = "transport-xhttp-h3")]
    fn has_packet(self) -> bool {
        self != Self::Fixed
    }
}

impl Parent {
    #[cfg(feature = "transport-xhttp-h3")]
    fn idle_deadline(&self) -> Instant {
        // Only XHTTP stops its automatic PINGs as soon as the last
        // request is released. DNS pools retain their existing grace.
        if self.native_xmux.is_some() && let Some(limit) = self.conn.idle_timeout() {
            return Instant::now() + IDLE_GRACE.min(limit / 2);
        }
        Instant::now() + IDLE_GRACE
    }

    async fn abort_unpublished(self: Arc<Self>, close_code: u32) {
        self.aborted.cancel();
        if self.conn.close_reason().is_none() {
            self.conn.close(close_code.into(), b"");
        }
        let mut done = self.supervisor_done.clone();
        drop(self);
        while !*done.borrow_and_update() {
            if done.changed().await.is_err() {
                break;
            }
        }
    }

    fn is_tls_stale(&self) -> bool {
        self.tls_guard
            .as_ref()
            .is_some_and(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard::is_stale)
    }

    fn retire_if_tls_stale(&self) -> bool {
        if !self.is_tls_stale() {
            return false;
        }
        self.activity.send_if_modified(|activity| {
            if activity.retired {
                false
            } else {
                activity.retired = true;
                true
            }
        });
        true
    }

    #[cfg(feature = "transport-xhttp-h3")]
    fn h3_peer_closing(&self) -> bool {
        self.http3.as_ref().is_some_and(|sender| {
            sender.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                .first_rejected_request().is_some()
        })
    }

    #[cfg(feature = "transport-xhttp-h3")]
    fn available_flows(&self, admission: Admission) -> Option<usize> {
        if self.retire_if_tls_stale() {
            return None;
        }
        let state = self.activity.borrow();
        if state.retired
            || self.h3_peer_closing()
            || self
                .native_xmux
                .as_ref()
                .is_some_and(|limits| !limits.allows(&state, admission))
        {
            return None;
        }
        Some(state.streams)
    }

    fn reserve(self: &Arc<Self>, admission: Admission) -> Option<StreamReservation> {
        if self.retire_if_tls_stale() {
            return None;
        }
        #[cfg(feature = "transport-xhttp-h3")]
        if self.h3_peer_closing() {
            return None;
        }
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let _ = admission;
        self.activity
            .send_if_modified(|activity| {
                // A failed concurrency check must not consume a request
                // reservation that only a published stream could release.
                if activity.retired
                    || (self.max_streams_per_connection > 0
                        && activity.streams >= self.max_streams_per_connection as usize)
                {
                    return false;
                }
                #[cfg(feature = "transport-xhttp-h3")]
                if let Some(limits) = &self.native_xmux {
                    if !limits.admit(activity, admission) {
                        return false;
                    }
                } else if self.http3.is_some() && activity.streams >= H3_LOGICAL_SESSIONS_PER_PARENT
                {
                    return false;
                }
                #[cfg(feature = "transport-xhttp-h3")]
                activity.parked.busy();
                activity.streams += 1;
                true
            })
            .then(|| StreamReservation {
                parent: Arc::clone(self),
                opened: None,
                #[cfg(feature = "transport-xhttp-h3")]
                h3: self.native_xmux.as_ref().map(|limits| limits.stream_slots(self, admission)),
            })
    }

    async fn retire_idle(&self) {
        let mut changes = self.activity.subscribe();
        #[cfg(feature = "transport-xhttp-h3")]
        let automatic = self.native_xmux.as_ref()
            .filter(|limits| limits.automatic_keep_alive)
            .map(|_| weneed_quic_transport::runtime::automatic_interval(
                weneed_xhttp::xhttp_h3_config::H3_KEEP_ALIVE_INTERVAL,
                self.conn.idle_timeout(),
            ));
        #[cfg(feature = "transport-xhttp-h3")]
        let mut protecting = false;
        loop {
            let state = *changes.borrow_and_update();
            #[cfg(feature = "transport-xhttp-h3")]
            if self.native_xmux.is_some() && state.only_empty_carriers() {
                self.witness_idle();
            }
            #[cfg(feature = "transport-xhttp-h3")]
            if let Some(interval) = automatic {
                let active = !state.only_empty_carriers();
                if protecting != active {
                    self.conn.set_keep_alive_interval(active.then_some(interval));
                    protecting = active;
                }
            }
            #[cfg(feature = "transport-xhttp-h3")]
            if state.h3_requests == 0
                && self.activity.send_if_modified(|current| {
                        if current.h3_requests == 0 && (self.native_xmux.is_some() || current.streams == 0)
                            && (self.h3_peer_closing()
                            || self
                                .native_xmux
                                .as_ref()
                                .is_some_and(native_h3_xmux::ParentLimits::exhausted))
                        {
                            current.retired = true;
                            true
                        } else {
                            false
                        }
                    })
            {
                return;
            }
            if state.idle() {
                tokio::select! {
                    _ = changes.changed() => {}
                    () = tokio::time::sleep_until(state.idle_until.into()) => {
                        if self.activity.send_if_modified(|current| {
                            if current.idle() && current.idle_until <= Instant::now() {
                                current.retired = true;
                                return true;
                            }
                            false
                        }) { return; }
                    }
                }
            } else {
                let _ = changes.changed().await;
            }
        }
    }
}

pub struct StreamReservation {
    parent: Arc<Parent>,
    opened: Option<StreamGuard>,
    #[cfg(feature = "transport-xhttp-h3")]
    h3: Option<native_h3_xmux::StreamSlots>,
}

impl StreamReservation {
    #[cfg(feature = "transport-xhttp-h3")]
    pub(crate) fn observe_h3_parent(&self, facts: &crate::vless_raw_state::RawSessionFacts) {
        if let Some(slots) = &self.h3 {
            slots.track_mux(facts, &self.parent);
        }
        facts.observe_parent(|| {
            let parent = Arc::downgrade(&self.parent);
            move || {
                parent.upgrade().is_some_and(|parent| {
                    if parent.is_tls_stale()
                        || parent.lease.is_revoked()
                        || parent.conn.close_reason().is_some()
                        || parent.h3_peer_closing()
                    {
                        return false;
                    }
                    let state = parent.activity.borrow();
                    !state.retired && parent.native_xmux.as_ref()
                        .is_none_or(|limits| limits.permits_carrier_reuse(&state))
                })
            }
        });
    }

    #[must_use]
    pub fn connection(&self) -> &quinn::Connection {
        &self.parent.conn
    }

    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.parent.local_addr
    }

    #[must_use]
    pub fn remote(&self) -> SocketAddr {
        self.parent.remote
    }

    #[must_use]
    pub fn source(&self) -> Option<IpAddr> {
        self.parent.source
    }

    #[must_use]
    pub fn candidate(&self) -> DialCandidate {
        DialCandidate {
            remote: self.parent.remote,
            source: self.parent.source,
        }
    }

    pub fn record_doq_fin(&self, received: bool) {
        let close = {
            let mut health = self
                .parent
                .doq_fin_faults
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if received {
                health.consecutive = 0;
                return;
            }
            health.consecutive = health.consecutive.saturating_add(1);
            health.total = health.total.saturating_add(1);
            health.consecutive >= 2 || health.total >= 8
        };
        if close {
            self.parent.conn.close(
                DOQ_PROTOCOL_ERROR.into(),
                b"repeated missing DNS response FIN",
            );
        }
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(crate) fn submit_h3_get(&mut self) {
        #[cfg(feature = "test-support")]
        self.parent.counters.observe_h3_get();
        self.submit_h3_request();
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub fn submit_h3_request(&mut self) {
        if let Some(slots) = self.h3.as_mut() {
            slots.submit();
        }
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub fn take_h3_packet_writer(&mut self) -> Option<H3PacketWriter> {
        self.h3.as_mut().and_then(|slots| slots.writer.take())
    }

    #[must_use]
    pub fn opened(mut self) -> Self {
        self.opened.get_or_insert_with(|| StreamGuard::new(Arc::clone(&self.parent.counters)));
        self
    }

    /// Returns a cloned HTTP/3 request sender for this reserved parent connection.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if this parent connection is not configured for HTTP/3.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn h3_sender(&self) -> Result<crate::xhttp_h3_outbound::Sender, VlessRawFailure> {
        let sender = self
            .parent
            .http3
            .as_ref()
            .ok_or_else(|| failure(Phase::Connect, Kind::Internal))?;
        Ok(sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone())
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn local_port(&self) -> u16 {
        self.parent.local_port
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn connection_id(&self) -> usize {
        self.parent.connection_id
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn lease(&self) -> &PathLease {
        &self.parent.lease
    }
}

impl Drop for StreamReservation {
    fn drop(&mut self) {
        drop(self.opened.take());
        self.parent.activity.send_modify(|activity| {
            #[cfg(feature = "transport-xhttp-h3")]
            if let (Some(h3), Some(limits)) = (&mut self.h3, &self.parent.native_xmux) {
                h3.release(limits, activity);
            }
            activity.streams -= 1;
            if activity.streams == 0 {
                #[cfg(feature = "transport-xhttp-h3")]
                let deadline = self.parent.idle_deadline();
                #[cfg(not(feature = "transport-xhttp-h3"))]
                let deadline = Instant::now() + IDLE_GRACE;
                activity.idle_until = deadline;
            }
        });
    }
}

fn failure(phase: Phase, kind: Kind) -> VlessRawFailure {
    VlessRawFailure::new(phase, kind)
}

fn quic_error(phase: Phase, error: quinn::ConnectionError) -> VlessRawFailure {
    VlessRawFailure::io(phase, &error.into())
}

fn platform_error(error: PlatformNetworkError) -> VlessRawFailure {
    failure(Phase::Connect, Kind::Platform(error))
}

fn admission_error(error: NetworkAdmissionError) -> VlessRawFailure {
    platform_error(PlatformNetworkError::NetworkAdmission(error))
}

async fn wait_for_scope_change(authority: &crate::NetworkAuthority, scope: Option<ResolverScope>) {
    if let Some(scope) = scope {
        authority.wait_for_scope_invalidation(scope).await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(all(test, feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[path = "../unit_tests/chrome_quic_parrot_tests.rs"]
mod chrome_quic_parrot_tests;

#[cfg(all(
    test,
    feature = "transport-quic",
    feature = "transport-xhttp-h3",
    feature = "experimental-h3"
))]
#[path = "../unit_tests/quic_window_autotune_tests.rs"]
mod quic_window_autotune_tests;
