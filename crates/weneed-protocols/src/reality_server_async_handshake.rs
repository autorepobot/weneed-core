// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Readiness-owned Reality server handshake. The task uniquely owns both
//! sockets; only owned pure authentication/configuration/TLS state enters the
//! fixed CPU owner. Fallback moves the original target and complete prefix.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use weneed_config_adapter::{RealityServerPlan, RealityTargetPlan};
use weneed_reality_server_flight::{CancellationToken, FallbackReader, FlightError,
    TLS13_MAX_CIPHERTEXT_PAYLOAD, UndecidedTargetFlight};
use weneed_reality_server::{ClientHelloAccumulator, ClientHelloProgress, ParsedClientHello};
use weneed_reality_server_runtime::{DeadlineError, FlightPhase, HandshakeFit, PhaseBudget,
    RealityServerFallbackLimits, RealityServerRuntime, RuntimeError, TlsRecordBoundary};
use rustls::ServerConnection;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream as TokioTcpStream;
use weneed_routing_core::{Destination, DnsResolverId, DomainName, Host, Network, ResolveQuery};

use crate::platform_network::OutboundSocket;
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver, TlsBoundaryObserver};
use crate::reality_async::RustlsAsyncStream;
use crate::reality_server_async_buffer::{BufferKind, BufferLease, OwnedClientWire, RealityHandshakeBufferState};
use crate::reality_server_async_cpu::RealityCpuHandle;
use crate::reality_server_async_observe::{
    REALITY_DEST_WARN_LOG_INTERVAL, RealityPreHandoffFailureStage, RealityServerAsyncObserver,
};
use crate::server_network::ServerNetwork;

/// TTL for cached dynamic DNS answers on REALITY domain `dest` targets.
pub const REALITY_TARGET_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Minimum interval between forced DNS cache invalidations triggered by `dest`
/// dial failures, preventing DNS lookup storms when `dest` is genuinely down.
pub const REALITY_TARGET_DNS_REQUERY_DEBOUNCE: Duration = Duration::from_secs(2);

/// Upper bound on distinct IP attempts per REALITY dynamic `dest` dial so
/// backup/dual-stack IPs and fresh DNS answers are tried without amplifying storms.
pub const MAX_REALITY_TARGET_DIAL_ATTEMPTS: usize = 4;

#[derive(Debug, Default)]
pub struct RealityTargetDnsCache {
    resolved_at: Option<Instant>,
    last_invalidated_at: Option<Instant>,
    addrs: Vec<IpAddr>,
}

impl RealityTargetDnsCache {
    fn cached_addrs_at(&self, now: Instant, ttl: Duration) -> Option<Vec<IpAddr>> {
        if self.addrs.is_empty() {
            return None;
        }
        let resolved_at = self.resolved_at?;
        (now.saturating_duration_since(resolved_at) < ttl).then(|| self.addrs.clone())
    }

    fn store_at(&mut self, now: Instant, addrs: Vec<IpAddr>) {
        if !addrs.is_empty() {
            self.resolved_at = Some(now);
            self.addrs = addrs;
        }
    }

    fn invalidate_on_dial_failure_at(&mut self, now: Instant, debounce: Duration) -> bool {
        if self
            .last_invalidated_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < debounce)
        {
            return false;
        }
        self.resolved_at = None;
        self.last_invalidated_at = Some(now);
        true
    }

    fn promote_addr(&mut self, winner: IpAddr) {
        let canonical = winner.to_canonical();
        if let Some(pos) = self.addrs.iter().position(|&ip| ip == canonical)
            && pos > 0
        {
            self.addrs.remove(pos);
            self.addrs.insert(0, canonical);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub enum RealityAsyncTargetEndpoint {
    #[default]
    RuntimeDefault,
    DynamicTcp {
        host: Box<str>,
        port: u16,
        domain_resolver: Option<DnsResolverId>,
        detour_index: Option<usize>,
        dns_cache: Arc<Mutex<RealityTargetDnsCache>>,
    },
    #[cfg(unix)]
    Unix { path: Box<str> },
    #[cfg(not(unix))]
    UnixUnsupported,
}

impl RealityAsyncTargetEndpoint {
    #[must_use]
    pub fn from_plan(plan: &RealityServerPlan) -> Option<Self> {
        match plan.target() {
            RealityTargetPlan::Unix { path, .. } => {
                #[cfg(unix)]
                {
                    Some(Self::Unix { path: path.clone() })
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    Some(Self::UnixUnsupported)
                }
            }
            RealityTargetPlan::Tcp { host, port }
                if plan.detour_index().is_some()
                    || plan.domain_resolver().is_some()
                    || host.parse::<IpAddr>().is_err() =>
            {
                Some(Self::DynamicTcp {
                    host: host.as_str().into(),
                    port: *port,
                    domain_resolver: plan.domain_resolver(),
                    detour_index: plan.detour_index(),
                    dns_cache: Arc::new(Mutex::new(RealityTargetDnsCache::default())),
                })
            }
            RealityTargetPlan::Tcp { .. } => None,
        }
    }

    fn describe_for_log(&self, runtime_fallback: SocketAddr) -> String {
        match self {
            Self::RuntimeDefault => runtime_fallback.to_string(),
            Self::DynamicTcp { host, port, .. } => format!("{host}:{port}"),
            #[cfg(unix)]
            Self::Unix { path } => format!("unix:{path}"),
            #[cfg(not(unix))]
            Self::UnixUnsupported => "unix:unsupported".to_owned(),
        }
    }
}

pub enum RealityTargetIo {
    Tcp(OutboundSocket<TokioTcpStream>),
    DetourTcp {
        stream: OutboundSocket<TokioTcpStream>,
        _lease: crate::PathLease,
    },
    #[cfg(unix)]
    Unix {
        stream: tokio::net::UnixStream,
        _lease: crate::PathLease,
    },
}

impl RealityTargetIo {
    pub fn peer_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr().ok(),
            Self::DetourTcp { stream, .. } => stream.peer_addr().ok(),
            #[cfg(unix)]
            Self::Unix { .. } => None,
        }
    }
}

impl AsyncRead for RealityTargetIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::DetourTcp { stream, .. } => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix { stream, .. } => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RealityTargetIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::DetourTcp { stream, .. } => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix { stream, .. } => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::DetourTcp { stream, .. } => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix { stream, .. } => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::DetourTcp { stream, .. } => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix { stream, .. } => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub struct RealityAsyncHandshakeContext {
    pub runtime: Arc<RealityServerRuntime>,
    pub network: Arc<ServerNetwork>,
    pub cpu: RealityCpuHandle,
    pub cancellation: CancellationToken,
    pub observer: RawServerAsyncObserver,
    pub reality_observer: Option<RealityServerAsyncObserver>,
    pub buffers: Arc<RealityHandshakeBufferState>,
    pub target_endpoint: RealityAsyncTargetEndpoint,
    pub proxy_endpoints: Option<(Option<SocketAddr>, SocketAddr)>,
    pub vision_flow_override: bool,
}

impl RealityAsyncHandshakeContext {
    pub fn new(
        runtime: Arc<RealityServerRuntime>,
        network: Arc<ServerNetwork>,
        cpu: RealityCpuHandle,
        cancellation: CancellationToken,
        observer: RawServerAsyncObserver,
        buffers: Arc<RealityHandshakeBufferState>,
    ) -> Self {
        Self {
            runtime,
            network,
            cpu,
            cancellation,
            observer,
            reality_observer: None,
            buffers,
            target_endpoint: RealityAsyncTargetEndpoint::RuntimeDefault,
            proxy_endpoints: None,
            vision_flow_override: false,
        }
    }

    #[must_use]
    pub fn with_reality_observer(mut self, reality_observer: RealityServerAsyncObserver) -> Self {
        self.reality_observer = Some(reality_observer);
        self
    }

    #[must_use]
    pub fn with_target_endpoint(mut self, target_endpoint: RealityAsyncTargetEndpoint) -> Self {
        self.target_endpoint = target_endpoint;
        self
    }

    #[must_use]
    pub const fn with_proxy_endpoints(
        mut self,
        proxy_endpoints: Option<(Option<SocketAddr>, SocketAddr)>,
    ) -> Self {
        self.proxy_endpoints = proxy_endpoints;
        self
    }

    #[must_use]
    pub const fn with_vision_flow_override(mut self, vision_flow_override: bool) -> Self {
        self.vision_flow_override = vision_flow_override;
        self
    }
}

pub use weneed_xhttp::hooks::AuthenticatedRealityServerProof;

pub struct RealityAuthenticatedAsyncHandoff<C = TokioTcpStream> {
    stream: Box<RustlsAsyncStream<ServerConnection, ObservedAsyncIo<C>>>,
    cancellation: CancellationToken,
    proof: AuthenticatedRealityServerProof,
    boundary: TlsBoundaryObserver,
}

impl<C> RealityAuthenticatedAsyncHandoff<C> {
    #[must_use]
    pub fn into_parts(self) -> (RustlsAsyncStream<ServerConnection, ObservedAsyncIo<C>>,
        CancellationToken, AuthenticatedRealityServerProof, TlsBoundaryObserver) {
        (*self.stream, self.cancellation, self.proof, self.boundary)
    }
}

pub struct RealityAsyncFallbackPrefix {
    reader: FallbackReader<io::Empty>,
    lease: BufferLease,
}

impl RealityAsyncFallbackPrefix {
    #[cfg(test)]
    #[must_use]
    pub fn replay_bytes_remaining(&self) -> usize { self.reader.replay_bytes_remaining() }

    /// Builds a retained fallback prefix fixture for unit tests.
    ///
    /// # Panics
    /// Panics if `wire` does not fit the fixed test `FlightLimits` or cannot transition to fallback.
    #[cfg(test)]
    pub fn retained_prefix_for_test(wire: &[u8], state: &Arc<RealityHandshakeBufferState>) -> Self {
        use weneed_reality_server_flight::{FlightLifetime, FlightLimits};
        use std::time::Duration;
        let now = Instant::now();
        let lifetime = FlightLifetime::new(now + Duration::from_secs(30), CancellationToken::new());
        let mut flight = UndecidedTargetFlight::new(FlightLimits::new(1024, 4, 1024, 2).unwrap(), lifetime);
        flight.ingest_at(now, wire).unwrap();
        let mut lease = BufferLease::new(state, BufferKind::TargetReplay);
        lease.set(flight.replay_bytes_retained(), 0);
        let (reader, _) = flight.into_fallback_at(now, io::empty()).unwrap().into_parts();
        Self { reader, lease }
    }
}

impl Read for RealityAsyncFallbackPrefix {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let result = self.reader.read(output);
        self.lease.set(self.reader.replay_bytes_remaining(), 0);
        result
    }
}

struct RealityFallbackAsyncHandoffInner<C> {
    client: ObservedAsyncIo<C>,
    target: ObservedAsyncIo<RealityTargetIo>,
    prefix: RealityAsyncFallbackPrefix,
    cancellation: CancellationToken,
    fallback_limits: RealityServerFallbackLimits,
    fallback_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

pub struct RealityFallbackAsyncHandoff<C = TokioTcpStream> {
    inner: Box<RealityFallbackAsyncHandoffInner<C>>,
}

impl<C> RealityFallbackAsyncHandoff<C> {
    #[must_use]
    pub fn into_parts(self) -> (ObservedAsyncIo<C>, ObservedAsyncIo<RealityTargetIo>,
        RealityAsyncFallbackPrefix, CancellationToken) {
        let inner = *self.inner;
        (inner.client, inner.target, inner.prefix, inner.cancellation)
    }

    #[must_use]
    pub(crate) fn into_relay_parts(
        self,
    ) -> (
        ObservedAsyncIo<C>,
        ObservedAsyncIo<RealityTargetIo>,
        RealityAsyncFallbackPrefix,
        CancellationToken,
        RealityServerFallbackLimits,
        Option<tokio::sync::OwnedSemaphorePermit>,
    ) {
        let inner = *self.inner;
        (
            inner.client,
            inner.target,
            inner.prefix,
            inner.cancellation,
            inner.fallback_limits,
            inner.fallback_permit,
        )
    }

    #[must_use]
    pub fn fallback_limits(&self) -> RealityServerFallbackLimits {
        self.inner.fallback_limits
    }
}

pub enum RealityAsyncHandshakeOutcome<C = TokioTcpStream> {
    Authenticated(RealityAuthenticatedAsyncHandoff<C>),
    Fallback(RealityFallbackAsyncHandoff<C>),
}

/// Runs one async Reality server handshake over a Tokio TCP stream.
///
/// # Errors
/// Returns [`RuntimeError`] on TCP configuration, deadline/cancellation, target dial/observation, or TLS error.
pub async fn handshake(client: TokioTcpStream, accepted_at: Instant,
    context: RealityAsyncHandshakeContext) -> Result<RealityAsyncHandshakeOutcome<TokioTcpStream>, RuntimeError> {
    handshake_with_prefix(client, &[], accepted_at, context).await
}

/// Runs one async Reality server handshake with pre-buffered `ClientHello` bytes.
///
/// # Errors
/// Returns [`RuntimeError`] on TCP configuration, deadline/cancellation, target dial/observation, or TLS error.
pub async fn handshake_with_prefix(client: TokioTcpStream, initial_wire: &[u8],
    accepted_at: Instant, mut context: RealityAsyncHandshakeContext)
    -> Result<RealityAsyncHandshakeOutcome<TokioTcpStream>, RuntimeError> {
    client.set_nodelay(true).map_err(|source| io_error("enabling Reality TCP_NODELAY", source))?;
    if context.proxy_endpoints.is_none() {
        let verified_client = client.peer_addr().ok();
        let route_local = client
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        context.proxy_endpoints = Some((verified_client, route_local));
    }
    Box::pin(handshake_generic_with_prefix(client, initial_wire, accepted_at, context)).await
}

async fn forward_client_hello_to_target(
    target: &mut ObservedAsyncIo<RealityTargetIo>,
    runtime: &RealityServerRuntime,
    proxy_endpoints: Option<(Option<SocketAddr>, SocketAddr)>,
    wire: &[u8],
    observation_phase: &PhaseBudget,
) -> Result<(), RuntimeError> {
    with_budget(observation_phase, async {
        if runtime.proxy_protocol() > 0 {
            let (verified_client, route_local) = proxy_endpoints.unzip();
            let verified_client = verified_client.flatten();
            let dst = effective_proxy_dst(
                route_local,
                target.inner_ref().peer_socket_addr(),
                verified_client,
            );
            let encoded = crate::proxy_protocol::encode_proxy_protocol_header(
                runtime.proxy_protocol(),
                verified_client,
                dst,
            );
            if !encoded.bytes.is_empty() {
                target
                    .write_all(&encoded.bytes)
                    .await
                    .map_err(|source| io_error("writing PROXY protocol header to target", source))?;
            }
        }
        target
            .write_all(wire)
            .await
            .map_err(|source| io_error("writing ClientHello to target", source))?;
        target
            .flush()
            .await
            .map_err(|source| io_error("flushing ClientHello to target", source))
    })
    .await
}

fn allocate_replay_scratch() -> Result<Vec<u8>, RuntimeError> {
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(TLS13_MAX_CIPHERTEXT_PAYLOAD)
        .map_err(|_| RuntimeError::TargetFlight(FlightError::AllocationFailed))?;
    scratch.resize(TLS13_MAX_CIPHERTEXT_PAYLOAD, 0);
    Ok(scratch)
}

fn emit_reality_dest_warn(network: &ServerNetwork, message: &str) {
    if let Some(log) = network.log_runtime() {
        log.emit_runtime(
            weneed_config_adapter::NativeLogLevel::Warn,
            "inbound.reality",
            message,
        );
    } else {
        network
            .platform()
            .emit_runtime_warn("inbound.reality", message);
    }
}

fn emit_fallback_capacity_warn(
    observer: &RealityServerAsyncObserver,
    network: &ServerNetwork,
    target_endpoint: &RealityAsyncTargetEndpoint,
    runtime_target: SocketAddr,
) {
    let Some(suppressed) = observer
        .take_fallback_capacity_warn_emission(Instant::now(), REALITY_DEST_WARN_LOG_INTERVAL)
    else {
        return;
    };
    let target = target_endpoint.describe_for_log(runtime_target);
    let cap = observer.configured_fallback_limit().unwrap_or(0);
    let message = if suppressed > 0 {
        format!(
            "REALITY unauthenticated fallback rejected (limit {cap} reached) for target {target} (suppressed {suppressed} similar rejections in last 5s)"
        )
    } else {
        format!(
            "REALITY unauthenticated fallback rejected (limit {cap} reached) for target {target}"
        )
    };
    emit_reality_dest_warn(network, &message);
}

fn record_pre_handoff_error(
    reality_observer: Option<&RealityServerAsyncObserver>,
    network: &ServerNetwork,
    target_endpoint: &RealityAsyncTargetEndpoint,
    runtime_target: SocketAddr,
    stage: RealityPreHandoffFailureStage,
    error: &RuntimeError,
) {
    if matches!(error, RuntimeError::Deadline(DeadlineError::Cancelled { .. })) {
        return;
    }
    if let Some(observer) = reality_observer {
        observer.pre_handoff_failure(stage);
    }
    let stage_label = match stage {
        RealityPreHandoffFailureStage::TargetDial => "dial",
        RealityPreHandoffFailureStage::TargetObservation => "observation",
        RealityPreHandoffFailureStage::ClientHello | RealityPreHandoffFailureStage::OuterTls => {
            return;
        }
    };
    let suppressed = match reality_observer {
        Some(observer) => {
            let Some(suppressed) =
                observer.take_dest_warn_emission(Instant::now(), REALITY_DEST_WARN_LOG_INTERVAL)
            else {
                return;
            };
            suppressed
        }
        None => 0,
    };
    let target = target_endpoint.describe_for_log(runtime_target);
    let message = if suppressed > 0 {
        format!(
            "REALITY dest {stage_label} failed for target {target}: {error} (suppressed {suppressed} similar failures in last 5s)"
        )
    } else {
        format!("REALITY dest {stage_label} failed for target {target}: {error}")
    };
    emit_reality_dest_warn(network, &message);
}

/// Runs one async Reality server handshake over a generic async stream with optional prefix bytes.
///
/// # Errors
/// Returns [`RuntimeError`] on `ClientHello` capture, authentication, target dial/observation, deadline, or TLS failure.
#[allow(
    clippy::too_many_lines,
    reason = "Coordinates sequential Reality handshake phases while recording per-stage telemetry and rate-limited dest warnings"
)]
pub async fn handshake_generic_with_prefix<C: AsyncRead + AsyncWrite + Unpin + 'static>(
    client: C,
    initial_wire: &[u8],
    accepted_at: Instant,
    context: RealityAsyncHandshakeContext,
) -> Result<RealityAsyncHandshakeOutcome<C>, RuntimeError> {
    let RealityAsyncHandshakeContext {
        runtime,
        network,
        cpu,
        cancellation,
        observer,
        reality_observer,
        buffers,
        target_endpoint,
        proxy_endpoints,
        vision_flow_override,
    } = context;
    let reality_observer = reality_observer.or_else(|| observer.reality_observer());
    let runtime_target = runtime.target_address();
    let record_err = |stage: RealityPreHandoffFailureStage, error: RuntimeError| -> RuntimeError {
        record_pre_handoff_error(
            reality_observer.as_ref(),
            &network,
            &target_endpoint,
            runtime_target,
            stage,
            &error,
        );
        error
    };
    let lifetime = runtime
        .connection_lifetime_at(accepted_at, cancellation.clone())
        .map_err(|err| record_err(RealityPreHandoffFailureStage::ClientHello, err))?;
    // This snapshot precedes ClientHello capture, exactly as in sync accept.
    let unix_time = runtime
        .unix_time_now()
        .map_err(|err| record_err(RealityPreHandoffFailureStage::ClientHello, err))?;
    let (mut client, boundary_observer) = ObservedAsyncIo::client_tls(client, &observer);
    let client_phase = lifetime
        .phase_at(FlightPhase::ClientHello, Instant::now())
        .map_err(|err| record_err(RealityPreHandoffFailureStage::ClientHello, err))?;
    let client_hello_acc = runtime
        .client_hello_accumulator()
        .map_err(|err| record_err(RealityPreHandoffFailureStage::ClientHello, err))?;
    let (parsed, wire) =
        capture_client_hello(&mut client, initial_wire, client_hello_acc, &client_phase, &buffers)
            .await
            .map_err(|err| record_err(RealityPreHandoffFailureStage::ClientHello, err))?;

    // No new Authentication phase and no second ClientHello 3s limit. The
    // original next check would be TargetDial, used only as the total label.
    let auth_budget = lifetime.total_budget(FlightPhase::TargetDial);
    let (authenticated, wire) = cpu
        .authenticate(Arc::clone(&runtime), parsed, wire, unix_time, &auth_budget)
        .await
        .map_err(|err| record_err(RealityPreHandoffFailureStage::ClientHello, err))?;

    // Enforce unauthenticated fallback bulkhead BEFORE dialing `dest` so
    // scanner floods neither exhaust outbound sockets/WAF quotas on `dest`
    // nor starve authenticated proxy users.
    let fallback_permit = if authenticated.is_none() {
        if let Some(ref reality_obs) = reality_observer {
            let Ok(permit) = reality_obs.try_acquire_fallback_permit() else {
                emit_fallback_capacity_warn(
                    reality_obs,
                    &network,
                    &target_endpoint,
                    runtime_target,
                );
                return Err(io_error(
                    "admitting REALITY unauthenticated fallback",
                    io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "REALITY fallback concurrent connection limit reached",
                    ),
                ));
            };
            permit
        } else {
            None
        }
    } else {
        None
    };

    let dial_phase = lifetime
        .phase_at(FlightPhase::TargetDial, Instant::now())
        .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetDial, err))?;
    let target = with_budget(&dial_phase, async {
        connect_reality_endpoint(
            &network,
            &target_endpoint,
            runtime_target,
            dial_phase.deadline(),
            &cancellation,
        )
        .await
        .map_err(map_target_dial_error)
    })
    .await
    .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetDial, err))?;
    let mut target = ObservedAsyncIo::target(target, &observer);
    let observation_phase = lifetime
        .phase_at(FlightPhase::TargetObservation, Instant::now())
        .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
    forward_client_hello_to_target(
        &mut target,
        &runtime,
        proxy_endpoints,
        wire.as_slice(),
        &observation_phase,
    )
    .await
    .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
    let mut observation = runtime.observation(&lifetime);
    let mut replay_lease = BufferLease::new(&buffers, BufferKind::TargetReplay);
    let mut scratch = allocate_replay_scratch()
        .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;

    if let Some(authenticated) = authenticated {
        let (prepared, wire) = cpu
            .prepare(
                Arc::clone(&runtime),
                authenticated,
                wire,
                lifetime.clone(),
                &observation_phase,
            )
            .await
            .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
        loop {
            observation_phase
                .remaining_at(Instant::now())
                .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
            if prepared
                .observation_progress(&observation)
                .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?
                == HandshakeFit::Ready
            {
                break;
            }
            ingest_next(
                &mut target,
                &mut observation,
                &observation_phase,
                &mut scratch,
                &mut replay_lease,
            )
            .await
            .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
        }
        let shape = prepared
            .finish_observation(observation, Instant::now())
            .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
        drop(replay_lease);
        drop(scratch);
        drop(target);
        let tls_phase = lifetime
            .phase_at(FlightPhase::AuthenticatedHandshake, Instant::now())
            .map_err(|err| record_err(RealityPreHandoffFailureStage::OuterTls, err))?;
        let server = cpu
            .build(prepared, shape, wire, &tls_phase)
            .await
            .map_err(|err| record_err(RealityPreHandoffFailureStage::OuterTls, err))?;
        let effective_vision_flow = runtime.vision_flow() || vision_flow_override;
        let stream = complete_authenticated_reality_tls(
            client,
            server,
            runtime.ktls_directions(),
            effective_vision_flow,
            &tls_phase,
        )
        .await
        .map_err(|err| record_err(RealityPreHandoffFailureStage::OuterTls, err))?;
        Ok(RealityAsyncHandshakeOutcome::Authenticated(RealityAuthenticatedAsyncHandoff {
            stream: Box::new(stream),
            cancellation,
            proof: AuthenticatedRealityServerProof::new_authenticated(),
            boundary: boundary_observer,
        }))
    } else {
        // The ClientHello has already been completely written once. It is
        // never appended to the subsequent live fallback direction again.
        drop(wire);
        while observation.shape_snapshot().is_err() {
            ingest_next(
                &mut target,
                &mut observation,
                &observation_phase,
                &mut scratch,
                &mut replay_lease,
            )
            .await
            .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
        }
        let handoff = lifetime
            .phase_at(FlightPhase::FallbackHandoff, Instant::now())
            .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
        handoff
            .remaining_at(Instant::now())
            .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err))?;
        let (prefix, _old_lifetime) = observation
            .into_fallback_at(Instant::now(), io::empty())
            .map_err(|err| record_err(RealityPreHandoffFailureStage::TargetObservation, err.into()))?
            .into_parts();
        drop(scratch);
        Ok(RealityAsyncHandshakeOutcome::Fallback(RealityFallbackAsyncHandoff {
            inner: Box::new(RealityFallbackAsyncHandoffInner {
                client,
                target,
                prefix: RealityAsyncFallbackPrefix { reader: prefix, lease: replay_lease },
                cancellation,
                fallback_limits: runtime.fallback_limits(),
                fallback_permit,
            }),
        }))
    }
}

async fn complete_authenticated_reality_tls<C: AsyncRead + AsyncWrite + Unpin + 'static>(
    client: C,
    server: ServerConnection,
    (ktls_tx, ktls_rx): (bool, bool),
    effective_vision_flow: bool,
    tls_phase: &PhaseBudget,
) -> Result<RustlsAsyncStream<ServerConnection, C>, RuntimeError> {
    // Capture leaves its record boundary complete. The new stream's
    // default complete boundary is equivalent, with no pre-read suffix.
    let mut stream = RustlsAsyncStream::new(client, server).with_ktls_plan(
        weneed_config_adapter::KtlsPlan {
            tx: ktls_tx,
            rx: ktls_rx,
        },
        effective_vision_flow,
    );
    with_budget(tls_phase, async {
        stream
            .complete_server_handshake()
            .await
            .map_err(map_outer_tls_error)
    })
    .await?;
    if !effective_vision_flow {
        stream
            .try_activate_server_ktls()
            .map_err(map_outer_tls_error)?;
    }
    Ok(stream)
}

fn effective_proxy_dst(
    route_local: Option<SocketAddr>,
    target_peer: Option<SocketAddr>,
    verified_client: Option<SocketAddr>,
) -> SocketAddr {
    if let Some(addr) = route_local
        && !addr.ip().is_unspecified()
        && addr.port() != 0
    {
        return addr;
    }
    if let Some(addr) = target_peer
        && !addr.ip().is_unspecified()
    {
        return addr;
    }
    match verified_client {
        Some(SocketAddr::V6(_)) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    }
}

async fn connect_reality_endpoint(
    network: &ServerNetwork,
    endpoint: &RealityAsyncTargetEndpoint,
    runtime_fallback: SocketAddr,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> io::Result<RealityTargetIo> {
    match endpoint {
        RealityAsyncTargetEndpoint::RuntimeDefault => network
            .connect_reality_tokio(runtime_fallback, deadline, cancellation)
            .await
            .map(RealityTargetIo::Tcp),
        #[cfg(unix)]
        RealityAsyncTargetEndpoint::Unix { path } => {
            let (stream, lease) = crate::unix_outbound::connect_outbound_unix_stream(
                network.platform(),
                path,
                crate::unix_outbound::UnixDialBuffers::default(),
                deadline,
                cancellation,
                None,
            )
            .await
            .map_err(|failure| io::Error::other(format!("REALITY Unix target dial failed: {failure:?}")))?;
            Ok(RealityTargetIo::Unix {
                stream,
                _lease: lease,
            })
        }
        #[cfg(not(unix))]
        RealityAsyncTargetEndpoint::UnixUnsupported => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix REALITY target is unsupported on this platform",
        )),
        RealityAsyncTargetEndpoint::DynamicTcp {
            host,
            port,
            domain_resolver,
            detour_index,
            dns_cache,
        } => {
            connect_dynamic_tcp_target(
                network,
                host,
                *port,
                *domain_resolver,
                *detour_index,
                dns_cache,
                deadline,
                cancellation,
            )
            .await
        }
    }
}

enum RealityIpDialFailure {
    Retryable(io::Error),
    Terminal(io::Error),
}

fn prepend_fresh_reality_candidates(
    pending: &mut VecDeque<IpAddr>,
    fresh_addrs: &[IpAddr],
    tried: &[IpAddr],
) {
    let existing: Vec<IpAddr> = pending.drain(..).collect();
    for ip in crate::plain_tcp::interleave_ip_families(fresh_addrs) {
        if !tried.contains(&ip) && !pending.contains(&ip) {
            pending.push_back(ip);
        }
    }
    for ip in existing {
        if !tried.contains(&ip) && !pending.contains(&ip) {
            pending.push_back(ip);
        }
    }
}

fn reality_attempt_deadline(
    now: Instant,
    deadline: Instant,
    pending: &VecDeque<IpAddr>,
    tried: &[IpAddr],
    reserve_requery_slot: bool,
) -> Instant {
    let max_more = MAX_REALITY_TARGET_DIAL_ATTEMPTS.saturating_sub(tried.len());
    let queued_untried = pending
        .iter()
        .filter(|ip| !tried.contains(ip))
        .count();
    let mut slots = queued_untried.saturating_add(1).min(max_more).max(1);
    if reserve_requery_slot && slots == 1 && max_more >= 2 {
        slots = 2;
    }
    if slots <= 1 {
        return deadline;
    }
    let rem = deadline.saturating_duration_since(now);
    let divisor = u32::try_from(slots).unwrap_or(u32::MAX).max(1);
    let slice = (rem / divisor).max(Duration::from_millis(1));
    now.checked_add(slice).map_or(deadline, |t| t.min(deadline))
}

#[allow(
    clippy::too_many_arguments,
    reason = "Shared dynamic REALITY domain failover coordinates DNS cache, debounced requery, and bounded IP attempts for both direct and detour paths"
)]
async fn dial_resolved_reality_domain_with_failover<DialFn, DialFut>(
    network: &ServerNetwork,
    host: &str,
    domain_resolver: Option<DnsResolverId>,
    dns_cache: &Mutex<RealityTargetDnsCache>,
    deadline: Instant,
    cancellation: &CancellationToken,
    mut dial_ip: DialFn,
) -> io::Result<RealityTargetIo>
where
    DialFn: FnMut(IpAddr, Instant) -> DialFut,
    DialFut: Future<Output = Result<RealityTargetIo, RealityIpDialFailure>>,
{
    let (addrs, from_cache) = resolve_cached_reality_domain(
        network,
        host,
        domain_resolver,
        dns_cache,
        deadline,
        cancellation,
    )
    .await?;
    let mut pending: VecDeque<IpAddr> = crate::plain_tcp::interleave_ip_families(&addrs).into();
    if pending.is_empty() {
        return Err(io::Error::other("empty DNS answer for REALITY target"));
    }

    let mut tried: Vec<IpAddr> = Vec::with_capacity(MAX_REALITY_TARGET_DIAL_ATTEMPTS);
    let mut requery_attempted = false;
    let mut first_err: Option<io::Error> = None;

    while tried.len() < MAX_REALITY_TARGET_DIAL_ATTEMPTS {
        let Some(ip) = ({
            let mut next = None;
            while let Some(candidate) = pending.pop_front() {
                if !tried.contains(&candidate) {
                    next = Some(candidate);
                    break;
                }
            }
            next
        }) else {
            break;
        };

        let now = Instant::now();
        if cancellation.is_cancelled() || now >= deadline {
            break;
        }
        let attempt_deadline = reality_attempt_deadline(
            now,
            deadline,
            &pending,
            &tried,
            from_cache && !requery_attempted,
        );

        match dial_ip(ip, attempt_deadline).await {
            Ok(target_io) => {
                if !tried.is_empty() {
                    dns_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .promote_addr(ip);
                }
                return Ok(target_io);
            }
            Err(RealityIpDialFailure::Terminal(err)) => return Err(err),
            Err(RealityIpDialFailure::Retryable(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
                tried.push(ip);
                if from_cache && !requery_attempted {
                    requery_attempted = true;
                    let should_requery = {
                        let mut guard = dns_cache
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.invalidate_on_dial_failure_at(
                            Instant::now(),
                            REALITY_TARGET_DNS_REQUERY_DEBOUNCE,
                        )
                    };
                    if should_requery
                        && !cancellation.is_cancelled()
                        && Instant::now() < deadline
                        && let Ok(fresh_addrs) = resolve_reality_domain_blocking(
                            network,
                            host,
                            domain_resolver,
                            deadline,
                            cancellation,
                        )
                        .await
                    {
                        dns_cache
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .store_at(Instant::now(), fresh_addrs.clone());
                        prepend_fresh_reality_candidates(&mut pending, &fresh_addrs, &tried);
                    }
                }
            }
        }
    }

    Err(first_err.unwrap_or_else(|| io::Error::other("REALITY target dial failed")))
}

async fn dial_single_detour_destination(
    detour_platform: &crate::PlatformNetwork,
    target: Destination,
    attempt_deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<RealityTargetIo, RealityIpDialFailure> {
    match crate::raw_native::connect_detour_plain_tcp(
        detour_platform,
        target,
        attempt_deadline,
        None,
        cancellation,
        &crate::vless_raw_state::RawSessionFacts::new(),
    )
    .await
    {
        Ok((stream, lease, permit, _member)) => Ok(RealityTargetIo::DetourTcp {
            stream: OutboundSocket::new(stream, permit),
            _lease: lease,
        }),
        Err(failure) => {
            let err = io::Error::other(format!("REALITY detour dial failed: {failure:?}"));
            let is_terminal = matches!(
                failure.kind,
                crate::VlessRawFailureKind::Cancelled
                    | crate::VlessRawFailureKind::Platform(
                        crate::PlatformNetworkError::Cancelled
                            | crate::PlatformNetworkError::NetworkAdmission(_)
                    )
            );
            if is_terminal {
                Err(RealityIpDialFailure::Terminal(err))
            } else {
                Err(RealityIpDialFailure::Retryable(err))
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Bundles dynamic REALITY detour dial parameters and shared DNS cache without allocating a wrapper"
)]
async fn connect_dynamic_detour_target(
    network: &ServerNetwork,
    host: &str,
    port: u16,
    domain_resolver: Option<DnsResolverId>,
    detour_idx: usize,
    dns_cache: &Mutex<RealityTargetDnsCache>,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> io::Result<RealityTargetIo> {
    let detour_platform = network.platform().clone().with_detour_index(Some(detour_idx));
    if let Ok(ip) = host.parse::<IpAddr>() {
        let target = Destination::new(Network::Tcp, Host::Ip(ip.to_canonical()), port);
        return match dial_single_detour_destination(&detour_platform, target, deadline, cancellation)
            .await
        {
            Ok(io) => Ok(io),
            Err(RealityIpDialFailure::Retryable(err) | RealityIpDialFailure::Terminal(err)) => {
                Err(err)
            }
        };
    }
    let Some(resolver_id) = domain_resolver else {
        let domain = DomainName::from_hostname(host)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid REALITY target domain"))?;
        let target = Destination::new(Network::Tcp, Host::Domain(domain), port);
        return match dial_single_detour_destination(&detour_platform, target, deadline, cancellation)
            .await
        {
            Ok(io) => Ok(io),
            Err(RealityIpDialFailure::Retryable(err) | RealityIpDialFailure::Terminal(err)) => {
                Err(err)
            }
        };
    };
    dial_resolved_reality_domain_with_failover(
        network,
        host,
        Some(resolver_id),
        dns_cache,
        deadline,
        cancellation,
        |ip, attempt_deadline| {
            let platform = detour_platform.clone();
            let target = Destination::new(Network::Tcp, Host::Ip(ip), port);
            async move {
                dial_single_detour_destination(&platform, target, attempt_deadline, cancellation)
                    .await
            }
        },
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Bundles dynamic REALITY target dial parameters and shared DNS cache without allocating a wrapper"
)]
async fn connect_dynamic_tcp_target(
    network: &ServerNetwork,
    host: &str,
    port: u16,
    domain_resolver: Option<DnsResolverId>,
    detour_index: Option<usize>,
    dns_cache: &Mutex<RealityTargetDnsCache>,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> io::Result<RealityTargetIo> {
    if let Some(detour_idx) = detour_index {
        return connect_dynamic_detour_target(
            network,
            host,
            port,
            domain_resolver,
            detour_idx,
            dns_cache,
            deadline,
            cancellation,
        )
        .await;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip.to_canonical(), port);
        return network
            .connect_reality_tokio(addr, deadline, cancellation)
            .await
            .map(RealityTargetIo::Tcp);
    }
    dial_resolved_reality_domain_with_failover(
        network,
        host,
        domain_resolver,
        dns_cache,
        deadline,
        cancellation,
        |ip, attempt_deadline| async move {
            match network
                .connect_reality_tokio(SocketAddr::new(ip, port), attempt_deadline, cancellation)
                .await
            {
                Ok(stream) => Ok(RealityTargetIo::Tcp(stream)),
                Err(err) => {
                    if cancellation.is_cancelled() {
                        Err(RealityIpDialFailure::Terminal(err))
                    } else {
                        Err(RealityIpDialFailure::Retryable(err))
                    }
                }
            }
        },
    )
    .await
}

async fn resolve_cached_reality_domain(
    network: &ServerNetwork,
    host: &str,
    resolver: Option<DnsResolverId>,
    dns_cache: &Mutex<RealityTargetDnsCache>,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> io::Result<(Vec<IpAddr>, bool)> {
    let now = Instant::now();
    if let Some(cached) = dns_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .cached_addrs_at(now, REALITY_TARGET_DNS_CACHE_TTL)
    {
        return Ok((cached, true));
    }
    let addrs =
        resolve_reality_domain_blocking(network, host, resolver, deadline, cancellation).await?;
    dns_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .store_at(Instant::now(), addrs.clone());
    Ok((addrs, false))
}

async fn resolve_reality_domain_blocking(
    network: &ServerNetwork,
    host: &str,
    resolver: Option<DnsResolverId>,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> io::Result<Vec<IpAddr>> {
    let domain = DomainName::new(host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid REALITY target domain"))?;
    let backend = network.resolution_backend().clone();
    let cancel_c = cancellation.clone();
    let addrs = crate::ws_resolution::ResolutionBlockingBridge::default()
        .run(deadline, cancellation, move || {
            backend.lookup_with_context_selected(
                &domain,
                ResolveQuery::BOTH,
                resolver,
                deadline,
                &cancel_c,
                None,
            )
        })
        .await
        .map_err(|err| io::Error::other(format!("REALITY target DNS resolution failed: {err}")))?;
    let mut canonical = Vec::with_capacity(addrs.len());
    for ip in addrs {
        let normalized = ip.to_canonical();
        if !canonical.contains(&normalized) {
            canonical.push(normalized);
        }
    }
    if canonical.is_empty() {
        return Err(io::Error::other("empty DNS answer for REALITY target"));
    }
    Ok(canonical)
}

async fn capture_client_hello<C: AsyncRead + Unpin>(client: &mut ObservedAsyncIo<C>, initial_wire: &[u8],
    mut accumulator: ClientHelloAccumulator, phase: &PhaseBudget,
    buffers: &Arc<RealityHandshakeBufferState>)
    -> Result<(ParsedClientHello, OwnedClientWire), RuntimeError> {
    let mut scratch = vec![0; 4096];
    let mut boundary = TlsRecordBoundary::default();
    let mut lease = BufferLease::new(buffers, BufferKind::ClientWire);
    if !initial_wire.is_empty() {
        let mut cursor = io::Cursor::new(initial_wire);
        while usize::try_from(cursor.position()).is_ok_and(|pos| pos < initial_wire.len()) {
            let read = boundary
                .reader(&mut cursor)
                .read(&mut scratch)
                .map_err(|source| io_error("reading prefixed ClientHello", source))?;
            if read == 0 {
                break;
            }
            let slice = scratch.get(..read).ok_or_else(|| {
                io_error(
                    "reading prefixed ClientHello",
                    io::Error::new(io::ErrorKind::InvalidData, "read count exceeded scratch buffer"),
                )
            })?;
            let progress = accumulator.push(slice);
            lease.set(accumulator.retained_wire_bytes(), 0);
            if progress? == ClientHelloProgress::Complete {
                if !boundary.is_at_record_boundary()
                    || usize::try_from(cursor.position()).is_ok_and(|pos| pos < initial_wire.len())
                {
                    return Err(io_error(
                        "unexpected trailing bytes in prefixed ClientHello",
                        io::Error::new(io::ErrorKind::InvalidData, "trailing prefixed ClientHello bytes"),
                    ));
                }
                let (parsed, wire) = accumulator.into_parts()?;
                return Ok((parsed, OwnedClientWire::new(wire, lease)));
            }
        }
    }
    loop {
        let read = with_budget(phase, async {
            std::future::poll_fn(|context| poll_record_read(client, &mut boundary, &mut scratch, context))
                .await.map_err(|source| io_error("reading client ClientHello", source))
        }).await?;
        if read == 0 { return Err(RuntimeError::UnexpectedEof("ClientHello capture")); }
        let slice = scratch.get(..read).ok_or_else(|| {
            io_error(
                "reading client ClientHello",
                io::Error::new(io::ErrorKind::InvalidData, "read count exceeded scratch buffer"),
            )
        })?;
        let progress = accumulator.push(slice);
        // Parser capacity is private; the consumed owned Vec below supplies
        // actual capacity. Its logical retained bytes are public throughout.
        lease.set(accumulator.retained_wire_bytes(), 0);
        if progress? == ClientHelloProgress::Complete {
            debug_assert!(boundary.is_at_record_boundary());
            let (parsed, wire) = accumulator.into_parts()?;
            return Ok((parsed, OwnedClientWire::new(wire, lease)));
        }
    }
}

async fn ingest_next(target: &mut ObservedAsyncIo<RealityTargetIo>, observation: &mut UndecidedTargetFlight,
    phase: &PhaseBudget, scratch: &mut [u8], lease: &mut BufferLease) -> Result<(), RuntimeError> {
    let limit = observation.next_record_read_limit();
    debug_assert!(limit <= scratch.len());
    let prior_bytes = observation.replay_bytes_retained();
    let read = with_budget(phase, async {
        let target_buf = scratch
            .get_mut(..limit)
            .ok_or(RuntimeError::TargetFlight(FlightError::AllocationFailed))?;
        let read = target.read(target_buf).await.map_err(|source| io_error("reading target TLS flight", source))?;
        // Account the successful I/O before the post-read deadline check,
        // including a final read which is rejected from later ingestion.
        lease.state().observed_target(prior_bytes.saturating_add(read), observation.completed_records());
        Ok(read)
    }).await?;
    if read == 0 {
        observation.finish_target_eof_at(Instant::now())?;
        return Err(RuntimeError::UnexpectedEof("target flight before routing decision"));
    }
    let received = scratch.get(..read).ok_or_else(|| {
        io_error(
            "reading target TLS flight",
            io::Error::new(io::ErrorKind::InvalidData, "read count exceeded scratch buffer"),
        )
    })?;
    let result = observation.ingest_at(Instant::now(), received);
    lease.set(observation.replay_bytes_retained(), 0);
    lease.state().observed_target(prior_bytes.saturating_add(read), observation.completed_records());
    result?;
    Ok(())
}

#[cfg(test)]
#[path = "unit_tests/reality_server_async_handshake_tests.rs"]
mod qualification_tests;

async fn with_budget<T>(phase: &PhaseBudget, operation: impl Future<Output = Result<T, RuntimeError>>)
    -> Result<T, RuntimeError> {
    phase.remaining_at(Instant::now())?;
    tokio::select! {
        biased;
        result = operation => {
            let value = result?;
            phase.remaining_at(Instant::now())?;
            Ok(value)
        },
        () = phase.cancellation().cancelled() => Err(RuntimeError::Deadline(DeadlineError::Cancelled { phase: phase.phase() })),
        () = tokio::time::sleep_until(phase.deadline().into()) => {
            Err(phase.remaining_at(Instant::now()).err().unwrap_or(
                RuntimeError::Deadline(DeadlineError::PhaseExpired { phase: phase.phase() })))
        },
    }
}

fn map_target_dial_error(source: io::Error) -> RuntimeError {
    if let Some(cancelled @ DeadlineError::Cancelled { .. }) = source.get_ref()
        .and_then(|error| error.downcast_ref::<DeadlineError>()) {
        RuntimeError::Deadline(*cancelled)
    } else { io_error("connecting protected observation target", source) }
}

fn io_error(operation: &'static str, source: io::Error) -> RuntimeError { RuntimeError::Io { operation, source } }

fn map_outer_tls_error(source: io::Error) -> RuntimeError {
    if let Some(error) = source.get_ref().and_then(|error| error.downcast_ref::<rustls::Error>()) {
        RuntimeError::Rustls(error.clone())
    } else if source.kind() == io::ErrorKind::UnexpectedEof {
        RuntimeError::UnexpectedEof("authenticated Reality handshake")
    } else { io_error("completing authenticated Reality handshake", source) }
}

/// Adapts one public boundary-reader call to readiness. A Pending read advances
/// no bytes and keeps the boundary in the connection task across polls.
fn poll_record_read<IO: AsyncRead + Unpin>(io: &mut IO, boundary: &mut TlsRecordBoundary,
    output: &mut [u8], context: &mut Context<'_>) -> Poll<io::Result<usize>> {
    let mut adapter = ReadyRead { io, context };
    match boundary.reader(&mut adapter).read(output) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        Err(error) if error.kind() == io::ErrorKind::Interrupted => {
            context.waker().wake_by_ref();
            Poll::Pending
        }
        result => Poll::Ready(result),
    }
}

struct ReadyRead<'a, 'b, IO> { io: &'a mut IO, context: &'a mut Context<'b> }
impl<IO: AsyncRead + Unpin> Read for ReadyRead<'_, '_, IO> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let mut buffer = ReadBuf::new(output);
        match Pin::new(&mut *self.io).poll_read(self.context, &mut buffer) {
            Poll::Ready(Ok(())) => Ok(buffer.filled().len()),
            Poll::Ready(Err(error)) => Err(error),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_reality_server_flight::{FlightLifetime, FlightLimits};
    use std::time::Duration;

    #[test]
    fn outer_tls_error_preserves_original_rustls_and_io_categories() {
        let rustls = rustls::Error::General("controlled TLS failure".to_owned());
        let wrapped = io::Error::new(io::ErrorKind::InvalidData, rustls.clone());
        assert!(matches!(map_outer_tls_error(wrapped), RuntimeError::Rustls(error) if error == rustls));
        assert!(matches!(map_outer_tls_error(io::ErrorKind::UnexpectedEof.into()), RuntimeError::UnexpectedEof(_)));
        assert!(matches!(map_outer_tls_error(io::ErrorKind::ConnectionReset.into()), RuntimeError::Io { source, .. } if source.kind() == io::ErrorKind::ConnectionReset));
    }

    #[tokio::test]
    async fn record_read_keeps_next_record_in_original_io() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(b"\x16\x03\x03\x00\x03one\x17\x03\x03\x00\x03two").await.unwrap();
        let mut boundary = TlsRecordBoundary::default();
        let mut output = [0; 64];
        let header = std::future::poll_fn(|context| poll_record_read(&mut reader, &mut boundary, &mut output, context)).await.unwrap();
        assert_eq!(header, 5);
        assert!(!boundary.is_at_record_boundary());
        let body = std::future::poll_fn(|context| poll_record_read(&mut reader, &mut boundary, &mut output, context)).await.unwrap();
        assert_eq!(&output[..body], b"one");
        assert!(boundary.is_at_record_boundary());
        let next = reader.read(&mut output).await.unwrap();
        assert_eq!(&output[..next], b"\x17\x03\x03\x00\x03two");
    }

    struct FragmentedReady {
        bytes: &'static [u8],
        offset: usize,
        pending: bool,
    }
    impl AsyncRead for FragmentedReady {
        fn poll_read(mut self: Pin<&mut Self>, context: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            if self.pending {
                self.pending = false;
                context.waker().wake_by_ref();
                return Poll::Pending;
            }
            if self.offset < self.bytes.len() && output.remaining() > 0 {
                let byte = self.bytes[self.offset];
                output.put_slice(&[byte]);
                self.offset += 1;
            }
            self.pending = true;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn pending_single_byte_reads_keep_header_and_payload_state() {
        let mut reader = FragmentedReady { bytes: b"\x16\x03\x03\x00\x03oneNEXT", offset: 0, pending: true };
        let mut boundary = TlsRecordBoundary::default();
        let mut collected = Vec::new();
        while collected.len() < 8 {
            let mut output = [0; 64];
            let read = std::future::poll_fn(|context| poll_record_read(&mut reader, &mut boundary, &mut output, context)).await.unwrap();
            assert_eq!(read, 1);
            collected.extend_from_slice(&output[..read]);
            assert_eq!(boundary.is_at_record_boundary(), collected.len() == 8);
        }
        assert_eq!(collected, b"\x16\x03\x03\x00\x03one");
        assert_eq!(&reader.bytes[reader.offset..], b"NEXT");
    }

    #[test]
    fn fallback_prefix_keeps_gauge_until_drain_or_drop() {
        let state = RealityHandshakeBufferState::new();
        let now = Instant::now();
        let limits = FlightLimits::new(1024, 4, 1024, 8).unwrap();
        let lifetime = FlightLifetime::new(now + Duration::from_secs(1), CancellationToken::new());
        let mut flight = UndecidedTargetFlight::new(limits, lifetime);
        let wire = b"\x16\x03\x03\x00\x03one";
        flight.ingest_at(now, wire).unwrap();
        let mut lease = BufferLease::new(&state, BufferKind::TargetReplay);
        lease.set(flight.replay_bytes_retained(), 0);
        let (reader, _) = flight.into_fallback_at(now, io::empty()).unwrap().into_parts();
        let mut prefix = RealityAsyncFallbackPrefix { reader, lease };
        assert_eq!(state.snapshot().target_replay_bytes, wire.len());
        let mut first = [0; 2];
        assert_eq!(prefix.read(&mut first).unwrap(), 2);
        assert_eq!(state.snapshot().target_replay_bytes, wire.len() - 2);
        assert_eq!(prefix.replay_bytes_remaining(), wire.len() - 2);
        drop(prefix);
        assert_eq!(state.snapshot().target_replay_bytes, 0);
        assert_eq!(state.snapshot().target_replay_peak, wire.len());
    }

    #[test]
    fn reality_target_dns_cache_honors_ttl_and_debounced_dial_failure_invalidation() {
        let mut cache = RealityTargetDnsCache::default();
        let t0 = Instant::now();
        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

        assert_eq!(cache.cached_addrs_at(t0, REALITY_TARGET_DNS_CACHE_TTL), None);
        cache.store_at(t0, vec![ip_a, ip_b]);
        assert_eq!(
            cache.cached_addrs_at(t0 + Duration::from_secs(59), REALITY_TARGET_DNS_CACHE_TTL),
            Some(vec![ip_a, ip_b])
        );
        assert_eq!(
            cache.cached_addrs_at(
                t0 + REALITY_TARGET_DNS_CACHE_TTL,
                REALITY_TARGET_DNS_CACHE_TTL
            ),
            None
        );

        // First dial-failure invalidation clears cache immediately.
        let t1 = t0 + Duration::from_secs(10);
        assert!(cache.invalidate_on_dial_failure_at(t1, REALITY_TARGET_DNS_REQUERY_DEBOUNCE));
        assert_eq!(cache.cached_addrs_at(t1, REALITY_TARGET_DNS_CACHE_TTL), None);

        // Re-populating and hitting another dial failure within the 2s debounce window is suppressed.
        cache.store_at(t1, vec![ip_b]);
        assert!(!cache.invalidate_on_dial_failure_at(
            t1 + Duration::from_secs(1),
            REALITY_TARGET_DNS_REQUERY_DEBOUNCE
        ));
        assert_eq!(
            cache.cached_addrs_at(t1 + Duration::from_secs(1), REALITY_TARGET_DNS_CACHE_TTL),
            Some(vec![ip_b])
        );

        // Once the 2s debounce expires, dial failure can invalidate again.
        assert!(cache.invalidate_on_dial_failure_at(
            t1 + REALITY_TARGET_DNS_REQUERY_DEBOUNCE,
            REALITY_TARGET_DNS_REQUERY_DEBOUNCE
        ));
        assert_eq!(
            cache.cached_addrs_at(
                t1 + REALITY_TARGET_DNS_REQUERY_DEBOUNCE,
                REALITY_TARGET_DNS_CACHE_TTL
            ),
            None
        );
    }

    #[test]
    fn plain_domain_reality_target_uses_dynamic_tcp_while_literal_ip_uses_runtime_default() {
        let parse_endpoint = |target: &str| {
            let doc = format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [{{
                        "tag": "in-r",
                        "protocol": "vless",
                        "listen": {{"address": "127.0.0.1", "port": 18443}},
                        "settings": {{"users": [{{"uuid": "11111111-1111-1111-1111-111111111111"}}]}},
                        "security": {{
                            "type": "reality",
                            "settings": {{
                                "dest": "{target}",
                                "serverNames": ["www.example.com"],
                                "privateKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                                "shortIds": ["1122"]
                            }}
                        }}
                    }}],
                    "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                    "route": {{"final": "direct"}}
                }}"#
            );
            let plan = weneed_config_adapter::parse_native_config_json(&doc)
                .expect("valid native REALITY config");
            match plan.inbounds()[0]
                .stream()
                .expect("stream plan")
                .security()
            {
                weneed_config_adapter::StreamSecurityPlan::Reality(
                    weneed_config_adapter::RealityPlan::Server(srv),
                ) => RealityAsyncTargetEndpoint::from_plan(srv),
                _ => panic!("expected REALITY server plan"),
            }
        };

        assert!(matches!(
            parse_endpoint("www.example.com:443"),
            Some(RealityAsyncTargetEndpoint::DynamicTcp {
                ref host,
                port: 443,
                domain_resolver: None,
                detour_index: None,
                ..
            }) if host.as_ref() == "www.example.com"
        ));

        assert!(parse_endpoint("127.0.0.1:8443").is_none());
    }

    #[test]
    fn reality_target_dns_cache_promote_and_attempt_budget_slicing() {
        let mut cache = RealityTargetDnsCache::default();
        let now = Instant::now();
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        cache.store_at(now, vec![ip1, ip2, ip3]);
        cache.promote_addr(ip3);
        assert_eq!(
            cache.cached_addrs_at(now, REALITY_TARGET_DNS_CACHE_TTL),
            Some(vec![ip3, ip1, ip2])
        );

        let v6_a = IpAddr::V6("2001:db8::1".parse().expect("valid IPv6 literal"));
        let v6_b = IpAddr::V6("2001:db8::2".parse().expect("valid IPv6 literal"));
        assert_eq!(
            crate::plain_tcp::interleave_ip_families(&[v6_a, v6_b, ip1, v6_a, ip2]),
            vec![v6_a, ip1, v6_b, ip2]
        );

        // A single cached candidate reserves half the deadline for debounced requery + failover.
        let deadline = now + Duration::from_secs(4);
        let empty_pending = VecDeque::new();
        let reserved = reality_attempt_deadline(now, deadline, &empty_pending, &[], true);
        assert_eq!(reserved.saturating_duration_since(now), Duration::from_secs(2));
        let unreserved = reality_attempt_deadline(now, deadline, &empty_pending, &[], false);
        assert_eq!(unreserved, deadline);
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end failover test covers interleaving, winner cache promotion, and stale-cache requery"
    )]
    async fn reality_domain_failover_interleaves_families_promotes_winner_and_requeries_stale_cache() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use weneed_routing_core::{ResolveError, Resolver};

        struct SequenceResolver {
            answers: Vec<Vec<IpAddr>>,
            calls: AtomicUsize,
        }

        impl Resolver for SequenceResolver {
            fn lookup(
                &self,
                _domain: &DomainName,
                _query: ResolveQuery,
            ) -> Result<Vec<IpAddr>, ResolveError> {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let picked = self
                    .answers
                    .get(idx)
                    .or_else(|| self.answers.last())
                    .cloned()
                    .unwrap_or_default();
                Ok(picked)
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let live_addr = listener.local_addr().expect("listener local addr");
        let accept_task = tokio::spawn(async move {
            for _ in 0..2 {
                let _ = listener.accept().await;
            }
        });

        let v6_dead_1 = IpAddr::V6("2001:db8::10".parse().expect("valid IPv6"));
        let v6_dead_2 = IpAddr::V6("2001:db8::11".parse().expect("valid IPv6"));
        let v4_live = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v4_stale = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));

        // Scenario 1: [v6_dead_1, v6_dead_2, v4_live] interleaves to try v4_live second and promotes it.
        let resolver1 = Arc::new(SequenceResolver {
            answers: vec![vec![v6_dead_1, v6_dead_2, v4_live]],
            calls: AtomicUsize::new(0),
        });
        let network1 = ServerNetwork::new(
            crate::server_resolution::ServerResolutionBackend::legacy(resolver1),
            crate::PlatformNetwork::default(),
            Duration::from_secs(5),
            Duration::from_millis(5),
        );
        let cache1 = Mutex::new(RealityTargetDnsCache::default());
        let cancel = CancellationToken::new();
        let attempted1 = Arc::new(Mutex::new(Vec::new()));
        let attempted1_c = Arc::clone(&attempted1);
        let res1 = dial_resolved_reality_domain_with_failover(
            &network1,
            "reality.example",
            None,
            &cache1,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            move |ip, _attempt_deadline| {
                let attempted = Arc::clone(&attempted1_c);
                async move {
                    attempted
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(ip);
                    if ip == v4_live {
                        let stream = TokioTcpStream::connect(live_addr)
                            .await
                            .expect("connect local listener");
                        Ok(RealityTargetIo::Tcp(OutboundSocket::new(stream, None)))
                    } else {
                        Err(RealityIpDialFailure::Retryable(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "simulated dead IP",
                        )))
                    }
                }
            },
        )
        .await;
        assert!(res1.is_ok(), "backup IPv4 candidate should succeed after IPv6 failure");
        assert_eq!(
            *attempted1
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![v6_dead_1, v4_live]
        );
        assert_eq!(
            cache1
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cached_addrs_at(Instant::now(), REALITY_TARGET_DNS_CACHE_TTL)
                .and_then(|addrs| addrs.first().copied()),
            Some(v4_live),
            "winning backup IP should be promoted to cache front"
        );

        // Scenario 2: stale cached single IP triggers debounced DNS requery and connects to fresh IP.
        let resolver2 = Arc::new(SequenceResolver {
            answers: vec![vec![v4_live]],
            calls: AtomicUsize::new(0),
        });
        let network2 = ServerNetwork::new(
            crate::server_resolution::ServerResolutionBackend::legacy(Arc::clone(&resolver2) as Arc<dyn Resolver>),
            crate::PlatformNetwork::default(),
            Duration::from_secs(5),
            Duration::from_millis(5),
        );
        let cache2 = Mutex::new(RealityTargetDnsCache::default());
        cache2
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .store_at(Instant::now(), vec![v4_stale]);
        let attempted2 = Arc::new(Mutex::new(Vec::new()));
        let attempted2_c = Arc::clone(&attempted2);
        let res2 = dial_resolved_reality_domain_with_failover(
            &network2,
            "reality.example",
            None,
            &cache2,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            move |ip, _attempt_deadline| {
                let attempted = Arc::clone(&attempted2_c);
                async move {
                    attempted
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(ip);
                    if ip == v4_live {
                        let stream = TokioTcpStream::connect(live_addr)
                            .await
                            .expect("connect local listener");
                        Ok(RealityTargetIo::Tcp(OutboundSocket::new(stream, None)))
                    } else {
                        Err(RealityIpDialFailure::Retryable(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "stale cached IP",
                        )))
                    }
                }
            },
        )
        .await;
        assert!(res2.is_ok(), "fresh DNS answer after stale cache failure should succeed");
        assert_eq!(resolver2.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *attempted2
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![v4_stale, v4_live]
        );

        // Scenario 3: bounded attempts cap + terminal fast-exit.
        let many_dead: Vec<IpAddr> = (1..=8)
            .map(|octet| IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)))
            .collect();
        let resolver3 = Arc::new(SequenceResolver {
            answers: vec![many_dead],
            calls: AtomicUsize::new(0),
        });
        let network3 = ServerNetwork::new(
            crate::server_resolution::ServerResolutionBackend::legacy(resolver3),
            crate::PlatformNetwork::default(),
            Duration::from_secs(5),
            Duration::from_millis(5),
        );
        let cache3 = Mutex::new(RealityTargetDnsCache::default());
        let attempts3 = Arc::new(AtomicUsize::new(0));
        let attempts3_c = Arc::clone(&attempts3);
        let res3 = dial_resolved_reality_domain_with_failover(
            &network3,
            "reality.example",
            None,
            &cache3,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            move |_ip, _deadline| {
                let c = Arc::clone(&attempts3_c);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Err(RealityIpDialFailure::Retryable(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "all dead",
                    )))
                }
            },
        )
        .await;
        assert!(res3.is_err());
        assert_eq!(attempts3.load(Ordering::SeqCst), MAX_REALITY_TARGET_DIAL_ATTEMPTS);

        drop((res1, res2));
        let _ = accept_task.await;
    }
}
