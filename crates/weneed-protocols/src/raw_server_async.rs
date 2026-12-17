// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared raw async server executor: one owned Tokio runtime (two workers),
//! the accept loop with dual semaphore capacity, and the engine serve entry
//! points. The Core's existing `vless-server-inbound` thread is the runtime
//! owner; every connection is exactly one session task on the shared
//! executor.

use std::future::Future;
use std::io;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_bridge::{RawServerEstablishBridge, RawServerEstablishHandle};
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::raw_server_async_session::{
    RawSessionContext, RawSessionPermits, SessionTaskGuard, run_plain_session, run_tls_session,
};
use crate::reality_server_async_cpu::{RealityCpuHandle, RealityCpuOwner};
use crate::reality_server_async_handshake::RealityAsyncHandshakeContext;
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::reality_server_async_session::run_reality_session;
use crate::server_network::ServerNetwork;
use crate::inbound_listener::{AcceptedTcp, TcpAdmission, TcpInboundListener};
use crate::tls_vless_server::TlsVlessServerPolicy;

#[cfg(feature = "transport-mkcp")]
#[path = "mkcp/server.rs"]
mod mkcp_server;
#[cfg(feature = "transport-mkcp")]
pub use mkcp_server::{serve as serve_mkcp_async, serve_streams as serve_mkcp_streams_async};

#[cfg(test)]
#[path = "unit_tests/raw_server_async_lifecycle_tests.rs"]
mod lifecycle_tests;

/// Constant runtime worker count, matching the proven native client driver
/// (client tests run on two workers).
pub const RAW_SERVER_DRIVER_WORKERS: usize = 2;

/// Bounded runtime shutdown wait. After the ordered drain no tasks remain and
/// this is instant; it exists so a fatal accept-loop panic can never turn the
/// runtime drop into an unbounded wait on parked session tasks (failure path:
/// panic → unwind → runtime drop hanging on I/O-parked tasks → Core
/// `finish` worker join hanging → 900s forced reclamation).
const RAW_SERVER_RUNTIME_SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);

/// Owned shared executor. Construct, `block_on` and shut it down on a caller
/// thread outside any Tokio runtime (same contract as the native H1 driver).
pub struct RawServerAsyncDriver {
    runtime: Option<Runtime>,
    handle: Handle,
    // The runtime owner cannot be moved into one of its Send worker tasks.
    owner_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl RawServerAsyncDriver {
    /// Creates the fixed two-worker runtime.
    ///
    /// # Errors
    /// Rejects construction from inside an existing Tokio runtime or a worker
    /// construction failure.
    pub fn new() -> io::Result<Self> {
        Self::with_worker_stack(None)
    }

    fn with_worker_stack(stack_size: Option<usize>) -> io::Result<Self> {
        if Handle::try_current().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw async server driver requires an external owner thread",
            ));
        }
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder
            .worker_threads(RAW_SERVER_DRIVER_WORKERS)
            .thread_name("weneed-raw-server-async")
            .enable_all();
        if let Some(stack_size) = stack_size {
            builder.thread_stack_size(stack_size);
        }
        let runtime = builder.build()?;
        let handle = runtime.handle().clone();
        Ok(Self {
            runtime: Some(runtime),
            handle,
            owner_thread: std::marker::PhantomData,
        })
    }

    /// Runs the server accept/drain future on this executor.
    ///
    /// # Panics
    /// Panics if called from inside an existing Tokio runtime.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        if let Some(runtime) = self.runtime.as_ref() {
            runtime.block_on(future)
        } else {
            self.handle.block_on(future)
        }
    }

    /// Joins the runtime workers with a bounded wait: after the ordered
    /// drain no tasks remain and this returns at once; on a fatal unwind
    /// with parked tasks it drops the leftovers instead of waiting forever.
    pub fn shutdown(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(RAW_SERVER_RUNTIME_SHUTDOWN_BUDGET);
        }
    }
}

impl Drop for RawServerAsyncDriver {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Stops the service's local cancellation authority before the runtime and
/// bridge owners unwind. Core supplies its service token here, not its public
/// parent token; queued and executing establishment work use this same stop.
struct RawServerStopGuard<'a>(&'a CancellationToken);

impl Drop for RawServerStopGuard<'_> {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct AcceptStopGuard<'a>(&'a RawServerAsyncObserver);

impl Drop for AcceptStopGuard<'_> {
    fn drop(&mut self) {
        self.0.accept_stop().mark_stopped();
    }
}

/// Fatal serve outcome; the engine wrappers attach the assembled report.
#[derive(Debug)]
pub enum RawAsyncServeFatal {
    Listener(io::Error),
    WorkerSpawn(io::Error),
}

#[cfg(feature = "transport-httpupgrade")]
pub struct HttpUpgradeEngineConfig<R, D, S> {
    pub service: Arc<VlessTcpService<R, D, S>>,
    pub security: crate::http_upgrade_server::HttpUpgradeSecurity,
    pub plan: Arc<weneed_config_adapter::HttpUpgradePlan>,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    pub policy: PlainVlessServerPolicy,
    pub drain_budget: Duration,
    pub cpu: Option<RealityCpuHandle>,
    pub reality: Option<RealityServerAsyncObserver>,
}

#[cfg(feature = "transport-ws")]
pub struct WsEngineConfig<R, D, S> {
    pub service: Arc<VlessTcpService<R, D, S>>,
    pub security: crate::ws_server_session::WsSecurity,
    pub options: crate::ws_transport::WsOptions,
    pub policy: PlainVlessServerPolicy,
    pub cpu: Option<RealityCpuHandle>,
    pub reality: Option<RealityServerAsyncObserver>,
    #[cfg(test)]
    pub panic_on_session: Option<usize>,
}

/// The async engine shapes of one Core server generation.
pub enum RawServerEngine<R, D, S> {
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade(Box<HttpUpgradeEngineConfig<R, D, S>>),
    #[cfg(feature = "transport-legacy-http")]
    LegacyHttp {
        service: Arc<VlessTcpService<R, D, S>>,
        server: Arc<crate::legacy_http_server::Server>,
        policy: PlainVlessServerPolicy,
        cpu: Option<RealityCpuHandle>,
        reality: Option<RealityServerAsyncObserver>,
    },
    #[cfg(feature = "transport-xhttp")]
    Xhttp {
        server: Arc<crate::xhttp_server::Server>,
        policy: PlainVlessServerPolicy,
    },
    #[cfg(feature = "transport-ws")]
    Ws(Box<WsEngineConfig<R, D, S>>),
    Reality {
        service: Arc<VlessTcpService<R, D, S>>,
        runtime: Arc<weneed_reality_server_runtime::RealityServerRuntime>,
        network: Arc<ServerNetwork>,
        cpu: RealityCpuHandle,
        policy: PlainVlessServerPolicy,
        reality: RealityServerAsyncObserver,
        #[cfg(test)]
        panic_on_session: Option<usize>,
    },
    Plain {
        service: Arc<VlessTcpService<R, D, S>>,
        policy: PlainVlessServerPolicy,
        #[cfg(test)]
        panic_on_session: Option<usize>,
    },
    Tls {
        service: Arc<VlessTcpService<R, D, S>>,
        tls: Arc<ServerConfig>,
        policy: TlsVlessServerPolicy,
        #[cfg(test)]
        panic_on_session: Option<usize>,
    },
}

impl<R, D, S> RawServerEngine<R, D, S> {
    #[cfg(test)]
    fn test_panic_on_session(&self) -> Option<usize> {
        match self {
            #[cfg(feature = "transport-httpupgrade")]
            Self::HttpUpgrade(_) => None,
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyHttp { .. } => None,
            #[cfg(feature = "transport-xhttp")]
            Self::Xhttp { .. } => None,
            #[cfg(feature = "transport-ws")]
            Self::Ws(cfg) => cfg.panic_on_session,
            Self::Reality {
                panic_on_session, ..
            }
            | Self::Plain {
                panic_on_session, ..
            }
            | Self::Tls {
                panic_on_session, ..
            } => *panic_on_session,
        }
    }
}

/// Reality keeps its protocol lifetimes in the handshake module while
/// sharing the existing bounded accept/task/drain machinery.
///
/// # Errors
/// Returns listener, policy, CPU worker, or async executor startup failures.
#[allow(
    clippy::too_many_arguments,
    reason = "The Core transfers all prepared owners exactly once"
)]
pub fn serve_reality_async<R, D, S>(
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    runtime: Arc<weneed_reality_server_runtime::RealityServerRuntime>,
    network: Arc<ServerNetwork>,
    limits: crate::RealityServerExecutionLimits,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let policy = PlainVlessServerPolicy::new(
        limits.max_active_connections(),
        limits.max_concurrent_handshakes(),
        limits.cancellation_poll(),
    )
    .map_err(|error| {
        RawAsyncServeFatal::WorkerSpawn(io::Error::new(io::ErrorKind::InvalidInput, error))
    })?;
    let reality = RealityServerAsyncObserver::default();
    reality.configure_fallback_limit(
        runtime.fallback_limits().max_connections,
        policy.max_active_connections(),
    );
    observer.install_reality(reality.clone());
    let cpu = RealityCpuOwner::start(limits.max_concurrent_handshakes(), cancellation.clone())
        .map_err(RawAsyncServeFatal::WorkerSpawn)?;
    reality.install_cpu(cpu.state());
    let engine = RawServerEngine::Reality {
        service,
        runtime,
        network,
        cpu: cpu.handle(),
        policy,
        reality,
        #[cfg(test)]
        panic_on_session: None,
    };
    let result = serve_engine(
        listener,
        engine,
        policy,
        drain_budget,
        cancellation,
        observer,
    );
    let joined = cpu.shutdown().map_err(RawAsyncServeFatal::WorkerSpawn);
    result.and(joined.map(|_| ()))
}

struct ReservedPermitDropGuard {
    observer: RawServerAsyncObserver,
    handshake: bool,
    admitted: bool,
}

impl Drop for ReservedPermitDropGuard {
    fn drop(&mut self) {
        // An admitted reservation was already released in `admit`; only a
        // never-admitted reservation (select dropped the accept future or
        // accept failed) releases here. Double release corrupts the gauge.
        if !self.admitted {
            self.observer.permit_reservation_released(self.handshake);
        }
    }
}

/// A permit may be held before accept. It is not yet an admitted socket or
/// task, and is returned even when select drops the pending accept future.
pub struct ReservedPermit {
    guard: ReservedPermitDropGuard,
    permit: OwnedSemaphorePermit,
}

impl ReservedPermit {
    #[must_use]
    pub fn new(
        permit: OwnedSemaphorePermit,
        observer: &RawServerAsyncObserver,
        handshake: bool,
    ) -> Self {
        observer.permit_reserved(handshake);
        Self {
            guard: ReservedPermitDropGuard {
                observer: observer.clone(),
                handshake,
                admitted: false,
            },
            permit,
        }
    }

    pub fn admit(mut self) -> OwnedSemaphorePermit {
        self.guard.admitted = true;
        self.guard.observer.permit_admitted(self.guard.handshake);
        self.permit
    }
}

/// Serves one plaintext engine generation (the Core starter's async entry).
///
/// # Errors
/// Returns listener or async executor/bridge startup failures.
pub fn serve_plain_async<R, D, S>(
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    policy: PlainVlessServerPolicy,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let engine = RawServerEngine::Plain {
        service,
        policy,
        #[cfg(test)]
        panic_on_session: None,
    };
    serve_engine(
        listener,
        engine,
        policy,
        drain_budget,
        cancellation,
        observer,
    )
}

/// Test-only entry with a session-panic injection point (mirrors the
/// `NativeCoreTestFault::SessionPanic` precedent in `core_host_native.rs`).
///
/// # Errors
/// Returns listener or async executor/bridge startup failures.
#[cfg(test)]
pub fn serve_plain_async_for_test<R, D, S>(
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    policy: PlainVlessServerPolicy,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    panic_on_session: Option<usize>,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let engine = RawServerEngine::Plain {
        service,
        policy,
        panic_on_session,
    };
    serve_engine(
        listener,
        engine,
        policy,
        drain_budget,
        cancellation,
        observer,
    )
}

/// Serves one ordinary-TLS engine generation (the Core starter's async entry).
///
/// # Errors
/// Returns listener or async executor/bridge startup failures.
pub fn serve_tls_async<R, D, S>(
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    tls: Arc<ServerConfig>,
    policy: TlsVlessServerPolicy,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let engine = RawServerEngine::Tls {
        service,
        tls,
        policy,
        #[cfg(test)]
        panic_on_session: None,
    };
    serve_engine(
        listener,
        engine,
        policy.limits(),
        drain_budget,
        cancellation,
        observer,
    )
}

/// WS uses the same accept, capacity, task ownership, cancellation and drain.
///
/// # Errors
/// Returns listener, Reality CPU worker, or async executor/bridge startup failures.
#[cfg(feature = "transport-ws")]
#[allow(clippy::too_many_arguments, reason = "One prepared server owner")]
pub fn serve_ws_async<R, D, S>(
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    security: crate::ws_server_session::WsSecurity,
    options: crate::ws_transport::WsOptions,
    policy: PlainVlessServerPolicy,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let (cpu, reality) = if security.is_reality() {
        let reality = RealityServerAsyncObserver::default();
        reality.configure_fallback_limit(
            security.reality_fallback_max_connections(),
            policy.max_active_connections(),
        );
        observer.install_reality(reality.clone());
        let cpu = RealityCpuOwner::start(policy.max_pending_handshakes(), cancellation.clone())
            .map_err(RawAsyncServeFatal::WorkerSpawn)?;
        reality.install_cpu(cpu.state());
        (Some(cpu), Some(reality))
    } else {
        (None, None)
    };
    let engine = RawServerEngine::Ws(Box::new(WsEngineConfig {
        service,
        security,
        options,
        policy,
        cpu: cpu.as_ref().map(RealityCpuOwner::handle),
        reality,
        #[cfg(test)]
        panic_on_session: None,
    }));
    let result = serve_engine(
        listener,
        engine,
        policy,
        drain_budget,
        cancellation,
        observer,
    );
    if let Some(cpu) = cpu {
        let joined = cpu.shutdown().map_err(RawAsyncServeFatal::WorkerSpawn);
        result.and(joined.map(|_| ()))
    } else {
        result
    }
}

/// Serves one `HTTPUpgrade` engine generation on the shared async executor.
///
/// # Errors
/// Returns listener, Reality CPU worker, or async executor/bridge startup failures.
#[cfg(feature = "transport-httpupgrade")]
#[allow(clippy::too_many_arguments, reason = "One prepared server owner")]
pub fn serve_http_upgrade_async<R, D, S>(
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    security: crate::http_upgrade_server::HttpUpgradeSecurity,
    plan: Arc<weneed_config_adapter::HttpUpgradePlan>,
    trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    policy: PlainVlessServerPolicy,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let (cpu, reality) = if security.is_reality() {
        let reality = RealityServerAsyncObserver::default();
        reality.configure_fallback_limit(
            security.reality_fallback_max_connections(),
            policy.max_active_connections(),
        );
        observer.install_reality(reality.clone());
        let cpu = RealityCpuOwner::start(policy.max_pending_handshakes(), cancellation.clone())
            .map_err(RawAsyncServeFatal::WorkerSpawn)?;
        reality.install_cpu(cpu.state());
        (Some(cpu), Some(reality))
    } else {
        (None, None)
    };
    let engine = RawServerEngine::HttpUpgrade(Box::new(HttpUpgradeEngineConfig {
        service,
        security,
        plan,
        trusted_proxies,
        policy,
        drain_budget,
        cpu: cpu.as_ref().map(RealityCpuOwner::handle),
        reality,
    }));
    let result = serve_engine(
        listener,
        engine,
        policy,
        drain_budget,
        cancellation,
        observer,
    );
    if let Some(cpu) = cpu {
        let joined = cpu.shutdown().map_err(RawAsyncServeFatal::WorkerSpawn);
        result.and(joined.map(|_| ()))
    } else {
        result
    }
}

/// Serves one legacy HTTP engine generation on the shared async executor.
///
/// # Errors
/// Returns listener, Reality CPU worker, or async executor/bridge startup failures.
#[cfg(feature = "transport-legacy-http")]
pub fn serve_legacy_http<R, D, S>(
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    server: crate::legacy_http_server::Server,
    policy: PlainVlessServerPolicy,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let (cpu, reality) = if server.is_reality() {
        let reality = RealityServerAsyncObserver::default();
        reality.configure_fallback_limit(
            server.reality_fallback_max_connections(),
            policy.max_active_connections(),
        );
        observer.install_reality(reality.clone());
        let cpu = RealityCpuOwner::start(policy.max_pending_handshakes(), cancellation.clone())
            .map_err(RawAsyncServeFatal::WorkerSpawn)?;
        reality.install_cpu(cpu.state());
        (Some(cpu), Some(reality))
    } else {
        (None, None)
    };
    let engine = RawServerEngine::LegacyHttp {
        service,
        server: Arc::new(server),
        policy,
        cpu: cpu.as_ref().map(RealityCpuOwner::handle),
        reality,
    };
    let result = serve_engine(
        listener,
        engine,
        policy,
        drain_budget,
        cancellation,
        observer,
    );
    if let Some(cpu) = cpu {
        let joined = cpu.shutdown().map_err(RawAsyncServeFatal::WorkerSpawn);
        result.and(joined.map(|_| ()))
    } else {
        result
    }
}

/// Engine-independent serve sequence: configure socket, constant bridge,
/// runtime owner, accept loop, bounded drain, ordered shutdown.
///
/// # Errors
/// Returns listener configuration/accept failures or executor/bridge spawn failures.
pub fn serve_engine<R, D, S>(
    listener: TcpInboundListener,
    engine: RawServerEngine<R, D, S>,
    limits: PlainVlessServerPolicy,
    drain_budget: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    if let Err(source) = listener.socket.set_nonblocking(true) {
        return Err(RawAsyncServeFatal::Listener(source));
    }
    let limit_bridge = matches!(&engine, RawServerEngine::Reality { .. }) || {
        #[cfg(feature = "transport-legacy-http")]
        let legacy_http_reality =
            matches!(&engine, RawServerEngine::LegacyHttp { cpu: Some(_), .. });
        #[cfg(not(feature = "transport-legacy-http"))]
        let legacy_http_reality = false;
        #[cfg(feature = "transport-ws")]
        let ws_reality = matches!(&engine, RawServerEngine::Ws(cfg) if cfg.cpu.is_some());
        #[cfg(not(feature = "transport-ws"))]
        let ws_reality = false;
        #[cfg(feature = "transport-httpupgrade")]
        let hu_reality = matches!(&engine, RawServerEngine::HttpUpgrade(cfg) if cfg.cpu.is_some());
        #[cfg(not(feature = "transport-httpupgrade"))]
        let hu_reality = false;
        legacy_http_reality || ws_reality || hu_reality
    };
    let worker_cancellation = cancellation.clone();
    let worker_observer = observer.clone();
    serve_owned(
        limits,
        limit_bridge,
        cancellation,
        observer,
        move |handle| async move {
            let listener = match listener.into_async() {
                Ok(listener) => listener,
                Err(source) => return Some(source),
            };
            run_raw_server(
                listener,
                engine,
                drain_budget,
                worker_cancellation,
                worker_observer,
                handle,
            )
            .await
        },
    )
}

/// Runs a caller-provided accept future on an owned async driver and establish bridge.
///
/// # Errors
/// Returns bridge/driver creation failures or a fatal listener error from `serve`.
pub fn serve_owned<F: Future<Output = Option<io::Error>>>(
    limits: PlainVlessServerPolicy,
    limit_bridge: bool,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    serve: impl FnOnce(RawServerEstablishHandle) -> F,
) -> Result<(), RawAsyncServeFatal> {
    serve_owned_with_worker_stack(limits, limit_bridge, cancellation, observer, None, serve)
}

/// Runs a caller-provided accept future on an owned async driver with an optional worker stack size.
///
/// # Errors
/// Returns bridge/driver creation failures or a fatal listener error from `serve`.
pub fn serve_owned_with_worker_stack<F: Future<Output = Option<io::Error>>>(
    limits: PlainVlessServerPolicy,
    limit_bridge: bool,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    worker_stack: Option<usize>,
    serve: impl FnOnce(RawServerEstablishHandle) -> F,
) -> Result<(), RawAsyncServeFatal> {
    let bridge_result = if limit_bridge {
        RawServerEstablishBridge::start_with_inflight_limit(limits.max_pending_handshakes())
    } else {
        RawServerEstablishBridge::start(limits.max_pending_handshakes())
    };
    let mut bridge = match bridge_result {
        Ok(bridge) => bridge,
        Err(source) => return Err(RawAsyncServeFatal::WorkerSpawn(source)),
    };
    observer.install_bridge(bridge.state());
    let mut driver = match RawServerAsyncDriver::with_worker_stack(worker_stack) {
        Ok(driver) => driver,
        Err(source) => {
            let _joined = bridge.shutdown();
            return Err(RawAsyncServeFatal::WorkerSpawn(source));
        }
    };
    let _accept_stop_guard = AcceptStopGuard(observer);
    // Declared after both owners so unwinding signals executing bridge jobs
    // before either Runtime::drop or the bridge's synchronous join begins.
    let stop_on_owner_exit = RawServerStopGuard(cancellation);
    observer.owner_alive(true);
    observer.runtime_alive(true);
    observer.listener_alive(true);
    let fatal = driver.block_on(serve(bridge.handle()));
    // Also covers listener conversion failure before run_raw_server begins.
    drop(stop_on_owner_exit);
    observer.listener_alive(false);
    observer.owner_alive(false);
    driver.shutdown();
    observer.runtime_alive(false);
    let _joined = bridge.shutdown();
    fatal.map_or(Ok(()), |source| Err(RawAsyncServeFatal::Listener(source)))
}

/// Accept loop with the dual semaphore capacity: when either budget is full
/// the accept future parks before touching the listener, so the kernel
/// backlog remains the only wait queue, matching the synchronous
/// `wait_for_capacity` behavior.
pub async fn run_raw_server<R, D, S>(
    listener: TcpInboundListener<tokio::net::TcpListener>,
    engine: RawServerEngine<R, D, S>,
    drain_budget: Duration,
    cancellation: CancellationToken,
    observer: RawServerAsyncObserver,
    bridge: RawServerEstablishHandle,
) -> Option<io::Error>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    run_raw_servers(vec![listener], engine, drain_budget, cancellation, observer, bridge).await
}

/// Runs one or more raw async TCP listeners against `engine` until cancelled or a fatal accept error occurs.
///
/// # Panics
///
/// Under `#[cfg(test)]`, spawns a deliberately panicking session task when
/// `engine.test_panic_on_session()` matches the accepted session sequence number.
pub async fn run_raw_servers<R, D, S>(
    listeners: Vec<TcpInboundListener<tokio::net::TcpListener>>,
    engine: RawServerEngine<R, D, S>,
    drain_budget: Duration,
    cancellation: CancellationToken,
    observer: RawServerAsyncObserver,
    bridge: RawServerEstablishHandle,
) -> Option<io::Error>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let limits = match &engine {
        #[cfg(feature = "transport-legacy-http")]
        RawServerEngine::LegacyHttp { policy, .. } => *policy,
        #[cfg(feature = "transport-xhttp")]
        RawServerEngine::Xhttp { policy, .. } => *policy,
        RawServerEngine::Reality { policy, .. } | RawServerEngine::Plain { policy, .. } => *policy,
        RawServerEngine::Tls { policy, .. } => policy.limits(),
        #[cfg(feature = "transport-ws")]
        RawServerEngine::Ws(cfg) => cfg.policy,
        #[cfg(feature = "transport-httpupgrade")]
        RawServerEngine::HttpUpgrade(cfg) => cfg.policy,
    };
    let active = Arc::new(Semaphore::new(limits.max_active_connections()));
    let handshakes = Arc::new(Semaphore::new(limits.max_pending_handshakes()));
    let vet_sources = listeners
        .iter()
        .any(TcpInboundListener::has_admission_filter);
    let mut listeners = Some(listeners);
    let mut next_listener = 0;
    let mut admission = TcpAdmission::new(None);
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut fatal = None;
    loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            () = observer.accept_stop().cancel.cancelled(), if listeners.is_some() => {
                admission.discard_pending();
                drop(listeners.take());
                observer.listener_alive(false);
                observer.accept_stop().mark_stopped();
            }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(joined) = joined {
                    observer.task_joined(joined);
                }
                observer.session_task_count(tasks.len());
            }
            admitted = admission.next_vetted(
                accept_tcp_set(listeners.as_deref().unwrap_or(&[]), &mut next_listener),
                reserve(&active, &handshakes, &observer),
                vet_sources,
            ), if listeners.is_some() && tasks.len() < limits.max_active_connections() => {
                let (AcceptedTcp { socket, peer, accepted_at, outer_permit }, (active_permit, handshake_permit)) = match admitted {
                    Ok(Some(admitted)) => admitted,
                    Ok(None) => continue,
                    Err(source) => {
                        observer.accept_failed();
                        fatal = Some(source);
                        break;
                    }
                };
                let active_permit = active_permit.admit();
                let handshake_permit = handshake_permit.admit();
                let worker_number = observer.connection_accepted();
                #[cfg(not(test))]
                let _ = worker_number;
                let permits = RawSessionPermits::new(active_permit, handshake_permit, &observer)
                    .with_outer_permit(outer_permit);
                observer.task_started();
                #[cfg(test)]
                if engine.test_panic_on_session() == Some(worker_number) {
                    let guard = SessionTaskGuard::new(&observer);
                    tasks.spawn(async move {
                        let _permits = permits;
                        let _guard = guard;
                        panic!("injected raw async session panic");
                    });
                    observer.session_task_count(tasks.len());
                    continue;
                }
                tasks.spawn(spawn_session(
                    socket,
                    &engine,
                    RawSessionContext {
                        permits,
                        accepted_at,
                        peer: Some(peer),
                        cancellation: cancellation.clone(),
                        observer: observer.clone(),
                        bridge: bridge.clone(),
                    },
                ));
                observer.session_task_count(tasks.len());
            }
        }
    }
    // A listener fatal is an internal stop too. Signal the same local token
    // held by sessions and executing bridge jobs before waiting for either.
    drop(admission);
    cancellation.cancel();
    observer.listener_alive(false);
    let drain = drain_all(&mut tasks, &observer);
    if tokio::time::timeout(drain_budget, drain).await.is_err() {
        observer.frontend_drain_timed_out();
        tasks.abort_all();
        drain_all(&mut tasks, &observer).await;
    }
    // The listener is released only after every session task joined, matching
    // the sync executor's publication order; the fixture's rebind assertion
    // observes the socket free after serve returns.
    drop(listeners);
    fatal
}

async fn accept_tcp_set(
    listeners: &[TcpInboundListener<tokio::net::TcpListener>],
    next: &mut usize,
) -> io::Result<Option<AcceptedTcp>> {
    use std::task::Poll;

    let (index, socket, peer) = match listeners {
        [] => return std::future::pending().await,
        [listener] => {
            let (socket, peer) = accept_tcp(&listener.socket).await?;
            (0, socket, peer)
        }
        _ => {
            std::future::poll_fn(|cx| {
                for offset in 0..listeners.len() {
                    let index = (*next + offset) % listeners.len();
                    if let Some(listener) = listeners.get(index)
                        && let Poll::Ready(result) = listener.socket.poll_accept(cx)
                    {
                        *next = (index + 1) % listeners.len();
                        return Poll::Ready(result.map(|(socket, peer)| (index, socket, peer)));
                    }
                }
                Poll::Pending
            })
            .await?
        }
    };
    Ok(listeners
        .get(index)
        .and_then(|listener| listener.admit_accepted(socket, peer)))
}

async fn accept_tcp(
    listener: &tokio::net::TcpListener,
) -> io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
    #[cfg(test)]
    {
        lifecycle_tests::accept_or_injected(listener).await
    }
    #[cfg(not(test))]
    listener.accept().await
}

async fn reserve(
    active: &Arc<Semaphore>,
    handshakes: &Arc<Semaphore>,
    observer: &RawServerAsyncObserver,
) -> io::Result<(ReservedPermit, ReservedPermit)> {
    let active = Arc::clone(active)
        .acquire_owned()
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::Interrupted))?;
    let active = ReservedPermit::new(active, observer, false);
    let handshake = Arc::clone(handshakes)
        .acquire_owned()
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::Interrupted))?;
    let handshake = ReservedPermit::new(handshake, observer, true);
    Ok((active, handshake))
}

pub async fn drain_all(tasks: &mut JoinSet<()>, observer: &RawServerAsyncObserver) {
    while let Some(joined) = tasks.join_next().await {
        observer.task_joined(joined);
        observer.session_task_count(tasks.len());
    }
}

type SessionFuture = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

#[allow(
    clippy::too_many_lines,
    reason = "The accept owner transfers the socket, permits and task guard to exactly one transport"
)]
fn spawn_session<R, D, S>(
    socket: tokio::net::TcpStream,
    engine: &RawServerEngine<R, D, S>,
    context: RawSessionContext,
) -> SessionFuture
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    // Construct the finished lease before spawn/first poll. An immediately
    // aborted task still owns and drops it, just as it drops its permits.
    let guard = SessionTaskGuard::new(&context.observer);
    match engine {
        #[cfg(feature = "transport-xhttp")]
        RawServerEngine::Xhttp { server, .. } => {
            let server = Arc::clone(server);
            Box::pin(async move {
                let _guard = guard;
                server.run(socket, context).await;
            })
        }
        #[cfg(feature = "transport-httpupgrade")]
        RawServerEngine::HttpUpgrade(cfg) => {
            let service = Arc::clone(&cfg.service);
            let security = cfg.security.clone();
            let plan = Arc::clone(&cfg.plan);
            let trusted_proxies = cfg.trusted_proxies.clone();
            let policy = cfg.policy;
            let close_budget = cfg.drain_budget;
            let cpu = cfg.cpu.clone();
            let reality = cfg.reality.clone();
            Box::pin(async move {
                let _guard = guard;
                crate::http_upgrade_server::run(
                    socket,
                    service,
                    security,
                    &plan,
                    trusted_proxies,
                    policy,
                    close_budget,
                    context,
                    cpu,
                    reality,
                )
                .await;
            })
        }
        #[cfg(feature = "transport-legacy-http")]
        RawServerEngine::LegacyHttp {
            service,
            server,
            cpu,
            reality,
            ..
        } => {
            let service = Arc::clone(service);
            let server = Arc::clone(server);
            let cpu = cpu.clone();
            let reality = reality.clone();
            Box::pin(async move {
                let _guard = guard;
                Box::pin(crate::legacy_http_server::run(
                    socket, server, service, context, cpu, reality,
                ))
                .await;
            })
        }
        #[cfg(feature = "transport-ws")]
        RawServerEngine::Ws(cfg) => {
            let service = Arc::clone(&cfg.service);
            let security = cfg.security.clone();
            let options = cfg.options.clone();
            let policy = cfg.policy;
            let cpu = cfg.cpu.clone();
            let reality = cfg.reality.clone();
            Box::pin(async move {
                let _guard = guard;
                crate::ws_server_session::run_ws_session(
                    socket, service, security, options, policy, context, cpu, reality,
                )
                .await;
            })
        }
        RawServerEngine::Reality {
            service,
            runtime,
            network,
            cpu,
            reality,
            ..
        } => {
            let service = Arc::clone(service);
            let handshake = RealityAsyncHandshakeContext::new(
                Arc::clone(runtime),
                Arc::clone(network),
                cpu.clone(),
                context.cancellation.clone(),
                context.observer.clone(),
                reality.buffers(),
            );
            let reality = reality.clone();
            Box::pin(async move {
                let _guard = guard;
                run_reality_session(socket, service, context, handshake, reality).await;
            })
        }
        RawServerEngine::Plain {
            service, policy, ..
        } => {
            let service = Arc::clone(service);
            let policy = *policy;
            Box::pin(async move {
                let _guard = guard;
                run_plain_session(socket, service, policy, context).await;
            })
        }
        RawServerEngine::Tls {
            service,
            tls,
            policy,
            ..
        } => {
            let service = Arc::clone(service);
            let tls = Arc::clone(tls);
            let policy = *policy;
            Box::pin(async move {
                let _guard = guard;
                run_tls_session(socket, service, tls, policy, context).await;
            })
        }
    }
}
