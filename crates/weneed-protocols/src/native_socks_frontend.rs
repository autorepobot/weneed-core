// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared bounded SOCKS admission, session leases and frontend task joins.
//! Accounting stays statically attached to each Core's concrete observer.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use weneed_config_adapter::CoreConfigPlan;
use weneed_reality_server_flight::CancellationToken;

use crate::CoreHostPolicy;
use crate::native_frontend_owner::NativeFrontendTaskOwner;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::listener_socket::InboundStreamIo;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::proxy_protocol::{InboundEndpointContext, read_proxy_protocol_header};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::sni_router::{SniRouterServices, dispatch_stream_to_slot};
use crate::native_socks_transport::{
    NativeFrontendReport, NativeSocksDispatcher, NativeUploadReady,
};
use crate::socks_async_auth::SocksAsyncAuthHandle;
use crate::socks_async_session::{AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::tcp_inbound::{AcceptedTcp, TcpAdmission};

/// Methods perform bounded synchronous bookkeeping on the concrete owner.
/// No extra queue, observer allocation or report wrapper is introduced here.
pub trait NativeFrontendAccounting: Send + Sync + 'static {
    type Report: NativeFrontendReport;

    fn permit_reserved(&self, handshake: bool);
    fn permit_reservation_released(&self, handshake: bool);
    fn session_admitted(&self) -> usize;
    fn handshake_released(&self);
    fn session_finished(&self);
    fn session_finished_id(&self, _id: usize) {
        self.session_finished();
    }
    fn session_cancellation(&self, _id: usize) -> Option<CancellationToken> {
        None
    }
    fn session_future_started(&self, bytes: usize);
    fn session_future_finished(&self, bytes: usize);
    fn observe_session(&self, event: AsyncSocksSessionEvent, at: Instant);
    fn frontend_joined(&self, result: Result<(), tokio::task::JoinError>);
    fn frontend_population(&self, len: usize);
    fn accept_failed(&self);
    fn record_session(
        &self,
        id: usize,
        admitted_at: Instant,
        peer_addr: SocketAddr,
        report: Self::Report,
    );

    #[cfg(any(test, feature = "test-support"))]
    fn before_session(&self, _id: usize) {}
    #[cfg(any(test, feature = "test-support"))]
    fn test_connect_reply_failure_after(&self, _id: usize) -> Option<usize> {
        None
    }
}

/// Drop guard ensuring reservation release accounting runs before the underlying
/// semaphore permit is returned (or after `admit` transfers ownership of the permit).
struct PermitReservationGuard<O: NativeFrontendAccounting> {
    observer: Arc<O>,
    handshake: bool,
}
impl<O: NativeFrontendAccounting> Drop for PermitReservationGuard<O> {
    fn drop(&mut self) {
        self.observer.permit_reservation_released(self.handshake);
    }
}

/// A permit may be held before accept. It is not yet an admitted socket or
/// task, and is returned even when select drops the pending accept future.
struct ReservedPermit<O: NativeFrontendAccounting> {
    _guard: PermitReservationGuard<O>,
    permit: OwnedSemaphorePermit,
}
impl<O: NativeFrontendAccounting> ReservedPermit<O> {
    fn new(permit: OwnedSemaphorePermit, observer: &Arc<O>, handshake: bool) -> Self {
        observer.permit_reserved(handshake);
        Self {
            _guard: PermitReservationGuard {
                observer: Arc::clone(observer),
                handshake,
            },
            permit,
        }
    }
    fn admit(self) -> OwnedSemaphorePermit {
        self.permit
    }
}

struct SessionLease<O: NativeFrontendAccounting> {
    inbound: Option<Arc<crate::vless_inbound_transports::VlessInboundState>>,
    id: usize,
    socks_peer: std::net::SocketAddr,
    observer: Arc<O>,
    handshake: Mutex<Option<OwnedSemaphorePermit>>,
    _active: OwnedSemaphorePermit,
}

struct SessionFutureStorage<'a, O: NativeFrontendAccounting> {
    observer: &'a O,
    bytes: usize,
}
impl<'a, O: NativeFrontendAccounting> SessionFutureStorage<'a, O> {
    fn new(observer: &'a O, bytes: usize) -> Self {
        observer.session_future_started(bytes);
        Self { observer, bytes }
    }
}
impl<O: NativeFrontendAccounting> Drop for SessionFutureStorage<'_, O> {
    fn drop(&mut self) {
        self.observer.session_future_finished(self.bytes);
    }
}

impl<O: NativeFrontendAccounting> AsyncSocksSessionObserver for SessionLease<O> {
    #[cfg(any(test, feature = "test-support"))]
    fn test_connect_reply_failure_after(&self) -> Option<usize> {
        self.observer.test_connect_reply_failure_after(self.id)
    }
    fn core_session_id(&self) -> Option<usize> {
        Some(self.id)
    }
    fn socks_peer_addr(&self) -> Option<std::net::SocketAddr> {
        Some(self.socks_peer)
    }
    fn observe(&self, event: AsyncSocksSessionEvent, at: Instant) {
        self.observer.observe_session(event, at);
        if event == AsyncSocksSessionEvent::HandshakeFinished {
            let mut permit = self
                .handshake
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(released) = permit.take() {
                if let Some(raw) = &self.inbound {
                    raw.handshake_finished();
                }
                self.observer.handshake_released();
                drop(released);
            }
        }
    }
}
impl<O: NativeFrontendAccounting> Drop for SessionLease<O> {
    fn drop(&mut self) {
        self.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
        if let Some(raw) = &self.inbound {
            raw.frontend_finished();
        }
        self.observer.session_finished_id(self.id);
    }
}

pub async fn drain_native_frontend<O: NativeFrontendAccounting>(
    frontend: &mut NativeFrontendTaskOwner<()>,
    observer: &O,
) {
    while let Some(result) = frontend.join_next().await {
        joined(result, observer);
    }
}
fn joined<O: NativeFrontendAccounting>(result: Result<(), tokio::task::JoinError>, observer: &O) {
    observer.frontend_joined(result);
}

/// Accepts inbound TCP connections on a single SOCKS listener and spawns bounded frontend sessions.
///
/// # Errors
///
/// Returns an `io::Error` if the primary inbound plan is missing or not SOCKS, if listener accept
/// fails, or if spawning a frontend session task fails.
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit Core-owned resource boundary delegating to accept_native_sessions_with_netns"
)]
pub async fn accept_native_sessions<D, O>(
    listener: tokio::net::TcpListener,
    config: Arc<CoreConfigPlan>,
    policy: CoreHostPolicy,
    dispatcher: Arc<D>,
    auth: Option<SocksAsyncAuthHandle>,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    parent: &CancellationToken,
    stop: &CancellationToken,
    accept_stop: &crate::core_host::AcceptStopSignal,
    on_accept_stop: Option<Box<dyn FnOnce() + Send>>,
    observer: &Arc<O>,
    frontend: &mut NativeFrontendTaskOwner<()>,
) -> io::Result<()>
where
    D: NativeSocksDispatcher + ?Sized + 'static,
    O: NativeFrontendAccounting<Report = <D::Session as NativeUploadReady>::Report>,
{
    accept_native_sessions_with_netns(
        listener,
        #[cfg(target_os = "linux")]
        None,
        config,
        policy,
        dispatcher,
        auth,
        resource_budgets,
        listener_budget,
        parent,
        stop,
        accept_stop,
        on_accept_stop,
        observer,
        frontend,
    )
    .await
}

/// Accepts inbound TCP connections on a single SOCKS listener with an optional physical Linux
/// network namespace handle attached to every accepted session's endpoint context.
///
/// # Errors
///
/// Returns an `io::Error` if the primary inbound plan is missing or not SOCKS, if listener accept
/// fails, or if spawning a frontend session task fails.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Explicit Core-owned resource boundary and unified accept/admission select loop"
)]
pub async fn accept_native_sessions_with_netns<D, O>(
    listener: tokio::net::TcpListener,
    #[cfg(target_os = "linux")] physical_netns: Option<
        Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>,
    >,
    config: Arc<CoreConfigPlan>,
    policy: CoreHostPolicy,
    dispatcher: Arc<D>,
    auth: Option<SocksAsyncAuthHandle>,
    resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    parent: &CancellationToken,
    stop: &CancellationToken,
    accept_stop: &crate::core_host::AcceptStopSignal,
    mut on_accept_stop: Option<Box<dyn FnOnce() + Send>>,
    observer: &Arc<O>,
    frontend: &mut NativeFrontendTaskOwner<()>,
) -> io::Result<()>
where
    D: NativeSocksDispatcher + ?Sized + 'static,
    O: NativeFrontendAccounting<Report = <D::Session as NativeUploadReady>::Report>,
{
    let Some(primary_inbound) = config.inbounds().first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native SOCKS frontend requires a primary inbound",
        ));
    };
    if primary_inbound.socks().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native SOCKS frontend requires a SOCKS primary inbound",
        ));
    }
    let active = Arc::new(Semaphore::new(policy.listener().max_active_sessions()));
    let handshakes = Arc::new(Semaphore::new(policy.listener().max_pending_handshakes()));
    let streams = resource_budgets.streams.clone();
    let listener_budget =
        listener_budget.unwrap_or_else(|| resource_budgets.new_inbound_listener_budget());
    let mut admission = TcpAdmission::new(primary_inbound.access_control().map(Arc::as_ref));
    let mut listener = Some(listener);
    loop {
        tokio::select! {
            biased;
            () = parent.cancelled() => return Ok(()),
            () = stop.cancelled() => return Ok(()),
            () = accept_stop.cancel.cancelled(), if listener.is_some() => {
                drop(listener.take());
                if let Some(cb) = on_accept_stop.take() {
                    cb();
                }
                accept_stop.mark_stopped();
            }
            result = frontend.join_next(), if !frontend.is_empty() => {
                if let Some(result) = result {
                    joined(result, observer.as_ref());
                }
            }
            accepted = admission.next(
                async {
                    match listener.as_ref() {
                        Some(active_listener) => active_listener.accept().await,
                        None => std::future::pending().await,
                    }
                },
                async {
                let active = Arc::clone(&active).acquire_owned().await
                    .map_err(|_| io::Error::from(io::ErrorKind::Interrupted))?;
                let active = ReservedPermit::new(active, observer, false);
                let handshake = Arc::clone(&handshakes).acquire_owned().await
                    .map_err(|_| io::Error::from(io::ErrorKind::Interrupted))?;
                let handshake = ReservedPermit::new(handshake, observer, true);
                Ok((active, handshake))
            }), if listener.is_some() && frontend.len() < policy.listener().max_active_sessions() => {
                let Some((AcceptedTcp { socket, peer: peer_addr, accepted_at: admitted_at, outer_permit: _ }, (active, handshake))) =
                    accepted.inspect_err(|_| observer.accept_failed())?
                else {
                    continue;
                };
                crate::listener_socket::apply_accepted_tcp_options(
                    &socket,
                    primary_inbound.socket_options(),
                );
                #[cfg(test)]
                if let Ok(nodelay) = socket.nodelay() {
                    LAST_FAST_PATH_NODELAY.store(
                        if nodelay { 2 } else { 1 },
                        std::sync::atomic::Ordering::Release,
                    );
                }
                let Some(outer_permit) = resource_budgets.admit_outer_inbound(
                    &listener_budget,
                    Some(peer_addr.ip()),
                ) else {
                    drop(socket);
                    continue;
                };
                let active = active.admit();
                let handshake = handshake.admit();
                let id = observer.session_admitted();
                let lease = SessionLease {
                    inbound: None,
                    id,
                    socks_peer: peer_addr,
                    observer: Arc::clone(observer),
                    handshake: Mutex::new(Some(handshake)),
                    _active: active,
                };
                let config = Arc::clone(&config);
                let dispatcher = Arc::clone(&dispatcher);
                let streams = streams.clone();
                let auth = auth.clone();
                #[cfg(target_os = "linux")]
                let session_netns = physical_netns.clone();
                let parent_session = stop.clone();
                let local_session = observer.session_cancellation(id);
                let cancellation = local_session.clone().unwrap_or_else(|| parent_session.clone());
                frontend.spawn(async move {
                    let _outer_permit = outer_permit;
                    #[cfg(any(test, feature = "test-support"))]
                    lease.observer.before_session(id);
                    let Some((socket_options, socks_plan)) = config.inbounds().first().and_then(
                        |inbound| {
                            inbound
                                .socks()
                                .map(|socks| (inbound.socket_options().clone(), socks))
                        },
                    ) else {
                        return;
                    };
                    let session = Box::pin(crate::native_socks_relay::serve_native_socks_session_with_options_and_netns(
                        socket,
                        socket_options,
                        #[cfg(target_os = "linux")]
                        session_netns,
                        dispatcher.as_ref(),
                        crate::native_socks_relay::SocksSessionContext {
                            plan: socks_plan,
                            auth: auth.as_ref(),
                            admitted_at,
                            policy: policy.listener().session(),
                            cancellation: &cancellation,
                            observer: &lease,
                            streams: &streams,
                        },
                    ));
                    let storage = SessionFutureStorage::new(lease.observer.as_ref(), std::mem::size_of_val(session.as_ref().get_ref()));
                    let report = await_session_owner(session, local_session, &parent_session, None).await;
                    drop(storage);
                    lease.observer.record_session(id, admitted_at, peer_addr, report);
                })?;
                observer.frontend_population(frontend.len());
            }
        }
    }
}

/// Forward Core stop to an optional session token while retaining and awaiting
/// the original business future. Runs inside its existing frontend task.
async fn await_session_owner<F: std::future::Future>(
    session: F,
    local: Option<CancellationToken>,
    parent: &CancellationToken,
    inbound_stop: Option<&CancellationToken>,
) -> F::Output {
    let Some(local) = local else {
        return session.await;
    };
    tokio::pin!(session);
    tokio::select! {
        biased;
        () = parent.cancelled() => { local.cancel(); session.await }
        () = async {
            if let Some(stop) = inbound_stop {
                stop.cancelled().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => { local.cancel(); session.await }
        report = &mut session => report,
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub struct PreparedRawInbound {
    pub index: usize,
    pub access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    pub socket_options: weneed_config_adapter::InboundSocketOptions,
}

#[cfg(feature = "experimental-vless-raw-async")]
pub struct BoundRawInbound {
    pub listener: tokio::net::TcpListener,
    pub spec: PreparedRawInbound,
    #[cfg(target_os = "linux")]
    pub netns: Option<Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>>,
}

/// Accepts inbound TCP connections across multiple bound listeners and dispatches them to SNI/inbound slots.
///
/// # Errors
///
/// Returns an `io::Error` if no listeners are provided, if any listener references an out-of-bounds
/// inbound index, if listener accept fails, or if spawning a frontend session task fails.
#[cfg(feature = "experimental-vless-raw-async")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Multi-listener round-robin accept loop owns all explicit Core admission, budget, and stop handles"
)]
pub async fn accept_native_inbound_listeners<D, O>(
    mut listeners: Vec<BoundRawInbound>,
    config: Arc<CoreConfigPlan>,
    policy: CoreHostPolicy,
    dispatcher: Arc<D>,
    services: Arc<SniRouterServices>,
    auth: Option<SocksAsyncAuthHandle>,
    parent: &CancellationToken,
    stop: &CancellationToken,
    accept_stop: &crate::core_host::AcceptStopSignal,
    mut on_accept_stop: Option<Box<dyn FnOnce() + Send>>,
    observer: &Arc<O>,
    frontend: &mut NativeFrontendTaskOwner<()>,
) -> io::Result<()>
where
    D: NativeSocksDispatcher<Session = crate::socks_raw_async_session::RawUploadReady>
        + ?Sized
        + 'static,
    O: NativeFrontendAccounting<Report = <D::Session as NativeUploadReady>::Report>,
{
    let active = Arc::new(Semaphore::new(policy.listener().max_active_sessions()));
    let handshakes = Arc::new(Semaphore::new(policy.listener().max_pending_handshakes()));
    let streams = services.resource_budgets.streams.clone();
    let mut rr_cursor = 0usize;
    if listeners.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "multi-inbound frontend requires at least one listener",
        ));
    }
    for bound in &listeners {
        let idx = bound.spec.index;
        if config.inbounds().get(idx).is_none()
            || services.inbound_budgets.get(idx).is_none()
            || services.slots.get(idx).is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("multi-inbound listener index {idx} is out of bounds"),
            ));
        }
    }
    // Keep one persistent cancellation waiter per VLESS slot. A stop must
    // release every bound address even when no new connections arrive.
    let mut stops = services.slots.iter().enumerate().filter_map(|(index, slot)| {
        let crate::sni_router::PreparedInboundSlot::Vless(vless) = slot else { return None };
        listeners.iter().any(|entry| entry.spec.index == index).then(|| {
            (index, vless.state.listener(), Box::pin(vless.state.stop.cancelled()))
        })
    }).collect::<Vec<_>>();
    let mut tcp_stopped = false;
    loop {
        tokio::select! {
            biased;
            () = parent.cancelled() => return Ok(()),
            () = stop.cancelled() => return Ok(()),
            () = accept_stop.cancel.cancelled(), if !tcp_stopped => {
                tcp_stopped = true;
                listeners.clear();
                stops.clear();
                if let Some(cb) = on_accept_stop.take() {
                    cb();
                }
                accept_stop.mark_stopped();
            }
            pos = std::future::poll_fn(|cx| {
                stops.iter_mut().position(|(_, _, wait)| wait.as_mut().poll(cx).is_ready())
                    .map_or(std::task::Poll::Pending, std::task::Poll::Ready)
            }), if !stops.is_empty() => {
                let (index, _lease, _wait) = stops.swap_remove(pos);
                listeners.retain(|entry| entry.spec.index != index);
                rr_cursor = 0;
            }
            result = frontend.join_next(), if !frontend.is_empty() => {
                if let Some(result) = result {
                    joined(result, observer.as_ref());
                }
            }
            accepted = async {
                let (slot_idx, socket, peer_addr, admitted_at) = std::future::poll_fn(|cx| {
                    let count = listeners.len();
                    for offset in 0..count {
                        let idx = (rr_cursor + offset) % count;
                        let Some(slot) = listeners.get(idx) else {
                            continue;
                        };
                        let control = slot
                            .spec
                            .access_control
                            .as_deref()
                            .or_else(|| {
                                config
                                    .inbounds()
                                    .get(slot.spec.index)
                                    .and_then(|inbound| inbound.access_control().map(Arc::as_ref))
                            });
                        loop {
                            match slot.listener.poll_accept(cx) {
                                std::task::Poll::Ready(Ok((socket, peer))) => {
                                    if control.is_some_and(|acl| !acl.allows(peer.ip())) {
                                        drop(socket);
                                        continue;
                                    }
                                    rr_cursor = (idx + 1) % count;
                                    return std::task::Poll::Ready(Ok::<_, io::Error>((
                                        idx,
                                        socket,
                                        peer,
                                        Instant::now(),
                                    )));
                                }
                                std::task::Poll::Ready(Err(err)) => {
                                    return std::task::Poll::Ready(Err(err));
                                }
                                std::task::Poll::Pending => break,
                            }
                        }
                    }
                    std::task::Poll::Pending
                })
                .await?;
                let active_permit = Arc::clone(&active)
                    .acquire_owned()
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::Interrupted))?;
                let active_reserved = ReservedPermit::new(active_permit, observer, false);
                let handshake_permit = Arc::clone(&handshakes)
                    .acquire_owned()
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::Interrupted))?;
                let handshake_reserved = ReservedPermit::new(handshake_permit, observer, true);
                Ok::<_, io::Error>((slot_idx, socket, peer_addr, admitted_at, active_reserved, handshake_reserved))
            }, if !tcp_stopped && !listeners.is_empty() && frontend.len() < policy.listener().max_active_sessions() => {
                let (slot_idx, socket, peer_addr, admitted_at, active_reserved, handshake_reserved) =
                    accepted.inspect_err(|_| observer.accept_failed())?;
                let Some(slot) = listeners.get(slot_idx) else {
                    drop(socket);
                    continue;
                };
                crate::listener_socket::apply_accepted_tcp_options(
                    &socket,
                    &slot.spec.socket_options,
                );
                let inbound_index = slot.spec.index;
                let accept_proxy_protocol = slot.spec.socket_options.accept_proxy_protocol;
                let physical_socket_options = slot.spec.socket_options.clone();
                #[cfg(target_os = "linux")]
                let physical_netns = slot.netns.clone();
                let Some(inbound_budget) = services.inbound_budgets.get(inbound_index) else {
                    drop(socket);
                    continue;
                };
                let Some(outer_permit) = services.resource_budgets.admit_outer_inbound(
                    inbound_budget,
                    Some(peer_addr.ip()),
                ) else {
                    drop(socket);
                    continue;
                };
                let active_permit = active_reserved.admit();
                let handshake_permit = handshake_reserved.admit();
                let vless = match services.slots.get(inbound_index) {
                    Some(crate::sni_router::PreparedInboundSlot::Vless(vless)) => Some(&vless.state),
                    _ => None,
                };
                let inbound_stop = vless.map(|state| state.stop.clone());
                if inbound_stop.as_ref().is_some_and(CancellationToken::is_cancelled) {
                    continue;
                }
                let inbound = vless.cloned();
                if let Some(raw) = &inbound {
                    raw.frontend_admitted();
                }
                let joined = inbound.clone().map(|raw| {
                    Box::new(move |error: Option<&tokio::task::JoinError>| raw.frontend_joined(error))
                        as Box<dyn FnOnce(Option<&tokio::task::JoinError>) + Send + Sync>
                });
                let id = observer.session_admitted();
                let lease = SessionLease {
                    inbound,
                    id,
                    socks_peer: peer_addr,
                    observer: Arc::clone(observer),
                    handshake: Mutex::new(Some(handshake_permit)),
                    _active: active_permit,
                };
                let config = Arc::clone(&config);
                let dispatcher = Arc::clone(&dispatcher);
                let services = Arc::clone(&services);
                let streams = streams.clone();
                let auth = if inbound_index == 0 { auth.clone() } else { None };
                let parent_session = stop.clone();
                let local_session = observer.session_cancellation(id)
                    .or_else(|| inbound_stop.as_ref().map(|_| CancellationToken::new()));
                let cancellation = local_session.clone().unwrap_or_else(|| parent_session.clone());
                frontend.spawn_observed(async move {
                    let _outer_permit = outer_permit;
                    #[cfg(any(test, feature = "test-support"))]
                    lease.observer.before_session(id);
                    let (Some(inbound_handler), Some(_)) = (
                        config.inbounds().get(inbound_index),
                        services.slots.get(inbound_index),
                    ) else {
                        return;
                    };
                    let session_fut = async {
                        let local_addr = match socket.local_addr() {
                            Ok(addr) => addr,
                            Err(err) => {
                                let mut r = <D::Session as NativeUploadReady>::Report::new_report();
                                r.set_result(Err(crate::SocksSessionError::LocalAddress {
                                    kind: err.kind(),
                                }
                                .into()));
                                r.finish_session_time(admitted_at.elapsed());
                                return r;
                            }
                        };
                        let mut socket = socket;
                        let mut endpoint =
                            InboundEndpointContext::direct_tcp(local_addr, peer_addr)
                                .with_physical_socket_options(physical_socket_options)
                                .with_brutal_tcp(&socket);
                        #[cfg(target_os = "linux")]
                        {
                            endpoint = endpoint.with_physical_netns(physical_netns);
                        }
                        if accept_proxy_protocol {
                            let hs_timeout = dispatcher
                                .inbound_handshake_timeout(Some(inbound_handler.tag()))
                                .unwrap_or_else(|| policy.listener().session().handshake().timeout());
                            let deadline = admitted_at + hs_timeout;
                            match read_proxy_protocol_header(&mut socket, deadline, &cancellation).await {
                                Ok(hdr) => {
                                    endpoint = endpoint.with_proxy_header(hdr);
                                }
                                Err(err) => {
                                    let mut r = <D::Session as NativeUploadReady>::Report::new_report();
                                    if err.kind() == io::ErrorKind::Interrupted && cancellation.is_cancelled() {
                                        r.set_result(Ok(
                                            <D::Session as NativeUploadReady>::Report::cancelled(),
                                        ));
                                    } else {
                                        r.set_result(Err(crate::SocksSessionError::Handshake(
                                            crate::SocksHandshakeIoError::Read { kind: err.kind() },
                                        )
                                        .into()));
                                    }
                                    r.finish_session_time(admitted_at.elapsed());
                                    return r;
                                }
                            }
                        }
                        dispatch_stream_to_slot(
                            InboundStreamIo::Tcp(socket),
                            Vec::new(),
                            endpoint,
                            inbound_index,
                            true,
                            auth.as_ref(),
                            &config,
                            &services,
                            dispatcher.as_ref(),
                            admitted_at,
                            policy.listener().session(),
                            &cancellation,
                            &lease,
                            &streams,
                        )
                        .await
                    };
                    let session = Box::pin(session_fut);
                    let storage = SessionFutureStorage::new(
                        lease.observer.as_ref(),
                        std::mem::size_of_val(session.as_ref().get_ref()),
                    );
                    let report = await_session_owner(session, local_session, &parent_session, inbound_stop.as_ref()).await;
                    drop(storage);
                    lease.observer.record_session(id, admitted_at, peer_addr, report);
                }, joined)?;
                observer.frontend_population(frontend.len());
            }
        }
    }
}

#[cfg(test)]
static LAST_FAST_PATH_NODELAY: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(test)]
mod fast_path_tcp_options_tests {
    use super::*;
    use crate::native_socks_transport::{
        NativeDispatch, NativeFuture, NativeSocksDispatcher, NativeUploadReady,
    };
    use crate::socks_async_session::AsyncSocksSessionObserver;
    use crate::socks_handshake::{PendingSocksConnect, SocksReplyVersion};
    use crate::socks_raw_async_session::{
        AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination,
    };
    use crate::{
        SocksHandshakePolicy, SocksListenerPolicy, SocksSessionError, SocksSessionPolicy,
        TcpDispatchError,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct RejectDispatcher;
    struct DummySession;
    impl NativeUploadReady for DummySession {
        type Report = AsyncRawSocksSessionReport;
        fn serve_ready<'a, O: AsyncSocksSessionObserver + ?Sized>(
            self,
            _client: tokio::net::TcpStream,
            _initial_payload: Vec<u8>,
            _reply_version: SocksReplyVersion,
            _deadline: Instant,
            _admitted_at: Instant,
            _relay_poll_interval: Duration,
            _cancellation: &'a CancellationToken,
            _observer: &'a O,
            _report: &'a mut Self::Report,
        ) -> impl std::future::Future<
            Output = Result<AsyncRawSocksSessionTermination, SocksSessionError>,
        > + Send
        + 'a {
            std::future::ready(Ok(AsyncRawSocksSessionTermination::Blocked))
        }
    }
    impl NativeSocksDispatcher for RejectDispatcher {
        type Session = DummySession;
        fn dispatch_socks<'a>(
            &'a self,
            _pending: &'a PendingSocksConnect,
            _core_session: Option<usize>,
            _deadline: Instant,
            _cancellation: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
            Box::pin(async { Ok(NativeDispatch::Blocked) })
        }
    }

    struct NoopObserver;
    impl NativeFrontendAccounting for NoopObserver {
        type Report = AsyncRawSocksSessionReport;
        fn permit_reserved(&self, _handshake: bool) {}
        fn permit_reservation_released(&self, _handshake: bool) {}
        fn session_admitted(&self) -> usize {
            1
        }
        fn handshake_released(&self) {}
        fn session_finished(&self) {}
        fn session_future_started(&self, _bytes: usize) {}
        fn session_future_finished(&self, _bytes: usize) {}
        fn observe_session(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
        fn frontend_joined(&self, _result: Result<(), tokio::task::JoinError>) {}
        fn frontend_population(&self, _len: usize) {}
        fn accept_failed(&self) {}
        fn record_session(
            &self,
            _id: usize,
            _admitted_at: Instant,
            _peer_addr: SocketAddr,
            _report: Self::Report,
        ) {
        }
    }

    #[tokio::test]
    async fn single_plain_socks_fast_path_applies_accepted_tcp_options() {
        for (tcp_no_delay_json, expected_code) in [(r#", "tcpNoDelay": false"#, 1u8), ("", 2u8)] {
            LAST_FAST_PATH_NODELAY.store(0, std::sync::atomic::Ordering::Release);
            let cfg_json = format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [{{
                        "tag": "socks-in",
                        "protocol": "socks",
                        "listen": {{
                            "address": "127.0.0.1",
                            "port": 10801,
                            "reuseAddr": true{tcp_no_delay_json}
                        }},
                        "settings": {{}}
                    }}],
                    "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                    "route": {{"final": "direct"}}
                }}"#
            );
            let config = Arc::new(
                weneed_config_adapter::parse_native_config_json(&cfg_json).expect("valid config"),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let poll = Duration::from_millis(10);
            let hs = SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
            let sess = SocksSessionPolicy::new(hs, Duration::from_secs(2), poll).unwrap();
            let lp = SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(2), sess).unwrap();
            let policy = CoreHostPolicy::new(4, lp, poll, poll, Duration::from_secs(2)).unwrap();
            let dispatcher = Arc::new(RejectDispatcher);
            let budgets = crate::connection_budget::CoreResourceBudgets::from_limits(
                weneed_config_adapter::GeneralLimits::default(),
            );
            let parent = CancellationToken::new();
            let stop = CancellationToken::new();
            let accept_stop = crate::core_host::AcceptStopSignal::new();
            let observer = Arc::new(NoopObserver);
            let mut frontend =
                NativeFrontendTaskOwner::new(tokio::runtime::Handle::current(), 8);

            let stop_c = stop.clone();
            let client_task = tokio::spawn(async move {
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut reply = [0u8; 2];
                let _ = stream.read_exact(&mut reply).await;
                stop_c.cancel();
            });

            accept_native_sessions(
                listener,
                config,
                policy,
                dispatcher,
                None,
                budgets,
                None,
                &parent,
                &stop,
                &accept_stop,
                None,
                &observer,
                &mut frontend,
            )
            .await
            .unwrap();
            drain_native_frontend(&mut frontend, observer.as_ref()).await;
            client_task.await.unwrap();

            assert_eq!(
                LAST_FAST_PATH_NODELAY.load(std::sync::atomic::Ordering::Acquire),
                expected_code,
                "single plain SOCKS fast path must apply tcpNoDelay option ({tcp_no_delay_json})"
            );
        }
    }
}
