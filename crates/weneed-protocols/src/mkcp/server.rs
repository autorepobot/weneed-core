// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! UDP listener and VLESS application admission on the existing server owner.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};
use weneed_vless_wire::Command;

use super::{RawAsyncServeFatal, ReservedPermit, drain_all, serve_owned};
use crate::mkcp::{self, Options, Packet, PacketIo};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_bridge::RawServerEstablishHandle;
use crate::raw_server_async_establish::read_and_accept_stream;
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_relay::{close_client_write, relay_downlink, relay_uplink};
use crate::raw_server_async_session::{
    RawSessionContext, RawSessionPermits, SessionTaskGuard, classify_accept_error,
    dispatch_respond_tail, is_raw_async_cancellation, record_relay_result, select_establishment,
};
use crate::tls_bridge::{AcceptServerTlsOutcome, accept_server_tls_async};
use weneed_tls_certs::raw_tls_config::PreparedServerTls;
use tokio::io::{AsyncRead, AsyncWrite};
use weneed_config_adapter::InboundAccessControl;

const PACKETS_PER_SESSION: usize = 64;

/// Runs a bounded mKCP VLESS server on `listener` until `cancellation` triggers or a fatal error occurs.
///
/// # Errors
/// Returns a fatal error if configuring the UDP listener or starting the server owner fails.
#[allow(
    clippy::too_many_arguments,
    reason = "One bounded UDP listener owns this admission policy"
)]
pub fn serve<R, D, S>(
    listener: std::net::UdpSocket,
    service: Arc<VlessTcpService<R, D, S>>,
    options: Options,
    tls: Option<(PreparedServerTls, bool)>,
    limits: PlainVlessServerPolicy,
    drain: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    access_control: Option<&InboundAccessControl>,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    options.apply_udp_socket_buffers(&listener);
    listener
        .set_nonblocking(true)
        .map_err(RawAsyncServeFatal::Listener)?;
    serve_owned(limits, true, cancellation, observer, |bridge| async {
        let listener = match UdpSocket::from_std(listener) {
            Ok(socket) => Arc::new(socket),
            Err(error) => return Some(error),
        };
        let resource_budgets = service
            .network()
            .and_then(|net| net.resource_budgets().cloned())
            .or_else(weneed_platform_net::connection_budget::current_resource_budgets)
            .map(|budgets| {
                let listener_budget = budgets.new_inbound_listener_budget();
                (budgets, listener_budget)
            });
        run(
            listener,
            service,
            options,
            tls,
            limits,
            drain,
            cancellation,
            observer,
            bridge,
            access_control,
            resource_budgets,
        )
        .await
    })
}

type InboundBudgetPair = (
    Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
);

fn admit_outer_permit(
    resource_budgets: Option<&InboundBudgetPair>,
    local_addr: Option<SocketAddr>,
    peer: SocketAddr,
) -> Result<Option<weneed_platform_net::connection_budget::InboundSessionPermit>, ()> {
    let eff_ip = local_addr.map_or_else(
        || Some(peer.ip().to_canonical()),
        |local| weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(local, peer),
    );
    match resource_budgets {
        Some((budgets, listener_budget)) => budgets
            .admit_outer_inbound(listener_budget, eff_ip)
            .map(Some)
            .ok_or(()),
        None => Ok(None),
    }
}

async fn drain_stream_tasks(
    cancellation: &CancellationToken,
    drain: Duration,
    tasks: &mut JoinSet<()>,
) -> io::Result<()> {
    cancellation.cancel();
    let mut failure = None;
    let drained = async {
        while let Some(joined) = tasks.join_next().await {
            if let Err(error) = joined {
                failure.get_or_insert_with(|| io::Error::other(error));
            }
        }
    };
    if tokio::time::timeout(drain, drained).await.is_err() {
        tasks.shutdown().await;
        return Err(io::Error::new(io::ErrorKind::TimedOut, "mKCP stream drain exceeded its deadline"));
    }
    failure.map_or(Ok(()), Err)
}

fn try_decode_packet(
    buffer: &mut [u8],
    len: usize,
    local_addr: Option<SocketAddr>,
    peer: SocketAddr,
    options: &Options,
    access_control: Option<&InboundAccessControl>,
) -> Option<Packet> {
    let eff_ip = local_addr.map_or_else(
        || Some(peer.ip().to_canonical()),
        |local| weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(local, peer),
    );
    if access_control.is_some_and(|control| !eff_ip.is_some_and(|ip| control.allows(ip))) {
        return None;
    }
    buffer
        .get_mut(..len)
        .and_then(|wire| options.codec.decode(wire))
}

/// Accepts conversations and joins each driver with its application.
///
/// # Errors
/// Returns the first listener, worker, or drain error.
#[allow(clippy::too_many_arguments, reason = "The socket and all listener policies belong to one receive loop")]
pub async fn serve_streams<F, Fut>(
    listener: UdpSocket,
    options: Options,
    limits: PlainVlessServerPolicy,
    drain: Duration,
    cancellation: CancellationToken,
    admission_stop: Option<CancellationToken>,
    access_control: Option<Arc<InboundAccessControl>>,
    resource_budgets: Option<InboundBudgetPair>,
    on_stream: F,
) -> io::Result<()>
where
    F: Fn(mkcp::Stream, SocketAddr, CancellationToken, tokio::sync::OwnedSemaphorePermit, Instant) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    options.apply_udp_socket_buffers(&listener);
    let local_addr = Some(listener.local_addr()?);
    let listener = Arc::new(listener);
    let max_active_sessions = limits.max_active_connections();
    let handshakes = Arc::new(Semaphore::new(limits.max_pending_handshakes()));
    let mut tasks = JoinSet::new();
    let mut sessions = HashMap::<(SocketAddr, u16), mpsc::Sender<Packet>>::new();
    let mut buffer = vec![0; mkcp::MAX_UDP_DATAGRAM];
    let listener_stop = CancellationToken::new();
    let fatal = loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break None,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = joined {
                    break Some(io::Error::other(error));
                }
                sessions.retain(|_, tx| !tx.is_closed());
            }
            received = listener.recv_from(&mut buffer) => {
                let (len, peer) = match received {
                    Ok(received) => received,
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                    Err(error) => break Some(error),
                };
                let Some(packet) = try_decode_packet(
                    &mut buffer,
                    len,
                    local_addr,
                    peer,
                    &options,
                    access_control.as_deref(),
                ) else {
                    continue;
                };
                let key = (peer, packet.conversation);
                let packet = if let Some(sender) = sessions.get(&key) {
                    // mKCP handles congestion loss by retransmission. A finished
                    // conversation must not prevent a fresh SYN with the same key.
                    if let Err(mpsc::error::TrySendError::Closed(first)) = sender.try_send(packet) {
                        sessions.remove(&key);
                        if !first.starts_stream() {continue;}
                        first
                    } else {
                        continue;
                    }
                } else { packet };
                if admission_stop.as_ref().is_some_and(CancellationToken::is_cancelled)
                    || !packet.starts_stream() || tasks.len() >= max_active_sessions {
                    continue;
                }
                let Ok(handshake) = Arc::clone(&handshakes).try_acquire_owned() else { continue; };
                let admitted_at = Instant::now();
                let Ok(outer_permit) = admit_outer_permit(resource_budgets.as_ref(), local_addr, peer) else { continue; };
                let (sender, packets) = mpsc::channel(PACKETS_PER_SESSION);
                if sender.try_send(packet).is_err() {
                    break Some(io::Error::other("new mKCP queue rejected its first packet"));
                }
                sessions.insert(key, sender);
                let local_stop = CancellationToken::new();
                let (stream, driver) = mkcp::accept(
                    PacketIo::Accepted { socket: Arc::clone(&listener), peer, packets },
                    options.clone(), key.1, listener_stop.clone(), None,
                );
                let app_fut = on_stream(stream, peer, local_stop.clone(), handshake, admitted_at);
                let parent = listener_stop.clone();
                tasks.spawn(async move {
                    let _outer_permit = outer_permit;
                    join_session(driver, Box::pin(app_fut), &parent, &local_stop, drain).await;
                });
            }
        }
    };
    let drained = drain_stream_tasks(&listener_stop, drain, &mut tasks).await;
    fatal.map_or(drained, Err)
}

fn build_session_context(
    active: tokio::sync::OwnedSemaphorePermit,
    handshake: tokio::sync::OwnedSemaphorePermit,
    peer: Option<SocketAddr>,
    local_stop: &CancellationToken,
    observer: &RawServerAsyncObserver,
    bridge: &RawServerEstablishHandle,
) -> (SessionTaskGuard, RawSessionContext) {
    let _ = observer.connection_accepted();
    observer.task_started();
    let task = SessionTaskGuard::new(observer);
    let context = RawSessionContext {
        permits: RawSessionPermits::new(
            ReservedPermit::new(active, observer, false).admit(),
            ReservedPermit::new(handshake, observer, true).admit(),
            observer,
        ),
        accepted_at: Instant::now(),
        peer,
        cancellation: local_stop.clone(),
        observer: observer.clone(),
        bridge: bridge.clone(),
    };
    (task, context)
}

#[allow(
    clippy::too_many_arguments,
    reason = "One listener owns the session map and all accepted tasks"
)]
async fn run<R, D, S>(
    listener: Arc<UdpSocket>,
    service: Arc<VlessTcpService<R, D, S>>,
    options: Options,
    tls: Option<(PreparedServerTls, bool)>,
    limits: PlainVlessServerPolicy,
    drain: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    bridge: RawServerEstablishHandle,
    access_control: Option<&InboundAccessControl>,
    resource_budgets: Option<InboundBudgetPair>,
) -> Option<io::Error>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let local_addr = listener.local_addr().ok();
    let active = Arc::new(Semaphore::new(limits.max_active_connections()));
    let handshakes = Arc::new(Semaphore::new(limits.max_pending_handshakes()));
    let mut tasks = JoinSet::new();
    let mut sessions = HashMap::<(SocketAddr, u16), mpsc::Sender<Packet>>::new();
    let mut buffer = vec![0; mkcp::MAX_UDP_DATAGRAM];
    let listener_stop = CancellationToken::new();
    let fatal = loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break None,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(joined) = joined { observer.task_joined(joined); }
                observer.session_task_count(tasks.len());
                sessions.retain(|_, tx| !tx.is_closed());
            }
            received = listener.recv_from(&mut buffer) => {
                let (len, peer) = match received {
                    Ok(received) => received,
                    // A UDP ICMP port-unreachable is a peer-local event on Windows.
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                    Err(error) => { observer.accept_failed(); break Some(error); }
                };
                let Some(packet) =
                    try_decode_packet(&mut buffer, len, local_addr, peer, &options, access_control)
                else {
                    continue;
                };
                let key = (peer, packet.conversation);
                if let Some(sender) = sessions.get(&key) {
                    // UDP retransmission covers a packet lost to mailbox backpressure.
                    let _ = sender.try_send(packet);
                    continue;
                }
                if !packet.starts_stream() || tasks.len() >= limits.max_active_connections() {
                    continue;
                }
                let (Ok(active), Ok(handshake)) = (
                    Arc::clone(&active).try_acquire_owned(),
                    Arc::clone(&handshakes).try_acquire_owned(),
                ) else {
                    continue;
                };
                let Ok(outer_permit) = admit_outer_permit(resource_budgets.as_ref(), local_addr, peer) else {
                    continue;
                };
                let (sender, packets) = mpsc::channel(PACKETS_PER_SESSION);
                if sender.try_send(packet).is_err() { continue; }
                sessions.insert(key, sender);
                let local_stop = CancellationToken::new();
                let (stream, driver) = mkcp::accept(
                    PacketIo::Accepted { socket: Arc::clone(&listener), peer, packets },
                    options.clone(), key.1, listener_stop.clone(), None,
                );
                let effective_peer = local_addr
                    .and_then(|local| weneed_stream_transport::proxy_protocol::lookup_detour_udp_peer(local, peer))
                    .map_or(Some(peer), |meta| meta.source);
                let (task, context) = build_session_context(active, handshake, effective_peer, &local_stop, observer, &bridge);
                let service = Arc::clone(&service);
                let tls = tls.clone();
                let parent = listener_stop.clone();
                tasks.spawn(async move {
                    let _outer_permit = outer_permit;
                    let _task = task;
                    join_session(
                        driver,
                        Box::pin(application(stream, service, tls, local_addr, limits, drain, context)),
                        &parent,
                        &local_stop,
                        drain,
                    ).await;
                });
                observer.session_task_count(tasks.len());
            }
        }
    };
    finish_run_drain(&listener_stop, observer, drain, &mut tasks).await;
    fatal
}

async fn finish_run_drain(
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    drain: Duration,
    tasks: &mut JoinSet<()>,
) {
    cancellation.cancel();
    observer.listener_alive(false);
    if tokio::time::timeout(drain, drain_all(tasks, observer))
        .await
        .is_err()
    {
        observer.frontend_drain_timed_out();
        tasks.abort_all();
        drain_all(tasks, observer).await;
    }
}

async fn join_session(
    driver: impl Future,
    application: impl Future<Output = ()>,
    parent: &CancellationToken,
    local_stop: &CancellationToken,
    drain: Duration,
) {
    tokio::pin!(driver, application);
    tokio::select! {
        biased;
        () = parent.cancelled() => {
            local_stop.cancel();
            tokio::join!(driver, application);
        }
        () = &mut application => { driver.await; }
        _ = &mut driver => {
            // The closed pipe already carries EOF or the real transport error.
            // Give the application a bounded chance to observe it before fencing target I/O.
            tokio::select! {
                biased;
                () = parent.cancelled() => {}
                result = tokio::time::timeout(drain, &mut application) => {
                    if result.is_ok() { return; }
                }
            }
            local_stop.cancel();
            application.await;
        }
    }
}

async fn application<R, D, S>(
    stream: mkcp::Stream,
    service: Arc<VlessTcpService<R, D, S>>,
    tls: Option<(PreparedServerTls, bool)>,
    local_addr: Option<SocketAddr>,
    limits: PlainVlessServerPolicy,
    close_budget: Duration,
    mut context: RawSessionContext,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let peer_close = stream.peer_close();
    let deadline = limits
        .handshake_timeout()
        .and_then(|timeout| context.accepted_at.checked_add(timeout));
    if let Some((prepared_tls, reject_unknown_sni)) = tls {
        let tls_endpoint = prepared_tls.endpoint();
        let outcome = match Box::pin(select_establishment(
            accept_server_tls_async(
                stream,
                &tls_endpoint,
                context.peer.map(|p| p.ip()),
                local_addr.map(|a| a.ip()),
                local_addr,
            ),
            deadline,
            &context.cancellation,
        ))
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                if is_raw_async_cancellation(&error) {
                    context.observer.tls_handshakes_cancelled();
                    context.observer.handshakes_cancelled();
                } else {
                    context.observer.tls_handshake_failure();
                    context.observer.handshake_failure(error.to_string());
                }
                return;
            }
        };
        let tls_stream = match outcome {
            AcceptServerTlsOutcome::Established(tls_stream) => tls_stream,
            AcceptServerTlsOutcome::AcmeChallengeServed => return,
        };
        let Ok(mtls_admission) = prepared_tls.client_admission(tls_stream.peer_certificates()) else {
            context.observer.tls_handshake_failure();
            context
                .observer
                .handshake_failure("mKCP TLS client certificate or SNI rejected".to_owned());
            return;
        };
        if reject_unknown_sni
            && !crate::tls_bridge::sni_or_local_ip_matches_cert(
                &prepared_tls,
                tls_stream.requested_server_name(),
                local_addr.map(|a| a.ip()),
            )
        {
            context.observer.tls_handshake_failure();
            context
                .observer
                .handshake_failure("mKCP TLS client certificate or SNI rejected".to_owned());
            return;
        }
        let (mtls_cancel, _mtls_guard) =
            weneed_tls_certs::tls_client_auth::bind_mtls_cancellation(&context.cancellation, &mtls_admission);
        context.cancellation = mtls_cancel;
        context.observer.tls_handshake_completed();
        context
            .observer
            .record_alpn(tls_stream.negotiated_server_alpn());
        let io = ObservedAsyncIo::client(tls_stream, &context.observer);
        application_io(io, peer_close, service, deadline, close_budget, context).await;
    } else {
        let io = ObservedAsyncIo::client(stream, &context.observer);
        application_io(io, peer_close, service, deadline, close_budget, context).await;
    }
}

async fn application_io<R, D, S, IO>(
    stream: ObservedAsyncIo<IO>,
    peer_close: CancellationToken,
    service: Arc<VlessTcpService<R, D, S>>,
    deadline: Option<Instant>,
    close_budget: Duration,
    context: RawSessionContext,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let RawSessionContext {
        mut permits,
        accepted_at: _,
        peer,
        cancellation,
        observer,
        bridge,
    } = context;
    let parsed = match read_and_accept_stream(stream, &service, deadline, &cancellation, true).await
    {
        Ok(parsed) => parsed,
        Err(error) => {
            classify_accept_error(&error, &observer);
            return;
        }
    };
    if parsed.accepted.request().command() == Command::Udp {
        let Some(deadline) = deadline else {
            observer.handshake_failure("mKCP UDP requires an establishment deadline".to_owned());
            return;
        };
        crate::vless_server_udp::serve(
            parsed,
            &service,
            crate::vless_server_udp::Session {
                bridge: &bridge,
                cancellation: &cancellation,
                observer: &observer,
                peer,
                deadline,
                close_budget,
                tls_boundary: None,
                peer_close: Some(&peer_close),
            },
            || permits.release_handshake(),
        )
        .await;
        return;
    }
    let Some((stream, target)) = dispatch_respond_tail(
        parsed.accepted,
        "mKCP requires plain VLESS body",
        &service,
        peer,
        deadline,
        deadline,
        &cancellation,
        &bridge,
        &observer,
    )
    .await
    else {
        return;
    };
    permits.release_handshake();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let result = crate::raw_server_async_relay::relay_with_revocation(
        revoke,
        Box::pin(relay_tcp(
            stream,
            target,
            parsed.uplink_prefix,
            &cancellation,
            &observer,
            &peer_close,
        )),
    )
    .await;
    record_relay_result(result, &observer);
}

async fn relay_tcp<IO>(
    stream: ObservedAsyncIo<IO>,
    target: crate::server_network::ServerTcpTarget<tokio::net::TcpStream>,
    prefix: Vec<u8>,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    peer_close: &CancellationToken,
) -> io::Result<AuthenticatedRelayTermination>
where
    IO: AsyncRead + AsyncWrite + Unpin, {
    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let (mut target_read, mut target_write) =
        tokio::io::split(ObservedAsyncIo::target(target, observer));
    let uplink = relay_uplink(&mut client_read, &mut target_write, &prefix, None, observer);
    let downlink = async {
        let result = tokio::select! {
            biased;
            () = peer_close.cancelled() => return Ok(()),
            result = relay_downlink(&mut target_read, &mut client_write, observer) => result,
        };
        if result.as_ref().is_err_and(mkcp::is_peer_write_closed) {
            return Ok(());
        }
        result?;
        close_client_write(&mut client_write, None, observer).await
    };
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
        result = async { tokio::try_join!(uplink, downlink) } => {
            result.map(|((), ())| AuthenticatedRelayTermination::EndOfStream)
        }
    }
}
