// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One raw async server session task: typed cancellation/deadline errors,
//! permit ownership, and the plain/TLS establishment + relay orchestration.
//! Counter classification points mirror `run_plain_connection` and
//! `run_tls_connection` line by line.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use rustls::{ProtocolVersion, ServerConfig, ServerConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::AcceptedVlessInbound;
use crate::VlessBodyMode;
use weneed_stream_transport::encryption_direct::EncryptionDirectControl;
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::{EstablishTarget, PlainVlessTcpServiceError, VlessTcpService};
use crate::server_network::ServerTcpTarget;
use crate::raw_server_async_bridge::{
    EstablishJob, RawAsyncEstablishError, RawServerEstablishHandle,
};
use crate::raw_server_async_establish::{RawAcceptError, read_and_accept};
use crate::raw_server_async_observe::{
    ObservedAsyncIo, RawServerAsyncObserver, TlsBoundaryObserver,
};
use crate::raw_server_async_relay::{relay_directions_aligned, relay_plain_async, relay_tls_async};
use weneed_stream_transport::reality_async::RustlsAsyncStream;
use crate::tls_vless_server::TlsVlessServerPolicy;
use weneed_stream_transport::vless_encryption_handshake::ServerEncryptionRuntime;
use crate::vless_encryption_server_async::{
    DecryptedAccept, EncryptedResponseError, EncryptedServerHalves, ServerEncryptionHandshakeError,
    encryption_server_handshake, read_encrypted_request, send_encrypted_response,
    split_encrypted_carrier,
};

#[cfg(all(test, feature = "transport-ws"))]
#[path = "unit_tests/raw_server_async_cancellation_tests.rs"]
mod cancellation_tests;

/// rustls send buffer cap, unchanged from the sync TLS server.
const TLS_SEND_BUFFER_BYTES: usize = 64 * 1024;

/// Whole-server cancellation observed by the async engine. The kind is
/// deliberately not `Interrupted` during establishment so tokio's
/// `write_all`/`read_exact` retry handling cannot swallow it.
/// Cancellation arrives through select arms in the async engine, never
/// through the I/O error channel.
#[derive(Debug)]
pub struct RawAsyncServerCancelled;

impl fmt::Display for RawAsyncServerCancelled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("raw async server operation cancelled")
    }
}
impl Error for RawAsyncServerCancelled {}

/// Absolute deadline expiry for one async engine phase.
#[derive(Debug)]
pub struct RawAsyncServerDeadline(pub &'static str);

impl fmt::Display for RawAsyncServerDeadline {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "raw async server {} deadline expired", self.0)
    }
}
impl Error for RawAsyncServerDeadline {}

/// TLS transport EOF classification, texts identical to the sync owner.
#[derive(Debug)]
pub enum RawAsyncServerEof {
    MissingCloseNotify,
    TruncatedRecord,
}

impl fmt::Display for RawAsyncServerEof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MissingCloseNotify => "TLS transport EOF without close_notify",
            Self::TruncatedRecord => "TLS transport EOF inside a record",
        })
    }
}
impl Error for RawAsyncServerEof {}

/// Walks the source chain for the typed cancellation marker; a real I/O or
/// validation error never acquires the classification from a later cancel.
pub fn is_raw_async_cancellation(mut error: &(dyn Error + 'static)) -> bool {
    loop {
        if error.is::<RawAsyncServerCancelled>() {
            return true;
        }
        #[cfg(feature = "transport-ws")]
        if error.is::<crate::ws_transport::WsCancelled>() {
            return true;
        }
        let Some(source) = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|source| source as &(dyn Error + 'static))
            .or_else(|| {
                error.downcast_ref::<Arc<io::Error>>()
                    .map(|inner| inner.as_ref() as &(dyn Error + 'static))
            })
            .or_else(|| error.source())
        else {
            return false;
        };
        error = source;
    }
}

/// Runs one establishment-phase I/O future against the single absolute
/// deadline and whole-server cancellation; progress never refreshes the
/// deadline.
///
/// # Errors
/// Returns cancellation, establishment deadline expiry, or the inner future's I/O error.
pub async fn select_establishment<F, T>(
    future: F,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    tokio::pin!(future);
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(io::Error::other(RawAsyncServerCancelled)),
        () = wait_optional_deadline(deadline) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            RawAsyncServerDeadline("establishment"),
        )),
        result = &mut future => result,
    }
}

pub async fn wait_optional_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
        None => std::future::pending::<()>().await,
    }
}

/// RAII owner of one connection's active/handshake permits and their gauges.
pub struct RawSessionPermits {
    active: Option<OwnedSemaphorePermit>,
    handshake: Option<OwnedSemaphorePermit>,
    outer_permit: Option<weneed_platform_net::connection_budget::InboundSessionPermit>,
    observer: RawServerAsyncObserver,
}

impl RawSessionPermits {
    #[must_use]
    pub fn new(
        active: OwnedSemaphorePermit,
        handshake: OwnedSemaphorePermit,
        observer: &RawServerAsyncObserver,
    ) -> Self {
        Self {
            active: Some(active),
            handshake: Some(handshake),
            outer_permit: None,
            observer: observer.clone(),
        }
    }

    #[must_use]
    pub fn with_outer_permit(
        mut self,
        permit: Option<weneed_platform_net::connection_budget::InboundSessionPermit>,
    ) -> Self {
        self.outer_permit = permit;
        self
    }

    /// The `handshake_complete` equivalent: the pending-handshake budget is
    /// released exactly once when establishment finishes (or is blocked).
    pub fn release_handshake(&mut self) {
        if let Some(permit) = self.handshake.take() {
            self.observer.handshake_permit_released();
            // Reuse may wake another runtime thread immediately. Retire the
            // old gauge before that thread can admit the next handshake.
            drop(permit);
        }
    }
}

impl Drop for RawSessionPermits {
    fn drop(&mut self) {
        self.release_handshake();
        if let Some(permit) = self.active.take() {
            self.observer.active_permit_released();
            drop(permit);
        }
        drop(self.outer_permit.take());
    }
}

/// Accept-loop hand-off shared by the two session entry points: the RAII
/// permit owner, the accept timestamp both deadline models measure from, and
/// the cancellation/observation/bridge handles.
pub struct RawSessionContext {
    pub permits: RawSessionPermits,
    pub accepted_at: Instant,
    pub peer: Option<SocketAddr>,
    pub cancellation: CancellationToken,
    pub observer: RawServerAsyncObserver,
    pub bridge: RawServerEstablishHandle,
}

impl RawSessionContext {
    // A setup error belongs to this accepted session, never to the listener
    // or the TLS protocol. Dropping the context releases both permits.
    #[must_use]
    pub(crate) fn configure_accepted_tcp(&self, socket: &tokio::net::TcpStream, no_delay: bool) -> bool {
        match socket.set_nodelay(no_delay) {
            Ok(()) => true,
            Err(error) => {
                self.observer.handshake_failure(format!("setting accepted TCP_NODELAY({no_delay}): {error}"));
                false
            }
        }
    }
}

#[derive(Clone)]
pub enum ApplicationPeer {
    Socket(Option<SocketAddr>),
    #[cfg(feature = "transport-xhttp")]
    FirstUpload(Arc<std::sync::OnceLock<Option<SocketAddr>>>),
}

impl ApplicationPeer {
    #[must_use]
    pub fn address(&self) -> Option<SocketAddr> {
        match self {
            Self::Socket(peer) => *peer,
            #[cfg(feature = "transport-xhttp")]
            Self::FirstUpload(peer) => peer.get().copied().flatten(),
        }
    }
}

impl From<Option<SocketAddr>> for ApplicationPeer {
    fn from(peer: Option<SocketAddr>) -> Self {
        Self::Socket(peer)
    }
}

/// Counts the task-finished side of the started/finished/joined identity.
pub struct SessionTaskGuard {
    observer: RawServerAsyncObserver,
}

impl SessionTaskGuard {
    #[must_use]
    pub fn new(observer: &RawServerAsyncObserver) -> Self {
        Self {
            observer: observer.clone(),
        }
    }
}

impl Drop for SessionTaskGuard {
    fn drop(&mut self) {
        self.observer.task_finished();
    }
}

/// Switches a blocking TCP target into nonblocking mode and adopts it into Tokio.
///
/// # Errors
/// Returns platform socket configuration or Tokio registration errors.
pub fn prepare_target(
    target: ServerTcpTarget<TcpStream>,
) -> io::Result<ServerTcpTarget<tokio::net::TcpStream>> {
    target.set_nonblocking(true)?;
    target.map(tokio::net::TcpStream::from_std)
}

enum EstablishPhase {
    Connected(Box<ServerTcpTarget<TcpStream>>),
    Blocked,
    Failed,
}

/// Bridge submission uses the same dispatch classification as the sync path.
/// Plaintext passes `deadline: None` (routing/DNS/dial bounded by
/// cancellation only); TLS passes the shared establishment deadline.
#[allow(
    clippy::too_many_arguments,
    reason = "One ordered establishment boundary"
)]
async fn establish_via_bridge<R, D, S>(
    service: &Arc<VlessTcpService<R, D, S>>,
    destination: weneed_vless_wire::Destination,
    account: weneed_vless_session::AuthenticatedAccount,
    peer: Option<SocketAddr>,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    bridge: &RawServerEstablishHandle,
    observer: &RawServerAsyncObserver,
) -> EstablishPhase
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let job_service = Arc::clone(service);
    let job_cancellation = cancellation.clone();
    let job: EstablishJob = Box::new(move || {
        job_service.establish_target(&destination, &job_cancellation, deadline, peer, &account)
    });
    match bridge.establish(job, deadline, cancellation).await {
        Ok(EstablishTarget::Connected(target)) => EstablishPhase::Connected(target),
        Ok(EstablishTarget::Blocked) => EstablishPhase::Blocked,
        #[cfg(any(
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        Ok(EstablishTarget::Datagrams { .. }) => {
            observer.dispatch_failure("TCP bridge job returned datagrams".to_owned());
            EstablishPhase::Failed
        }
        Err(RawAsyncEstablishError::Cancelled) => {
            observer.handshakes_cancelled();
            EstablishPhase::Failed
        }
        Err(RawAsyncEstablishError::Deadline) => {
            observer
                .handshake_failure("raw async server establishment deadline expired".to_owned());
            EstablishPhase::Failed
        }
        Err(RawAsyncEstablishError::Unavailable) => {
            observer.dispatch_failure("raw async establish bridge unavailable".to_owned());
            EstablishPhase::Failed
        }
        Err(RawAsyncEstablishError::Panicked) => {
            // The bridge already counted the panic; the waiting session keeps
            // the dispatch-side classification, mirroring a lost worker.
            observer.dispatch_failure("raw async establish bridge job panicked".to_owned());
            EstablishPhase::Failed
        }
        Err(RawAsyncEstablishError::Service(error)) => {
            if crate::plain_vless_tcp::is_network_cancellation(&error) {
                observer.handshakes_cancelled();
            } else if matches!(error, PlainVlessTcpServiceError::Vless(_)) {
                observer.handshake_failure(error.to_string());
            } else {
                observer.dispatch_failure(error.to_string());
            }
            EstablishPhase::Failed
        }
    }
}

pub fn classify_accept_error(error: &RawAcceptError, observer: &RawServerAsyncObserver) {
    match error {
        RawAcceptError::CleanEof => {
            observer.handshake_failure("VLESS request header EOF before completion".to_owned());
        }
        RawAcceptError::Io(error) => {
            if is_raw_async_cancellation(error) {
                observer.handshakes_cancelled();
            } else {
                observer.handshake_failure(error.to_string());
            }
        }
        RawAcceptError::Vless(error) => {
            if is_raw_async_cancellation(error)
                || crate::plain_vless_tcp::is_network_cancellation(error)
            {
                observer.handshakes_cancelled();
            } else if matches!(error, PlainVlessTcpServiceError::Vless(_)) {
                observer.handshake_failure(error.to_string());
            } else {
                observer.dispatch_failure(error.to_string());
            }
        }
    }
}

pub fn classify_response_error(error: &io::Error, observer: &RawServerAsyncObserver) {
    if is_raw_async_cancellation(error) {
        observer.handshakes_cancelled();
    } else {
        observer.handshake_failure(error.to_string());
    }
}

/// Final result for an application whose HTTP response can outlive its relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApplicationOutcome {
    Complete,
    Cancelled,
    Failed,
}

pub fn record_relay_result(
    result: io::Result<AuthenticatedRelayTermination>,
    observer: &RawServerAsyncObserver,
) {
    relay_outcome(result, observer);
}

pub(crate) fn relay_outcome(
    result: io::Result<AuthenticatedRelayTermination>,
    observer: &RawServerAsyncObserver,
) -> ApplicationOutcome {
    match result {
        Ok(AuthenticatedRelayTermination::EndOfStream) => {
            observer.sessions_completed();
            ApplicationOutcome::Complete
        }
        Ok(AuthenticatedRelayTermination::Cancelled) => {
            observer.sessions_cancelled();
            ApplicationOutcome::Cancelled
        }
        // A cancellation can arrive after a biased select polled its stop arm
        // but before the carrier's IO poll. Only that typed source is a cancel;
        // an earlier real error stays a failure even if stop is now signalled.
        Err(error) if is_raw_async_cancellation(&error) => {
            observer.sessions_cancelled();
            ApplicationOutcome::Cancelled
        }
        Err(error) => {
            observer.relay_failure(error.to_string());
            ApplicationOutcome::Failed
        }
    }
}

/// One plaintext raw async session (mirrors `run_plain_connection`).
pub async fn run_plain_session<R, D, S>(
    socket: tokio::net::TcpStream,
    service: Arc<VlessTcpService<R, D, S>>,
    policy: PlainVlessServerPolicy,
    context: RawSessionContext,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    if !context.configure_accepted_tcp(&socket, service.listener_tcp_no_delay()) {
        return;
    }
    let RawSessionContext {
        mut permits,
        accepted_at,
        peer,
        cancellation,
        observer,
        bridge,
    } = context;
    if cancellation.is_cancelled() {
        observer.handshakes_cancelled();
        return;
    }
    // Sync plaintext semantics measure the handshake budget from accept via
    // elapsed() and have no overflow path; a checked_add overflow (practically
    // unreachable) therefore maps to no deadline arm (registered note).
    let deadline = policy
        .handshake_timeout()
        .and_then(|timeout| accepted_at.checked_add(timeout));
    let client = ObservedAsyncIo::client(socket, &observer);
    if let Some(encryption) = service.server_encryption() {
        return run_plain_encrypted_session(
            client,
            encryption,
            &service,
            peer.into(),
            deadline,
            || permits.release_handshake(),
            &cancellation,
            &observer,
            &bridge,
            #[cfg(feature = "transport-ws")]
            None,
            #[cfg(feature = "transport-grpc")]
            false,
            #[cfg(feature = "transport-grpc")]
            None,
            #[cfg(feature = "transport-grpc")]
            None,
        )
        .await;
    }
    let (accepted, uplink_prefix) =
        match read_and_accept(client, service.as_ref(), deadline, &cancellation).await {
            Ok(parsed) => (parsed.accepted, parsed.uplink_prefix),
            Err(error) => {
                classify_accept_error(&error, &observer);
                return;
            }
        };
    let Some((stream, target)) = Box::pin(dispatch_respond_tail(
        accepted,
        "raw async plaintext engine requires plain VLESS body",
        &service,
        peer,
        None,
        deadline,
        &cancellation,
        &bridge,
        &observer,
    ))
    .await
    else {
        return;
    };
    permits.release_handshake();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let result = crate::raw_server_async_relay::relay_with_revocation(
        revoke,
        Box::pin(relay_plain_async(
            stream,
            target,
            uplink_prefix,
            &cancellation,
            &observer,
        )),
    )
    .await;
    record_relay_result(result, &observer);
}

/// One encrypted (VLESS Encryption, no Vision) plaintext raw
/// async session. Step-for-step the sync encrypted path: the shared
/// accept-anchored deadline covers the encryption handshake, the decrypted
/// header read and the response flush. RAW bridge dispatch retains its
/// cancellation-only boundary; WS uses the same absolute establishment bound.
/// Counter classification points mirror `run_plain_session` line by line.
#[allow(
    clippy::too_many_arguments,
    reason = "Existing transport entry point forwards its termination policy"
)]
pub async fn run_plain_encrypted_session<R, D, S, IO>(
    client: IO,
    encryption: &ServerEncryptionRuntime,
    service: &Arc<VlessTcpService<R, D, S>>,
    peer: ApplicationPeer,
    deadline: Option<Instant>,
    established: impl FnOnce(),
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    bridge: &RawServerEstablishHandle,
    #[cfg(feature = "transport-ws")] close_budget: Option<&crate::ws_transport::WsCloseBudget>,
    #[cfg(feature = "transport-grpc")] grpc_establishment: bool,
    #[cfg(feature = "transport-grpc")] grpc_completion_budget: Option<std::time::Duration>,
    #[cfg(feature = "transport-grpc")] grpc_read_stop: Option<
        crate::grpc_transport::GrpcDeadlineHandle,
    >,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin,
{
    encrypted_session_outcome(
        client, encryption, service, peer, deadline, established, cancellation, observer, bridge,
        #[cfg(feature = "transport-ws")]
        close_budget,
        #[cfg(feature = "transport-grpc")]
        grpc_establishment,
        #[cfg(feature = "transport-grpc")]
        grpc_completion_budget,
        #[cfg(feature = "transport-grpc")]
        grpc_read_stop,
    ).await;
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines, reason = "One ordered encrypted session")]
pub(crate) async fn encrypted_session_outcome<R, D, S, IO>(
    client: IO,
    encryption: &ServerEncryptionRuntime,
    service: &Arc<VlessTcpService<R, D, S>>,
    peer: ApplicationPeer,
    deadline: Option<Instant>,
    established: impl FnOnce(),
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    bridge: &RawServerEstablishHandle,
    #[cfg(feature = "transport-ws")] close_budget: Option<&crate::ws_transport::WsCloseBudget>,
    #[cfg(feature = "transport-grpc")] grpc_establishment: bool,
    #[cfg(feature = "transport-grpc")] grpc_completion_budget: Option<std::time::Duration>,
    #[cfg(feature = "transport-grpc")] grpc_read_stop: Option<crate::grpc_transport::GrpcDeadlineHandle>,
) -> ApplicationOutcome
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin,
{
    #[cfg(feature = "transport-ws")]
    let whole_close = close_budget.is_some();
    #[cfg(not(feature = "transport-ws"))]
    let whole_close = false;
    #[cfg(not(feature = "transport-grpc"))]
    let grpc_establishment = false;
    let Some((
        EncryptedServerHalves {
            mut reader,
            mut writer,
        },
        parsed,
    )) = establish_plain_encrypted_session(
        client,
        encryption,
        service,
        deadline,
        cancellation,
        observer,
    )
    .await
    else {
        return ApplicationOutcome::Failed;
    };
    let body_mode = parsed.request.body_mode();
    let vision_padding = weneed_stream_transport::vless::vision_padding_params(parsed.request.vision_padding());
    let Some(destination) = parsed.request.request().destination().cloned() else {
        observer.handshake_failure("VLESS TCP request has no destination".to_owned());
        return ApplicationOutcome::Failed;
    };
    let target = match establish_via_bridge(
        service,
        destination,
        parsed.request.authenticated().clone(),
        peer.address(),
        if whole_close || grpc_establishment {
            deadline
        } else {
            None
        },
        cancellation,
        bridge,
        observer,
    )
    .await
    {
        EstablishPhase::Connected(target) => *target,
        EstablishPhase::Blocked => {
            observer.sessions_blocked();
            return ApplicationOutcome::Failed;
        }
        EstablishPhase::Failed => return ApplicationOutcome::Failed,
    };
    let target = match prepare_target(target) {
        Ok(target) => target,
        Err(error) => {
            observer.dispatch_failure(format!("preparing raw async target: {error}"));
            return ApplicationOutcome::Failed;
        }
    };
    if let Err(error) =
        send_encrypted_response(&mut writer, parsed.request, deadline, cancellation).await
    {
        match error {
            EncryptedResponseError::Encode(error) => {
                let error = PlainVlessTcpServiceError::from(error);
                observer.handshake_failure(error.to_string());
            }
            EncryptedResponseError::Io(error) => classify_response_error(&error, observer),
        }
        return ApplicationOutcome::Failed;
    }
    established();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let result = match body_mode {
        VlessBodyMode::Plain => {
            let preferred = Some(writer.preferred_write_chunk());
            let target = ObservedAsyncIo::target(target, observer);
            let (mut target_reader, mut target_writer) = tokio::io::split(target);
            #[cfg(feature = "transport-grpc")]
            if let Some(completion_budget) = grpc_completion_budget {
                let Some(grpc_read_stop) = grpc_read_stop else {
                    observer.relay_failure("gRPC session missing read admission owner".to_owned());
                    return ApplicationOutcome::Failed;
                };
                return relay_outcome(
                    crate::raw_server_async_relay::relay_with_revocation(
                        revoke,
                        crate::grpc_server_session::relay_grpc_directions_aligned(
                            &mut reader,
                            &mut writer,
                            &mut target_reader,
                            &mut target_writer,
                            &parsed.uplink_prefix,
                            cancellation,
                            observer,
                            completion_budget,
                            grpc_read_stop,
                            preferred,
                        ),
                    )
                    .await,
                    observer,
                );
            }
            #[cfg(feature = "transport-ws")]
            if let Some(close_budget) = close_budget {
                return relay_outcome(
                    crate::raw_server_async_relay::relay_with_revocation(
                        revoke,
                        crate::raw_server_async_relay::relay_ws_directions_aligned(
                            &mut reader,
                            &mut writer,
                            &mut target_reader,
                            &mut target_writer,
                            &parsed.uplink_prefix,
                            cancellation,
                            observer,
                            close_budget,
                            preferred,
                        ),
                    )
                    .await,
                    observer,
                );
            }
            crate::raw_server_async_relay::relay_with_revocation(
                revoke,
                Box::pin(relay_directions_aligned(
                    &mut reader,
                    &mut writer,
                    &mut target_reader,
                    &mut target_writer,
                    &parsed.uplink_prefix,
                    None,
                    None,
                    cancellation,
                    observer,
                    preferred,
                )),
            )
            .await
        }
        VlessBodyMode::Vision { user_id } => {
            let control = EncryptionDirectControl::default();
            reader.install_direct_control(control.clone());
            writer.install_direct_control(control.clone());
            #[cfg(feature = "transport-grpc")]
            if let Some(completion_budget) = grpc_completion_budget {
                let Some(grpc_read_stop) = grpc_read_stop else {
                    observer.relay_failure("gRPC session missing read admission owner".to_owned());
                    return ApplicationOutcome::Failed;
                };
                return relay_outcome(
                    crate::raw_server_async_relay::relay_with_revocation(
                        revoke,
                        crate::grpc_vision_relay::relay_encrypted_vision_grpc(
                            &mut reader,
                            &mut writer,
                            target,
                            parsed.uplink_prefix,
                            user_id,
                            vision_padding,
                            control,
                            cancellation,
                            observer,
                            completion_budget,
                            grpc_read_stop,
                        ),
                    )
                    .await,
                    observer,
                );
            }
            crate::raw_server_async_relay::relay_with_revocation(
                revoke,
                Box::pin(
                    crate::vless_encryption_server_async_vision::relay_encrypted_vision_with_close(
                        &mut reader,
                        &mut writer,
                        target,
                        parsed.uplink_prefix,
                        user_id,
                        vision_padding,
                        control,
                        cancellation,
                        observer,
                        #[cfg(feature = "transport-ws")]
                        close_budget,
                    ),
                ),
            )
            .await
        }
    };
    relay_outcome(result, observer)
}

/// Establishment prologue of one encrypted session: the encryption
/// handshake, the codec split and the decrypted header read under the shared
/// accept-anchored deadline, each failure classified at the same counter
/// points as the sync engine. `None` means the failure was already
/// classified and the session must stop here.
async fn establish_plain_encrypted_session<R, D, S, IO>(
    client: IO,
    encryption: &ServerEncryptionRuntime,
    service: &Arc<VlessTcpService<R, D, S>>,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Option<(EncryptedServerHalves<IO>, DecryptedAccept)>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin,
{
    let mut client = client;
    let established = match encryption_server_handshake(
        &mut client,
        encryption,
        deadline,
        cancellation,
        observer.encryption_buffers(),
    )
    .await
    {
        Ok((established, mode)) => {
            observer.record_encryption_handshake(mode);
            established
        }
        Err(error) => {
            classify_accept_error(&RawAcceptError::from(error), observer);
            return None;
        }
    };
    let EncryptedServerHalves { mut reader, writer } =
        match split_encrypted_carrier(client, established, observer.encryption_buffers()) {
            Ok(halves) => halves,
            Err(error) => {
                classify_accept_error(
                    &RawAcceptError::from(ServerEncryptionHandshakeError::Handshake(error.into())),
                    observer,
                );
                return None;
            }
        };
    let parsed = match read_encrypted_request(
        &mut reader,
        service.inbound_runtime(),
        deadline,
        cancellation,
        observer.encryption_buffers(),
    )
    .await
    {
        Ok(parsed) => parsed,
        Err(error) => {
            classify_accept_error(&error, observer);
            return None;
        }
    };
    Some((EncryptedServerHalves { reader, writer }, parsed))
}

async fn read_recorded_client_hello(
    io: &mut ObservedAsyncIo,
) -> io::Result<Vec<u8>> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut recorded = Vec::with_capacity(2048);
    let mut buf = [0u8; 4096];
    loop {
        let n = io.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading TLS ClientHello",
            ));
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TLS ClientHello read length",
            ));
        };
        if recorded.len().saturating_add(n) > 65_536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS ClientHello exceeds 64 KiB",
            ));
        }
        recorded.extend_from_slice(chunk);
        let mut cursor = io::Cursor::new(chunk);
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        while cursor.position() < chunk_len {
            acceptor
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }
        match acceptor.accept() {
            Ok(Some(_accepted)) => return Ok(recorded),
            Ok(None) => {}
            Err((err, mut alert)) => {
                let mut alert_bytes = Vec::new();
                let _ = alert.write_all(&mut alert_bytes);
                if !alert_bytes.is_empty() {
                    let _ = io.write_all(&alert_bytes).await;
                    let _ = io.flush().await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
    }
}

async fn replay_recorded_client_hello(
    client_io: &mut ObservedAsyncIo,
    connection: &mut ServerConnection,
    raw_hello: &[u8],
    peer_ip: Option<std::net::IpAddr>,
    local_ip: Option<std::net::IpAddr>,
    observer: &RawServerAsyncObserver,
) -> bool {
    let mut cursor = io::Cursor::new(raw_hello);
    let raw_len = u64::try_from(raw_hello.len()).unwrap_or(u64::MAX);
    while cursor.position() < raw_len {
        let read_n = match connection.read_tls(&mut cursor) {
            Ok(n) => n,
            Err(error) => {
                observer.tls_handshake_failure();
                observer.handshake_failure(error.to_string());
                return false;
            }
        };
        let proc_res = {
            let _addr_guard =
                weneed_tls_certs::raw_tls_config::enter_tls_handshake_addrs(peer_ip, local_ip);
            connection.process_new_packets()
        };
        if let Err(err) = proc_res {
            let mut alert_bytes = Vec::new();
            while connection.wants_write() {
                if connection.write_tls(&mut alert_bytes).unwrap_or(0) == 0 {
                    break;
                }
            }
            if !alert_bytes.is_empty() {
                let _ = client_io.write_all(&alert_bytes).await;
                let _ = client_io.flush().await;
            }
            observer.tls_handshake_failure();
            observer.handshake_failure(io::Error::new(io::ErrorKind::InvalidData, err).to_string());
            return false;
        }
        if read_n == 0 {
            break;
        }
    }
    true
}

async fn establish_tls_stream(
    socket: tokio::net::TcpStream,
    tls: &Arc<ServerConfig>,
    policy: TlsVlessServerPolicy,
    peer: Option<SocketAddr>,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Option<(
    RustlsAsyncStream<ServerConnection, ObservedAsyncIo>,
    TlsBoundaryObserver,
)> {
    let (mut client_io, boundary) = ObservedAsyncIo::client_tls(socket, observer);
    let peer_ip = peer.map(|addr| addr.ip());
    let local_ip = client_io.inner_ref().local_addr().ok().map(|a| a.ip());
    let tls_extras = weneed_tls_certs::raw_tls_config::lookup_server_config_extras(tls);
    let needs_ech_hello = tls.ech_config.is_some()
        || tls_extras
            .as_ref()
            .is_some_and(|e| e.watched_ech.is_some() || e.inline_ech.is_some());
    let recorded_hello = if needs_ech_hello {
        match select_establishment(
            read_recorded_client_hello(&mut client_io),
            deadline,
            cancellation,
        )
        .await
        {
            Ok(raw) => Some(raw),
            Err(error) => {
                if is_raw_async_cancellation(&error) {
                    observer.handshakes_cancelled();
                    observer.tls_handshakes_cancelled();
                } else {
                    observer.tls_handshake_failure();
                    observer.handshake_failure(error.to_string());
                }
                return None;
            }
        }
    } else {
        None
    };
    let active_tls = weneed_tls_certs::raw_tls_config::refresh_server_config_ech_for_hello(
        tls,
        recorded_hello.as_deref(),
    );
    let mut connection = match ServerConnection::new(active_tls) {
        Ok(connection) => connection,
        Err(error) => {
            observer.tls_handshake_failure();
            observer.handshake_failure(io::Error::other(error).to_string());
            return None;
        }
    };
    connection.set_buffer_limit(Some(TLS_SEND_BUFFER_BYTES));
    if let Some(raw_hello) = recorded_hello
        && !replay_recorded_client_hello(
            &mut client_io,
            &mut connection,
            &raw_hello,
            peer_ip,
            local_ip,
            observer,
        )
        .await
    {
        return None;
    }
    let mut stream = RustlsAsyncStream::new(client_io, connection)
        .with_handshake_addrs(peer_ip, local_ip)
        .with_ktls_plan(
            tls_extras.as_ref().map_or_default(|e| e.ktls),
            tls_extras.as_ref().is_some_and(|e| e.vision_flow),
        );
    if let Err(error) =
        select_establishment(stream.complete_server_handshake(), deadline, cancellation).await
    {
        if is_raw_async_cancellation(&error) {
            observer.handshakes_cancelled();
            observer.tls_handshakes_cancelled();
        } else {
            observer.tls_handshake_failure();
            observer.handshake_failure(error.to_string());
        }
        return None;
    }
    let version = stream.negotiated_protocol_version();
    if !policy.accepts_tls_version(version) {
        observer.tls_handshake_failure();
        observer.handshake_failure(
            "ordinary raw TLS negotiated a version outside the configured range".to_owned(),
        );
        return None;
    }
    observer.tls_handshake_completed_with_version(version == Some(ProtocolVersion::TLSv1_3));
    observer.record_alpn(stream.negotiated_server_alpn());
    if let Err(err) = stream.try_activate_server_ktls() {
        observer.tls_handshake_failure();
        observer.handshake_failure(err.to_string());
        return None;
    }
    Some((stream, boundary))
}

/// One ordinary-TLS raw async session (mirrors `run_tls_connection`).
pub async fn run_tls_session<R, D, S>(
    socket: tokio::net::TcpStream,
    service: Arc<VlessTcpService<R, D, S>>,
    tls: Arc<ServerConfig>,
    policy: TlsVlessServerPolicy,
    context: RawSessionContext,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    if !context.configure_accepted_tcp(&socket, service.listener_tcp_no_delay()) {
        return;
    }
    let RawSessionContext {
        mut permits,
        accepted_at,
        peer,
        cancellation,
        observer,
        bridge,
    } = context;
    let Some(establishment_deadline) = accepted_at.checked_add(policy.establishment_timeout())
    else {
        observer.handshake_failure("TLS establishment deadline overflow".to_owned());
        return;
    };
    let deadline = Some(establishment_deadline);
    if cancellation.is_cancelled() {
        observer.handshakes_cancelled();
        observer.tls_handshakes_cancelled();
        return;
    }
    let Some((stream, boundary)) = Box::pin(establish_tls_stream(
        socket,
        &tls,
        policy,
        peer,
        deadline,
        &cancellation,
        &observer,
    ))
    .await
    else {
        return;
    };
    let Some((accepted, uplink_prefix)) = Box::pin(accept_over_tls(
        stream,
        service.as_ref(),
        deadline,
        &cancellation,
        &boundary,
        &observer,
    ))
    .await
    else {
        return;
    };
    let Some((stream, target)) = Box::pin(dispatch_respond_tail(
        accepted,
        "ordinary TLS raw engine requires plain VLESS body",
        &service,
        peer,
        deadline,
        deadline,
        &cancellation,
        &bridge,
        &observer,
    ))
    .await
    else {
        return;
    };
    observer.vless_response_flushed();
    permits.release_handshake();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let result = crate::raw_server_async_relay::relay_with_revocation(
        revoke,
        Box::pin(relay_tls_async(
            stream,
            boundary,
            target,
            uplink_prefix,
            policy.close_timeout(),
            &cancellation,
            &observer,
        )),
    )
    .await;
    record_relay_result(result, &observer);
}

/// Shared post-accept establishment tail for the plain and TLS sessions:
/// body-mode validation, destination extraction, bridge dispatch, target
/// preparation, response encode and the counted response flush. Extraction
/// moves code only; every classification text and its order is byte-identical
/// to the inline form and matches the synchronous implementation. Plaintext
/// passes `bridge_deadline: None` (dispatch bounded by cancellation only);
/// TLS passes the shared establishment deadline to both phases.
#[allow(
    clippy::too_many_arguments,
    reason = "One ordered establishment tail shared by the two session entry points"
)]
pub async fn dispatch_respond_tail<R, D, S, IO>(
    accepted: AcceptedVlessInbound<IO>,
    plain_body_message: &'static str,
    service: &Arc<VlessTcpService<R, D, S>>,
    peer: Option<SocketAddr>,
    bridge_deadline: Option<Instant>,
    response_deadline: Option<Instant>,
    cancellation: &CancellationToken,
    bridge: &RawServerEstablishHandle,
    observer: &RawServerAsyncObserver,
) -> Option<(IO, ServerTcpTarget<tokio::net::TcpStream>)>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncWrite + Unpin,
{
    if accepted.body_mode() != VlessBodyMode::Plain {
        observer.handshake_failure(plain_body_message.to_owned());
        return None;
    }
    dispatch_respond(
        accepted,
        service,
        peer,
        bridge_deadline,
        response_deadline,
        cancellation,
        bridge,
        observer,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "One ordered route, connect and response transaction"
)]
pub async fn dispatch_respond<R, D, S, IO>(
    accepted: AcceptedVlessInbound<IO>,
    service: &Arc<VlessTcpService<R, D, S>>,
    peer: Option<SocketAddr>,
    bridge_deadline: Option<Instant>,
    response_deadline: Option<Instant>,
    cancellation: &CancellationToken,
    bridge: &RawServerEstablishHandle,
    observer: &RawServerAsyncObserver,
) -> Option<(IO, ServerTcpTarget<tokio::net::TcpStream>)>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncWrite + Unpin,
{
    let Some(destination) = accepted.request().destination().cloned() else {
        observer.handshake_failure("VLESS TCP request has no destination".to_owned());
        return None;
    };
    let target = match establish_via_bridge(
        service,
        destination,
        accepted.authenticated().clone(),
        peer,
        bridge_deadline,
        cancellation,
        bridge,
        observer,
    )
    .await
    {
        EstablishPhase::Connected(target) => *target,
        EstablishPhase::Blocked => {
            observer.sessions_blocked();
            return None;
        }
        EstablishPhase::Failed => return None,
    };
    let target = match prepare_target(target) {
        Ok(target) => target,
        Err(error) => {
            observer.dispatch_failure(format!("preparing raw async target: {error}"));
            return None;
        }
    };
    let stream = respond_plain(accepted, response_deadline, cancellation, observer).await?;
    Some((stream, target))
}

pub async fn respond_plain<IO: AsyncWrite + Unpin>(
    accepted: AcceptedVlessInbound<IO>,
    response_deadline: Option<Instant>,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Option<IO> {
    let mut response = Vec::with_capacity(8);
    let established = match accepted.send_response_to(&mut response) {
        Ok(established) => established,
        Err(error) => {
            let error = PlainVlessTcpServiceError::from(error);
            observer.handshake_failure(error.to_string());
            return None;
        }
    };
    let transport = established.into_inner();
    let Ok(mut stream) = transport.into_inner() else {
        observer.dispatch_failure("raw async engine requires plaintext VLESS transport".to_owned());
        return None;
    };
    if let Err(error) =
        select_establishment(stream.write_all(&response), response_deadline, cancellation).await
    {
        classify_response_error(&error, observer);
        return None;
    }
    if let Err(error) = select_establishment(stream.flush(), response_deadline, cancellation).await
    {
        classify_response_error(&error, observer);
        return None;
    }
    Some(stream)
}

/// TLS-session accept with the missing-notify/truncated-record rewrap at EOF
/// preserves the classification order, which is
/// byte-identical to the inline form.
async fn accept_over_tls<R, D, S>(
    stream: RustlsAsyncStream<ServerConnection, ObservedAsyncIo>,
    service: &VlessTcpService<R, D, S>,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    boundary: &TlsBoundaryObserver,
    observer: &RawServerAsyncObserver,
) -> Option<(
    AcceptedVlessInbound<RustlsAsyncStream<ServerConnection, ObservedAsyncIo>>,
    Vec<u8>,
)>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    match read_and_accept(stream, service, deadline, cancellation).await {
        Ok(parsed) => Some((parsed.accepted, parsed.uplink_prefix)),
        Err(error) => {
            if matches!(error, RawAcceptError::CleanEof) {
                observer.close_notify_received();
            }
            let error = match error {
                RawAcceptError::Io(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    RawAcceptError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        if boundary.is_at_record_boundary() {
                            RawAsyncServerEof::MissingCloseNotify
                        } else {
                            RawAsyncServerEof::TruncatedRecord
                        },
                    ))
                }
                other => other,
            };
            classify_accept_error(&error, observer);
            None
        }
    }
}

#[cfg(test)]
mod raw_tls_session_edge_tests {
    use super::*;
    use base64ct::{Base64, Encoding};
    use rustls::crypto::aws_lc_rs::hpke::{ALL_SUPPORTED_SUITES, DH_KEM_X25519_HKDF_SHA256_AES_128};
    use rustls::crypto::hpke::Hpke;
    use std::time::Duration;

    fn pem_wrap(label: &str, der: &[u8]) -> String {
        let b64 = Base64::encode_string(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("-----END {label}-----\n"));
        out
    }

    fn gen_ech_key_rfc9934(config_id: u8, public_name: &str) -> (Vec<u8>, String) {
        let suite = DH_KEM_X25519_HKDF_SHA256_AES_128;
        let (pk, sk) = suite.generate_key_pair().unwrap();
        let config_list = rustls::server::ServerEchConfig::encode_v18_config_list(
            config_id,
            suite,
            pk.0.as_ref(),
            32,
            public_name,
        )
        .unwrap();
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend_from_slice(sk.secret_bytes());
        let pem = format!(
            "{}{}",
            pem_wrap("PRIVATE KEY", &pkcs8),
            pem_wrap("ECHCONFIG", &config_list)
        );
        (config_list, pem)
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::too_many_lines,
        reason = "Positive and negative raw TLS multi-key ECH integration test"
    )]
    async fn raw_tls_establish_selects_secondary_ech_key_and_rejects_unknown_key() {
        let mut params = rcgen::CertificateParams::new(vec![
            "outer.ech.test".to_owned(),
            "inner.ech.test".to_owned(),
        ])
        .unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let (cfg_list_primary, pem_primary) = gen_ech_key_rfc9934(11, "outer.ech.test");
        let (cfg_list_secondary, pem_secondary) = gen_ech_key_rfc9934(22, "outer.ech.test");
        let (cfg_list_unknown, _) = gen_ech_key_rfc9934(99, "outer.ech.test");
        let _ = cfg_list_primary;
        let multi_pem = format!("{pem_primary}{pem_secondary}");

        let doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "raw-b06",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 19443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{
                            "cert": pem_wrap("CERTIFICATE", cert.der().as_ref()),
                            "key": pem_wrap("PRIVATE KEY", &kp.serialize_der())
                        }],
                        "ech": {"enabled": true, "key": multi_pem}
                    }
                },
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&doc.to_string()).unwrap();
        let weneed_config_adapter::StreamSecurityPlan::Tls(srv_tls_plan) =
            parsed.inbounds()[0].stream().unwrap().security()
        else {
            panic!("expected TLS plan");
        };
        let prepared =
            weneed_tls_certs::raw_tls_config::prepared_server_with_admission(srv_tls_plan.raw_server().unwrap())
                .unwrap();
        let server_cfg = prepared.current_config();

        let make_client_cfg = |ech_list: Vec<u8>| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.der().clone()).unwrap();
            let ech_cfg = rustls::client::EchConfig::new(
                rustls::pki_types::EchConfigListBytes::from(ech_list),
                ALL_SUPPORTED_SUITES,
            )
            .unwrap();
            Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_ech(rustls::client::EchMode::Enable(ech_cfg))
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
            )
        };

        let policy = TlsVlessServerPolicy::new(
            8,
            8,
            Duration::from_millis(20),
            Duration::from_secs(3),
            Duration::from_secs(1),
        )
        .unwrap();

        // Positive: client encrypts with SECONDARY ECH key (config_id = 22) -> accepted!
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (cli_res, acc_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let cli_tcp = cli_res.unwrap();
            let (srv_tcp, peer) = acc_res.unwrap();

            let cli_conn = rustls::ClientConnection::new(
                make_client_cfg(cfg_list_secondary),
                rustls::pki_types::ServerName::try_from("inner.ech.test").unwrap(),
            )
            .unwrap();
            let mut cli_tls = RustlsAsyncStream::new(cli_tcp, cli_conn);
            let observer = RawServerAsyncObserver::new(4, 4);
            let cancel = CancellationToken::new();

            let (cli_hs, srv_hs) = tokio::join!(
                cli_tls.complete_client_handshake(),
                establish_tls_stream(
                    srv_tcp,
                    &server_cfg,
                    policy,
                    Some(peer),
                    Some(Instant::now() + Duration::from_secs(3)),
                    &cancel,
                    &observer,
                )
            );
            assert!(cli_hs.is_ok(), "secondary ECH key client handshake must succeed: {cli_hs:?}");
            let (srv_stream, _) = srv_hs.expect("establish_tls_stream must accept secondary ECH key");
            assert_eq!(
                srv_stream.requested_server_name(),
                Some("inner.ech.test"),
                "server must decrypt inner ClientHello SNI using secondary ECH key (not outer.ech.test)"
            );
        }

        // Negative: client encrypting with unknown ECH key (config_id = 99) -> ECH rejected!
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (cli_res, acc_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let cli_tcp = cli_res.unwrap();
            let (srv_tcp, peer) = acc_res.unwrap();

            let cli_conn = rustls::ClientConnection::new(
                make_client_cfg(cfg_list_unknown),
                rustls::pki_types::ServerName::try_from("inner.ech.test").unwrap(),
            )
            .unwrap();
            let mut cli_tls = RustlsAsyncStream::new(cli_tcp, cli_conn);
            let observer = RawServerAsyncObserver::new(4, 4);
            let cancel = CancellationToken::new();

            let (cli_hs, srv_hs) = tokio::join!(
                cli_tls.complete_client_handshake(),
                establish_tls_stream(
                    srv_tcp,
                    &server_cfg,
                    policy,
                    Some(peer),
                    Some(Instant::now() + Duration::from_secs(3)),
                    &cancel,
                    &observer,
                )
            );
            assert!(
                cli_hs.is_err()
                    || srv_hs
                        .as_ref()
                        .and_then(|(s, _)| s.requested_server_name())
                        != Some("inner.ech.test"),
                "unknown ECH config_id must not decrypt inner SNI"
            );
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/arc_cancel_chain_tests.rs"]
mod arc_cancel_chain_tests;
