// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Authenticated raw Reality application: incremental Basic VLESS acceptance,
//! the shared bounded establish bridge, one response flush and two direction
//! futures in this same session task, dispatched by the authenticated user.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use rustls::ServerConnection;
use tokio::io::AsyncWriteExt;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::VlessBodyMode;
use crate::plain_vless_tcp::{EstablishTarget, PlainVlessTcpServiceError, VlessTcpService};
use crate::raw_server_async_bridge::{EstablishJob, RawAsyncEstablishError, RawServerEstablishHandle};
use crate::raw_server_async_establish::{RawAcceptError, read_and_accept};
use crate::raw_server_async_observe::{
    ObservedAsyncIo, RawServerAsyncObserver, TlsBoundaryObserver,
};
use crate::raw_server_async_relay::relay_directions_aligned;
use crate::raw_server_async_session::{
    RawAsyncServerEof, is_raw_async_cancellation, prepare_target, select_establishment,
};
use weneed_stream_transport::reality_async::RustlsAsyncStream;
use crate::reality_server_async_handshake::RealityAuthenticatedAsyncHandoff;
use weneed_stream_transport::encryption_direct::EncryptionDirectControl;
use weneed_stream_transport::vless_encryption_handshake::ServerEncryptionRuntime;
use crate::vless_encryption_server_async_vision::relay_encrypted_vision;
use crate::vless_encryption_server_async::{
    EncryptedResponseError, EncryptedServerHalves, ServerEncryptionHandshakeError,
    encryption_server_handshake, read_encrypted_request, send_encrypted_response,
    split_encrypted_carrier,
};
#[path = "reality_server_async_vision.rs"]
mod vision;
pub(crate) use vision::DirectOutcome;
#[cfg(any(test, feature = "test-support"))]
pub use vision::relay_reality_vision;
#[cfg(feature = "transport-xhttp")]
pub use vision::relay_carried_vision;

pub struct RealityApplicationContext {
    pub bridge: RawServerEstablishHandle,
    pub observer: RawServerAsyncObserver,
    pub peer: Option<SocketAddr>,
}

pub enum RealityApplicationTermination {
    Blocked,
    Relayed(AuthenticatedRelayTermination),
}

/// The session owner maps phases to the original Reality counters. A later
/// cancellation signal never reclassifies a real provider or TLS error.
#[derive(Debug)]
pub enum RealityApplicationError {
    Accept(RawAcceptError),
    Scope(PlainVlessTcpServiceError),
    Establish(RawAsyncEstablishError),
    TargetPreparation(io::Error),
    ResponseEncode(PlainVlessTcpServiceError),
    Response(io::Error),
    Relay(io::Error),
    UnsupportedBody,
    MissingDestination,
}

impl RealityApplicationError {
    #[must_use]
    pub fn is_cancellation(&self) -> bool {
        match self {
            Self::Accept(RawAcceptError::Io(error))
            | Self::TargetPreparation(error)
            | Self::Response(error)
            | Self::Relay(error) => is_raw_async_cancellation(error),
            Self::Accept(RawAcceptError::Vless(error))
            | Self::Scope(error)
            | Self::ResponseEncode(error)
            | Self::Establish(RawAsyncEstablishError::Service(error)) => {
                is_raw_async_cancellation(error)
                    || crate::plain_vless_tcp::is_network_cancellation(error)
            }
            Self::Establish(RawAsyncEstablishError::Cancelled) => true,
            Self::Accept(RawAcceptError::CleanEof)
            | Self::Establish(_)
            | Self::UnsupportedBody
            | Self::MissingDestination => false,
        }
    }
}

impl fmt::Display for RealityApplicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept(RawAcceptError::CleanEof) => formatter.write_str("VLESS request header EOF before completion"),
            Self::Accept(RawAcceptError::Io(error)) | Self::Relay(error) => write!(formatter, "{error}"),
            Self::Accept(RawAcceptError::Vless(error)) | Self::Scope(error)
            | Self::ResponseEncode(error) | Self::Establish(RawAsyncEstablishError::Service(error)) => write!(formatter, "{error}"),
            Self::Establish(RawAsyncEstablishError::Cancelled) => formatter.write_str("raw async establish cancelled"),
            Self::Establish(RawAsyncEstablishError::Deadline) => formatter.write_str("raw async server establishment deadline expired"),
            Self::Establish(RawAsyncEstablishError::Unavailable) => formatter.write_str("raw async establish bridge unavailable"),
            Self::Establish(RawAsyncEstablishError::Panicked) => formatter.write_str("raw async establish bridge job panicked"),
            Self::TargetPreparation(error) => write!(formatter, "preparing Reality async target: {error}"),
            Self::Response(error) => write!(formatter, "sending Reality VLESS response: {error}"),
            Self::UnsupportedBody => formatter.write_str("Reality Basic async engine requires plain VLESS body"),
            Self::MissingDestination => formatter.write_str("VLESS TCP request has no destination"),
        }
    }
}

impl Error for RealityApplicationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Accept(RawAcceptError::Io(error))
            | Self::TargetPreparation(error)
            | Self::Response(error)
            | Self::Relay(error) => Some(error),
            Self::Accept(RawAcceptError::Vless(error))
            | Self::Scope(error)
            | Self::ResponseEncode(error)
            | Self::Establish(RawAsyncEstablishError::Service(error)) => Some(error),
            Self::Establish(_)
            | Self::Accept(RawAcceptError::CleanEof)
            | Self::UnsupportedBody
            | Self::MissingDestination => None,
        }
    }
}

fn map_reality_accept_error(
    error: RawAcceptError,
    boundary: &TlsBoundaryObserver,
) -> RealityApplicationError {
    RealityApplicationError::Accept(match error {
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
    })
}

/// Runs one authenticated Reality VLESS application session over its async TLS handoff.
///
/// # Errors
/// Returns [`RealityApplicationError`] on VLESS accept, routing/establish, target setup,
/// response write, or bidirectional relay failure.
pub async fn run_reality_application<R, D, S>(
    handoff: RealityAuthenticatedAsyncHandoff,
    service: Arc<VlessTcpService<R, D, S>>,
    context: RealityApplicationContext,
) -> Result<RealityApplicationTermination, RealityApplicationError>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let RealityApplicationContext { bridge, observer, peer } = context;
    let (mut stream, cancellation, proof, boundary) = handoff.into_parts();
    stream.observe_reality_close(&observer);
    if let Some(encryption) = service.server_encryption() {
        return run_reality_encrypted_application(
            stream,
            encryption,
            &service,
            &bridge,
            &observer,
            &cancellation,
            peer,
        )
        .await;
    }
    // The outer Reality handshake's permit has already been released by the
    // session. Old Reality header and response phases have cancellation only.
    let parsed = read_and_accept(stream, service.as_ref(), None, &cancellation)
        .await
        .map_err(|error| map_reality_accept_error(error, &boundary))?;
    let accepted = parsed.accepted;
    let body_mode = accepted.body_mode();
    let destination = accepted.request().destination().cloned()
        .ok_or(RealityApplicationError::MissingDestination)?;
    // Begin only after a complete legal authenticated header. The original
    // business deadline includes time waiting for the shared bridge slot.
    let scope = service.begin_reality_establishment_scope(&cancellation)
        .map_err(RealityApplicationError::Scope)?;
    let deadline = scope.as_ref().map(|scope| scope.deadline);
    let job_service = Arc::clone(&service);
    let job_cancellation = cancellation.clone();
    let account = accepted.authenticated().clone();
    let job: EstablishJob = Box::new(move || {
        job_service.establish_target(&destination, &job_cancellation, deadline, peer, &account)
    });
    let target = match bridge.establish(job, deadline, &cancellation).await
        .map_err(RealityApplicationError::Establish)?
    {
        EstablishTarget::Blocked => {
            observer.sessions_blocked();
            return Ok(RealityApplicationTermination::Blocked);
        }
        EstablishTarget::Connected(target) => *target,
        #[cfg(any(
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        EstablishTarget::Datagrams { .. } => return Err(RealityApplicationError::UnsupportedBody),
    };
    let target = prepare_target(target).map_err(RealityApplicationError::TargetPreparation)?;
    let mut response = Vec::with_capacity(8);
    let established = accepted.send_response_to(&mut response)
        .map_err(|error| RealityApplicationError::ResponseEncode(error.into()))?;
    let vision_padding = weneed_stream_transport::vless::vision_padding_params(established.vision_padding());
    let mut stream = established.into_inner().into_inner()
        .map_err(|_| RealityApplicationError::UnsupportedBody)?;
    select_establishment(stream.write_all(&response), None, &cancellation)
        .await.map_err(RealityApplicationError::Response)?;
    select_establishment(stream.flush(), None, &cancellation)
        .await.map_err(RealityApplicationError::Response)?;
    observer.vless_response_flushed();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let termination = crate::raw_server_async_relay::relay_with_revocation(revoke, async {
        match body_mode {
            VlessBodyMode::Plain => {
                let target = ObservedAsyncIo::target(target, &observer);
                let client_preferred_write_chunk =
                    weneed_platform_net::RecordPlaintextBudget::preferred_write_chunk(&stream);
                let (mut client_reader, mut client_writer) = tokio::io::split(stream);
                let (mut target_reader, mut target_writer) = tokio::io::split(target);
                Box::pin(crate::raw_server_async_relay::relay_directions_aligned(
                    &mut client_reader, &mut client_writer,
                    &mut target_reader, &mut target_writer,
                    &parsed.uplink_prefix, Some(&boundary), None,
                    &cancellation, &observer,
                    client_preferred_write_chunk,
                )).await
            }
            VlessBodyMode::Vision { user_id } => Box::pin(vision::relay_reality_vision(
                stream, proof, boundary, target, parsed.uplink_prefix, user_id, vision_padding,
                &cancellation, &observer,
            )).await,
        }
    })
    .await
    .map_err(RealityApplicationError::Relay)?;
    match termination {
        AuthenticatedRelayTermination::EndOfStream => observer.sessions_completed(),
        AuthenticatedRelayTermination::Cancelled => observer.sessions_cancelled(),
    }
    Ok(RealityApplicationTermination::Relayed(termination))
}
/// Reality-authenticated encrypted (VLESS Encryption, no Vision)
/// application. The encryption handshake runs inside the authenticated TLS
/// stream under the original application-phase budget (cancellation only, no
/// deadline), then the session follows the same establish bridge, one counted
/// response flush through the record codec, and two direction futures in this
/// task. The record codec owns its own precise EOF semantics (clean
/// record-boundary end vs. truncated record), so the TLS boundary tracker is
/// not consulted inside the encrypted layer.
#[allow(
    clippy::too_many_lines,
    reason = "One authenticated application retains its handshake, per-body dispatch and report sequence"
)]
async fn run_reality_encrypted_application<R, D, S>(
    stream: RustlsAsyncStream<ServerConnection, ObservedAsyncIo>,
    encryption: &ServerEncryptionRuntime,
    service: &Arc<VlessTcpService<R, D, S>>,
    bridge: &RawServerEstablishHandle,
    observer: &RawServerAsyncObserver,
    cancellation: &CancellationToken,
    peer: Option<SocketAddr>,
) -> Result<RealityApplicationTermination, RealityApplicationError>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let mut stream = stream;
    let (established, _mode) = encryption_server_handshake(
        &mut stream,
        encryption,
        None,
        cancellation,
        observer.encryption_buffers(),
    )
    .await
    .map_err(|error| RealityApplicationError::Accept(RawAcceptError::from(error)))?;
    let EncryptedServerHalves {
        mut reader,
        mut writer,
    } = split_encrypted_carrier(stream, established, observer.encryption_buffers()).map_err(
        |error| {
        RealityApplicationError::Accept(RawAcceptError::from(
            ServerEncryptionHandshakeError::Handshake(error.into()),
        ))
    })?;
    let parsed = read_encrypted_request(
        &mut reader,
        service.inbound_runtime(),
        None,
        cancellation,
        observer.encryption_buffers(),
    )
    .await
    .map_err(RealityApplicationError::Accept)?;
    let body_mode = parsed.request.body_mode();
    let vision_padding = weneed_stream_transport::vless::vision_padding_params(parsed.request.vision_padding());
    let destination = parsed
        .request
        .request()
        .destination()
        .cloned()
        .ok_or(RealityApplicationError::MissingDestination)?;
    // Begin only after a complete legal authenticated header. The original
    // business deadline includes time waiting for the shared bridge slot.
    let scope = service
        .begin_reality_establishment_scope(cancellation)
        .map_err(RealityApplicationError::Scope)?;
    let deadline = scope.as_ref().map(|scope| scope.deadline);
    let job_service = Arc::clone(service);
    let job_cancellation = cancellation.clone();
    let account = parsed.request.authenticated().clone();
    let job: EstablishJob = Box::new(move || {
        job_service.establish_target(&destination, &job_cancellation, deadline, peer, &account)
    });
    let target = match bridge
        .establish(job, deadline, cancellation)
        .await
        .map_err(RealityApplicationError::Establish)?
    {
        EstablishTarget::Blocked => {
            observer.sessions_blocked();
            return Ok(RealityApplicationTermination::Blocked);
        }
        EstablishTarget::Connected(target) => *target,
        #[cfg(any(
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        EstablishTarget::Datagrams { .. } => return Err(RealityApplicationError::UnsupportedBody),
    };
    let target = prepare_target(target).map_err(RealityApplicationError::TargetPreparation)?;
    send_encrypted_response(&mut writer, parsed.request, None, cancellation)
        .await
        .map_err(|error| match error {
            EncryptedResponseError::Encode(error) => {
                RealityApplicationError::ResponseEncode(error.into())
            }
            EncryptedResponseError::Io(error) => RealityApplicationError::Response(error),
        })?;
    observer.vless_response_flushed();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let termination = crate::raw_server_async_relay::relay_with_revocation(revoke, async {
        match body_mode {
            VlessBodyMode::Plain => {
                let target = ObservedAsyncIo::target(target, observer);
                let (mut target_reader, mut target_writer) = tokio::io::split(target);
                let preferred = Some(writer.preferred_write_chunk());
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
                ))
                .await
            }
            VlessBodyMode::Vision { user_id } => {
                let control = EncryptionDirectControl::default();
                reader.install_direct_control(control.clone());
                writer.install_direct_control(control.clone());
                Box::pin(relay_encrypted_vision(
                    &mut reader,
                    &mut writer,
                    target,
                    parsed.uplink_prefix,
                    user_id,
                    vision_padding,
                    control,
                    cancellation,
                    observer,
                ))
                .await
            }
        }
    })
    .await
    .map_err(RealityApplicationError::Relay)?;
    match termination {
        AuthenticatedRelayTermination::EndOfStream => observer.sessions_completed(),
        AuthenticatedRelayTermination::Cancelled => observer.sessions_cancelled(),
    }
    Ok(RealityApplicationTermination::Relayed(termination))
}
