// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! VLESS application sessions carried by HTTP byte streams.

use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};
use weneed_vless_wire::Command;

use crate::VlessBodyMode;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_bridge::RawServerEstablishHandle;
use crate::raw_server_async_establish::{AcceptedRequest, read_and_accept_stream};
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_relay::relay_directions_aligned;
use crate::raw_server_async_session::{
    ApplicationPeer, ApplicationOutcome, classify_accept_error, dispatch_respond, relay_outcome,
};
use crate::vless_server_udp;

#[derive(Clone)]
pub struct StreamOwner {
    pub cancel: CancellationToken,
    pub bridge: RawServerEstablishHandle,
    pub observer: RawServerAsyncObserver,
    pub peer: ApplicationPeer,
}

pub async fn run<R, D, S, T>(
    io: T,
    service: &Arc<VlessTcpService<R, D, S>>,
    owner: &StreamOwner,
    deadline: Instant,
    close_budget: Duration,
    established: impl FnOnce() + Send,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    T: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send,
{
    run_with_outcome(
        io, service, owner, deadline, close_budget, established,
        #[cfg(feature = "transport-xhttp")]
        None,
    ).await;
}

pub(crate) async fn run_with_outcome<R, D, S, T>(
    io: T,
    service: &Arc<VlessTcpService<R, D, S>>,
    owner: &StreamOwner,
    deadline: Instant,
    close_budget: Duration,
    established: impl FnOnce() + Send,
    #[cfg(feature = "transport-xhttp")]
    upload: Option<weneed_xhttp::upload_boundary::UploadBoundary>,
) -> ApplicationOutcome
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    T: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send,
{
    let request =
        match read_and_accept_stream(io, service, Some(deadline), &owner.cancel, true).await {
            Ok(request) => request,
            Err(error) => {
                classify_accept_error(&error, &owner.observer);
                return ApplicationOutcome::Failed;
            }
        };
    if request.accepted.request().command() == Command::Udp {
        Box::pin(vless_server_udp::serve_with_outcome(
            request,
            service,
            vless_server_udp::Session {
                bridge: &owner.bridge,
                cancellation: &owner.cancel,
                observer: &owner.observer,
                peer: owner.peer.address(),
                deadline,
                close_budget,
                // The logical stream shuts down independently of its HTTP carrier.
                tls_boundary: None,
                peer_close: None,
            },
            established,
            #[cfg(feature = "transport-xhttp")]
            upload,
        ))
        .await
    } else {
        Box::pin(relay_tcp(request, service, owner, deadline, established)).await
    }
}

async fn relay_tcp<R, D, S, T>(
    request: AcceptedRequest<T>,
    service: &Arc<VlessTcpService<R, D, S>>,
    owner: &StreamOwner,
    deadline: Instant,
    established: impl FnOnce() + Send,
) -> ApplicationOutcome
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    T: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send,
{
    let mode = request.accepted.body_mode();
    #[cfg(feature = "transport-xhttp")]
    let vision_padding = weneed_stream_transport::vless::vision_padding_params(request.accepted.vision_padding());
    #[cfg(not(feature = "transport-xhttp"))]
    if mode != VlessBodyMode::Plain {
        owner
            .observer
            .handshake_failure("legacy HTTP requires empty VLESS flow".to_owned());
        return ApplicationOutcome::Failed;
    }
    let Some((io, target)) = dispatch_respond(
        request.accepted,
        service,
        owner.peer.address(),
        Some(deadline),
        Some(deadline),
        &owner.cancel,
        &owner.bridge,
        &owner.observer,
    )
    .await
    else {
        return ApplicationOutcome::Failed;
    };
    established();
    owner.observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    #[cfg(feature = "transport-xhttp")]
    if let VlessBodyMode::Vision { user_id } = mode {
        let result = crate::raw_server_async_relay::relay_with_revocation(
            revoke,
            Box::pin(crate::reality_server_async_app::relay_carried_vision(
                io,
                target,
                request.uplink_prefix,
                user_id,
                vision_padding,
                &owner.cancel,
                &owner.observer,
            )),
        )
        .await;
        return relay_outcome(result, &owner.observer);
    }
    let client_preferred_write_chunk = crate::relay_read::payload_goal(&io);
    let (mut client_reader, mut client_writer) = tokio::io::split(io);
    let target = ObservedAsyncIo::target(target, &owner.observer);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    let result = crate::raw_server_async_relay::relay_with_revocation(
        revoke,
        Box::pin(relay_directions_aligned(
            &mut client_reader,
            &mut client_writer,
            &mut target_reader,
            &mut target_writer,
            &request.uplink_prefix,
            None,
            None,
            &owner.cancel,
            &owner.observer,
            client_preferred_write_chunk,
        )),
    )
    .await;
    relay_outcome(result, &owner.observer)
}
