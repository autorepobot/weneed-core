// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Route and relay a fixed VLESS application UDP target for the stream carriers.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use weneed_platform_net::network_causal::NetworkOwnerKind;
use crate::plain_vless_tcp::{EstablishTarget, VlessTcpService, is_network_cancellation};
use weneed_platform_net::platform_network::LeasedUdpSocket;
use crate::raw_server_async_bridge::{RawAsyncEstablishError, RawServerEstablishHandle};
use crate::raw_server_async_establish::AcceptedRequest;
use crate::raw_server_async_observe::{RawServerAsyncObserver, TlsBoundaryObserver};
use crate::raw_server_async_relay::close_client_write;
use crate::raw_server_async_session::{
    ApplicationOutcome, RawAsyncServerDeadline, RawAsyncServerEof, relay_outcome, respond_plain,
};
use crate::{NetworkAdmissionError, PlatformNetworkError, VlessBodyMode};

#[cfg(feature = "transport-xhttp")]
mod reply_window;

#[cfg(test)]
#[path = "unit_tests/vless_server_udp_close_tests.rs"]
mod close_tests;

pub struct Session<'a> {
    pub bridge: &'a RawServerEstablishHandle,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a RawServerAsyncObserver,
    pub peer: Option<SocketAddr>,
    pub deadline: Instant,
    pub close_budget: Duration,
    pub tls_boundary: Option<&'a TlsBoundaryObserver>,
    pub peer_close: Option<&'a CancellationToken>,
}

fn reserve_udp_session_permit<R, D, S>(
    service: &VlessTcpService<R, D, S>,
    observer: &RawServerAsyncObserver,
) -> Result<Option<weneed_platform_net::connection_budget::ConnectionPermit>, ()>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    let Some(budgets) = service
        .network()
        .and_then(|net| net.resource_budgets().cloned())
        .or_else(weneed_platform_net::connection_budget::current_resource_budgets)
    else {
        return Ok(None);
    };
    let Some(permit) = budgets.reserve_udp_session() else {
        observer.dispatch_failure("maxUdpSessions exceeded".to_owned());
        return Err(());
    };
    Ok(Some(permit))
}

fn register_udp_target(
    target: weneed_platform_net::platform_network::PreparedUdpSocket,
    observer: &RawServerAsyncObserver,
) -> Option<LeasedUdpSocket> {
    match target.register() {
        Ok(target) => Some(target),
        Err(PlatformNetworkError::Cancelled) => {
            observer.handshakes_cancelled();
            None
        }
        Err(error) => {
            observer.dispatch_failure(format!("VLESS UDP registration: {error}"));
            None
        }
    }
}

pub async fn serve<R, D, S, IO>(
    request: AcceptedRequest<IO>,
    service: &Arc<VlessTcpService<R, D, S>>,
    owner: Session<'_>,
    established: impl FnOnce(),
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    serve_with_outcome(
        request, service, owner, established,
        #[cfg(feature = "transport-xhttp")]
        None,
    ).await;
}

pub(crate) async fn serve_with_outcome<R, D, S, IO>(
    request: AcceptedRequest<IO>,
    service: &Arc<VlessTcpService<R, D, S>>,
    owner: Session<'_>,
    established: impl FnOnce(),
    #[cfg(feature = "transport-xhttp")]
    upload: Option<weneed_xhttp::upload_boundary::UploadBoundary>,
) -> ApplicationOutcome
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    if request.accepted.body_mode() != VlessBodyMode::Plain {
        owner
            .observer
            .handshake_failure("VLESS UDP requires an empty flow".to_owned());
        return ApplicationOutcome::Failed;
    }
    let Some(destination) = request.accepted.request().destination().cloned() else {
        owner
            .observer
            .handshake_failure("VLESS UDP request has no destination".to_owned());
        return ApplicationOutcome::Failed;
    };
    let Ok(_udp_session_permit) = reserve_udp_session_permit(service, owner.observer) else {
        return ApplicationOutcome::Failed;
    };
    let service = Arc::clone(service);
    let cancellation = owner.cancellation.clone();
    let deadline = owner.deadline;
    let peer = owner.peer;
    let account = request.accepted.authenticated().clone();
    let job = Box::new(move || service.establish_udp_target(&destination, &cancellation, deadline, peer, Some(&account)));
    #[cfg(feature = "transport-xhttp")]
    let replies;
    let (_stream_permit, target, policy_session) = match owner
        .bridge
        .establish(job, Some(deadline), owner.cancellation)
        .await
    {
        Ok(EstablishTarget::Datagrams {
            socket,
            stream,
            policy,
            #[cfg(feature = "transport-xhttp")]
            limits,
        }) => {
            #[cfg(feature = "transport-xhttp")]
            {
                replies = upload.map(|marker| reply_window::Replies::new(marker, limits));
            }
            (stream, socket, policy)
        }
        Ok(EstablishTarget::Blocked) => {
            owner.observer.sessions_blocked();
            return ApplicationOutcome::Failed;
        }
        Ok(EstablishTarget::Connected(_)) => {
            owner
                .observer
                .dispatch_failure("UDP job returned a TCP target".to_owned());
            return ApplicationOutcome::Failed;
        }
        Err(RawAsyncEstablishError::Cancelled) => {
            owner.observer.handshakes_cancelled();
            return ApplicationOutcome::Failed;
        }
        Err(RawAsyncEstablishError::Service(error)) if is_network_cancellation(&error) => {
            owner.observer.handshakes_cancelled();
            return ApplicationOutcome::Failed;
        }
        Err(error) => {
            owner
                .observer
                .dispatch_failure(format!("VLESS UDP establishment: {error:?}"));
            return ApplicationOutcome::Failed;
        }
    };
    let Some(target) = register_udp_target(target, owner.observer) else {
        return ApplicationOutcome::Failed;
    };
    let revoked = async {
        match policy_session.as_deref() {
            Some(session) => session.wait_cancelled_or_expired().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(revoked);
    let response = tokio::select! {
        biased;
        () = &mut revoked => {
            owner.observer.handshakes_cancelled();
            return ApplicationOutcome::Failed;
        }
        result = respond_plain(
            request.accepted, Some(deadline), owner.cancellation, owner.observer,
        ) => result,
    };
    let Some(stream) = response else {
        return ApplicationOutcome::Failed;
    };
    established();
    owner.observer.sessions_started();
    let exchange = relay(
        stream,
        request.uplink_prefix,
        &target,
        RelayContext {
            cancellation: owner.cancellation,
            observer: owner.observer,
            close_budget: owner.close_budget,
            tls_boundary: owner.tls_boundary,
            peer_close: owner.peer_close,
            #[cfg(feature = "transport-xhttp")]
            replies,
        },
    );
    let result = tokio::select! {
        biased;
        () = &mut revoked => Ok(AuthenticatedRelayTermination::Cancelled),
        result = exchange => result,
    };
    relay_outcome(result, owner.observer)
}

struct RelayContext<'a> {
    cancellation: &'a CancellationToken,
    observer: &'a RawServerAsyncObserver,
    close_budget: Duration,
    tls_boundary: Option<&'a TlsBoundaryObserver>,
    peer_close: Option<&'a CancellationToken>,
    #[cfg(feature = "transport-xhttp")]
    replies: Option<reply_window::Replies>,
}

async fn relay(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    prefix: Vec<u8>,
    target: &LeasedUdpSocket,
    owner: RelayContext<'_>,
) -> io::Result<AuthenticatedRelayTermination> {
    let (read, mut write) = tokio::io::split(stream);
    let exchange = async {
        let uplink_closed = CancellationToken::new();
        let deadline = {
            let uplink = send_datagrams(io::Cursor::new(prefix).chain(read), target, &owner);
            let idle = async {
                #[cfg(feature = "transport-xhttp")]
                if let Some(replies) = &owner.replies {
                    return replies.idle().await;
                }
                std::future::pending::<()>().await;
            };
            let downlink = async {
                let receive = recv_datagrams(
                    &mut write, target, &uplink_closed,
                    #[cfg(feature = "transport-xhttp")]
                    owner.replies.as_ref(),
                );
                tokio::select! {
                    biased;
                    () = peer_close_signal(owner.peer_close) => Ok(true),
                    result = receive => {
                        match result {
                            Err(error) if peer_write_closed(&error) => Ok(true),
                            result => result.map(|()| false),
                        }
                    }
                }
            };
            tokio::pin!(uplink, downlink);
            tokio::select! {
                biased;
                result = &mut uplink => {
                    result?;
                    // Only split lifetimes retain the independent reply path.
                    #[cfg(feature = "transport-xhttp")]
                    if let Some(replies) = &owner.replies {
                        tokio::select! {
                            biased;
                            () = replies.after_upload() => {}
                            result = &mut downlink => return result.map(|_| ()),
                        }
                    }
                }
                result = &mut downlink => {
                    // mKCP can close write admission while received bytes
                    // are still draining to the application target.
                    result?;
                    return uplink.await;
                }
                () = idle => {}
            }
            let deadline = tokio::time::Instant::now()
                .checked_add(owner.close_budget)
                .ok_or_else(|| io::Error::other("UDP close deadline overflow"))?;
            // Finish an outgoing frame already in progress before half-close.
            uplink_closed.cancel();
            if tokio::time::timeout_at(deadline, downlink)
                .await
                .map_err(close_timeout)??
            {
                return Ok(());
            }
            deadline
        };
        let tls_timeout = owner.tls_boundary.map(|_| owner.close_budget);
        let result = tokio::time::timeout_at(
            deadline,
            close_client_write(&mut write, tls_timeout, owner.observer),
        )
        .await
        .map_err(close_timeout)?;
        match result {
            Err(error) if peer_write_closed(&error) => Ok(()),
            result => result,
        }
    };
    tokio::select! {
        biased;
        () = owner.cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
        () = target.lease().cancelled_by(NetworkOwnerKind::DirectUdp) => Ok(AuthenticatedRelayTermination::Cancelled),
        result = exchange => match result {
            Ok(()) => Ok(AuthenticatedRelayTermination::EndOfStream),
            Err(error)
                if matches!(error.get_ref().and_then(|cause| cause.downcast_ref::<NetworkAdmissionError>()),
                    Some(NetworkAdmissionError::Stopped | NetworkAdmissionError::StaleCandidate
                        | NetworkAdmissionError::StaleResolverScope)) =>
            {
                // The admission lock can close before the cancellation waiter is woken.
                target.lease().observe_cancellation(NetworkOwnerKind::DirectUdp);
                Ok(AuthenticatedRelayTermination::Cancelled)
            }
            Err(error) => Err(error),
        },
    }
}

async fn peer_close_signal(peer_close: Option<&CancellationToken>) {
    if let Some(peer_close) = peer_close {
        peer_close.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn peer_write_closed(error: &io::Error) -> bool {
    #[cfg(feature = "transport-mkcp")]
    {
        crate::mkcp::is_peer_write_closed(error)
    }
    #[cfg(not(feature = "transport-mkcp"))]
    {
        let _ = error;
        false
    }
}

fn close_timeout(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        RawAsyncServerDeadline("UDP directional close"),
    )
}

async fn send_datagrams(
    mut read: impl AsyncRead + Unpin,
    target: &LeasedUdpSocket,
    owner: &RelayContext<'_>,
) -> io::Result<()> {
    let mut payload = vec![0; usize::from(u16::MAX)];
    let mut length = [0; 2];
    loop {
        if read_carrier(&mut read, &mut length[..1], owner.tls_boundary).await? == 0 {
            if owner.tls_boundary.is_some() {
                owner.observer.close_notify_received();
            }
            return Ok(());
        }
        read_frame_tail(&mut read, &mut length[1..], owner.tls_boundary).await?;
        let len = usize::from(u16::from_be_bytes(length));
        let dst = payload.get_mut(..len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "UDP payload exceeds buffer")
        })?;
        read_frame_tail(&mut read, dst, owner.tls_boundary).await?;
        if target.send(dst).await? != len {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "partial UDP send"));
        }
        #[cfg(feature = "transport-xhttp")]
        if let Some(replies) = &owner.replies {
            replies.progress();
        }
    }
}

async fn read_frame_tail(
    read: &mut (impl AsyncRead + Unpin),
    mut remaining: &mut [u8],
    tls: Option<&TlsBoundaryObserver>,
) -> io::Result<()> {
    while !remaining.is_empty() {
        let count = read_carrier(read, remaining, tls).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated VLESS UDP frame",
            ));
        }
        remaining = remaining.get_mut(count..).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "read count exceeded remaining UDP frame",
            )
        })?;
    }
    Ok(())
}

async fn read_carrier(
    read: &mut (impl AsyncRead + Unpin),
    buffer: &mut [u8],
    tls: Option<&TlsBoundaryObserver>,
) -> io::Result<usize> {
    read.read(buffer).await.map_err(|error| {
        if let Some(boundary) = tls
            && error.kind() == io::ErrorKind::UnexpectedEof
        {
            let reason = if boundary.is_at_record_boundary() {
                RawAsyncServerEof::MissingCloseNotify
            } else {
                RawAsyncServerEof::TruncatedRecord
            };
            return io::Error::new(io::ErrorKind::UnexpectedEof, reason);
        }
        error
    })
}

async fn recv_datagrams(
    write: &mut (impl AsyncWrite + Unpin),
    target: &LeasedUdpSocket,
    uplink_closed: &CancellationToken,
    #[cfg(feature = "transport-xhttp")] replies: Option<&reply_window::Replies>,
) -> io::Result<()> {
    let mut payload = vec![0; usize::from(u16::MAX)];
    let mut framed = Vec::new();
    loop {
        let len = tokio::select! {
            biased;
            () = uplink_closed.cancelled() => return Ok(()),
            result = target.recv(&mut payload) => result?,
        };
        framed.clear();
        let pkt = payload.get(..len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "UDP recv count exceeded buffer")
        })?;
        weneed_vless_wire::encode_datagram(&mut framed, pkt)
            .map_err(io::Error::other)?;
        write.write_all(&framed).await?;
        write.flush().await?;
        #[cfg(feature = "transport-xhttp")]
        if let Some(replies) = replies {
            replies.progress();
        }
    }
}
