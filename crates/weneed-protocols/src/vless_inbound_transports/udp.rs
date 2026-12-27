// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Adapt plain and encrypted `VLESS` headers to the same admitted UDP association.

mod framing;

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use weneed_routing_core::{
    Destination, DomainName, Host, InboundPrincipal, Network, OwnedInboundUser,
};
use weneed_vmess_wire::PACKET_ADDR_MAGIC_DOMAIN;

use super::protocol_tcp::{VlessAuthContext, VlessSessionContext, flush_plain_response};
use crate::framed_udp::{self, Context, Ingress, UploadEnd};
use crate::native_socks_transport::NativeTcpDispatcher;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionObserver};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
use crate::socks_session::SocksSessionError;
use weneed_stream_transport::vless::VlessTransport;
use crate::vless_encryption_server_async::{
    EncryptedServerReader, EncryptedServerWriter, send_encrypted_response,
};
use crate::{AcceptedVlessInbound, DecryptedVlessRequest, TcpDispatchError};

pub(super) struct VlessUdpDispatchInput<'a> {
    pub uplink_prefix: Vec<u8>,
    pub wire_dest: weneed_vless_wire::Destination,
    pub admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
    pub endpoint_ctx: &'a InboundEndpointContext,
}

fn target(dest: weneed_vless_wire::Destination) -> Result<Option<Destination>, SocksSessionError> {
    let invalid = || SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination);
    let host = match dest.address {
        weneed_vless_wire::Address::Ipv4(ip) => Host::Ip(ip.into()),
        weneed_vless_wire::Address::Ipv6(ip) => Host::Ip(ip.into()),
        weneed_vless_wire::Address::Domain(name)
            if name.eq_ignore_ascii_case(PACKET_ADDR_MAGIC_DOMAIN) =>
        {
            return Ok(None);
        }
        weneed_vless_wire::Address::Domain(name) => {
            Host::Domain(DomainName::new(name).map_err(|_| invalid())?)
        }
    };
    if dest.port == 0 {
        return Err(invalid());
    }
    Ok(Some(Destination::new(Network::Udp, host, dest.port)))
}

pub(super) async fn dispatch_encrypted_vless_udp<R, W, D, O>(
    reader: EncryptedServerReader<R>,
    mut writer: EncryptedServerWriter<W>,
    req_dec: DecryptedVlessRequest,
    input: VlessUdpDispatchInput<'_>,
    auth: VlessAuthContext<'_>,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let handshake = async {
        send_encrypted_response(&mut writer, req_dec, Some(ctx.deadline), ctx.cancellation)
            .await
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        Ok((reader, writer))
    };
    serve(input, auth, ctx, handshake, report).await
}

pub(super) async fn dispatch_plain_vless_udp<IO, D, O>(
    accepted: AcceptedVlessInbound<IO>,
    input: VlessUdpDispatchInput<'_>,
    auth: VlessAuthContext<'_>,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let handshake = async {
        let mut header = Vec::with_capacity(2);
        let internal = || SocksSessionError::Dispatch(TcpDispatchError::Internal);
        let established = accepted
            .send_response_to(&mut header)
            .map_err(|_| internal())?;
        let VlessTransport::Plain(mut stream) = established.into_inner() else {
            return Err(internal());
        };
        flush_plain_response(&mut stream, &header).await?;
        Ok(tokio::io::split(stream))
    };
    serve(input, auth, ctx, handshake, report).await
}

async fn serve<R, W, D, O>(
    input: VlessUdpDispatchInput<'_>,
    auth: VlessAuthContext<'_>,
    ctx: VlessSessionContext<'_, D, O>,
    handshake: impl Future<Output = Result<(R, W), SocksSessionError>> + Send,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let destination = target(input.wire_dest)?;
    let context = Context {
        services: ctx.services,
        dispatcher: &ctx.dispatcher,
        streams: ctx.streams,
        observer: ctx.observer.as_dyn_observer(),
        admitted_at: ctx.admitted_at,
        deadline: ctx.deadline,
        cancellation: ctx.cancellation,
        account_cancel: None,
        policy: input.admitted_policy.as_ref(),
    };
    let ingress = Ingress {
        identity: &ctx.prepared.identity,
        endpoint: input.endpoint_ctx,
        principal: InboundPrincipal::authenticated(OwnedInboundUser::Vless {
            uuid: auth.user_id,
            name: Box::from(auth.user_name),
        })
        .with_route_id(auth.route_id),
        account_id: auth.account_id,
        account_name: auth.user_name,
        user_policy: auth.account_control.policy.as_deref(),
        nat: ctx.prepared.udp_nat,
    };
    // PacketAddr has no separate upload terminal. An EOF on a whole-session
    // carrier also means there is no longer a valid reply path.
    let upload_end = match &ctx.prepared.transport {
        #[cfg(feature = "transport-ws")]
        crate::inbound::transport::InboundTransport::Ws(_) => UploadEnd::Close,
        #[cfg(feature = "transport-mkcp")]
        crate::inbound::transport::InboundTransport::Mkcp(_) => UploadEnd::Close,
        _ if destination.is_none() && !ctx.observer.independent_datagram_reply() => UploadEnd::Close,
        _ => UploadEnd::Drain,
    };
    let establish = async {
        let (reader, writer) = handshake.await?;
        let reader = AsyncReadExt::chain(io::Cursor::new(input.uplink_prefix), reader);
        Ok(framing::Framing::new(reader, writer))
    };
    framed_udp::serve(context, ingress, destination, upload_end, establish, report).await
}
