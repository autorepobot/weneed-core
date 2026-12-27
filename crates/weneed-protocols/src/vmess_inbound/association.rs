// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `VMess` AEAD framing and authenticated routing metadata for UDP streams.

use std::borrow::Cow;
use std::io;
use std::net::IpAddr;
use tokio::io::{ReadHalf, WriteHalf};
use weneed_routing_core::{
    Destination, DomainName, Host, InboundPrincipal, Network, OwnedInboundUser,
};
use weneed_vmess_wire::{Address, Destination as WireDestination, is_packet_addr_destination};

use super::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, AsyncSocksSessionError,
    NonSpinningAsyncIo, SocksSessionError, TcpDispatchError, VmessDecodedStream,
    VmessDynSessionContext, VmessServerReadHalf, VmessServerWriteHalf,
};
use crate::framed_udp::{self, Context, Ingress, UploadEnd};

type Stream = NonSpinningAsyncIo<Box<dyn crate::hooks::BoxedAsyncIo>>;

struct Channel {
    reader: VmessServerReadHalf<ReadHalf<Stream>>,
    writer: VmessServerWriteHalf<WriteHalf<Stream>>,
}

impl framed_udp::Channel for Channel {
    async fn shutdown(&mut self) -> io::Result<()> {
        tokio::io::AsyncWriteExt::shutdown(&mut self.writer).await
    }

    async fn receive(&mut self, ended: bool) -> io::Result<Option<Cow<'_, [u8]>>> {
        Ok(self
            .reader
            .read_datagram_or_close(ended)
            .await?
            .map(Cow::Owned))
    }

    async fn reply(&mut self, payload: &[u8]) -> io::Result<framed_udp::Delivery> {
        self.writer.write_packet(payload).await
    }
}

fn target(dest: WireDestination) -> Result<Option<Destination>, SocksSessionError> {
    if is_packet_addr_destination(&dest) {
        return Ok(None);
    }
    let invalid = || SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination);
    if dest.port == 0 {
        return Err(invalid());
    }
    let host = match dest.address {
        Address::Ipv4(ip) => Host::Ip(IpAddr::V4(ip)),
        Address::Ipv6(ip) => Host::Ip(IpAddr::V6(ip)),
        Address::Domain(name) => Host::Domain(DomainName::new(name).map_err(|_| invalid())?),
    };
    Ok(Some(Destination::new(Network::Udp, host, dest.port)))
}

pub(super) async fn serve(
    stream: VmessDecodedStream,
    destination: WireDestination,
    ctx: &VmessDynSessionContext<'_>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let destination = target(destination)?;
    #[cfg(feature = "transport-xhttp")]
    if let Some(boundary) = &ctx.upload_boundary {
        boundary.track_datagrams();
    }
    let user = &stream.auth_user;
    let context = Context {
        services: ctx.services,
        dispatcher: ctx.dispatcher,
        streams: ctx.streams,
        observer: ctx.observer,
        admitted_at: ctx.admitted_at,
        deadline: ctx.deadline,
        cancellation: ctx.cancellation,
        account_cancel: Some(&user.account_cancel),
        policy: stream.admitted_policy.as_ref(),
    };
    let ingress = Ingress {
        identity: &ctx.prepared.identity,
        endpoint: &ctx.endpoint,
        principal: InboundPrincipal::authenticated(OwnedInboundUser::Vmess {
            uuid: user.uuid,
            name: user.name.clone(),
        }),
        account_id: &user.account_id,
        account_name: &user.name,
        user_policy: user.control.policy.as_deref(),
        nat: ctx.prepared.plan.udp_nat(),
    };
    let end = if ctx.response_end.whole_close() {
        UploadEnd::MonitorClose
    } else {
        UploadEnd::Drain
    };
    let handshake = async {
        let (reader, writer) = tokio::io::split(NonSpinningAsyncIo(stream.io));
        let mut channel = Channel {
            reader: VmessServerReadHalf::new(reader, stream.decoder),
            writer: VmessServerWriteHalf::new(
                writer,
                stream.encoder,
                stream.response_header,
                ctx.response_end.clone(),
            ),
        };
        channel.writer.flush_header().await?;
        Ok(channel)
    };
    framed_udp::serve(context, ingress, destination, end, handshake, report).await
}
