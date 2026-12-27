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
    #[cfg(feature = "transport-legacy-http")]
    upload_done: Option<std::sync::Arc<tokio::sync::Notify>>,
}

impl framed_udp::Channel for Channel {
    async fn shutdown(&mut self) -> io::Result<()> {
        tokio::io::AsyncWriteExt::shutdown(&mut self.writer).await
    }

    async fn receive(&mut self, ended: bool) -> io::Result<Option<Cow<'_, [u8]>>> {
        let packet = self.reader.read_datagram_or_close(ended).await?;
        #[cfg(feature = "transport-legacy-http")]
        if packet.is_none() && let Some(done) = &self.upload_done {
            done.notify_one();
        }
        Ok(packet.map(Cow::Owned))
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
    #[cfg(feature = "transport-legacy-http")]
    let tail = ctx.legacy_h2_closed.map(LegacyTail::new);
    #[cfg(feature = "transport-legacy-http")]
    let cancellation = tail.as_ref().map_or(ctx.cancellation, |state| &state.stop);
    #[cfg(not(feature = "transport-legacy-http"))]
    let cancellation = ctx.cancellation;
    let context = Context {
        services: ctx.services,
        dispatcher: ctx.dispatcher,
        streams: ctx.streams,
        observer: ctx.observer,
        admitted_at: ctx.admitted_at,
        deadline: ctx.deadline,
        cancellation,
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
            #[cfg(feature = "transport-legacy-http")]
            upload_done: tail.as_ref().map(|state| state.upload_done.clone()),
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
    let relay = framed_udp::serve(context, ingress, destination, end, handshake, report);
    #[cfg(feature = "transport-legacy-http")]
    if let Some(tail) = &tail {
        tokio::pin!(relay);
        return tail.run(ctx.cancellation, relay).await;
    }
    relay.await
}

/// A `VMess` terminal still permits late datagrams. Only give up that wait
/// after the H2 owner has also observed the end of the physical connection.
#[cfg(feature = "transport-legacy-http")]
struct LegacyTail<'a> {
    carrier_closed: &'a crate::CancellationToken,
    upload_done: std::sync::Arc<tokio::sync::Notify>,
    stop: crate::CancellationToken,
}

#[cfg(feature = "transport-legacy-http")]
impl<'a> LegacyTail<'a> {
    fn new(carrier_closed: &'a crate::CancellationToken) -> Self {
        Self {
            carrier_closed,
            upload_done: std::sync::Arc::default(),
            stop: crate::CancellationToken::new(),
        }
    }

    async fn run<T>(&self, shutdown: &crate::CancellationToken, relay: impl Future<Output = T>) -> T {
        let withdrawn = async {
            self.carrier_closed.cancelled().await;
            self.upload_done.notified().await;
        };
        tokio::pin!(relay);
        tokio::select! {
            biased;
            result = &mut relay => return result,
            () = shutdown.cancelled() => {}
            () = withdrawn => {}
        }
        self.stop.cancel();
        relay.await
    }
}

#[cfg(all(test, feature = "transport-legacy-http"))]
mod tests {
    use super::LegacyTail;
    use crate::CancellationToken;
    use std::future::poll_fn;
    use std::task::Poll;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn legacy_h2_udp_waits_for_both_ends_but_local_shutdown_preempts() {
        for carrier_first in [false, true] {
            for local in [false, true] {
                let parent = CancellationToken::new();
                let carrier = CancellationToken::new();
                let tail = LegacyTail::new(&carrier);
                if carrier_first {
                    carrier.cancel();
                } else {
                    tail.upload_done.notify_one();
                }
                let relay = tail.run(&parent, tail.stop.cancelled());
                tokio::pin!(relay);
                poll_fn(|cx| {
                    assert!(relay.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                }).await;
                assert!(!tail.stop.is_cancelled());
                if local {
                    parent.cancel();
                } else if carrier_first {
                    tail.upload_done.notify_one();
                } else {
                    carrier.cancel();
                }
                tokio::time::timeout(Duration::from_secs(30), relay).await.expect("release UDP owner");
                assert!(tail.stop.is_cancelled());
            }
        }
    }
}
