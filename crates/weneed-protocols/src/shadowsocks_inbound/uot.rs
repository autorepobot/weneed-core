// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The `UoT` association owns both Shadowsocks directions. Decryption is
//! resumed across reply turns, and a failed record never becomes EOF.

use std::borrow::Cow;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf, ReadHalf, WriteHalf};
use weneed_routing_core::{AccountProtocol, Destination, Host, InboundPrincipal, Network, OwnedInboundUser};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

use super::prepare::PreparedShadowsocksInbound;
use crate::anytls_uot::{
    TokioUotIo, UotLengthReader, UotMultiReader, decode_socks5_addr_async, encode_addr_parser_dest,
};
use crate::framed_udp::{self, Addressed, Channel, Context, Ingress};
use crate::hooks::BoxedAsyncIo;
use crate::shadowsocks_accounts::ShadowsocksAuthenticatedAccount;
use crate::shadowsocks_stream::{ServerStreamReader, ServerStreamWriter};
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination};

type Stream = Box<dyn BoxedAsyncIo>;
type Input = ServerStreamReader<ReadHalf<Stream>>;
type Output = ServerStreamWriter<WriteHalf<Stream>>;

pub(super) fn ingress<'a>(
    user: &'a ShadowsocksAuthenticatedAccount,
    endpoint: &'a InboundEndpointContext,
    prepared: &'a PreparedShadowsocksInbound,
) -> Ingress<'a> {
    Ingress {
        identity: &prepared.identity,
        endpoint,
        principal: InboundPrincipal::authenticated(OwnedInboundUser::Account {
            protocol: AccountProtocol::Shadowsocks,
            account_id: user.account_id.clone(),
            name: user.name.clone(),
        }),
        account_id: &user.account_id,
        account_name: &user.name,
        user_policy: user.control.policy.as_deref(),
        nat: prepared.plan.udp_nat(),
    }
}

pub(super) async fn serve(
    input: Input,
    output: Output,
    is_v2: bool,
    ingress: Ingress<'_>,
    ctx: Context<'_>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let admitted = framed_udp::Admission::registered(&ctx, &ingress)?;
    let mut input = Plaintext::new(input);
    let target = if is_v2 {
        let Some(target) = admitted.header(read_mode(&mut input)).await? else {
            return Ok(AsyncRawSocksSessionTermination::Cancelled);
        };
        target
    } else {
        None
    };
    let input = TokioUotIo(input);
    if let Some(target) = target {
        let channel = Connected { input: UotLengthReader::new(input), output };
        admitted.serve(Some(target), std::future::ready(Ok(channel)), report).await
    } else {
        let channel = Routed { input: UotMultiReader::new(input), output };
        admitted.addressed(channel, report).await
    }
}

async fn read_mode(input: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Destination>> {
    let connected = match input.read_u8().await? {
        0 => false,
        1 => true,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let target = decode_socks5_addr_async(input).await?;
    if connected && target.port() == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(connected.then(|| normalize(target)))
}

fn normalize(target: Destination) -> Destination {
    if let Host::Domain(domain) = target.host()
        && let Ok(ip) = domain.as_str().parse::<IpAddr>()
    {
        return Destination::new(Network::Udp, Host::Ip(ip.to_canonical()), target.port());
    }
    target
}

struct Connected {
    input: UotLengthReader<TokioUotIo<Plaintext>>,
    output: Output,
}

impl Channel for Connected {
    async fn shutdown(&mut self) -> io::Result<()> {
        self.output.shutdown().await
    }

    async fn receive(&mut self, _ended: bool) -> io::Result<Option<Cow<'_, [u8]>>> {
        Ok(self.input.recv_or_end().await?.map(Cow::Owned))
    }

    async fn reply(&mut self, data: &[u8]) -> io::Result<framed_udp::Delivery> {
        send(&mut self.output, None, data).await?;
        Ok(framed_udp::Delivery::Sent)
    }
}

struct Routed {
    input: UotMultiReader<TokioUotIo<Plaintext>>,
    output: Output,
}

impl Addressed for Routed {
    async fn shutdown(&mut self) -> io::Result<()> {
        self.output.shutdown().await
    }

    async fn receive(&mut self, _ended: bool) -> io::Result<Option<(Destination, Vec<u8>)>> {
        Ok(self.input.recv_or_end().await?.map(|(target, data)| (normalize(target), data)))
    }

    async fn reply(&mut self, source: &Destination, data: &[u8]) -> io::Result<framed_udp::Delivery> {
        send(&mut self.output, Some(source), data).await?;
        Ok(framed_udp::Delivery::Sent)
    }
}

async fn send(output: &mut Output, source: Option<&Destination>, data: &[u8]) -> io::Result<()> {
    let length = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut frame = Vec::with_capacity(64 + data.len());
    if let Some(source) = source {
        encode_addr_parser_dest(&mut frame, source)?;
    }
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(data);
    output.write_payload(&frame).await
}

struct Block {
    input: Input,
    data: Vec<u8>,
}

type Reading = Pin<Box<dyn Future<Output = io::Result<Block>> + Send>>;

struct Plaintext {
    available: Option<Block>,
    pending: Option<Reading>,
    offset: usize,
    error: Option<io::ErrorKind>,
}

impl Plaintext {
    fn new(input: Input) -> Self {
        let block = Block { input, data: Vec::new() };
        Self { available: Some(block), pending: None, offset: 0, error: None }
    }
}

impl AsyncRead for Plaintext {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(kind) = this.error {
            return Poll::Ready(Err(kind.into()));
        }
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(block) = this.available.as_ref()
                && let Some(rest) = block.data.get(this.offset..)
                && !rest.is_empty()
            {
                let n = rest.len().min(output.remaining());
                output.put_slice(&rest[..n]);
                this.offset += n;
                return Poll::Ready(Ok(()));
            }
            if let Some(mut block) = this.available.take() {
                this.pending = Some(Box::pin(async move {
                    block.data.resize(16 * 1024, 0);
                    let read = block.input.read_payload(&mut block.data).await?;
                    block.data.truncate(read);
                    Ok(block)
                }));
            }
            let Some(pending) = this.pending.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let result = ready!(pending.as_mut().poll(cx));
            this.pending = None;
            match result {
                Ok(block) if block.data.is_empty() => return Poll::Ready(Ok(())),
                Ok(block) => {
                    this.available = Some(block);
                    this.offset = 0;
                }
                Err(error) => {
                    this.error = Some(error.kind());
                    return Poll::Ready(Err(error));
                }
            }
        }
    }
}
