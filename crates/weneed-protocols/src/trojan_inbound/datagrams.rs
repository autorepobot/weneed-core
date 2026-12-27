// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native Trojan framing. An upload EOF is clean only between packets.

use std::collections::VecDeque;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_routing_core::{AccountProtocol, Destination, InboundPrincipal, OwnedInboundUser};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

use super::prepare::{PreparedTrojanInbound, trojan_dest_to_route_udp};
use super::udp_mux::route_dest_to_trojan_dest;
use crate::framed_udp::{self, Addressed, Context, Ingress};
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination};
use crate::trojan_accounts::TrojanAuthenticatedUser;
use crate::trojan_protocol::{MAX_NATIVE_UDP_PAYLOAD_LEN, Packet, UdpDecoder, encode_native_udp_packet};

pub(super) async fn serve(
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    prefix: Vec<u8>,
    user: &TrojanAuthenticatedUser,
    endpoint: &InboundEndpointContext,
    prepared: &PreparedTrojanInbound,
    ctx: Context<'_>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let ingress = Ingress {
        identity: &prepared.identity,
        endpoint,
        principal: InboundPrincipal::authenticated(OwnedInboundUser::Account {
            protocol: AccountProtocol::Trojan,
            account_id: user.account_id.clone(),
            name: user.name.clone(),
        }),
        account_id: &user.account_id,
        account_name: &user.name,
        user_policy: user.control.policy.as_deref(),
        nat: prepared.plan.udp_nat(),
    };
    let (reader, writer) = tokio::io::split(io);
    let packets = Packets::new(io::Cursor::new(prefix).chain(reader), writer);
    framed_udp::Admission::registered(&ctx, &ingress)?.addressed(packets, report).await
}

struct Packets<R, W> {
    reader: R,
    writer: W,
    decoder: UdpDecoder,
    pending: VecDeque<Packet>,
    input: Vec<u8>,
}

impl<R, W> Packets<R, W> {
    fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            decoder: UdpDecoder::new_native(),
            pending: VecDeque::new(),
            input: vec![0; 16 * 1024],
        }
    }
}

impl<R: AsyncRead + Unpin + Send, W: AsyncWrite + Unpin + Send> Addressed for Packets<R, W> {
    async fn shutdown(&mut self) -> io::Result<()> {
        self.writer.shutdown().await
    }

    fn payload_limit(&self) -> Option<usize> {
        Some(MAX_NATIVE_UDP_PAYLOAD_LEN)
    }

    async fn receive(&mut self, _ended: bool) -> io::Result<Option<(Destination, Vec<u8>)>> {
        loop {
            while let Some(packet) = self.pending.pop_front() {
                if packet.payload.is_empty() || packet.destination.port == 0 {
                    continue;
                }
                let Ok(target) = trojan_dest_to_route_udp(&packet.destination) else { continue };
                return Ok(Some((target, packet.payload)));
            }
            if self.decoder.take_deferred_error().is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let n = self.reader.read(&mut self.input).await?;
            if n == 0 {
                std::mem::take(&mut self.decoder).finish().map_err(|_| io::ErrorKind::UnexpectedEof)?;
                return Ok(None);
            }
            let bytes = self.input.get(..n).ok_or(io::ErrorKind::InvalidData)?;
            let packets = self.decoder.push(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
            self.pending.extend(packets);
        }
    }

    async fn reply(&mut self, source: &Destination, payload: &[u8]) -> io::Result<framed_udp::Delivery> {
        if payload.len() > MAX_NATIVE_UDP_PAYLOAD_LEN {
            return Ok(framed_udp::Delivery::Rejected);
        }
        let frame = encode_native_udp_packet(&route_dest_to_trojan_dest(source), payload)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        self.writer.write_all(&frame).await?;
        self.writer.flush().await?;
        Ok(framed_udp::Delivery::Sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn every_incomplete_second_packet_is_a_read_failure_after_the_valid_prefix() {
        let packet = b"\x01\x7f\0\0\x01\x01\xbb\0\x03\r\nabc";
        for split in 0..packet.len() {
            let mut wire = packet.to_vec();
            wire.extend_from_slice(&packet[..split]);
            let mut channel = Packets::new(io::Cursor::new(wire), tokio::io::sink());
            let (_, bytes) = channel.receive(false).await.expect("packet").expect("first packet");
            assert_eq!(bytes, b"abc");
            let end = channel.receive(false).await;
            if split == 0 {
                assert!(end.expect("terminal").is_none());
            } else {
                assert_eq!(end.expect_err("truncated packet").kind(), io::ErrorKind::UnexpectedEof);
            }
        }
    }
}
