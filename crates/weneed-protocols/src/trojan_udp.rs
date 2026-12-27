// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TLS-independent Trojan UDP association halves.
//!
//! The reader always retains the decoded packet address. The fixed-target TUN
//! adapter is a later projection and must explicitly prove reply ownership.
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::trojan_protocol::{
    Address, Destination, FirstWrite, MAX_UDP_PAYLOAD_LEN, Packet, PasswordHash, ProtocolError,
    UdpDecoder, encode_native_udp_packet, encode_udp_packet,
};

const READ_BUFFER_LEN: usize = 16 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrojanUdpError {
    Protocol(ProtocolError),
    Io(io::ErrorKind),
    Eof,
    PartialFrameAbandoned,
    UnexpectedReplyAddress,
}

impl fmt::Display for TrojanUdpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Trojan UDP association: {self:?}")
    }
}
impl std::error::Error for TrojanUdpError {}
impl From<ProtocolError> for TrojanUdpError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}
impl From<io::Error> for TrojanUdpError {
    fn from(value: io::Error) -> Self {
        Self::Io(value.kind())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WriterState {
    Initial,
    HeaderSent,
    Broken,
    ShuttingDown,
    Closed,
    ShutdownFailed(io::ErrorKind),
}

pub struct TrojanUdpWriter<W> {
    io: W,
    authentication: PasswordHash,
    association: Destination,
    state: WriterState,
    allow_extended_payload: bool,
    warned_oversize: bool,
    on_oversize_warning: Option<std::sync::Arc<dyn Fn(usize) + Send + Sync>>,
}

impl<W: AsyncWrite + Unpin> TrojanUdpWriter<W> {
    pub const fn new(io: W, authentication: PasswordHash, association: Destination) -> Self {
        Self {
            io,
            authentication,
            association,
            state: WriterState::Initial,
            allow_extended_payload: false,
            warned_oversize: false,
            on_oversize_warning: None,
        }
    }

    pub const fn new_native(
        io: W,
        authentication: PasswordHash,
        association: Destination,
        header_sent: bool,
    ) -> Self {
        Self {
            io,
            authentication,
            association,
            state: if header_sent {
                WriterState::HeaderSent
            } else {
                WriterState::Initial
            },
            allow_extended_payload: true,
            warned_oversize: false,
            on_oversize_warning: None,
        }
    }

    #[must_use]
    pub fn with_oversize_warning(
        mut self,
        cb: std::sync::Arc<dyn Fn(usize) + Send + Sync>,
    ) -> Self {
        self.on_oversize_warning = Some(cb);
        self
    }

    /// Writes one complete datagram. Dropping this future after a partial write
    /// leaves the association permanently broken, so no later call can replay a
    /// header or frame suffix into a corrupted byte stream.
    ///
    /// # Errors
    /// Returns [`TrojanUdpError`] if the association is broken, datagram encoding fails, or
    /// writing/flushing the underlying stream fails.
    pub async fn send(
        &mut self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<(), TrojanUdpError> {
        let header_sent = match self.state {
            WriterState::Initial => false,
            WriterState::HeaderSent => true,
            WriterState::Broken => return Err(TrojanUdpError::PartialFrameAbandoned),
            WriterState::ShuttingDown | WriterState::Closed => {
                return Err(TrojanUdpError::Io(io::ErrorKind::BrokenPipe));
            }
            WriterState::ShutdownFailed(kind) => return Err(TrojanUdpError::Io(kind)),
        };
        let framed = if self.allow_extended_payload {
            if payload.len() > MAX_UDP_PAYLOAD_LEN && !self.warned_oversize {
                self.warned_oversize = true;
                if let Some(cb) = &self.on_oversize_warning {
                    cb(payload.len());
                }
            }
            if header_sent {
                encode_native_udp_packet(target, payload)?
            } else {
                FirstWrite::native_udp_association_and_packet_with_hash(
                    &self.authentication,
                    &self.association,
                    target,
                    payload,
                )?
                .into_bytes()
            }
        } else if header_sent {
            encode_udp_packet(target, payload)?
        } else {
            FirstWrite::udp_association_and_packet_with_hash(
                &self.authentication,
                &self.association,
                target,
                payload,
            )?
            .into_bytes()
        };
        self.state = WriterState::Broken;
        let result = async {
            self.io.write_all(&framed).await?;
            self.io.flush().await
        }
        .await;
        match result {
            Ok(()) => {
                self.state = WriterState::HeaderSent;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Sends one datagram addressed to the fixed association target.
    ///
    /// # Errors
    /// Returns [`TrojanUdpError`] if the association is broken, encoding fails, or stream I/O fails.
    pub async fn send_fixed(&mut self, payload: &[u8]) -> Result<(), TrojanUdpError> {
        let target = self.association.clone();
        self.send(&target, payload).await
    }

    /// Shuts down the write half of the Trojan UDP association.
    ///
    /// # Errors
    /// Returns [`TrojanUdpError::PartialFrameAbandoned`] if already broken, or an I/O error if
    /// shutting down the underlying writer fails.
    pub async fn shutdown(&mut self) -> Result<(), TrojanUdpError> {
        match self.state {
            WriterState::Broken => return Err(TrojanUdpError::PartialFrameAbandoned),
            WriterState::Closed => return Ok(()),
            WriterState::ShutdownFailed(kind) => return Err(TrojanUdpError::Io(kind)),
            WriterState::Initial | WriterState::HeaderSent | WriterState::ShuttingDown => {}
        }
        self.state = WriterState::ShuttingDown;
        match self.io.shutdown().await {
            Ok(()) => {
                self.state = WriterState::Closed;
                Ok(())
            }
            Err(error) => {
                self.state = WriterState::ShutdownFailed(error.kind());
                Err(error.into())
            }
        }
    }
}

pub struct TrojanUdpReader<R> {
    io: R,
    decoder: UdpDecoder,
    decoded: VecDeque<Packet>,
    buffer: Vec<u8>,
    eof: bool,
}

impl<R: AsyncRead + Unpin> TrojanUdpReader<R> {
    pub fn new(io: R) -> Self {
        Self {
            io,
            decoder: UdpDecoder::new(),
            decoded: VecDeque::new(),
            buffer: vec![0; READ_BUFFER_LEN],
            eof: false,
        }
    }

    pub fn new_native(io: R) -> Self {
        Self {
            io,
            decoder: UdpDecoder::new_native(),
            decoded: VecDeque::new(),
            buffer: vec![0; READ_BUFFER_LEN],
            eof: false,
        }
    }

    /// Receives one complete packet and preserves its original address form.
    /// Read cancellation retains all codec and socket-owner state.
    ///
    /// # Errors
    /// Returns [`TrojanUdpError`] on EOF, underlying I/O failure, or wire protocol decoding error.
    pub async fn recv(&mut self) -> Result<Packet, TrojanUdpError> {
        loop {
            if let Some(packet) = self.decoded.pop_front() {
                return Ok(packet);
            }
            if let Some(error) = self.decoder.take_deferred_error() {
                return Err(error.into());
            }
            if self.eof {
                return Err(TrojanUdpError::Eof);
            }
            let count = self.io.read(&mut self.buffer).await?;
            if count == 0 {
                self.eof = true;
                let decoder = std::mem::take(&mut self.decoder);
                match decoder.finish() {
                    Ok(()) => return Err(TrojanUdpError::Eof),
                    Err(error) => return Err(error.into()),
                }
            }
            let Some(chunk) = self.buffer.get(..count) else {
                return Err(TrojanUdpError::Io(io::ErrorKind::InvalidData));
            };
            let packets = self.decoder.push(chunk)?;
            self.decoded.extend(packets);
        }
    }
}

pub fn split_udp_association<S>(
    io: S,
    authentication: PasswordHash,
    association: Destination,
) -> (
    TrojanUdpReader<tokio::io::ReadHalf<S>>,
    TrojanUdpWriter<tokio::io::WriteHalf<S>>,
)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, writer) = tokio::io::split(io);
    (
        TrojanUdpReader::new(reader),
        TrojanUdpWriter::new(writer, authentication, association),
    )
}

/// Fixed-target reply ownership for the TUN/session UDP adapter.
///
/// - When targeting a literal IP (`Address::Ipv4` / `Address::Ipv6`), replies
///   must strictly match both exact IP address and port.
/// - When targeting a domain (`Address::Domain`) over an authenticated
///   fixed-target Trojan UDP association, replies carrying a domain must match
///   case-insensitively on the same port, while replies carrying an IP (as sent
///   by legacy third-party servers that resolve the domain remotely and echo
///   the remote IP) are admitted on matching port without consulting local DNS
///   or `FakeIP` pools.
pub struct FixedTargetReplyOwner {
    target: Destination,
}

impl FixedTargetReplyOwner {
    #[must_use]
    pub const fn new(target: Destination) -> Self {
        Self { target }
    }

    /// Validates that `packet` came from an admissible reply host and port for this fixed target.
    ///
    /// # Errors
    /// Returns [`TrojanUdpError::UnexpectedReplyAddress`] if the reply address or port does not match.
    pub fn admit(&self, packet: &Packet) -> Result<(), TrojanUdpError> {
        if packet.destination.port != self.target.port {
            return Err(TrojanUdpError::UnexpectedReplyAddress);
        }
        let accepted = match (&self.target.address, &packet.destination.address) {
            (Address::Ipv4(expected), Address::Ipv4(actual)) => expected == actual,
            (Address::Ipv6(expected), Address::Ipv6(actual)) => expected == actual,
            (Address::Domain(expected), Address::Domain(actual)) => expected
                .iter()
                .copied()
                .map(|byte| byte.to_ascii_lowercase())
                .eq(actual.iter().copied().map(|byte| byte.to_ascii_lowercase())),
            (Address::Domain(_), Address::Ipv4(_) | Address::Ipv6(_)) => true,
            (Address::Ipv4(_) | Address::Ipv6(_), Address::Domain(_))
            | (Address::Ipv4(_), Address::Ipv6(_))
            | (Address::Ipv6(_), Address::Ipv4(_)) => false,
        };
        if accepted {
            Ok(())
        } else {
            Err(TrojanUdpError::UnexpectedReplyAddress)
        }
    }
}

/// Converts a routing [`weneed_routing_core::Destination`] into a Trojan wire [`Destination`].
///
/// # Errors
/// Returns [`ProtocolError`] if a domain host violates Trojan wire domain length/format limits.
pub fn wire_destination(
    target: &weneed_routing_core::Destination,
) -> Result<Destination, ProtocolError> {
    let address = match target.host() {
        weneed_routing_core::Host::Ip(IpAddr::V4(address)) => Address::Ipv4(*address),
        weneed_routing_core::Host::Ip(IpAddr::V6(address)) => Address::Ipv6(*address),
        weneed_routing_core::Host::Domain(domain) => Address::domain(domain.as_str().as_bytes())?,
    };
    Ok(Destination::new(address, target.port()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trojan_protocol::{
        Command, DecodeStatus, RequestHeader, decode_request_header, decode_udp_packet,
        password_hash_hex,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::task::{Context, Poll, Waker};

    fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()))
    }

    fn authentication() -> PasswordHash {
        PasswordHash::from_wire_bytes_ref(password_hash_hex(b"udp-test-password").as_bytes())
            .unwrap()
    }

    fn ipv4(octets: [u8; 4], port: u16) -> Destination {
        Destination::new(Address::Ipv4(Ipv4Addr::from(octets)), port)
    }

    fn domain(name: &[u8], port: u16) -> Destination {
        Destination::new(Address::domain(name).unwrap(), port)
    }

    async fn read_header(
        io: &mut tokio::io::DuplexStream,
        buffered: &mut Vec<u8>,
    ) -> RequestHeader {
        loop {
            match decode_request_header(buffered).unwrap() {
                DecodeStatus::Complete { value, consumed } => {
                    buffered.drain(..consumed);
                    return value;
                }
                DecodeStatus::NeedMore { .. } => {
                    let mut chunk = [0_u8; 4096];
                    let count = io.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0);
                    buffered.extend_from_slice(&chunk[..count]);
                }
            }
        }
    }

    #[tokio::test]
    async fn association_multi_target_and_coalesced_fragmented_replies_preserve_addresses() {
        let association = ipv4([127, 0, 0, 1], 9000);
        let first = domain(b"Multi.Target.Test", 53);
        let second = ipv4([192, 0, 2, 8], 5353);
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let (mut reader, mut writer) =
            split_udp_association(client, authentication(), association.clone());
        let expected_first = first.clone();
        let expected_second = second.clone();
        let server_task = tokio::spawn(async move {
            let mut buffered = Vec::new();
            let request = read_header(&mut server, &mut buffered).await;
            assert_eq!(request.command, Command::UdpAssociate);
            assert_eq!(request.destination, association);
            assert_eq!(request.password_hash, authentication());
            let mut decoder = UdpDecoder::new();
            let mut packets = decoder.push(&buffered).unwrap();
            while packets.len() < 2 {
                let mut chunk = [0_u8; 4096];
                let count = server.read(&mut chunk).await.unwrap();
                assert_ne!(count, 0);
                packets.extend(decoder.push(&chunk[..count]).unwrap());
            }
            assert_eq!(packets[0].destination, expected_first);
            assert_eq!(packets[0].payload, b"first");
            assert_eq!(packets[1].destination, expected_second);
            assert_eq!(packets[1].payload, b"second");

            let resolved = ipv4([127, 0, 0, 1], 53);
            let mut replies = encode_udp_packet(&resolved, b"resolved-reply").unwrap();
            replies.extend(encode_udp_packet(&packets[1].destination, b"second-reply").unwrap());
            server.write_all(&replies[..1]).await.unwrap();
            server.write_all(&replies[1..]).await.unwrap();
            server.shutdown().await.unwrap();
        });

        writer.send(&first, b"first").await.unwrap();
        writer.send(&second, b"second").await.unwrap();
        writer.shutdown().await.unwrap();
        let reply = reader.recv().await.unwrap();
        assert_eq!(reply.destination, ipv4([127, 0, 0, 1], 53));
        assert_eq!(reply.payload, b"resolved-reply");
        let reply = reader.recv().await.unwrap();
        assert_eq!(reply.destination, second);
        assert_eq!(reply.payload, b"second-reply");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_send_emits_nothing_and_does_not_poison_before_encoding() {
        let association = ipv4([127, 0, 0, 1], 9000);
        let target = domain(b"example.com", 53);
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut writer = TrojanUdpWriter::new(client, authentication(), association);
        assert!(matches!(
            writer.send(&target, &vec![0_u8; 8193]).await,
            Err(TrojanUdpError::Protocol(ProtocolError::PayloadTooLarge {
                length: 8193
            }))
        ));
        writer.send(&target, b"ok").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        server.read_to_end(&mut bytes).await.unwrap();
        let DecodeStatus::Complete {
            consumed: header_len,
            ..
        } = decode_request_header(&bytes).unwrap()
        else {
            panic!("complete association header")
        };
        let DecodeStatus::Complete { value: packet, .. } =
            decode_udp_packet(&bytes[header_len..]).unwrap()
        else {
            panic!("complete first packet")
        };
        assert_eq!(packet.destination, target);
        assert_eq!(packet.payload, b"ok");
    }

    #[tokio::test]
    async fn dropped_partial_first_frame_forbids_same_stream_retry() {
        let association = ipv4([127, 0, 0, 1], 9000);
        let target = ipv4([127, 0, 0, 1], 53);
        let (client, mut server) = tokio::io::duplex(64);
        let (reader, mut writer) = split_udp_association(client, authentication(), association);
        let payload = vec![0x51; 8192];
        assert!(
            poll_once(writer.send(&target, &payload)).is_pending(),
            "bounded duplex must apply backpressure"
        );
        assert_eq!(
            writer.send(&target, b"replay").await.unwrap_err(),
            TrojanUdpError::PartialFrameAbandoned
        );
        drop(writer);
        drop(reader);
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert!((1..8192).contains(&received.len()));
    }

    #[tokio::test]
    async fn cancelled_receive_wait_retains_decoder_for_later_fragmented_packet() {
        let (client, mut server) = tokio::io::duplex(4096);
        let (mut reader, _writer) =
            split_udp_association(client, authentication(), ipv4([127, 0, 0, 1], 9000));
        assert!(poll_once(reader.recv()).is_pending());
        let target = Destination::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 53);
        let frame = encode_udp_packet(&target, b"later").unwrap();
        server.write_all(&frame).await.unwrap();
        let packet = reader.recv().await.unwrap();
        assert_eq!(packet.destination, target);
        assert_eq!(packet.payload, b"later");
    }

    #[tokio::test]
    async fn reader_delivers_complete_prefix_then_deferred_error_without_more_io() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut reader = TrojanUdpReader::new(client);
        let target = ipv4([127, 0, 0, 1], 53);
        let mut bytes = encode_udp_packet(&target, b"prefix").unwrap();
        bytes.push(2);
        server.write_all(&bytes).await.unwrap();
        let packet = reader.recv().await.unwrap();
        assert_eq!(packet.destination, target);
        assert_eq!(packet.payload, b"prefix");
        let Poll::Ready(Err(error)) = poll_once(reader.recv()) else {
            panic!("saved error must not wait for another socket read");
        };
        assert_eq!(
            error,
            TrojanUdpError::Protocol(ProtocolError::UnsupportedAddressType { atyp: 2 })
        );
    }

    #[test]
    fn fixed_target_owner_accepts_remote_ip_for_domain_and_rejects_wrong_port_domain_or_ip_mismatch() {
        let target = domain(b"Example.COM", 53);
        let owner = FixedTargetReplyOwner::new(target);
        let local_ip = Packet {
            destination: ipv4([127, 0, 0, 1], 53),
            payload: b"answer".to_vec(),
        };
        owner.admit(&local_ip).unwrap();
        let remote_overseas_v4 = Packet {
            destination: ipv4([198, 51, 100, 9], 53),
            payload: b"overseas-v4".to_vec(),
        };
        owner.admit(&remote_overseas_v4).unwrap();
        let remote_overseas_v6 = Packet {
            destination: Destination::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 53),
            payload: b"overseas-v6".to_vec(),
        };
        owner.admit(&remote_overseas_v6).unwrap();
        let same_domain = Packet {
            destination: domain(b"example.com", 53),
            payload: Vec::new(),
        };
        owner.admit(&same_domain).unwrap();
        let other_domain = Packet {
            destination: domain(b"other.com", 53),
            payload: Vec::new(),
        };
        assert_eq!(
            owner.admit(&other_domain),
            Err(TrojanUdpError::UnexpectedReplyAddress)
        );
        let wrong_port = Packet {
            destination: ipv4([127, 0, 0, 1], 54),
            payload: Vec::new(),
        };
        assert_eq!(
            owner.admit(&wrong_port),
            Err(TrojanUdpError::UnexpectedReplyAddress)
        );
        let wrong_port_domain = Packet {
            destination: domain(b"example.com", 54),
            payload: Vec::new(),
        };
        assert_eq!(
            owner.admit(&wrong_port_domain),
            Err(TrojanUdpError::UnexpectedReplyAddress)
        );

        let ip_owner = FixedTargetReplyOwner::new(ipv4([192, 0, 2, 1], 53));
        owner.admit(&local_ip).unwrap();
        ip_owner
            .admit(&Packet {
                destination: ipv4([192, 0, 2, 1], 53),
                payload: Vec::new(),
            })
            .unwrap();
        assert_eq!(
            ip_owner.admit(&local_ip),
            Err(TrojanUdpError::UnexpectedReplyAddress)
        );
        assert_eq!(
            ip_owner.admit(&same_domain),
            Err(TrojanUdpError::UnexpectedReplyAddress)
        );
        assert_eq!(
            ip_owner.admit(&remote_overseas_v6),
            Err(TrojanUdpError::UnexpectedReplyAddress)
        );
        assert_eq!(
            ip_owner.admit(&Packet {
                destination: ipv4([192, 0, 2, 1], 54),
                payload: Vec::new(),
            }),
            Err(TrojanUdpError::UnexpectedReplyAddress)
        );
    }
}
