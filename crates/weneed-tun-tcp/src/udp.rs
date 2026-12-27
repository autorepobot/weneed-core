// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Datagram validation and bounded channels for the shared packet owner.
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use super::{
    DropAggregate, DropDiagnosticsHandle, DropIngress, DropReason, Icmpv4Message, Icmpv4Packet,
    Icmpv6Message, Icmpv6Packet, IpAddress, IpProtocol, Ipv4Addr, Ipv4Packet, PacketDevice,
    TunTcpSnapshot, io, mpsc,
};
use smoltcp::wire::{Ipv6Address, Ipv6Packet, UdpPacket};

/// Exactly one owned UDP payload and its original or reply IPv4/IPv6 endpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpDatagram {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: Vec<u8>,
}

/// One decoded inbound TUN UDP datagram paired with its captured IPv4/IPv6 DSCP (`0..=63`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundUdpDatagram {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: Vec<u8>,
    pub dscp: Option<u8>,
}

impl InboundUdpDatagram {
    #[must_use]
    pub fn into_datagram(self) -> UdpDatagram {
        UdpDatagram {
            source: self.source,
            destination: self.destination,
            payload: self.payload,
        }
    }
}

/// Both directional channels have this independently enforced packet bound.
/// Each IPv4 payload is limited to `mtu - 28`; each IPv6 payload is limited to `mtu - 48`.
#[derive(Clone, Copy, Debug)]
pub struct TunUdpPacketConfig {
    pub queue_capacity: usize,
}
impl Default for TunUdpPacketConfig {
    fn default() -> Self {
        Self { queue_capacity: 64 }
    }
}
impl TunUdpPacketConfig {
    pub(super) fn validate(self) -> io::Result<()> {
        if !(1..=4096).contains(&self.queue_capacity) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

pub struct TunUdpPort {
    /// The runtime owns this receiver and must drop it during Core stop.
    pub incoming: mpsc::Receiver<InboundUdpDatagram>,
    pub outgoing: TunUdpSender,
}

pub(crate) struct UdpPortUnreachable {
    pub(crate) original_len: usize,
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
    pub(crate) payload: Vec<u8>,
}

pub(crate) enum TunUdpEgress {
    Datagram(UdpDatagram),
    PortUnreachable(UdpPortUnreachable),
}

/// Bounded reply admission. A successful call transfers one complete datagram.
#[derive(Clone)]
pub struct TunUdpSender {
    sender: mpsc::Sender<TunUdpEgress>,
    mtu: usize,
}
impl TunUdpSender {
    #[must_use]
    pub fn max_payload(&self) -> usize {
        self.mtu.saturating_sub(28)
    }

    #[must_use]
    pub fn max_payload_for(&self, is_ipv6: bool) -> usize {
        if is_ipv6 {
            if self.mtu < 1280 {
                0
            } else {
                self.mtu.saturating_sub(48)
            }
        } else {
            self.mtu.saturating_sub(28)
        }
    }

    /// # Errors
    /// Returns `InvalidInput` for endpoints/length, `WouldBlock` for a full
    /// queue, and `BrokenPipe` after the packet owner stops.
    pub fn try_send(&self, datagram: UdpDatagram) -> io::Result<()> {
        validate_outgoing(&datagram, self.mtu)?;
        self.sender
            .try_send(TunUdpEgress::Datagram(datagram))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
            })
    }

    /// Enqueues an RFC 792 `ICMPv4` / RFC 4443 `ICMPv6` Port Unreachable packet in response
    /// to an actively rejected (`reject(method: "default")`) UDP datagram.
    ///
    /// # Errors
    /// Returns `InvalidInput` for mismatched/invalid endpoints or insufficient MTU,
    /// `WouldBlock` for a full queue, and `BrokenPipe` after the packet owner stops.
    pub fn try_send_port_unreachable(
        &self,
        original_source: SocketAddr,
        original_destination: SocketAddr,
        original_payload: &[u8],
    ) -> io::Result<()> {
        validate_port_unreachable(original_source, original_destination, self.mtu)?;
        // Retain only the ICMP quote budget and carry the wire length separately.
        let max_orig_payload = if original_source.is_ipv6() { 65_487 } else { 65_507 };
        let original_len = original_payload.len().min(max_orig_payload);
        let cap = max_quoted_udp_payload_len(original_source.is_ipv6(), self.mtu);
        let quoted_payload = original_payload
            .get(..original_len.min(cap))
            .unwrap_or_default()
            .to_vec();
        self.sender
            .try_send(TunUdpEgress::PortUnreachable(UdpPortUnreachable {
                source: original_source,
                destination: original_destination,
                original_len,
                payload: quoted_payload,
            }))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
            })
    }
}

pub(crate) struct Channels {
    pub(crate) ingress: mpsc::Sender<InboundUdpDatagram>,
    pub(crate) egress: mpsc::Receiver<TunUdpEgress>,
}
pub(crate) fn channels(mtu: usize, config: TunUdpPacketConfig) -> (Channels, TunUdpPort) {
    let (ingress, incoming) = mpsc::channel(config.queue_capacity);
    let (sender, egress) = mpsc::channel(config.queue_capacity);
    (
        Channels { ingress, egress },
        TunUdpPort {
            incoming,
            outgoing: TunUdpSender { sender, mtu },
        },
    )
}

pub(crate) fn is_udp_packet(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9) == Some(&17),
        Some(6) => {
            packet.get(6) == Some(&17)
                || (packet.get(6) == Some(&44) && packet.get(40) == Some(&17))
        }
        _ => false,
    }
}

impl Channels {
    /// Returns true if this packet belongs to the UDP path, including malformed
    /// UDP and fragments. Other protocols remain with the existing TCP path.
    pub(super) fn ingress(
        &self,
        packet: &[u8],
        mtu: usize,
        drops: &DropDiagnosticsHandle,
        counters: &mut TunTcpSnapshot,
    ) -> bool {
        if !is_udp_packet(packet) {
            return false;
        }
        counters.packets_received += 1;
        match decode_inbound(packet, mtu) {
            Ok(datagram) => {
                counters.udp_received += 1;
                if self.ingress.try_send(datagram).is_err() {
                    counters.udp_ingress_dropped += 1;
                    drops.record(
                        DropIngress::UdpIngressQueue,
                        DropReason::UdpIngressCapacity,
                        Some(packet),
                        DropAggregate::None,
                        counters,
                    );
                }
            }
            Err(DecodeError::Fragment) => {
                counters.udp_fragments += 1;
                drops.record(
                    DropIngress::TunIngress,
                    DropReason::FragmentUnsupported,
                    Some(packet),
                    DropAggregate::Unsupported,
                    counters,
                );
            }
            Err(DecodeError::Invalid(reason)) => {
                counters.udp_invalid += 1;
                drops.record(
                    DropIngress::TunIngress,
                    reason,
                    Some(packet),
                    DropAggregate::Invalid,
                    counters,
                );
            }
        }
        true
    }

    pub(super) fn egress(
        &mut self,
        device: &mut PacketDevice,
        drops: &DropDiagnosticsHandle,
        counters: &mut TunTcpSnapshot,
    ) {
        for _ in 0..32 {
            if device.output.len() >= device.capacity {
                break;
            }
            let Ok(item) = self.egress.try_recv() else {
                break;
            };
            let encoded = match item {
                TunUdpEgress::Datagram(datagram) => encode(&datagram, device.mtu),
                TunUdpEgress::PortUnreachable(unreach) => encode_port_unreachable(
                    unreach.source,
                    unreach.destination,
                    &unreach.payload,
                    unreach.original_len,
                    device.mtu,
                ),
            };
            if let Ok(packet) = encoded {
                device.output.push_back(packet);
            } else {
                counters.udp_output_dropped += 1;
                drops.record(
                    DropIngress::UdpReplyEncode,
                    DropReason::UdpOutputInvalid,
                    None,
                    DropAggregate::None,
                    counters,
                );
            }
        }
        counters.queued_packets = device.output.len();
        counters.packet_queue_peak = counters.packet_queue_peak.max(device.output.len());
    }
    pub(super) fn snapshot(&self, counters: &mut TunTcpSnapshot) {
        counters.udp_queued_ingress = self.ingress.max_capacity() - self.ingress.capacity();
        counters.udp_queued_output = self.egress.len();
    }
    pub(super) fn stop(&mut self, counters: &mut TunTcpSnapshot) {
        self.egress.close();
        while self.egress.try_recv().is_ok() {
            counters.udp_discarded_on_stop += 1;
        }
        self.snapshot(counters);
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum DecodeError {
    Invalid(DropReason),
    Fragment,
}

fn address_valid_v4(address: Ipv4Addr) -> bool {
    !address.is_unspecified() && !address.is_multicast() && !address.is_broadcast()
}
fn address_valid_v6(address: Ipv6Addr) -> bool {
    !address.is_unspecified() && !address.is_multicast()
}
fn decode_inbound(packet: &[u8], mtu: usize) -> Result<InboundUdpDatagram, DecodeError> {
    let datagram = decode(packet, mtu)?;
    Ok(InboundUdpDatagram {
        source: datagram.source,
        destination: datagram.destination,
        payload: datagram.payload,
        dscp: super::extract_ip_dscp(packet),
    })
}

pub(crate) fn decode(packet: &[u8], mtu: usize) -> Result<UdpDatagram, DecodeError> {
    let invalid = |reason| DecodeError::Invalid(reason);
    if packet.len() > mtu {
        return Err(invalid(DropReason::MtuExceeded));
    }
    let Some(&first) = packet.first() else {
        return Err(invalid(DropReason::PacketTooShort));
    };
    match first >> 4 {
        4 => decode_v4(packet),
        6 => decode_v6(packet, mtu),
        _ => Err(invalid(DropReason::IpVersionUnsupported)),
    }
}

fn decode_v4(packet: &[u8]) -> Result<UdpDatagram, DecodeError> {
    let invalid = |reason| DecodeError::Invalid(reason);
    if let Some(&[_, _, len_hi, len_lo]) = packet.first_chunk::<4>()
        && usize::from(u16::from_be_bytes([len_hi, len_lo])) != packet.len()
    {
        return Err(invalid(DropReason::Ipv4LengthInvalid));
    }
    let ip = Ipv4Packet::new_checked(packet).map_err(|_| {
        invalid(if packet.len() < 20 {
            DropReason::PacketTooShort
        } else {
            DropReason::Ipv4HeaderInvalid
        })
    })?;
    if usize::from(ip.total_len()) != packet.len() {
        return Err(invalid(DropReason::Ipv4LengthInvalid));
    }
    if !ip.verify_checksum() {
        return Err(invalid(DropReason::Ipv4ChecksumInvalid));
    }
    if ip.next_header() != IpProtocol::Udp {
        return Err(invalid(DropReason::ProtocolUnsupported));
    }
    if packet.get(6).is_some_and(|flags| flags & 0x80 != 0) {
        return Err(invalid(DropReason::Ipv4FlagsInvalid));
    }
    if !address_valid_v4(ip.src_addr()) || !address_valid_v4(ip.dst_addr()) {
        return Err(invalid(DropReason::AddressInvalid));
    }
    if ip.more_frags() || ip.frag_offset() != 0 {
        return Err(DecodeError::Fragment);
    }
    let udp = UdpPacket::new_checked(ip.payload()).map_err(|_| {
        invalid(if ip.payload().len() < 8 {
            DropReason::PacketTooShort
        } else {
            DropReason::UdpHeaderInvalid
        })
    })?;
    if usize::from(udp.len()) != ip.payload().len() {
        return Err(invalid(DropReason::UdpLengthInvalid));
    }
    if udp.src_port() == 0 || udp.dst_port() == 0 {
        return Err(invalid(DropReason::PortInvalid));
    }
    if !udp.verify_checksum(
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr()),
    ) {
        return Err(invalid(DropReason::UdpChecksumInvalid));
    }
    Ok(UdpDatagram {
        source: SocketAddr::new(IpAddr::V4(ip.src_addr()), udp.src_port()),
        destination: SocketAddr::new(IpAddr::V4(ip.dst_addr()), udp.dst_port()),
        payload: udp.payload().to_vec(),
    })
}

fn decode_v6(packet: &[u8], mtu: usize) -> Result<UdpDatagram, DecodeError> {
    let invalid = |reason| DecodeError::Invalid(reason);
    if mtu < 1280 {
        return Err(invalid(DropReason::MtuExceeded));
    }
    let Some(&[_, _, _, _, len_hi, len_lo, ..]) = packet.first_chunk::<40>() else {
        return Err(invalid(DropReason::PacketTooShort));
    };
    let declared_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if declared_len + 40 != packet.len() {
        return Err(invalid(DropReason::Ipv6LengthInvalid));
    }
    let ip = Ipv6Packet::new_checked(packet).map_err(|_| invalid(DropReason::Ipv6HeaderInvalid))?;
    if usize::from(ip.payload_len()) + 40 != packet.len() {
        return Err(invalid(DropReason::Ipv6LengthInvalid));
    }
    if u8::from(ip.next_header()) == 44 {
        return Err(DecodeError::Fragment);
    }
    if ip.next_header() != IpProtocol::Udp {
        return Err(invalid(DropReason::ProtocolUnsupported));
    }
    let src_v6: Ipv6Addr = ip.src_addr();
    let dst_v6: Ipv6Addr = ip.dst_addr();
    if !address_valid_v6(src_v6) || !address_valid_v6(dst_v6) {
        return Err(invalid(DropReason::AddressInvalid));
    }
    let udp = UdpPacket::new_checked(ip.payload()).map_err(|_| {
        invalid(if ip.payload().len() < 8 {
            DropReason::PacketTooShort
        } else {
            DropReason::UdpHeaderInvalid
        })
    })?;
    if usize::from(udp.len()) != ip.payload().len() {
        return Err(invalid(DropReason::UdpLengthInvalid));
    }
    if udp.src_port() == 0 || udp.dst_port() == 0 {
        return Err(invalid(DropReason::PortInvalid));
    }
    // IPv6 UDP forbids zero checksum (RFC 8200 §8.1).
    if udp.checksum() == 0
        || !udp.verify_checksum(
            &IpAddress::Ipv6(Ipv6Address::from_bits(u128::from(src_v6))),
            &IpAddress::Ipv6(Ipv6Address::from_bits(u128::from(dst_v6))),
        )
    {
        return Err(invalid(DropReason::UdpChecksumInvalid));
    }
    Ok(UdpDatagram {
        source: SocketAddr::new(IpAddr::V6(src_v6), udp.src_port()),
        destination: SocketAddr::new(IpAddr::V6(dst_v6), udp.dst_port()),
        payload: udp.payload().to_vec(),
    })
}

fn validate_outgoing(datagram: &UdpDatagram, mtu: usize) -> io::Result<()> {
    match (datagram.source, datagram.destination) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            if !(576..=65_535).contains(&mtu)
                || datagram.payload.len() > mtu - 28
                || datagram.payload.len() > 65_507
                || src.port() == 0
                || dst.port() == 0
                || !address_valid_v4(*src.ip())
                || !address_valid_v4(*dst.ip())
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(())
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            if !(1280..=65_535).contains(&mtu)
                || datagram.payload.len() > mtu - 48
                || datagram.payload.len() > 65_487
                || src.port() == 0
                || dst.port() == 0
                || !address_valid_v6(*src.ip())
                || !address_valid_v6(*dst.ip())
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(())
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
fn encode(datagram: &UdpDatagram, mtu: usize) -> io::Result<Vec<u8>> {
    validate_outgoing(datagram, mtu)?;
    match (datagram.source, datagram.destination) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            let mut packet = vec![0; 28 + datagram.payload.len()];
            let total_len = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
            {
                let mut ip = Ipv4Packet::new_unchecked(packet.as_mut_slice());
                ip.set_version(4);
                ip.set_header_len(20);
                ip.set_total_len(total_len);
                ip.set_dont_frag(true);
                ip.set_hop_limit(64);
                ip.set_next_header(IpProtocol::Udp);
                ip.set_src_addr(*src.ip());
                ip.set_dst_addr(*dst.ip());
                ip.fill_checksum();
                let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
                udp.set_src_port(src.port());
                udp.set_dst_port(dst.port());
                udp.set_len(total_len - 20);
                udp.payload_mut().copy_from_slice(&datagram.payload);
                udp.fill_checksum(&IpAddress::Ipv4(*src.ip()), &IpAddress::Ipv4(*dst.ip()));
            }
            Ok(packet)
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            let mut packet = vec![0; 48 + datagram.payload.len()];
            let udp_len = u16::try_from(8 + datagram.payload.len())
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            {
                let mut ip = Ipv6Packet::new_unchecked(packet.as_mut_slice());
                ip.set_version(6);
                ip.set_payload_len(udp_len);
                ip.set_next_header(IpProtocol::Udp);
                ip.set_hop_limit(64);
                let src_addr = Ipv6Address::from_bits(u128::from(*src.ip()));
                let dst_addr = Ipv6Address::from_bits(u128::from(*dst.ip()));
                ip.set_src_addr(src_addr);
                ip.set_dst_addr(dst_addr);
                let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
                udp.set_src_port(src.port());
                udp.set_dst_port(dst.port());
                udp.set_len(udp_len);
                udp.payload_mut().copy_from_slice(&datagram.payload);
                udp.fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
            }
            Ok(packet)
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

fn validate_port_unreachable(
    original_source: SocketAddr,
    original_destination: SocketAddr,
    mtu: usize,
) -> io::Result<()> {
    match (original_source, original_destination) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            if !(576..=65_535).contains(&mtu)
                || src.port() == 0
                || dst.port() == 0
                || !address_valid_v4(*src.ip())
                || !address_valid_v4(*dst.ip())
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(())
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            if !(1280..=65_535).contains(&mtu)
                || src.port() == 0
                || dst.port() == 0
                || !address_valid_v6(*src.ip())
                || !address_valid_v6(*dst.ip())
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(())
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

const fn max_quoted_udp_payload_len(is_ipv6: bool, mtu: usize) -> usize {
    if is_ipv6 {
        // RFC 4443 §2.4: total ICMPv6 error packet MUST NOT exceed 1280 bytes (or MTU).
        // Outer IPv6 (40) + ICMPv6 hdr (8) + quoted IPv6 (40) + quoted UDP (8) = 96.
        let cap = if mtu < 1280 { mtu } else { 1280 };
        cap.saturating_sub(96)
    } else {
        // RFC 1812 §4.3.2.3: total ICMPv4 error packet SHOULD NOT exceed 576 bytes.
        // Outer IPv4 (20) + ICMPv4 hdr (8) + quoted IPv4 (20) + quoted UDP (8) = 56.
        let cap = if mtu < 576 { mtu } else { 576 };
        cap.saturating_sub(56)
    }
}

/// Builds `(icmp_type, icmp_code, quoted_ip_and_udp_bytes)` for an RFC 792 `ICMPv4` or
/// RFC 4443 `ICMPv6` Port Unreachable message, ready to pass to `ShardedNetstack::send_icmp_from`.
pub(crate) fn encode_port_unreachable_icmp_payload(
    original_source: SocketAddr,
    original_destination: SocketAddr,
    original_payload: &[u8],
    original_len: usize,
    mtu: usize,
) -> io::Result<(u8, u8, Vec<u8>)> {
    validate_port_unreachable(original_source, original_destination, mtu)?;
    let max_payload = max_quoted_udp_payload_len(original_source.is_ipv6(), mtu);
    let quoted_payload = original_payload
        .get(..original_payload.len().min(max_payload))
        .unwrap_or_default();
    match (original_source, original_destination) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            let quoted_len = 28 + quoted_payload.len();
            let orig_total_len = u16::try_from(28 + original_len.min(65_507))
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            let mut quoted = vec![0u8; quoted_len];
            {
                let mut qip = Ipv4Packet::new_unchecked(quoted.as_mut_slice());
                qip.set_version(4);
                qip.set_header_len(20);
                qip.set_total_len(orig_total_len);
                qip.set_dont_frag(true);
                qip.set_hop_limit(64);
                qip.set_next_header(IpProtocol::Udp);
                qip.set_src_addr(*src.ip());
                qip.set_dst_addr(*dst.ip());
                qip.fill_checksum();
                let udp_buf = quoted.get_mut(20..).ok_or(io::ErrorKind::InvalidInput)?;
                let mut qudp = UdpPacket::new_unchecked(udp_buf);
                qudp.set_src_port(src.port());
                qudp.set_dst_port(dst.port());
                qudp.set_len(orig_total_len - 20);
                if let Some(dst_payload) = quoted.get_mut(28..) {
                    dst_payload.copy_from_slice(quoted_payload);
                }
            }
            Ok((3, 3, quoted))
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            let src_wire = Ipv6Address::from_bits(u128::from(*src.ip()));
            let dst_wire = Ipv6Address::from_bits(u128::from(*dst.ip()));
            let quoted_len = 48 + quoted_payload.len();
            let orig_udp_len = u16::try_from(8 + original_len.min(65_487))
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            let mut quoted = vec![0u8; quoted_len];
            {
                let mut qip = Ipv6Packet::new_unchecked(quoted.as_mut_slice());
                qip.set_version(6);
                qip.set_payload_len(orig_udp_len);
                qip.set_next_header(IpProtocol::Udp);
                qip.set_hop_limit(64);
                qip.set_src_addr(src_wire);
                qip.set_dst_addr(dst_wire);
                let udp_buf = quoted.get_mut(40..).ok_or(io::ErrorKind::InvalidInput)?;
                let mut qudp = UdpPacket::new_unchecked(udp_buf);
                qudp.set_src_port(src.port());
                qudp.set_dst_port(dst.port());
                qudp.set_len(orig_udp_len);
                if let Some(dst_payload) = quoted.get_mut(48..) {
                    dst_payload.copy_from_slice(quoted_payload);
                }
            }
            Ok((1, 4, quoted))
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

fn encode_port_unreachable(
    original_source: SocketAddr,
    original_destination: SocketAddr,
    original_payload: &[u8],
    original_len: usize,
    mtu: usize,
) -> io::Result<Vec<u8>> {
    let (_, _, quoted) = encode_port_unreachable_icmp_payload(
        original_source,
        original_destination,
        original_payload,
        original_len,
        mtu,
    )?;
    let quoted_len = quoted.len();
    match (original_source, original_destination) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            let total_len =
                u16::try_from(20 + 8 + quoted_len).map_err(|_| io::ErrorKind::InvalidInput)?;
            let mut packet = vec![0u8; usize::from(total_len)];
            {
                let mut ip = Ipv4Packet::new_unchecked(packet.as_mut_slice());
                ip.set_version(4);
                ip.set_header_len(20);
                ip.set_total_len(total_len);
                ip.set_dont_frag(false);
                ip.set_more_frags(false);
                ip.set_frag_offset(0);
                ip.set_hop_limit(64);
                ip.set_next_header(IpProtocol::Icmp);
                ip.set_src_addr(*dst.ip());
                ip.set_dst_addr(*src.ip());
                ip.fill_checksum();
                let mut icmp = Icmpv4Packet::new_unchecked(ip.payload_mut());
                icmp.set_msg_type(Icmpv4Message::DstUnreachable);
                icmp.set_msg_code(3); // Port Unreachable (RFC 792)
                icmp.data_mut().copy_from_slice(&quoted);
                icmp.fill_checksum();
            }
            Ok(packet)
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            let src_wire = Ipv6Address::from_bits(u128::from(*src.ip()));
            let dst_wire = Ipv6Address::from_bits(u128::from(*dst.ip()));
            let icmp_len =
                u16::try_from(8 + quoted_len).map_err(|_| io::ErrorKind::InvalidInput)?;
            let mut packet = vec![0u8; 40 + usize::from(icmp_len)];
            {
                let mut ip = Ipv6Packet::new_unchecked(packet.as_mut_slice());
                ip.set_version(6);
                ip.set_traffic_class(0);
                ip.set_flow_label(0);
                ip.set_payload_len(icmp_len);
                ip.set_next_header(IpProtocol::Icmpv6);
                ip.set_hop_limit(64);
                ip.set_src_addr(dst_wire);
                ip.set_dst_addr(src_wire);
                let mut icmp = Icmpv6Packet::new_unchecked(ip.payload_mut());
                icmp.set_msg_type(Icmpv6Message::DstUnreachable);
                icmp.set_msg_code(4); // Port Unreachable (RFC 4443)
                icmp.payload_mut().copy_from_slice(&quoted);
                icmp.fill_checksum(&dst_wire, &src_wire);
            }
            Ok(packet)
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

/// Encode an unfragmented IPv4/UDP or IPv6/UDP packet with required checksums populated.
/// # Errors
/// Returns `InvalidInput` for an unsupported/mismatched endpoint or payload exceeding MTU.
#[cfg(any(test, feature = "test-support"))]
pub fn encode_udp_packet(datagram: &UdpDatagram, mtu: usize) -> io::Result<Vec<u8>> {
    encode(datagram, mtu)
}

/// Encode an RFC 792 `ICMPv4` / RFC 4443 `ICMPv6` Port Unreachable response for a rejected UDP packet.
/// # Errors
/// Returns `InvalidInput` for unsupported/mismatched endpoints or insufficient MTU.
#[cfg(any(test, feature = "test-support"))]
pub fn encode_udp_port_unreachable_packet(
    original_source: SocketAddr,
    original_destination: SocketAddr,
    original_payload: &[u8],
    mtu: usize,
) -> io::Result<Vec<u8>> {
    encode_port_unreachable(original_source, original_destination, original_payload, original_payload.len(), mtu)
}

/// Validate and copy one complete IPv4/UDP or IPv6/UDP packet, preserving an empty payload.
/// # Errors
/// Returns `InvalidData` for malformed, fragmented or out-of-range packets.
#[cfg(any(test, feature = "test-support"))]
pub fn decode_udp_packet(packet: &[u8], mtu: usize) -> io::Result<UdpDatagram> {
    decode(packet, mtu).map_err(|_| io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "unit_tests/port_unreachable_quote_tests.rs"]
mod port_unreachable_quote_tests;
