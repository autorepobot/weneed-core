// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded raw IPv4 TCP/UDP adapter. One Tokio task owns the packet device.
//!
//! No API in this crate creates an adapter, installs a driver, or changes routes.
//! Packets are owned byte vectors; a successful send copies their bytes into the
//! backend, and `WouldBlock` retains ownership in the actor for retry.

#![deny(unsafe_code)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![forbid(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(
    not(any(test, feature = "test-support")),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use smoltcp;
use smoltcp::wire::{
    Icmpv4Message, Icmpv4Packet, Icmpv6Message, Icmpv6Packet, IpAddress, IpProtocol, Ipv4Packet,
    Ipv6Address, Ipv6Packet, TcpPacket, UdpPacket,
};
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

mod drop_diagnostics;
pub mod icmp_echo;
pub mod ios_packet_flow;
mod smoltcp_engine;
mod udp;
mod weneed_stack;
#[cfg(test)]
use smoltcp::time::Instant as StackInstant;
#[cfg(test)]
use smoltcp_engine::validate_packet;
use smoltcp_engine::{
    ActorRunArgs, Engine, FlowKey, MAX_SILENT_DROPPED_FLOWS, PacketDevice, SILENT_DROPPED_FLOW_TTL,
    is_udp_wire_packet, run, validate_packet_for,
};
pub use icmp_echo::{
    IcmpEchoDialOptions, send_icmp_echo, send_icmp_echo_with_options, send_icmp_echo_with_protect,
    set_udp_dont_fragment,
};
pub use ios_packet_flow::{
    IosPacketFlowHandoff, PacketFlowPacketIo, close_ios_packet_flow,
    get_ios_packet_flow_handoff_json, pop_ios_packet_flow_outbound, push_ios_packet_flow_inbound,
    record_ios_packet_flow_runtime_handoff, register_ios_packet_flow,
    take_or_attach_ios_packet_flow,
};
use drop_diagnostics::DropAggregate;
pub use drop_diagnostics::{
    DropDiagnosticsConfig, DropDiagnosticsExport, DropDiagnosticsHandle, DropIngress, DropReason,
    DropSample,
};
pub use udp::{InboundUdpDatagram, TunUdpPacketConfig, TunUdpPort, TunUdpSender, UdpDatagram};
#[cfg(any(test, feature = "test-support"))]
pub use udp::{decode_udp_packet, encode_udp_packet, encode_udp_port_unreachable_packet};
pub use weneed_stack::{
    build_weneed_shard_config, spawn_weneed_dual_with_multi_addrs_on,
    spawn_weneed_dual_with_protocols_on,
};

/// Extracts the 6-bit Differentiated Services Code Point (DSCP, `0..=63`) from a
/// raw IPv4 or IPv6 packet header.
///
/// - IPv4 (RFC 2474): upper 6 bits of the DS/TOS byte (`packet[1] >> 2`)
/// - IPv6 (RFC 2474 / RFC 8200): upper 6 bits of the Traffic Class field
///   (`((packet[0] & 0x0f) << 2) | (packet[1] >> 6)`)
#[must_use]
pub fn extract_ip_dscp(packet: &[u8]) -> Option<u8> {
    let &[b0, b1, ..] = packet else {
        return None;
    };
    match b0 >> 4 {
        4 if packet.len() >= 20 => Some(b1 >> 2),
        6 if packet.len() >= 40 => Some(((b0 & 0x0f) << 2) | (b1 >> 6)),
        _ => None,
    }
}

/// Selects a distinct point-to-point peer IPv4 address within `(tun_ip, prefix_len)` outside
/// `exclude` (used by Darwin/FreeBSD `IFF_POINTOPOINT` interface setup).
///
/// # Errors
/// Returns `InvalidInput` when `prefix_len` is `0` or `>= 32` or no non-excluded peer
/// IP exists inside the interface subnet.
pub fn choose_point_to_point_peer_ipv4(
    tun_ip: Ipv4Addr,
    prefix_len: u8,
    exclude: &[Ipv4Addr],
) -> io::Result<Ipv4Addr> {
    if prefix_len == 0
        || prefix_len > 31
        || tun_ip.is_unspecified()
        || tun_ip.is_multicast()
        || tun_ip.is_broadcast()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "point-to-point TUN peer selection requires a valid IPv4 subnet with prefix length 1..=31",
        ));
    }
    if prefix_len == 31 {
        let peer = Ipv4Addr::from(u32::from(tun_ip) ^ 1);
        if exclude.contains(&peer) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no unused peer IP in /31 subnet",
            ));
        }
        return Ok(peer);
    }
    let mask = !0u32 << (32 - prefix_len);
    let net = u32::from(tun_ip) & mask;
    let bcast = net | !mask;
    let first_host = net + 1;
    let last_host = bcast - 1;
    let span = (last_host - first_host + 1).min(1024);
    for offset in 0..span {
        let cand = Ipv4Addr::from(last_host - offset);
        if cand != tun_ip && !exclude.contains(&cand) {
            return Ok(cand);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "no usable peer IPv4 address available in TUN subnet",
    ))
}

/// Selects a distinct point-to-point peer IPv6 address within `(tun_ip, prefix_len)` outside
/// `exclude` (used by FreeBSD `IFF_POINTOPOINT` interface setup).
///
/// # Errors
/// Returns `InvalidInput` when `prefix_len` is `0` or `>= 128`, `tun_ip` is invalid, or no
/// non-excluded peer IP exists inside the interface prefix.
pub fn choose_point_to_point_peer_ipv6(
    tun_ip: Ipv6Addr,
    prefix_len: u8,
    exclude: &[Ipv6Addr],
) -> io::Result<Ipv6Addr> {
    if prefix_len == 0 || prefix_len > 127 || tun_ip.is_unspecified() || tun_ip.is_multicast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "point-to-point TUN peer selection requires a valid IPv6 subnet with prefix length 1..=127",
        ));
    }
    if prefix_len == 127 {
        let peer = Ipv6Addr::from(u128::from(tun_ip) ^ 1);
        if exclude.contains(&peer) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no unused peer IP in /127 prefix",
            ));
        }
        return Ok(peer);
    }
    let mask = !0u128 << (128 - prefix_len);
    let net = u128::from(tun_ip) & mask;
    let host_limit = (!mask).min(1024);
    for offset in 1..=host_limit {
        let cand = Ipv6Addr::from(net | offset);
        if cand != tun_ip && !exclude.contains(&cand) {
            return Ok(cand);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "no usable peer IPv6 address available in TUN prefix",
    ))
}

/// Nonblocking packet boundary. Calls must return immediately. `None` means
/// temporarily empty; terminal backend errors are returned as errors. `close`
/// must release/wake backend waits and is called exactly once by the actor.
pub trait PacketIo: Send {
    fn mtu(&self) -> usize;
    /// # Errors
    /// Return a terminal backend failure or `WouldBlock` for temporary pressure.
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>>;
    /// # Errors
    /// Return `WouldBlock` without consuming the packet, or a terminal failure.
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()>;
    /// Reports whether this backend natively consumes multi-slice packets via
    /// [`Self::try_send_parts`] without an intermediate concatenation buffer
    /// (e.g. Wintun ring scatter-copy or POSIX `writev`).
    fn supports_send_parts(&self) -> bool {
        false
    }
    /// Submit one complete packet split across `parts` slices.
    ///
    /// Implementations returning `true` from [`Self::supports_send_parts`] should
    /// copy or write all slices synchronously during this call without retaining
    /// borrowed buffers beyond return.
    ///
    /// # Errors
    /// Return `WouldBlock` without consuming the packet, or a terminal failure.
    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        let mut non_empty = parts.iter().copied().filter(|slice| !slice.is_empty());
        let Some(first) = non_empty.next() else {
            return self.try_send(&[]);
        };
        let Some(second) = non_empty.next() else {
            return self.try_send(first);
        };
        let mut total = first
            .len()
            .checked_add(second.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "packet length overflow"))?;
        for slice in non_empty {
            total = total.checked_add(slice.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "packet length overflow")
            })?;
        }
        let mut contiguous = Vec::with_capacity(total);
        for slice in parts {
            contiguous.extend_from_slice(slice);
        }
        self.try_send(&contiguous)
    }
    fn close(&mut self);
}

impl<P: PacketIo + ?Sized> PacketIo for Box<P> {
    fn mtu(&self) -> usize {
        (**self).mtu()
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        (**self).try_recv()
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        (**self).try_send(packet)
    }
    fn supports_send_parts(&self) -> bool {
        (**self).supports_send_parts()
    }
    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        (**self).try_send_parts(parts)
    }
    fn close(&mut self) {
        (**self).close();
    }
}

/// Owns a backend until it is transferred or closed. Drop closes an open backend,
/// including when an enclosing startup or shutdown operation unwinds.
pub struct OwnedPacketIo<I: PacketIo>(Option<I>);
impl<I: PacketIo> OwnedPacketIo<I> {
    #[must_use]
    pub fn new(backend: I) -> Self {
        Self(Some(backend))
    }
}
impl<I: PacketIo> PacketIo for OwnedPacketIo<I> {
    fn mtu(&self) -> usize {
        self.0.as_ref().map_or(0, PacketIo::mtu)
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.0
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "packet backend closed"))?
            .try_recv()
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.0
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "packet backend closed"))?
            .try_send(packet)
    }
    fn supports_send_parts(&self) -> bool {
        self.0.as_ref().is_some_and(PacketIo::supports_send_parts)
    }
    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        self.0
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "packet backend closed"))?
            .try_send_parts(parts)
    }
    fn close(&mut self) {
        if let Some(mut backend) = self.0.take() {
            backend.close();
        }
    }
}
impl<I: PacketIo> Drop for OwnedPacketIo<I> {
    fn drop(&mut self) {
        self.close();
    }
}

/// Reflects an IPv4 packet sent from `tun_ip` to a configured `loopback_ips` address by
/// swapping source/destination IPv4 addresses and recomputing IP/transport checksums.
#[must_use]
pub fn reflect_loopback_ipv4_packet(
    packet: &[u8],
    mtu: usize,
    tun_ip: Ipv4Addr,
    loopback_ips: &[Ipv4Addr],
) -> Option<Vec<u8>> {
    if loopback_ips.is_empty()
        || packet.len() > mtu
        || packet.len() < 20
        || packet.first().is_none_or(|b| b >> 4 != 4)
    {
        return None;
    }
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if usize::from(ip.total_len()) != packet.len()
        || !ip.verify_checksum()
        || ip.more_frags()
        || ip.frag_offset() != 0
    {
        return None;
    }
    let src_orig = ip.src_addr();
    let dst_orig = ip.dst_addr();
    if src_orig != tun_ip || !loopback_ips.contains(&dst_orig) {
        return None;
    }
    let proto = ip.next_header();
    let new_src = dst_orig;
    let new_dst = src_orig;
    let udp_had_checksum = if proto == IpProtocol::Udp {
        UdpPacket::new_checked(ip.payload()).ok()?.checksum() != 0
    } else {
        false
    };
    if proto == IpProtocol::Tcp && TcpPacket::new_checked(ip.payload()).is_err() {
        return None;
    }

    let mut reflected = packet.to_vec();
    {
        let mut out_ip = Ipv4Packet::new_unchecked(&mut reflected);
        out_ip.set_src_addr(new_src);
        out_ip.set_dst_addr(new_dst);
        out_ip.fill_checksum();
        match proto {
            IpProtocol::Tcp => {
                let mut tcp = TcpPacket::new_unchecked(out_ip.payload_mut());
                tcp.fill_checksum(&IpAddress::Ipv4(new_src), &IpAddress::Ipv4(new_dst));
            }
            IpProtocol::Udp if udp_had_checksum => {
                let mut udp = UdpPacket::new_unchecked(out_ip.payload_mut());
                udp.fill_checksum(&IpAddress::Ipv4(new_src), &IpAddress::Ipv4(new_dst));
            }
            _ => {}
        }
    }
    Some(reflected)
}

/// Reflects an IPv6 packet sent from `tun_ip` to a configured `loopback_ips` address by
/// swapping source/destination IPv6 addresses and recomputing transport checksums.
#[must_use]
pub fn reflect_loopback_ipv6_packet(
    packet: &[u8],
    mtu: usize,
    tun_ip: Ipv6Addr,
    loopback_ips: &[Ipv6Addr],
) -> Option<Vec<u8>> {
    if loopback_ips.is_empty()
        || mtu < 1280
        || packet.len() > mtu
        || packet.len() < 40
        || packet.first().is_none_or(|b| b >> 4 != 6)
    {
        return None;
    }
    let ip = Ipv6Packet::new_checked(packet).ok()?;
    if 40 + usize::from(ip.payload_len()) != packet.len() {
        return None;
    }
    let src_orig: Ipv6Addr = ip.src_addr();
    let dst_orig: Ipv6Addr = ip.dst_addr();
    if src_orig != tun_ip || !loopback_ips.contains(&dst_orig) {
        return None;
    }
    let proto = ip.next_header();
    match proto {
        IpProtocol::Tcp => {
            TcpPacket::new_checked(ip.payload()).ok()?;
        }
        IpProtocol::Udp => {
            if UdpPacket::new_checked(ip.payload()).ok()?.checksum() == 0 {
                return None;
            }
        }
        IpProtocol::Icmpv6 => {
            Icmpv6Packet::new_checked(ip.payload()).ok()?;
        }
        _ => return None,
    }
    let new_src = Ipv6Address::from_bits(u128::from(dst_orig));
    let new_dst = Ipv6Address::from_bits(u128::from(src_orig));
    let mut reflected = packet.to_vec();
    {
        let mut out_ip = Ipv6Packet::new_unchecked(&mut reflected);
        out_ip.set_src_addr(new_src);
        out_ip.set_dst_addr(new_dst);
        match proto {
            IpProtocol::Tcp => {
                let mut tcp = TcpPacket::new_unchecked(out_ip.payload_mut());
                tcp.fill_checksum(&IpAddress::Ipv6(new_src), &IpAddress::Ipv6(new_dst));
            }
            IpProtocol::Udp => {
                let mut udp = UdpPacket::new_unchecked(out_ip.payload_mut());
                udp.fill_checksum(&IpAddress::Ipv6(new_src), &IpAddress::Ipv6(new_dst));
            }
            IpProtocol::Icmpv6 => {
                let mut icmp = Icmpv6Packet::new_unchecked(out_ip.payload_mut());
                icmp.fill_checksum(&new_src, &new_dst);
            }
            _ => {}
        }
    }
    Some(reflected)
}

/// Reflects an IPv4 ICMP Echo Request or `IPv6` `ICMPv6` Echo Request into an Echo Reply.
/// Ignores NDP/MLD and all non-Echo control messages.
#[must_use]
pub fn reflect_icmp_echo_packet(packet: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if packet.len() > mtu {
        return None;
    }
    let &first = packet.first()?;
    match first >> 4 {
        4 => {
            if packet.len() < 28 {
                return None;
            }
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if usize::from(ip.total_len()) != packet.len()
                || !ip.verify_checksum()
                || ip.more_frags()
                || ip.frag_offset() != 0
                || ip.next_header() != IpProtocol::Icmp
            {
                return None;
            }
            let src = ip.src_addr();
            let dst = ip.dst_addr();
            if src.is_unspecified()
                || src.is_multicast()
                || src.is_broadcast()
                || dst.is_unspecified()
                || dst.is_multicast()
                || dst.is_broadcast()
            {
                return None;
            }
            let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
            if !icmp.verify_checksum()
                || icmp.msg_type() != Icmpv4Message::EchoRequest
                || icmp.msg_code() != 0
            {
                return None;
            }
            let mut reply = packet.to_vec();
            let mut out_ip = Ipv4Packet::new_unchecked(&mut reply);
            out_ip.set_src_addr(dst);
            out_ip.set_dst_addr(src);
            out_ip.set_hop_limit(64);
            out_ip.fill_checksum();
            let mut out_icmp = Icmpv4Packet::new_unchecked(out_ip.payload_mut());
            out_icmp.set_msg_type(Icmpv4Message::EchoReply);
            out_icmp.fill_checksum();
            Some(reply)
        }
        6 => {
            if mtu < 1280 || packet.len() < 48 {
                return None;
            }
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            if 40 + usize::from(ip.payload_len()) != packet.len()
                || ip.next_header() != IpProtocol::Icmpv6
            {
                return None;
            }
            let src: Ipv6Addr = ip.src_addr();
            let dst: Ipv6Addr = ip.dst_addr();
            if src.is_unspecified() || src.is_multicast() || dst.is_unspecified() || dst.is_multicast()
            {
                return None;
            }
            let src_wire = Ipv6Address::from_bits(u128::from(src));
            let dst_wire = Ipv6Address::from_bits(u128::from(dst));
            let icmp = Icmpv6Packet::new_checked(ip.payload()).ok()?;
            if !icmp.verify_checksum(&src_wire, &dst_wire)
                || icmp.msg_type() != Icmpv6Message::EchoRequest
                || icmp.msg_code() != 0
            {
                return None;
            }
            let mut reply = packet.to_vec();
            let mut out_ip = Ipv6Packet::new_unchecked(&mut reply);
            out_ip.set_src_addr(dst_wire);
            out_ip.set_dst_addr(src_wire);
            out_ip.set_hop_limit(64);
            let mut out_icmp = Icmpv6Packet::new_unchecked(out_ip.payload_mut());
            out_icmp.set_msg_type(Icmpv6Message::EchoReply);
            out_icmp.fill_checksum(&dst_wire, &src_wire);
            Some(reply)
        }
        _ => None,
    }
}

/// Decoded inbound `ICMPv4` or `ICMPv6` Echo Request forwarded outside the TUN interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunIcmpEchoRequestPacket {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub identifier: u16,
    pub sequence: u16,
    pub payload: Vec<u8>,
    pub dscp: Option<u8>,
}

pub(crate) struct StructuredIcmpEchoReply {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    pub(crate) message_type: u8,
    pub(crate) rest_of_header: [u8; 4],
    pub(crate) payload: Vec<u8>,
}

#[derive(Clone)]
enum TunIcmpReplyTx {
    Raw(mpsc::Sender<Vec<u8>>),
    Structured(mpsc::Sender<StructuredIcmpEchoReply>),
}

/// Sender used to inject IPv4/IPv6 ICMP Echo Reply frames back out through the TUN actor.
#[derive(Clone)]
pub struct TunIcmpReplySender {
    tx: TunIcmpReplyTx,
    mtu: usize,
}

fn validate_and_build_structured_icmp_reply(
    request: &TunIcmpEchoRequestPacket,
    reply_payload: &[u8],
    mtu: usize,
) -> io::Result<StructuredIcmpEchoReply> {
    let mut rest_of_header = [0u8; 4];
    rest_of_header[0..2].copy_from_slice(&request.identifier.to_be_bytes());
    rest_of_header[2..4].copy_from_slice(&request.sequence.to_be_bytes());
    match (request.source, request.destination) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            let total_len = 28usize.saturating_add(reply_payload.len());
            if total_len > mtu || total_len > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ICMPv4 Echo Reply exceeds TUN MTU",
                ));
            }
            Ok(StructuredIcmpEchoReply {
                source: request.destination,
                destination: request.source,
                message_type: 0,
                rest_of_header,
                payload: reply_payload.to_vec(),
            })
        }
        (IpAddr::V6(_), IpAddr::V6(_)) => {
            let payload_len = 8usize.saturating_add(reply_payload.len());
            let total_len = 40usize.saturating_add(payload_len);
            if mtu < 1280 || total_len > mtu || payload_len > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ICMPv6 Echo Reply exceeds TUN MTU or invalid v6 MTU",
                ));
            }
            Ok(StructuredIcmpEchoReply {
                source: request.destination,
                destination: request.source,
                message_type: 129,
                rest_of_header,
                payload: reply_payload.to_vec(),
            })
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mismatched ICMP address families",
        )),
    }
}

impl TunIcmpReplySender {
    /// Encodes and tries to enqueue an ICMP/ICMPv6 Echo Reply packet into the TUN egress queue.
    ///
    /// # Errors
    /// Returns `InvalidInput` on mismatched address families or MTU overflow, `WouldBlock` if the
    /// reply queue is full, or `BrokenPipe` if the TUN actor has stopped.
    pub fn try_send_reply(
        &self,
        request: &TunIcmpEchoRequestPacket,
        reply_payload: &[u8],
    ) -> io::Result<()> {
        match &self.tx {
            TunIcmpReplyTx::Raw(tx) => {
                let raw = build_icmp_echo_reply_packet(request, reply_payload, self.mtu)?;
                tx.try_send(raw).map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                    mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
                })
            }
            TunIcmpReplyTx::Structured(tx) => {
                let reply = validate_and_build_structured_icmp_reply(request, reply_payload, self.mtu)?;
                tx.try_send(reply).map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                    mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
                })
            }
        }
    }

    /// Encodes and asynchronously enqueues an ICMP/ICMPv6 Echo Reply packet into the TUN egress queue.
    ///
    /// # Errors
    /// Returns `InvalidInput` on mismatched address families or MTU overflow, or `BrokenPipe` if
    /// the TUN actor has stopped.
    pub async fn send_reply(
        &self,
        request: &TunIcmpEchoRequestPacket,
        reply_payload: &[u8],
    ) -> io::Result<()> {
        match &self.tx {
            TunIcmpReplyTx::Raw(tx) => {
                let raw = build_icmp_echo_reply_packet(request, reply_payload, self.mtu)?;
                tx.send(raw)
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
            }
            TunIcmpReplyTx::Structured(tx) => {
                let reply = validate_and_build_structured_icmp_reply(request, reply_payload, self.mtu)?;
                tx.send(reply)
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }
    }
}

/// Bounded external ICMP Echo forwarding channel attached to a [`TunTcpHandle`].
pub struct TunIcmpPort {
    pub incoming: mpsc::Receiver<TunIcmpEchoRequestPacket>,
    pub outgoing: TunIcmpReplySender,
    claimed: Arc<AtomicBool>,
}

impl TunIcmpPort {
    pub(crate) fn mark_claimed(&self) {
        self.claimed.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn reply_sender(&self) -> TunIcmpReplySender {
        self.outgoing.clone()
    }
}

impl Drop for TunIcmpPort {
    fn drop(&mut self) {
        self.claimed.store(false, Ordering::Release);
    }
}

pub(crate) enum IcmpIngressOutcome {
    NotIcmp,
    ForwardedExternal,
    ReflectReply(Vec<u8>),
}

pub(crate) struct IcmpChannels {
    pub(crate) inbound_tx: mpsc::Sender<TunIcmpEchoRequestPacket>,
    pub(crate) outbound_rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) claimed: Arc<AtomicBool>,
}

impl IcmpChannels {
    pub(crate) fn try_admit_or_reflect(
        &self,
        packet: &[u8],
        mtu: usize,
        local_ipv4s: &[Ipv4Addr],
        local_ipv6s: &[Ipv6Addr],
    ) -> IcmpIngressOutcome {
        let Some(req) = parse_icmp_echo_request(packet, mtu) else {
            return IcmpIngressOutcome::NotIcmp;
        };
        let is_local_dst = match req.destination {
            IpAddr::V4(v4) => local_ipv4s.contains(&v4),
            IpAddr::V6(v6) => local_ipv6s.contains(&v6),
        };
        if !is_local_dst && self.claimed.load(Ordering::Acquire) {
            let _ = self.inbound_tx.try_send(req);
            return IcmpIngressOutcome::ForwardedExternal;
        }
        match reflect_icmp_echo_packet(packet, mtu) {
            Some(reply) => IcmpIngressOutcome::ReflectReply(reply),
            None => IcmpIngressOutcome::NotIcmp,
        }
    }

    pub(crate) fn drain_replies(&mut self, output: &mut VecDeque<Vec<u8>>, capacity: usize) {
        while output.len() < capacity {
            match self.outbound_rx.try_recv() {
                Ok(pkt) => output.push_back(pkt),
                Err(_) => break,
            }
        }
    }
}

pub(crate) fn icmp_channels(mtu: usize, capacity: usize) -> (IcmpChannels, TunIcmpPort) {
    let cap = capacity.clamp(16, 256);
    let (inbound_tx, incoming) = mpsc::channel(cap);
    let (outbound_tx, outbound_rx) = mpsc::channel(cap);
    let claimed = Arc::new(AtomicBool::new(false));
    (
        IcmpChannels {
            inbound_tx,
            outbound_rx,
            claimed: Arc::clone(&claimed),
        },
        TunIcmpPort {
            incoming,
            outgoing: TunIcmpReplySender {
                tx: TunIcmpReplyTx::Raw(outbound_tx),
                mtu,
            },
            claimed,
        },
    )
}

pub(crate) struct StructuredIcmpChannels {
    pub(crate) inbound_tx: mpsc::Sender<TunIcmpEchoRequestPacket>,
    pub(crate) outbound_rx: mpsc::Receiver<StructuredIcmpEchoReply>,
    pub(crate) claimed: Arc<AtomicBool>,
}

pub(crate) fn structured_icmp_channels(
    mtu: usize,
    capacity: usize,
) -> (StructuredIcmpChannels, TunIcmpPort) {
    let cap = capacity.clamp(16, 256);
    let (inbound_tx, incoming) = mpsc::channel(cap);
    let (outbound_tx, outbound_rx) = mpsc::channel(cap);
    let claimed = Arc::new(AtomicBool::new(false));
    (
        StructuredIcmpChannels {
            inbound_tx,
            outbound_rx,
            claimed: Arc::clone(&claimed),
        },
        TunIcmpPort {
            incoming,
            outgoing: TunIcmpReplySender {
                tx: TunIcmpReplyTx::Structured(outbound_tx),
                mtu,
            },
            claimed,
        },
    )
}

#[must_use]
pub(crate) fn parse_icmp_echo_request(packet: &[u8], mtu: usize) -> Option<TunIcmpEchoRequestPacket> {
    if packet.len() > mtu {
        return None;
    }
    let &first = packet.first()?;
    match first >> 4 {
        4 => {
            if packet.len() < 28 {
                return None;
            }
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if usize::from(ip.total_len()) != packet.len()
                || !ip.verify_checksum()
                || ip.more_frags()
                || ip.frag_offset() != 0
                || ip.next_header() != IpProtocol::Icmp
            {
                return None;
            }
            let src = ip.src_addr();
            let dst = ip.dst_addr();
            if src.is_unspecified()
                || src.is_multicast()
                || src.is_broadcast()
                || dst.is_unspecified()
                || dst.is_multicast()
                || dst.is_broadcast()
            {
                return None;
            }
            let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
            if !icmp.verify_checksum()
                || icmp.msg_type() != Icmpv4Message::EchoRequest
                || icmp.msg_code() != 0
            {
                return None;
            }
            Some(TunIcmpEchoRequestPacket {
                source: IpAddr::V4(src),
                destination: IpAddr::V4(dst),
                identifier: icmp.echo_ident(),
                sequence: icmp.echo_seq_no(),
                payload: icmp.data().to_vec(),
                dscp: extract_ip_dscp(packet),
            })
        }
        6 => {
            if mtu < 1280 || packet.len() < 48 {
                return None;
            }
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            if 40 + usize::from(ip.payload_len()) != packet.len()
                || ip.next_header() != IpProtocol::Icmpv6
            {
                return None;
            }
            let src: Ipv6Addr = ip.src_addr();
            let dst: Ipv6Addr = ip.dst_addr();
            if src.is_unspecified()
                || src.is_multicast()
                || dst.is_unspecified()
                || dst.is_multicast()
            {
                return None;
            }
            let src_wire = Ipv6Address::from_bits(u128::from(src));
            let dst_wire = Ipv6Address::from_bits(u128::from(dst));
            let icmp = Icmpv6Packet::new_checked(ip.payload()).ok()?;
            if !icmp.verify_checksum(&src_wire, &dst_wire)
                || icmp.msg_type() != Icmpv6Message::EchoRequest
                || icmp.msg_code() != 0
            {
                return None;
            }
            Some(TunIcmpEchoRequestPacket {
                source: IpAddr::V6(src),
                destination: IpAddr::V6(dst),
                identifier: icmp.echo_ident(),
                sequence: icmp.echo_seq_no(),
                payload: icmp.payload().to_vec(),
                dscp: extract_ip_dscp(packet),
            })
        }
        _ => None,
    }
}

pub(crate) fn build_icmp_echo_reply_packet(
    request: &TunIcmpEchoRequestPacket,
    reply_payload: &[u8],
    mtu: usize,
) -> io::Result<Vec<u8>> {
    match (request.source, request.destination) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total_len = 28usize.saturating_add(reply_payload.len());
            if total_len > mtu || total_len > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ICMPv4 Echo Reply exceeds TUN MTU",
                ));
            }
            let total_len_u16 = u16::try_from(total_len).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ICMPv4 Echo Reply length overflow")
            })?;
            let mut reply = vec![0u8; total_len];
            {
                let mut out_ip = Ipv4Packet::new_unchecked(&mut reply);
                out_ip.set_version(4);
                out_ip.set_header_len(20);
                out_ip.set_total_len(total_len_u16);
                out_ip.set_dont_frag(false);
                out_ip.set_more_frags(false);
                out_ip.set_frag_offset(0);
                out_ip.set_hop_limit(64);
                out_ip.set_next_header(IpProtocol::Icmp);
                out_ip.set_src_addr(dst);
                out_ip.set_dst_addr(src);
                out_ip.fill_checksum();
                let mut out_icmp = Icmpv4Packet::new_unchecked(out_ip.payload_mut());
                out_icmp.set_msg_type(Icmpv4Message::EchoReply);
                out_icmp.set_msg_code(0);
                out_icmp.set_echo_ident(request.identifier);
                out_icmp.set_echo_seq_no(request.sequence);
                out_icmp.data_mut().copy_from_slice(reply_payload);
                out_icmp.fill_checksum();
            }
            Ok(reply)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let payload_len = 8usize.saturating_add(reply_payload.len());
            let total_len = 40usize.saturating_add(payload_len);
            if mtu < 1280 || total_len > mtu || payload_len > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ICMPv6 Echo Reply exceeds TUN MTU or invalid v6 MTU",
                ));
            }
            let payload_len_u16 = u16::try_from(payload_len).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ICMPv6 Echo Reply length overflow")
            })?;
            let src_wire = Ipv6Address::from_bits(u128::from(src));
            let dst_wire = Ipv6Address::from_bits(u128::from(dst));
            let mut reply = vec![0u8; total_len];
            {
                let mut out_ip = Ipv6Packet::new_unchecked(&mut reply);
                out_ip.set_version(6);
                out_ip.set_traffic_class(0);
                out_ip.set_flow_label(0);
                out_ip.set_payload_len(payload_len_u16);
                out_ip.set_next_header(IpProtocol::Icmpv6);
                out_ip.set_hop_limit(64);
                out_ip.set_src_addr(dst_wire);
                out_ip.set_dst_addr(src_wire);
                let mut out_icmp = Icmpv6Packet::new_unchecked(out_ip.payload_mut());
                out_icmp.set_msg_type(Icmpv6Message::EchoReply);
                out_icmp.set_msg_code(0);
                out_icmp.set_echo_ident(request.identifier);
                out_icmp.set_echo_seq_no(request.sequence);
                out_icmp.payload_mut().copy_from_slice(reply_payload);
                out_icmp.fill_checksum(&dst_wire, &src_wire);
            }
            Ok(reply)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mismatched ICMP address families",
        )),
    }
}

pub(crate) fn validate_multi_addrs(
    mtu: usize,
    ipv4_addrs: &[(Ipv4Addr, u8)],
    ipv6_addrs: &[(Ipv6Addr, u8)],
) -> io::Result<()> {
    let total = ipv4_addrs.len().saturating_add(ipv6_addrs.len());
    if !(1..=8).contains(&total) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN interface requires between 1 and 8 IPv4/IPv6 addresses",
        ));
    }
    for &(addr, prefix) in ipv4_addrs {
        if prefix > 32 || addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN IPv4 interface",
            ));
        }
    }
    for &(addr6, prefix6) in ipv6_addrs {
        if prefix6 > 128 || addr6.is_unspecified() || addr6.is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN IPv6 interface",
            ));
        }
        if mtu < 1280 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 TUN requires mtu >= 1280",
            ));
        }
    }
    Ok(())
}

/// Explicit fixed bounds. TCP retransmit/reassembly storage is included in the
/// two per-flow TCP buffers; application bridge storage is separately bounded.
#[derive(Clone, Debug)]
pub struct TunTcpConfig {
    pub max_flows: usize,
    pub accepted_capacity: usize,
    pub tcp_buffer_bytes: usize,
    pub stream_buffer_bytes: usize,
    pub packet_queue_capacity: usize,
    pub drop_diagnostics: DropDiagnosticsConfig,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub tick_interval: Duration,
    pub loopback_ipv4: Vec<Ipv4Addr>,
    pub loopback_ipv6: Vec<Ipv6Addr>,
    /// Global hard memory budget from `general.limits.maxMemoryBytes` (`0` = use stack default).
    pub max_memory_bytes: u64,
}

impl Default for TunTcpConfig {
    fn default() -> Self {
        Self {
            max_flows: 64,
            accepted_capacity: 16,
            tcp_buffer_bytes: 64 * 1024,
            stream_buffer_bytes: 16 * 1024,
            packet_queue_capacity: 64,
            drop_diagnostics: DropDiagnosticsConfig::default(),
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_mins(2),
            tick_interval: Duration::from_millis(5),
            loopback_ipv4: Vec::new(),
            loopback_ipv6: Vec::new(),
            max_memory_bytes: 0,
        }
    }
}

impl TunTcpConfig {
    /// # Errors
    /// Return `InvalidInput` when a limit, deadline, poll interval, MTU, or loopback IP is invalid.
    pub fn validate(&self, mtu: usize) -> io::Result<()> {
        if !(576..=65_535).contains(&mtu)
            || !(1..=4096).contains(&self.max_flows)
            || !(1..=self.max_flows).contains(&self.accepted_capacity)
            || !(1024..=1024 * 1024).contains(&self.tcp_buffer_bytes)
            || !(1..=1024 * 1024).contains(&self.stream_buffer_bytes)
            || !(1..=4096).contains(&self.packet_queue_capacity)
            || !self.drop_diagnostics.validate()
            || self.handshake_timeout.is_zero()
            || self.idle_timeout.is_zero()
            || self.tick_interval.is_zero()
            || self.tick_interval > Duration::from_millis(100)
            || self
                .loopback_ipv4
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast())
            || self
                .loopback_ipv6
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid bounded TUN TCP configuration",
            ));
        }
        Ok(())
    }
}

/// Reset/stop is independent of a normal directional FIN. Clones share one
/// cancellation event; runtime owners can await it without polling the stream.
#[derive(Clone, Debug)]
pub struct FlowAbort {
    signal: watch::Sender<bool>,
    silent_drop: Arc<AtomicBool>,
}

impl FlowAbort {
    pub(crate) fn new() -> Self {
        let (signal, _) = watch::channel(false);
        Self {
            signal,
            silent_drop: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn abort(&self) {
        self.signal.send_replace(true);
    }
    /// Tears down the TUN TCP flow silently without emitting a TCP RST or FIN
    /// (`route.rules[].action = { type: "reject", method: "drop" }`).
    pub fn silent_drop(&self) {
        self.silent_drop.store(true, Ordering::Release);
        self.signal.send_replace(true);
    }
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        *self.signal.borrow()
    }
    #[must_use]
    pub fn is_silently_dropped(&self) -> bool {
        self.silent_drop.load(Ordering::Acquire)
    }
    pub async fn aborted(&self) {
        let mut receiver = self.signal.subscribe();
        let _ = receiver.wait_for(|value| *value).await;
    }
}

#[derive(Debug)]
pub struct AcceptedTcpFlow {
    pub id: u64,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    /// Original IPv4/IPv6 DSCP (`0..=63`) captured from the client's incoming SYN packet.
    pub dscp: Option<u8>,
    pub io: DuplexStream,
    pub abort: FlowAbort,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunTcpSnapshot {
    pub packets_received: u64,
    pub packets_sent: u64,
    pub invalid_packets: u64,
    pub unsupported_packets: u64,
    pub refused_flows: u64,
    pub accepted_flows: u64,
    pub active_flows: usize,
    pub peak_flows: usize,
    pub resets: u64,
    pub timed_out_flows: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub queued_packets: usize,
    pub packet_queue_peak: usize,
    pub packets_discarded_on_stop: usize,
    pub drop_events: u64,
    pub drop_samples_saved: u64,
    pub drop_samples_not_saved: u64,
    pub drop_samples_truncated: u64,
    pub udp_received: u64,
    pub udp_sent: u64,
    pub udp_invalid: u64,
    pub udp_fragments: u64,
    pub udp_ingress_dropped: u64,
    pub udp_output_dropped: u64,
    pub udp_queued_ingress: usize,
    pub udp_queued_output: usize,
    pub udp_discarded_on_stop: usize,
    /// Configured `weneed-netstack` `MemoryGovernor` hard cap in bytes (`0` on `smoltcp`).
    pub memory_budget_bytes: usize,
    /// Current `weneed-netstack` `MemoryGovernor` leased bytes (`0` on `smoltcp`).
    pub memory_used_bytes: usize,
    /// Historical peak `weneed-netstack` `MemoryGovernor` leased bytes (`0` on `smoltcp`).
    pub memory_peak_bytes: usize,
    pub actor_alive: bool,
    pub backend_closed: bool,
}

#[derive(Clone, Debug)]
pub struct TunTcpReport {
    pub snapshot: TunTcpSnapshot,
    /// Final attribution, including packets discarded while the actor stopped.
    pub drop_diagnostics: DropDiagnosticsExport,
    pub exit_error: Option<io::ErrorKind>,
}

#[derive(Clone, Debug)]
pub struct TunTcpObserver {
    snapshot: Arc<Mutex<TunTcpSnapshot>>,
    drops: DropDiagnosticsHandle,
}
impl TunTcpObserver {
    pub(crate) fn new(snapshot: Arc<Mutex<TunTcpSnapshot>>, drops: DropDiagnosticsHandle) -> Self {
        Self { snapshot, drops }
    }
    #[must_use]
    pub fn snapshot(&self) -> TunTcpSnapshot {
        *self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    #[must_use]
    pub fn drop_diagnostics(&self) -> DropDiagnosticsExport {
        self.drops.export()
    }
}

pub struct TunTcpHandle {
    stop: watch::Sender<bool>,
    observer: TunTcpObserver,
    task: Option<JoinHandle<TunTcpReport>>,
    icmp_port: Option<TunIcmpPort>,
}

impl TunTcpHandle {
    pub(crate) fn from_parts(
        stop: watch::Sender<bool>,
        observer: TunTcpObserver,
        task: JoinHandle<TunTcpReport>,
        icmp_port: Option<TunIcmpPort>,
    ) -> Self {
        Self {
            stop,
            observer,
            task: Some(task),
            icmp_port,
        }
    }
    #[must_use]
    pub fn snapshot(&self) -> TunTcpSnapshot {
        self.observer.snapshot()
    }
    #[must_use]
    pub fn observer(&self) -> TunTcpObserver {
        self.observer.clone()
    }
    #[must_use]
    pub fn drop_diagnostics(&self) -> DropDiagnosticsExport {
        self.observer.drop_diagnostics()
    }
    /// Claims the external ICMP Echo forwarding port (at most once).
    ///
    /// When claimed, Echo Requests addressed to non-local IPs are forwarded to the returned
    /// [`TunIcmpPort`] instead of being reflected locally by the TUN actor.
    pub fn take_icmp_port(&mut self) -> Option<TunIcmpPort> {
        let port = self.icmp_port.take()?;
        port.mark_claimed();
        Some(port)
    }
    /// Signal cancellation, wake the actor, and join its sole task. Every flow
    /// receives an abort event before stream and TCP buffers are released.
    /// # Errors
    /// Return an error if the actor panicked or its task could not be joined.
    pub async fn stop(mut self) -> io::Result<TunTcpReport> {
        self.stop.send_replace(true);
        self.task
            .take()
            .ok_or_else(|| io::Error::other("actor already joined"))?
            .await
            .map_err(io::Error::other)
    }
}

impl Drop for TunTcpHandle {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}

/// Transfer ownership of a backend and start the packet actor on the current
/// Tokio runtime. Invalid start closes the transferred backend as well.
/// # Errors
/// Return a configuration error or an error when no Tokio runtime is active.
pub fn spawn<I: PacketIo + 'static>(
    io: I,
    config: TunTcpConfig,
) -> io::Result<(TunTcpHandle, mpsc::Receiver<AcceptedTcpFlow>)> {
    let io = OwnedPacketIo::new(io);
    config.validate(io.mtu())?;
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let (accepted, receiver) = mpsc::channel(config.accepted_capacity);
    let engine = Engine::try_new(io.mtu(), config)?;
    Ok((
        start(
            io,
            engine,
            Some(accepted),
            None,
            TunIpProtocols::default(),
        ),
        receiver,
    ))
}

/// Start the same exclusively owned packet actor with bounded IPv4 UDP ingress
/// and reply channels in addition to TCP. UDP sessions belong to the caller.
/// # Errors
/// Return invalid limits/MTU or a missing Tokio runtime. Ownership is transferred
/// immediately, including on error, exactly as for [`spawn`].
pub fn spawn_with_udp<I: PacketIo + 'static>(
    io: I,
    config: TunTcpConfig,
    udp_config: TunUdpPacketConfig,
) -> io::Result<(TunTcpHandle, mpsc::Receiver<AcceptedTcpFlow>, TunUdpPort)> {
    spawn_with_udp_on(io, config, udp_config, (Ipv4Addr::new(198, 18, 0, 1), 32))
}

/// Starts the packet owner with an explicit user-space IPv4 interface.
///
/// # Errors
/// Returns invalid interface or stack settings and transfers ownership on
/// the same terms as [`spawn_with_udp`].
pub fn spawn_with_udp_on<I: PacketIo + 'static>(
    io: I,
    config: TunTcpConfig,
    udp_config: TunUdpPacketConfig,
    interface: (Ipv4Addr, u8),
) -> io::Result<(TunTcpHandle, mpsc::Receiver<AcceptedTcpFlow>, TunUdpPort)> {
    let stack = spawn_with_protocols_on(
        io,
        config,
        udp_config,
        interface,
        TunIpv4Protocols::default(),
    )?;
    let tcp = stack
        .tcp
        .ok_or_else(|| io::Error::other("TCP receiver missing when TCP protocol is enabled"))?;
    let udp = stack
        .udp
        .ok_or_else(|| io::Error::other("UDP port missing when UDP protocol is enabled"))?;
    Ok((stack.handle, tcp, udp))
}

/// Transport admission at the IPv4 packet owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TunIpv4Protocols {
    pub tcp: bool,
    pub udp: bool,
}

impl Default for TunIpv4Protocols {
    fn default() -> Self {
        Self {
            tcp: true,
            udp: true,
        }
    }
}

/// Transport and control-plane admission at a dual-stack packet owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TunIpProtocols {
    pub tcp: bool,
    pub udp: bool,
    pub icmp: bool,
}

impl Default for TunIpProtocols {
    fn default() -> Self {
        Self {
            tcp: true,
            udp: true,
            icmp: false,
        }
    }
}

impl From<TunIpv4Protocols> for TunIpProtocols {
    fn from(value: TunIpv4Protocols) -> Self {
        Self {
            tcp: value.tcp,
            udp: value.udp,
            icmp: false,
        }
    }
}

impl TunIpProtocols {
    pub(crate) fn allows(self, packet: &[u8]) -> bool {
        match packet.first().map(|first| first >> 4) {
            Some(4) => match packet.get(9) {
                Some(6) => self.tcp,
                Some(17) => self.udp,
                _ => true,
            },
            Some(6) => match packet.get(6) {
                Some(6) => self.tcp,
                Some(17) => self.udp,
                // Silently ignore host NDP/MLD router/neighbor chatter emitted when TUN links come up.
                Some(58)
                    if packet
                        .get(40)
                        .is_some_and(|icmp_type| matches!(icmp_type, 130..=137 | 143)) =>
                {
                    false
                }
                _ => true,
            },
            _ => true,
        }
    }
}

/// User-space TUN interface addresses (IPv4-only, IPv6-only, or dual-stack).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TunInterfaceAddresses {
    pub ipv4: Option<(Ipv4Addr, u8)>,
    pub ipv6: Option<(Ipv6Addr, u8)>,
}

impl TunInterfaceAddresses {
    #[must_use]
    pub const fn ipv4_only(address: Ipv4Addr, prefix: u8) -> Self {
        Self {
            ipv4: Some((address, prefix)),
            ipv6: None,
        }
    }

    #[must_use]
    pub const fn ipv6_only(address: Ipv6Addr, prefix: u8) -> Self {
        Self {
            ipv4: None,
            ipv6: Some((address, prefix)),
        }
    }

    #[must_use]
    pub const fn dual_stack(ipv4: (Ipv4Addr, u8), ipv6: (Ipv6Addr, u8)) -> Self {
        Self {
            ipv4: Some(ipv4),
            ipv6: Some(ipv6),
        }
    }

    /// Validates configured TUN addresses and enforces `mtu >= 1280` when IPv6 is enabled.
    ///
    /// # Errors
    /// Returns `InvalidInput` when neither address is set, an address/prefix is invalid, or MTU < 1280 with IPv6.
    pub fn validate(&self, mtu: usize) -> io::Result<()> {
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN interface requires at least one IPv4 or IPv6 address",
            ));
        }
        if let Some((addr, prefix)) = self.ipv4
            && (prefix > 32 || addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN IPv4 interface",
            ));
        }
        if let Some((addr6, prefix6)) = self.ipv6 {
            if prefix6 > 128 || addr6.is_unspecified() || addr6.is_multicast() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid TUN IPv6 interface",
                ));
            }
            if mtu < 1280 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "IPv6 TUN requires mtu >= 1280",
                ));
            }
        }
        Ok(())
    }
}

/// Optional 4-byte Packet-Information (`AF_INET`/`AF_INET6`) framing for Darwin `utun`, FreeBSD `TUNSIFHEAD`, or external FDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PiHeaderFlavor {
    None,
    Darwin,
    FreeBsd,
    AutoDetect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DetectedPiMode {
    Unknown,
    Raw,
    BigEndian(u32),
}

/// [`PacketIo`] adapter handling 4-byte big-endian `AF_INET`/`AF_INET6` headers cleanly in safe Rust.
pub struct PiFramedPacketIo<I: PacketIo> {
    io: I,
    mtu: usize,
    flavor: PiHeaderFlavor,
    detected_pi: DetectedPiMode,
}

impl<I: PacketIo> PiFramedPacketIo<I> {
    #[must_use]
    pub fn new(io: I, flavor: PiHeaderFlavor) -> Self {
        let mtu = io.mtu();
        Self {
            io,
            mtu,
            flavor,
            detected_pi: DetectedPiMode::Unknown,
        }
    }

    #[must_use]
    pub const fn with_inner_mtu(io: I, mtu: usize, flavor: PiHeaderFlavor) -> Self {
        Self {
            io,
            mtu,
            flavor,
            detected_pi: DetectedPiMode::Unknown,
        }
    }
    fn pi_v6_af(&self) -> Option<u32> {
        match self.flavor {
            PiHeaderFlavor::None => None,
            PiHeaderFlavor::Darwin => Some(30u32),
            PiHeaderFlavor::FreeBsd => Some(28u32),
            PiHeaderFlavor::AutoDetect => match self.detected_pi {
                DetectedPiMode::BigEndian(af6) => Some(af6),
                DetectedPiMode::Unknown | DetectedPiMode::Raw => None,
            },
        }
    }
}

fn parse_be_pi_header(packet: &[u8]) -> Option<u32> {
    let &[0, 0, 0, af, ver_byte, ..] = packet else {
        return None;
    };
    let af = u32::from(af);
    let ip_ver = ver_byte >> 4;
    match (af, ip_ver) {
        (2, 4) | (10 | 28 | 30, 6) => Some(af),
        _ => None,
    }
}

impl<I: PacketIo> PacketIo for PiFramedPacketIo<I> {
    fn mtu(&self) -> usize {
        self.mtu
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some(packet) = self.io.try_recv()? else {
            return Ok(None);
        };
        match self.flavor {
            PiHeaderFlavor::None => Ok(Some(packet)),
            PiHeaderFlavor::Darwin | PiHeaderFlavor::FreeBsd => {
                if let [0, 0, 0, _, rest @ ..] = packet.as_slice()
                    && !rest.is_empty()
                {
                    Ok(Some(rest.to_vec()))
                } else {
                    Ok(Some(packet))
                }
            }
            PiHeaderFlavor::AutoDetect => {
                if let Some(af) = parse_be_pi_header(&packet) {
                    if self.detected_pi == DetectedPiMode::Unknown {
                        self.detected_pi = DetectedPiMode::BigEndian(match af {
                            10 | 28 | 30 => af,
                            #[cfg(target_os = "freebsd")]
                            _ => 28,
                            #[cfg(target_os = "linux")]
                            _ => 10,
                            #[cfg(not(any(target_os = "freebsd", target_os = "linux")))]
                            _ => 30,
                        });
                    }
                    Ok(Some(packet.get(4..).unwrap_or_default().to_vec()))
                } else {
                    if self.detected_pi == DetectedPiMode::Unknown
                        && packet.first().is_some_and(|b| matches!(b >> 4, 4 | 6))
                    {
                        self.detected_pi = DetectedPiMode::Raw;
                    }
                    Ok(Some(packet))
                }
            }
        }
    }

    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.io.supports_send_parts() {
            return self.try_send_parts(&[packet]);
        }
        let Some(af6) = self.pi_v6_af() else {
            return self.io.try_send(packet);
        };
        let af: u32 = match packet.first().map(|b| b >> 4) {
            Some(4) => 2,
            Some(6) => af6,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown IP version for PI frame",
                ));
            }
        };
        let mut framed = Vec::with_capacity(4 + packet.len());
        framed.extend_from_slice(&af.to_be_bytes());
        framed.extend_from_slice(packet);
        self.io.try_send(&framed)
    }

    fn supports_send_parts(&self) -> bool {
        self.io.supports_send_parts()
    }

    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        let Some(af6) = self.pi_v6_af() else {
            return self.io.try_send_parts(parts);
        };
        let first_byte = parts.iter().find_map(|slice| slice.first().copied());
        let af: u32 = match first_byte.map(|b| b >> 4) {
            Some(4) => 2,
            Some(6) => af6,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown IP version for PI frame",
                ));
            }
        };
        let pi = af.to_be_bytes();
        if self.io.supports_send_parts() {
            let mut stack_parts: [&[u8]; 4] = [&pi[..], &[], &[], &[]];
            let mut count = 1usize;
            let mut overflowed_stack = false;
            for &slice in parts {
                if !slice.is_empty() {
                    if let Some(slot) = stack_parts.get_mut(count) {
                        *slot = slice;
                        count += 1;
                    } else {
                        overflowed_stack = true;
                        break;
                    }
                }
            }
            if !overflowed_stack {
                return self.io.try_send_parts(stack_parts.get(..count).unwrap_or(&[]));
            }
            let mut heap_parts = Vec::with_capacity(parts.len().saturating_add(1));
            heap_parts.push(&pi[..]);
            heap_parts.extend(parts.iter().copied().filter(|slice| !slice.is_empty()));
            return self.io.try_send_parts(&heap_parts);
        }
        let mut total = 4usize;
        for slice in parts {
            total = total.checked_add(slice.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "packet length overflow")
            })?;
        }
        let mut framed = Vec::with_capacity(total);
        framed.extend_from_slice(&pi);
        for slice in parts {
            framed.extend_from_slice(slice);
        }
        self.io.try_send(&framed)
    }

    fn close(&mut self) {
        self.io.close();
    }
}

/// A packet owner and the data channels for its enabled protocols.
pub struct TunIpv4Stack {
    pub handle: TunTcpHandle,
    pub tcp: Option<mpsc::Receiver<AcceptedTcpFlow>>,
    pub udp: Option<TunUdpPort>,
}

/// Alias highlighting dual-stack (`IPv4` + `IPv6`) support on [`TunIpv4Stack`].
pub type TunStack = TunIpv4Stack;

/// Starts the IPv4 packet actor with the selected protocol channels.
///
/// # Errors
/// Rejects invalid interface addresses, limits, and an empty protocol set.
pub fn spawn_with_protocols_on<I: PacketIo + 'static>(
    io: I,
    config: TunTcpConfig,
    udp_config: TunUdpPacketConfig,
    interface: (Ipv4Addr, u8),
    protocols: TunIpv4Protocols,
) -> io::Result<TunIpv4Stack> {
    spawn_dual_with_protocols_on(
        io,
        config,
        udp_config,
        TunInterfaceAddresses::ipv4_only(interface.0, interface.1),
        protocols.into(),
    )
}

/// Starts the single-stack or dual-stack packet actor with the selected protocol channels.
///
/// # Errors
/// Rejects invalid interface addresses, MTU < 1280 with IPv6, invalid limits, or empty TCP+UDP+ICMP protocols.
pub fn spawn_dual_with_protocols_on<I: PacketIo + 'static>(
    io: I,
    config: TunTcpConfig,
    udp_config: TunUdpPacketConfig,
    addresses: TunInterfaceAddresses,
    protocols: TunIpProtocols,
) -> io::Result<TunStack> {
    let v4_buf: Vec<(Ipv4Addr, u8)> = addresses.ipv4.into_iter().collect();
    let v6_buf: Vec<(Ipv6Addr, u8)> = addresses.ipv6.into_iter().collect();
    spawn_dual_with_multi_addrs_on(io, config, udp_config, &v4_buf, &v6_buf, protocols)
}

/// Starts a multi-CIDR (`1..=8` total prefixes) userspace `smoltcp` packet actor with the selected
/// protocol channels and optional external ICMP forwarding port.
///
/// # Errors
/// Rejects invalid interface addresses, `> 8` prefixes, MTU < 1280 with IPv6, invalid limits,
/// or empty TCP+UDP+ICMP protocols.
pub fn spawn_dual_with_multi_addrs_on<I: PacketIo + 'static>(
    io: I,
    config: TunTcpConfig,
    udp_config: TunUdpPacketConfig,
    ipv4_addrs: &[(Ipv4Addr, u8)],
    ipv6_addrs: &[(Ipv6Addr, u8)],
    protocols: TunIpProtocols,
) -> io::Result<TunStack> {
    let io = OwnedPacketIo::new(io);
    validate_multi_addrs(io.mtu(), ipv4_addrs, ipv6_addrs)?;
    if !protocols.tcp && !protocols.udp && !protocols.icmp {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "enable TCP, UDP, or ICMP for the TUN",
        ));
    }
    config.validate(io.mtu())?;
    if protocols.udp {
        udp_config.validate()?;
    }
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let (accepted, tcp) = protocols
        .tcp
        .then(|| mpsc::channel(config.accepted_capacity))
        .unzip();
    let (channels, udp) = protocols
        .udp
        .then(|| udp::channels(io.mtu(), udp_config))
        .unzip();
    let (icmp_chan, icmp_port) = protocols
        .icmp
        .then(|| icmp_channels(io.mtu(), config.packet_queue_capacity))
        .unzip();
    let engine = Engine::try_new_multi_on(io.mtu(), config, ipv4_addrs, ipv6_addrs)?;
    Ok(TunStack {
        handle: start_with_icmp(io, engine, accepted, channels, icmp_chan, protocols, icmp_port),
        tcp,
        udp,
    })
}

fn start<I: PacketIo + 'static>(
    io: I,
    engine: Engine,
    accepted: Option<mpsc::Sender<AcceptedTcpFlow>>,
    udp: Option<udp::Channels>,
    protocols: TunIpProtocols,
) -> TunTcpHandle {
    start_with_icmp(io, engine, accepted, udp, None, protocols, None)
}

fn start_with_icmp<I: PacketIo + 'static>(
    io: I,
    engine: Engine,
    accepted: Option<mpsc::Sender<AcceptedTcpFlow>>,
    udp: Option<udp::Channels>,
    icmp: Option<IcmpChannels>,
    protocols: TunIpProtocols,
    icmp_port: Option<TunIcmpPort>,
) -> TunTcpHandle {
    let (stop, receiver) = watch::channel(false);
    let snapshot = Arc::new(Mutex::new(TunTcpSnapshot::default()));
    let observed_snapshot = Arc::clone(&snapshot);
    let public_observer = TunTcpObserver {
        snapshot,
        drops: engine.drops.clone(),
    };
    let task = tokio::spawn(run(ActorRunArgs {
        io,
        engine,
        accepted,
        udp,
        icmp,
        protocols,
        stop: receiver,
        observed: observed_snapshot,
    }));
    TunTcpHandle {
        stop,
        observer: public_observer,
        task: Some(task),
        icmp_port,
    }
}

/// Two independently owned bounded endpoints, also useful for host callbacks.
pub struct MemoryPacketIo {
    mtu: usize,
    receive: mpsc::Receiver<Vec<u8>>,
    send: Option<mpsc::Sender<Vec<u8>>>,
}

impl MemoryPacketIo {
    /// # Errors
    /// Return `InvalidInput` for an unsupported MTU or queue capacity.
    pub fn pair(mtu: usize, capacity: usize) -> io::Result<(Self, Self)> {
        if !(576..=65_535).contains(&mtu) || capacity == 0 || capacity > 4096 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (a_tx, a_rx) = mpsc::channel(capacity);
        let (b_tx, b_rx) = mpsc::channel(capacity);
        Ok((
            Self {
                mtu,
                receive: a_rx,
                send: Some(b_tx),
            },
            Self {
                mtu,
                receive: b_rx,
                send: Some(a_tx),
            },
        ))
    }
}

impl PacketIo for MemoryPacketIo {
    fn mtu(&self) -> usize {
        self.mtu
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self.receive.try_recv() {
            Ok(packet) => Ok(Some(packet)),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                Err(io::ErrorKind::UnexpectedEof.into())
            }
        }
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.try_send_parts(&[packet])
    }
    fn supports_send_parts(&self) -> bool {
        true
    }
    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        let mut total = 0usize;
        for slice in parts {
            total = total
                .checked_add(slice.len())
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        }
        if total > self.mtu {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let sender = self.send.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let permit = sender.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => io::Error::from(io::ErrorKind::WouldBlock),
            mpsc::error::TrySendError::Closed(()) => io::Error::from(io::ErrorKind::BrokenPipe),
        })?;
        let mut packet = Vec::with_capacity(total);
        for slice in parts {
            packet.extend_from_slice(slice);
        }
        permit.send(packet);
        Ok(())
    }
    fn close(&mut self) {
        self.receive.close();
        self.send.take();
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    pub use super::udp::{decode_udp_packet, encode_udp_packet};
    use super::{
        DuplexStream, Engine, FlowAbort, FlowKey, Ipv4Addr, Ipv6Addr, OwnedPacketIo, PacketIo,
        SocketAddr, TunInterfaceAddresses, TunIpProtocols, TunTcpConfig, TunTcpHandle, io, start,
    };
    /// A real smoltcp active TCP endpoint over the same bounded packet boundary.
    /// Its stream sends payloads, shutdown sends FIN, and abort sends RST.
    /// # Errors
    /// Return an invalid configuration/endpoint or missing-runtime error.
    pub fn spawn_client<I: PacketIo + 'static>(
        io: I,
        config: TunTcpConfig,
        source: impl Into<SocketAddr>,
        destination: impl Into<SocketAddr>,
    ) -> io::Result<(TunTcpHandle, DuplexStream, FlowAbort)> {
        let source = source.into();
        let destination = destination.into();
        if source.is_ipv4() != destination.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mismatched source/destination IP family",
            ));
        }
        let io = OwnedPacketIo::new(io);
        let addresses = if source.is_ipv6() {
            TunInterfaceAddresses::ipv6_only(
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
                64,
            )
        } else {
            TunInterfaceAddresses::ipv4_only(Ipv4Addr::new(198, 18, 0, 1), 32)
        };
        addresses.validate(io.mtu())?;
        config.validate(io.mtu())?;
        tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let mut engine = Engine::try_new_dual_on(io.mtu(), config, addresses)?;
        let (application, abort) = engine.new_flow(
            FlowKey {
                source,
                destination,
            },
            true,
        )?;
        Ok((
            start(io, engine, None, None, TunIpProtocols::default()),
            application,
            abort,
        ))
    }
}

#[cfg(test)]
mod tests;
