// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep each server connection bound to its ingress socket as connection IDs rotate.

use crate::{KnownHmacKey, QUIC_SHORT_HEADER_BIT, StatelessResetFilterSocket};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll};

const MAX_MULTI_SOCKET_PEER_ROUTES: usize = 4096;
const MULTI_SOCKET_TAG_MASK: u128 = 0xffff_ffff_ffff_ffff_ffff_ffff_0000_0000;
const MULTI_SOCKET_TAG_PREFIX: u128 = 0xfd77_6e6d_7300_0000_0000_0000_0000_0000;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct CidKey {
    len: u8,
    bytes: [u8; 20],
}

impl CidKey {
    fn from_slice(cid: &[u8]) -> Option<Self> {
        if cid.is_empty() || cid.len() > 20 {
            return None;
        }
        let mut bytes = [0u8; 20];
        bytes.get_mut(..cid.len())?.copy_from_slice(cid);
        Some(Self {
            len: u8::try_from(cid.len()).ok()?,
            bytes,
        })
    }

    const fn len_bit(self) -> u32 {
        1u32 << (self.len as u32)
    }
}

fn parse_long_header_cids(pkt: &[u8]) -> Option<(Option<CidKey>, Option<CidKey>)> {
    let (&first, _) = pkt.split_first()?;
    if pkt.len() < 7 || (first & QUIC_SHORT_HEADER_BIT) == 0 {
        return None;
    }
    let dcid_len = usize::from(*pkt.get(5)?);
    let scid_len_idx = 6_usize.checked_add(dcid_len)?;
    let scid_len = usize::from(*pkt.get(scid_len_idx)?);
    let scid_start = scid_len_idx.checked_add(1)?;
    let scid_end = scid_start.checked_add(scid_len)?;
    let dcid = CidKey::from_slice(pkt.get(6..scid_len_idx)?);
    let scid = CidKey::from_slice(pkt.get(scid_start..scid_end)?);
    Some((dcid, scid))
}

fn encode_tag_ip(tag: u32) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(MULTI_SOCKET_TAG_PREFIX | u128::from(tag)))
}

fn decode_tag_ip(ip: Option<IpAddr>) -> Option<u32> {
    let IpAddr::V6(v6) = ip? else {
        return None;
    };
    let bits = u128::from(v6);
    if (bits & MULTI_SOCKET_TAG_MASK) != MULTI_SOCKET_TAG_PREFIX {
        return None;
    }
    let [.., b0, b1, b2, b3] = bits.to_be_bytes();
    let tag = u32::from_be_bytes([b0, b1, b2, b3]);
    (tag != 0).then_some(tag)
}

#[derive(Clone, Copy, Debug)]
struct TagRoute {
    socket_idx: usize,
    orig_dst_ip: Option<IpAddr>,
    last_peer: SocketAddr,
}

// Initial keys are selected by the client. A rotated server DCID with
// identical bytes must not take ownership of that route.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum PeerCid {
    Initial(CidKey),
    ShortDestination(CidKey),
}

#[derive(Debug, Default)]
struct MultiSocketRoutes {
    next_tag: u32,
    tags: HashMap<u32, TagRoute>,
    peer_cid_tag: HashMap<(SocketAddr, PeerCid), u32>,
    server_cid_tag: HashMap<CidKey, u32>,
    tag_server_cid_len_mask: u32,
    peer_last_socket: HashMap<SocketAddr, (usize, Option<IpAddr>)>,
    tx_cid_socket: HashMap<(SocketAddr, CidKey), usize>,
    peer_cid_len_mask: HashMap<SocketAddr, u32>,
    server_to_client_cid: HashMap<CidKey, CidKey>,
    server_cid_len_mask: u32,
}

impl MultiSocketRoutes {
    fn bound_tables(&mut self) {
        if self.tags.len() >= MAX_MULTI_SOCKET_PEER_ROUTES
            || self.peer_cid_tag.len() >= MAX_MULTI_SOCKET_PEER_ROUTES
            || self.server_cid_tag.len() >= MAX_MULTI_SOCKET_PEER_ROUTES
        {
            self.tags.clear();
            self.peer_cid_tag.clear();
            self.server_cid_tag.clear();
            self.tag_server_cid_len_mask = 0;
        }
        if self.peer_last_socket.len() >= MAX_MULTI_SOCKET_PEER_ROUTES {
            self.peer_last_socket.clear();
            self.peer_cid_len_mask.clear();
        }
        if self.tx_cid_socket.len() >= MAX_MULTI_SOCKET_PEER_ROUTES {
            self.tx_cid_socket.clear();
        }
        if self.server_to_client_cid.len() >= MAX_MULTI_SOCKET_PEER_ROUTES {
            self.server_to_client_cid.clear();
            self.server_cid_len_mask = 0;
        }
    }

    fn allocate_tag(&mut self) -> u32 {
        let next = self.next_tag.wrapping_add(1).max(1);
        self.next_tag = next;
        next
    }

    fn lookup_tag_by_server_cid(&self, pkt: &[u8]) -> Option<u32> {
        if self.tag_server_cid_len_mask == 0 || pkt.len() < 2 {
            return None;
        }
        for len in 1usize..=20 {
            if (self.tag_server_cid_len_mask & (1u32 << len)) == 0 {
                continue;
            }
            if let Some(server_cid) = pkt.get(1..=len).and_then(CidKey::from_slice)
                && let Some(&tag) = self.server_cid_tag.get(&server_cid)
            {
                return Some(tag);
            }
        }
        None
    }

    fn peer_tag(&mut self, peer: SocketAddr, key: PeerCid) -> u32 {
        if let Some(&tag) = self.peer_cid_tag.get(&(peer, key)) {
            return tag;
        }
        let tag = self.allocate_tag();
        self.peer_cid_tag.insert((peer, key), tag);
        tag
    }

    fn short_header_tag(&mut self, peer: SocketAddr, packet: &[u8]) -> u32 {
        if let Some(tag) = self.lookup_tag_by_server_cid(packet) {
            return tag;
        }
        // RFC 9000 section 17.3.1 omits the length. Only infer it when
        // all observed server CIDs agree. Never guess a common prefix.
        let lengths = self.server_cid_len_mask | self.tag_server_cid_len_mask;
        if lengths.is_power_of_two()
            && let Ok(len) = usize::try_from(lengths.trailing_zeros())
            && let Some(cid) = packet.get(1..=len).and_then(CidKey::from_slice)
        {
            return self.peer_tag(peer, PeerCid::ShortDestination(cid));
        }
        self.allocate_tag()
    }

    fn resolve_incoming_tag(
        &mut self,
        peer: SocketAddr,
        idx: usize,
        orig_dst_ip: Option<IpAddr>,
        first_pkt: &[u8],
    ) -> u32 {
        self.bound_tables();
        let existing_or_new = match first_pkt.first().copied() {
            Some(first) if (first & QUIC_SHORT_HEADER_BIT) != 0 => {
                if let Some((rx_dcid, rx_scid)) = parse_long_header_cids(first_pkt) {
                    if let Some(tag) =
                        rx_dcid.and_then(|cid| self.server_cid_tag.get(&cid).copied())
                    {
                        tag
                    } else if let Some(key_cid) = rx_scid.or(rx_dcid) {
                        self.peer_tag(peer, PeerCid::Initial(key_cid))
                    } else {
                        self.allocate_tag()
                    }
                } else {
                    self.allocate_tag()
                }
            }
            Some(_) => self.short_header_tag(peer, first_pkt),
            None => self.allocate_tag(),
        };

        self.tags.insert(
            existing_or_new,
            TagRoute {
                socket_idx: idx,
                orig_dst_ip,
                last_peer: peer,
            },
        );
        existing_or_new
    }

    fn record_incoming_packet(
        &mut self,
        peer: SocketAddr,
        idx: usize,
        orig_dst_ip: Option<IpAddr>,
        pkt: &[u8],
    ) {
        self.bound_tables();
        self.peer_last_socket.insert(peer, (idx, orig_dst_ip));
        let Some(&first) = pkt.first() else {
            return;
        };
        if (first & QUIC_SHORT_HEADER_BIT) != 0 {
            if let Some((rx_dcid, rx_scid)) = parse_long_header_cids(pkt) {
                if let Some(client_cid) = rx_scid {
                    self.tx_cid_socket.insert((peer, client_cid), idx);
                    *self.peer_cid_len_mask.entry(peer).or_insert(0) |= client_cid.len_bit();
                }
                if let Some(server_cid) = rx_dcid
                    && let Some(&client_cid) = self.server_to_client_cid.get(&server_cid)
                {
                    self.tx_cid_socket.insert((peer, client_cid), idx);
                    *self.peer_cid_len_mask.entry(peer).or_insert(0) |= client_cid.len_bit();
                }
            }
        } else if self.server_cid_len_mask != 0 && pkt.len() >= 2 {
            for len in 1usize..=20 {
                if (self.server_cid_len_mask & (1u32 << len)) == 0 {
                    continue;
                }
                let Some(server_cid) = pkt.get(1..=len).and_then(CidKey::from_slice) else {
                    continue;
                };
                if let Some(&client_cid) = self.server_to_client_cid.get(&server_cid) {
                    self.tx_cid_socket.insert((peer, client_cid), idx);
                    *self.peer_cid_len_mask.entry(peer).or_insert(0) |= client_cid.len_bit();
                    break;
                }
            }
        }
    }

    fn record_tx_long_header_cids(&mut self, tag: Option<u32>, dest: SocketAddr, pkt: &[u8]) {
        if pkt
            .first()
            .is_none_or(|&b| (b & QUIC_SHORT_HEADER_BIT) == 0)
        {
            return;
        }
        if let Some((tx_dcid, tx_scid)) = parse_long_header_cids(pkt) {
            if let (Some(client_cid), Some(server_cid)) = (tx_dcid, tx_scid) {
                self.server_to_client_cid.insert(server_cid, client_cid);
                self.server_cid_len_mask |= server_cid.len_bit();
            }
            if let (Some(tag_val), Some(server_cid)) = (tag, tx_scid) {
                self.server_cid_tag.insert(server_cid, tag_val);
                self.tag_server_cid_len_mask |= server_cid.len_bit();
            }
            let _ = dest;
        }
    }

    fn resolve_tagged_tx(
        &mut self,
        tag: u32,
        dest: SocketAddr,
        contents: &[u8],
        segment_size: Option<usize>,
        socket_count: usize,
    ) -> (usize, Option<IpAddr>) {
        self.bound_tables();
        let max_idx = socket_count.saturating_sub(1);
        if !contents.is_empty() {
            let step = segment_size
                .filter(|&s| s > 0 && s < contents.len())
                .unwrap_or(contents.len());
            for chunk in contents.chunks(step) {
                self.record_tx_long_header_cids(Some(tag), dest, chunk);
            }
        }
        if let Some(entry) = self.tags.get_mut(&tag) {
            if dest == entry.last_peer {
                return (entry.socket_idx.min(max_idx), entry.orig_dst_ip);
            }
            if let Some(&(peer_idx, peer_orig_ip)) = self.peer_last_socket.get(&dest) {
                let bounded_idx = peer_idx.min(max_idx);
                entry.socket_idx = bounded_idx;
                entry.orig_dst_ip = peer_orig_ip;
                entry.last_peer = dest;
                return (bounded_idx, peer_orig_ip);
            }
            return (entry.socket_idx.min(max_idx), entry.orig_dst_ip);
        }
        let fallback_pkt = match segment_size {
            Some(seg) if seg > 0 && seg < contents.len() => contents.get(..seg).unwrap_or(contents),
            _ => contents,
        };
        (
            self.resolve_and_record_tx(dest, fallback_pkt, socket_count),
            None,
        )
    }

    fn resolve_and_record_tx(
        &mut self,
        dest: SocketAddr,
        pkt: &[u8],
        socket_count: usize,
    ) -> usize {
        self.bound_tables();
        let max_idx = socket_count.saturating_sub(1);
        let fallback = self
            .peer_last_socket
            .get(&dest)
            .map_or(0, |&(idx, _)| idx)
            .min(max_idx);
        let Some(&first) = pkt.first() else {
            return fallback;
        };
        if (first & QUIC_SHORT_HEADER_BIT) != 0 {
            if let Some((tx_dcid, tx_scid)) = parse_long_header_cids(pkt) {
                if let (Some(client_cid), Some(server_cid)) = (tx_dcid, tx_scid) {
                    self.server_to_client_cid.insert(server_cid, client_cid);
                    self.server_cid_len_mask |= server_cid.len_bit();
                }
                if let Some(client_cid) = tx_dcid
                    && let Some(&idx) = self.tx_cid_socket.get(&(dest, client_cid))
                {
                    return idx.min(max_idx);
                }
            }
        } else if pkt.len() >= 2
            && let Some(&mask) = self.peer_cid_len_mask.get(&dest)
        {
            for len in 1usize..=20 {
                if (mask & (1u32 << len)) == 0 {
                    continue;
                }
                if let Some(client_cid) = pkt.get(1..=len).and_then(CidKey::from_slice)
                    && let Some(&idx) = self.tx_cid_socket.get(&(dest, client_cid))
                {
                    return idx.min(max_idx);
                }
            }
        }
        fallback
    }
}

/// Combines multiple server UDP sockets into a single QUIC endpoint with per-connection socket affinity.
#[derive(Debug)]
pub struct MultiSocketUdpAdapter {
    sockets: Vec<Arc<dyn AsyncUdpSocket>>,
    routes: Mutex<MultiSocketRoutes>,
    rr_next: AtomicUsize,
}

impl MultiSocketUdpAdapter {
    /// Creates a multi-socket UDP adapter from a non-empty set of sockets.
    ///
    /// # Panics
    ///
    /// Panics if `sockets` is empty.
    #[must_use]
    pub fn new(sockets: Vec<Arc<dyn AsyncUdpSocket>>) -> Arc<Self> {
        assert!(
            !sockets.is_empty(),
            "MultiSocketUdpAdapter requires at least one socket"
        );
        Arc::new(Self {
            sockets,
            routes: Mutex::new(MultiSocketRoutes::default()),
            rr_next: AtomicUsize::new(0),
        })
    }

    #[must_use]
    pub fn wrap(
        mut sockets: Vec<Arc<dyn AsyncUdpSocket>>,
        reset_key: Option<Arc<KnownHmacKey>>,
    ) -> Arc<dyn AsyncUdpSocket> {
        let base: Arc<dyn AsyncUdpSocket> = if sockets.len() == 1
            && let Some(single) = sockets.pop()
        {
            single
        } else {
            Self::new(sockets)
        };
        match reset_key {
            Some(key) => StatelessResetFilterSocket::new(base, key),
            None => base,
        }
    }
}

impl AsyncUdpSocket for MultiSocketUdpAdapter {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let pollers = self
            .sockets
            .iter()
            .map(|sock| Arc::clone(sock).create_io_poller())
            .collect();
        Box::pin(MultiUdpPoller { pollers })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if let Some(tag) = decode_tag_ip(transmit.src_ip) {
            let (idx, orig_src_ip) = self
                .routes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .resolve_tagged_tx(
                    tag,
                    transmit.destination,
                    transmit.contents,
                    transmit.segment_size,
                    self.sockets.len(),
                );
            let mapped = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: orig_src_ip,
            };
            let Some(sock) = self.sockets.get(idx) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "resolved UDP socket index out of range",
                ));
            };
            return sock.try_send(&mapped);
        }
        let first_pkt = match transmit.segment_size {
            Some(seg) if seg > 0 && seg < transmit.contents.len() => {
                transmit.contents.get(..seg).unwrap_or(transmit.contents)
            }
            _ => transmit.contents,
        };
        let idx = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolve_and_record_tx(transmit.destination, first_pkt, self.sockets.len());
        let Some(sock) = self.sockets.get(idx) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "resolved UDP socket index out of range",
            ));
        };
        sock.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let len = self.sockets.len();
        let start = self.rr_next.load(Ordering::Relaxed) % len;
        let mut first_err: Option<io::Error> = None;

        for offset in 0..len {
            let idx = (start + offset) % len;
            let Some(sock) = self.sockets.get(idx) else {
                continue;
            };
            match sock.poll_recv(cx, buffers, meta) {
                Poll::Ready(Ok(count)) => {
                    if count > 0 {
                        let mut routes = self
                            .routes
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        for (buf, item) in buffers.iter().zip(meta.iter_mut()).take(count) {
                            let data_len = item.len.min(buf.len());
                            let data = buf.get(..data_len).unwrap_or(&[]);
                            let stride = if item.stride > 0 && item.stride < data.len() {
                                item.stride
                            } else {
                                data.len()
                            };
                            let first_pkt = if stride == 0 {
                                &[]
                            } else {
                                data.get(..stride).unwrap_or(data)
                            };
                            let tag =
                                routes.resolve_incoming_tag(item.addr, idx, item.dst_ip, first_pkt);
                            if stride == 0 {
                                routes.record_incoming_packet(item.addr, idx, item.dst_ip, &[]);
                            } else {
                                for chunk in data.chunks(stride) {
                                    routes.record_incoming_packet(
                                        item.addr,
                                        idx,
                                        item.dst_ip,
                                        chunk,
                                    );
                                }
                            }
                            item.dst_ip = Some(encode_tag_ip(tag));
                        }
                    }
                    self.rr_next.store((idx + 1) % len, Ordering::Relaxed);
                    return Poll::Ready(Ok(count));
                }
                Poll::Ready(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Poll::Pending => {}
            }
        }
        match first_err {
            Some(err) => Poll::Ready(Err(err)),
            None => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let Some(sock) = self.sockets.first() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "multi-socket UDP adapter has no sockets",
            ));
        };
        sock.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.sockets
            .iter()
            .map(|sock| sock.max_transmit_segments())
            .min()
            .unwrap_or(1)
            .max(1)
    }

    fn max_receive_segments(&self) -> usize {
        self.sockets
            .iter()
            .map(|sock| sock.max_receive_segments())
            .min()
            .unwrap_or(1)
            .max(1)
    }

    fn may_fragment(&self) -> bool {
        self.sockets.iter().any(|sock| sock.may_fragment())
    }
}

#[derive(Debug)]
struct MultiUdpPoller {
    pollers: Vec<Pin<Box<dyn UdpPoller>>>,
}

impl UdpPoller for MultiUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut all_ready = true;
        for poller in &mut self.pollers {
            match poller.as_mut().poll_writable(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    all_ready = false;
                }
            }
        }
        if all_ready {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod short_header_tag_stability_tests;
