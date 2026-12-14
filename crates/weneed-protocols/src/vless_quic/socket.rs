// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "transport-xhttp-h3")]
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
#[cfg(feature = "transport-xhttp-h3")]
use std::time::Duration;
use std::time::Instant;

#[cfg(feature = "transport-quic")]
use aws_lc_rs::aead::{AES_128_GCM, CHACHA20_POLY1305, UnboundKey};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce};
#[cfg(feature = "transport-quic")]
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
#[cfg(feature = "transport-quic")]
use weneed_config_adapter::{QuicPacketSecurity, QuicPlan};

use super::drivers::SocketCloseGuard;
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
use super::drivers::SocketTracker;
use crate::network_causal::{NetworkOwnerKind, NetworkTransportOperation};
use crate::platform_network::OutboundSocket;
use crate::{NetworkAdmissionError, NetworkAuthority, PathLease, ResolverScope};

const NONCE_LENGTH: usize = 12;
const ENVELOPE_OVERHEAD: usize = NONCE_LENGTH + 16;
#[cfg(feature = "transport-quic")]
const MAX_PROTECTED_DATAGRAM: usize = 2048;

#[derive(Clone, Debug)]
enum PacketCipher {
    None,
    Key(Arc<LessSafeKey>),
    #[cfg(feature = "transport-quic")]
    InvalidConfig,
}

#[derive(Clone, Debug)]
pub struct PacketProtection {
    cipher: PacketCipher,
    #[cfg(feature = "transport-quic")]
    header: crate::udp_fake_header::UdpFakeHeaderCodec,
}

impl PacketProtection {
    pub(super) const fn unwrapped() -> Self {
        Self {
            cipher: PacketCipher::None,
            #[cfg(feature = "transport-quic")]
            header: crate::udp_fake_header::UdpFakeHeaderCodec::None,
        }
    }

    #[cfg(feature = "transport-quic")]
    pub(super) fn is_enabled(&self) -> bool {
        !matches!(self.cipher, PacketCipher::None) || self.header.is_enabled()
    }

    #[cfg(not(feature = "transport-quic"))]
    pub(super) const fn is_enabled(&self) -> bool {
        !matches!(self.cipher, PacketCipher::None)
    }

    #[cfg(feature = "transport-quic")]
    pub(super) const fn is_valid(&self) -> bool {
        !matches!(self.cipher, PacketCipher::InvalidConfig)
    }

    #[cfg(feature = "transport-quic")]
    #[must_use]
    pub fn new(plan: &QuicPlan) -> Self {
        let header = crate::udp_fake_header::UdpFakeHeaderCodec::from_plan(plan.header());
        let algorithm = match plan.security() {
            QuicPacketSecurity::None => {
                return Self {
                    cipher: PacketCipher::None,
                    header,
                };
            }
            QuicPacketSecurity::Aes128Gcm => &AES_128_GCM,
            QuicPacketSecurity::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        };
        let Some(raw_key) = plan.key() else {
            return Self {
                cipher: PacketCipher::InvalidConfig,
                header,
            };
        };
        let mut hash = DigestContext::new(&SHA256);
        hash.update(raw_key.as_bytes());
        hash.update(b"v2ray-quic-salt");
        let hash = hash.finish();
        let cipher = hash
            .as_ref()
            .get(..algorithm.key_len())
            .and_then(|key_bytes| UnboundKey::new(algorithm, key_bytes).ok())
            .map_or(PacketCipher::InvalidConfig, |key| {
                PacketCipher::Key(Arc::new(LessSafeKey::new(key)))
            });
        Self { cipher, header }
    }

    fn seal_packet(&self, contents: &[u8]) -> io::Result<Vec<u8>> {
        #[cfg(feature = "transport-quic")]
        if matches!(self.cipher, PacketCipher::InvalidConfig) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid QUIC packet protection key",
            ));
        }
        #[cfg(feature = "transport-quic")]
        let header_len = self.header.overhead();
        #[cfg(not(feature = "transport-quic"))]
        let header_len = 0;

        let aead_overhead = match &self.cipher {
            PacketCipher::Key(_) => ENVELOPE_OVERHEAD,
            PacketCipher::None => 0,
            #[cfg(feature = "transport-quic")]
            PacketCipher::InvalidConfig => 0,
        };
        let mut packet = Vec::with_capacity(header_len + contents.len() + aead_overhead);
        #[cfg(feature = "transport-quic")]
        if header_len > 0 {
            packet.resize(header_len, 0);
            let header_buf = packet.get_mut(..header_len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "QUIC header buffer too short")
            })?;
            self.header.write_into(header_buf)?;
        }
        if let PacketCipher::Key(key) = &self.cipher {
            let mut nonce = [0; NONCE_LENGTH];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| io::Error::other("QUIC packet nonce"))?;
            packet.extend_from_slice(&nonce);
            let plaintext_start = header_len + NONCE_LENGTH;
            packet.extend_from_slice(contents);
            let plaintext = packet.get_mut(plaintext_start..).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "QUIC packet buffer mismatch")
            })?;
            let tag = key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    plaintext,
                )
                .map_err(|_| io::Error::other("QUIC packet sealing"))?;
            packet.extend_from_slice(tag.as_ref());
        } else {
            packet.extend_from_slice(contents);
        }
        Ok(packet)
    }

    fn open_packet<'a>(&self, datagram: &'a mut [u8]) -> Option<&'a [u8]> {
        #[cfg(feature = "transport-quic")]
        if matches!(self.cipher, PacketCipher::InvalidConfig) {
            return None;
        }
        #[cfg(feature = "transport-quic")]
        let body = self.header.strip_mut(datagram)?;
        #[cfg(not(feature = "transport-quic"))]
        let body = datagram;

        let key = match &self.cipher {
            PacketCipher::Key(key) => key,
            PacketCipher::None => return (!body.is_empty()).then_some(&*body),
            #[cfg(feature = "transport-quic")]
            PacketCipher::InvalidConfig => return None,
        };
        if body.len() <= ENVELOPE_OVERHEAD {
            return None;
        }
        let (nonce, ciphertext) = body.split_at_mut_checked(NONCE_LENGTH)?;
        key.open_in_place(
            Nonce::try_assume_unique_for_key(nonce).ok()?,
            Aad::empty(),
            ciphertext,
        )
        .ok()
        .map(|plain| &*plain)
    }
}

#[derive(Debug)]
struct SocketUdpNoise {
    sender: crate::anti_dpi::UdpNoiseSender,
    pending: VecDeque<Vec<u8>>,
}

#[derive(Debug)]
struct OwnedUdpSocket {
    socket: OutboundSocket<UdpSocket>,
    // Declared after `socket` so the OS UDP socket is closed before `_guard`
    // increments `sockets_closed`.
    _guard: Option<SocketCloseGuard>,
}

impl Deref for OwnedUdpSocket {
    type Target = OutboundSocket<UdpSocket>;

    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

#[derive(Debug)]
pub(super) struct Socket {
    udp: Arc<OwnedUdpSocket>,
    protection: PacketProtection,
    carrier: Option<UdpClientCarrier>,
    udp_noise: Option<Mutex<SocketUdpNoise>>,
}

#[derive(Debug)]
pub(super) struct UdpClientCarrier {
    peers: Peers,
    authority: NetworkAuthority,
    lease: PathLease,
    scope: Option<ResolverScope>,
    established: Mutex<bool>,
}

#[derive(Debug)]
enum Peers {
    Connected(SocketAddr),
    #[cfg(feature = "transport-xhttp-h3")]
    Hopping,
    #[cfg(feature = "transport-xhttp-h3")]
    Receive(SharedPeers),
    #[cfg(feature = "transport-xhttp-h3")]
    Transmit {
        peers: SharedPeers,
        peer: SocketAddr,
    },
}

#[cfg(feature = "transport-xhttp-h3")]
#[derive(Clone, Debug, Default)]
pub(super) struct SharedPeers(Arc<Mutex<BTreeMap<SocketAddr, usize>>>);

#[cfg(feature = "transport-xhttp-h3")]
impl SharedPeers {
    pub(super) fn register(&self, peer: SocketAddr) -> PeerRegistration {
        let mut peers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *peers.entry(peer).or_default() += 1;
        PeerRegistration {
            peers: self.clone(),
            peer,
        }
    }

    fn with_peer<T>(&self, peer: SocketAddr, allow: impl FnOnce() -> T) -> Option<T> {
        let peers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        peers.contains_key(&peer).then(allow)
    }
}

#[cfg(feature = "transport-xhttp-h3")]
pub(super) struct PeerRegistration {
    peers: SharedPeers,
    peer: SocketAddr,
}

#[cfg(feature = "transport-xhttp-h3")]
impl Drop for PeerRegistration {
    fn drop(&mut self) {
        let mut peers = self
            .peers
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = peers.get_mut(&self.peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                peers.remove(&self.peer);
            }
        }
    }
}

impl UdpClientCarrier {
    pub(super) fn new(
        peer: SocketAddr,
        authority: NetworkAuthority,
        lease: PathLease,
        scope: Option<ResolverScope>,
    ) -> Self {
        Self {
            peers: Peers::Connected(peer),
            authority,
            lease,
            scope,
            established: Mutex::new(false),
        }
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(super) fn new_hopping(
        authority: NetworkAuthority,
        lease: PathLease,
        scope: Option<ResolverScope>,
        established: bool,
    ) -> Self {
        Self {
            peers: Peers::Hopping,
            authority,
            lease,
            scope,
            established: Mutex::new(established),
        }
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(super) fn shared_receiver(
        peers: SharedPeers,
        authority: NetworkAuthority,
        lease: PathLease,
    ) -> Self {
        Self {
            peers: Peers::Receive(peers),
            authority,
            lease,
            scope: None,
            established: Mutex::new(false),
        }
    }

    fn try_send(
        &self,
        socket: &UdpSocket,
        destination: SocketAddr,
        bytes: &[u8],
    ) -> io::Result<usize> {
        match &self.peers {
            Peers::Connected(peer) if *peer == destination => socket.try_send(bytes),
            Peers::Connected(_) => Err(io::ErrorKind::PermissionDenied.into()),
            #[cfg(feature = "transport-xhttp-h3")]
            Peers::Hopping => socket.try_send_to(bytes, destination),
            #[cfg(feature = "transport-xhttp-h3")]
            Peers::Transmit { peers, peer } if *peer == destination => {
                match peers.with_peer(destination, || socket.try_send_to(bytes, destination)) {
                    Some(Err(error)) if shared_peer_error(&error) => Ok(bytes.len()),
                    Some(result) => result,
                    // An unregistered transmit is dropped locally so the root can continue serving other peers.
                    None => Ok(bytes.len()),
                }
            }
            #[cfg(feature = "transport-xhttp-h3")]
            Peers::Receive(_) | Peers::Transmit { .. } => Ok(bytes.len()),
        }
    }

    fn permits_receive(&self, source: SocketAddr) -> bool {
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let _ = source;
        match &self.peers {
            Peers::Connected(_) => true,
            #[cfg(feature = "transport-xhttp-h3")]
            Peers::Hopping => true,
            #[cfg(feature = "transport-xhttp-h3")]
            Peers::Receive(peers) => peers.with_peer(source, || ()).is_some(),
            #[cfg(feature = "transport-xhttp-h3")]
            Peers::Transmit { peer, .. } => *peer == source,
        }
    }

    #[cfg(feature = "transport-xhttp-h3")]
    fn shares_peers(&self) -> bool {
        !matches!(self.peers, Peers::Connected(_) | Peers::Hopping)
    }

    #[cfg(feature = "transport-xhttp-h3")]
    fn scoped_send(&self) -> bool {
        matches!(self.peers, Peers::Transmit { .. })
    }

    fn commit(&self) -> Result<(), NetworkAdmissionError> {
        let mut established = self
            .established
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.authority
            .with_establishment_admission(Some(&self.lease), self.scope, || {
                *established = true;
            })
    }

    fn with_admission<T>(&self, io: impl FnOnce() -> T) -> Result<T, NetworkAdmissionError> {
        let established = self
            .established
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *established {
            drop(established);
            self.authority.with_path_lease_admission(&self.lease, io)
        } else {
            // Serialize this syscall against promotion so a newly established
            // connection cannot be fenced by a late poll of its old scope.
            self.authority
                .with_establishment_admission(Some(&self.lease), self.scope, io)
        }
    }
}

impl Socket {
    #[cfg(test)]
    pub(super) fn new(
        socket: OutboundSocket<UdpSocket>,
        protection: PacketProtection,
        carrier: Option<UdpClientCarrier>,
    ) -> Arc<Self> {
        Self::new_with_udp_noise(socket, protection, carrier, None, None)
    }

    pub(super) fn new_with_udp_noise(
        socket: OutboundSocket<UdpSocket>,
        protection: PacketProtection,
        carrier: Option<UdpClientCarrier>,
        udp_noise: Option<crate::anti_dpi::UdpNoiseSender>,
        guard: Option<SocketCloseGuard>,
    ) -> Arc<Self> {
        Arc::new(Self {
            udp: Arc::new(OwnedUdpSocket {
                socket,
                _guard: guard,
            }),
            protection,
            carrier,
            udp_noise: udp_noise.map(|sender| {
                Mutex::new(SocketUdpNoise {
                    sender,
                    pending: VecDeque::new(),
                })
            }),
        })
    }

    pub(super) fn publish_lease(&self) -> Result<(), NetworkAdmissionError> {
        let Some(carrier) = self.carrier.as_ref() else {
            return Err(NetworkAdmissionError::Stopped);
        };
        carrier.commit()
    }

    #[cfg(all(test, feature = "transport-xhttp-h3"))]
    pub(super) fn scoped_transmitter(
        &self,
        peer: SocketAddr,
        scope: Option<ResolverScope>,
    ) -> io::Result<Arc<Self>> {
        self.scoped_transmitter_with_udp_noise(peer, scope, None)
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(super) fn scoped_transmitter_with_udp_noise(
        &self,
        peer: SocketAddr,
        scope: Option<ResolverScope>,
        udp_noise_plan: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
    ) -> io::Result<Arc<Self>> {
        let Some(carrier) = self.carrier.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared UDP receiver carrier missing",
            ));
        };
        let Peers::Receive(peers) = &carrier.peers else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "per-connection send adapters require a shared UDP receiver",
            ));
        };
        Ok(Arc::new(Self {
            udp: Arc::clone(&self.udp),
            protection: self.protection.clone(),
            carrier: Some(UdpClientCarrier {
                peers: Peers::Transmit {
                    peers: peers.clone(),
                    peer,
                },
                authority: carrier.authority.clone(),
                lease: carrier.lease.clone(),
                scope,
                established: Mutex::new(false),
            }),
            udp_noise: udp_noise_plan.map(|plan| {
                Mutex::new(SocketUdpNoise {
                    sender: crate::anti_dpi::UdpNoiseSender::new(plan),
                    pending: VecDeque::new(),
                })
            }),
        }))
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(super) async fn emit_initial_udp_noise_async(
        &self,
        destination: SocketAddr,
        deadline: Instant,
        cancel: &weneed_reality_server_flight::CancellationToken,
    ) -> Result<(), crate::PlatformNetworkError> {
        let packets = {
            let Some(noise_lock) = &self.udp_noise else {
                return Ok(());
            };
            let mut state = noise_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state
                .sender
                .collect_due_noise_packets_with_delays(destination.ip(), Instant::now())
        };
        if packets.is_empty() {
            return Ok(());
        }
        for (pkt, delay_ms) in packets {
            loop {
                if cancel.is_cancelled() {
                    return Err(crate::PlatformNetworkError::Connect {
                        kind: io::ErrorKind::Interrupted.into(),
                    });
                }
                if Instant::now() >= deadline {
                    return Err(crate::PlatformNetworkError::Connect {
                        kind: io::ErrorKind::TimedOut.into(),
                    });
                }
                match self.send_raw_datagram(destination, &pkt) {
                    Ok(()) => break,
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => {
                                return Err(crate::PlatformNetworkError::Connect {
                                    kind: io::ErrorKind::Interrupted.into(),
                                });
                            }
                            () = tokio::time::sleep_until(deadline.into()) => {
                                return Err(crate::PlatformNetworkError::Connect {
                                    kind: io::ErrorKind::TimedOut.into(),
                                });
                            }
                            res = self.udp.writable() => {
                                if let Err(error) = res {
                                    return Err(crate::PlatformNetworkError::Connect {
                                        kind: crate::PlatformIoErrorKind::from_io_error(&error),
                                    });
                                }
                            }
                        }
                    }
                    Err(err) => {
                        return Err(crate::PlatformNetworkError::Connect {
                            kind: crate::PlatformIoErrorKind::from_io_error(&err),
                        });
                    }
                }
            }
            if delay_ms > 0 {
                let wake = Instant::now() + Duration::from_millis(delay_ms);
                let sleep_target = wake.min(deadline);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(crate::PlatformNetworkError::Connect {
                            kind: io::ErrorKind::Interrupted.into(),
                        });
                    }
                    () = tokio::time::sleep_until(sleep_target.into()) => {}
                }
            }
        }
        if let Some(noise_lock) = &self.udp_noise {
            let mut state = noise_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.sender.record_app_activity_at(Instant::now());
        }
        Ok(())
    }

    fn send_raw_datagram(&self, destination: SocketAddr, bytes: &[u8]) -> io::Result<()> {
        let Poll::Ready(result) = self.admitted(NetworkTransportOperation::Write, || {
            Poll::Ready(match &self.carrier {
                Some(carrier) => carrier.try_send(&self.udp, destination, bytes),
                None => self.udp.try_send_to(bytes, destination),
            })
        }) else {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        };
        #[cfg(feature = "transport-xhttp-h3")]
        if self
            .carrier
            .as_ref()
            .is_some_and(UdpClientCarrier::scoped_send)
            && result
                .as_ref()
                .err()
                .and_then(io::Error::get_ref)
                .and_then(|error| error.downcast_ref::<NetworkAdmissionError>())
                == Some(&NetworkAdmissionError::StaleResolverScope)
        {
            // The candidate's scope watcher closes its QUIC connection. The shared socket stays live.
            return Ok(());
        }
        if result? != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    fn admitted<T>(
        &self,
        operation: NetworkTransportOperation,
        poll: impl FnOnce() -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let Some(carrier) = &self.carrier else {
            return poll();
        };
        match carrier.with_admission(poll) {
            Ok(result) => {
                if let Poll::Ready(Err(error)) = &result
                    && error.kind() != io::ErrorKind::WouldBlock
                {
                    carrier.lease.note_transport_error(
                        NetworkOwnerKind::QuicParent,
                        operation,
                        error.kind(),
                    );
                }
                result
            }
            Err(error) => {
                if carrier.lease.is_cancelled() {
                    carrier
                        .lease
                        .observe_cancellation(NetworkOwnerKind::QuicParent);
                }
                Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, error)))
            }
        }
    }

    fn read_one(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        self.admitted(NetworkTransportOperation::Read, || {
            let mut output = ReadBuf::new(buffer);
            self.udp
                .poll_recv_from(cx, &mut output)
                .map_ok(|peer| (output.filled().len(), peer))
        })
    }

    fn read_packet(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<Option<(usize, SocketAddr)>>> {
        if !self.protection.is_enabled() {
            return self.read_one(cx, buffer).map_ok(Some);
        }
        #[cfg(feature = "transport-quic")]
        let mut packet = [0u8; MAX_PROTECTED_DATAGRAM];
        #[cfg(not(feature = "transport-quic"))]
        let mut packet = [0u8; 2048];
        let (length, peer) = ready!(self.read_one(cx, &mut packet))?;
        let Some(raw) = packet.get_mut(..length) else {
            return Poll::Ready(Ok(None));
        };
        let Some(bytes) = self.protection.open_packet(raw) else {
            return Poll::Ready(Ok(None));
        };
        let Some(output) = buffer.get_mut(..bytes.len()) else {
            return Poll::Ready(Ok(None));
        };
        output.copy_from_slice(bytes);
        Poll::Ready(Ok(Some((bytes.len(), peer))))
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            socket: Arc::clone(&self.udp),
            future: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        debug_assert!(transmit.segment_size.is_none());
        if let Some(noise_lock) = &self.udp_noise {
            let mut state = noise_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.pending.is_empty() {
                let due = state
                    .sender
                    .collect_due_noise_packets(transmit.destination.ip(), Instant::now());
                state.pending.extend(due);
            }
            while let Some(noise_pkt) = state.pending.front() {
                self.send_raw_datagram(transmit.destination, noise_pkt)?;
                state.pending.pop_front();
            }
        }
        let sealed;
        let bytes = if self.protection.is_enabled() {
            sealed = self.protection.seal_packet(transmit.contents)?;
            &sealed
        } else {
            transmit.contents
        };
        self.send_raw_datagram(transmit.destination, bytes)?;
        if let Some(noise_lock) = &self.udp_noise {
            let mut state = noise_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.sender.record_app_activity_at(Instant::now());
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(first_buf), Some(first_meta)) = (buffers.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        // Discard invalid envelopes without handing empty datagrams to Quinn.
        // Yield after a bounded number so a burst cannot monopolize the driver.
        for _ in 0..16 {
            match ready!(self.read_packet(cx, first_buf)) {
                Ok(Some((len, addr)))
                    if self
                        .carrier
                        .as_ref()
                        .is_none_or(|carrier| carrier.permits_receive(addr)) =>
                {
                    *first_meta = RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Ok(Some(_) | None) => {}
                // ICMP errors on a shared socket lack a reliable per-connection identity.
                #[cfg(feature = "transport-xhttp-h3")]
                Err(error)
                    if self
                        .carrier
                        .as_ref()
                        .is_some_and(UdpClientCarrier::shares_peers)
                        && shared_peer_error(&error) => {}
                // Winsock reports a truncated datagram to recvfrom as WSAEMSGSIZE.
                #[cfg(windows)]
                Err(error) if error.raw_os_error() == Some(10040) => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }
}

/// Optional wrapper around `quinn`'s Tokio UDP socket enforcing `general.quic`
/// `gso` and `ecn` flags cleanly without unsafe code.
#[derive(Debug)]
pub struct QuicSocketFilter {
    inner: Arc<dyn AsyncUdpSocket>,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
}

impl AsyncUdpSocket for QuicSocketFilter {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.quic.ecn && self.quic.gso {
            self.inner.try_send(transmit)
        } else {
            let filtered = Transmit {
                destination: transmit.destination,
                ecn: if self.quic.ecn { transmit.ecn } else { None },
                contents: transmit.contents,
                segment_size: if self.quic.gso {
                    transmit.segment_size
                } else {
                    None
                },
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&filtered)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, buffers, meta))?;
        if !self.quic.ecn {
            for item in meta.iter_mut().take(count) {
                item.ecn = None;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.quic.gso {
            self.inner.max_transmit_segments()
        } else {
            1
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(feature = "transport-quic")]
#[derive(Debug)]
pub struct ProtectedAsyncUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    protection: PacketProtection,
}

#[cfg(feature = "transport-quic")]
impl ProtectedAsyncUdpSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, protection: PacketProtection) -> Arc<Self> {
        Arc::new(Self { inner, protection })
    }
}

#[cfg(feature = "transport-quic")]
impl AsyncUdpSocket for ProtectedAsyncUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if !self.protection.is_enabled() {
            return self.inner.try_send(transmit);
        }
        let step = transmit
            .segment_size
            .filter(|&s| s > 0 && s < transmit.contents.len())
            .unwrap_or(transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(step) {
            let sealed = self.protection.seal_packet(chunk)?;
            self.inner.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &sealed,
                segment_size: None,
                src_ip: transmit.src_ip,
            })?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if !self.protection.is_enabled() {
            return self.inner.poll_recv(cx, buffers, meta);
        }
        let batch = buffers.len().min(meta.len()).min(16);
        if batch == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut scratch = vec![[0u8; MAX_PROTECTED_DATAGRAM]; batch];
        let mut raw_meta = [RecvMeta {
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        }; 16];
        for _ in 0..16 {
            let mut raw_slices: Vec<IoSliceMut<'_>> = scratch
                .iter_mut()
                .map(|buf| IoSliceMut::new(buf))
                .collect();
            let Some(meta_slice) = raw_meta.get_mut(..batch) else {
                return Poll::Ready(Ok(0));
            };
            let count = ready!(self.inner.poll_recv(cx, &mut raw_slices, meta_slice))?;
            let mut out = 0usize;
            for (buf, item) in scratch.iter_mut().zip(meta_slice.iter()).take(count) {
                let Some(raw) = buf.get_mut(..item.len) else {
                    continue;
                };
                let Some(decoded) = self.protection.open_packet(raw) else {
                    continue;
                };
                let (Some(dst_buf), Some(dst_meta)) = (buffers.get_mut(out), meta.get_mut(out))
                else {
                    break;
                };
                let Some(dst_slice) = dst_buf.get_mut(..decoded.len()) else {
                    continue;
                };
                dst_slice.copy_from_slice(decoded);
                *dst_meta = RecvMeta {
                    addr: item.addr,
                    len: decoded.len(),
                    stride: decoded.len(),
                    ecn: item.ecn,
                    dst_ip: item.dst_ip,
                };
                out += 1;
            }
            if out > 0 {
                return Poll::Ready(Ok(out));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.protection.is_enabled() {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Wraps a standard UDP socket into a Quinn [`AsyncUdpSocket`] honoring `general.quic` flags.
///
/// # Errors
/// Returns an I/O error if registering `socket` with Quinn's Tokio runtime fails.
pub fn wrap_std_udp_socket(
    socket: std::net::UdpSocket,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let wrapped = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket)?;
    Ok(wrap_abstract_udp_socket(wrapped, quic))
}

pub fn wrap_abstract_udp_socket(
    inner: Arc<dyn AsyncUdpSocket>,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> Arc<dyn AsyncUdpSocket> {
    if quic.gso && quic.ecn {
        inner
    } else {
        Arc::new(QuicSocketFilter { inner, quic })
    }
}

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
fn wrap_hopping_udp_socket(
    prepared: crate::platform_network::PreparedUdpSocket,
    authority: NetworkAuthority,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    guard: Option<SocketCloseGuard>,
) -> Result<(Arc<dyn AsyncUdpSocket>, PathLease), crate::PlatformNetworkError> {
    let (udp, lease, udp_noise, _) = prepared.register()?.into_parts_with_sync_udp_noise();
    let carrier = UdpClientCarrier::new_hopping(authority, lease.clone(), None, true);
    let wrapped = Socket::new_with_udp_noise(
        udp,
        PacketProtection::unwrapped(),
        Some(carrier),
        udp_noise,
        guard,
    );
    Ok((wrap_abstract_udp_socket(wrapped, quic), lease))
}

/// Wraps a prepared platform UDP socket for Hysteria2 QUIC hopping and UDP noise emission.
///
/// # Errors
/// Returns [`crate::PlatformNetworkError`] if registering the prepared socket fails.
#[cfg(feature = "transport-hysteria2")]
pub fn wrap_hysteria2_udp_socket(
    prepared: crate::platform_network::PreparedUdpSocket,
    authority: NetworkAuthority,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> Result<(Arc<dyn AsyncUdpSocket>, PathLease), crate::PlatformNetworkError> {
    wrap_hopping_udp_socket(prepared, authority, quic, None)
}

#[cfg(feature = "transport-hysteria2")]
pub(crate) fn wrap_hysteria2_udp_socket_tracked(
    prepared: crate::platform_network::PreparedUdpSocket,
    authority: NetworkAuthority,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    tracker: &SocketTracker,
) -> Result<(Arc<dyn AsyncUdpSocket>, PathLease), crate::PlatformNetworkError> {
    wrap_hopping_udp_socket(prepared, authority, quic, Some(tracker.guard()))
}

/// Wraps a prepared platform UDP socket for TUIC QUIC hopping and UDP noise emission.
///
/// # Errors
/// Returns [`crate::PlatformNetworkError`] if registering the prepared socket fails.
#[cfg(feature = "transport-tuic")]
pub fn wrap_tuic_udp_socket(
    prepared: crate::platform_network::PreparedUdpSocket,
    authority: NetworkAuthority,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
) -> Result<(Arc<dyn AsyncUdpSocket>, PathLease), crate::PlatformNetworkError> {
    wrap_hopping_udp_socket(prepared, authority, quic, None)
}

#[cfg(feature = "transport-tuic")]
pub(crate) fn wrap_tuic_udp_socket_tracked(
    prepared: crate::platform_network::PreparedUdpSocket,
    authority: NetworkAuthority,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    tracker: &SocketTracker,
) -> Result<(Arc<dyn AsyncUdpSocket>, PathLease), crate::PlatformNetworkError> {
    wrap_hopping_udp_socket(prepared, authority, quic, Some(tracker.guard()))
}

#[cfg(feature = "transport-xhttp-h3")]
fn shared_peer_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
    )
}

type WritableFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct Writable {
    socket: Arc<OwnedUdpSocket>,
    future: Option<WritableFuture>,
}

impl std::fmt::Debug for Writable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Writable").finish_non_exhaustive()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let socket = Arc::clone(&self.socket);
        let future = self
            .future
            .get_or_insert_with(|| Box::pin(async move { socket.writable().await }));
        let result = ready!(future.as_mut().poll(cx));
        self.future = None;
        Poll::Ready(result)
    }
}

#[cfg(all(test, feature = "transport-xhttp-h3"))]
mod tests {
    use super::*;
    use crate::{NetworkPath, NetworkSourceSnapshot, PathId};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    #[tokio::test]
    async fn stale_handshake_transmitter_leaves_an_authenticated_peer_on_the_shared_socket() {
        let authority = NetworkAuthority::default();
        let snapshot = |view| NetworkSourceSnapshot {
            source_epoch: 10,
            accepted_sequence: view,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(
                PathId(1),
                Some(Ipv4Addr::LOCALHOST.into()),
            )],
            resolver_view: view,
        };
        assert!(authority.apply_snapshot(snapshot(1)).unwrap().accepted);
        let scope = authority.resolver_scope();
        let candidate = authority.begin_candidate_scoped(Some(scope)).unwrap();
        let lease = authority.commit_candidate(candidate).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = peer.local_addr().unwrap();
        let peers = SharedPeers::default();
        let _registered = peers.register(address);
        let datagrams = Socket::new(
            OutboundSocket::new(
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
                None,
            ),
            PacketProtection::unwrapped(),
            Some(UdpClientCarrier::shared_receiver(
                peers,
                authority.clone(),
                lease,
            )),
        );
        let pending = datagrams.scoped_transmitter(address, Some(scope)).unwrap();
        let established = datagrams.scoped_transmitter(address, Some(scope)).unwrap();
        established.publish_lease().unwrap();

        assert!(authority.apply_snapshot(snapshot(2)).unwrap().accepted);
        assert_eq!(
            authority.publish_resolution(scope, ()),
            Err(NetworkAdmissionError::StaleResolverScope)
        );
        datagrams.udp.writable().await.unwrap();
        for (socket, contents) in [
            (&pending, b"stale".as_slice()),
            (&established, b"live".as_slice()),
        ] {
            socket
                .try_send(&Transmit {
                    destination: address,
                    ecn: None,
                    contents,
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap();
        }
        let mut received = [0; 16];
        let (count, source) =
            tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut received))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(source, datagrams.local_addr().unwrap());
        assert_eq!(&received[..count], b"live");
        assert!(
            tokio::time::timeout(Duration::from_millis(25), peer.recv_from(&mut received))
                .await
                .is_err()
        );
    }

    fn make_noise_plan(marker: &[u8], reset_secs: u64) -> Arc<weneed_routing_core::UdpNoisePlan> {
        Arc::new(weneed_routing_core::UdpNoisePlan {
            enabled: true,
            packets: vec![weneed_routing_core::UdpNoisePacketPlan {
                kind: weneed_routing_core::UdpNoisePayloadKind::Bytes(Box::from(marker)),
                delay_ms: weneed_routing_core::InclusiveRangeU64 { min: 0, max: 0 },
                apply_to: weneed_routing_core::UdpNoiseApplyTo::Both,
            }]
            .into_boxed_slice(),
            reset_secs: weneed_routing_core::InclusiveRangeU64 {
                min: reset_secs,
                max: reset_secs,
            },
        })
    }

    #[tokio::test]
    async fn xmux_shared_socket_emits_initial_udp_noise_before_first_packet() {
        let authority = NetworkAuthority::default();
        let scope = authority.resolver_scope();
        let candidate = authority.begin_candidate_scoped(Some(scope)).unwrap();
        let lease = authority.commit_candidate(candidate).unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = peer.local_addr().unwrap();
        let peers = SharedPeers::default();
        let _registered = peers.register(address);
        let shared = Socket::new(
            OutboundSocket::new(
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
                None,
            ),
            PacketProtection::unwrapped(),
            Some(UdpClientCarrier::shared_receiver(
                peers,
                authority.clone(),
                lease,
            )),
        );
        shared.udp.writable().await.unwrap();

        // Positive (async pre-emit path used by XHTTP/H3 XMUX parent launch):
        let cancel = weneed_reality_server_flight::CancellationToken::new();
        let tx = shared
            .scoped_transmitter_with_udp_noise(
                address,
                Some(scope),
                Some(make_noise_plan(b"XMUX_PRE", 0)),
            )
            .unwrap();
        tx.emit_initial_udp_noise_async(address, Instant::now() + Duration::from_secs(2), &cancel)
            .await
            .unwrap();
        tx.try_send(&Transmit {
            destination: address,
            ecn: None,
            contents: b"H3_INIT_1",
            segment_size: None,
            src_ip: None,
        })
        .unwrap();

        let mut buf = [0u8; 64];
        let (n1, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n1], b"XMUX_PRE");
        let (n2, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2], b"H3_INIT_1");

        // Positive (sync fallback inside try_send if caller did not pre-emit):
        let tx_sync = shared
            .scoped_transmitter_with_udp_noise(
                address,
                Some(scope),
                Some(make_noise_plan(b"XMUX_SYNC", 0)),
            )
            .unwrap();
        tx_sync
            .try_send(&Transmit {
                destination: address,
                ecn: None,
                contents: b"H3_INIT_2",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let (n3, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n3], b"XMUX_SYNC");
        let (n4, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n4], b"H3_INIT_2");

        // Negative: without udpNoise plan, no noise precedes the QUIC packet.
        let tx_plain = shared
            .scoped_transmitter_with_udp_noise(address, Some(scope), None)
            .unwrap();
        tx_plain
            .try_send(&Transmit {
                destination: address,
                ecn: None,
                contents: b"H3_PLAIN",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let (n5, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n5], b"H3_PLAIN");
    }

    async fn prepare_hopping_socket_for_test(
        platform: &crate::PlatformNetwork,
        peer_addr: SocketAddr,
        cancel: &weneed_reality_server_flight::CancellationToken,
    ) -> Arc<Socket> {
        let mut prepared = platform
            .prepare_shared_quic_udp(
                crate::PlatformNetworkPurpose::VlessQuicUdp,
                peer_addr,
                None,
                Instant::now() + Duration::from_secs(5),
                cancel,
                None,
            )
            .unwrap();
        prepared.emit_initial_udp_noise().await.unwrap();
        let (udp, lease, udp_noise, _) = prepared
            .register()
            .unwrap()
            .into_parts_with_sync_udp_noise();
        let carrier = UdpClientCarrier::new_hopping(
            platform.network_authority().clone(),
            lease,
            None,
            true,
        );
        let sock = Socket::new_with_udp_noise(
            udp,
            PacketProtection::unwrapped(),
            Some(carrier),
            udp_noise,
            None,
        );
        sock.udp.writable().await.unwrap();
        sock
    }

    async fn recv_datagram_1s(peer: &UdpSocket) -> Vec<u8> {
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf[..n].to_vec()
    }

    async fn send_hopping_when_ready(
        sock: &Arc<crate::quic_shared::HoppingUdpSocket>,
        dest: SocketAddr,
        payload: &'static [u8],
    ) {
        for _ in 0..100 {
            match sock.try_send(&Transmit {
                destination: dest,
                ecn: None,
                contents: payload,
                segment_size: None,
                src_ip: None,
            }) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(e) => panic!("unexpected try_send error: {e}"),
            }
        }
        panic!("socket never became writable");
    }

    #[tokio::test]
    async fn quic_socket_emits_initial_unconnected_noise_and_reset_secs_idle_resend() {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let cancel = weneed_reality_server_flight::CancellationToken::new();

        // Positive: unconnected QUIC socket emits initial noise via send_to and resends after resetSecs idle.
        let dial = weneed_platform_net::platform_network::OutboundDialConfig {
            udp_noise: Some((*make_noise_plan(b"QUIC_IDLE", 1)).clone()),
            ..weneed_platform_net::platform_network::OutboundDialConfig::default()
        };
        let platform = crate::PlatformNetwork::default().with_outbound_dial(dial);
        let sock = prepare_hopping_socket_for_test(&platform, peer_addr, &cancel).await;
        sock.try_send(&Transmit {
            destination: peer_addr,
            ecn: None,
            contents: b"QUIC_1",
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
        assert_eq!(recv_datagram_1s(&peer).await, b"QUIC_IDLE");
        assert_eq!(recv_datagram_1s(&peer).await, b"QUIC_1");

        // Wait past resetSecs=1s and send another packet -> must emit idle-reset noise before QUIC_2.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        sock.try_send(&Transmit {
            destination: peer_addr,
            ecn: None,
            contents: b"QUIC_2",
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
        assert_eq!(recv_datagram_1s(&peer).await, b"QUIC_IDLE");
        assert_eq!(recv_datagram_1s(&peer).await, b"QUIC_2");

        // Negative: resetSecs=0 must NOT resend after idle.
        let dial_no_reset = weneed_platform_net::platform_network::OutboundDialConfig {
            udp_noise: Some((*make_noise_plan(b"ONCE_ONLY", 0)).clone()),
            ..weneed_platform_net::platform_network::OutboundDialConfig::default()
        };
        let platform_no_reset = crate::PlatformNetwork::default().with_outbound_dial(dial_no_reset);
        let sock_nr = prepare_hopping_socket_for_test(&platform_no_reset, peer_addr, &cancel).await;
        assert_eq!(recv_datagram_1s(&peer).await, b"ONCE_ONLY");
        tokio::time::sleep(Duration::from_millis(1050)).await;
        sock_nr
            .try_send(&Transmit {
                destination: peer_addr,
                ecn: None,
                contents: b"QUIC_AFTER_IDLE",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        assert_eq!(recv_datagram_1s(&peer).await, b"QUIC_AFTER_IDLE");
    }

    #[tokio::test]
    async fn quic_hopping_subsequent_hop_emits_udp_noise_before_hop_datagram() {
        let peer1 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer2 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr1 = peer1.local_addr().unwrap();
        let addr2 = peer2.local_addr().unwrap();
        let cancel = weneed_reality_server_flight::CancellationToken::new();

        let dial = weneed_platform_net::platform_network::OutboundDialConfig {
            udp_noise: Some((*make_noise_plan(b"HOP_NOISE", 0)).clone()),
            ..weneed_platform_net::platform_network::OutboundDialConfig::default()
        };
        let platform = crate::PlatformNetwork::default().with_outbound_dial(dial);
        let authority = platform.network_authority().clone();
        let initial_sock: Arc<dyn AsyncUdpSocket> =
            prepare_hopping_socket_for_test(&platform, addr1, &cancel).await;

        let platform_hop = platform.clone();
        let cancel_hop = cancel.clone();
        let dialer: crate::quic_shared::HopDialFn = Arc::new(move |next_dest| {
            let plat = platform_hop.clone();
            let auth = authority.clone();
            let c = cancel_hop.clone();
            Box::pin(async move {
                let mut prep = plat
                    .prepare_shared_quic_udp(
                        crate::PlatformNetworkPurpose::VlessQuicUdp,
                        next_dest,
                        None,
                        Instant::now() + Duration::from_secs(5),
                        &c,
                        None,
                    )
                    .map_err(io::Error::other)?;
                prep.emit_initial_udp_noise()
                    .await
                    .map_err(io::Error::other)?;
                let (udp, lease, noise, _) = prep
                    .register()
                    .map_err(io::Error::other)?
                    .into_parts_with_sync_udp_noise();
                let sock: Arc<dyn AsyncUdpSocket> = Socket::new_with_udp_noise(
                    udp,
                    PacketProtection::unwrapped(),
                    Some(UdpClientCarrier::new_hopping(auth, lease, None, true)),
                    noise,
                    None,
                );
                Ok(sock)
            })
        });

        let hopping_plan = weneed_config_adapter::NativeQuicHoppingPlan {
            ports: Box::new([(addr2.port(), addr2.port())]),
            ips: Box::new([]),
            interval_secs: (1, 1),
        };
        let hopper = crate::quic_shared::HoppingUdpSocket::new(
            addr1,
            addr1,
            initial_sock,
            hopping_plan,
            dialer,
        );

        // Initial hop sends HOP_NOISE then PKT_HOP1 to peer1.
        send_hopping_when_ready(&hopper, addr1, b"PKT_HOP1").await;
        assert_eq!(recv_datagram_1s(&peer1).await, b"HOP_NOISE");
        assert_eq!(recv_datagram_1s(&peer1).await, b"PKT_HOP1");

        // Wait past 1s hop interval, trigger hop via try_send, and wait until destination switches to addr2.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        send_hopping_when_ready(&hopper, addr1, b"TRIGGER_HOP").await;
        let hop_deadline = Instant::now() + Duration::from_secs(2);
        while hopper.current_destination() != addr2 && Instant::now() < hop_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(hopper.current_destination(), addr2);

        // Subsequent hop must have emitted HOP_NOISE to peer2 strictly before PKT_HOP2!
        send_hopping_when_ready(&hopper, addr1, b"PKT_HOP2").await;
        assert_eq!(recv_datagram_1s(&peer2).await, b"HOP_NOISE");
        assert_eq!(recv_datagram_1s(&peer2).await, b"PKT_HOP2");
        hopper.mark_closed();

        // Negative: without udpNoise configured, subsequent hop sends datagram directly with no noise.
        let plain_platform = crate::PlatformNetwork::default();
        let plain_sock = prepare_hopping_socket_for_test(&plain_platform, addr2, &cancel).await;
        assert!(plain_sock.udp_noise.is_none());
        plain_sock
            .try_send(&Transmit {
                destination: addr2,
                ecn: None,
                contents: b"HOP_PLAIN",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        assert_eq!(recv_datagram_1s(&peer2).await, b"HOP_PLAIN");
    }
}
