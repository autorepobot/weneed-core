// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Outbound `dial.detour` hub, dialer, `quinn` `AsyncUdpSocket` bridge, and
//! `PlatformNetworkDetourExt` seam shared by `weneed-protocols` and `weneed-runtime`.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock, Weak};
use std::time::Instant;

use tokio::net::TcpStream;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host};

use crate::PlatformNetworkError;
use weneed_platform_net::platform_network::PlatformIoErrorKind;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_platform_net::platform_network::PlatformPolicyError;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{UdpDispatchError, UdpOpen};

#[cfg(feature = "experimental-vless-raw-async")]
#[must_use]
pub fn map_dispatch_error_to_platform(err: &crate::TcpDispatchError) -> PlatformNetworkError {
    match err {
        crate::TcpDispatchError::Cancelled => PlatformNetworkError::Cancelled,
        crate::TcpDispatchError::DeadlineExceeded => PlatformNetworkError::DeadlineExceeded,
        crate::TcpDispatchError::Platform(p) => *p,
        crate::TcpDispatchError::RouteRejected => PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::Denied,
        },
        _ => PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::ConnectionRefused,
        },
    }
}

#[cfg(feature = "udp-relay")]
#[must_use]
pub fn map_udp_error_to_platform(err: &UdpDispatchError) -> PlatformNetworkError {
    match err {
        UdpDispatchError::Platform(p) => *p,
        UdpDispatchError::Dispatch(d) => map_dispatch_error_to_platform(d),
        _ => PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::Other,
        },
    }
}

/// Boxed future returned by [`DetourBackend::connect_tcp_destination_locked`].
pub type DetourLockedTcpFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(TcpStream, usize), PlatformNetworkError>> + Send + 'a>>;

pub trait DetourBackend: Send + Sync {
    fn connect_tcp<'a>(
        &'a self,
        outbound_index: usize,
        target: SocketAddr,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<TcpStream, PlatformNetworkError>> + Send + 'a>>;

    fn connect_tcp_destination_locked(
        &self,
        outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> DetourLockedTcpFuture<'_> {
        Box::pin(async move {
            let Host::Ip(ip) = target.host() else {
                return Err(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::Other,
                });
            };
            let addr = SocketAddr::new(*ip, target.port());
            let stream = self
                .connect_tcp(outbound_index, addr, deadline, cancel)
                .await?;
            Ok((stream, outbound_index))
        })
    }

    #[cfg(feature = "udp-relay")]
    fn open_udp<'a>(
        &'a self,
        outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<UdpOpen, PlatformNetworkError>> + Send + 'a>>;
}

/// Weak-reference hub shared across all `PlatformNetwork` clones of one Core instance.
#[derive(Default)]
pub struct DetourHub {
    backend: RwLock<Option<Weak<dyn DetourBackend>>>,
    #[cfg(feature = "experimental-vless-raw-async")]
    wireguard_runtimes:
        RwLock<std::collections::HashMap<Box<str>, Weak<crate::wireguard::WireguardEndpointRuntime>>>,
}

impl std::fmt::Debug for DetourHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let installed = self
            .backend
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade)
            .is_some();
        let mut s = f.debug_struct("DetourHub");
        s.field("installed", &installed);
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let wg_count = self
                .wireguard_runtimes
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .filter(|w| w.strong_count() > 0)
                .count();
            s.field("wireguard_runtimes", &wg_count);
        }
        s.finish()
    }
}

impl DetourHub {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn install(&self, backend: &Arc<dyn DetourBackend>) {
        *self
            .backend
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::downgrade(backend));
    }

    #[must_use]
    pub fn upgrade(&self) -> Option<Arc<dyn DetourBackend>> {
        self.backend
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade)
    }

    /// Registers a live Core-owned `WireguardEndpointRuntime` by endpoint `tag` so internal
    /// detours (`dns.resolvers`, remote `ruleSets`, `certificates`, `general.api.ui`) reuse
    /// the canonical running `WireGuard` instance instead of creating unstarted duplicates.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn register_wireguard_runtime(
        &self,
        tag: impl Into<Box<str>>,
        runtime: &Arc<crate::wireguard::WireguardEndpointRuntime>,
    ) {
        let mut map = self
            .wireguard_runtimes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|_, weak| weak.strong_count() > 0);
        map.insert(tag.into(), Arc::downgrade(runtime));
    }

    /// Looks up a previously registered live `WireguardEndpointRuntime` for this Core instance.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn wireguard_runtime(
        &self,
        tag: &str,
    ) -> Option<Arc<crate::wireguard::WireguardEndpointRuntime>> {
        self.wireguard_runtimes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(tag)
            .and_then(Weak::upgrade)
    }
}

/// Per-outbound / per-DNS-server dial detour selector bound to one `outbound_index`.
#[derive(Clone, Debug)]
pub struct DetourDialer {
    outbound_index: usize,
    hub: Arc<DetourHub>,
}

impl DetourDialer {
    #[must_use]
    pub const fn new(outbound_index: usize, hub: Arc<DetourHub>) -> Self {
        Self {
            outbound_index,
            hub,
        }
    }

    #[must_use]
    pub const fn outbound_index(&self) -> usize {
        self.outbound_index
    }

    /// Connects TCP through the bound detour outbound.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformNetworkError`] if the detour hub is uninstalled or dialing fails.
    pub async fn connect_tcp(
        &self,
        target: SocketAddr,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TcpStream, PlatformNetworkError> {
        let Some(backend) = self.hub.upgrade() else {
            return Err(PlatformNetworkError::Cancelled);
        };
        backend
            .connect_tcp(self.outbound_index, target, deadline, cancel)
            .await
    }

    /// Connects a logical TCP destination through the bound detour outbound.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformNetworkError`] if the detour hub is uninstalled or dialing fails.
    pub async fn connect_tcp_destination(
        &self,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TcpStream, PlatformNetworkError> {
        self.connect_tcp_destination_locked(target, deadline, cancel)
            .await
            .map(|(stream, _)| stream)
    }

    /// Connects a logical TCP destination and returns the locked member outbound index.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformNetworkError`] if the detour hub is uninstalled or dialing fails.
    pub async fn connect_tcp_destination_locked(
        &self,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<(TcpStream, usize), PlatformNetworkError> {
        let Some(backend) = self.hub.upgrade() else {
            return Err(PlatformNetworkError::Cancelled);
        };
        backend
            .connect_tcp_destination_locked(self.outbound_index, target, deadline, cancel)
            .await
    }

    /// Opens a UDP association through the bound detour outbound.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformNetworkError`] if the detour hub is uninstalled or opening fails.
    #[cfg(feature = "udp-relay")]
    pub async fn open_udp(
        &self,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<UdpOpen, PlatformNetworkError> {
        self.open_udp_on_member(self.outbound_index, target, deadline, cancel)
            .await
    }

    /// Opens a UDP association on a specific detour member outbound index.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformNetworkError`] if the detour hub is uninstalled or opening fails.
    #[cfg(feature = "udp-relay")]
    pub async fn open_udp_on_member(
        &self,
        member_outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<UdpOpen, PlatformNetworkError> {
        let Some(backend) = self.hub.upgrade() else {
            return Err(PlatformNetworkError::Cancelled);
        };
        backend
            .open_udp(member_outbound_index, target, deadline, cancel)
            .await
    }

    /// Opens a `quinn` [`quinn::AsyncUdpSocket`] bridged through this detour outbound.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformNetworkError`] if lease admission, hub upgrade, or UDP open fails.
    #[cfg(all(
        feature = "udp-relay",
        any(
            feature = "transport-quic",
            feature = "transport-xhttp-h3",
            feature = "transport-hysteria2",
            feature = "transport-tuic",
            all(feature = "transport-nowhere", feature = "quic")
        )
    ))]
    pub async fn open_quinn_udp_socket(
        &self,
        initial_dest: SocketAddr,
        deadline: Instant,
        cancel: &CancellationToken,
        authority: crate::NetworkAuthority,
    ) -> Result<(Arc<dyn quinn::AsyncUdpSocket>, crate::PathLease), PlatformNetworkError> {
        self.open_quinn_udp_destination(
            Destination::new(
                weneed_routing_core::Network::Udp,
                Host::Ip(initial_dest.ip()),
                initial_dest.port(),
            ),
            initial_dest,
            deadline,
            cancel,
            authority,
        )
        .await
    }

    /// Opens a `quinn` [`quinn::AsyncUdpSocket`] for a logical UDP destination through this detour.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformNetworkError`] if lease admission, hub upgrade, or UDP open fails.
    #[cfg(all(
        feature = "udp-relay",
        any(
            feature = "transport-quic",
            feature = "transport-xhttp-h3",
            feature = "transport-hysteria2",
            feature = "transport-tuic",
            all(feature = "transport-nowhere", feature = "quic")
        )
    ))]
    pub async fn open_quinn_udp_destination(
        &self,
        initial_target: Destination,
        quinn_peer_addr: SocketAddr,
        deadline: Instant,
        cancel: &CancellationToken,
        authority: crate::NetworkAuthority,
    ) -> Result<(Arc<dyn quinn::AsyncUdpSocket>, crate::PathLease), PlatformNetworkError> {
        let candidate = authority
            .begin_candidate_scoped(None)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let lease = authority
            .commit_candidate(candidate)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let initial_host = initial_target.host().clone();
        let initial_open = self
            .open_udp(initial_target, deadline, cancel.clone())
            .await?;
        let locked_member = initial_open.outbound_index;
        let Some(backend) = self.hub.upgrade() else {
            return Err(PlatformNetworkError::Cancelled);
        };
        authority
            .publish_candidate(&lease)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let socket = quinn_detour::DetourQuinnUdpSocket::spawn(
            locked_member,
            backend,
            initial_host,
            quinn_peer_addr,
            initial_open,
            cancel.clone(),
        );
        Ok((socket, lease))
    }
}

#[cfg(all(
    feature = "udp-relay",
    any(
        feature = "transport-quic",
        feature = "transport-xhttp-h3",
        feature = "transport-hysteria2",
        feature = "transport-tuic",
        all(feature = "transport-nowhere", feature = "quic")
    )
))]
mod quinn_detour {
    use std::collections::{HashSet, VecDeque};
    use std::future::Future;
    use std::io::{self, IoSliceMut};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    use quinn::udp::{RecvMeta, Transmit};
    use quinn::{AsyncUdpSocket, UdpPoller};
    use tokio::sync::mpsc;
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{Destination, Host};

    use super::DetourBackend;
    use crate::udp_hooks::{RelaySet, UdpOpen};

    const MAX_QUEUE_LEN: usize = 256;

    #[derive(Default)]
    struct RecvQueue {
        packets: VecDeque<(SocketAddr, Vec<u8>)>,
        waker: Option<Waker>,
        closed: bool,
    }

    struct OutPacket {
        dst: SocketAddr,
        payload: Vec<u8>,
    }

    pub(super) struct DetourQuinnUdpSocket {
        local_addr: SocketAddr,
        tx: mpsc::Sender<OutPacket>,
        rx: Arc<Mutex<RecvQueue>>,
        stop: CancellationToken,
    }

    impl std::fmt::Debug for DetourQuinnUdpSocket {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("DetourQuinnUdpSocket")
                .field("local_addr", &self.local_addr)
                .finish_non_exhaustive()
        }
    }

    impl Drop for DetourQuinnUdpSocket {
        fn drop(&mut self) {
            self.stop.cancel();
        }
    }

    struct DetourPoller {
        tx: mpsc::Sender<OutPacket>,
        wait: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
    }

    impl std::fmt::Debug for DetourPoller {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("DetourPoller").finish_non_exhaustive()
        }
    }

    impl UdpPoller for DetourPoller {
        fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.tx.is_closed() {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
            if self.tx.capacity() > 0 {
                return Poll::Ready(Ok(()));
            }
            let this = self.get_mut();
            let tx = &this.tx;
            let wait = this.wait.get_or_insert_with(|| {
                let tx = tx.clone();
                Box::pin(async move {
                    let _ = tx.reserve().await;
                })
            });
            match wait.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    this.wait = None;
                    if this.tx.is_closed() {
                        Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
                    } else {
                        Poll::Ready(Ok(()))
                    }
                }
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl DetourQuinnUdpSocket {
        pub(super) fn spawn(
            outbound_index: usize,
            backend: Arc<dyn DetourBackend>,
            initial_host: Host,
            initial_dest: SocketAddr,
            initial_open: UdpOpen,
            parent_cancel: CancellationToken,
        ) -> Arc<dyn AsyncUdpSocket> {
            let (tx, mut rx_cmd) = mpsc::channel::<OutPacket>(MAX_QUEUE_LEN);
            let rx_queue = Arc::new(Mutex::new(RecvQueue::default()));
            let stop = CancellationToken::new();
            let local_addr = SocketAddr::new(
                match initial_dest {
                    SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    SocketAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                },
                0,
            );
            let rx_c = Arc::clone(&rx_queue);
            let stop_c = stop.clone();
            tokio::spawn(async move {
                let mut peers = RelaySet::new();
                let mut blackholes = HashSet::new();
                let start = |peers: &mut RelaySet<SocketAddr, Vec<u8>, ()>, blocked: &mut HashSet<_>,
                             peer, open: UdpOpen, first| {
                    let Some(conn) = open.connection else {
                        // Cache the drop decision without creating an idle worker.
                        blocked.insert(peer);
                        return;
                    };
                    let (tx, rx) = mpsc::channel(MAX_QUEUE_LEN);
                    if let Some(packet) = first && tx.try_send(packet).is_err() {
                        return;
                    }
                    let permit = open.stream;
                    let relay = run_peer_pump(
                        peer, conn, rx, Arc::clone(&rx_c), stop_c.clone(), parent_cancel.clone(),
                    );
                    peers.spawn(peer, tx, async move {
                        let _permit = permit;
                        relay.await;
                    });
                };
                start(&mut peers, &mut blackholes, initial_dest, initial_open, None);
                loop {
                    tokio::select! {
                        biased;
                        () = parent_cancel.cancelled() => break,
                        () = stop_c.cancelled() => break,
                        _ = peers.completed() => {}
                        pkt = rx_cmd.recv() => {
                            let Some(OutPacket { dst, payload }) = pkt else { break };
                            if blackholes.contains(&dst) {
                                continue;
                            }
                            let Some(payload) = peers.offer(dst, payload) else { continue };
                            let deadline = Instant::now() + Duration::from_secs(10);
                            let host = if dst.ip() == initial_dest.ip() {
                                initial_host.clone()
                            } else {
                                Host::Ip(dst.ip())
                            };
                            let target = Destination::new(
                                weneed_routing_core::Network::Udp,
                                host,
                                dst.port(),
                            );
                            let opened = tokio::select! {
                                biased;
                                () = parent_cancel.cancelled() => break,
                                () = stop_c.cancelled() => break,
                                result = backend.open_udp(outbound_index, target, deadline, stop_c.clone()) => result,
                            };
                            if let Ok(open) = opened {
                                start(&mut peers, &mut blackholes, dst, open, Some(payload));
                            }
                        }
                    }
                }
                stop_c.cancel();
                let wake = {
                    let mut guard = rx_c.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.closed = true;
                    guard.waker.take()
                };
                if let Some(waker) = wake {
                    waker.wake();
                }
                peers.drain(&parent_cancel).await;
            });
            Arc::new(Self {
                local_addr,
                tx,
                rx: rx_queue,
                stop,
            })
        }
    }

    async fn run_peer_pump(
        peer: SocketAddr,
        connection: crate::udp_hooks::UdpConnection,
        mut prx: mpsc::Receiver<Vec<u8>>,
        rx_queue: Arc<Mutex<RecvQueue>>,
        stop: CancellationToken,
        revoked: CancellationToken,
    ) {
        let (mut reader, mut writer) = connection.split();
        loop {
            tokio::select! {
                biased;
                () = revoked.cancelled() => return,
                () = stop.cancelled() => break,
                pkt = prx.recv() => {
                    let Some(pkt) = pkt else { break };
                    tokio::select! {
                        biased;
                        () = revoked.cancelled() => return,
                        () = stop.cancelled() => return,
                        result = writer.send(&pkt) => if result.is_err() { return },
                    }
                }
                res = reader.recv() => {
                    let Ok(pkt) = res else { break };
                    let wake = {
                        let mut guard = rx_queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if guard.closed { break }
                        if guard.packets.len() >= MAX_QUEUE_LEN {
                            guard.packets.pop_front();
                        }
                        guard.packets.push_back((peer, pkt));
                        guard.waker.take()
                    };
                    if let Some(waker) = wake {
                        waker.wake();
                    }
                }
            }
        }
        prx.close();
        drop(reader);
        writer.retire(&revoked).await;
    }

    impl AsyncUdpSocket for DetourQuinnUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(DetourPoller {
                tx: self.tx.clone(),
                wait: None,
            })
        }

        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            let segment = transmit
                .segment_size
                .filter(|&s| s > 0 && s < transmit.contents.len());
            let step = segment.unwrap_or(transmit.contents.len().max(1));
            for chunk in transmit.contents.chunks(step) {
                self.tx
                    .try_send(OutPacket {
                        dst: transmit.destination,
                        payload: chunk.to_vec(),
                    })
                    .map_err(|e| match e {
                        mpsc::error::TrySendError::Full(_) => {
                            io::Error::from(io::ErrorKind::WouldBlock)
                        }
                        mpsc::error::TrySendError::Closed(_) => {
                            io::Error::from(io::ErrorKind::BrokenPipe)
                        }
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
            let mut guard = self
                .rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.packets.is_empty() {
                if guard.closed {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                }
                guard.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let mut count = 0usize;
            while let (Some(buf), Some(slot)) = (buffers.get_mut(count), meta.get_mut(count)) {
                let Some((addr, data)) = guard.packets.pop_front() else {
                    break;
                };
                let Some(dst) = buf.get_mut(..data.len()) else {
                    continue;
                };
                dst.copy_from_slice(&data);
                *slot = RecvMeta {
                    addr,
                    len: data.len(),
                    stride: data.len(),
                    ecn: None,
                    dst_ip: None,
                };
                count += 1;
            }
            if count > 0 {
                Poll::Ready(Ok(count))
            } else {
                guard.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        fn max_transmit_segments(&self) -> usize {
            1
        }

        fn max_receive_segments(&self) -> usize {
            1
        }

        fn may_fragment(&self) -> bool {
            false
        }
    }

    #[cfg(test)]
    #[tokio::test]
    async fn only_a_live_parent_can_finish_the_quic_detour_association() {
        use crate::native_socks_transport::NativeFuture;
        use crate::udp_hooks::{ProtocolUdpReader, ProtocolUdpWriter, UdpConnection, UdpDispatchError};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Pending;
        impl ProtocolUdpReader for Pending {
            fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
                Box::pin(std::future::pending())
            }
        }
        struct Terminal(Arc<AtomicUsize>);
        impl ProtocolUdpWriter for Terminal {
            fn send<'a>(&'a mut self, _: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
                Box::pin(async { Err(UdpDispatchError::Unsupported) })
            }
            fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
                Box::pin(async { Err(UdpDispatchError::Wire) })
            }
            fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
                Box::pin(async { Err(UdpDispatchError::Wire) })
            }
            fn finish_association(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Ok(()) })
            }
        }
        for revoke in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let conn = UdpConnection::from_parts(
                Box::new(Pending),
                Box::new(Terminal(Arc::clone(&calls))),
                None,
                #[cfg(feature = "transport-mkcp")]
                None,
            );
            let (_sender, packets) = mpsc::channel(1);
            let owner = CancellationToken::new();
            let parent = CancellationToken::new();
            owner.cancel();
            if revoke {
                parent.cancel();
            }
            let task = run_peer_pump(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                conn,
                packets,
                Arc::default(),
                owner,
                parent,
            );
            tokio::time::timeout(Duration::from_secs(30), task).await.expect("driver exit");
            assert_eq!(calls.load(Ordering::Relaxed), usize::from(!revoke));
        }
    }
}

impl weneed_platform_net::hooks::PlatformDetourHub for DetourHub {
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }

    fn connect_tcp<'a>(
        &'a self,
        outbound_index: usize,
        target: SocketAddr,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<TcpStream, PlatformNetworkError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(backend) = self.upgrade() else {
                return Err(PlatformNetworkError::Cancelled);
            };
            backend
                .connect_tcp(outbound_index, target, deadline, cancel)
                .await
        })
    }

    fn connect_tcp_destination_locked<'a>(
        &'a self,
        outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(TcpStream, usize), PlatformNetworkError>> + Send + 'a>>
    {
        Box::pin(async move {
            let Some(backend) = self.upgrade() else {
                return Err(PlatformNetworkError::Cancelled);
            };
            backend
                .connect_tcp_destination_locked(outbound_index, target, deadline, cancel)
                .await
        })
    }
}

pub trait PlatformNetworkDetourExt: Sized {
    #[must_use]
    fn with_detour_hub(self, hub: Option<Arc<DetourHub>>) -> Self;
    fn detour_hub(&self) -> Option<Arc<DetourHub>>;
    fn detour_dialer(&self) -> Option<DetourDialer>;
}

impl PlatformNetworkDetourExt for crate::PlatformNetwork {
    fn with_detour_hub(self, hub: Option<Arc<DetourHub>>) -> Self {
        let dyn_hub = hub.map(|h| h as Arc<dyn weneed_platform_net::hooks::PlatformDetourHub>);
        self.with_platform_detour_hub(dyn_hub)
    }

    fn detour_hub(&self) -> Option<Arc<DetourHub>> {
        let hub = self.platform_detour_hub()?.clone();
        Arc::downcast::<DetourHub>(hub.as_any_arc()).ok()
    }

    fn detour_dialer(&self) -> Option<DetourDialer> {
        let index = self.detour_index()?;
        let hub = self.detour_hub()?;
        Some(DetourDialer::new(index, hub))
    }
}
