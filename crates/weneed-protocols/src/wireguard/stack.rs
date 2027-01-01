// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure user-space L3 <-> TCP/UDP/ICMP dual-stack (`"weneed"` default / `"smoltcp"` fallback)
//! for WireGuard endpoints.
//!
//! Never creates OS virtual adapters, never modifies host routing tables, and never
//! rewrites tunnel `settings.address` destinations to loopback (`127.0.0.1` / `::1`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant as DialInstant;
use weneed_config_adapter::{NativeTunStack, WireguardTcpCongestion};
use weneed_tun_tcp::smoltcp::iface::{
    Config as InterfaceConfig, Interface, PollResult, SocketHandle, SocketSet,
};
use weneed_tun_tcp::smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use weneed_tun_tcp::smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer, State as TcpState};
use weneed_tun_tcp::smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use weneed_tun_tcp::smoltcp::wire::{
    HardwareAddress, Icmpv4Message, Icmpv4Packet, Icmpv4Repr, Icmpv6Message, Icmpv6Packet,
    Icmpv6Repr, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Address,
    Ipv6Packet, Ipv6Repr, TcpPacket, UdpPacket, UdpRepr,
};

/// Default per-direction TCP socket buffer size (`512 KiB`, within the recommended `256 KiB - 1 MiB` window).
pub const DEFAULT_WG_TCP_BUFFER_BYTES: usize = 512 * 1024;
/// Default Tokio duplex bridge buffer per stream (`256 KiB`).
pub const DEFAULT_WG_STREAM_DUPLEX_BYTES: usize = 256 * 1024;
/// Default total buffer budget per WireGuard endpoint (`64 MiB`).
pub const DEFAULT_WG_MAX_TCP_BUFFER_BUDGET_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_WG_MAX_FLOWS: usize = 4096;
pub const DEFAULT_WG_MTU: usize = 1408;

// Keep zero disabled. Oversized intervals are still checked against
// flow.activity by the stack, without wrapping smoltcp's signed clock.
fn smol_idle_timeout(idle: Duration) -> Option<SmolDuration> {
    let micros = i64::try_from(idle.as_nanos().div_ceil(1_000)).ok()?;
    (micros != 0).then(|| SmolDuration::from_micros(micros.unsigned_abs()))
}

#[test]
fn smol_idle_timeout_distinguishes_disabled_and_fractional() {
    assert!(smol_idle_timeout(Duration::ZERO).is_none());
    assert_eq!(smol_idle_timeout(Duration::from_nanos(1)), Some(SmolDuration::from_micros(1)));
    assert_eq!(smol_idle_timeout(Duration::from_micros(1_250)), Some(SmolDuration::from_micros(1_250)));
    assert!(smol_idle_timeout(Duration::MAX).is_none());
}

/// NAT mapping/filtering mode applied when `acceptInbound: true` accepts peer UDP sessions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WgUdpNatMode {
    #[default]
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}

/// Configuration for [`WgVirtualStack`].
#[derive(Clone, Debug)]
pub struct WgStackConfig {
    /// Userspace L3<->L4 packet stack (`"weneed"` default, `"smoltcp"` fallback).
    pub stack: NativeTunStack,
    /// TCP congestion control algorithm for `stack: "weneed"` (`"bbr"` default, `"cubic"` opt-in).
    pub tcp_congestion: WireguardTcpCongestion,
    /// Hard memory ceiling (`general.limits.maxMemoryBytes`) enforced by `weneed-netstack`'s
    /// `MemoryGovernor` (`0` = platform default).
    pub max_memory_bytes: u64,
    pub addresses: Vec<(IpAddr, u8)>,
    pub mtu: usize,
    pub accept_inbound: bool,
    pub tcp_relay: bool,
    pub udp_relay: bool,
    pub icmp_relay: bool,
    pub tcp_buffer_bytes: usize,
    pub stream_duplex_bytes: usize,
    pub max_total_tcp_buffer_bytes: usize,
    pub max_flows: usize,
    pub max_udp_sessions: usize,
    pub udp_timeout: Option<Duration>,
    pub udp_nat_mode: WgUdpNatMode,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    /// When `true`, route ALL inbound ICMP Echo Requests (including those targeting local `addresses`)
    /// through `accepted.icmp` so `route.rules` decides allow/drop/hijack/local-reply explicitly.
    pub route_local_icmp: bool,
    #[cfg(test)]
    pub(crate) tcp_probe: Option<super::tcp_probe::Probe>,
}

impl Default for WgStackConfig {
    fn default() -> Self {
        Self {
            stack: NativeTunStack::Weneed,
            tcp_congestion: WireguardTcpCongestion::Bbr,
            max_memory_bytes: 0,
            addresses: Vec::new(),
            mtu: DEFAULT_WG_MTU,
            accept_inbound: false,
            tcp_relay: true,
            udp_relay: true,
            icmp_relay: true,
            tcp_buffer_bytes: DEFAULT_WG_TCP_BUFFER_BYTES,
            stream_duplex_bytes: DEFAULT_WG_STREAM_DUPLEX_BYTES,
            max_total_tcp_buffer_bytes: DEFAULT_WG_MAX_TCP_BUFFER_BUDGET_BYTES,
            max_flows: DEFAULT_WG_MAX_FLOWS,
            max_udp_sessions: 4096,
            udp_timeout: None,
            udp_nat_mode: WgUdpNatMode::EndpointIndependent,
            handshake_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(300),
            route_local_icmp: false,
            #[cfg(test)]
            tcp_probe: None,
        }
    }
}

enum WgTcpStreamInner {
    Smoltcp(DuplexStream),
    Weneed(Box<super::weneed_stack::WeneedWgTcpStream>),
}

/// Async TCP stream running inside the virtual WireGuard IP stack.
pub struct WgTcpStream {
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
    inner: WgTcpStreamInner,
}

impl WgTcpStream {
    pub(super) const fn from_smoltcp(
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        inner: DuplexStream,
    ) -> Self {
        Self {
            local_addr,
            peer_addr,
            inner: WgTcpStreamInner::Smoltcp(inner),
        }
    }

    pub(super) fn from_weneed(
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        inner: super::weneed_stack::WeneedWgTcpStream,
    ) -> Self {
        Self {
            local_addr,
            peer_addr,
            inner: WgTcpStreamInner::Weneed(Box::new(inner)),
        }
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            WgTcpStreamInner::Smoltcp(s) => Pin::new(s).poll_read(cx, buf),
            WgTcpStreamInner::Weneed(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            WgTcpStreamInner::Smoltcp(s) => Pin::new(s).poll_write(cx, buf),
            WgTcpStreamInner::Weneed(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.inner {
            WgTcpStreamInner::Smoltcp(s) => s.is_write_vectored(),
            WgTcpStreamInner::Weneed(s) => s.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            WgTcpStreamInner::Smoltcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            WgTcpStreamInner::Weneed(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            WgTcpStreamInner::Smoltcp(s) => Pin::new(s).poll_flush(cx),
            WgTcpStreamInner::Weneed(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            WgTcpStreamInner::Smoltcp(s) => Pin::new(s).poll_shutdown(cx),
            WgTcpStreamInner::Weneed(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Incoming UDP datagram delivered to an outbound [`WgUdpSocket`].
#[derive(Clone, Debug)]
pub struct WgUdpDatagram {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
}

mod udp_port;
use udp_port::WgUdpPortGuard;
pub(super) use udp_port::{EPHEMERAL_COUNT, FIRST_EPHEMERAL, PortReturns};

/// Outbound UDP reader half after splitting [`WgUdpSocket`].
pub struct WgUdpReader {
    rx: mpsc::Receiver<WgUdpDatagram>,
    _guard: Arc<WgUdpPortGuard>,
}

impl WgUdpReader {
    #[cfg(test)]
    fn release_and_observe(self) -> mpsc::Receiver<WgUdpDatagram> {
        self.rx
    }

    /// Receives the next return datagram from the tunnel.
    pub async fn recv_from(&mut self) -> Option<WgUdpDatagram> {
        self.rx.recv().await
    }
}

/// Outbound UDP writer half after splitting [`WgUdpSocket`].
#[derive(Clone)]
pub struct WgUdpWriter {
    port: u16,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    cmd_tx: mpsc::Sender<StackCmd>,
    stop_rx: watch::Receiver<bool>,
    notify: Arc<Notify>,
    guard: Arc<WgUdpPortGuard>,
}

impl WgUdpWriter {
    /// Sends a UDP payload into the WireGuard tunnel to `dst`.
    pub async fn send_to(&self, payload: Vec<u8>, dst: SocketAddr) -> io::Result<()> {
        let (ip, missing) = match dst {
            SocketAddr::V4(_) => (
                self.local_v4.map(IpAddr::V4),
                "WireGuard endpoint has no IPv4 tunnel address",
            ),
            SocketAddr::V6(_) => (
                self.local_v6.map(IpAddr::V6),
                "WireGuard endpoint has no IPv6 tunnel address",
            ),
        };
        let ip = ip.ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, missing))?;
        let src = SocketAddr::new(ip, self.port);
        udp_port::enqueue(
            &self.cmd_tx,
            &self.stop_rx,
            StackCmd::SendOutboundUdp {
                guard: Arc::clone(&self.guard),
                src,
                dst,
                payload,
            },
        )
        .await?;
        self.notify.notify_one();
        Ok(())
    }
}

/// Outbound UDP socket inside the virtual WireGuard stack.
pub struct WgUdpSocket {
    rx: mpsc::Receiver<WgUdpDatagram>,
    writer: WgUdpWriter,
}

impl WgUdpSocket {
    /// Splits this virtual UDP socket into independent read and write halves.
    #[must_use]
    pub fn into_split(self) -> (WgUdpReader, WgUdpWriter) {
        let reader = WgUdpReader {
            rx: self.rx,
            _guard: Arc::clone(&self.writer.guard),
        };
        (reader, self.writer)
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.writer.port
    }

    #[must_use]
    pub const fn local_v4(&self) -> Option<Ipv4Addr> {
        self.writer.local_v4
    }

    #[must_use]
    pub const fn local_v6(&self) -> Option<Ipv6Addr> {
        self.writer.local_v6
    }

    /// Sends a UDP payload into the WireGuard tunnel to `dst`.
    pub async fn send_to(&self, payload: Vec<u8>, dst: SocketAddr) -> io::Result<()> {
        self.writer.send_to(payload, dst).await
    }

    /// Receives the next return datagram from the tunnel.
    pub async fn recv_from(&mut self) -> Option<WgUdpDatagram> {
        self.rx.recv().await
    }
}

/// Accepted remote-initiated TCP flow (only emitted when `acceptInbound: true`).
pub struct AcceptedWgTcpFlow {
    pub peer_id: u32,
    pub source: SocketAddr,
    /// Original L3 destination preserved verbatim (never rewritten to `127.0.0.1` / `::1`).
    pub destination: SocketAddr,
    pub stream: WgTcpStream,
}

/// Cloneable reply sender split from [`AcceptedWgUdpFlow`].
#[derive(Clone)]
pub struct WgInboundUdpReply {
    outbound_tx: mpsc::Sender<InboundUdpReply>,
    notify: Arc<Notify>,
}

impl WgInboundUdpReply {
    /// Sends a UDP response packet back through the WireGuard tunnel to the peer.
    pub async fn send_reply(&self, from: SocketAddr, to: SocketAddr, payload: Vec<u8>) -> io::Result<()> {
        self.outbound_tx
            .send(InboundUdpReply {
                from,
                to,
                payload,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard stack stopped"))?;
        self.notify.notify_one();
        Ok(())
    }
}

/// Accepted remote-initiated UDP association (only emitted when `acceptInbound: true`).
pub struct AcceptedWgUdpFlow {
    pub peer_id: u32,
    pub source: SocketAddr,
    /// Original L3 destination preserved verbatim.
    pub initial_destination: SocketAddr,
    pub inbound_rx: mpsc::Receiver<WgUdpDatagram>,
    outbound_tx: mpsc::Sender<InboundUdpReply>,
    notify: Arc<Notify>,
}

impl AcceptedWgUdpFlow {
    /// Splits this accepted UDP flow into its datagram receiver and a cloneable reply handle.
    #[must_use]
    pub fn into_split(self) -> (mpsc::Receiver<WgUdpDatagram>, WgInboundUdpReply) {
        let reply = WgInboundUdpReply {
            outbound_tx: self.outbound_tx,
            notify: self.notify,
        };
        (self.inbound_rx, reply)
    }

    /// Sends a UDP response packet back through the WireGuard tunnel to the peer.
    pub async fn send_reply(&self, from: SocketAddr, to: SocketAddr, payload: Vec<u8>) -> io::Result<()> {
        self.outbound_tx
            .send(InboundUdpReply {
                from,
                to,
                payload,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard stack stopped"))?;
        self.notify.notify_one();
        Ok(())
    }
}

/// Accepted remote-initiated ICMP Echo Request targeting non-local destinations.
#[derive(Debug)]
pub struct AcceptedWgIcmpEcho {
    pub peer_id: u32,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub id: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
    pub dscp: Option<u8>,
}

pub(super) fn accepted_wg_udp_flow(
    peer_id: u32,
    source: SocketAddr,
    initial_destination: SocketAddr,
    inbound_rx: mpsc::Receiver<WgUdpDatagram>,
    outbound_tx: mpsc::Sender<InboundUdpReply>,
    notify: Arc<Notify>,
) -> AcceptedWgUdpFlow {
    AcceptedWgUdpFlow {
        peer_id,
        source,
        initial_destination,
        inbound_rx,
        outbound_tx,
        notify,
    }
}

#[derive(Clone, Debug)]
pub(super) struct InboundUdpReply {
    pub(super) from: SocketAddr,
    pub(super) to: SocketAddr,
    pub(super) payload: Vec<u8>,
}

/// Control channels returned when spawning [`WgVirtualStack`].
pub struct WgStackAcceptedReceivers {
    pub tcp: mpsc::Receiver<AcceptedWgTcpFlow>,
    pub udp: mpsc::Receiver<AcceptedWgUdpFlow>,
    pub icmp: mpsc::Receiver<AcceptedWgIcmpEcho>,
}

// The absolute dial deadline includes command queueing. The watchdog
// allows at most one fallback interval for a final asynchronous state
// snapshot and publication. Never start a fresh budget on a late wake.
pub(super) const CONNECT_FALLBACK_POLL_INTERVAL: Duration = Duration::from_millis(20);

pub(super) fn confirmation_limit(deadline: DialInstant) -> DialInstant {
    deadline
        .checked_add(CONNECT_FALLBACK_POLL_INTERVAL)
        .unwrap_or(deadline)
}

pub(super) fn stack_stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard stack stopped")
}

pub(super) fn connect_timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "WireGuard TCP connect timed out")
}

fn dial_deadline(
    start: DialInstant,
    timeout: Duration,
    handshake: Duration,
) -> io::Result<DialInstant> {
    let budget = if handshake.is_zero() {
        timeout
    } else {
        timeout.min(handshake)
    };
    start.checked_add(budget).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "WireGuard TCP connect deadline overflow",
        )
    })
}

/// Handle to control and dial through the user-space WireGuard virtual stack (`"weneed"` or `"smoltcp"`).
#[derive(Clone)]
pub struct WgVirtualStackHandle {
    config: Arc<WgStackConfig>,
    stop_rx: watch::Receiver<bool>,
    cmd_tx: mpsc::Sender<StackCmd>,
    ingress_tx: mpsc::Sender<(u32, Vec<u8>)>,
    cmd_notify: Arc<Notify>,
    ingress_notify: Arc<Notify>,
    weneed_telemetry: Option<Arc<super::weneed_stack::WeneedStackTelemetry>>,
}

pub struct WgVirtualStack {
    pub handle: WgVirtualStackHandle,
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl WgVirtualStack {
    pub(super) fn from_parts(
        handle: WgVirtualStackHandle,
        stop_tx: watch::Sender<bool>,
        task: JoinHandle<()>,
    ) -> Self {
        Self {
            handle,
            stop_tx,
            task: Some(task),
        }
    }

    /// Spawns the configured virtual network stack (`"weneed"` default or `"smoltcp"` fallback).
    ///
    /// `tunnel_egress_tx` receives cleartext IPv4/IPv6 packets ready to be encrypted
    /// and sent to the matching WireGuard peer via `AllowedIpsTable`.
    pub fn spawn(
        config: WgStackConfig,
        tunnel_egress_tx: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<(Self, WgStackAcceptedReceivers)> {
        match config.stack {
            NativeTunStack::Weneed => {
                super::weneed_stack::spawn_weneed_stack(config, tunnel_egress_tx)
            }
            NativeTunStack::Smoltcp => Ok(Self::spawn_smoltcp(config, tunnel_egress_tx)),
        }
    }

    fn spawn_smoltcp(
        config: WgStackConfig,
        tunnel_egress_tx: mpsc::Sender<Vec<u8>>,
    ) -> (Self, WgStackAcceptedReceivers) {
        let (cmd_tx, cmd_rx) = mpsc::channel(512);
        let (ingress_tx, ingress_rx) = mpsc::channel(2048);
        let (accepted_tcp_tx, accepted_tcp_rx) = mpsc::channel(256);
        let (accepted_udp_tx, accepted_udp_rx) = mpsc::channel(256);
        let (accepted_icmp_tx, accepted_icmp_rx) = mpsc::channel(256);
        let (stop_tx, stop_rx) = watch::channel(false);
        let notify = Arc::new(Notify::new());
        let cfg = Arc::new(config);

        let task = tokio::spawn(run_stack_actor(
            Arc::clone(&cfg),
            cmd_rx,
            ingress_rx,
            tunnel_egress_tx,
            accepted_tcp_tx,
            accepted_udp_tx,
            accepted_icmp_tx,
            stop_rx,
            Arc::clone(&notify),
        ));

        let handle = WgVirtualStackHandle::from_parts(
            cfg,
            cmd_tx,
            ingress_tx,
            Arc::clone(&notify),
            notify,
            stop_tx.subscribe(),
            None,
        );
        let receivers = WgStackAcceptedReceivers {
            tcp: accepted_tcp_rx,
            udp: accepted_udp_rx,
            icmp: accepted_icmp_rx,
        };
        (
            Self {
                handle,
                stop_tx,
                task: Some(task),
            },
            receivers,
        )
    }

    pub async fn stop(mut self) {
        let mut shutdown = super::shutdown::Shutdown::new(std::time::Duration::MAX);
        self.drain(&mut shutdown).await;
        if !shutdown.clean() {
            eprintln!("WireGuard stack worker failed during stop");
        }
    }

    pub(super) async fn drain(&mut self, shutdown: &mut super::shutdown::Shutdown) {
        self.stop_tx.send_replace(true);
        self.handle.cmd_notify.notify_waiters();
        self.handle.ingress_notify.notify_waiters();
        shutdown.join(&mut self.task).await;
    }
}

impl Drop for WgVirtualStack {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.handle.cmd_notify.notify_waiters();
        self.handle.ingress_notify.notify_waiters();
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
mod peer_revocation;
#[cfg(feature = "experimental-vless-raw-async")]
pub(super) use peer_revocation::PeerRevocation;

impl WgVirtualStackHandle {
    pub(super) fn from_parts(
        config: Arc<WgStackConfig>,
        cmd_tx: mpsc::Sender<StackCmd>,
        ingress_tx: mpsc::Sender<(u32, Vec<u8>)>,
        cmd_notify: Arc<Notify>,
        ingress_notify: Arc<Notify>,
        stop_rx: watch::Receiver<bool>,
        weneed_telemetry: Option<Arc<super::weneed_stack::WeneedStackTelemetry>>,
    ) -> Self {
        Self {
            config,
            stop_rx,
            cmd_tx,
            ingress_tx,
            cmd_notify,
            ingress_notify,
            weneed_telemetry,
        }
    }

    #[must_use]
    pub fn stack_kind(&self) -> NativeTunStack {
        self.config.stack
    }

    #[must_use]
    pub fn tcp_congestion(&self) -> WireguardTcpCongestion {
        self.config.tcp_congestion
    }

    /// Effective `weneed-netstack` congestion algorithm applied to `ShardedNetstack`
    /// (`None` when running on the `"smoltcp"` fallback stack).
    #[must_use]
    pub fn weneed_congestion_algorithm(
        &self,
    ) -> Option<weneed_netstack_proto::engine::CongestionAlgorithm> {
        self.weneed_telemetry
            .as_ref()
            .map(|telemetry| telemetry.congestion_algorithm())
    }

    /// Configured effective memory ceiling enforced by the stack (`MemoryGovernor` limit for
    /// `"weneed"`, or `max_total_tcp_buffer_bytes` for `"smoltcp"`).
    #[must_use]
    pub fn memory_budget_bytes(&self) -> usize {
        self.weneed_telemetry.as_ref().map_or(
            self.config.max_total_tcp_buffer_bytes,
            |telemetry| telemetry.memory_budget_bytes(),
        )
    }

    /// Live `(used, peak)` `MemoryGovernor` bytes for `"weneed"` (`(0, 0)` on `"smoltcp"`).
    #[must_use]
    pub fn memory_usage_snapshot(&self) -> (usize, usize) {
        self.weneed_telemetry
            .as_ref()
            .map_or((0, 0), |telemetry| telemetry.memory_usage_snapshot())
    }

    #[must_use]
    pub fn has_ipv4(&self) -> bool {
        self.config.addresses.iter().any(|(ip, _)| ip.is_ipv4())
    }

    #[must_use]
    pub fn has_ipv6(&self) -> bool {
        self.config.addresses.iter().any(|(ip, _)| ip.is_ipv6())
    }

    /// Feeds one decrypted L3 IP packet authenticated from `peer_id` into the virtual stack.
    pub async fn push_inbound_packet(&self, peer_id: u32, ip_packet: Vec<u8>) {
        if self.ingress_tx.send((peer_id, ip_packet)).await.is_ok() {
            self.ingress_notify.notify_one();
        }
    }

    /// Non-blocking ingress submit used inside tight receiver loops.
    #[must_use]
    pub fn try_push_inbound_packet(&self, peer_id: u32, ip_packet: Vec<u8>) -> bool {
        let ok = self.ingress_tx.try_send((peer_id, ip_packet)).is_ok();
        if ok {
            self.ingress_notify.notify_one();
        }
        ok
    }

    /// Immediately aborts all active inbound flows owned by `peer_id` upon peer disable/expiry/delete.
    pub async fn revoke_peer(&self, peer_id: u32) {
        let _ = self.cmd_tx.send(StackCmd::RevokePeer { peer_id }).await;
        self.cmd_notify.notify_one();
    }

    /// Dials an outbound TCP stream through the WireGuard tunnel.
    pub async fn dial_tcp(
        &self,
        dst: SocketAddr,
        connect_timeout: Duration,
    ) -> io::Result<WgTcpStream> {
        let mut stop = self.stop_rx.clone();
        if *stop.borrow() || self.cmd_tx.is_closed() {
            return Err(stack_stopped());
        }
        if !self.config.tcp_relay {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WireGuard endpoint has tcpRelay disabled",
            ));
        }
        let deadline = dial_deadline(
            DialInstant::now(),
            connect_timeout,
            self.config.handshake_timeout,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = StackCmd::DialTcp {
            dst,
            deadline,
            reply_tx,
        };
        let queued = tokio::select! {
            biased;
            _ = stop.changed() => return Err(stack_stopped()),
            () = tokio::time::sleep_until(deadline) => Err(connect_timed_out()),
            result = self.cmd_tx.send(cmd) => result.map_err(|_| stack_stopped()),
        };
        if *stop.borrow() || self.cmd_tx.is_closed() {
            return Err(stack_stopped());
        }
        queued?;
        self.cmd_notify.notify_one();

        // A stop may abort the backend task before it can publish a reply.
        // Check the watch value again after polling the response/watchdog.
        let result = tokio::select! {
            biased;
            _ = stop.changed() => return Err(stack_stopped()),
            response = reply_rx => response.unwrap_or_else(|_| {
                Err(io::Error::new(io::ErrorKind::ConnectionReset, "WireGuard TCP connect aborted"))
            }),
            () = tokio::time::sleep_until(confirmation_limit(deadline)) => Err(connect_timed_out()),
        };
        if *stop.borrow() || self.cmd_tx.is_closed() {
            return Err(stack_stopped());
        }
        result
    }

    /// Opens an outbound UDP association inside the WireGuard tunnel.
    pub async fn open_udp(&self) -> io::Result<WgUdpSocket> {
        if !self.config.udp_relay {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WireGuard endpoint has udpRelay disabled",
            ));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let mut stop = self.stop_rx.clone();
        udp_port::enqueue(&self.cmd_tx, &stop, StackCmd::OpenOutboundUdp { reply_tx }).await?;
        self.cmd_notify.notify_one();
        let binding = tokio::select! {
            biased;
            _ = stop.changed() => return Err(stack_stopped()),
            () = self.cmd_tx.closed() => return Err(stack_stopped()),
            result = reply_rx => result.map_err(|_| stack_stopped())?,
        };
        // Shutdown can win after the reply was queued but before it was claimed.
        if *stop.borrow() || self.cmd_tx.is_closed() {
            return Err(stack_stopped());
        }
        let (guard, local_v4, local_v6, rx) = binding?;
        let writer = WgUdpWriter {
            port: guard.port(),
            local_v4,
            local_v6,
            cmd_tx: self.cmd_tx.clone(),
            stop_rx: stop,
            notify: Arc::clone(&self.cmd_notify),
            guard: Arc::new(guard),
        };
        Ok(WgUdpSocket { rx, writer })
    }

    /// Sends one ICMPv4 or ICMPv6 Echo Request through the tunnel and awaits Echo Reply RTT.
    pub async fn ping(
        &self,
        dst: IpAddr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> io::Result<Duration> {
        if !self.config.icmp_relay {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WireGuard endpoint has icmpRelay disabled",
            ));
        }
        let started = Instant::now();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::SendIcmpEcho {
                dst,
                id,
                seq,
                payload,
                reply_tx,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard stack stopped"))?;
        self.cmd_notify.notify_one();
        match tokio::time::timeout(timeout, reply_rx).await {
            Ok(Ok(Ok(received_at))) => Ok(received_at.saturating_duration_since(started)),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ICMP echo cancelled",
            )),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ICMP echo timed out",
            )),
        }
    }

    /// Sends an unsolicited L3 ICMP Echo Reply back through the tunnel (e.g., when a routed ICMP handler answers).
    pub async fn send_raw_l3(&self, packet: Vec<u8>) -> io::Result<()> {
        self.cmd_tx
            .send(StackCmd::SendRawL3(packet))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard stack stopped"))?;
        self.cmd_notify.notify_one();
        Ok(())
    }

    /// Constructs and sends an ICMP Echo Reply L3 packet back through the tunnel.
    pub async fn send_icmp_echo_reply(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        id: u16,
        seq: u16,
        payload: &[u8],
    ) -> io::Result<()> {
        if !self.config.icmp_relay {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WireGuard endpoint has icmpRelay disabled",
            ));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::SendIcmpEchoReply {
                src_ip,
                dst_ip,
                id,
                seq,
                payload: payload.to_vec(),
                reply_tx,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard stack stopped"))?;
        self.cmd_notify.notify_one();
        reply_rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard stack stopped"))?
    }
}

pub(super) enum StackCmd {
    DialTcp {
        dst: SocketAddr,
        deadline: DialInstant,
        reply_tx: oneshot::Sender<io::Result<WgTcpStream>>,
    },
    OpenOutboundUdp {
        reply_tx: oneshot::Sender<
            io::Result<(
                WgUdpPortGuard,
                Option<Ipv4Addr>,
                Option<Ipv6Addr>,
                mpsc::Receiver<WgUdpDatagram>,
            )>,
        >,
    },
    SendOutboundUdp {
        // The separate release channel must not overtake an already queued send.
        guard: Arc<WgUdpPortGuard>,
        src: SocketAddr,
        dst: SocketAddr,
        payload: Vec<u8>,
    },
    SendIcmpEcho {
        dst: IpAddr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
        reply_tx: oneshot::Sender<io::Result<Instant>>,
    },
    SendIcmpEchoReply {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
        reply_tx: oneshot::Sender<io::Result<()>>,
    },
    SendRawL3(Vec<u8>),
    RevokePeer {
        peer_id: u32,
    },
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct FlowKey {
    pub(super) source: SocketAddr,
    pub(super) destination: SocketAddr,
}

impl FlowKey {
    fn matches_passive_socket(&self, socket: &TcpSocket<'_>) -> bool {
        let Some(remote) = socket.remote_endpoint() else {
            return false;
        };
        let Some(local) = socket.local_endpoint() else {
            return false;
        };
        ip_endpoint_to_socket(remote) == self.source
            && ip_endpoint_to_socket(local) == self.destination
    }
}

#[inline]
const fn socket_to_ip_endpoint(addr: SocketAddr) -> IpEndpoint {
    match addr {
        SocketAddr::V4(v4) => IpEndpoint::new(IpAddress::Ipv4(*v4.ip()), v4.port()),
        SocketAddr::V6(v6) => IpEndpoint::new(IpAddress::Ipv6(*v6.ip()), v6.port()),
    }
}

#[inline]
fn ip_endpoint_to_socket(ep: IpEndpoint) -> SocketAddr {
    match ep.addr {
        IpAddress::Ipv4(ip) => SocketAddr::V4(std::net::SocketAddrV4::new(ip, ep.port)),
        IpAddress::Ipv6(ip) => SocketAddr::V6(std::net::SocketAddrV6::new(ip, ep.port, 0, 0)),
    }
}

struct NotifyWaker(Arc<Notify>);

impl Wake for NotifyWaker {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

struct WgRxToken(Vec<u8>);

impl RxToken for WgRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct WgTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for WgTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

struct WgPacketDevice {
    mtu: usize,
    capacity: usize,
    input: Option<Vec<u8>>,
    output: VecDeque<Vec<u8>>,
}

impl Device for WgPacketDevice {
    type RxToken<'a> = WgRxToken;
    type TxToken<'a> = WgTxToken<'a>;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(WgRxToken, WgTxToken<'_>)> {
        if self.output.len() >= self.capacity {
            return None;
        }
        self.input
            .take()
            .map(|pkt| (WgRxToken(pkt), WgTxToken(&mut self.output)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<WgTxToken<'_>> {
        (self.output.len() < self.capacity).then_some(WgTxToken(&mut self.output))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TcpFlowRole {
    Client,
    Server,
}

#[derive(Default)]
struct TcpFlowEof {
    upload: bool,
    download: bool,
}

struct PendingDial {
    deadline: DialInstant,
    reply_tx: oneshot::Sender<io::Result<WgTcpStream>>,
}

struct TcpFlow {
    peer_id: Option<u32>,
    role: TcpFlowRole,
    key: FlowKey,
    socket: SocketHandle,
    bridge: DuplexStream,
    pending_accept: Option<DuplexStream>,
    pending_dial: Option<PendingDial>,
    accepted_notified: bool,
    eof: TcpFlowEof,
    aborted: bool,
    created: Instant,
    activity: Instant,
    buffer_cost: usize,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct WgUdpNatSessionKey {
    pub(super) peer_id: u32,
    pub(super) src: SocketAddr,
    pub(super) dst_ip: Option<IpAddr>,
    pub(super) dst_port: Option<u16>,
}

pub(super) struct InboundUdpSession {
    pub(super) tx: mpsc::Sender<WgUdpDatagram>,
    pub(super) last_active: Instant,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct PingKey {
    pub(super) remote_ip: IpAddr,
    pub(super) id: u16,
    pub(super) seq: u16,
}

struct StackEngine {
    cfg: Arc<WgStackConfig>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    local_ips: HashSet<IpAddr>,
    device: WgPacketDevice,
    interface: Interface,
    sockets: SocketSet<'static>,
    tcp_flows: BTreeMap<FlowKey, TcpFlow>,
    outbound_udp: HashMap<u16, mpsc::Sender<WgUdpDatagram>>,
    inbound_udp: HashMap<WgUdpNatSessionKey, InboundUdpSession>,
    pending_pings: HashMap<PingKey, (oneshot::Sender<io::Result<Instant>>, Instant)>,
    next_ephemeral_port: u16,
    allocated_tcp_bytes: usize,
    began: Instant,
    outbound_l3: mpsc::Sender<Vec<u8>>,
    accepted_tcp: mpsc::Sender<AcceptedWgTcpFlow>,
    accepted_udp: mpsc::Sender<AcceptedWgUdpFlow>,
    accepted_icmp: mpsc::Sender<AcceptedWgIcmpEcho>,
    inbound_udp_reply_tx: mpsc::Sender<InboundUdpReply>,
    notify: Arc<Notify>,
}

impl StackEngine {
    fn new(
        cfg: Arc<WgStackConfig>,
        outbound_l3: mpsc::Sender<Vec<u8>>,
        accepted_tcp: mpsc::Sender<AcceptedWgTcpFlow>,
        accepted_udp: mpsc::Sender<AcceptedWgUdpFlow>,
        accepted_icmp: mpsc::Sender<AcceptedWgIcmpEcho>,
        inbound_udp_reply_tx: mpsc::Sender<InboundUdpReply>,
        notify: Arc<Notify>,
    ) -> Self {
        let mut device = WgPacketDevice {
            mtu: cfg.mtu,
            capacity: 2048,
            input: None,
            output: VecDeque::new(),
        };
        let mut iface_cfg = InterfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = std::collections::hash_map::RandomState::new().hash_one(());
        let mut interface = Interface::new(iface_cfg, &mut device, SmolInstant::ZERO);

        let mut local_v4 = None;
        let mut local_v6 = None;
        let mut local_ips = HashSet::new();
        interface.update_ip_addrs(|addrs| {
            for &(ip, prefix) in &cfg.addresses {
                local_ips.insert(ip);
                match ip {
                    IpAddr::V4(v4) => {
                        if local_v4.is_none() {
                            local_v4 = Some(v4);
                        }
                        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(v4), prefix));
                    }
                    IpAddr::V6(v6) => {
                        if local_v6.is_none() {
                            local_v6 = Some(v6);
                        }
                        let _ = addrs.push(IpCidr::new(
                            IpAddress::Ipv6(Ipv6Address::from_bits(u128::from(v6))),
                            prefix,
                        ));
                    }
                }
            }
        });
        if let Some(gw4) = local_v4 {
            let _ = interface.routes_mut().add_default_ipv4_route(gw4);
        }
        if let Some(gw6) = local_v6 {
            let _ = interface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::from_bits(u128::from(gw6)));
        }
        // Only enable any_ip when accept_inbound is true; accept_inbound == false also drops
        // unsolicited packets before smoltcp sees them.
        interface.set_any_ip(cfg.accept_inbound);

        Self {
            cfg,
            local_v4,
            local_v6,
            local_ips,
            device,
            interface,
            sockets: SocketSet::new(Vec::new()),
            tcp_flows: BTreeMap::new(),
            outbound_udp: HashMap::new(),
            inbound_udp: HashMap::new(),
            pending_pings: HashMap::new(),
            next_ephemeral_port: FIRST_EPHEMERAL,
            allocated_tcp_bytes: 0,
            began: Instant::now(),
            outbound_l3,
            accepted_tcp,
            accepted_udp,
            accepted_icmp,
            inbound_udp_reply_tx,
            notify,
        }
    }

    #[inline]
    fn now_smol(&self) -> SmolInstant {
        SmolInstant::from_millis(i64::try_from(self.began.elapsed().as_millis()).unwrap_or(i64::MAX))
    }

    fn alloc_ephemeral_port(&mut self) -> io::Result<u16> {
        for _ in 0..EPHEMERAL_COUNT {
            let candidate = self.next_ephemeral_port;
            self.next_ephemeral_port = if self.next_ephemeral_port == u16::MAX {
                FIRST_EPHEMERAL
            } else {
                self.next_ephemeral_port + 1
            };
            let in_udp = self.outbound_udp.contains_key(&candidate);
            let in_tcp = self
                .tcp_flows
                .keys()
                .any(|k| k.source.port() == candidate || k.destination.port() == candidate);
            if !in_udp && !in_tcp {
                return Ok(candidate);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "exhausted WireGuard stack ephemeral ports",
        ))
    }

    fn local_ip_for(&self, dst: IpAddr) -> io::Result<IpAddr> {
        match dst {
            IpAddr::V4(_) => self.local_v4.map(IpAddr::V4).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard endpoint has no IPv4 address",
                )
            }),
            IpAddr::V6(_) => self.local_v6.map(IpAddr::V6).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard endpoint has no IPv6 address",
                )
            }),
        }
    }

    fn per_flow_buffer_cost(&self) -> usize {
        self.cfg
            .tcp_buffer_bytes
            .saturating_mul(2)
            .saturating_add(self.cfg.stream_duplex_bytes)
    }

    fn dial_tcp(
        &mut self,
        dst: SocketAddr,
        deadline: DialInstant,
        reply_tx: oneshot::Sender<io::Result<WgTcpStream>>,
    ) {
        if reply_tx.is_closed() {
            return;
        }
        if DialInstant::now() >= deadline {
            let _ = reply_tx.send(Err(connect_timed_out()));
            return;
        }
        let cost = self.per_flow_buffer_cost();
        if self.tcp_flows.len() >= self.cfg.max_flows
            || self.allocated_tcp_bytes.saturating_add(cost) > self.cfg.max_total_tcp_buffer_bytes
        {
            let _ = reply_tx.send(Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "WireGuard endpoint TCP flow/buffer budget exceeded",
            )));
            return;
        }
        let local_ip = match self.local_ip_for(dst.ip()) {
            Ok(ip) => ip,
            Err(e) => {
                let _ = reply_tx.send(Err(e));
                return;
            }
        };
        let port = match self.alloc_ephemeral_port() {
            Ok(p) => p,
            Err(e) => {
                let _ = reply_tx.send(Err(e));
                return;
            }
        };
        let src = SocketAddr::new(local_ip, port);
        let key = FlowKey {
            source: src,
            destination: dst,
        };
        let mut socket = TcpSocket::new(
            SocketBuffer::new(vec![0; self.cfg.tcp_buffer_bytes]),
            SocketBuffer::new(vec![0; self.cfg.tcp_buffer_bytes]),
        );
        socket.set_timeout(smol_idle_timeout(self.cfg.idle_timeout));
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        if let Err(e) = socket.connect(
            self.interface.context(),
            socket_to_ip_endpoint(dst),
            socket_to_ip_endpoint(src),
        ) {
            let _ = reply_tx.send(Err(io::Error::other(format!("{e:?}"))));
            return;
        }
        let handle = self.sockets.add(socket);
        let (bridge, app) = tokio::io::duplex(self.cfg.stream_duplex_bytes);
        self.allocated_tcp_bytes += cost;
        self.tcp_flows.insert(
            key,
            TcpFlow {
                peer_id: None,
                role: TcpFlowRole::Client,
                key,
                socket: handle,
                bridge,
                pending_accept: Some(app),
                pending_dial: Some(PendingDial { deadline, reply_tx }),
                accepted_notified: false,
                eof: TcpFlowEof::default(),
                aborted: false,
                created: Instant::now(),
                activity: Instant::now(),
                buffer_cost: cost,
            },
        );
    }

    fn handle_cmd(&mut self, cmd: StackCmd, ports: &mut PortReturns) {
        ports.before_command(&cmd, |port| {
            self.outbound_udp.remove(&port);
        });
        match cmd {
            StackCmd::DialTcp {
                dst,
                deadline,
                reply_tx,
            } => self.dial_tcp(dst, deadline, reply_tx),
            StackCmd::OpenOutboundUdp { reply_tx } => {
                let res = ports.allocate(|| self.alloc_ephemeral_port()).map(|guard| {
                    let (tx, rx) = mpsc::channel(256);
                    self.outbound_udp.insert(guard.port(), tx);
                    (guard, self.local_v4, self.local_v6, rx)
                });
                // An abandoned response returns the binding through its guard.
                drop(reply_tx.send(res));
            }
            StackCmd::SendOutboundUdp {
                guard,
                src,
                dst,
                payload,
            } => {
                if self.outbound_udp.contains_key(&guard.port())
                    && let Ok(pkt) = build_udp_ip_packet(src, dst, &payload, self.cfg.mtu)
                {
                    let _ = self.outbound_l3.try_send(pkt);
                }
            }
            StackCmd::SendIcmpEcho {
                dst,
                id,
                seq,
                payload,
                reply_tx,
            } => {
                let src = match self.local_ip_for(dst) {
                    Ok(ip) => ip,
                    Err(e) => {
                        let _ = reply_tx.send(Err(e));
                        return;
                    }
                };
                match build_icmp_echo_packet(src, dst, true, id, seq, &payload, self.cfg.mtu) {
                    Ok(pkt) => {
                        self.pending_pings
                            .insert(PingKey { remote_ip: dst, id, seq }, (reply_tx, Instant::now()));
                        let _ = self.outbound_l3.try_send(pkt);
                    }
                    Err(e) => {
                        let _ = reply_tx.send(Err(e));
                    }
                }
            }
            StackCmd::SendIcmpEchoReply {
                src_ip,
                dst_ip,
                id,
                seq,
                payload,
                reply_tx,
            } => {
                let res = build_icmp_echo_packet(
                    src_ip,
                    dst_ip,
                    false,
                    id,
                    seq,
                    &payload,
                    self.cfg.mtu,
                )
                .map(|pkt| {
                    let _ = self.outbound_l3.try_send(pkt);
                });
                let _ = reply_tx.send(res);
            }
            StackCmd::SendRawL3(pkt) => {
                let _ = self.outbound_l3.try_send(pkt);
            }
            StackCmd::RevokePeer { peer_id } => {
                self.inbound_udp.retain(|k, _| k.peer_id != peer_id);
                for flow in self.tcp_flows.values_mut() {
                    if flow.peer_id == Some(peer_id) {
                        flow.aborted = true;
                        self.sockets.get_mut::<TcpSocket>(flow.socket).abort();
                    }
                }
            }
        }
    }

    fn handle_inbound_packet(&mut self, peer_id: u32, packet: Vec<u8>) {
        if packet.len() > self.cfg.mtu || packet.is_empty() {
            return;
        }
        match inspect_l3_packet(&packet) {
            Some(L3Proto::Tcp {
                key,
                is_pure_syn,
            }) => {
                if !self.cfg.tcp_relay {
                    return;
                }
                let reverse = FlowKey {
                    source: key.destination,
                    destination: key.source,
                };
                let mut provisional_handle = None;
                let mut passive_owner = None;
                if let Some(flow) = self.tcp_flows.get_mut(&key) {
                    flow.activity = Instant::now();
                    if flow.role == TcpFlowRole::Server && !flow.accepted_notified {
                        passive_owner = Some(flow.socket);
                    }
                } else if let Some(flow) = self.tcp_flows.get_mut(&reverse) {
                    flow.activity = Instant::now();
                } else if is_pure_syn && self.cfg.accept_inbound {
                    let cost = self.per_flow_buffer_cost();
                    if self.tcp_flows.len() < self.cfg.max_flows
                        && self.allocated_tcp_bytes.saturating_add(cost)
                            <= self.cfg.max_total_tcp_buffer_bytes
                    {
                        let mut socket = TcpSocket::new(
                            SocketBuffer::new(vec![0; self.cfg.tcp_buffer_bytes]),
                            SocketBuffer::new(vec![0; self.cfg.tcp_buffer_bytes]),
                        );
                        socket.set_timeout(smol_idle_timeout(self.cfg.idle_timeout));
                        socket.set_ack_delay(None);
                        socket.set_nagle_enabled(false);
                        if socket
                            .listen(socket_to_ip_endpoint(key.destination))
                            .is_ok()
                        {
                            let handle = self.sockets.add(socket);
                            let (bridge, app) = tokio::io::duplex(self.cfg.stream_duplex_bytes);
                            self.allocated_tcp_bytes += cost;
                            self.tcp_flows.insert(
                                key,
                                TcpFlow {
                                    peer_id: Some(peer_id),
                                    role: TcpFlowRole::Server,
                                    key,
                                    socket: handle,
                                    bridge,
                                    pending_accept: Some(app),
                                    pending_dial: None,
                                    accepted_notified: false,
                                    eof: TcpFlowEof::default(),
                                    aborted: false,
                                    created: Instant::now(),
                                    activity: Instant::now(),
                                    buffer_cost: cost,
                                },
                            );
                            provisional_handle = Some(handle);
                        }
                    }
                } else {
                    // acceptInbound == false: drop unsolicited TCP packets/SYNs BEFORE smoltcp.
                    return;
                }

                self.device.input = Some(packet);
                let now = self.now_smol();
                self.interface
                    .poll_ingress_single(now, &mut self.device, &mut self.sockets);

                if let Some(handle) = provisional_handle {
                    let sock = self.sockets.get::<TcpSocket>(handle);
                    if (sock.state() != TcpState::SynReceived || !key.matches_passive_socket(sock))
                        && let Some(removed) = self.tcp_flows.remove(&key)
                    {
                        self.allocated_tcp_bytes =
                            self.allocated_tcp_bytes.saturating_sub(removed.buffer_cost);
                        self.sockets.remove(removed.socket);
                    }
                } else if let Some(handle) = passive_owner
                    && self.sockets.get::<TcpSocket>(handle).state() == TcpState::Listen
                    && let Some(removed) = self.tcp_flows.remove(&key)
                {
                    self.allocated_tcp_bytes =
                        self.allocated_tcp_bytes.saturating_sub(removed.buffer_cost);
                    self.sockets.remove(removed.socket);
                }
            }
            Some(L3Proto::Udp { src, dst, payload }) => {
                if !self.cfg.udp_relay {
                    return;
                }
                if self.local_ips.contains(&dst.ip())
                    && let Some(tx) = self.outbound_udp.get(&dst.port())
                {
                    let _ = tx.try_send(WgUdpDatagram {
                        src,
                        dst,
                        payload,
                    });
                    return;
                }
                if !self.cfg.accept_inbound {
                    return;
                }
                self.dispatch_inbound_udp(peer_id, src, dst, payload);
            }
            Some(L3Proto::IcmpEchoReply {
                src_ip,
                id,
                seq,
            }) => {
                if let Some((tx, _)) = self.pending_pings.remove(&PingKey {
                    remote_ip: src_ip,
                    id,
                    seq,
                }) {
                    let _ = tx.send(Ok(Instant::now()));
                }
            }
            Some(L3Proto::IcmpEchoRequest {
                src_ip,
                dst_ip,
                id,
                seq,
                payload,
                dscp,
            }) => {
                if !self.cfg.accept_inbound || !self.cfg.icmp_relay {
                    return;
                }
                if !self.cfg.route_local_icmp && self.local_ips.contains(&dst_ip) {
                    if let Ok(reply) =
                        build_icmp_echo_packet(dst_ip, src_ip, false, id, seq, &payload, self.cfg.mtu)
                    {
                        let _ = self.outbound_l3.try_send(reply);
                    }
                } else {
                    let _ = self.accepted_icmp.try_send(AcceptedWgIcmpEcho {
                        peer_id,
                        src_ip,
                        dst_ip,
                        id,
                        seq,
                        payload,
                        dscp,
                    });
                }
            }
            None => {}
        }
    }

    fn dispatch_inbound_udp(
        &mut self,
        peer_id: u32,
        src: SocketAddr,
        dst: SocketAddr,
        payload: Vec<u8>,
    ) {
        let session_key = match self.cfg.udp_nat_mode {
            WgUdpNatMode::EndpointIndependent => WgUdpNatSessionKey {
                peer_id,
                src,
                dst_ip: None,
                dst_port: None,
            },
            WgUdpNatMode::AddressDependent => WgUdpNatSessionKey {
                peer_id,
                src,
                dst_ip: Some(dst.ip()),
                dst_port: None,
            },
            WgUdpNatMode::AddressAndPortDependent => WgUdpNatSessionKey {
                peer_id,
                src,
                dst_ip: Some(dst.ip()),
                dst_port: Some(dst.port()),
            },
        };
        if let Some(sess) = self.inbound_udp.get_mut(&session_key) {
            sess.last_active = Instant::now();
            let _ = sess.tx.try_send(WgUdpDatagram { src, dst, payload });
            return;
        }
        if self.cfg.max_udp_sessions > 0 && self.inbound_udp.len() >= self.cfg.max_udp_sessions {
            return;
        }
        let (tx, rx) = mpsc::channel(256);
        let _ = tx.try_send(WgUdpDatagram { src, dst, payload });
        let accepted = AcceptedWgUdpFlow {
            peer_id,
            source: src,
            initial_destination: dst,
            inbound_rx: rx,
            outbound_tx: self.inbound_udp_reply_tx.clone(),
            notify: Arc::clone(&self.notify),
        };
        if self.accepted_udp.try_send(accepted).is_ok() {
            self.inbound_udp.insert(
                session_key,
                InboundUdpSession {
                    tx,
                    last_active: Instant::now(),
                },
            );
        }
    }

    fn step_tcp_and_egress(&mut self, cx: &mut Context<'_>) -> Option<DialInstant> {
        let mut next_dial = None;
        let mut to_remove = Vec::new();
        for (key, flow) in &mut self.tcp_flows {
            let sock = self.sockets.get_mut::<TcpSocket>(flow.socket);
            let established = matches!(
                sock.state(),
                TcpState::Established
                    | TcpState::CloseWait
                    | TcpState::FinWait1
                    | TcpState::FinWait2
                    | TcpState::Closing
                    | TcpState::LastAck
                    | TcpState::TimeWait
            );
            if flow.role == TcpFlowRole::Server && established && !flow.key.matches_passive_socket(sock) {
                flow.aborted = true;
                sock.abort();
            }
            // An established or explicitly closed socket wins at the boundary.
            // The configured relative handshake timer remains inbound-only.
            if let Some(dial) = &flow.pending_dial {
                if dial.reply_tx.is_closed() {
                    flow.pending_dial = None;
                    flow.aborted = true;
                    sock.abort();
                } else if !established && sock.state() != TcpState::Closed {
                    if DialInstant::now() >= dial.deadline {
                        if let Some(dial) = flow.pending_dial.take() {
                            let _ = dial.reply_tx.send(Err(connect_timed_out()));
                        }
                        flow.aborted = true;
                        sock.abort();
                    } else {
                        next_dial = Some(
                            next_dial.map_or(dial.deadline, |d: DialInstant| d.min(dial.deadline)),
                        );
                    }
                }
            }
            let handshake_expired = flow.role == TcpFlowRole::Server
                && !established
                && !self.cfg.handshake_timeout.is_zero()
                && flow.created.elapsed() >= self.cfg.handshake_timeout;
            let idle_expired = !self.cfg.idle_timeout.is_zero()
                && flow.activity.elapsed() >= self.cfg.idle_timeout;
            if !flow.aborted && (handshake_expired || idle_expired) {
                flow.aborted = true;
                sock.abort();
            }

            if !flow.aborted
                && established
                && !flow.accepted_notified
                && let Some(app) = flow.pending_accept.take()
            {
                if flow.role == TcpFlowRole::Client {
                    if let Some(PendingDial { reply_tx, .. }) = flow.pending_dial.take() {
                        let stream = WgTcpStream::from_smoltcp(
                            flow.key.source,
                            flow.key.destination,
                            app,
                        );
                        if reply_tx.send(Ok(stream)).is_ok() {
                            flow.accepted_notified = true;
                        } else {
                            flow.aborted = true;
                            sock.abort();
                        }
                    }
                } else if let Some(peer_id) = flow.peer_id {
                    let accepted = AcceptedWgTcpFlow {
                        peer_id,
                        source: flow.key.source,
                        destination: flow.key.destination,
                        stream: WgTcpStream::from_smoltcp(
                            flow.key.destination,
                            flow.key.source,
                            app,
                        ),
                    };
                    if self.accepted_tcp.try_send(accepted).is_ok() {
                        flow.accepted_notified = true;
                    } else {
                        flow.aborted = true;
                        sock.abort();
                    }
                }
            }

            if established && !flow.aborted {
                transfer_tcp(flow, sock, cx);
            }

            if sock.state() == TcpState::Closed {
                if let Some(PendingDial { reply_tx, .. }) = flow.pending_dial.take() {
                    let _ = reply_tx.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "WireGuard TCP connection reset or closed",
                    )));
                }
                to_remove.push(*key);
            }
        }

        let now = self.now_smol();
        for _ in 0..512 {
            if self.device.output.len() >= self.device.capacity {
                break;
            }
            if self
                .interface
                .poll_egress(now, &mut self.device, &mut self.sockets)
                == PollResult::None
            {
                break;
            }
        }

        for key in to_remove {
            let pending_reset = self
                .tcp_flows
                .get(&key)
                .is_some_and(|f| self.sockets.get::<TcpSocket>(f.socket).remote_endpoint().is_some());
            if !pending_reset && let Some(flow) = self.tcp_flows.remove(&key) {
                self.allocated_tcp_bytes =
                    self.allocated_tcp_bytes.saturating_sub(flow.buffer_cost);
                self.sockets.remove(flow.socket);
            }
        }

        if let Some(udp_timeout) = self.cfg.udp_timeout
            && !udp_timeout.is_zero()
        {
            self.inbound_udp
                .retain(|_, s| s.last_active.elapsed() < udp_timeout && !s.tx.is_closed());
        } else {
            self.inbound_udp.retain(|_, s| !s.tx.is_closed());
        }
        self.pending_pings
            .retain(|_, (_, at)| at.elapsed() < Duration::from_secs(30));
        next_dial
    }
}

fn transfer_tcp(flow: &mut TcpFlow, socket: &mut TcpSocket<'_>, cx: &mut Context<'_>) {
    for _ in 0..2 {
        if !socket.can_recv() || flow.eof.upload {
            break;
        }
        let mut failed = false;
        let mut wrote = 0usize;
        let _ = socket.recv(|bytes| match Pin::new(&mut flow.bridge).poll_write(cx, bytes) {
            Poll::Ready(Ok(n)) if n > 0 => {
                flow.activity = Instant::now();
                wrote = n;
                (n, ())
            }
            Poll::Pending => (0, ()),
            Poll::Ready(_) => {
                failed = true;
                (0, ())
            }
        });
        if failed {
            flow.aborted = true;
            socket.abort();
            return;
        }
        if wrote == 0 {
            break;
        }
    }
    if !socket.may_recv() && !flow.eof.upload {
        match Pin::new(&mut flow.bridge).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => flow.eof.upload = true,
            Poll::Ready(Err(_)) => {
                flow.aborted = true;
                socket.abort();
                return;
            }
            Poll::Pending => {}
        }
    }
    for _ in 0..2 {
        if !socket.can_send() || flow.eof.download {
            break;
        }
        let mut eof = false;
        let mut failed = false;
        let mut read_n = 0usize;
        let _ = socket.send(|bytes| {
            let mut rb = ReadBuf::new(bytes);
            match Pin::new(&mut flow.bridge).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        eof = true;
                    } else {
                        flow.activity = Instant::now();
                        read_n = n;
                    }
                    (n, ())
                }
                Poll::Pending => (0, ()),
                Poll::Ready(Err(_)) => {
                    failed = true;
                    (0, ())
                }
            }
        });
        if failed {
            flow.aborted = true;
            socket.abort();
            return;
        }
        if eof {
            flow.eof.download = true;
            socket.close();
            break;
        }
        if read_n == 0 {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments, reason = "actor owns independent stack channels")]
async fn run_stack_actor(
    cfg: Arc<WgStackConfig>,
    mut cmd_rx: mpsc::Receiver<StackCmd>,
    mut ingress_rx: mpsc::Receiver<(u32, Vec<u8>)>,
    outbound_l3: mpsc::Sender<Vec<u8>>,
    accepted_tcp: mpsc::Sender<AcceptedWgTcpFlow>,
    accepted_udp: mpsc::Sender<AcceptedWgUdpFlow>,
    accepted_icmp: mpsc::Sender<AcceptedWgIcmpEcho>,
    mut stop_rx: watch::Receiver<bool>,
    notify: Arc<Notify>,
) {
    let mut ports = PortReturns::new();
    let (inbound_udp_reply_tx, mut inbound_udp_reply_rx) = mpsc::channel::<InboundUdpReply>(512);
    let mut engine = StackEngine::new(
        cfg,
        outbound_l3,
        accepted_tcp,
        accepted_udp,
        accepted_icmp,
        inbound_udp_reply_tx,
        Arc::clone(&notify),
    );
    let waker: Waker = Arc::new(NotifyWaker(Arc::clone(&notify))).into();

    loop {
        if *stop_rx.borrow() {
            break;
        }
        for _ in 0..64 {
            match cmd_rx.try_recv() {
                Ok(cmd) => engine.handle_cmd(cmd, &mut ports),
                Err(_) => break,
            }
        }
        // Busy ingress may skip the select below. Retire completed sends
        // before classifying further packets for a local endpoint.
        ports.drain(|port| {
            engine.outbound_udp.remove(&port);
        });
        for _ in 0..64 {
            match inbound_udp_reply_rx.try_recv() {
                Ok(rep) => {
                    if let Ok(pkt) = build_udp_ip_packet(rep.from, rep.to, &rep.payload, engine.cfg.mtu) {
                        engine.device.output.push_back(pkt);
                    }
                }
                Err(_) => break,
            }
        }
        // Feed at most 2 inbound packets per step so smoltcp Cubic receives regular
        // ACK cadence instead of collapsing entire congestion bursts into 1 cumulative ACK.
        let mut had_more_ingress = false;
        for step in 0..2 {
            match ingress_rx.try_recv() {
                Ok((peer_id, pkt)) => {
                    engine.handle_inbound_packet(peer_id, pkt);
                    if step == 1 {
                        had_more_ingress = true;
                    }
                }
                Err(_) => break,
            }
        }

        let next_dial = {
            let mut cx = Context::from_waker(&waker);
            engine.step_tcp_and_egress(&mut cx)
        };
        while let Some(pkt) = engine.device.output.pop_front() {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => return,
                result = engine.outbound_l3.send(pkt) => if result.is_err() { return; },
            }
        }
        if had_more_ingress {
            continue;
        }

        let now = engine.now_smol();
        let delay = engine
            .interface
            .poll_delay(now, &engine.sockets)
            .map_or(Duration::from_millis(200), |d| {
                Duration::from_micros(d.total_micros()).clamp(Duration::from_micros(250), Duration::from_millis(200))
            });

        let wake = DialInstant::now() + delay;
        let wake = next_dial.map_or(wake, |deadline| deadline.min(wake));
        tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            () = notify.notified() => {}
            () = tokio::time::sleep_until(wake) => {}
            Some(port) = ports.next() => {
                engine.outbound_udp.remove(&port);
            }
            Some(cmd) = cmd_rx.recv() => {
                engine.handle_cmd(cmd, &mut ports);
            }
            Some((peer_id, pkt)) = ingress_rx.recv() => {
                ports.drain(|port| {
                    engine.outbound_udp.remove(&port);
                });
                engine.handle_inbound_packet(peer_id, pkt);
            }
            Some(rep) = inbound_udp_reply_rx.recv() => {
                if let Ok(pkt) = build_udp_ip_packet(rep.from, rep.to, &rep.payload, engine.cfg.mtu) {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => return,
                        result = engine.outbound_l3.send(pkt) => if result.is_err() { return; },
                    }
                }
            }
        }
    }
}

enum L3Proto {
    Tcp {
        key: FlowKey,
        is_pure_syn: bool,
    },
    Udp {
        src: SocketAddr,
        dst: SocketAddr,
        payload: Vec<u8>,
    },
    IcmpEchoRequest {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
        dscp: Option<u8>,
    },
    IcmpEchoReply {
        src_ip: IpAddr,
        id: u16,
        seq: u16,
    },
}

fn inspect_l3_packet(packet: &[u8]) -> Option<L3Proto> {
    let version = packet.first()? >> 4;
    match version {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if !ip.verify_checksum() {
                return None;
            }
            let src_ip = IpAddr::V4(ip.src_addr());
            let dst_ip = IpAddr::V4(ip.dst_addr());
            match ip.next_header() {
                IpProtocol::Tcp => {
                    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
                    if tcp.src_port() == 0 || tcp.dst_port() == 0 {
                        return None;
                    }
                    Some(L3Proto::Tcp {
                        key: FlowKey {
                            source: SocketAddr::new(src_ip, tcp.src_port()),
                            destination: SocketAddr::new(dst_ip, tcp.dst_port()),
                        },
                        is_pure_syn: tcp.syn() && !tcp.ack() && !tcp.rst(),
                    })
                }
                IpProtocol::Udp => {
                    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
                    let src_w = IpAddress::Ipv4(ip.src_addr());
                    let dst_w = IpAddress::Ipv4(ip.dst_addr());
                    if udp.checksum() != 0 && !udp.verify_checksum(&src_w, &dst_w) {
                        return None;
                    }
                    Some(L3Proto::Udp {
                        src: SocketAddr::new(src_ip, udp.src_port()),
                        dst: SocketAddr::new(dst_ip, udp.dst_port()),
                        payload: udp.payload().to_vec(),
                    })
                }
                IpProtocol::Icmp => {
                    let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
                    if !icmp.verify_checksum() {
                        return None;
                    }
                    match icmp.msg_type() {
                        Icmpv4Message::EchoRequest => Some(L3Proto::IcmpEchoRequest {
                            src_ip,
                            dst_ip,
                            id: icmp.echo_ident(),
                            seq: icmp.echo_seq_no(),
                            payload: icmp.data().to_vec(),
                            dscp: weneed_tun_tcp::extract_ip_dscp(packet),
                        }),
                        Icmpv4Message::EchoReply => Some(L3Proto::IcmpEchoReply {
                            src_ip,
                            id: icmp.echo_ident(),
                            seq: icmp.echo_seq_no(),
                        }),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            let src_ip = IpAddr::V6(ip.src_addr());
            let dst_ip = IpAddr::V6(ip.dst_addr());
            match ip.next_header() {
                IpProtocol::Tcp => {
                    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
                    if tcp.src_port() == 0 || tcp.dst_port() == 0 {
                        return None;
                    }
                    Some(L3Proto::Tcp {
                        key: FlowKey {
                            source: SocketAddr::new(src_ip, tcp.src_port()),
                            destination: SocketAddr::new(dst_ip, tcp.dst_port()),
                        },
                        is_pure_syn: tcp.syn() && !tcp.ack() && !tcp.rst(),
                    })
                }
                IpProtocol::Udp => {
                    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
                    let src_w = IpAddress::Ipv6(Ipv6Address::from_bits(u128::from(ip.src_addr())));
                    let dst_w = IpAddress::Ipv6(Ipv6Address::from_bits(u128::from(ip.dst_addr())));
                    if !udp.verify_checksum(&src_w, &dst_w) {
                        return None;
                    }
                    Some(L3Proto::Udp {
                        src: SocketAddr::new(src_ip, udp.src_port()),
                        dst: SocketAddr::new(dst_ip, udp.dst_port()),
                        payload: udp.payload().to_vec(),
                    })
                }
                IpProtocol::Icmpv6 => {
                    let icmp = Icmpv6Packet::new_checked(ip.payload()).ok()?;
                    let src_w = Ipv6Address::from_bits(u128::from(ip.src_addr()));
                    let dst_w = Ipv6Address::from_bits(u128::from(ip.dst_addr()));
                    if !icmp.verify_checksum(&src_w, &dst_w) {
                        return None;
                    }
                    match icmp.msg_type() {
                        Icmpv6Message::EchoRequest => Some(L3Proto::IcmpEchoRequest {
                            src_ip,
                            dst_ip,
                            id: icmp.echo_ident(),
                            seq: icmp.echo_seq_no(),
                            payload: icmp.payload().to_vec(),
                            dscp: weneed_tun_tcp::extract_ip_dscp(packet),
                        }),
                        Icmpv6Message::EchoReply => Some(L3Proto::IcmpEchoReply {
                            src_ip,
                            id: icmp.echo_ident(),
                            seq: icmp.echo_seq_no(),
                        }),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn build_udp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> io::Result<Vec<u8>> {
    let udp_len = 8 + payload.len();
    let caps = ChecksumCapabilities::default();
    match (src, dst) {
        (SocketAddr::V4(s4), SocketAddr::V4(d4)) => {
            let total = 20 + udp_len;
            if total > mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP payload exceeds WireGuard MTU",
                ));
            }
            let mut buf = vec![0u8; total];
            let (ip_buf, udp_buf) = buf.split_at_mut_checked(20).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP buffer shorter than IPv4 header",
                )
            })?;
            let src_ip = IpAddress::Ipv4(*s4.ip());
            let dst_ip = IpAddress::Ipv4(*d4.ip());
            let ip_repr = Ipv4Repr {
                src_addr: *s4.ip(),
                dst_addr: *d4.ip(),
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let mut ip_pkt = Ipv4Packet::new_unchecked(ip_buf);
            ip_repr.emit(&mut ip_pkt, &caps);
            let udp_repr = UdpRepr {
                src_port: s4.port(),
                dst_port: d4.port(),
            };
            let mut udp_pkt = UdpPacket::new_unchecked(udp_buf);
            udp_repr.emit(
                &mut udp_pkt,
                &src_ip,
                &dst_ip,
                payload.len(),
                |dst_buf| dst_buf.copy_from_slice(payload),
                &caps,
            );
            Ok(buf)
        }
        (SocketAddr::V6(s6), SocketAddr::V6(d6)) => {
            let total = 40 + udp_len;
            if total > mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP payload exceeds WireGuard MTU",
                ));
            }
            let mut buf = vec![0u8; total];
            let (ip_buf, udp_buf) = buf.split_at_mut_checked(40).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP buffer shorter than IPv6 header",
                )
            })?;
            let src_w = Ipv6Address::from_bits(u128::from(*s6.ip()));
            let dst_w = Ipv6Address::from_bits(u128::from(*d6.ip()));
            let src_ip = IpAddress::Ipv6(src_w);
            let dst_ip = IpAddress::Ipv6(dst_w);
            let ip_repr = Ipv6Repr {
                src_addr: src_w,
                dst_addr: dst_w,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let mut ip_pkt = Ipv6Packet::new_unchecked(ip_buf);
            ip_repr.emit(&mut ip_pkt);
            let udp_repr = UdpRepr {
                src_port: s6.port(),
                dst_port: d6.port(),
            };
            let mut udp_pkt = UdpPacket::new_unchecked(udp_buf);
            udp_repr.emit(
                &mut udp_pkt,
                &src_ip,
                &dst_ip,
                payload.len(),
                |dst_buf| dst_buf.copy_from_slice(payload),
                &caps,
            );
            Ok(buf)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP source and destination IP families must match",
        )),
    }
}

fn build_icmp_echo_packet(
    src: IpAddr,
    dst: IpAddr,
    is_request: bool,
    ident: u16,
    seq_no: u16,
    data: &[u8],
    mtu: usize,
) -> io::Result<Vec<u8>> {
    let caps = ChecksumCapabilities::default();
    let icmp_len = 8 + data.len();
    match (src, dst) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let total = 20 + icmp_len;
            if total > mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ICMP payload exceeds WireGuard MTU",
                ));
            }
            let mut buf = vec![0u8; total];
            let (ip_buf, icmp_buf) = buf.split_at_mut_checked(20).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ICMP buffer shorter than IPv4 header",
                )
            })?;
            let ip_repr = Ipv4Repr {
                src_addr: s4,
                dst_addr: d4,
                next_header: IpProtocol::Icmp,
                payload_len: icmp_len,
                hop_limit: 64,
            };
            let mut ip_pkt = Ipv4Packet::new_unchecked(ip_buf);
            ip_repr.emit(&mut ip_pkt, &caps);
            let icmp_repr = if is_request {
                Icmpv4Repr::EchoRequest { ident, seq_no, data }
            } else {
                Icmpv4Repr::EchoReply { ident, seq_no, data }
            };
            let mut icmp_pkt = Icmpv4Packet::new_unchecked(icmp_buf);
            icmp_repr.emit(&mut icmp_pkt, &caps);
            Ok(buf)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let total = 40 + icmp_len;
            if total > mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ICMPv6 payload exceeds WireGuard MTU",
                ));
            }
            let mut buf = vec![0u8; total];
            let (ip_buf, icmp_buf) = buf.split_at_mut_checked(40).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ICMPv6 buffer shorter than IPv6 header",
                )
            })?;
            let s6_w = Ipv6Address::from_bits(u128::from(s6));
            let d6_w = Ipv6Address::from_bits(u128::from(d6));
            let ip_repr = Ipv6Repr {
                src_addr: s6_w,
                dst_addr: d6_w,
                next_header: IpProtocol::Icmpv6,
                payload_len: icmp_len,
                hop_limit: 64,
            };
            let mut ip_pkt = Ipv6Packet::new_unchecked(ip_buf);
            ip_repr.emit(&mut ip_pkt);
            let icmp_repr = if is_request {
                Icmpv6Repr::EchoRequest { ident, seq_no, data }
            } else {
                Icmpv6Repr::EchoReply { ident, seq_no, data }
            };
            let mut icmp_pkt = Icmpv6Packet::new_unchecked(icmp_buf);
            icmp_repr.emit(&s6_w, &d6_w, &mut icmp_pkt, &caps);
            Ok(buf)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP IP families must match",
        )),
    }
}

#[cfg(test)]
mod wg_icmp_dscp_tests {
    use super::*;

    #[test]
    fn wg_inspect_l3_packet_extracts_icmp_dscp_for_ipv4_and_ipv6() {
        let mut v4 = build_icmp_echo_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
            true,
            11,
            22,
            b"wg-v4",
            1400,
        )
        .unwrap();
        v4[1] = (46 << 2) | 0b01;
        {
            let mut ip = Ipv4Packet::new_unchecked(&mut v4);
            ip.fill_checksum();
        }
        match inspect_l3_packet(&v4) {
            Some(L3Proto::IcmpEchoRequest { dscp, .. }) => assert_eq!(dscp, Some(46)),
            _ => panic!("expected IPv4 ICMP echo request"),
        }

        let mut v6 = build_icmp_echo_packet(
            IpAddr::V6("fd00::2".parse().unwrap()),
            IpAddr::V6("2001:db8::9".parse().unwrap()),
            true,
            33,
            44,
            b"wg-v6",
            1400,
        )
        .unwrap();
        let tc26: u8 = (26 << 2) | 0b10;
        v6[0] = 0x60 | (tc26 >> 4);
        v6[1] = (tc26 & 0x0f) << 4;
        match inspect_l3_packet(&v6) {
            Some(L3Proto::IcmpEchoRequest { dscp, .. }) => assert_eq!(dscp, Some(26)),
            _ => panic!("expected IPv6 ICMP echo request"),
        }
    }
}

#[cfg(test)]
mod udp_egress_tests;
#[cfg(test)]
mod udp_ownership_tests;
#[cfg(test)]
mod udp_port_capacity;
#[cfg(test)]
mod udp_retirement_tests;
#[cfg(test)]
mod udp_stop_tests;

#[cfg(test)]
mod dial_deadline_tests {
    use super::*;

    fn config(stack: NativeTunStack) -> WgStackConfig {
        WgStackConfig {
            stack,
            addresses: vec![("10.55.0.1".parse().unwrap(), 24)],
            handshake_timeout: Duration::from_secs(2),
            ..WgStackConfig::default()
        }
    }

    fn dst() -> SocketAddr {
        "10.55.0.2:443".parse().unwrap()
    }

    fn handle() -> (
        WgVirtualStackHandle,
        watch::Sender<bool>,
        mpsc::Receiver<StackCmd>,
    ) {
        let (stop, rx) = watch::channel(false);
        let (cmd, commands) = mpsc::channel(1);
        let h = WgVirtualStackHandle::from_parts(
            Arc::new(config(NativeTunStack::Weneed)),
            cmd,
            mpsc::channel(1).0,
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
            rx,
            None,
        );
        (h, stop, commands)
    }

    #[test]
    fn deadline_uses_one_origin_and_the_shorter_enabled_budget() {
        let start = DialInstant::now();
        let short = Duration::from_micros(501);
        let long = Duration::from_secs(1);
        for (dial, handshake) in [
            (short, long),
            (long, short),
            (short, short),
            (short, Duration::ZERO),
        ] {
            assert_eq!(
                dial_deadline(start, dial, handshake).unwrap(),
                start + short
            );
        }
        assert_eq!(dial_deadline(start, Duration::ZERO, long).unwrap(), start);
        assert_eq!(
            confirmation_limit(start),
            start + CONNECT_FALLBACK_POLL_INTERVAL
        );
    }

    #[tokio::test]
    async fn queued_dial_keeps_original_deadline_and_stop_wins_over_ready_reply() {
        let (h, stop, mut cmds) = handle();
        let began = DialInstant::now();
        let mut dial = std::pin::pin!(h.dial_tcp(dst(), Duration::from_secs(9)));
        std::future::poll_fn(|cx| {
            assert!(dial.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let StackCmd::DialTcp {
            deadline, reply_tx, ..
        } = cmds.try_recv().unwrap()
        else {
            panic!("expected a dial command");
        };
        let timeout = h.config.handshake_timeout;
        assert!((began + timeout..=DialInstant::now() + timeout).contains(&deadline));
        assert!(reply_tx.send(Err(connect_timed_out())).is_ok());
        stop.send(true).unwrap();
        assert_eq!(dial.await.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(
            h.dial_tcp(dst(), Duration::ZERO)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn backend_shutdown_and_isolated_reply_loss_have_distinct_errors() {
        for stopped in [false, true] {
            let (h, _stop, mut cmds) = handle();
            let mut dial = std::pin::pin!(h.dial_tcp(dst(), Duration::from_secs(5)));
            std::future::poll_fn(|cx| {
                assert!(dial.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let pending = cmds.try_recv().unwrap();
            if stopped {
                cmds.close();
            }
            drop(pending);
            let kind = if stopped {
                io::ErrorKind::BrokenPipe
            } else {
                io::ErrorKind::ConnectionReset
            };
            assert_eq!(dial.await.err().unwrap().kind(), kind);
        }
    }

    #[tokio::test]
    async fn queue_and_unresponsive_backend_are_both_bounded() {
        let (h, _stop, mut cmds) = handle();
        cmds.close();
        assert_eq!(
            h.dial_tcp(dst(), Duration::ZERO)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        for full in [false, true] {
            let (h, _stop, mut cmds) = handle();
            if full {
                h.cmd_tx
                    .try_send(StackCmd::RevokePeer { peer_id: 1 })
                    .unwrap();
            }
            let error = tokio::time::timeout(
                Duration::from_secs(5),
                h.dial_tcp(dst(), Duration::from_millis(100)),
            )
            .await
            .expect("stalled backend did not time out")
            .err()
            .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            if full {
                assert!(matches!(cmds.try_recv(), Ok(StackCmd::RevokePeer { .. })));
            } else {
                let StackCmd::DialTcp { reply_tx, .. } = cmds.try_recv().unwrap() else {
                    panic!("backend did not receive the dial");
                };
                assert!(reply_tx.is_closed());
            }
            assert!(cmds.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn stop_during_pending_dial_is_broken_pipe_on_both_stacks() {
        for backend in [NativeTunStack::Smoltcp, NativeTunStack::Weneed] {
            let (out, mut packets) = mpsc::channel(8);
            let (stack, _incoming) = WgVirtualStack::spawn(config(backend), out).unwrap();
            let h = stack.handle.clone();
            let dial =
                tokio::spawn(async move { h.dial_tcp(dst(), Duration::from_secs(10)).await });
            tokio::time::timeout(Duration::from_secs(5), packets.recv())
                .await
                .expect("no outbound SYN")
                .expect("egress closed before SYN");
            stack.stop().await;
            assert_eq!(
                dial.await.unwrap().err().unwrap().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
    }

    fn smoltcp_engine() -> StackEngine {
        StackEngine::new(
            Arc::new(config(NativeTunStack::Smoltcp)),
            mpsc::channel(1).0,
            mpsc::channel(1).0,
            mpsc::channel(1).0,
            mpsc::channel(1).0,
            mpsc::channel(1).0,
            Arc::new(Notify::new()),
        )
    }

    #[test]
    fn abandoned_udp_reply_releases_its_port() {
        let mut engine = smoltcp_engine();
        let mut ports = PortReturns::new();
        for early in [true, false] {
            let (reply_tx, mut reply_rx) = oneshot::channel();
            if early {
                reply_rx.close();
            }
            engine.handle_cmd(StackCmd::OpenOutboundUdp { reply_tx }, &mut ports);
            drop(reply_rx);
            assert_eq!(engine.outbound_udp.len(), 1);
            ports.drain(|port| assert!(engine.outbound_udp.remove(&port).is_some()));
            assert!(engine.outbound_udp.is_empty());
        }

        let (tx, _rx) = mpsc::channel(1);
        engine.outbound_udp.extend((FIRST_EPHEMERAL..=u16::MAX).map(|port| (port, tx.clone())));
        drop(ports.allocate(|| Ok(FIRST_EPHEMERAL)).expect("return slot"));
        let (reply_tx, mut reply_rx) = oneshot::channel();
        engine.handle_cmd(StackCmd::OpenOutboundUdp { reply_tx }, &mut ports);
        let (guard, ..) = reply_rx.try_recv().expect("reply").expect("reused port");
        assert_eq!(guard.port(), FIRST_EPHEMERAL);
        ports.drain(|port| panic!("duplicate return for {port}"));
    }

    #[tokio::test]
    async fn smoltcp_rechecks_closed_cancelled_and_expired_pending_flows() {
        let mut engine = smoltcp_engine();
        let mut cx = Context::from_waker(Waker::noop());
        let (expired, response) = oneshot::channel();
        engine.dial_tcp(dst(), DialInstant::now(), expired);
        assert_eq!(
            response.await.unwrap().err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(engine.tcp_flows.is_empty());
        for closed in [false, true] {
            let (send, recv) = oneshot::channel();
            let deadline = DialInstant::now() + Duration::from_secs(60);
            engine.dial_tcp(dst(), deadline, send);
            assert_eq!(engine.step_tcp_and_egress(&mut cx), Some(deadline));
            let flow = engine
                .tcp_flows
                .values_mut()
                .find(|f| f.pending_dial.is_some())
                .unwrap();
            flow.pending_dial.as_mut().unwrap().deadline = DialInstant::now();
            if closed {
                engine.sockets.get_mut::<TcpSocket>(flow.socket).abort();
            }
            assert_eq!(engine.step_tcp_and_egress(&mut cx), None);
            let expected = if closed {
                io::ErrorKind::ConnectionRefused
            } else {
                io::ErrorKind::TimedOut
            };
            assert_eq!(recv.await.unwrap().err().unwrap().kind(), expected);
        }
        let (send, recv) = oneshot::channel();
        engine.dial_tcp(dst(), DialInstant::now() + Duration::from_secs(60), send);
        drop(recv);
        assert_eq!(engine.step_tcp_and_egress(&mut cx), None);
        assert!(
            engine
                .tcp_flows
                .values()
                .all(|f| f.pending_dial.is_none() && f.aborted)
        );
    }
}
