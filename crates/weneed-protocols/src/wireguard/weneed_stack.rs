// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-safe userspace `"weneed"` L3 <-> TCP/UDP/ICMP stack for WireGuard endpoints.
//!
//! Backed by `weneed-netstack` (`ShardedNetstack`) and its hard `MemoryGovernor`
//! (`general.limits.maxMemoryBytes`), preserving the full [`WgVirtualStack`] /
//! [`WgVirtualStackHandle`] / [`WgTcpStream`] / [`WgUdpSocket`] / [`AcceptedWgTcpFlow`] /
//! [`AcceptedWgUdpFlow`] / [`AcceptedWgIcmpEcho`] contract while enforcing all anti-starvation
//! invariants:
//! 1. Bounded ingress polling per `recv_batch()` regardless of `Forward` vs `Handled` without
//!    synchronously re-arming `rx_wake` inside `recv_batch()`;
//! 2. Immediate propagation of terminal device TX errors;
//! 3. Fair (non-`biased;`) data-plane `tokio::select!` across TCP/UDP/ICMP/commands/timers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, RwLock, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use weneed_config_adapter::WireguardTcpCongestion;
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{CongestionAlgorithm, NetstackShard, ShardConfig};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{
    FlowTuple as NsFlowTuple, IpEndpoint as NsIpEndpoint, TcpState as NsTcpState,
};
use weneed_netstack_proto::wire::ip::IpAddress as NsIpAddress;
use weneed_netstack_tokio::{
    IcmpReply, NetstackIcmpChannel, NetstackTcpListener, NetstackTcpStream, NetstackUdpChannel,
    Packet, PacketBatch, PacketDevice, PacketPartsBatch, ShardedNetstack,
};

use super::stack::{
    AcceptedWgIcmpEcho, AcceptedWgTcpFlow, AcceptedWgUdpFlow, FlowKey, InboundUdpReply,
    InboundUdpSession, PingKey, StackCmd, WgStackAcceptedReceivers, WgStackConfig, WgTcpStream,
    PortReturns, WgUdpDatagram, WgUdpNatMode, WgUdpNatSessionKey, WgVirtualStack,
    WgVirtualStackHandle, CONNECT_FALLBACK_POLL_INTERVAL, accepted_wg_udp_flow, confirmation_limit,
    connect_timed_out, stack_stopped, EPHEMERAL_COUNT, FIRST_EPHEMERAL,
};

const MAX_RECV_BATCH_PER_POLL: usize = 64;
const FLOOD_YIELD_DELAY: Duration = Duration::from_millis(2);
const MAINTENANCE_TICK_INTERVAL: Duration = Duration::from_millis(250);
const MAX_PENDING_PEER_METADATA: usize = 4096;

/// Builds the `weneed-netstack` [`ShardConfig`] derived from [`WgStackConfig`] (wiring
/// `general.limits.maxMemoryBytes` -> `MemoryGovernor` hard memory ceiling).
///
/// - When `config.max_memory_bytes == 0`, selects `NetstackBudgetConfig::mobile()` on Android/iOS
///   and `NetstackBudgetConfig::desktop_server()` on desktop/server targets.
/// - When `config.max_memory_bytes > 0`, enforces that exact hard memory ceiling on
///   `MemoryGovernor` and scales OOO, IP fragment reassembly, and per-flow RX/TX sub-budgets
///   cleanly within it (handling small values such as `64 KiB` / `1 MiB` and large values up to
///   `u64::MAX` without panics).
#[must_use]
pub fn build_weneed_wg_shard_config(config: &WgStackConfig) -> ShardConfig {
    let mobile_default = NetstackBudgetConfig::mobile();
    let mut budget = if cfg!(any(target_os = "android", target_os = "ios")) {
        mobile_default
    } else {
        NetstackBudgetConfig::desktop_server()
    };

    if config.max_memory_bytes > 0 {
        let limit = usize::try_from(config.max_memory_bytes).unwrap_or(usize::MAX);
        if limit <= mobile_default.max_total_memory_bytes {
            budget = mobile_default;
        }
        budget.max_total_memory_bytes = limit;
        budget.max_ooo_bytes_global = budget.max_ooo_bytes_global.min(limit / 4);
        budget.max_ip_frag_bytes_global = budget.max_ip_frag_bytes_global.min(limit / 8);
        let max_per_flow = (limit / 2).max(1);
        budget.per_flow_max_rx_bytes = budget.per_flow_max_rx_bytes.min(max_per_flow);
        budget.per_flow_max_tx_bytes = budget.per_flow_max_tx_bytes.min(max_per_flow);
        let init_cap = if limit >= 4 {
            (limit / 4).min(max_per_flow)
        } else {
            max_per_flow
        };
        budget.per_flow_initial_rx_bytes = budget.per_flow_initial_rx_bytes.min(init_cap);
        budget.per_flow_initial_tx_bytes = budget.per_flow_initial_tx_bytes.min(init_cap);
    }

    budget.max_tcp_flows = config.max_flows.max(1);
    budget.max_half_open_syn = budget.max_half_open_syn.min(budget.max_tcp_flows).max(1);
    budget.delayed_ack_ms = 0;

    let max_queued_datagrams = if config.max_udp_sessions == 0 {
        1024
    } else {
        config.max_udp_sessions.clamp(256, 4096)
    };

    let algorithm = match config.tcp_congestion {
        WireguardTcpCongestion::Bbr => CongestionAlgorithm::Bbr,
        WireguardTcpCongestion::Cubic => CongestionAlgorithm::Cubic,
    };

    let mut shard_cfg = ShardConfig {
        budget,
        local_no_control: false,
        algorithm,
        max_queued_datagrams,
        ..ShardConfig::default()
    };
    shard_cfg.fragment.max_entries = budget.max_ip_frag_entries;
    shard_cfg.fragment.max_total_bytes = budget.max_ip_frag_bytes_global;
    shard_cfg
}

/// Live & post-shutdown `MemoryGovernor` and congestion telemetry exposed through [`WgVirtualStackHandle`].
pub(super) struct WeneedStackTelemetry {
    budget_bytes: usize,
    congestion_algorithm: CongestionAlgorithm,
    stack: Arc<RwLock<Option<ShardedNetstack>>>,
    final_used: AtomicUsize,
    final_peak: AtomicUsize,
}

impl WeneedStackTelemetry {
    fn new(
        budget_bytes: usize,
        congestion_algorithm: CongestionAlgorithm,
        stack: Arc<RwLock<Option<ShardedNetstack>>>,
    ) -> Self {
        Self {
            budget_bytes,
            congestion_algorithm,
            stack,
            final_used: AtomicUsize::new(0),
            final_peak: AtomicUsize::new(0),
        }
    }

    #[must_use]
    pub(super) const fn memory_budget_bytes(&self) -> usize {
        self.budget_bytes
    }

    #[must_use]
    pub(super) const fn congestion_algorithm(&self) -> CongestionAlgorithm {
        self.congestion_algorithm
    }

    #[must_use]
    pub(super) fn memory_usage_snapshot(&self) -> (usize, usize) {
        if let Ok(guard) = self.stack.try_read()
            && let Some(ns) = guard.as_ref()
            && let Ok((used, peak)) = ns.budget_snapshot()
        {
            let prev_peak = self.final_peak.fetch_max(peak, Ordering::AcqRel).max(peak);
            return (used, prev_peak);
        }
        (
            self.final_used.load(Ordering::Acquire),
            self.final_peak.load(Ordering::Acquire),
        )
    }

    fn record_final_usage(&self, used: usize, peak: usize) {
        self.final_used.store(used, Ordering::Release);
        self.final_peak.fetch_max(peak, Ordering::AcqRel);
    }
}

/// Per-flow revocation, idle activity tracking, and instant wakeup state for [`WeneedWgTcpStream`].
pub(super) struct FlowAbortState {
    aborted: AtomicBool,
    started: Instant,
    last_activity_ns: AtomicU64,
    read_waker: Mutex<Option<Waker>>,
    write_waker: Mutex<Option<Waker>>,
}

impl FlowAbortState {
    fn new(started: Instant) -> Self {
        let now_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Self {
            aborted: AtomicBool::new(false),
            started,
            last_activity_ns: AtomicU64::new(now_ns),
            read_waker: Mutex::new(None),
            write_waker: Mutex::new(None),
        }
    }

    #[inline]
    fn touch(&self) {
        let now_ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.last_activity_ns.store(now_ns, Ordering::Release);
    }

    #[inline]
    fn idle_elapsed(&self) -> Duration {
        let now_ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let last_ns = self.last_activity_ns.load(Ordering::Acquire);
        Duration::from_nanos(now_ns.saturating_sub(last_ns))
    }

    #[inline]
    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    fn abort(&self) {
        if !self.aborted.swap(true, Ordering::AcqRel) {
            let rw = self
                .read_waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(w) = rw {
                w.wake();
            }
            let ww = self
                .write_waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(w) = ww {
                w.wake();
            }
        }
    }

    fn register_waker(slot: &Mutex<Option<Waker>>, waker: &Waker) {
        {
            let guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.as_ref().is_some_and(|cur| cur.will_wake(waker)) {
                return;
            }
        }
        let cloned = waker.clone();
        let previous = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(cloned);
        drop(previous);
    }

    fn register_read_waker(&self, waker: &Waker) {
        Self::register_waker(&self.read_waker, waker);
    }

    fn register_write_waker(&self, waker: &Waker) {
        Self::register_waker(&self.write_waker, waker);
    }
}

pub(super) struct FlowDropGuard {
    shared: Arc<WeneedWgShared>,
    flow_id: u64,
    outbound: Option<(FlowKey, u16)>,
}

impl Drop for FlowDropGuard {
    fn drop(&mut self) {
        self.shared.unregister_active_flow(self.flow_id);
        if let Some((key, port)) = self.outbound {
            self.shared.release_outbound_tcp(key, port);
        }
    }
}

/// Direct `NetstackTcpStream` wrapper with instant peer revocation, idle-timeout tracking,
/// and deterministic ephemeral-port cleanup on drop.
pub(super) struct WeneedWgTcpStream {
    inner: Option<NetstackTcpStream>,
    abort: Arc<FlowAbortState>,
    _guard: FlowDropGuard,
}

impl WeneedWgTcpStream {
    fn new(
        inner: NetstackTcpStream,
        abort: Arc<FlowAbortState>,
        guard: FlowDropGuard,
    ) -> Self {
        Self {
            inner: Some(inner),
            abort,
            _guard: guard,
        }
    }
}

impl AsyncRead for WeneedWgTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.abort.is_aborted() {
            this.inner = None;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        };
        let before = buf.filled().len();
        match Pin::new(inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.abort.touch();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                this.abort.register_read_waker(cx.waker());
                if this.abort.is_aborted() {
                    this.inner = None;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for WeneedWgTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.abort.is_aborted() {
            this.inner = None;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        };
        match Pin::new(inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.abort.touch();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                this.abort.register_write_waker(cx.waker());
                if this.abort.is_aborted() {
                    this.inner = None;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
                }
                Poll::Pending
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.abort.is_aborted() {
            this.inner = None;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        };
        match Pin::new(inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.abort.touch();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                this.abort.register_write_waker(cx.waker());
                if this.abort.is_aborted() {
                    this.inner = None;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.abort.is_aborted() {
            this.inner = None;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        };
        match Pin::new(inner).poll_flush(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                this.abort.register_write_waker(cx.waker());
                if this.abort.is_aborted() {
                    this.inner = None;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
                }
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.abort.is_aborted() {
            this.inner = None;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        };
        match Pin::new(inner).poll_shutdown(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                this.abort.register_write_waker(cx.waker());
                if this.abort.is_aborted() {
                    this.inner = None;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
                }
                Poll::Pending
            }
        }
    }
}

type IcmpMetaEntry = (IpAddr, IpAddr, u16, u16, u32, Option<u8>);

struct ActiveFlowEntry {
    peer_id: Option<u32>,
    abort: Arc<FlowAbortState>,
}

struct PortPool {
    next_ephemeral_port: u16,
    used_tcp_ports: HashSet<u16>,
    used_udp_ports: HashSet<u16>,
}

impl PortPool {
    fn new() -> Self {
        Self {
            next_ephemeral_port: FIRST_EPHEMERAL,
            used_tcp_ports: HashSet::new(),
            used_udp_ports: HashSet::new(),
        }
    }

    fn alloc(&mut self, for_udp: bool) -> io::Result<u16> {
        for _ in 0..EPHEMERAL_COUNT {
            let candidate = self.next_ephemeral_port;
            self.next_ephemeral_port = if self.next_ephemeral_port == u16::MAX {
                FIRST_EPHEMERAL
            } else {
                self.next_ephemeral_port + 1
            };
            if !self.used_tcp_ports.contains(&candidate)
                && !self.used_udp_ports.contains(&candidate)
            {
                if for_udp {
                    self.used_udp_ports.insert(candidate);
                } else {
                    self.used_tcp_ports.insert(candidate);
                }
                return Ok(candidate);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "exhausted WireGuard stack ephemeral ports",
        ))
    }
}

struct WeneedWgShared {
    max_flows: usize,
    terminal_error: Mutex<Option<io::ErrorKind>>,
    backend_closed_notify: Arc<Notify>,
    ingress_more_pending: AtomicBool,
    flood_yield_notify: Arc<Notify>,
    ports: Mutex<PortPool>,
    active_outbound_tcp: Mutex<HashSet<FlowKey>>,
    pending_connect_count: AtomicUsize,
    pending_connects: Mutex<HashMap<FlowKey, Arc<Notify>>>,
    active_flows: Mutex<HashMap<u64, ActiveFlowEntry>>,
    active_flow_count: AtomicUsize,
    src_ip_peers: Mutex<HashMap<IpAddr, u32>>,
    syn_peers: Mutex<VecDeque<(FlowKey, u32)>>,
    udp_peers: Mutex<VecDeque<(SocketAddr, SocketAddr, u32)>>,
    icmp_meta: Mutex<VecDeque<IcmpMetaEntry>>,
}

impl WeneedWgShared {
    fn new(max_flows: usize) -> Self {
        Self {
            max_flows: max_flows.max(1),
            terminal_error: Mutex::new(None),
            backend_closed_notify: Arc::new(Notify::new()),
            ingress_more_pending: AtomicBool::new(false),
            flood_yield_notify: Arc::new(Notify::new()),
            ports: Mutex::new(PortPool::new()),
            active_outbound_tcp: Mutex::new(HashSet::new()),
            pending_connect_count: AtomicUsize::new(0),
            pending_connects: Mutex::new(HashMap::new()),
            active_flows: Mutex::new(HashMap::new()),
            active_flow_count: AtomicUsize::new(0),
            src_ip_peers: Mutex::new(HashMap::new()),
            syn_peers: Mutex::new(VecDeque::new()),
            udp_peers: Mutex::new(VecDeque::new()),
            icmp_meta: Mutex::new(VecDeque::new()),
        }
    }

    fn record_terminal_error(&self, kind: io::ErrorKind) {
        let mut guard = self
            .terminal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(kind);
        }
        drop(guard);
        self.backend_closed_notify.notify_one();
    }

    fn has_terminal_error(&self) -> bool {
        self.terminal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    fn mark_ingress_more_pending(&self) {
        if !self.ingress_more_pending.swap(true, Ordering::AcqRel) {
            self.flood_yield_notify.notify_one();
        }
    }

    fn take_ingress_more_pending(&self) -> bool {
        self.ingress_more_pending.swap(false, Ordering::AcqRel)
    }

    fn alloc_udp_port(&self) -> io::Result<u16> {
        self.ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .alloc(true)
    }

    fn release_udp_port(&self, port: u16) {
        self.ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .used_udp_ports
            .remove(&port);
    }

    fn has_outbound_udp_port(&self, port: u16) -> bool {
        self.ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .used_udp_ports
            .contains(&port)
    }

    fn reserve_outbound_tcp(
        self: &Arc<Self>,
        local_ip: IpAddr,
        dst: SocketAddr,
    ) -> io::Result<(OutboundConnectReservation, Arc<Notify>)> {
        let port = self
            .ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .alloc(false)?;
        let key = FlowKey {
            source: SocketAddr::new(local_ip, port),
            destination: dst,
        };
        let notify = Arc::new(Notify::new());
        self.active_outbound_tcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key);
        self.pending_connects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, Arc::clone(&notify));
        self.pending_connect_count.fetch_add(1, Ordering::AcqRel);
        // A supervisor can abort the task before its first poll. Transfer
        // ownership of the reservation as part of the future itself.
        let reservation = OutboundConnectReservation {
            shared: Arc::clone(self),
            key,
            port,
            armed: true,
        };
        Ok((reservation, notify))
    }

    fn finish_pending_connect(&self, key: FlowKey) {
        let removed = self
            .pending_connects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        if removed.is_some() {
            self.pending_connect_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn release_outbound_tcp(&self, key: FlowKey, port: u16) {
        self.finish_pending_connect(key);
        self.active_outbound_tcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        self.ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .used_tcp_ports
            .remove(&port);
    }

    fn is_active_outbound_tcp(&self, key: FlowKey) -> bool {
        self.active_outbound_tcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&key)
    }

    fn has_any_outbound_tcp(&self) -> bool {
        !self
            .active_outbound_tcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    #[inline]
    fn has_pending_connects(&self) -> bool {
        self.pending_connect_count.load(Ordering::Acquire) > 0
    }

    fn notify_pending_connect(&self, key: FlowKey) {
        if !self.has_pending_connects() {
            return;
        }
        let notify = self
            .pending_connects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        if let Some(n) = notify {
            n.notify_one();
        }
    }

    fn active_flow_count(&self) -> usize {
        self.active_flow_count.load(Ordering::Acquire)
    }

    fn register_active_flow(&self, id: u64, peer_id: Option<u32>, abort: Arc<FlowAbortState>) {
        let mut guard = self
            .active_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(id, ActiveFlowEntry { peer_id, abort });
        self.active_flow_count.store(guard.len(), Ordering::Release);
    }

    fn unregister_active_flow(&self, id: u64) {
        let mut guard = self
            .active_flows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&id);
        self.active_flow_count.store(guard.len(), Ordering::Release);
    }

    fn abort_peer_flows(&self, peer_id: u32) {
        let to_abort: Vec<Arc<FlowAbortState>> = {
            let guard = self
                .active_flows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .values()
                .filter(|entry| entry.peer_id == Some(peer_id))
                .map(|entry| Arc::clone(&entry.abort))
                .collect()
        };
        for abort in to_abort {
            abort.abort();
        }
        self.src_ip_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, &mut pid| pid != peer_id);
        self.syn_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|&(_, pid)| pid != peer_id);
        self.udp_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|&(_, _, pid)| pid != peer_id);
        self.icmp_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|&(_, _, _, _, pid, _)| pid != peer_id);
    }

    fn abort_idle_flows(&self, idle_timeout: Duration) {
        if idle_timeout.is_zero() {
            return;
        }
        let to_abort: Vec<Arc<FlowAbortState>> = {
            let guard = self
                .active_flows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .values()
                .filter(|entry| entry.abort.idle_elapsed() >= idle_timeout)
                .map(|entry| Arc::clone(&entry.abort))
                .collect()
        };
        for abort in to_abort {
            abort.abort();
        }
    }

    fn abort_all_flows(&self) {
        let to_abort: Vec<Arc<FlowAbortState>> = {
            let guard = self
                .active_flows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.values().map(|entry| Arc::clone(&entry.abort)).collect()
        };
        for abort in to_abort {
            abort.abort();
        }
    }

    fn record_src_ip_peer(&self, src_ip: IpAddr, peer_id: u32) {
        let mut guard = self
            .src_ip_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_PENDING_PEER_METADATA && !guard.contains_key(&src_ip) {
            guard.clear();
        }
        guard.insert(src_ip, peer_id);
    }

    fn peer_for_src_ip(&self, src_ip: IpAddr) -> Option<u32> {
        self.src_ip_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&src_ip)
            .copied()
    }

    fn record_syn_peer(&self, key: FlowKey, peer_id: u32) {
        let mut guard = self
            .syn_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|(existing, _)| *existing != key);
        if guard.len() >= MAX_PENDING_PEER_METADATA {
            guard.pop_front();
        }
        guard.push_back((key, peer_id));
    }

    fn take_syn_peer(&self, key: FlowKey) -> Option<u32> {
        let mut guard = self
            .syn_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pos = guard.iter().position(|(existing, _)| *existing == key)?;
        guard.remove(pos).map(|(_, pid)| pid)
    }

    fn record_udp_peer(&self, src: SocketAddr, dst: SocketAddr, peer_id: u32) {
        let mut guard = self
            .udp_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_PENDING_PEER_METADATA {
            guard.pop_front();
        }
        guard.push_back((src, dst, peer_id));
    }

    fn take_udp_peer(&self, src: SocketAddr, dst: SocketAddr) -> Option<u32> {
        let mut guard = self
            .udp_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pos = guard
            .iter()
            .position(|(s, d, _)| *s == src && *d == dst)?;
        guard.remove(pos).map(|(_, _, pid)| pid)
    }

    fn record_icmp_meta(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        id: u16,
        seq: u16,
        peer_id: u32,
        dscp: Option<u8>,
    ) {
        let mut guard = self
            .icmp_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= 512 {
            guard.pop_front();
        }
        guard.push_back((src_ip, dst_ip, id, seq, peer_id, dscp));
    }

    fn take_icmp_meta(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        id: u16,
        seq: u16,
    ) -> Option<(u32, Option<u8>)> {
        let mut guard = self
            .icmp_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pos = guard
            .iter()
            .position(|(s, d, i, q, _, _)| *s == src_ip && *d == dst_ip && *i == id && *q == seq)?;
        guard.remove(pos).map(|(_, _, _, _, pid, dscp)| (pid, dscp))
    }
}

struct OutboundConnectReservation {
    shared: Arc<WeneedWgShared>,
    key: FlowKey,
    port: u16,
    armed: bool,
}

impl OutboundConnectReservation {
    fn disarm(&mut self) {
        self.armed = false;
        self.shared.finish_pending_connect(self.key);
    }
}

impl Drop for OutboundConnectReservation {
    fn drop(&mut self) {
        if self.armed {
            self.shared.release_outbound_tcp(self.key, self.port);
        }
    }
}

#[inline]
const fn ip_to_netstack(ip: IpAddr) -> NsIpAddress {
    match ip {
        IpAddr::V4(v4) => NsIpAddress::V4(v4.octets()),
        IpAddr::V6(v6) => NsIpAddress::V6(v6.octets()),
    }
}

#[inline]
const fn sock_to_netstack(addr: SocketAddr) -> NsIpEndpoint {
    NsIpEndpoint::new(ip_to_netstack(addr.ip()), addr.port())
}

struct ParsedL3Header<'a> {
    version: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    is_fragment: bool,
    payload: &'a [u8],
}

fn parse_l3_header(packet: &[u8]) -> Option<ParsedL3Header<'_>> {
    let version = packet.first()? >> 4;
    match version {
        4 => {
            let hdr = packet.first_chunk::<20>()?;
            let ihl = usize::from(hdr[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
            if ihl < 20 || total_len < ihl {
                return None;
            }
            let payload = packet.get(ihl..total_len)?;
            let is_fragment = (u16::from_be_bytes([hdr[6], hdr[7]]) & 0x3fff) != 0;
            let src_ip = IpAddr::V4(Ipv4Addr::new(hdr[12], hdr[13], hdr[14], hdr[15]));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(hdr[16], hdr[17], hdr[18], hdr[19]));
            Some(ParsedL3Header {
                version: 4,
                src_ip,
                dst_ip,
                proto: hdr[9],
                is_fragment,
                payload,
            })
        }
        6 => {
            let (hdr, rest) = packet.split_first_chunk::<40>()?;
            let payload_len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
            let payload = rest.get(..payload_len)?;
            let mut src_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&hdr[8..24]);
            let mut dst_bytes = [0u8; 16];
            dst_bytes.copy_from_slice(&hdr[24..40]);
            let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
            let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
            let next_header = hdr[6];
            if next_header == 44 {
                let inner_proto = *rest.first()?;
                return Some(ParsedL3Header {
                    version: 6,
                    src_ip,
                    dst_ip,
                    proto: inner_proto,
                    is_fragment: true,
                    payload,
                });
            }
            Some(ParsedL3Header {
                version: 6,
                src_ip,
                dst_ip,
                proto: next_header,
                is_fragment: false,
                payload,
            })
        }
        _ => None,
    }
}

fn extract_tcp_non_syn_endpoints(packet: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let hdr = parse_l3_header(packet)?;
    if hdr.is_fragment || hdr.proto != 6 {
        return None;
    }
    let tcp = hdr.payload.first_chunk::<20>()?;
    let flags = tcp[13];
    if (flags & (0x10 | 0x04)) == 0 {
        return None;
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    Some((
        SocketAddr::new(hdr.src_ip, src_port),
        SocketAddr::new(hdr.dst_ip, dst_port),
    ))
}

enum IngressDisposition {
    Forward(Vec<u8>),
    Handled,
}

#[derive(Clone, Copy)]
struct RelayProtocols {
    tcp: bool,
    udp: bool,
    icmp: bool,
}

struct WgNetstackDevice {
    #[cfg(test)]
    tcp_probe: Option<super::tcp_probe::Probe>,
    mtu: usize,
    mtu_u16: u16,
    accept_inbound: bool,
    relay: RelayProtocols,
    local_ips: HashSet<IpAddr>,
    ingress_rx: mpsc::Receiver<(u32, Vec<u8>)>,
    tunnel_egress_tx: mpsc::Sender<Vec<u8>>,
    rx_wake: Arc<Notify>,
    shared: Arc<WeneedWgShared>,
    ingress_closed: bool,
}

impl WgNetstackDevice {
    fn inspect_and_admit(&self, peer_id: u32, packet: Vec<u8>) -> IngressDisposition {
        if packet.is_empty() || packet.len() > self.mtu {
            return IngressDisposition::Handled;
        }
        let Some(hdr) = parse_l3_header(&packet) else {
            return IngressDisposition::Handled;
        };

        if self.accept_inbound {
            self.shared.record_src_ip_peer(hdr.src_ip, peer_id);
        }

        if hdr.is_fragment {
            let allowed = match (hdr.version, hdr.proto) {
                (_, 6) => {
                    self.relay.tcp
                        && (self.accept_inbound
                            || (self.local_ips.contains(&hdr.dst_ip)
                                && self.shared.has_any_outbound_tcp()))
                }
                (_, 17) => {
                    self.relay.udp
                        && (self.accept_inbound || self.local_ips.contains(&hdr.dst_ip))
                }
                (4, 1) | (6, 58) => {
                    self.relay.icmp
                        && (self.accept_inbound || self.local_ips.contains(&hdr.dst_ip))
                }
                _ => false,
            };
            return if allowed {
                IngressDisposition::Forward(packet)
            } else {
                IngressDisposition::Handled
            };
        }

        match (hdr.version, hdr.proto) {
            (_, 6) => {
                if !self.relay.tcp {
                    return IngressDisposition::Handled;
                }
                let Some(tcp) = hdr.payload.first_chunk::<20>() else {
                    return IngressDisposition::Handled;
                };
                let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
                let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
                if src_port == 0 || dst_port == 0 {
                    return IngressDisposition::Handled;
                }
                let flags = tcp[13];
                let is_pure_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0 && (flags & 0x04) == 0;
                let src = SocketAddr::new(hdr.src_ip, src_port);
                let dst = SocketAddr::new(hdr.dst_ip, dst_port);
                let reverse = FlowKey {
                    source: dst,
                    destination: src,
                };
                if self.shared.is_active_outbound_tcp(reverse) {
                    if (flags & (0x10 | 0x04)) != 0 {
                        self.shared.notify_pending_connect(reverse);
                    }
                    return IngressDisposition::Forward(packet);
                }
                if !self.accept_inbound {
                    // Drop unsolicited TCP packets/SYNs BEFORE netstack sees them.
                    return IngressDisposition::Handled;
                }
                if is_pure_syn {
                    if self.shared.active_flow_count() >= self.shared.max_flows {
                        return IngressDisposition::Handled;
                    }
                    self.shared.record_syn_peer(
                        FlowKey {
                            source: src,
                            destination: dst,
                        },
                        peer_id,
                    );
                }
                IngressDisposition::Forward(packet)
            }
            (_, 17) => {
                if !self.relay.udp {
                    return IngressDisposition::Handled;
                }
                let Some(udp) = hdr.payload.first_chunk::<8>() else {
                    return IngressDisposition::Handled;
                };
                let src_port = u16::from_be_bytes([udp[0], udp[1]]);
                let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
                let src = SocketAddr::new(hdr.src_ip, src_port);
                let dst = SocketAddr::new(hdr.dst_ip, dst_port);
                if self.local_ips.contains(&hdr.dst_ip)
                    && self.shared.has_outbound_udp_port(dst_port)
                {
                    return IngressDisposition::Forward(packet);
                }
                if !self.accept_inbound {
                    return IngressDisposition::Handled;
                }
                self.shared.record_udp_peer(src, dst, peer_id);
                IngressDisposition::Forward(packet)
            }
            (4, 1) | (6, 58) => {
                let Some(icmp) = hdr.payload.first_chunk::<8>() else {
                    return IngressDisposition::Handled;
                };
                let msg_type = icmp[0];
                let msg_code = icmp[1];
                let is_echo_req = (hdr.version == 4 && msg_type == 8 && msg_code == 0)
                    || (hdr.version == 6 && msg_type == 128 && msg_code == 0);
                let is_echo_rep = (hdr.version == 4 && msg_type == 0 && msg_code == 0)
                    || (hdr.version == 6 && msg_type == 129 && msg_code == 0);
                let is_ptb = (hdr.version == 4 && msg_type == 3 && msg_code == 4)
                    || (hdr.version == 6 && msg_type == 2 && msg_code == 0);

                if is_ptb && self.relay.tcp {
                    return IngressDisposition::Forward(packet);
                }
                if !self.relay.icmp {
                    return IngressDisposition::Handled;
                }
                if is_echo_rep {
                    return if self.local_ips.contains(&hdr.dst_ip) {
                        IngressDisposition::Forward(packet)
                    } else {
                        IngressDisposition::Handled
                    };
                }
                if is_echo_req {
                    if !self.accept_inbound {
                        return IngressDisposition::Handled;
                    }
                    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
                    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                    let dscp = weneed_tun_tcp::extract_ip_dscp(&packet);
                    self.shared
                        .record_icmp_meta(hdr.src_ip, hdr.dst_ip, id, seq, peer_id, dscp);
                    return IngressDisposition::Forward(packet);
                }
                IngressDisposition::Handled
            }
            _ => IngressDisposition::Handled,
        }
    }
}

impl PacketDevice for WgNetstackDevice {
    fn mtu(&self) -> Option<u16> {
        Some(self.mtu_u16)
    }

    fn rx_notifier(&self) -> Option<Arc<Notify>> {
        Some(Arc::clone(&self.rx_wake))
    }

    fn recv_batch(&mut self, out: &mut PacketBatch) -> io::Result<usize> {
        if self.ingress_closed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }

        let mut received = 0usize;
        let mut polled = 0usize;
        let max_packets = out.remaining_capacity().min(MAX_RECV_BATCH_PER_POLL);
        while received < max_packets && polled < MAX_RECV_BATCH_PER_POLL {
            polled += 1;
            match self.ingress_rx.try_recv() {
                Ok((peer_id, packet)) => match self.inspect_and_admit(peer_id, packet) {
                    IngressDisposition::Forward(pkt) => {
                        #[cfg(test)]
                        if let Some(probe) = &self.tcp_probe {
                            probe.receive(&pkt);
                        }
                        if out.push(Packet::new(Bytes::from(pkt))) {
                            received += 1;
                        }
                    }
                    IngressDisposition::Handled => {}
                },
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    if received > 0 {
                        self.ingress_closed = true;
                        break;
                    }
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
            }
        }
        // When `polled == MAX_RECV_BATCH_PER_POLL` with `received == 0`, NEVER call
        // `self.rx_wake.notify_one()` synchronously here (`weneed-netstack-tokio/src/sharded.rs:1225-1231`).
        // Returning `Ok(0)` yields into the worker's `select!` so `ShardCommand::Shutdown`,
        // timers, and egress run promptly, while the supervisor schedules a cooperative re-wake.
        if received == 0 && polled >= MAX_RECV_BATCH_PER_POLL {
            self.shared.mark_ingress_more_pending();
        }
        Ok(received)
    }

    fn send_batch(&mut self, batch: &mut PacketBatch) -> io::Result<usize> {
        let mut sent = 0usize;
        while let Some(packet) = batch.front() {
            match self.tunnel_egress_tx.try_reserve() {
                Ok(permit) => {
                    let check_pending = self.shared.has_pending_connects();
                    let tcp_key = if check_pending {
                        extract_tcp_non_syn_endpoints(&packet.bytes).map(|(source, destination)| {
                            FlowKey {
                                source,
                                destination,
                            }
                        })
                    } else {
                        None
                    };
                    #[cfg(test)]
                    if let Some(probe) = &self.tcp_probe {
                        probe.send(&packet.bytes);
                    }
                    permit.send(packet.bytes.to_vec());
                    let _ = batch.pop();
                    sent += 1;
                    if let Some(key) = tcp_key {
                        self.shared.notify_pending_connect(key);
                    }
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    self.shared.record_terminal_error(io::ErrorKind::BrokenPipe);
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
            }
        }
        Ok(sent)
    }

    fn supports_send_parts(&self) -> bool {
        true
    }

    fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> io::Result<usize> {
        let mut sent = 0usize;
        while let Some(parts) = batch.front() {
            match self.tunnel_egress_tx.try_reserve() {
                Ok(permit) => {
                    let mut buf = Vec::with_capacity(parts.len());
                    buf.extend_from_slice(&parts.head);
                    buf.extend_from_slice(&parts.payload);
                    let tcp_key = if self.shared.has_pending_connects() {
                        extract_tcp_non_syn_endpoints(&buf).map(|(source, destination)| FlowKey {
                            source,
                            destination,
                        })
                    } else {
                        None
                    };
                    #[cfg(test)]
                    if let Some(probe) = &self.tcp_probe {
                        probe.send(&buf);
                    }
                    permit.send(buf);
                    let _ = batch.pop();
                    sent += 1;
                    if let Some(key) = tcp_key {
                        self.shared.notify_pending_connect(key);
                    }
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    self.shared.record_terminal_error(io::ErrorKind::BrokenPipe);
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                }
            }
        }
        Ok(sent)
    }
}

/// Spawns a `"weneed"` (`weneed-netstack`) virtual network stack for a WireGuard endpoint.
pub(super) fn spawn_weneed_stack(
    config: WgStackConfig,
    tunnel_egress_tx: mpsc::Sender<Vec<u8>>,
) -> io::Result<(WgVirtualStack, WgStackAcceptedReceivers)> {
    let mtu_u16 = u16::try_from(config.mtu)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "WireGuard MTU exceeds u16"))?;
    if mtu_u16 < NetstackShard::MIN_TCP_LINK_MTU {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WireGuard MTU below minimum TCP link MTU",
        ));
    }
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;

    let mut local_v4 = None;
    let mut local_v6 = None;
    let mut local_ips = HashSet::new();
    for &(ip, _) in &config.addresses {
        local_ips.insert(ip);
        match ip {
            IpAddr::V4(v4) if local_v4.is_none() => local_v4 = Some(v4),
            IpAddr::V6(v6) if local_v6.is_none() => local_v6 = Some(v6),
            _ => {}
        }
    }

    let shard_config = build_weneed_wg_shard_config(&config);
    let budget_bytes = shard_config.budget.max_total_memory_bytes;
    let congestion_algorithm = shard_config.congestion_algorithm();

    let (cmd_tx, cmd_rx) = mpsc::channel(512);
    let (ingress_tx, ingress_rx) = mpsc::channel(2048);
    let (accepted_tcp_tx, accepted_tcp_rx) = mpsc::channel(256);
    let (accepted_udp_tx, accepted_udp_rx) = mpsc::channel(256);
    let (accepted_icmp_tx, accepted_icmp_rx) = mpsc::channel(256);
    let (stop_tx, stop_rx) = watch::channel(false);
    let cmd_notify = Arc::new(Notify::new());
    let rx_wake = Arc::new(Notify::new());
    let cfg = Arc::new(config);
    let shared = Arc::new(WeneedWgShared::new(cfg.max_flows));

    let device = WgNetstackDevice {
        #[cfg(test)]
        tcp_probe: cfg.tcp_probe.clone(),
        mtu: cfg.mtu,
        mtu_u16,
        accept_inbound: cfg.accept_inbound,
        relay: RelayProtocols {
            tcp: cfg.tcp_relay,
            udp: cfg.udp_relay,
            icmp: cfg.icmp_relay,
        },
        local_ips: local_ips.clone(),
        ingress_rx,
        tunnel_egress_tx: tunnel_egress_tx.clone(),
        rx_wake: Arc::clone(&rx_wake),
        shared: Arc::clone(&shared),
        ingress_closed: false,
    };

    let stack = ShardedNetstack::from_devices(shard_config, vec![device])?;
    let tcp_listener = if cfg.accept_inbound && cfg.tcp_relay {
        Some(stack.listen_transparent(TcpFingerprintProfile::default())?)
    } else {
        None
    };
    let udp_netstack = if cfg.udp_relay {
        Some(stack.bind_udp_transparent()?)
    } else {
        None
    };
    let icmp_netstack = if cfg.icmp_relay {
        Some(stack.bind_icmp_transparent()?)
    } else {
        None
    };

    let stack_slot = Arc::new(RwLock::new(Some(stack)));
    let telemetry = Arc::new(WeneedStackTelemetry::new(
        budget_bytes,
        congestion_algorithm,
        Arc::clone(&stack_slot),
    ));

    let task = tokio::spawn(run_weneed_wg_supervisor(SupervisorArgs {
        cfg: Arc::clone(&cfg),
        local_v4,
        local_v6,
        local_ips,
        stack: stack_slot,
        telemetry: Arc::clone(&telemetry),
        shared,
        rx_wake: Arc::clone(&rx_wake),
        cmd_notify: Arc::clone(&cmd_notify),
        cmd_rx,
        tunnel_egress_tx,
        tcp_listener,
        accepted_tcp: accepted_tcp_tx,
        udp_netstack,
        accepted_udp: accepted_udp_tx,
        icmp_netstack,
        accepted_icmp: accepted_icmp_tx,
        stop_rx,
    }));

    let handle = WgVirtualStackHandle::from_parts(
        cfg,
        cmd_tx,
        ingress_tx,
        cmd_notify,
        rx_wake,
        stop_tx.subscribe(),
        Some(telemetry),
    );
    let receivers = WgStackAcceptedReceivers {
        tcp: accepted_tcp_rx,
        udp: accepted_udp_rx,
        icmp: accepted_icmp_rx,
    };
    Ok((
        WgVirtualStack::from_parts(handle, stop_tx, task),
        receivers,
    ))
}

struct SupervisorArgs {
    cfg: Arc<WgStackConfig>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    local_ips: HashSet<IpAddr>,
    stack: Arc<RwLock<Option<ShardedNetstack>>>,
    telemetry: Arc<WeneedStackTelemetry>,
    shared: Arc<WeneedWgShared>,
    rx_wake: Arc<Notify>,
    cmd_notify: Arc<Notify>,
    cmd_rx: mpsc::Receiver<StackCmd>,
    tunnel_egress_tx: mpsc::Sender<Vec<u8>>,
    tcp_listener: Option<NetstackTcpListener>,
    accepted_tcp: mpsc::Sender<AcceptedWgTcpFlow>,
    udp_netstack: Option<NetstackUdpChannel>,
    accepted_udp: mpsc::Sender<AcceptedWgUdpFlow>,
    icmp_netstack: Option<NetstackIcmpChannel>,
    accepted_icmp: mpsc::Sender<AcceptedWgIcmpEcho>,
    stop_rx: watch::Receiver<bool>,
}

async fn accept_next_tcp(
    listener: Option<&NetstackTcpListener>,
) -> io::Result<NetstackTcpStream> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

async fn recv_next_udp(
    chan: Option<&NetstackUdpChannel>,
) -> io::Result<(Bytes, NsIpEndpoint, NsIpEndpoint)> {
    match chan {
        Some(c) => c.recv_with_destination().await,
        None => std::future::pending().await,
    }
}

async fn recv_next_icmp(
    chan: Option<&NetstackIcmpChannel>,
) -> io::Result<(Bytes, IcmpReply)> {
    match chan {
        Some(c) => c.recv_with_reply().await,
        None => std::future::pending().await,
    }
}

async fn sleep_optional_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

struct SupervisorState {
    cfg: Arc<WgStackConfig>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    local_ips: HashSet<IpAddr>,
    began: Instant,
    next_flow_id: u64,
    stack: Arc<RwLock<Option<ShardedNetstack>>>,
    shared: Arc<WeneedWgShared>,
    cmd_notify: Arc<Notify>,
    tunnel_egress_tx: mpsc::Sender<Vec<u8>>,
    accepted_tcp: mpsc::Sender<AcceptedWgTcpFlow>,
    accepted_udp: mpsc::Sender<AcceptedWgUdpFlow>,
    accepted_icmp: mpsc::Sender<AcceptedWgIcmpEcho>,
    inbound_udp_reply_tx: mpsc::Sender<InboundUdpReply>,
    outbound_udp: HashMap<u16, mpsc::Sender<WgUdpDatagram>>,
    inbound_udp: HashMap<WgUdpNatSessionKey, InboundUdpSession>,
    pending_pings: HashMap<PingKey, (oneshot::Sender<io::Result<Instant>>, Instant)>,
    connect_tasks: JoinSet<()>,
    stop_rx: watch::Receiver<bool>,
}

impl Drop for SupervisorState {
    fn drop(&mut self) {
        // TCP stream guards may retain the shared classifier after the UDP
        // actor has gone away. No later return can be consumed at that point.
        let retired = std::mem::take(
            &mut self
                .shared
                .ports
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .used_udp_ports,
        );
        drop(retired);
    }
}

impl SupervisorState {
    fn release_udp_port(&mut self, port: u16) {
        self.outbound_udp.remove(&port);
        self.shared.release_udp_port(port);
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

    fn alloc_flow_id(&mut self) -> u64 {
        let id = self.next_flow_id;
        self.next_flow_id = self.next_flow_id.wrapping_add(1).max(1);
        id
    }

    async fn handle_cmd(
        &mut self,
        cmd: StackCmd,
        ports: &mut PortReturns,
        udp_netstack: Option<&NetstackUdpChannel>,
    ) -> bool {
        ports.before_command(&cmd, |port| self.release_udp_port(port));
        match cmd {
            StackCmd::DialTcp {
                dst,
                deadline,
                reply_tx,
            } => {
                if *self.stop_rx.borrow() {
                    let _ = reply_tx.send(Err(stack_stopped()));
                    return false;
                }
                if reply_tx.is_closed() {
                    return true;
                }
                if tokio::time::Instant::now() >= deadline {
                    let _ = reply_tx.send(Err(connect_timed_out()));
                    return true;
                }
                if self.shared.active_flow_count() >= self.cfg.max_flows {
                    let _ = reply_tx.send(Err(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "WireGuard endpoint TCP flow budget exceeded",
                    )));
                    return true;
                }
                let local_ip = match self.local_ip_for(dst.ip()) {
                    Ok(ip) => ip,
                    Err(err) => {
                        let _ = reply_tx.send(Err(err));
                        return true;
                    }
                };
                let (reservation, handshake_notify) =
                    match self.shared.reserve_outbound_tcp(local_ip, dst) {
                        Ok(reserved) => reserved,
                        Err(err) => {
                            let _ = reply_tx.send(Err(err));
                            return true;
                        }
                    };
                let flow_id = self.alloc_flow_id();
                let stack = Arc::clone(&self.stack);
                let began = self.began;
                let stop_rx = self.stop_rx.clone();
                self.connect_tasks.spawn(run_outbound_tcp_connect(
                    OutboundTcpConnectArgs {
                        stack,
                        reservation,
                        began,
                        flow_id,
                        handshake_notify,
                        deadline,
                        stop_rx,
                        reply_tx,
                    },
                ));
            }
            StackCmd::OpenOutboundUdp { reply_tx } => {
                let res = ports.allocate(|| self.shared.alloc_udp_port()).map(|guard| {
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
                    && let Some(udp_chan) = udp_netstack
                    && let Err(err) = udp_chan.send_from_retaining(
                        sock_to_netstack(src),
                        sock_to_netstack(dst),
                        payload,
                        guard,
                    )
                    && err.kind() == io::ErrorKind::BrokenPipe
                {
                    return false;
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
                    Err(err) => {
                        let _ = reply_tx.send(Err(err));
                        return true;
                    }
                };
                let msg_type = match dst {
                    IpAddr::V4(_) => 8u8,
                    IpAddr::V6(_) => 128u8,
                };
                let [id_hi, id_lo] = id.to_be_bytes();
                let [seq_hi, seq_lo] = seq.to_be_bytes();
                let rest = [id_hi, id_lo, seq_hi, seq_lo];
                let ping_key = PingKey {
                    remote_ip: dst,
                    id,
                    seq,
                };
                self.pending_pings
                    .insert(ping_key, (reply_tx, Instant::now()));
                let send_res = {
                    let guard = self.stack.read().await;
                    match guard.as_ref() {
                        Some(ns) => ns.send_icmp_from(
                            ip_to_netstack(src),
                            ip_to_netstack(dst),
                            msg_type,
                            0,
                            rest,
                            Bytes::from(payload),
                        ),
                        None => Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "WireGuard stack stopped",
                        )),
                    }
                };
                if let Err(err) = send_res {
                    let broken = err.kind() == io::ErrorKind::BrokenPipe;
                    if let Some((tx, _)) = self.pending_pings.remove(&ping_key) {
                        let _ = tx.send(Err(err));
                    }
                    if broken {
                        return false;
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
                let msg_type = match src_ip {
                    IpAddr::V4(_) => 0u8,
                    IpAddr::V6(_) => 129u8,
                };
                let [id_hi, id_lo] = id.to_be_bytes();
                let [seq_hi, seq_lo] = seq.to_be_bytes();
                let rest = [id_hi, id_lo, seq_hi, seq_lo];
                let res = {
                    let guard = self.stack.read().await;
                    match guard.as_ref() {
                        Some(ns) => ns.send_icmp_from(
                            ip_to_netstack(src_ip),
                            ip_to_netstack(dst_ip),
                            msg_type,
                            0,
                            rest,
                            Bytes::from(payload),
                        ),
                        None => Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "WireGuard stack stopped",
                        )),
                    }
                };
                let broken = res
                    .as_ref()
                    .is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe);
                let _ = reply_tx.send(res);
                if broken {
                    return false;
                }
            }
            StackCmd::SendRawL3(pkt) => {
                if let Err(mpsc::error::TrySendError::Closed(_)) =
                    self.tunnel_egress_tx.try_send(pkt)
                {
                    self.shared.record_terminal_error(io::ErrorKind::BrokenPipe);
                    return false;
                }
            }
            StackCmd::RevokePeer { peer_id } => {
                self.inbound_udp.retain(|k, _| k.peer_id != peer_id);
                self.shared.abort_peer_flows(peer_id);
            }
        }
        true
    }

    fn handle_accepted_tcp(&mut self, stream: NetstackTcpStream) {
        let source = stream.remote_addr();
        let destination = stream.local_addr();
        let key = FlowKey {
            source,
            destination,
        };
        let Some(peer_id) = self
            .shared
            .take_syn_peer(key)
            .or_else(|| self.shared.peer_for_src_ip(source.ip()))
        else {
            drop(stream);
            return;
        };
        if self.shared.active_flow_count() >= self.cfg.max_flows {
            drop(stream);
            return;
        }
        let flow_id = self.alloc_flow_id();
        let abort = Arc::new(FlowAbortState::new(self.began));
        self.shared
            .register_active_flow(flow_id, Some(peer_id), Arc::clone(&abort));
        let guard = FlowDropGuard {
            shared: Arc::clone(&self.shared),
            flow_id,
            outbound: None,
        };
        let wg_stream = WgTcpStream::from_weneed(
            destination,
            source,
            WeneedWgTcpStream::new(stream, abort, guard),
        );
        let accepted = AcceptedWgTcpFlow {
            peer_id,
            source,
            destination,
            stream: wg_stream,
        };
        if self.accepted_tcp.try_send(accepted).is_err() {
            // Dropping `accepted` drops `wg_stream` -> detaches NetstackTcpStream & unregisters flow.
        }
    }

    fn handle_inbound_udp(&mut self, payload: &[u8], src_ep: NsIpEndpoint, dst_ep: NsIpEndpoint) {
        let src: SocketAddr = src_ep.into();
        let dst: SocketAddr = dst_ep.into();
        if self.local_ips.contains(&dst.ip())
            && let Some(tx) = self.outbound_udp.get(&dst.port())
        {
            let _ = tx.try_send(WgUdpDatagram {
                src,
                dst,
                payload: payload.to_vec(),
            });
            return;
        }
        if !self.cfg.accept_inbound {
            return;
        }
        let Some(peer_id) = self
            .shared
            .take_udp_peer(src, dst)
            .or_else(|| self.shared.peer_for_src_ip(src.ip()))
        else {
            return;
        };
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
            let _ = sess.tx.try_send(WgUdpDatagram {
                src,
                dst,
                payload: payload.to_vec(),
            });
            return;
        }
        if self.cfg.max_udp_sessions > 0 && self.inbound_udp.len() >= self.cfg.max_udp_sessions {
            return;
        }
        let (tx, rx) = mpsc::channel(256);
        let _ = tx.try_send(WgUdpDatagram {
            src,
            dst,
            payload: payload.to_vec(),
        });
        let accepted = accepted_wg_udp_flow(
            peer_id,
            src,
            dst,
            rx,
            self.inbound_udp_reply_tx.clone(),
            Arc::clone(&self.cmd_notify),
        );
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

    fn handle_inbound_icmp(&mut self, body: Bytes, reply: &IcmpReply) {
        let meta = reply.metadata();
        let is_v4 = matches!(meta.source.address, NsIpAddress::V4(_));
        let is_echo_rep = matches!(
            (is_v4, meta.message_type, meta.code),
            (true, 0, 0) | (false, 129, 0)
        );
        let is_echo_req = matches!(
            (is_v4, meta.message_type, meta.code),
            (true, 8, 0) | (false, 128, 0)
        );
        let src_ip = IpAddr::from(meta.source.address);
        let dst_ip = IpAddr::from(meta.destination.address);
        let id = u16::from_be_bytes([meta.rest_of_header[0], meta.rest_of_header[1]]);
        let seq = u16::from_be_bytes([meta.rest_of_header[2], meta.rest_of_header[3]]);

        if is_echo_rep {
            if let Some((tx, _)) = self.pending_pings.remove(&PingKey {
                remote_ip: src_ip,
                id,
                seq,
            }) {
                let _ = tx.send(Ok(Instant::now()));
            }
            return;
        }
        if !is_echo_req || !self.cfg.accept_inbound || !self.cfg.icmp_relay {
            return;
        }
        if !self.cfg.route_local_icmp && self.local_ips.contains(&dst_ip) {
            let _ = reply.reply_echo(body);
            return;
        }
        let meta_entry = self.shared.take_icmp_meta(src_ip, dst_ip, id, seq);
        let peer_id = meta_entry
            .map(|(pid, _)| pid)
            .or_else(|| self.shared.peer_for_src_ip(src_ip));
        let dscp = meta_entry.and_then(|(_, dscp)| dscp);
        let Some(peer_id) = peer_id else {
            return;
        };
        let _ = self.accepted_icmp.try_send(AcceptedWgIcmpEcho {
            peer_id,
            src_ip,
            dst_ip,
            id,
            seq,
            payload: body.to_vec(),
            dscp,
        });
    }

    fn run_maintenance(&mut self) {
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
        self.shared.abort_idle_flows(self.cfg.idle_timeout);
    }
}

struct OutboundTcpConnectArgs {
    stack: Arc<RwLock<Option<ShardedNetstack>>>,
    reservation: OutboundConnectReservation,
    began: Instant,
    flow_id: u64,
    handshake_notify: Arc<Notify>,
    deadline: tokio::time::Instant,
    stop_rx: watch::Receiver<bool>,
    reply_tx: oneshot::Sender<io::Result<WgTcpStream>>,
}

async fn run_outbound_tcp_connect(args: OutboundTcpConnectArgs) {
    let OutboundTcpConnectArgs {
        stack,
        mut reservation,
        began,
        flow_id,
        handshake_notify,
        deadline,
        mut stop_rx,
        mut reply_tx,
    } = args;
    let key = reservation.key;
    let port = reservation.port;

    let local_ep = sock_to_netstack(key.source);
    let remote_ep = sock_to_netstack(key.destination);
    let flow_tuple = NsFlowTuple::new(local_ep, remote_ep);

    if *stop_rx.borrow() {
        let _ = reply_tx.send(Err(stack_stopped()));
        return;
    }
    if reply_tx.is_closed() {
        return;
    }
    if tokio::time::Instant::now() >= deadline {
        let _ = reply_tx.send(Err(connect_timed_out()));
        return;
    }

    let open = async {
        let guard = stack.read().await;
        let ns = guard.as_ref().ok_or_else(stack_stopped)?;
        ns.connect(local_ep, remote_ep, TcpFingerprintProfile::default())
            .await
            .map_err(|err| {
                if err.kind() == io::ErrorKind::WouldBlock {
                    io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "WireGuard endpoint TCP memory budget exceeded",
                    )
                } else {
                    err
                }
            })
    };
    let opened = tokio::select! {
        biased;
        _ = stop_rx.changed() => Err(stack_stopped()),
        () = reply_tx.closed() => return,
        result = open => result,
        () = tokio::time::sleep_until(deadline) => Err(connect_timed_out()),
    };
    let stream = match opened {
        Ok(stream) => stream,
        Err(err) => {
            let _ = reply_tx.send(Err(err));
            return;
        }
    };

    let snapshot = || async {
        let guard = stack.read().await;
        let ns = guard.as_ref().ok_or_else(stack_stopped)?;
        let states = ns.flow_states().await.map_err(|_| stack_stopped())?;
        Ok(states
            .into_iter()
            .find(|(flow, _)| *flow == flow_tuple)
            .map(|(_, st)| st))
    };
    let result = wait_tcp_terminal(
        &mut stop_rx,
        &mut reply_tx,
        deadline,
        &handshake_notify,
        snapshot,
    )
    .await;
    if *stop_rx.borrow() {
        let _ = reply_tx.send(Err(stack_stopped()));
        return;
    }
    if reply_tx.is_closed() {
        return;
    }
    if let Err(err) = result {
        let _ = reply_tx.send(Err(err));
        return;
    }
    let abort = Arc::new(FlowAbortState::new(began));
    reservation
        .shared
        .register_active_flow(flow_id, None, Arc::clone(&abort));
    let drop_guard = FlowDropGuard {
        shared: Arc::clone(&reservation.shared),
        flow_id,
        outbound: Some((key, port)),
    };
    reservation.disarm();
    let wg_stream = WgTcpStream::from_weneed(
        key.source,
        key.destination,
        WeneedWgTcpStream::new(stream, abort, drop_guard),
    );
    let _ = reply_tx.send(Ok(wg_stream));
}

async fn wait_tcp_terminal<F: Future<Output = io::Result<Option<NsTcpState>>>>(
    stop: &mut watch::Receiver<bool>,
    reply: &mut oneshot::Sender<io::Result<WgTcpStream>>,
    deadline: tokio::time::Instant,
    handshake: &Notify,
    mut snapshot: impl FnMut() -> F,
) -> io::Result<()> {
    let mut fallback_poll = tokio::time::interval_at(
        tokio::time::Instant::now() + CONNECT_FALLBACK_POLL_INTERVAL,
        CONNECT_FALLBACK_POLL_INTERVAL,
    );
    fallback_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *stop.borrow() || stop.has_changed().is_err() {
            return Err(stack_stopped());
        }
        if reply.is_closed() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        // State queries themselves await the stack lock and worker replies.
        // At expiry allow one final snapshot, bounded by the same watchdog
        // as the caller. Neither notifications nor slow workers renew it.
        let final_check = tokio::time::Instant::now() >= deadline;
        let limit = if final_check {
            confirmation_limit(deadline)
        } else {
            deadline
        };
        let state = tokio::select! {
            biased;
            _ = stop.changed() => return Err(stack_stopped()),
            () = reply.closed() => return Err(io::ErrorKind::Interrupted.into()),
            result = snapshot() => result?,
            () = tokio::time::sleep_until(limit) => {
                if final_check {
                    return Err(connect_timed_out());
                }
                continue;
            }
        };
        match state {
            Some(
                NsTcpState::Established
                | NsTcpState::CloseWait
                | NsTcpState::FinWait1
                | NsTcpState::FinWait2
                | NsTcpState::Closing
                | NsTcpState::LastAck
                | NsTcpState::TimeWait,
            ) => return Ok(()),
            Some(NsTcpState::Closed) | None => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "WireGuard TCP connection reset or closed",
                ));
            }
            Some(NsTcpState::SynSent | NsTcpState::SynReceived | NsTcpState::Listen) => {}
        }
        if final_check {
            return Err(connect_timed_out());
        }
        // Every wake returns to the same arbitration point. An ACK or RST
        // notification can precede the actual state change in the worker.
        tokio::select! {
            biased;
            _ = stop.changed() => return Err(stack_stopped()),
            () = reply.closed() => return Err(io::ErrorKind::Interrupted.into()),
            () = tokio::time::sleep_until(deadline) => {}
            () = handshake.notified() => {}
            _ = fallback_poll.tick() => {}
        }
    }
}

async fn run_weneed_wg_supervisor(mut args: SupervisorArgs) {
    let mut ports = PortReturns::new();
    let (inbound_udp_reply_tx, mut inbound_udp_reply_rx) = mpsc::channel::<InboundUdpReply>(512);
    let backend_closed_notify = Arc::clone(&args.shared.backend_closed_notify);
    let flood_yield_notify = Arc::clone(&args.shared.flood_yield_notify);

    let mut state = SupervisorState {
        cfg: args.cfg,
        local_v4: args.local_v4,
        local_v6: args.local_v6,
        local_ips: args.local_ips,
        began: Instant::now(),
        next_flow_id: 1,
        stack: Arc::clone(&args.stack),
        shared: Arc::clone(&args.shared),
        cmd_notify: args.cmd_notify,
        tunnel_egress_tx: args.tunnel_egress_tx,
        accepted_tcp: args.accepted_tcp,
        accepted_udp: args.accepted_udp,
        accepted_icmp: args.accepted_icmp,
        inbound_udp_reply_tx,
        outbound_udp: HashMap::new(),
        inbound_udp: HashMap::new(),
        pending_pings: HashMap::new(),
        connect_tasks: JoinSet::new(),
        stop_rx: args.stop_rx.clone(),
    };

    let mut maintenance_tick = tokio::time::interval(MAINTENANCE_TICK_INTERVAL);
    maintenance_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut flood_drain_due: Option<tokio::time::Instant> = None;

    loop {
        if *args.stop_rx.borrow() || args.shared.has_terminal_error() {
            break;
        }
        // Fair (non-biased) select across all control & data-plane arms so outbound UDP, ICMP,
        // timers, and shutdown cannot be starved by inbound bursts.
        tokio::select! {
            _ = args.stop_rx.changed() => {
                if *args.stop_rx.borrow() {
                    break;
                }
            }
            () = backend_closed_notify.notified() => {
                break;
            }
            () = flood_yield_notify.notified() => {
                if flood_drain_due.is_none() {
                    flood_drain_due = Some(tokio::time::Instant::now() + FLOOD_YIELD_DELAY);
                }
            }
            () = sleep_optional_deadline(flood_drain_due), if flood_drain_due.is_some() => {
                flood_drain_due = None;
                if args.shared.take_ingress_more_pending() {
                    args.rx_wake.notify_one();
                }
            }
            Some(_) = state.connect_tasks.join_next(), if !state.connect_tasks.is_empty() => {}
            Some(port) = ports.next() => state.release_udp_port(port),
            cmd = args.cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                if !state.handle_cmd(cmd, &mut ports, args.udp_netstack.as_ref()).await {
                    break;
                }
            }
            tcp_res = accept_next_tcp(args.tcp_listener.as_ref()), if args.tcp_listener.is_some() => {
                match tcp_res {
                    Ok(stream) => state.handle_accepted_tcp(stream),
                    Err(_) => break,
                }
            }
            udp_in = recv_next_udp(args.udp_netstack.as_ref()), if args.udp_netstack.is_some() => {
                match udp_in {
                    Ok((payload, src, dst)) => {
                        ports.drain(|port| state.release_udp_port(port));
                        state.handle_inbound_udp(&payload, src, dst);
                    }
                    Err(_) => break,
                }
            }
            rep = inbound_udp_reply_rx.recv() => {
                let Some(rep) = rep else { break };
                if let Some(udp_chan) = args.udp_netstack.as_ref()
                    && let Err(err) = udp_chan.send_from(
                        sock_to_netstack(rep.from),
                        sock_to_netstack(rep.to),
                        Bytes::from(rep.payload),
                    )
                    && err.kind() == io::ErrorKind::BrokenPipe
                {
                    break;
                }
            }
            icmp_in = recv_next_icmp(args.icmp_netstack.as_ref()), if args.icmp_netstack.is_some() => {
                match icmp_in {
                    Ok((body, reply)) => state.handle_inbound_icmp(body, &reply),
                    Err(_) => break,
                }
            }
            _ = maintenance_tick.tick() => {
                if args.shared.take_ingress_more_pending() {
                    args.rx_wake.notify_one();
                }
                state.run_maintenance();
            }
        }
    }

    // Publish backend shutdown before aborting reply owners. A dropped
    // oneshot alone can also indicate an isolated worker failure.
    args.cmd_rx.close();
    // Deterministic zero-leak teardown:
    // 1. Abort all active TCP stream handles so callers wake and release `NetstackTcpStream`.
    args.shared.abort_all_flows();

    // 2. Abort and join any in-flight outbound TCP connect tasks before dropping stack channels.
    state.connect_tasks.abort_all();
    while state.connect_tasks.join_next().await.is_some() {}

    // 3. Drop listeners, channels, and pending tables before shutting down `ShardedNetstack`.
    drop(args.tcp_listener.take());
    drop(args.udp_netstack.take());
    drop(args.icmp_netstack.take());
    state.outbound_udp.clear();
    state.inbound_udp.clear();
    state.pending_pings.clear();
    drop(state);

    // 4. Shut down `ShardedNetstack` and join its worker task (drops `WgNetstackDevice`).
    let owned_stack = args.stack.write().await.take();
    if let Some(mut ns) = owned_stack {
        ns.shutdown().await;
        let (used, peak) = ns.budget_snapshot().unwrap_or((0, 0));
        args.telemetry.record_final_usage(used, peak);
    }
}

#[cfg(test)]
mod udp_shutdown_tests;

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn pending_udp_release_is_reclaimed_before_allocation() {
        let shared = WeneedWgShared::new(1);
        let (tx, _rx) = mpsc::channel::<WgUdpDatagram>(1);
        let mut outbound_udp = HashMap::from([(FIRST_EPHEMERAL, tx)]);
        shared.ports.lock().expect("port pool").used_udp_ports.extend(FIRST_EPHEMERAL..=u16::MAX);
        let mut ports = PortReturns::new();
        drop(ports.allocate(|| Ok(FIRST_EPHEMERAL)).expect("return slot"));
        let (reply_tx, _reply_rx) = oneshot::channel();
        let cmd = StackCmd::OpenOutboundUdp { reply_tx };
        ports.before_command(&cmd, |port| {
            assert!(outbound_udp.remove(&port).is_some());
            shared.release_udp_port(port);
        });
        assert!(outbound_udp.is_empty());
        assert_eq!(shared.alloc_udp_port().expect("reused port"), FIRST_EPHEMERAL);
        ports.drain(|port| panic!("duplicate return for {port}"));
    }

    #[tokio::test]
    async fn unpolled_connect_releases_its_reserved_port_and_notification() {
        let shared = Arc::new(WeneedWgShared::new(1));
        let (reservation, handshake_notify) = shared
            .reserve_outbound_tcp(
                "10.55.0.1".parse().unwrap(),
                "10.55.0.2:443".parse().unwrap(),
            )
            .unwrap();
        let port = reservation.port;
        let (_stop, stop_rx) = watch::channel(false);
        let (reply_tx, reply_rx) = oneshot::channel();
        let pending = run_outbound_tcp_connect(OutboundTcpConnectArgs {
            stack: Arc::new(RwLock::new(None)),
            reservation,
            began: Instant::now(),
            flow_id: 1,
            handshake_notify,
            deadline: tokio::time::Instant::now() + Duration::from_secs(5),
            stop_rx,
            reply_tx,
        });
        assert!(shared.has_pending_connects() && shared.has_any_outbound_tcp());
        drop(pending);
        assert!(reply_rx.await.is_err());
        assert!(!shared.has_pending_connects());
        assert!(!shared.has_any_outbound_tcp());
        assert!(!shared.ports.lock().unwrap().used_tcp_ports.contains(&port));
    }

    #[tokio::test]
    async fn deadline_checks_one_terminal_snapshot_even_with_repeated_notifications() {
        for (state, expected) in [
            (Some(NsTcpState::Established), None),
            (Some(NsTcpState::CloseWait), None),
            (
                Some(NsTcpState::Closed),
                Some(io::ErrorKind::ConnectionRefused),
            ),
            (None, Some(io::ErrorKind::ConnectionRefused)),
            (Some(NsTcpState::SynSent), Some(io::ErrorKind::TimedOut)),
        ] {
            let (_stop, mut stopped) = watch::channel(false);
            let (mut tx, _rx) = oneshot::channel();
            let notify = Notify::new();
            notify.notify_one();
            let mut reads = 0;
            let result = wait_tcp_terminal(
                &mut stopped,
                &mut tx,
                tokio::time::Instant::now(),
                &notify,
                || {
                    reads += 1;
                    assert_eq!(reads, 1, "notification renewed the final probe");
                    notify.notify_one();
                    std::future::ready(Ok(state))
                },
            )
            .await;
            assert_eq!(reads, 1);
            assert_eq!(result.err().map(|e| e.kind()), expected);
        }
    }

    #[tokio::test]
    async fn stop_then_cancellation_precede_state_and_timeout() {
        for stopping in [true, false] {
            let (stop, mut stopped) = watch::channel(false);
            let (mut tx, rx) = oneshot::channel();
            if stopping {
                stop.send(true).unwrap();
                stopped.borrow_and_update();
            }
            drop(rx);
            let error = wait_tcp_terminal(
                &mut stopped,
                &mut tx,
                tokio::time::Instant::now(),
                &Notify::new(),
                || std::future::ready(Ok(Some(NsTcpState::Established))),
            )
            .await
            .unwrap_err();
            let expected = if stopping {
                io::ErrorKind::BrokenPipe
            } else {
                io::ErrorKind::Interrupted
            };
            assert_eq!(error.kind(), expected);
        }
    }

    #[tokio::test]
    async fn handshake_and_poll_wakes_only_request_a_new_snapshot() {
        let (_stop, mut stopped) = watch::channel(false);
        let (mut tx, _rx) = oneshot::channel();
        let notify = Notify::new();
        let mut reads = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        wait_tcp_terminal(&mut stopped, &mut tx, deadline, &notify, || {
            reads += 1;
            if reads == 1 {
                notify.notify_one();
            }
            std::future::ready(Ok(Some(if reads < 3 {
                NsTcpState::SynSent
            } else {
                NsTcpState::Established
            })))
        })
        .await
        .unwrap();
        assert_eq!(reads, 3);
    }

    #[tokio::test]
    async fn final_snapshot_cannot_wait_forever_for_a_worker() {
        let (_stop, mut stopped) = watch::channel(false);
        let (mut tx, _rx) = oneshot::channel();
        let notify = Notify::new();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            wait_tcp_terminal(
                &mut stopped,
                &mut tx,
                tokio::time::Instant::now(),
                &notify,
                std::future::pending,
            ),
        )
        .await
        .expect("final state query exceeded the watchdog");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn build_weneed_wg_shard_config_handles_zero_small_and_large_memory_limits() {
        // 0 -> platform default (desktop_server on non-mobile, mobile on Android/iOS).
        let cfg_zero = WgStackConfig {
            max_memory_bytes: 0,
            max_flows: 512,
            ..WgStackConfig::default()
        };
        let shard_zero = build_weneed_wg_shard_config(&cfg_zero);
        assert!(shard_zero.budget.max_total_memory_bytes >= 20 * 1024 * 1024);
        assert_eq!(shard_zero.budget.max_tcp_flows, 512);
        assert_eq!(shard_zero.budget.delayed_ack_ms, 0);

        // Small: 64 KiB
        let cfg_64k = WgStackConfig {
            max_memory_bytes: 64 * 1024,
            max_flows: 16,
            ..WgStackConfig::default()
        };
        let shard_64k = build_weneed_wg_shard_config(&cfg_64k);
        assert_eq!(shard_64k.budget.max_total_memory_bytes, 64 * 1024);
        assert!(shard_64k.budget.max_ooo_bytes_global <= 16 * 1024);
        assert!(shard_64k.budget.max_ip_frag_bytes_global <= 8 * 1024);
        assert!(shard_64k.budget.per_flow_max_rx_bytes <= 32 * 1024);
        assert!(shard_64k.budget.per_flow_max_tx_bytes <= 32 * 1024);
        assert!(
            shard_64k.budget.per_flow_initial_rx_bytes
                + shard_64k.budget.per_flow_initial_tx_bytes
                <= 32 * 1024
        );

        // Tiny extreme: 1 byte (must not panic or divide by zero).
        let cfg_tiny = WgStackConfig {
            max_memory_bytes: 1,
            max_flows: 0,
            ..WgStackConfig::default()
        };
        let shard_tiny = build_weneed_wg_shard_config(&cfg_tiny);
        assert_eq!(shard_tiny.budget.max_total_memory_bytes, 1);
        assert_eq!(shard_tiny.budget.max_tcp_flows, 1);
        assert_eq!(shard_tiny.budget.max_half_open_syn, 1);

        // Medium: 1 MiB
        let cfg_1m = WgStackConfig {
            max_memory_bytes: 1024 * 1024,
            max_flows: 128,
            ..WgStackConfig::default()
        };
        let shard_1m = build_weneed_wg_shard_config(&cfg_1m);
        assert_eq!(shard_1m.budget.max_total_memory_bytes, 1024 * 1024);
        assert!(shard_1m.budget.max_ooo_bytes_global <= 256 * 1024);
        assert!(shard_1m.budget.max_ip_frag_bytes_global <= 128 * 1024);

        // Very large: u64::MAX (clamped cleanly to usize::MAX without overflow).
        let cfg_huge = WgStackConfig {
            max_memory_bytes: u64::MAX,
            ..WgStackConfig::default()
        };
        let shard_huge = build_weneed_wg_shard_config(&cfg_huge);
        assert_eq!(shard_huge.budget.max_total_memory_bytes, usize::MAX);
    }

    #[test]
    fn build_weneed_wg_shard_config_maps_bbr_default_and_cubic() {
        // Default WgStackConfig uses BBR with real congestion control enabled (never LocalNoControl).
        let cfg_default = WgStackConfig::default();
        assert_eq!(cfg_default.tcp_congestion, WireguardTcpCongestion::Bbr);
        let shard_default = build_weneed_wg_shard_config(&cfg_default);
        assert!(!shard_default.local_no_control);
        assert_eq!(shard_default.algorithm, CongestionAlgorithm::Bbr);
        assert_eq!(shard_default.congestion_algorithm(), CongestionAlgorithm::Bbr);

        // Explicit BBR.
        let cfg_bbr = WgStackConfig {
            tcp_congestion: WireguardTcpCongestion::Bbr,
            ..WgStackConfig::default()
        };
        let shard_bbr = build_weneed_wg_shard_config(&cfg_bbr);
        assert!(!shard_bbr.local_no_control);
        assert_eq!(shard_bbr.algorithm, CongestionAlgorithm::Bbr);
        assert_eq!(shard_bbr.congestion_algorithm(), CongestionAlgorithm::Bbr);

        // Explicit Cubic.
        let cfg_cubic = WgStackConfig {
            tcp_congestion: WireguardTcpCongestion::Cubic,
            ..WgStackConfig::default()
        };
        let shard_cubic = build_weneed_wg_shard_config(&cfg_cubic);
        assert!(!shard_cubic.local_no_control);
        assert_eq!(shard_cubic.algorithm, CongestionAlgorithm::Cubic);
        assert_eq!(
            shard_cubic.congestion_algorithm(),
            CongestionAlgorithm::Cubic
        );
    }

    #[tokio::test]
    async fn wg_netstack_device_enables_send_parts_and_preserves_backpressure() {
        use weneed_netstack_tokio::PacketParts;

        let (_ingress_tx, ingress_rx) = mpsc::channel(8);
        let (egress_tx, mut egress_rx) = mpsc::channel(1);
        let shared = Arc::new(WeneedWgShared::new(64));
        let mut device = WgNetstackDevice {
            tcp_probe: None,
            mtu: 1420,
            mtu_u16: 1420,
            accept_inbound: false,
            relay: RelayProtocols {
                tcp: true,
                udp: true,
                icmp: false,
            },
            local_ips: HashSet::new(),
            ingress_rx,
            tunnel_egress_tx: egress_tx,
            rx_wake: Arc::new(Notify::new()),
            shared: Arc::clone(&shared),
            ingress_closed: false,
        };
        assert!(device.supports_send_parts());

        // Split IPv4 TCP ACK+data packet: 40B IP+TCP header in `head`, 8B payload separate.
        let mut v4_head = vec![0u8; 40];
        v4_head[0] = 0x45;
        v4_head[2..4].copy_from_slice(&48u16.to_be_bytes());
        v4_head[9] = 6;
        v4_head[12..16].copy_from_slice(&[10, 0, 0, 1]);
        v4_head[16..20].copy_from_slice(&[10, 0, 0, 2]);
        v4_head[20..22].copy_from_slice(&40001u16.to_be_bytes());
        v4_head[22..24].copy_from_slice(&443u16.to_be_bytes());
        v4_head[32] = 0x50;
        v4_head[33] = 0x10; // ACK
        let payload = b"wg-parts";

        let key = FlowKey {
            source: "10.0.0.1:40001".parse().unwrap(),
            destination: "10.0.0.2:443".parse().unwrap(),
        };
        let connect_notify = Arc::new(Notify::new());
        shared
            .pending_connects
            .lock()
            .unwrap()
            .insert(key, Arc::clone(&connect_notify));
        shared.pending_connect_count.fetch_add(1, Ordering::AcqRel);

        let mut batch = PacketPartsBatch::with_capacity(4);
        assert!(batch.push(PacketParts::new_split(
            Bytes::from(v4_head.clone()),
            Bytes::from_static(payload),
        )));
        assert!(batch.push(PacketParts::new_split(
            Bytes::from(v4_head.clone()),
            Bytes::from_static(b"second!!"),
        )));

        // Channel capacity = 1 -> accepts 1st packet, leaves 2nd packet intact in `batch`.
        let accepted = device.send_parts_batch(&mut batch).unwrap();
        assert_eq!(accepted, 1);
        assert_eq!(batch.len(), 1);
        tokio::time::timeout(Duration::from_millis(200), connect_notify.notified())
            .await
            .expect("split non-SYN TCP egress must notify pending connect");

        // Second call while full -> WouldBlock, batch still has 1 entry.
        assert_eq!(
            device.send_parts_batch(&mut batch).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(batch.len(), 1);

        let first_frame = egress_rx.try_recv().unwrap();
        let mut expected_first = v4_head.clone();
        expected_first.extend_from_slice(payload);
        assert_eq!(first_frame, expected_first);

        // Drain frees capacity -> second packet accepted cleanly.
        assert_eq!(device.send_parts_batch(&mut batch).unwrap(), 1);
        assert!(batch.is_empty());
        let second_frame = egress_rx.try_recv().unwrap();
        let mut expected_second = v4_head;
        expected_second.extend_from_slice(b"second!!");
        assert_eq!(second_frame, expected_second);

        // Closed channel -> BrokenPipe.
        drop(egress_rx);
        assert!(batch.push(PacketParts::new(Bytes::from_static(b"tail"))));
        assert_eq!(
            device.send_parts_batch(&mut batch).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
