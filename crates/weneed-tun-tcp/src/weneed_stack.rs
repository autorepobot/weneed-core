// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Userspace `"weneed"` TUN L3/L4 stack backed by `weneed-netstack` (`ShardedNetstack`).
//!
//! Preserves the exact [`TunStack`] / [`TunTcpHandle`] / [`AcceptedTcpFlow`] / [`TunUdpPort`] /
//! [`TunIcmpPort`] / [`TunTcpReport`] contract used by `weneed-tun-platform`, while routing
//! TCP, UDP, and ICMP through `weneed-netstack`'s sharded engine and hard `MemoryGovernor`
//! (`general.limits.maxMemoryBytes`).

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{CongestionAlgorithm, ShardConfig};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::IpEndpoint as NsIpEndpoint;
use weneed_netstack_proto::wire::ip::IpAddress as NsIpAddress;
use weneed_netstack_tokio::{
    NetstackIcmpChannel, NetstackTcpListener, NetstackTcpStream, NetstackUdpChannel, Packet,
    PacketBatch, PacketDevice, PacketPartsBatch, ShardedNetstack,
};

use super::{
    AcceptedTcpFlow, DropAggregate, DropDiagnosticsHandle, DropIngress, DropReason, FlowAbort,
    FlowKey, MAX_SILENT_DROPPED_FLOWS, OwnedPacketIo, PacketIo, SILENT_DROPPED_FLOW_TTL,
    StructuredIcmpChannels, TunIcmpEchoRequestPacket, TunInterfaceAddresses, TunIpProtocols,
    TunStack, TunTcpConfig, TunTcpHandle, TunTcpObserver, TunTcpReport, TunTcpSnapshot,
    TunUdpPacketConfig, extract_ip_dscp, is_udp_wire_packet, parse_icmp_echo_request,
    reflect_loopback_ipv4_packet, reflect_loopback_ipv6_packet, structured_icmp_channels, udp,
    validate_multi_addrs, validate_packet_for,
};

const MAX_RECV_BATCH_PER_POLL: usize = 64;

/// Builds the `weneed-netstack` [`ShardConfig`] derived from [`TunTcpConfig`] (including
/// `general.limits.maxMemoryBytes` -> `MemoryGovernor` hard memory budget and TUN's fixed
/// [`CongestionAlgorithm::LocalNoControl`] policy).
///
/// When `config.max_memory_bytes == 0`, selects `NetstackBudgetConfig::mobile()` on Android/iOS
/// and `NetstackBudgetConfig::desktop_server()` on desktop/server targets.
/// When `config.max_memory_bytes > 0`, enforces that exact hard memory ceiling on `MemoryGovernor`
/// and scales sub-budgets (OOO, IP fragment reassembly, per-flow RX/TX limits) within it.
///
/// Local TUN links terminate host-local OS TCP sockets whose end-to-end congestion control lives
/// on the upstream proxy transport, so TUN always pins `local_no_control = true` and
/// `algorithm = CongestionAlgorithm::LocalNoControl`.
#[must_use]
pub fn build_weneed_shard_config(
    config: &TunTcpConfig,
    udp_queue_capacity: usize,
) -> ShardConfig {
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
        budget.per_flow_initial_rx_bytes = budget
            .per_flow_initial_rx_bytes
            .min(budget.per_flow_max_rx_bytes);
        budget.per_flow_initial_tx_bytes = budget
            .per_flow_initial_tx_bytes
            .min(budget.per_flow_max_tx_bytes);
    }

    budget.max_tcp_flows = config.max_flows;
    budget.max_half_open_syn = budget.max_half_open_syn.min(config.max_flows).max(1);
    budget.delayed_ack_ms = 0;

    let mut shard_cfg = ShardConfig {
        budget,
        local_no_control: true,
        algorithm: CongestionAlgorithm::LocalNoControl,
        max_queued_datagrams: udp_queue_capacity.max(config.packet_queue_capacity),
        ..ShardConfig::default()
    };
    shard_cfg.fragment.max_entries = budget.max_ip_frag_entries;
    shard_cfg.fragment.max_total_bytes = budget.max_ip_frag_bytes_global;
    shard_cfg
}

/// Starts a single-stack or dual-stack `"weneed"` packet actor backed by `weneed-netstack`.
///
/// # Errors
/// Rejects invalid interface addresses, MTU < 1280 with IPv6, invalid limits, empty protocols,
/// or a missing Tokio runtime. Ownership of `io` is closed immediately on any startup error.
pub fn spawn_weneed_dual_with_protocols_on<I: PacketIo + 'static>(
    io: I,
    config: TunTcpConfig,
    udp_config: TunUdpPacketConfig,
    addresses: TunInterfaceAddresses,
    protocols: TunIpProtocols,
) -> io::Result<TunStack> {
    let v4_buf: Vec<(Ipv4Addr, u8)> = addresses.ipv4.into_iter().collect();
    let v6_buf: Vec<(Ipv6Addr, u8)> = addresses.ipv6.into_iter().collect();
    spawn_weneed_dual_with_multi_addrs_on(io, config, udp_config, &v4_buf, &v6_buf, protocols)
}

/// Starts a multi-CIDR (`1..=8` total prefixes) userspace `"weneed"` packet actor backed by
/// `weneed-netstack` (`ShardedNetstack`) with TCP, UDP, and ICMP channels plus `MemoryGovernor`.
///
/// # Errors
/// Rejects invalid interface addresses, `> 8` prefixes, MTU < 1280 with IPv6, invalid limits,
/// empty TCP+UDP+ICMP protocols, or a missing Tokio runtime.
pub fn spawn_weneed_dual_with_multi_addrs_on<I: PacketIo + 'static>(
    io: I,
    config: TunTcpConfig,
    udp_config: TunUdpPacketConfig,
    ipv4_addrs: &[(Ipv4Addr, u8)],
    ipv6_addrs: &[(Ipv6Addr, u8)],
    protocols: TunIpProtocols,
) -> io::Result<TunStack> {
    let io = OwnedPacketIo::new(io);
    let mtu = io.mtu();
    validate_multi_addrs(mtu, ipv4_addrs, ipv6_addrs)?;
    if !protocols.tcp && !protocols.udp && !protocols.icmp {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "enable TCP, UDP, or ICMP for the TUN",
        ));
    }
    config.validate(mtu)?;
    if protocols.udp {
        udp_config.validate()?;
    }
    let mtu_u16 = u16::try_from(mtu)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU exceeds u16"))?;
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;

    let shard_config = build_weneed_shard_config(&config, udp_config.queue_capacity);
    let memory_budget_bytes = shard_config.budget.max_total_memory_bytes;

    let (accepted_tx, tcp_rx) = protocols
        .tcp
        .then(|| mpsc::channel(config.accepted_capacity))
        .unzip();
    let (udp_channels, udp_port) = protocols
        .udp
        .then(|| udp::channels(mtu, udp_config))
        .unzip();
    let (icmp_channels, icmp_port) = protocols
        .icmp
        .then(|| structured_icmp_channels(mtu, config.packet_queue_capacity))
        .unzip();

    let tun_ipv4s: Vec<Ipv4Addr> = ipv4_addrs.iter().map(|&(ip, _)| ip).collect();
    let tun_ipv6s: Vec<Ipv6Addr> = ipv6_addrs.iter().map(|&(ip, _)| ip).collect();
    let drops = DropDiagnosticsHandle::new(config.drop_diagnostics);
    let snapshot = Arc::new(Mutex::new(TunTcpSnapshot {
        memory_budget_bytes,
        actor_alive: true,
        ..TunTcpSnapshot::default()
    }));
    let observer = TunTcpObserver::new(Arc::clone(&snapshot), drops.clone());
    let rx_wake = Arc::new(Notify::new());
    let shared = Arc::new(WeneedSharedState::new(
        snapshot,
        drops,
        config.max_flows,
        udp_config.queue_capacity,
    ));

    let device = TunPacketIoDevice {
        io,
        mtu,
        mtu_u16,
        packet_queue_capacity: config.packet_queue_capacity,
        tun_ipv4s: tun_ipv4s.clone(),
        tun_ipv6s: tun_ipv6s.clone(),
        loopback_ipv4: config.loopback_ipv4.clone(),
        loopback_ipv6: config.loopback_ipv6.clone(),
        protocols,
        rx_wake: Arc::clone(&rx_wake),
        direct_tx: VecDeque::new(),
        pending_transmit: 0,
        terminal_read_err: None,
        shared: Arc::clone(&shared),
    };

    let stack = ShardedNetstack::from_devices(shard_config, vec![device])?;
    let tcp_listener = if protocols.tcp {
        Some(stack.listen_transparent(TcpFingerprintProfile::default())?)
    } else {
        None
    };
    let udp_netstack = if protocols.udp {
        Some(stack.bind_udp_transparent()?)
    } else {
        None
    };
    let icmp_netstack = if protocols.icmp {
        Some(stack.bind_icmp_transparent()?)
    } else {
        None
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(run_weneed_supervisor(SupervisorArgs {
        stack,
        mtu,
        config,
        tun_ipv4s,
        tun_ipv6s,
        rx_wake,
        shared,
        tcp_listener,
        accepted_tx,
        udp_netstack,
        udp_channels,
        icmp_netstack,
        icmp_channels,
        stop_rx,
    }));

    Ok(TunStack {
        handle: TunTcpHandle::from_parts(stop_tx, observer, task, icmp_port),
        tcp: tcp_rx,
        udp: udp_port,
    })
}

fn ip_to_netstack(ip: IpAddr) -> NsIpAddress {
    match ip {
        IpAddr::V4(v4) => NsIpAddress::V4(v4.octets()),
        IpAddr::V6(v6) => NsIpAddress::V6(v6.octets()),
    }
}

fn sock_to_netstack(addr: SocketAddr) -> NsIpEndpoint {
    NsIpEndpoint::new(ip_to_netstack(addr.ip()), addr.port())
}

type IcmpDscpEntry = (IpAddr, IpAddr, u16, u16, Option<u8>);

struct WeneedSharedState {
    snapshot: Arc<Mutex<TunTcpSnapshot>>,
    drops: DropDiagnosticsHandle,
    exit_error: Mutex<Option<io::ErrorKind>>,
    backend_closed_notify: Arc<Notify>,
    syn_dscp: Mutex<VecDeque<(FlowKey, Option<u8>)>>,
    syn_dscp_cap: usize,
    udp_dscp: Mutex<VecDeque<(SocketAddr, SocketAddr, Option<u8>)>>,
    udp_dscp_cap: usize,
    icmp_dscp: Mutex<VecDeque<IcmpDscpEntry>>,
    silent_dropped: Mutex<VecDeque<(FlowKey, Instant)>>,
}

impl WeneedSharedState {
    fn new(
        snapshot: Arc<Mutex<TunTcpSnapshot>>,
        drops: DropDiagnosticsHandle,
        max_flows: usize,
        udp_queue_capacity: usize,
    ) -> Self {
        Self {
            snapshot,
            drops,
            exit_error: Mutex::new(None),
            backend_closed_notify: Arc::new(Notify::new()),
            syn_dscp: Mutex::new(VecDeque::new()),
            syn_dscp_cap: max_flows.saturating_mul(2).clamp(32, 4096),
            udp_dscp: Mutex::new(VecDeque::new()),
            udp_dscp_cap: udp_queue_capacity.clamp(64, 4096),
            icmp_dscp: Mutex::new(VecDeque::new()),
            silent_dropped: Mutex::new(VecDeque::new()),
        }
    }

    fn lock_snapshot(&self) -> std::sync::MutexGuard<'_, TunTcpSnapshot> {
        self.snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn record_terminal_error(&self, kind: io::ErrorKind) {
        let mut guard = self
            .exit_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(kind);
        }
        drop(guard);
        self.backend_closed_notify.notify_one();
    }

    fn take_exit_error(&self) -> Option<io::ErrorKind> {
        *self
            .exit_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn has_terminal_error(&self) -> bool {
        self.take_exit_error().is_some()
    }

    fn record_drop(
        &self,
        ingress: DropIngress,
        reason: DropReason,
        packet: Option<&[u8]>,
        aggregate: DropAggregate,
    ) {
        let mut snap = self.lock_snapshot();
        self.drops.record(ingress, reason, packet, aggregate, &mut snap);
    }

    fn record_syn_dscp(&self, key: FlowKey, dscp: Option<u8>) {
        let mut guard = self
            .syn_dscp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|(existing, _)| *existing != key);
        if guard.len() >= self.syn_dscp_cap {
            guard.pop_front();
        }
        guard.push_back((key, dscp));
    }

    fn take_syn_dscp(&self, key: FlowKey) -> Option<u8> {
        let mut guard = self
            .syn_dscp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pos = guard.iter().position(|(existing, _)| *existing == key)?;
        guard.remove(pos).and_then(|(_, dscp)| dscp)
    }

    fn record_udp_dscp(&self, source: SocketAddr, destination: SocketAddr, dscp: Option<u8>) {
        let mut guard = self
            .udp_dscp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= self.udp_dscp_cap {
            guard.pop_front();
        }
        guard.push_back((source, destination, dscp));
    }

    fn take_udp_dscp(&self, source: SocketAddr, destination: SocketAddr) -> Option<u8> {
        let mut guard = self
            .udp_dscp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pos = guard
            .iter()
            .position(|(src, dst, _)| *src == source && *dst == destination)?;
        guard.remove(pos).and_then(|(_, _, dscp)| dscp)
    }

    fn record_icmp_dscp(
        &self,
        source: IpAddr,
        destination: IpAddr,
        identifier: u16,
        sequence: u16,
        dscp: Option<u8>,
    ) {
        let mut guard = self
            .icmp_dscp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= 256 {
            guard.pop_front();
        }
        guard.push_back((source, destination, identifier, sequence, dscp));
    }

    fn take_icmp_dscp(
        &self,
        source: IpAddr,
        destination: IpAddr,
        identifier: u16,
        sequence: u16,
    ) -> Option<u8> {
        let mut guard = self
            .icmp_dscp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pos = guard
            .iter()
            .position(|(src, dst, id, seq, _)| {
                *src == source && *dst == destination && *id == identifier && *seq == sequence
            })?;
        guard.remove(pos).and_then(|(_, _, _, _, dscp)| dscp)
    }

    fn add_silent_drop(&self, key: FlowKey) {
        let now = Instant::now();
        let mut guard = self
            .silent_dropped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_silent_dropped(&mut guard, now);
        guard.retain(|(existing, _)| *existing != key);
        if guard.len() >= MAX_SILENT_DROPPED_FLOWS {
            guard.pop_front();
        }
        guard.push_back((key, now));
    }

    fn check_inbound_silent_drop(&self, key: FlowKey, is_syn: bool) -> bool {
        let mut guard = self
            .silent_dropped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_empty() {
            return false;
        }
        let now = Instant::now();
        prune_silent_dropped(&mut guard, now);
        let reverse = FlowKey {
            source: key.destination,
            destination: key.source,
        };
        if is_syn {
            guard.retain(|(k, _)| *k != key && *k != reverse);
            false
        } else {
            guard.iter().any(|(k, _)| *k == key || *k == reverse)
        }
    }

    fn is_outbound_tcp_silently_dropped(&self, packet: &[u8]) -> bool {
        self.is_outbound_tcp_silently_dropped_parts(packet, packet.len())
    }

    fn is_outbound_tcp_silently_dropped_parts(&self, head: &[u8], total_len: usize) -> bool {
        let mut guard = self
            .silent_dropped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_empty() {
            return false;
        }
        let Some(key) = extract_tcp_flow_key_parts(head, total_len) else {
            return false;
        };
        let now = Instant::now();
        prune_silent_dropped(&mut guard, now);
        let reverse = FlowKey {
            source: key.destination,
            destination: key.source,
        };
        guard.iter().any(|(k, _)| *k == key || *k == reverse)
    }

    fn add_upload_bytes(&self, bytes: u64) {
        self.lock_snapshot().upload_bytes += bytes;
    }

    fn add_download_bytes(&self, bytes: u64) {
        self.lock_snapshot().download_bytes += bytes;
    }

    fn inc_resets(&self) {
        self.lock_snapshot().resets += 1;
    }

    fn inc_timed_out_flows(&self) {
        self.lock_snapshot().timed_out_flows += 1;
    }

    fn on_flow_started(&self) {
        let mut snap = self.lock_snapshot();
        snap.accepted_flows += 1;
        snap.active_flows += 1;
        snap.peak_flows = snap.peak_flows.max(snap.active_flows);
    }

    fn on_flow_finished(&self) {
        let mut snap = self.lock_snapshot();
        snap.active_flows = snap.active_flows.saturating_sub(1);
    }
}

fn prune_silent_dropped(entries: &mut VecDeque<(FlowKey, Instant)>, now: Instant) {
    while entries
        .front()
        .is_some_and(|(_, at)| now.saturating_duration_since(*at) >= SILENT_DROPPED_FLOW_TTL)
    {
        entries.pop_front();
    }
}

fn extract_tcp_flow_key_parts(head: &[u8], total_len: usize) -> Option<FlowKey> {
    match head.first().map(|b| b >> 4) {
        Some(4) => {
            let hdr = head.first_chunk::<20>()?;
            let ihl = usize::from(hdr[0] & 0x0f) * 4;
            let ip_total = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
            if ihl < 20 || ip_total < ihl.saturating_add(20) || total_len < ip_total || hdr[9] != 6
            {
                return None;
            }
            let tcp = head.get(ihl..ihl.saturating_add(20))?.first_chunk::<20>()?;
            let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
            if tcp_hdr_len < 20 || ip_total.saturating_sub(ihl) < tcp_hdr_len {
                return None;
            }
            let src_ip = Ipv4Addr::new(hdr[12], hdr[13], hdr[14], hdr[15]);
            let dst_ip = Ipv4Addr::new(hdr[16], hdr[17], hdr[18], hdr[19]);
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            Some(FlowKey {
                source: SocketAddr::V4(SocketAddrV4::new(src_ip, src_port)),
                destination: SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)),
            })
        }
        Some(6) => {
            let hdr = head.first_chunk::<40>()?;
            let payload_len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
            if payload_len < 20 || total_len < payload_len.saturating_add(40) || hdr[6] != 6 {
                return None;
            }
            let tcp = head.get(40..60)?.first_chunk::<20>()?;
            let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
            if tcp_hdr_len < 20 || payload_len < tcp_hdr_len {
                return None;
            }
            let src_bytes: [u8; 16] = hdr.get(8..24)?.try_into().ok()?;
            let dst_bytes: [u8; 16] = hdr.get(24..40)?.try_into().ok()?;
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            Some(FlowKey {
                source: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(src_bytes), src_port, 0, 0)),
                destination: SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(dst_bytes),
                    dst_port,
                    0,
                    0,
                )),
            })
        }
        _ => None,
    }
}

fn is_ip_fragment(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet
            .first_chunk::<20>()
            .is_some_and(|&[_, _, _, _, _, _, b6, b7, ..]| (u16::from_be_bytes([b6, b7]) & 0x3fff) != 0),
        Some(6) => packet
            .first_chunk::<48>()
            .is_some_and(|&[_, _, _, _, _, _, next_hdr, ..]| next_hdr == 44),
        _ => false,
    }
}

fn is_icmp_wire_packet(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet.get(9) == Some(&1),
        Some(6) => packet.get(6) == Some(&58),
        _ => false,
    }
}

fn allows_fragmented_protocol(protocols: TunIpProtocols, packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => match packet.get(9) {
            Some(6) => protocols.tcp,
            Some(17) => protocols.udp,
            Some(1) => protocols.icmp,
            _ => false,
        },
        Some(6) if packet.get(6) == Some(&44) => match packet.get(40) {
            Some(6) => protocols.tcp,
            Some(17) => protocols.udp,
            Some(58) => protocols.icmp,
            _ => false,
        },
        _ => false,
    }
}

struct TunPacketIoDevice<I: PacketIo> {
    io: OwnedPacketIo<I>,
    mtu: usize,
    mtu_u16: u16,
    packet_queue_capacity: usize,
    tun_ipv4s: Vec<Ipv4Addr>,
    tun_ipv6s: Vec<Ipv6Addr>,
    loopback_ipv4: Vec<Ipv4Addr>,
    loopback_ipv6: Vec<Ipv6Addr>,
    protocols: TunIpProtocols,
    rx_wake: Arc<Notify>,
    direct_tx: VecDeque<Vec<u8>>,
    // The sharded worker owns the unsent suffix until a retry or device drop.
    // Mirror its length only. The packet buffers stay with the worker.
    pending_transmit: usize,
    terminal_read_err: Option<io::ErrorKind>,
    shared: Arc<WeneedSharedState>,
}

enum IngressDisposition {
    Forward(Vec<u8>),
    Handled,
    TerminalError(io::ErrorKind),
}

impl<I: PacketIo> TunPacketIoDevice<I> {
    fn flush_direct_tx(&mut self) -> io::Result<()> {
        while let Some(packet) = self.direct_tx.front() {
            match self.io.try_send(packet) {
                Ok(()) => {
                    let is_udp = is_udp_wire_packet(packet);
                    self.direct_tx.pop_front();
                    let mut snap = self.shared.lock_snapshot();
                    snap.packets_sent += 1;
                    if is_udp {
                        snap.udp_sent += 1;
                    }
                    snap.queued_packets = self.direct_tx.len() + self.pending_transmit;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Err(err);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    return Err(err);
                }
                Err(err) => {
                    self.shared.record_terminal_error(err.kind());
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    fn enqueue_direct_tx(&mut self, packet: Vec<u8>) -> io::Result<()> {
        if self.direct_tx.is_empty() {
            match self.io.try_send(&packet) {
                Ok(()) => {
                    let mut snap = self.shared.lock_snapshot();
                    snap.packets_sent += 1;
                    if is_udp_wire_packet(&packet) {
                        snap.udp_sent += 1;
                    }
                    return Ok(());
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(err) => {
                    self.shared.record_terminal_error(err.kind());
                    return Err(err);
                }
            }
        }
        if self.direct_tx.len() < self.packet_queue_capacity {
            self.direct_tx.push_back(packet);
            let len = self.direct_tx.len();
            let mut snap = self.shared.lock_snapshot();
            snap.queued_packets = len + self.pending_transmit;
            snap.packet_queue_peak = snap.packet_queue_peak.max(snap.queued_packets);
        } else {
            let mut snap = self.shared.lock_snapshot();
            if is_udp_wire_packet(&packet) {
                snap.udp_output_dropped += 1;
            }
            self.shared.drops.record(
                DropIngress::TunIngress,
                DropReason::Unknown,
                Some(&packet),
                DropAggregate::None,
                &mut snap,
            );
        }
        Ok(())
    }

    fn try_reflect_loopback(&mut self, packet: &[u8]) -> io::Result<bool> {
        for &tun_ipv4 in &self.tun_ipv4s {
            if let Some(reflected) =
                reflect_loopback_ipv4_packet(packet, self.mtu, tun_ipv4, &self.loopback_ipv4)
            {
                self.shared.lock_snapshot().packets_received += 1;
                self.enqueue_direct_tx(reflected)?;
                return Ok(true);
            }
        }
        for &tun_ipv6 in &self.tun_ipv6s {
            if let Some(reflected) =
                reflect_loopback_ipv6_packet(packet, self.mtu, tun_ipv6, &self.loopback_ipv6)
            {
                self.shared.lock_snapshot().packets_received += 1;
                self.enqueue_direct_tx(reflected)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn admit_basic_ip_header(&self, packet: &[u8], allow_ipv4: bool, allow_ipv6: bool) -> bool {
        let reason = if packet.len() > self.mtu {
            Some(DropReason::MtuExceeded)
        } else if let Some(&first) = packet.first() {
            match first >> 4 {
                4 if allow_ipv4 => None,
                6 if allow_ipv6 => None,
                _ => Some(DropReason::IpVersionUnsupported),
            }
        } else {
            Some(DropReason::PacketTooShort)
        };
        if let Some(reason) = reason {
            self.shared.lock_snapshot().packets_received += 1;
            self.shared.record_drop(
                DropIngress::TunIngress,
                reason,
                Some(packet),
                DropAggregate::Invalid,
            );
            return false;
        }
        true
    }

    fn inspect_and_admit(&mut self, packet: Vec<u8>) -> IngressDisposition {
        match self.try_reflect_loopback(&packet) {
            Ok(true) => return IngressDisposition::Handled,
            Ok(false) => {}
            Err(err) => return IngressDisposition::TerminalError(err.kind()),
        }
        let allow_ipv4 = !self.tun_ipv4s.is_empty();
        let allow_ipv6 = !self.tun_ipv6s.is_empty();
        if !self.admit_basic_ip_header(&packet, allow_ipv4, allow_ipv6)
            || !self.protocols.allows(&packet)
        {
            return IngressDisposition::Handled;
        }
        if is_ip_fragment(&packet) {
            if allows_fragmented_protocol(self.protocols, &packet) {
                self.shared.lock_snapshot().packets_received += 1;
                return IngressDisposition::Forward(packet);
            }
            return IngressDisposition::Handled;
        }
        if is_icmp_wire_packet(&packet) {
            if !self.protocols.icmp {
                self.shared.lock_snapshot().packets_received += 1;
                self.shared.record_drop(
                    DropIngress::TunIngress,
                    DropReason::ProtocolUnsupported,
                    Some(&packet),
                    DropAggregate::Unsupported,
                );
                return IngressDisposition::Handled;
            }
            if let Some(req) = parse_icmp_echo_request(&packet, self.mtu) {
                self.shared.record_icmp_dscp(
                    req.source,
                    req.destination,
                    req.identifier,
                    req.sequence,
                    req.dscp,
                );
                self.shared.lock_snapshot().packets_received += 1;
                return IngressDisposition::Forward(packet);
            }
            return IngressDisposition::Handled;
        }
        if udp::is_udp_packet(&packet) {
            self.shared.lock_snapshot().packets_received += 1;
            return match udp::decode(&packet, self.mtu) {
                Ok(dgram) => {
                    self.shared.record_udp_dscp(
                        dgram.source,
                        dgram.destination,
                        extract_ip_dscp(&packet),
                    );
                    IngressDisposition::Forward(packet)
                }
                Err(udp::DecodeError::Fragment) => IngressDisposition::Forward(packet),
                Err(udp::DecodeError::Invalid(reason)) => {
                    let mut snap = self.shared.lock_snapshot();
                    snap.udp_invalid += 1;
                    self.shared.drops.record(
                        DropIngress::TunIngress,
                        reason,
                        Some(&packet),
                        DropAggregate::Invalid,
                        &mut snap,
                    );
                    IngressDisposition::Handled
                }
            };
        }
        self.shared.lock_snapshot().packets_received += 1;
        match validate_packet_for(&packet, self.mtu, allow_ipv4, allow_ipv6) {
            Ok((key, syn)) => {
                if self.shared.check_inbound_silent_drop(key, syn) {
                    return IngressDisposition::Handled;
                }
                if syn {
                    self.shared.record_syn_dscp(key, extract_ip_dscp(&packet));
                }
                IngressDisposition::Forward(packet)
            }
            Err((reason, aggregate)) => {
                self.shared.record_drop(
                    DropIngress::TunIngress,
                    reason,
                    Some(&packet),
                    aggregate,
                );
                IngressDisposition::Handled
            }
        }
    }
}

impl<I: PacketIo> Drop for TunPacketIoDevice<I> {
    fn drop(&mut self) {
        let discarded = self.direct_tx.len() + self.pending_transmit;
        if discarded > 0 {
            let mut snap = self.shared.lock_snapshot();
            for packet in self.direct_tx.drain(..) {
                self.shared.drops.record(
                    DropIngress::Shutdown,
                    DropReason::Stopped,
                    Some(&packet),
                    DropAggregate::None,
                    &mut snap,
                );
            }
            for _ in 0..self.pending_transmit {
                self.shared.drops.record(
                    DropIngress::Shutdown,
                    DropReason::Stopped,
                    None,
                    DropAggregate::None,
                    &mut snap,
                );
            }
            snap.packets_discarded_on_stop = snap.packets_discarded_on_stop.saturating_add(discarded);
            snap.queued_packets = 0;
        }
        self.io.close();
    }
}

impl<I: PacketIo + 'static> PacketDevice for TunPacketIoDevice<I> {
    fn mtu(&self) -> Option<u16> {
        Some(self.mtu_u16)
    }

    fn rx_notifier(&self) -> Option<Arc<Notify>> {
        Some(Arc::clone(&self.rx_wake))
    }

    fn recv_batch(&mut self, out: &mut PacketBatch) -> io::Result<usize> {
        if let Err(err) = self.flush_direct_tx()
            && !matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        {
            return Err(err);
        }
        if let Some(kind) = self.terminal_read_err.take() {
            return Err(io::Error::from(kind));
        }

        let mut received = 0usize;
        let mut polled = 0usize;
        let max_packets = out.remaining_capacity().min(MAX_RECV_BATCH_PER_POLL);
        while received < max_packets && polled < MAX_RECV_BATCH_PER_POLL {
            if self.direct_tx.len() >= self.packet_queue_capacity {
                break;
            }
            polled += 1;
            match self.io.try_recv() {
                Ok(Some(packet)) => match self.inspect_and_admit(packet) {
                    IngressDisposition::Forward(pkt) => {
                        if out.push(Packet::new(Bytes::from(pkt))) {
                            received += 1;
                        }
                    }
                    IngressDisposition::Handled => {}
                    IngressDisposition::TerminalError(kind) => {
                        if received > 0 {
                            self.terminal_read_err = Some(kind);
                            break;
                        }
                        return Err(io::Error::from(kind));
                    }
                },
                Ok(None) => break,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => break,
                Err(err) => {
                    let kind = err.kind();
                    self.shared.record_terminal_error(kind);
                    if received > 0 {
                        self.terminal_read_err = Some(kind);
                        break;
                    }
                    return Err(err);
                }
            }
        }
        if let Err(err) = self.flush_direct_tx()
            && !matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        {
            if received == 0 {
                return Err(err);
            }
            self.terminal_read_err = Some(err.kind());
        }
        // When `polled == MAX_RECV_BATCH_PER_POLL` with `received == 0`, do NOT call
        // `self.rx_wake.notify_one()` synchronously here: `weneed-netstack-tokio`'s worker
        // immediately retries without yielding when `register_io` sees a pre-notified signal.
        // Returning `Ok(0)` yields into the worker's `select!` so `ShardCommand::Shutdown`,
        // timers, and egress run promptly, while the supervisor's `tick_interval` wakes `rx_wake`
        // for the next bounded batch.
        Ok(received)
    }

    fn send_batch(&mut self, batch: &mut PacketBatch) -> io::Result<usize> {
        let result = self.send_contiguous(batch);
        self.observe_transmit(batch.len(), &result);
        result
    }

    fn supports_send_parts(&self) -> bool {
        self.io.supports_send_parts()
    }

    fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> io::Result<usize> {
        let result = self.send_scattered(batch);
        self.observe_transmit(batch.len(), &result);
        result
    }
}

impl<I: PacketIo> TunPacketIoDevice<I> {
    fn observe_transmit(&mut self, remaining: usize, result: &io::Result<usize>) {
        // A short successful send also leaves work in the worker batch.
        // Replace the outstanding count on retry so repeated stalls never add up.
        let pending = match result {
            Err(error) if !matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => 0,
            _ => remaining,
        };
        if self.pending_transmit != pending {
            self.pending_transmit = pending;
            let mut snap = self.shared.lock_snapshot();
            snap.queued_packets = self.direct_tx.len() + pending;
            snap.packet_queue_peak = snap.packet_queue_peak.max(snap.queued_packets);
        }
    }

    fn send_contiguous(&mut self, batch: &mut PacketBatch) -> io::Result<usize> {
        self.flush_direct_tx()?;

        let mut sent = 0usize;
        while let Some(packet) = batch.front() {
            if self.shared.is_outbound_tcp_silently_dropped(&packet.bytes) {
                let _ = batch.pop();
                sent += 1;
                continue;
            }
            match self.io.try_send(&packet.bytes) {
                Ok(()) => {
                    let is_udp = is_udp_wire_packet(&packet.bytes);
                    let _ = batch.pop();
                    sent += 1;
                    let mut snap = self.shared.lock_snapshot();
                    snap.packets_sent += 1;
                    if is_udp {
                        snap.udp_sent += 1;
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(err);
                }
                Err(err) => {
                    self.shared.record_terminal_error(err.kind());
                    return Err(err);
                }
            }
        }
        Ok(sent)
    }

    fn send_scattered(&mut self, batch: &mut PacketPartsBatch) -> io::Result<usize> {
        self.flush_direct_tx()?;

        let mut sent = 0usize;
        while let Some(parts) = batch.front() {
            let head_slice = if parts.head.is_empty() {
                parts.payload.as_ref()
            } else {
                parts.head.as_ref()
            };
            if self
                .shared
                .is_outbound_tcp_silently_dropped_parts(head_slice, parts.len())
            {
                let _ = batch.pop();
                sent += 1;
                continue;
            }
            let send_res = if parts.payload.is_empty() {
                self.io.try_send_parts(&[parts.head.as_ref()])
            } else {
                let slices = parts.as_slices();
                self.io.try_send_parts(&slices)
            };
            match send_res {
                Ok(()) => {
                    let is_udp = is_udp_wire_packet(head_slice);
                    let _ = batch.pop();
                    sent += 1;
                    let mut snap = self.shared.lock_snapshot();
                    snap.packets_sent += 1;
                    if is_udp {
                        snap.udp_sent += 1;
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(err);
                }
                Err(err) => {
                    self.shared.record_terminal_error(err.kind());
                    return Err(err);
                }
            }
        }
        Ok(sent)
    }
}

struct SupervisorArgs {
    stack: ShardedNetstack,
    mtu: usize,
    config: TunTcpConfig,
    tun_ipv4s: Vec<Ipv4Addr>,
    tun_ipv6s: Vec<Ipv6Addr>,
    rx_wake: Arc<Notify>,
    shared: Arc<WeneedSharedState>,
    tcp_listener: Option<NetstackTcpListener>,
    accepted_tx: Option<mpsc::Sender<AcceptedTcpFlow>>,
    udp_netstack: Option<NetstackUdpChannel>,
    udp_channels: Option<udp::Channels>,
    icmp_netstack: Option<NetstackIcmpChannel>,
    icmp_channels: Option<StructuredIcmpChannels>,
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

async fn recv_next_udp_egress(
    channels: Option<&mut udp::Channels>,
) -> Option<udp::TunUdpEgress> {
    match channels {
        Some(c) => c.egress.recv().await,
        None => std::future::pending().await,
    }
}

async fn recv_next_icmp(
    chan: Option<&NetstackIcmpChannel>,
) -> io::Result<(Bytes, weneed_netstack_tokio::IcmpReply)> {
    match chan {
        Some(c) => c.recv_with_reply().await,
        None => std::future::pending().await,
    }
}

async fn recv_next_icmp_reply(
    channels: Option<&mut StructuredIcmpChannels>,
) -> Option<super::StructuredIcmpEchoReply> {
    match channels {
        Some(c) => c.outbound_rx.recv().await,
        None => std::future::pending().await,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Supervisor select loop coordinates TCP accept, UDP/ICMP bridging, MemoryGovernor telemetry, and deterministic zero-leak shutdown"
)]
async fn run_weneed_supervisor(mut args: SupervisorArgs) -> TunTcpReport {
    let mut interval = tokio::time::interval(args.config.tick_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut flow_tasks: JoinSet<u64> = JoinSet::new();
    let mut active_aborts: BTreeMap<u64, FlowAbort> = BTreeMap::new();
    let mut next_flow_id: u64 = 1;
    let mut udp_egress_open = args.udp_channels.is_some();
    let mut icmp_egress_open = args.icmp_channels.is_some();

    let backend_closed_notify = Arc::clone(&args.shared.backend_closed_notify);

    loop {
        if *args.stop_rx.borrow() || args.shared.has_terminal_error() {
            break;
        }
        tokio::select! {
            _ = args.stop_rx.changed() => {
                if *args.stop_rx.borrow() {
                    break;
                }
            }
            () = backend_closed_notify.notified() => {
                break;
            }
            Some(joined) = flow_tasks.join_next(), if !flow_tasks.is_empty() => {
                if let Ok(flow_id) = joined {
                    active_aborts.remove(&flow_id);
                }
            }
            tcp_res = accept_next_tcp(args.tcp_listener.as_ref()), if args.tcp_listener.is_some() => {
                match tcp_res {
                    Ok(stream) => {
                        let source = stream.remote_addr();
                        let destination = stream.local_addr();
                        let flow_key = FlowKey { source, destination };
                        let dscp = args.shared.take_syn_dscp(flow_key);
                        let (bridge, application) = tokio::io::duplex(args.config.stream_buffer_bytes);
                        let abort = FlowAbort::new();
                        let id = next_flow_id;
                        next_flow_id = next_flow_id.saturating_add(1);
                        let accepted = AcceptedTcpFlow {
                            id,
                            source,
                            destination,
                            dscp,
                            io: application,
                            abort: abort.clone(),
                        };
                        if args.accepted_tx.as_ref().is_some_and(|tx| tx.try_send(accepted).is_ok()) {
                            args.shared.on_flow_started();
                            active_aborts.insert(id, abort.clone());
                            let shared = Arc::clone(&args.shared);
                            let idle_timeout = args.config.idle_timeout;
                            flow_tasks.spawn(async move {
                                bridge_tcp_flow(stream, bridge, abort, idle_timeout, shared, flow_key).await;
                                id
                            });
                        } else {
                            let mut snap = args.shared.lock_snapshot();
                            snap.refused_flows += 1;
                            args.shared.drops.record(
                                DropIngress::TcpFlowAdmission,
                                DropReason::TcpAcceptedCapacity,
                                None,
                                DropAggregate::None,
                                &mut snap,
                            );
                            drop(snap);
                            abort.abort();
                            drop(stream);
                        }
                    }
                    Err(_) => break,
                }
            }
            udp_in = recv_next_udp(args.udp_netstack.as_ref()), if args.udp_netstack.is_some() => {
                match udp_in {
                    Ok((payload, src, dst)) => {
                        let source: SocketAddr = src.into();
                        let destination: SocketAddr = dst.into();
                        if source.port() == 0 || destination.port() == 0 {
                            let mut snap = args.shared.lock_snapshot();
                            snap.udp_invalid += 1;
                            args.shared.drops.record(
                                DropIngress::TunIngress,
                                DropReason::PortInvalid,
                                None,
                                DropAggregate::Invalid,
                                &mut snap,
                            );
                            continue;
                        }
                        let dscp = args.shared.take_udp_dscp(source, destination);
                        let datagram = super::InboundUdpDatagram {
                            source,
                            destination,
                            payload: payload.to_vec(),
                            dscp,
                        };
                        let mut snap = args.shared.lock_snapshot();
                        snap.udp_received += 1;
                        if args.udp_channels.as_ref().is_none_or(|ch| ch.ingress.try_send(datagram).is_err()) {
                            snap.udp_ingress_dropped += 1;
                            args.shared.drops.record(
                                DropIngress::UdpIngressQueue,
                                DropReason::UdpIngressCapacity,
                                None,
                                DropAggregate::None,
                                &mut snap,
                            );
                        }
                    }
                    Err(_) => break,
                }
            }
            udp_out = recv_next_udp_egress(args.udp_channels.as_mut()), if udp_egress_open => {
                match udp_out {
                    Some(udp::TunUdpEgress::Datagram(datagram)) => {
                        if let Some(udp_chan) = args.udp_netstack.as_ref()
                            && udp_chan
                                .send_from(
                                    sock_to_netstack(datagram.source),
                                    sock_to_netstack(datagram.destination),
                                    Bytes::from(datagram.payload),
                                )
                                .is_err()
                        {
                            let mut snap = args.shared.lock_snapshot();
                            snap.udp_output_dropped += 1;
                            args.shared.drops.record(
                                DropIngress::UdpReplyEncode,
                                DropReason::UdpOutputInvalid,
                                None,
                                DropAggregate::None,
                                &mut snap,
                            );
                        }
                    }
                    Some(udp::TunUdpEgress::PortUnreachable(unreach)) => {
                        let res = udp::encode_port_unreachable_icmp_payload(
                            unreach.source,
                            unreach.destination,
                            &unreach.payload,
                            unreach.original_len,
                            args.mtu,
                        )
                        .and_then(|(msg_type, code, quoted)| {
                            args.stack.send_icmp_from(
                                ip_to_netstack(unreach.destination.ip()),
                                ip_to_netstack(unreach.source.ip()),
                                msg_type,
                                code,
                                [0; 4],
                                Bytes::from(quoted),
                            )
                        });
                        if res.is_err() {
                            let mut snap = args.shared.lock_snapshot();
                            snap.udp_output_dropped += 1;
                            args.shared.drops.record(
                                DropIngress::UdpReplyEncode,
                                DropReason::UdpOutputInvalid,
                                None,
                                DropAggregate::None,
                                &mut snap,
                            );
                        }
                    }
                    None => {
                        udp_egress_open = false;
                    }
                }
            }
            icmp_in = recv_next_icmp(args.icmp_netstack.as_ref()), if args.icmp_netstack.is_some() => {
                match icmp_in {
                    Ok((body, reply)) => {
                        let meta = reply.metadata();
                        let is_echo_v4 = matches!(meta.source.address, NsIpAddress::V4(_))
                            && meta.message_type == 8
                            && meta.code == 0;
                        let is_echo_v6 = matches!(meta.source.address, NsIpAddress::V6(_))
                            && meta.message_type == 128
                            && meta.code == 0;
                        if !is_echo_v4 && !is_echo_v6 {
                            continue;
                        }
                        let source = IpAddr::from(meta.source.address);
                        let destination = IpAddr::from(meta.destination.address);
                        let identifier =
                            u16::from_be_bytes([meta.rest_of_header[0], meta.rest_of_header[1]]);
                        let sequence =
                            u16::from_be_bytes([meta.rest_of_header[2], meta.rest_of_header[3]]);
                        let dscp =
                            args.shared
                                .take_icmp_dscp(source, destination, identifier, sequence);
                        let is_local_dst = match destination {
                            IpAddr::V4(v4) => args.tun_ipv4s.contains(&v4),
                            IpAddr::V6(v6) => args.tun_ipv6s.contains(&v6),
                        };
                        if !is_local_dst
                            && let Some(icmp_ch) = args.icmp_channels.as_ref()
                            && icmp_ch.claimed.load(Ordering::Acquire)
                        {
                            let req = TunIcmpEchoRequestPacket {
                                source,
                                destination,
                                identifier,
                                sequence,
                                payload: body.to_vec(),
                                dscp,
                            };
                            let _ = icmp_ch.inbound_tx.try_send(req);
                        } else {
                            let _ = reply.reply_echo(body);
                        }
                    }
                    Err(_) => break,
                }
            }
            icmp_out = recv_next_icmp_reply(args.icmp_channels.as_mut()), if icmp_egress_open => {
                match icmp_out {
                    Some(reply) => {
                        let _ = args.stack.send_icmp_from(
                            ip_to_netstack(reply.source),
                            ip_to_netstack(reply.destination),
                            reply.message_type,
                            0,
                            reply.rest_of_header,
                            Bytes::from(reply.payload),
                        );
                    }
                    None => {
                        icmp_egress_open = false;
                    }
                }
            }
            _ = interval.tick() => {
                // Wake TunPacketIoDevice for polling-based PacketIo backends at config.tick_interval.
                args.rx_wake.notify_one();
                refresh_telemetry(&args.stack, args.udp_channels.as_ref(), &args.shared);
            }
        }
    }

    // Deterministic zero-leak teardown:
    // 1. Signal every active TCP flow abort so application tasks wake immediately.
    for abort in active_aborts.values() {
        abort.abort();
    }
    active_aborts.clear();

    // 2. Drop listeners/channels before awaiting flow tasks and worker shutdown.
    drop(args.tcp_listener.take());
    drop(args.udp_netstack.take());
    drop(args.icmp_netstack.take());
    drop(args.accepted_tx.take());
    if let Some(mut icmp_ch) = args.icmp_channels.take() {
        icmp_ch.outbound_rx.close();
        while icmp_ch.outbound_rx.try_recv().is_ok() {}
    }

    // 3. Join every per-flow TCP bridge task so all NetstackTcpStreams drop cleanly.
    while flow_tasks.join_next().await.is_some() {}

    // 4. Drain remaining UDP egress channel into stop diagnostics.
    if let Some(mut udp_ch) = args.udp_channels.take() {
        let mut snap = args.shared.lock_snapshot();
        udp_ch.stop(&mut snap);
    }

    // 5. Shut down ShardedNetstack and join its worker task (drops TunPacketIoDevice -> io.close()).
    args.stack.shutdown().await;

    // 6. Publish final snapshot and report.
    let (used, peak) = args.stack.budget_snapshot().unwrap_or((0, 0));
    let final_snapshot = {
        let mut snap = args.shared.lock_snapshot();
        snap.active_flows = 0;
        snap.queued_packets = 0;
        snap.memory_used_bytes = used;
        snap.memory_peak_bytes = snap.memory_peak_bytes.max(peak);
        snap.actor_alive = false;
        snap.backend_closed = true;
        *snap
    };

    TunTcpReport {
        snapshot: final_snapshot,
        drop_diagnostics: args.shared.drops.export(),
        exit_error: args.shared.take_exit_error(),
    }
}

fn refresh_telemetry(
    stack: &ShardedNetstack,
    udp_channels: Option<&udp::Channels>,
    shared: &WeneedSharedState,
) {
    let (used, peak) = stack.budget_snapshot().unwrap_or((0, 0));
    let mut snap = shared.lock_snapshot();
    snap.memory_used_bytes = used;
    snap.memory_peak_bytes = snap.memory_peak_bytes.max(peak);
    if let Some(ch) = udp_channels {
        ch.snapshot(&mut snap);
    }
}

struct ActiveFlowGuard {
    shared: Arc<WeneedSharedState>,
    abort: FlowAbort,
    clean_eof: bool,
}

impl Drop for ActiveFlowGuard {
    fn drop(&mut self) {
        if !self.clean_eof {
            self.abort.abort();
        }
        self.shared.on_flow_finished();
    }
}

async fn bridge_tcp_flow(
    stream: NetstackTcpStream,
    bridge: DuplexStream,
    abort: FlowAbort,
    idle_timeout: Duration,
    shared: Arc<WeneedSharedState>,
    flow_key: FlowKey,
) {
    let mut guard = ActiveFlowGuard {
        shared: Arc::clone(&shared),
        abort: abort.clone(),
        clean_eof: false,
    };

    let (mut ns_read, mut ns_write) = tokio::io::split(stream);
    let (mut app_read, mut app_write) = tokio::io::split(bridge);
    let activity_ns = Arc::new(AtomicU64::new(0));
    let started = Instant::now();

    let shared_up = Arc::clone(&shared);
    let act_up = Arc::clone(&activity_ns);
    let upload_fut = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match ns_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = app_write.shutdown().await;
                    return Ok::<(), ()>(());
                }
                Ok(n) => {
                    let ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    act_up.store(ns, Ordering::Release);
                    shared_up.add_upload_bytes(n as u64);
                    app_write.write_all(buf.get(..n).ok_or(())?).await.map_err(|_| ())?;
                }
                Err(_) => return Err(()),
            }
        }
    };

    let shared_dn = Arc::clone(&shared);
    let act_dn = Arc::clone(&activity_ns);
    let download_fut = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match app_read.read(&mut buf).await {
                Ok(0) => {
                    if ns_write.shutdown().await.is_err() {
                        return Err(());
                    }
                    return Ok::<(), ()>(());
                }
                Ok(n) => {
                    let ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    act_dn.store(ns, Ordering::Release);
                    shared_dn.add_download_bytes(n as u64);
                    ns_write.write_all(buf.get(..n).ok_or(())?).await.map_err(|_| ())?;
                }
                Err(_) => return Err(()),
            }
        }
    };

    let idle_fut = async {
        let poll_step = (idle_timeout / 4).clamp(Duration::from_millis(10), Duration::from_secs(1));
        loop {
            tokio::time::sleep(poll_step).await;
            let last_ns = activity_ns.load(Ordering::Acquire);
            let now_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            if Duration::from_nanos(now_ns.saturating_sub(last_ns)) >= idle_timeout {
                return;
            }
        }
    };

    // Pin `transfer` OUTSIDE `tokio::select!` so that on `silent_drop` we publish `flow_key`
    // into `shared.silent_dropped` strictly BEFORE `transfer` (and `NetstackTcpStream`) drops.
    let mut transfer = std::pin::pin!(async move { tokio::try_join!(upload_fut, download_fut) });
    let mut abort_wait = std::pin::pin!(abort.aborted());
    let mut idle_wait = std::pin::pin!(idle_fut);

    let outcome = tokio::select! {
        biased;
        () = &mut abort_wait => {
            if abort.is_silently_dropped() {
                shared.add_silent_drop(flow_key);
            } else {
                shared.inc_resets();
            }
            false
        }
        res = &mut transfer => {
            if res.is_ok() {
                true
            } else {
                if !abort.is_aborted() {
                    shared.inc_resets();
                }
                abort.abort();
                false
            }
        }
        () = &mut idle_wait => {
            shared.inc_timed_out_flows();
            abort.abort();
            false
        }
    };

    guard.clean_eof = outcome;
    // `transfer` drops here at end of scope while `silent_dropped` (if set) is already published.
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
    use crate::{MemoryPacketIo, UdpDatagram};
    use smoltcp::wire::{
        Icmpv4Message, Icmpv4Packet, Icmpv6Message, Icmpv6Packet, Ipv4Packet, Ipv6Address,
        Ipv6Packet,
    };

    fn retry_device() -> (
        TunPacketIoDevice<MemoryPacketIo>,
        MemoryPacketIo,
        Arc<Mutex<TunTcpSnapshot>>,
    ) {
        let (io, peer) = MemoryPacketIo::pair(1500, 1).unwrap();
        let snapshot = Arc::new(Mutex::new(TunTcpSnapshot::default()));
        let shared = Arc::new(WeneedSharedState::new(
            Arc::clone(&snapshot),
            DropDiagnosticsHandle::new(fast_config().drop_diagnostics),
            1,
            1,
        ));
        let device = TunPacketIoDevice {
            io: OwnedPacketIo::new(io),
            mtu: 1500,
            mtu_u16: 1500,
            packet_queue_capacity: 1,
            tun_ipv4s: Vec::new(),
            tun_ipv6s: Vec::new(),
            loopback_ipv4: Vec::new(),
            loopback_ipv6: Vec::new(),
            protocols: TunIpProtocols::default(),
            rx_wake: Arc::new(Notify::new()),
            direct_tx: VecDeque::new(),
            pending_transmit: 0,
            terminal_read_err: None,
            shared,
        };
        (device, peer, snapshot)
    }

    #[test]
    fn stop_counts_only_the_suffix_still_waiting_for_device_space() {
        use weneed_netstack_tokio::PacketParts;
        for resume in [false, true] {
            let (mut device, mut peer, snapshot) = retry_device();
            let mut batch = PacketBatch::with_capacity(3);
            for byte in 1..=3 {
                assert!(batch.push(Packet::new(Bytes::from(vec![byte; 32]))));
            }
            assert_eq!(device.send_batch(&mut batch).unwrap(), 1);
            assert_eq!(batch.len(), 2);
            assert_eq!(snapshot.lock().unwrap().queued_packets, 2);
            for _ in 0..2 {
                assert_eq!(
                    device.send_batch(&mut batch).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
            if resume {
                for byte in [1, 2] {
                    assert_eq!(peer.try_recv().unwrap().unwrap(), vec![byte; 32]);
                    assert_eq!(device.send_batch(&mut batch).unwrap(), 1);
                }
                assert_eq!(peer.try_recv().unwrap().unwrap(), vec![3; 32]);
            }
            drop(device);
            assert_eq!(snapshot.lock().unwrap().queued_packets, 0);
            assert_eq!(
                snapshot.lock().unwrap().packets_discarded_on_stop,
                if resume { 0 } else { 2 }
            );

            let (mut device, mut peer, snapshot) = retry_device();
            let mut parts = PacketPartsBatch::with_capacity(2);
            for byte in 1..=2 {
                assert!(parts.push(PacketParts::new(Bytes::from(vec![byte; 64]))));
            }
            assert_eq!(device.send_parts_batch(&mut parts).unwrap(), 1);
            assert_eq!(
                device.send_parts_batch(&mut parts).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            if resume {
                assert_eq!(peer.try_recv().unwrap().unwrap(), vec![1; 64]);
                assert_eq!(device.send_parts_batch(&mut parts).unwrap(), 1);
                assert_eq!(peer.try_recv().unwrap().unwrap(), vec![2; 64]);
            }
            drop(device);
            assert_eq!(snapshot.lock().unwrap().queued_packets, 0);
            assert_eq!(
                snapshot.lock().unwrap().packets_discarded_on_stop,
                usize::from(!resume)
            );
        }
    }

    fn fast_config() -> TunTcpConfig {
        TunTcpConfig {
            tick_interval: Duration::from_millis(2),
            ..TunTcpConfig::default()
        }
    }

    fn build_icmp_v4_echo(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ident: u16,
        seq: u16,
        dscp: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 28 + payload.len();
        let mut pkt = vec![0u8; total];
        let mut ip = Ipv4Packet::new_unchecked(&mut pkt);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(u16::try_from(total).unwrap());
        ip.set_hop_limit(64);
        ip.set_next_header(smoltcp::wire::IpProtocol::Icmp);
        ip.set_src_addr(src);
        ip.set_dst_addr(dst);
        pkt[1] = dscp << 2;
        let mut ip = Ipv4Packet::new_unchecked(&mut pkt);
        ip.fill_checksum();
        let mut icmp = Icmpv4Packet::new_unchecked(ip.payload_mut());
        icmp.set_msg_type(Icmpv4Message::EchoRequest);
        icmp.set_msg_code(0);
        icmp.set_echo_ident(ident);
        icmp.set_echo_seq_no(seq);
        icmp.data_mut().copy_from_slice(payload);
        icmp.fill_checksum();
        pkt
    }

    fn build_icmp_v6_echo(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        ident: u16,
        seq: u16,
        dscp: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = 8 + payload.len();
        let mut pkt = vec![0u8; 40 + payload_len];
        let src_w = Ipv6Address::from_bits(u128::from(src));
        let dst_w = Ipv6Address::from_bits(u128::from(dst));
        {
            let mut ip = Ipv6Packet::new_unchecked(&mut pkt);
            ip.set_version(6);
            ip.set_traffic_class(dscp << 2);
            ip.set_flow_label(0);
            ip.set_payload_len(u16::try_from(payload_len).unwrap());
            ip.set_next_header(smoltcp::wire::IpProtocol::Icmpv6);
            ip.set_hop_limit(64);
            ip.set_src_addr(src_w);
            ip.set_dst_addr(dst_w);
            let mut icmp = Icmpv6Packet::new_unchecked(ip.payload_mut());
            icmp.set_msg_type(Icmpv6Message::EchoRequest);
            icmp.set_msg_code(0);
            icmp.set_echo_ident(ident);
            icmp.set_echo_seq_no(seq);
            icmp.payload_mut().copy_from_slice(payload);
            icmp.fill_checksum(&src_w, &dst_w);
        }
        pkt
    }

    #[test]
    fn build_weneed_shard_config_threads_max_memory_bytes_and_defaults() {
        let default_cfg = TunTcpConfig::default();
        let default_shard = build_weneed_shard_config(&default_cfg, 64);
        assert!(default_shard.budget.max_total_memory_bytes >= 20 * 1024 * 1024);
        assert_eq!(default_shard.budget.max_tcp_flows, default_cfg.max_flows);
        assert_eq!(default_shard.budget.delayed_ack_ms, 0);
        assert!(default_shard.local_no_control);
        assert_eq!(default_shard.algorithm, CongestionAlgorithm::LocalNoControl);
        assert_eq!(
            default_shard.congestion_algorithm(),
            CongestionAlgorithm::LocalNoControl
        );

        let tight_cfg = TunTcpConfig {
            max_memory_bytes: 2 * 1024 * 1024,
            max_flows: 32,
            ..TunTcpConfig::default()
        };
        let tight_shard = build_weneed_shard_config(&tight_cfg, 128);
        assert_eq!(tight_shard.budget.max_total_memory_bytes, 2 * 1024 * 1024);
        assert_eq!(tight_shard.budget.max_tcp_flows, 32);
        assert!(tight_shard.budget.max_ooo_bytes_global <= 512 * 1024);
        assert!(tight_shard.budget.max_ip_frag_bytes_global <= 256 * 1024);
        assert_eq!(tight_shard.max_queued_datagrams, 128);
        assert!(tight_shard.local_no_control);
        assert_eq!(tight_shard.algorithm, CongestionAlgorithm::LocalNoControl);
        assert_eq!(
            tight_shard.congestion_algorithm(),
            CongestionAlgorithm::LocalNoControl
        );
    }

    #[tokio::test]
    async fn weneed_stack_dual_stack_tcp_bidirectional_half_close_and_memory_budget() {
        for (client_addr, server_addr, v4_addrs, v6_addrs) in [
            (
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 42001)),
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 443)),
                vec![(Ipv4Addr::new(198, 18, 0, 1), 24)],
                vec![],
            ),
            (
                SocketAddr::V6(SocketAddrV6::new(
                    "fd00::2".parse().unwrap(),
                    42002,
                    0,
                    0,
                )),
                SocketAddr::V6(SocketAddrV6::new(
                    "2001:db8::10".parse().unwrap(),
                    8443,
                    0,
                    0,
                )),
                vec![(Ipv4Addr::new(198, 18, 0, 1), 24)],
                vec![("fd00::1".parse().unwrap(), 64)],
            ),
        ] {
            let (a, b) = MemoryPacketIo::pair(1500, 128).unwrap();
            let mut cfg = fast_config();
            cfg.max_memory_bytes = 4 * 1024 * 1024;
            let stack = spawn_weneed_dual_with_multi_addrs_on(
                a,
                cfg.clone(),
                TunUdpPacketConfig::default(),
                &v4_addrs,
                &v6_addrs,
                TunIpProtocols {
                    tcp: true,
                    udp: true,
                    icmp: true,
                },
            )
            .unwrap();
            let mut tcp_rx = stack.tcp.expect("TCP enabled");
            assert_eq!(stack.handle.snapshot().memory_budget_bytes, 4 * 1024 * 1024);

            let (client_handle, mut client_io, _client_abort) =
                spawn_client(b, fast_config(), client_addr, server_addr).unwrap();
            let mut flow = tokio::time::timeout(Duration::from_secs(5), tcp_rx.recv())
                .await
                .unwrap()
                .expect("accepted TCP flow");
            assert_eq!(flow.source, client_addr);
            assert_eq!(flow.destination, server_addr);

            // Bidirectional payload + half-close (client FIN -> server reads EOF -> server replies -> server FIN).
            let req = b"hello-from-weneed-client";
            let resp = b"hello-from-weneed-server";
            client_io.write_all(req).await.unwrap();
            client_io.shutdown().await.unwrap();

            let mut got_req = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), flow.io.read_to_end(&mut got_req))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got_req, req);

            flow.io.write_all(resp).await.unwrap();
            flow.io.shutdown().await.unwrap();

            let mut got_resp = Vec::new();
            tokio::time::timeout(
                Duration::from_secs(5),
                client_io.read_to_end(&mut got_resp),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(got_resp, resp);

            drop(flow);
            drop(client_io);
            drop(tcp_rx);
            drop(stack.udp);
            let report = stack.handle.stop().await.unwrap();
            let _ = client_handle.stop().await.unwrap();
            assert!(report.exit_error.is_none());
            assert!(!report.snapshot.actor_alive);
            assert!(report.snapshot.backend_closed);
            assert_eq!(report.snapshot.active_flows, 0);
            assert_eq!(report.snapshot.accepted_flows, 1);
            assert_eq!(report.snapshot.upload_bytes, req.len() as u64);
            assert_eq!(report.snapshot.download_bytes, resp.len() as u64);
            assert_eq!(report.snapshot.memory_budget_bytes, 4 * 1024 * 1024);
            assert_eq!(report.snapshot.memory_used_bytes, 0);
        }
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end weneed stack test covering UDP DSCP, ICMPv4/v6 echo, and loopback reflection"
    )]
    async fn weneed_stack_udp_dscp_icmp_v4_v6_and_loopback_reflection() {
        let (a, mut app) = MemoryPacketIo::pair(1500, 128).unwrap();
        let tun_v4 = Ipv4Addr::new(172, 19, 0, 1);
        let tun_v6: Ipv6Addr = "fd00:19::1".parse().unwrap();
        let loopback_v4 = Ipv4Addr::new(172, 19, 0, 9);
        let mut cfg = fast_config();
        cfg.loopback_ipv4 = vec![loopback_v4];
        let mut stack = spawn_weneed_dual_with_multi_addrs_on(
            a,
            cfg,
            TunUdpPacketConfig::default(),
            &[(tun_v4, 24)],
            &[(tun_v6, 64)],
            TunIpProtocols {
                tcp: true,
                udp: true,
                icmp: true,
            },
        )
        .unwrap();
        let mut udp_port = stack.udp.expect("UDP enabled");
        let mut icmp_port = stack.handle.take_icmp_port().expect("ICMP port");

        // 1. UDP IPv4 + DSCP=46 roundtrip.
        let src4: SocketAddr = "172.19.0.2:41001".parse().unwrap();
        let dst4: SocketAddr = "203.0.113.53:53".parse().unwrap();
        let mut raw_udp4 = encode_udp_packet(
            &UdpDatagram {
                source: src4,
                destination: dst4,
                payload: b"dns-v4".to_vec(),
            },
            1500,
        )
        .unwrap();
        raw_udp4[1] = 46 << 2;
        Ipv4Packet::new_unchecked(&mut raw_udp4).fill_checksum();
        app.try_send(&raw_udp4).unwrap();
        let in4 = tokio::time::timeout(Duration::from_secs(3), udp_port.incoming.recv())
            .await
            .unwrap()
            .expect("inbound UDPv4");
        assert_eq!((in4.source, in4.destination, in4.dscp), (src4, dst4, Some(46)));
        assert_eq!(in4.payload, b"dns-v4");
        udp_port
            .outgoing
            .try_send(UdpDatagram {
                source: dst4,
                destination: src4,
                payload: b"ans-v4".to_vec(),
            })
            .unwrap();
        let out4_raw = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(pkt) = app.try_recv().unwrap() {
                    return pkt;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        let out4 = decode_udp_packet(&out4_raw, 1500).unwrap();
        assert_eq!((out4.source, out4.destination, out4.payload), (dst4, src4, b"ans-v4".to_vec()));

        // 2. UDP IPv6 + DSCP=34 roundtrip.
        let src6: SocketAddr = "[fd00:19::2]:41002".parse().unwrap();
        let dst6: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
        let mut raw_udp6 = encode_udp_packet(
            &UdpDatagram {
                source: src6,
                destination: dst6,
                payload: b"dns-v6".to_vec(),
            },
            1500,
        )
        .unwrap();
        Ipv6Packet::new_unchecked(&mut raw_udp6).set_traffic_class(34 << 2);
        app.try_send(&raw_udp6).unwrap();
        let in6 = tokio::time::timeout(Duration::from_secs(3), udp_port.incoming.recv())
            .await
            .unwrap()
            .expect("inbound UDPv6");
        assert_eq!((in6.source, in6.destination, in6.dscp), (src6, dst6, Some(34)));
        assert_eq!(in6.payload, b"dns-v6");

        // 3. Local ICMPv4 Echo is reflected locally without hitting external icmp_port.
        app.try_send(&build_icmp_v4_echo(
            Ipv4Addr::new(172, 19, 0, 2),
            tun_v4,
            0x1111,
            1,
            0,
            b"local-v4",
        ))
        .unwrap();
        let local_reply = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(pkt) = app.try_recv().unwrap() {
                    return pkt;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        let rep_ip = Ipv4Packet::new_checked(&local_reply).unwrap();
        assert_eq!(rep_ip.src_addr(), tun_v4);
        let rep_icmp = Icmpv4Packet::new_checked(rep_ip.payload()).unwrap();
        assert_eq!(rep_icmp.msg_type(), Icmpv4Message::EchoReply);
        assert_eq!(rep_icmp.data(), b"local-v4");
        assert!(icmp_port.incoming.try_recv().is_err());

        // 4. External ICMPv6 Echo forwards to TunIcmpPort with DSCP=26 and sends reply back.
        let ext6_src: Ipv6Addr = "fd00:19::2".parse().unwrap();
        let ext6_dst: Ipv6Addr = "2001:db8::8".parse().unwrap();
        app.try_send(&build_icmp_v6_echo(ext6_src, ext6_dst, 0x2222, 5, 26, b"ping-v6"))
            .unwrap();
        let req6 = tokio::time::timeout(Duration::from_secs(3), icmp_port.incoming.recv())
            .await
            .unwrap()
            .expect("external ICMPv6 Echo");
        assert_eq!(req6.source, IpAddr::V6(ext6_src));
        assert_eq!(req6.destination, IpAddr::V6(ext6_dst));
        assert_eq!((req6.identifier, req6.sequence, req6.dscp), (0x2222, 5, Some(26)));
        assert_eq!(req6.payload, b"ping-v6");
        icmp_port.outgoing.send_reply(&req6, b"pong-v6").await.unwrap();
        let pong6_raw = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(pkt) = app.try_recv().unwrap() {
                    return pkt;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        let pong6_ip = Ipv6Packet::new_checked(&pong6_raw).unwrap();
        assert_eq!(pong6_ip.src_addr(), ext6_dst);
        assert_eq!(pong6_ip.dst_addr(), ext6_src);
        let pong6_icmp = Icmpv6Packet::new_checked(pong6_ip.payload()).unwrap();
        assert_eq!(pong6_icmp.msg_type(), Icmpv6Message::EchoReply);
        assert_eq!(pong6_icmp.payload(), b"pong-v6");

        // 5. Loopback reflection swaps src/dst IPv4 cleanly.
        let lb_pkt = encode_udp_packet(
            &UdpDatagram {
                source: SocketAddr::V4(SocketAddrV4::new(tun_v4, 12345)),
                destination: SocketAddr::V4(SocketAddrV4::new(loopback_v4, 8080)),
                payload: b"loopback-me".to_vec(),
            },
            1500,
        )
        .unwrap();
        app.try_send(&lb_pkt).unwrap();
        let lb_reflected = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(pkt) = app.try_recv().unwrap() {
                    return pkt;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        let lb_dec = decode_udp_packet(&lb_reflected, 1500).unwrap();
        assert_eq!(lb_dec.source, SocketAddr::V4(SocketAddrV4::new(loopback_v4, 12345)));
        assert_eq!(lb_dec.destination, SocketAddr::V4(SocketAddrV4::new(tun_v4, 8080)));
        assert_eq!(lb_dec.payload, b"loopback-me");

        drop(icmp_port);
        drop(udp_port);
        drop(stack.tcp);
        let report = stack.handle.stop().await.unwrap();
        assert_eq!(report.snapshot.udp_received, 2);
        assert_eq!(report.snapshot.memory_used_bytes, 0);
    }

    #[tokio::test]
    async fn weneed_stack_protocol_toggles_and_silent_drop_suppresses_rst() {
        // 1. Protocol toggles: tcp=false, udp=false, icmp=true.
        let (a, mut app) = MemoryPacketIo::pair(1500, 64).unwrap();
        let mut stack = spawn_weneed_dual_with_multi_addrs_on(
            a,
            fast_config(),
            TunUdpPacketConfig::default(),
            &[(Ipv4Addr::new(172, 22, 0, 1), 30)],
            &[],
            TunIpProtocols {
                tcp: false,
                udp: false,
                icmp: true,
            },
        )
        .unwrap();
        assert!(stack.tcp.is_none());
        assert!(stack.udp.is_none());
        let mut icmp_port = stack.handle.take_icmp_port().unwrap();
        app.try_send(&build_icmp_v4_echo(
            Ipv4Addr::new(172, 22, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            77,
            3,
            0,
            b"icmp-only-weneed",
        ))
        .unwrap();
        let req = tokio::time::timeout(Duration::from_secs(3), icmp_port.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req.payload, b"icmp-only-weneed");
        drop(icmp_port);
        stack.handle.stop().await.unwrap();

        // 2. TCP silent_drop suppresses RST emission on the wire.
        let (sa, sb) = MemoryPacketIo::pair(1500, 64).unwrap();
        let server = spawn_weneed_dual_with_multi_addrs_on(
            sa,
            fast_config(),
            TunUdpPacketConfig::default(),
            &[(Ipv4Addr::new(198, 18, 0, 1), 24)],
            &[],
            TunIpProtocols {
                tcp: true,
                udp: false,
                icmp: false,
            },
        )
        .unwrap();
        let mut tcp_rx = server.tcp.unwrap();
        let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 45001));
        let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 443));
        let (client_handle, _client_io, client_abort) =
            spawn_client(sb, fast_config(), src, dst).unwrap();
        let flow = tokio::time::timeout(Duration::from_secs(3), tcp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        flow.abort.silent_drop();
        drop(flow);
        // Client must NOT receive a RST (abort remains false during quiet window).
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!client_abort.is_aborted(), "silent_drop must not emit TCP RST");
        drop(tcp_rx);
        server.handle.stop().await.unwrap();
        let _ = client_handle.stop().await.unwrap();
    }

    #[tokio::test]
    async fn weneed_stack_non_forwarded_flood_yields_and_stops_promptly() {
        struct InfiniteDisabledUdpIo {
            frame: Vec<u8>,
            polls: Arc<AtomicU64>,
        }
        impl PacketIo for InfiniteDisabledUdpIo {
            fn mtu(&self) -> usize {
                1500
            }
            fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
                self.polls.fetch_add(1, Ordering::AcqRel);
                Ok(Some(self.frame.clone()))
            }
            fn try_send(&mut self, _packet: &[u8]) -> io::Result<()> {
                Ok(())
            }
            fn close(&mut self) {}
        }

        let udp_frame = encode_udp_packet(
            &UdpDatagram {
                source: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 50000)),
                destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)),
                payload: b"flood".to_vec(),
            },
            1500,
        )
        .unwrap();
        let polls = Arc::new(AtomicU64::new(0));
        let stack = spawn_weneed_dual_with_multi_addrs_on(
            InfiniteDisabledUdpIo {
                frame: udp_frame,
                polls: Arc::clone(&polls),
            },
            fast_config(),
            TunUdpPacketConfig::default(),
            &[(Ipv4Addr::new(198, 18, 0, 1), 24)],
            &[],
            TunIpProtocols {
                tcp: true,
                udp: false,
                icmp: false,
            },
        )
        .unwrap();

        // Wait until multiple bounded recv_batch passes have drained non-forwarded frames.
        tokio::time::timeout(Duration::from_secs(2), async {
            while polls.load(Ordering::Acquire) < (MAX_RECV_BATCH_PER_POLL as u64) * 2 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("bounded recv_batch must keep draining cooperatively");

        let report = tokio::time::timeout(Duration::from_secs(2), stack.handle.stop())
            .await
            .expect("stop() must not hang under sustained non-forwarded packet flood")
            .unwrap();
        assert_eq!(report.exit_error, None);
        assert!(!report.snapshot.actor_alive);
        assert!(report.snapshot.backend_closed);
        assert_eq!(report.snapshot.memory_used_bytes, 0);
    }

    #[tokio::test]
    async fn weneed_stack_loopback_direct_tx_terminal_error_is_recorded_and_reported() {
        struct BrokenSendOnLoopbackIo {
            frame: Option<Vec<u8>>,
        }
        impl PacketIo for BrokenSendOnLoopbackIo {
            fn mtu(&self) -> usize {
                1500
            }
            fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
                Ok(self.frame.take())
            }
            fn try_send(&mut self, _packet: &[u8]) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn close(&mut self) {}
        }

        let tun_ip = Ipv4Addr::new(172, 19, 0, 1);
        let loopback_ip = Ipv4Addr::new(172, 19, 0, 9);
        let frame = encode_udp_packet(
            &UdpDatagram {
                source: SocketAddr::V4(SocketAddrV4::new(tun_ip, 44001)),
                destination: SocketAddr::V4(SocketAddrV4::new(loopback_ip, 9000)),
                payload: b"lb-fail".to_vec(),
            },
            1500,
        )
        .unwrap();
        let mut cfg = fast_config();
        cfg.loopback_ipv4 = vec![loopback_ip];
        let stack = spawn_weneed_dual_with_multi_addrs_on(
            BrokenSendOnLoopbackIo { frame: Some(frame) },
            cfg,
            TunUdpPacketConfig::default(),
            &[(tun_ip, 24)],
            &[],
            TunIpProtocols {
                tcp: true,
                udp: true,
                icmp: false,
            },
        )
        .unwrap();
        let observer = stack.handle.observer();
        tokio::time::timeout(Duration::from_secs(2), async {
            while observer.snapshot().actor_alive {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("terminal direct_tx send error must stop the weneed stack actor promptly");

        let report = tokio::time::timeout(Duration::from_secs(2), stack.handle.stop())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(report.exit_error, Some(io::ErrorKind::BrokenPipe));
        assert_eq!(report.snapshot.packets_discarded_on_stop, 0);
        assert_eq!(report.snapshot.queued_packets, 0);
        assert!(!report.snapshot.actor_alive);
        assert!(report.snapshot.backend_closed);
    }

    #[test]
    fn extract_tcp_flow_key_parts_handles_split_v4_and_v6_headers() {
        // Split IPv4 TCP packet: 20B IP + 20B TCP header in `head`, 1000B payload separate.
        let mut v4_head = vec![0u8; 40];
        v4_head[0] = 0x45;
        v4_head[2..4].copy_from_slice(&1040u16.to_be_bytes());
        v4_head[9] = 6;
        v4_head[12..16].copy_from_slice(&[10, 0, 0, 1]);
        v4_head[16..20].copy_from_slice(&[10, 0, 0, 2]);
        v4_head[20..22].copy_from_slice(&12345u16.to_be_bytes());
        v4_head[22..24].copy_from_slice(&443u16.to_be_bytes());
        v4_head[32] = 0x50;
        let key4 = extract_tcp_flow_key_parts(&v4_head, 1040).expect("split v4 header");
        assert_eq!(
            key4.source,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 12345))
        );
        assert_eq!(
            key4.destination,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 443))
        );
        assert!(extract_tcp_flow_key_parts(&v4_head, 40).is_none());

        // Split IPv6 TCP packet: 40B IPv6 + 20B TCP header in `head`, 1000B payload separate.
        let mut v6_head = vec![0u8; 60];
        v6_head[0] = 0x60;
        v6_head[4..6].copy_from_slice(&1020u16.to_be_bytes());
        v6_head[6] = 6;
        v6_head[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
        v6_head[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
        v6_head[40..42].copy_from_slice(&54321u16.to_be_bytes());
        v6_head[42..44].copy_from_slice(&8443u16.to_be_bytes());
        v6_head[52] = 0x50;
        let key6 = extract_tcp_flow_key_parts(&v6_head, 1060).expect("split v6 header");
        assert_eq!(
            key6.source,
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
                54321,
                0,
                0,
            ))
        );
        assert_eq!(
            key6.destination,
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
                8443,
                0,
                0,
            ))
        );
        assert!(extract_tcp_flow_key_parts(&v6_head, 60).is_none());
    }

    struct CountingPartsIo {
        inner: MemoryPacketIo,
        parts_calls: Arc<AtomicU64>,
        multi_slice_calls: Arc<AtomicU64>,
        single_send_calls: Arc<AtomicU64>,
        inject_once: Arc<std::sync::atomic::AtomicBool>,
    }

    impl PacketIo for CountingPartsIo {
        fn mtu(&self) -> usize {
            self.inner.mtu()
        }
        fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
            self.inner.try_recv()
        }
        fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
            self.single_send_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.try_send(packet)
        }
        fn supports_send_parts(&self) -> bool {
            true
        }
        fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
            let non_empty = parts.iter().filter(|s| !s.is_empty()).count();
            if non_empty > 1 && self.inject_once.swap(false, Ordering::AcqRel) {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            self.parts_calls.fetch_add(1, Ordering::Relaxed);
            if non_empty > 1 {
                self.multi_slice_calls.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.try_send_parts(parts)
        }
        fn close(&mut self) {
            self.inner.close();
        }
    }

    #[tokio::test]
    async fn weneed_stack_uses_native_send_parts_path_with_wouldblock_recovery() {
        let (a, b) = MemoryPacketIo::pair(1500, 256).unwrap();
        let parts_calls = Arc::new(AtomicU64::new(0));
        let multi_slice_calls = Arc::new(AtomicU64::new(0));
        let single_send_calls = Arc::new(AtomicU64::new(0));
        let inject_once = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let counted = CountingPartsIo {
            inner: a,
            parts_calls: Arc::clone(&parts_calls),
            multi_slice_calls: Arc::clone(&multi_slice_calls),
            single_send_calls: Arc::clone(&single_send_calls),
            inject_once: Arc::clone(&inject_once),
        };
        let stack = spawn_weneed_dual_with_multi_addrs_on(
            counted,
            fast_config(),
            TunUdpPacketConfig::default(),
            &[(Ipv4Addr::new(198, 18, 0, 1), 24)],
            &[],
            TunIpProtocols {
                tcp: true,
                udp: false,
                icmp: false,
            },
        )
        .unwrap();
        let mut accepted = stack.tcp.expect("tcp enabled");
        let source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 45180);
        let destination = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 18), 443);
        let (client, mut client_io, _) = spawn_client(b, fast_config(), source, destination).unwrap();
        let mut flow = tokio::time::timeout(Duration::from_secs(3), accepted.recv())
            .await
            .unwrap()
            .unwrap();

        let payload: Vec<u8> = (0..32_768usize).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            flow.io.write_all(&payload).await.unwrap();
            flow.io.shutdown().await.unwrap();
        });
        let mut received = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), client_io.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        assert_eq!(received, expected);
        assert!(
            parts_calls.load(Ordering::Relaxed) > 0,
            "weneed stack must dispatch egress through send_parts_batch"
        );
        assert!(
            multi_slice_calls.load(Ordering::Relaxed) > 0,
            "TCP bulk egress must emit split (head, payload) slices to PacketIo::try_send_parts"
        );
        assert_eq!(
            single_send_calls.load(Ordering::Relaxed),
            0,
            "native send_parts path must not fall back to contiguous PacketIo::try_send"
        );
        assert!(
            !inject_once.load(Ordering::Acquire),
            "WouldBlock backpressure injection must have fired and recovered cleanly"
        );

        drop(accepted);
        stack.handle.stop().await.unwrap();
        client.stop().await.unwrap();
    }
}
