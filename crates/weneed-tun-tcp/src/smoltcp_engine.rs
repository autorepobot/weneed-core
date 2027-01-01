// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded smoltcp-backed IPv4/IPv6 TUN TCP engine and packet actor loop.

use std::collections::{BTreeMap, VecDeque};
use std::future::poll_fn;
use std::hash::BuildHasher;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::{Duration as StackDuration, Instant as StackInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv6Address,
    Ipv6Packet, TcpPacket,
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, watch};

use crate::drop_diagnostics::{DropAggregate, DropDiagnosticsHandle, DropIngress, DropReason};
use crate::{
    AcceptedTcpFlow, FlowAbort, IcmpChannels, IcmpIngressOutcome, PacketIo, TunInterfaceAddresses,
    TunIpProtocols, TunTcpConfig, TunTcpReport, TunTcpSnapshot, extract_ip_dscp,
    reflect_icmp_echo_packet, reflect_loopback_ipv4_packet, reflect_loopback_ipv6_packet, udp,
};

// smoltcp stores signed microsecond timestamps. For unrepresentable
// intervals rely on the engine's independent Instant-based idle check.
fn stack_idle_timeout(idle: Duration) -> Option<StackDuration> {
    let micros = i64::try_from(idle.as_nanos().div_ceil(1_000)).ok()?;
    Some(StackDuration::from_micros(micros.unsigned_abs()))
}

#[test]
fn stack_idle_timeout_preserves_positive_fractions() {
    let micros = |d| stack_idle_timeout(d).unwrap().total_micros();
    assert_eq!(micros(Duration::from_nanos(1)), 1);
    assert_eq!(micros(Duration::from_nanos(1_000_001)), 1_001);
    assert_eq!(micros(Duration::from_secs(1)), 1_000_000);
    assert!(stack_idle_timeout(Duration::MAX).is_none());
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct FlowKey {
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
}

impl FlowKey {
    pub(crate) fn matches_passive_socket(self, socket: &Socket<'_>) -> bool {
        socket.local_endpoint() == Some(IpEndpoint::from(self.destination))
            && socket.remote_endpoint() == Some(IpEndpoint::from(self.source))
    }
}

pub(crate) struct Flow {
    pub(crate) id: u64,
    pub(crate) key: FlowKey,
    dscp: Option<u8>,
    pub(crate) socket: SocketHandle,
    bridge: DuplexStream,
    application: Option<DuplexStream>,
    pub(crate) abort: FlowAbort,
    created: Instant,
    activity: Instant,
    accepted: bool,
    upload_eof: bool,
    download_eof: bool,
    last_state: State,
}

impl Drop for Flow {
    fn drop(&mut self) {
        // Also wake the native owner if a backend callback panics while the
        // actor owns this flow. A plain duplex EOF must not hide an abort.
        if !self.upload_eof || !self.download_eof {
            self.abort.abort();
        }
    }
}

pub(crate) struct PacketDevice {
    pub(crate) mtu: usize,
    pub(crate) capacity: usize,
    pub(crate) input: Option<Vec<u8>>,
    pub(crate) output: VecDeque<Vec<u8>>,
}

pub(crate) struct ReceiveToken(Vec<u8>);
pub(crate) struct SendToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for ReceiveToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, function: F) -> R {
        function(&self.0)
    }
}

impl TxToken for SendToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, function: F) -> R {
        let mut packet = vec![0; length];
        let result = function(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for PacketDevice {
    type RxToken<'a> = ReceiveToken;
    type TxToken<'a> = SendToken<'a>;

    fn receive(&mut self, _: StackInstant) -> Option<(ReceiveToken, SendToken<'_>)> {
        if self.output.len() >= self.capacity {
            return None;
        }
        self.input
            .take()
            .map(|packet| (ReceiveToken(packet), SendToken(&mut self.output)))
    }

    fn transmit(&mut self, _: StackInstant) -> Option<SendToken<'_>> {
        (self.output.len() < self.capacity).then_some(SendToken(&mut self.output))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

pub(crate) const MAX_SILENT_DROPPED_FLOWS: usize = 256;
pub(crate) const SILENT_DROPPED_FLOW_TTL: Duration = Duration::from_secs(30);

pub(crate) struct Engine {
    config: TunTcpConfig,
    tun_ipv4s: Vec<Ipv4Addr>,
    tun_ipv6s: Vec<Ipv6Addr>,
    pub(crate) device: PacketDevice,
    pub(crate) interface: Interface,
    pub(crate) sockets: SocketSet<'static>,
    pub(crate) flows: BTreeMap<FlowKey, Flow>,
    silent_dropped_flows: VecDeque<(FlowKey, Instant)>,
    next_id: u64,
    began: Instant,
    pub(crate) snapshot: TunTcpSnapshot,
    pub(crate) drops: DropDiagnosticsHandle,
}

impl Engine {
    #[cfg(test)]
    pub(crate) fn new(mtu: usize, config: TunTcpConfig) -> Self {
        Self::try_new(mtu, config).expect("valid test engine")
    }

    pub(crate) fn try_new(mtu: usize, config: TunTcpConfig) -> io::Result<Self> {
        Self::try_new_dual_on(
            mtu,
            config,
            TunInterfaceAddresses::ipv4_only(Ipv4Addr::new(198, 18, 0, 1), 32),
        )
    }

    pub(crate) fn try_new_dual_on(
        mtu: usize,
        config: TunTcpConfig,
        addresses: TunInterfaceAddresses,
    ) -> io::Result<Self> {
        let v4_buf: Vec<(Ipv4Addr, u8)> = addresses.ipv4.into_iter().collect();
        let v6_buf: Vec<(Ipv6Addr, u8)> = addresses.ipv6.into_iter().collect();
        Self::try_new_multi_on(mtu, config, &v4_buf, &v6_buf)
    }

    pub(crate) fn try_new_multi_on(
        mtu: usize,
        config: TunTcpConfig,
        ipv4_addrs: &[(Ipv4Addr, u8)],
        ipv6_addrs: &[(Ipv6Addr, u8)],
    ) -> io::Result<Self> {
        let mut device = PacketDevice {
            mtu,
            capacity: config.packet_queue_capacity,
            input: None,
            output: VecDeque::new(),
        };
        let mut interface_config = InterfaceConfig::new(HardwareAddress::Ip);
        // Runtime-provided endpoints do not share TCP state. This per-instance
        // seed is a sequence-number randomization input, not authentication.
        interface_config.random_seed = std::collections::hash_map::RandomState::new().hash_one(());
        let mut interface = Interface::new(interface_config, &mut device, StackInstant::ZERO);
        let mut addr_err: Option<&'static str> = None;
        interface.update_ip_addrs(|ip_addrs| {
            for &(gateway, prefix) in ipv4_addrs {
                if ip_addrs
                    .push(IpCidr::new(IpAddress::Ipv4(gateway), prefix))
                    .is_err()
                {
                    addr_err = Some("local IPv4 address capacity exceeded");
                    return;
                }
            }
            for &(gateway6, prefix6) in ipv6_addrs {
                if ip_addrs
                    .push(IpCidr::new(
                        IpAddress::Ipv6(Ipv6Address::from_bits(u128::from(gateway6))),
                        prefix6,
                    ))
                    .is_err()
                {
                    addr_err = Some("local IPv6 address capacity exceeded");
                    return;
                }
            }
        });
        if let Some(msg) = addr_err {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
        }
        if let Some(&(gateway, _)) = ipv4_addrs.first() {
            interface
                .routes_mut()
                .add_default_ipv4_route(gateway)
                .map_err(|_| io::Error::other("failed to install default IPv4 route"))?;
        }
        if let Some(&(gateway6, _)) = ipv6_addrs.first() {
            interface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::from_bits(u128::from(gateway6)))
                .map_err(|_| io::Error::other("failed to install default IPv6 route"))?;
        }
        interface.set_any_ip(true);
        let drop_diagnostics = config.drop_diagnostics;
        Ok(Self {
            config,
            tun_ipv4s: ipv4_addrs.iter().map(|&(ip, _)| ip).collect(),
            tun_ipv6s: ipv6_addrs.iter().map(|&(ip, _)| ip).collect(),
            device,
            interface,
            sockets: SocketSet::new(Vec::new()),
            flows: BTreeMap::new(),
            silent_dropped_flows: VecDeque::new(),
            next_id: 1,
            began: Instant::now(),
            snapshot: TunTcpSnapshot {
                actor_alive: true,
                ..TunTcpSnapshot::default()
            },
            drops: DropDiagnosticsHandle::new(drop_diagnostics),
        })
    }

    fn timestamp(&self) -> StackInstant {
        StackInstant::from_millis(
            i64::try_from(self.began.elapsed().as_millis()).unwrap_or(i64::MAX),
        )
    }

    pub(crate) fn new_flow(
        &mut self,
        key: FlowKey,
        client: bool,
    ) -> io::Result<(DuplexStream, FlowAbort)> {
        let mut socket = Socket::new(
            SocketBuffer::new(vec![0; self.config.tcp_buffer_bytes]),
            SocketBuffer::new(vec![0; self.config.tcp_buffer_bytes]),
        );
        socket.set_timeout(stack_idle_timeout(self.config.idle_timeout));
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        if client {
            socket
                .connect(
                    self.interface.context(),
                    IpEndpoint::from(key.destination),
                    IpEndpoint::from(key.source),
                )
                .map_err(io::Error::other)?;
        } else {
            socket
                .listen(IpEndpoint::from(key.destination))
                .map_err(io::Error::other)?;
        }
        let handle = self.sockets.add(socket);
        let (bridge, application) = tokio::io::duplex(self.config.stream_buffer_bytes);
        let abort = FlowAbort::new();
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        self.flows.insert(
            key,
            Flow {
                id,
                key,
                dscp: None,
                socket: handle,
                bridge,
                application: None,
                abort: abort.clone(),
                created: Instant::now(),
                activity: Instant::now(),
                accepted: client,
                upload_eof: false,
                download_eof: false,
                last_state: if client {
                    State::SynSent
                } else {
                    State::Listen
                },
            },
        );
        self.snapshot.active_flows = self.flows.len();
        self.snapshot.peak_flows = self.snapshot.peak_flows.max(self.flows.len());
        Ok((application, abort))
    }

    // UDP and Echo can complete before TCP admission. Use this device's
    // address families, without matching a forwarded source to a local IP.
    fn reject_unconfigured_family(&mut self, packet: &[u8]) -> bool {
        // Leave MTU failures with the original decoders and their counters.
        let missing = match packet.first().map(|byte| byte >> 4) {
            Some(4) => self.tun_ipv4s.is_empty(),
            Some(6) if self.device.mtu >= 1280 => self.tun_ipv6s.is_empty(),
            _ => false,
        };
        if !missing || packet.len() > self.device.mtu {
            return false;
        }
        self.snapshot.packets_received += 1;
        self.drops.record(
            DropIngress::TunIngress,
            DropReason::IpVersionUnsupported,
            Some(packet),
            DropAggregate::Invalid,
            &mut self.snapshot,
        );
        true
    }

    pub(crate) fn ingress(&mut self, packet: Vec<u8>) -> io::Result<()> {
        self.snapshot.packets_received += 1;
        let (key, syn) = match validate_packet_for(
            &packet,
            self.device.mtu,
            !self.tun_ipv4s.is_empty(),
            !self.tun_ipv6s.is_empty(),
        ) {
            Ok(valid) => valid,
            Err((reason, aggregate)) => {
                self.drops.record(
                    DropIngress::TunIngress,
                    reason,
                    Some(&packet),
                    aggregate,
                    &mut self.snapshot,
                );
                return Ok(());
            }
        };
        let reverse = FlowKey {
            source: key.destination,
            destination: key.source,
        };
        if !self.silent_dropped_flows.is_empty() {
            let now = Instant::now();
            while self
                .silent_dropped_flows
                .front()
                .is_some_and(|(_, at)| now.saturating_duration_since(*at) >= SILENT_DROPPED_FLOW_TTL)
            {
                self.silent_dropped_flows.pop_front();
            }
            if syn {
                self.silent_dropped_flows
                    .retain(|(k, _)| *k != key && *k != reverse);
            } else if self
                .silent_dropped_flows
                .iter()
                .any(|(k, _)| *k == key || *k == reverse)
            {
                return Ok(());
            }
        }
        let mut provisional = None;
        let mut passive_owner = None;
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.activity = Instant::now();
            if !flow.accepted {
                passive_owner = Some(flow.socket);
            }
        } else if let Some(flow) = self.flows.get_mut(&reverse) {
            flow.activity = Instant::now();
        } else if syn {
            if self.flows.len() >= self.config.max_flows {
                self.snapshot.refused_flows += 1;
                self.drops.record(
                    DropIngress::TcpFlowAdmission,
                    DropReason::TcpFlowCapacity,
                    Some(&packet),
                    DropAggregate::None,
                    &mut self.snapshot,
                );
            } else {
                let (application, _) = self.new_flow(key, false)?;
                if let Some(flow) = self.flows.get_mut(&key) {
                    flow.dscp = extract_ip_dscp(&packet);
                    flow.application = Some(application);
                    provisional = Some(flow.socket);
                }
            }
        }
        let refused_packet = provisional.map(|_| packet.clone());
        self.device.input = Some(packet);
        let now = self.timestamp();
        self.interface
            .poll_ingress_single(now, &mut self.device, &mut self.sockets);
        if let Some(handle) = provisional {
            let socket = self.sockets.get::<Socket>(handle);
            // A passive LISTEN matches only its local endpoint. Commit this
            // provisional owner only after this exact SYN has bound its tuple.
            // In pinned smoltcp 0.14.0 one initial, unacknowledged SYN can only
            // transition LISTEN to SYN-RECEIVED; a rejected TCP/IP packet must
            // not leave a listener that could capture another source's SYN.
            if socket.state() != State::SynReceived || !key.matches_passive_socket(socket) {
                self.flows.remove(&key);
                self.sockets.remove(handle);
                self.snapshot.refused_flows += 1;
                self.drops.record(
                    DropIngress::TcpFlowAdmission,
                    DropReason::TcpUnexpectedPacket,
                    refused_packet.as_deref(),
                    DropAggregate::None,
                    &mut self.snapshot,
                );
                self.snapshot.active_flows = self.flows.len();
            }
        } else if let Some(handle) = passive_owner
            && self.sockets.get::<Socket>(handle).state() == State::Listen
        {
            // Smoltcp returns a passive SYN-RECEIVED socket to LISTEN on an
            // accepted handshake RST. Our owner is one-shot, not a reusable
            // server listener. Retire it before the next packet in this same
            // ingress batch can bind that local endpoint to another source.
            // Reverse-key active fixture clients never enter this branch.
            self.flows.remove(&key);
            self.sockets.remove(handle);
            self.snapshot.resets += 1;
            self.snapshot.active_flows = self.flows.len();
        }
        Ok(())
    }

    pub(crate) fn bridge(
        &mut self,
        context: &mut Context<'_>,
        accepted: Option<&mpsc::Sender<AcceptedTcpFlow>>,
    ) {
        let drops = self.drops.clone();
        let mut silent_removed = Vec::new();
        let mut removed = Vec::new();
        for (key, flow) in &mut self.flows {
            if flow.abort.is_silently_dropped() {
                silent_removed.push(*key);
                continue;
            }
            let socket = self.sockets.get_mut::<Socket>(flow.socket);
            let established = matches!(
                socket.state(),
                State::Established
                    | State::CloseWait
                    | State::FinWait1
                    | State::FinWait2
                    | State::Closing
                    | State::LastAck
                    | State::TimeWait
            );
            // Packet-originated owners must still describe the real socket at
            // the application handoff. Active fixture clients are never sent
            // through this passive-accept branch.
            if !flow.accepted && established && !flow.key.matches_passive_socket(socket) {
                self.snapshot.refused_flows += 1;
                drops.record(
                    DropIngress::TcpFlowAdmission,
                    DropReason::TcpUnexpectedPacket,
                    None,
                    DropAggregate::None,
                    &mut self.snapshot,
                );
                flow.abort.abort();
            }
            if flow.abort.is_aborted() {
                if socket.state() != State::Closed {
                    self.snapshot.resets += 1;
                }
                socket.abort();
            } else if (!established
                && matches!(
                    flow.last_state,
                    State::Listen | State::SynSent | State::SynReceived
                )
                && flow.created.elapsed() >= self.config.handshake_timeout)
                || flow.activity.elapsed() >= self.config.idle_timeout
            {
                self.snapshot.timed_out_flows += 1;
                flow.abort.abort();
                socket.abort();
            }
            if !flow.accepted && established && !flow.abort.is_aborted() {
                if let Some(io) = flow.application.take() {
                    let application = AcceptedTcpFlow {
                        id: flow.id,
                        source: flow.key.source,
                        destination: flow.key.destination,
                        dscp: flow.dscp,
                        io,
                        abort: flow.abort.clone(),
                    };
                    if accepted.is_some_and(|sender| sender.try_send(application).is_ok()) {
                        flow.accepted = true;
                        self.snapshot.accepted_flows += 1;
                    } else {
                        self.snapshot.refused_flows += 1;
                        drops.record(
                            DropIngress::TcpFlowAdmission,
                            DropReason::TcpAcceptedCapacity,
                            None,
                            DropAggregate::None,
                            &mut self.snapshot,
                        );
                        flow.abort.abort();
                        socket.abort();
                    }
                } else {
                    flow.abort.abort();
                    socket.abort();
                }
            }
            if established && !flow.abort.is_aborted() {
                transfer(flow, socket, context, &mut self.snapshot);
            }
            if socket.state() == State::Closed {
                // A Closed transition before both directional EOFs is reset or
                // failure. Normal FIN completion passes through TimeWait/LastAck.
                if !flow.upload_eof || !flow.download_eof {
                    if !flow.abort.is_aborted() {
                        self.snapshot.resets += 1;
                    }
                    flow.abort.abort();
                }
                removed.push(*key);
            }
            flow.last_state = socket.state();
        }
        self.reap_and_poll_egress(silent_removed, removed);
    }

    fn reap_and_poll_egress(&mut self, silent_removed: Vec<FlowKey>, removed: Vec<FlowKey>) {
        // Remove silently dropped flows before `poll_egress` so smoltcp emits neither RST nor FIN.
        if !silent_removed.is_empty() {
            let now_instant = Instant::now();
            for key in silent_removed {
                if let Some(flow) = self.flows.remove(&key) {
                    self.sockets.remove(flow.socket);
                }
                if self.silent_dropped_flows.len() >= MAX_SILENT_DROPPED_FLOWS {
                    self.silent_dropped_flows.pop_front();
                }
                self.silent_dropped_flows.push_back((key, now_instant));
            }
        }
        // Poll egress while reset sockets still exist: smoltcp emits their RST.
        let now = self.timestamp();
        self.interface
            .poll_egress(now, &mut self.device, &mut self.sockets);
        for key in removed {
            // Aborted sockets retain their endpoint until smoltcp has emitted
            // its RST. A full packet queue must not discard that pending reset.
            let pending_reset = self.flows.get(&key).is_some_and(|flow| {
                self.sockets
                    .get::<Socket>(flow.socket)
                    .remote_endpoint()
                    .is_some()
            });
            if !pending_reset && let Some(flow) = self.flows.remove(&key) {
                self.sockets.remove(flow.socket);
            }
        }
        self.snapshot.active_flows = self.flows.len();
        self.snapshot.queued_packets = self.device.output.len();
        self.snapshot.packet_queue_peak = self
            .snapshot
            .packet_queue_peak
            .max(self.device.output.len());
    }
}

fn transfer(
    flow: &mut Flow,
    socket: &mut Socket<'_>,
    context: &mut Context<'_>,
    counters: &mut TunTcpSnapshot,
) {
    if socket.can_recv() && !flow.upload_eof {
        let mut failed = false;
        let _ = socket.recv(
            |bytes| match Pin::new(&mut flow.bridge).poll_write(context, bytes) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    counters.upload_bytes += n as u64;
                    flow.activity = Instant::now();
                    (n, ())
                }
                Poll::Pending => (0, ()),
                Poll::Ready(_) => {
                    failed = true;
                    (0, ())
                }
            },
        );
        if failed {
            flow.abort.abort();
            socket.abort();
            return;
        }
    }
    if !socket.may_recv() && !flow.upload_eof {
        match Pin::new(&mut flow.bridge).poll_shutdown(context) {
            Poll::Ready(Ok(())) => flow.upload_eof = true,
            Poll::Ready(Err(_)) => {
                flow.abort.abort();
                socket.abort();
                return;
            }
            Poll::Pending => {}
        }
    }
    if socket.can_send() && !flow.download_eof {
        let mut eof = false;
        let mut failed = false;
        let _ = socket.send(|bytes| {
            let mut buffer = ReadBuf::new(bytes);
            match Pin::new(&mut flow.bridge).poll_read(context, &mut buffer) {
                Poll::Ready(Ok(())) => {
                    let n = buffer.filled().len();
                    if n == 0 {
                        eof = true;
                    } else {
                        counters.download_bytes += n as u64;
                        flow.activity = Instant::now();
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
            flow.abort.abort();
            socket.abort();
        } else if eof {
            flow.download_eof = true;
            socket.close();
        }
    }
}

pub(crate) fn is_udp_wire_packet(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9) == Some(&17),
        Some(6) => packet.get(6) == Some(&17),
        _ => false,
    }
}

#[cfg(test)]
pub(crate) fn validate_packet(
    packet: &[u8],
    mtu: usize,
) -> Result<(FlowKey, bool), (DropReason, DropAggregate)> {
    validate_packet_for(packet, mtu, true, false)
}

pub(crate) fn validate_packet_for(
    packet: &[u8],
    mtu: usize,
    allow_ipv4: bool,
    allow_ipv6: bool,
) -> Result<(FlowKey, bool), (DropReason, DropAggregate)> {
    let invalid = |reason| (reason, DropAggregate::Invalid);
    if packet.len() > mtu {
        return Err(invalid(DropReason::MtuExceeded));
    }
    let Some(&first) = packet.first() else {
        return Err(invalid(DropReason::PacketTooShort));
    };
    match first >> 4 {
        4 if allow_ipv4 => validate_ipv4_packet(packet),
        6 if allow_ipv6 => validate_ipv6_packet(packet, mtu),
        _ => Err(invalid(DropReason::IpVersionUnsupported)),
    }
}

fn validate_ipv4_packet(packet: &[u8]) -> Result<(FlowKey, bool), (DropReason, DropAggregate)> {
    let invalid = |reason| (reason, DropAggregate::Invalid);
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
    if ip.more_frags() || ip.frag_offset() != 0 {
        return Err((DropReason::FragmentUnsupported, DropAggregate::Unsupported));
    }
    if ip.next_header() != IpProtocol::Tcp {
        return Err((DropReason::ProtocolUnsupported, DropAggregate::Unsupported));
    }
    let tcp = TcpPacket::new_checked(ip.payload()).map_err(|_| {
        invalid(if ip.payload().len() < 20 {
            DropReason::PacketTooShort
        } else {
            DropReason::TcpHeaderInvalid
        })
    })?;
    if !tcp.verify_checksum(
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr()),
    ) {
        return Err(invalid(DropReason::TcpChecksumInvalid));
    }
    if tcp.src_port() == 0 || tcp.dst_port() == 0 {
        return Err(invalid(DropReason::PortInvalid));
    }
    if ip.src_addr().is_unspecified()
        || ip.src_addr().is_multicast()
        || ip.src_addr().is_broadcast()
        || ip.dst_addr().is_unspecified()
        || ip.dst_addr().is_multicast()
        || ip.dst_addr().is_broadcast()
    {
        return Err(invalid(DropReason::AddressInvalid));
    }
    Ok((
        FlowKey {
            source: SocketAddr::V4(SocketAddrV4::new(ip.src_addr(), tcp.src_port())),
            destination: SocketAddr::V4(SocketAddrV4::new(ip.dst_addr(), tcp.dst_port())),
        },
        tcp.syn() && !tcp.ack() && !tcp.rst(),
    ))
}

fn validate_ipv6_packet(
    packet: &[u8],
    mtu: usize,
) -> Result<(FlowKey, bool), (DropReason, DropAggregate)> {
    let invalid = |reason| (reason, DropAggregate::Invalid);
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
    if 40 + usize::from(ip.payload_len()) != packet.len() {
        return Err(invalid(DropReason::Ipv6LengthInvalid));
    }
    if u8::from(ip.next_header()) == 44 {
        return Err((DropReason::FragmentUnsupported, DropAggregate::Unsupported));
    }
    if ip.next_header() != IpProtocol::Tcp {
        return Err((DropReason::ProtocolUnsupported, DropAggregate::Unsupported));
    }
    let src_v6: Ipv6Addr = ip.src_addr();
    let dst_v6: Ipv6Addr = ip.dst_addr();
    if src_v6.is_unspecified()
        || src_v6.is_multicast()
        || dst_v6.is_unspecified()
        || dst_v6.is_multicast()
    {
        return Err(invalid(DropReason::AddressInvalid));
    }
    let tcp = TcpPacket::new_checked(ip.payload()).map_err(|_| {
        invalid(if ip.payload().len() < 20 {
            DropReason::PacketTooShort
        } else {
            DropReason::TcpHeaderInvalid
        })
    })?;
    let src_wire = Ipv6Address::from_bits(u128::from(src_v6));
    let dst_wire = Ipv6Address::from_bits(u128::from(dst_v6));
    if !tcp.verify_checksum(&IpAddress::Ipv6(src_wire), &IpAddress::Ipv6(dst_wire)) {
        return Err(invalid(DropReason::TcpChecksumInvalid));
    }
    if tcp.src_port() == 0 || tcp.dst_port() == 0 {
        return Err(invalid(DropReason::PortInvalid));
    }
    Ok((
        FlowKey {
            source: SocketAddr::V6(SocketAddrV6::new(src_v6, tcp.src_port(), 0, 0)),
            destination: SocketAddr::V6(SocketAddrV6::new(dst_v6, tcp.dst_port(), 0, 0)),
        },
        tcp.syn() && !tcp.ack() && !tcp.rst(),
    ))
}

pub(crate) struct ActorRunArgs<I: PacketIo> {
    pub(crate) io: I,
    pub(crate) engine: Engine,
    pub(crate) accepted: Option<mpsc::Sender<AcceptedTcpFlow>>,
    pub(crate) udp: Option<udp::Channels>,
    pub(crate) icmp: Option<IcmpChannels>,
    pub(crate) protocols: TunIpProtocols,
    pub(crate) stop: watch::Receiver<bool>,
    pub(crate) observed: Arc<Mutex<TunTcpSnapshot>>,
}

#[allow(
    clippy::too_many_lines,
    reason = "Packet admission, bounded output, ICMP forwarding, and shutdown remain one owner transaction"
)]
pub(crate) async fn run<I: PacketIo>(args: ActorRunArgs<I>) -> TunTcpReport {
    let ActorRunArgs {
        mut io,
        mut engine,
        accepted,
        mut udp,
        mut icmp,
        protocols,
        mut stop,
        observed,
    } = args;
    let mut interval = tokio::time::interval(engine.config.tick_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut udp_first = false;
    let result: io::Result<()> = async {
        loop {
            if *stop.borrow() {
                break;
            }
            // Alternate admission priority into the shared output queue. A
            // continuously writable TCP socket cannot starve UDP replies, and
            // continuous UDP replies cannot claim every TCP egress slot.
            udp_first = !udp_first;
            if udp_first && let Some(channels) = udp.as_mut() {
                channels.egress(&mut engine.device, &engine.drops, &mut engine.snapshot);
            }
            if let Some(icmp_ch) = icmp.as_mut() {
                icmp_ch.drain_replies(&mut engine.device.output, engine.device.capacity);
            }
            // Bounded iteration: at most 32 ingress packets plus one egress pass.
            for _ in 0..32 {
                if engine.device.output.len() >= engine.device.capacity {
                    break;
                }
                match io.try_recv() {
                    Ok(Some(packet)) => {
                        let mut reflected_loopback = false;
                        for &tun_ipv4 in &engine.tun_ipv4s {
                            if let Some(reflected) = reflect_loopback_ipv4_packet(
                                &packet,
                                engine.device.mtu,
                                tun_ipv4,
                                &engine.config.loopback_ipv4,
                            ) {
                                engine.snapshot.packets_received += 1;
                                engine.device.output.push_back(reflected);
                                reflected_loopback = true;
                                break;
                            }
                        }
                        if reflected_loopback {
                            continue;
                        }
                        for &tun_ipv6 in &engine.tun_ipv6s {
                            if let Some(reflected) = reflect_loopback_ipv6_packet(
                                &packet,
                                engine.device.mtu,
                                tun_ipv6,
                                &engine.config.loopback_ipv6,
                            ) {
                                engine.snapshot.packets_received += 1;
                                engine.device.output.push_back(reflected);
                                reflected_loopback = true;
                                break;
                            }
                        }
                        if reflected_loopback {
                            continue;
                        }
                        if !protocols.allows(&packet) || engine.reject_unconfigured_family(&packet)
                        {
                            continue;
                        }
                        if protocols.icmp {
                            if let Some(icmp_ch) = icmp.as_ref() {
                                match icmp_ch.try_admit_or_reflect(
                                    &packet,
                                    engine.device.mtu,
                                    &engine.tun_ipv4s,
                                    &engine.tun_ipv6s,
                                ) {
                                    IcmpIngressOutcome::ForwardedExternal => {
                                        engine.snapshot.packets_received += 1;
                                        continue;
                                    }
                                    IcmpIngressOutcome::ReflectReply(echo_reply) => {
                                        engine.snapshot.packets_received += 1;
                                        engine.device.output.push_back(echo_reply);
                                        continue;
                                    }
                                    IcmpIngressOutcome::NotIcmp => {}
                                }
                            } else if let Some(echo_reply) =
                                reflect_icmp_echo_packet(&packet, engine.device.mtu)
                            {
                                engine.snapshot.packets_received += 1;
                                engine.device.output.push_back(echo_reply);
                                continue;
                            }
                        }
                        if udp.as_ref().is_none_or(|channels| {
                            !channels.ingress(
                                &packet,
                                engine.device.mtu,
                                &engine.drops,
                                &mut engine.snapshot,
                            )
                        }) && protocols.tcp
                        {
                            engine.ingress(packet)?;
                        }
                    }
                    Ok(None) => break,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }
            poll_fn(|context| {
                engine.bridge(context, accepted.as_ref());
                Poll::Ready(())
            })
            .await;
            if !udp_first && let Some(channels) = udp.as_mut() {
                channels.egress(&mut engine.device, &engine.drops, &mut engine.snapshot);
            }
            if let Some(icmp_ch) = icmp.as_mut() {
                icmp_ch.drain_replies(&mut engine.device.output, engine.device.capacity);
            }
            while let Some(packet) = engine.device.output.front() {
                match io.try_send(packet) {
                    Ok(()) => {
                        if is_udp_wire_packet(packet) {
                            engine.snapshot.udp_sent += 1;
                        }
                        engine.device.output.pop_front();
                        engine.snapshot.packets_sent += 1;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }
            if let Some(channels) = udp.as_ref() {
                channels.snapshot(&mut engine.snapshot);
            }
            *observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = engine.snapshot;
            tokio::select! { biased; _ = stop.changed() => {}, _ = interval.tick() => {} }
        }
        Ok(())
    }
    .await;
    for flow in engine.flows.values() {
        flow.abort.abort();
    }
    engine.flows.clear();
    if let Some(channels) = udp.as_mut() {
        channels.stop(&mut engine.snapshot);
    }
    io.close();
    engine.snapshot.packets_discarded_on_stop =
        engine.device.output.len() + usize::from(engine.device.input.is_some());
    let drops = engine.drops.clone();
    for packet in &engine.device.output {
        drops.record(
            DropIngress::Shutdown,
            DropReason::Stopped,
            Some(packet),
            DropAggregate::None,
            &mut engine.snapshot,
        );
    }
    if let Some(packet) = &engine.device.input {
        drops.record(
            DropIngress::Shutdown,
            DropReason::Stopped,
            Some(packet),
            DropAggregate::None,
            &mut engine.snapshot,
        );
    }
    engine.device.output.clear();
    engine.device.input = None;
    engine.snapshot.active_flows = 0;
    engine.snapshot.queued_packets = 0;
    engine.snapshot.actor_alive = false;
    engine.snapshot.backend_closed = true;
    *observed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = engine.snapshot;
    TunTcpReport {
        snapshot: engine.snapshot,
        drop_diagnostics: engine.drops.export(),
        exit_error: result.err().map(|error| error.kind()),
    }
}
