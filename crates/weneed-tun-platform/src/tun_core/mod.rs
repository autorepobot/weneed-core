// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! IPv4/IPv6 TUN packet frontend engine over the native, scoped outbound dispatcher.
//!
//! Owns the packet-device admission lifecycle (`CoreStop`, `CorePacketIo`), `weneed-tun-tcp` stack
//! spawning, TCP/UDP/ICMP/DNS flow pumping (`run_owner`, `run_flow`), and local PAC script serving.
//! Runtime orchestration (`PreparedTunCore`, `TunCore`, co-hosted inbounds, API/rule-sets/NTP)
//! plugs in via [`crate::tun_hooks::TunRuntimeOwnerServices`].

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use weneed_config_adapter::{NativeTunPlan, NativeTunStack};
use weneed_platform_net::connection_budget::{CoreResourceBudgets, StreamBudget};
use weneed_platform_net::tun_subnets::ActiveTunSubnets;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{InboundIdentity, InboundProtocol};
use weneed_tun_tcp::{AcceptedTcpFlow, OwnedPacketIo, TunTcpHandle, TunTcpReport};
pub use weneed_tun_tcp::{DropDiagnosticsExport, PacketIo, TunTcpConfig, TunTcpObserver};

pub use crate::config_driven_dns::ConfiguredNetworkOwnerSnapshot;
use crate::native_socks_transport::NativeSocksWrite;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, RawUploadReady};
use crate::tun_dns::TunDns;
pub use crate::tun_dns::{TunDnsAssociation, TunDnsConfig, TunDnsReport, TunDnsSnapshot};
pub use crate::tun_udp::{TunUdpConfig, TunUdpEnd, TunUdpRecord, TunUdpReport, TunUdpSnapshot};
use weneed_protocols::udp_hooks::UdpDispatcher;
use crate::vless_raw_state::{RawCounters, RawRegistry};
use crate::{NetworkAuthority, NetworkMonitorStatus, TcpDispatchError, TcpDispatcherReport};

const RECORD_LIMIT: usize = 4096;

/// One Core-owned stop transaction, shared with the packet backend. Only its
/// winner can broadcast the generic flow stop, after authority has fenced new
/// admissions and signalled the physical leases. Concurrent or synchronously
/// reentrant requests must not broadcast while that winner is still signalling.
#[derive(Clone)]
pub struct CoreStop {
    pub authority: NetworkAuthority,
    pub cancellation: CancellationToken,
    lifecycle: Arc<AtomicU8>,
}

impl CoreStop {
    // A stop before publication permanently seals the packet gate. Once
    // published, the actor retains the device through its normal drain.
    const PACKETS_READY: u8 = 1;
    const STOP_REQUESTED: u8 = 2;

    #[must_use]
    pub fn new(authority: NetworkAuthority) -> Self {
        Self {
            authority,
            cancellation: CancellationToken::new(),
            lifecycle: Arc::new(AtomicU8::new(0)),
        }
    }

    /// Publish all device queues together after ownership has been accepted.
    ///
    /// # Errors
    /// Activation cannot race past an earlier stop or repeat a publication.
    pub fn activate_packets(&self) -> io::Result<()> {
        // An external owner can stop the authority directly. A snapshot
        // followed by the CAS would leave a gap between those two events.
        self.authority
            .with_local_publication(|| {
                self.lifecycle.compare_exchange(
                    0,
                    Self::PACKETS_READY,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
            })
            .map_err(|error| io::Error::new(io::ErrorKind::Interrupted, error))?
            .map(|_| ())
            .map_err(|previous| {
                if previous & Self::STOP_REQUESTED != 0 {
                    io::Error::new(io::ErrorKind::Interrupted, "TUN stopped before packet activation")
                } else {
                    io::Error::new(io::ErrorKind::AlreadyExists, "TUN packets already active")
                }
            })
    }

    fn packets_ready(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) & Self::PACKETS_READY != 0
    }

    pub fn request(&self) {
        let previous = self.lifecycle.fetch_or(Self::STOP_REQUESTED, Ordering::AcqRel);
        if previous & Self::STOP_REQUESTED == 0 {
            self.authority.stop();
            self.cancellation.cancel();
        }
    }
}

/// Couples packet-backend ownership to this Core's admission lifetime, starting
/// when the startup future is constructed. The packet actor later owns the same
/// guard, including when it unwinds or returns a backend error.
pub struct CorePacketIo<I: PacketIo> {
    pub inner: OwnedPacketIo<I>,
    pub stop: CoreStop,
}

impl<I: PacketIo> PacketIo for CorePacketIo<I> {
    fn mtu(&self) -> usize {
        self.inner.mtu()
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        if !self.stop.packets_ready() {
            return Ok(None);
        }
        self.inner.try_recv()
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        if !self.stop.packets_ready() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send(packet)
    }
    fn supports_send_parts(&self) -> bool {
        self.inner.supports_send_parts()
    }
    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        if !self.stop.packets_ready() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send_parts(parts)
    }
    fn close(&mut self) {
        self.stop.request();
        self.inner.close();
    }
}

impl<I: PacketIo> Drop for CorePacketIo<I> {
    fn drop(&mut self) {
        self.close();
    }
}

/// Per-device runtime configuration for `PreparedTunCore::start_multi_tun`.
pub struct TunDeviceRuntimeSpec {
    pub io: Box<dyn PacketIo>,
    pub tun: NativeTunPlan,
    pub tcp_config: TunTcpConfig,
    pub udp_config: TunUdpConfig,
    pub dns_config: TunDnsConfig,
}

#[derive(Default)]
pub struct TunDeviceRuntimeOverrides {
    pub runtime_ipv4_addresses: Option<Vec<(std::net::Ipv4Addr, u8)>>,
    pub runtime_ipv6_addresses: Option<Vec<(std::net::Ipv6Addr, u8)>>,
    pub runtime_mtu: Option<u16>,
}

pub struct PreparedDeviceInput {
    pub io: CorePacketIo<Box<dyn PacketIo>>,
    pub tun: Option<NativeTunPlan>,
    pub tcp_config: TunTcpConfig,
    pub udp_config: TunUdpConfig,
    pub dns_config: TunDnsConfig,
    pub runtime_ipv4_addresses: Option<Vec<(std::net::Ipv4Addr, u8)>>,
    pub runtime_ipv6_addresses: Option<Vec<(std::net::Ipv6Addr, u8)>>,
    pub runtime_mtu: Option<u16>,
}

pub struct ActiveTunDevice {
    pub dns: Option<TunDns>,
    pub inbound: Option<Arc<InboundIdentity>>,
}

pub struct ActiveUdpChannel {
    pub device_index: usize,
    pub port: weneed_tun_tcp::TunUdpPort,
    pub config: TunUdpConfig,
    pub mtu: usize,
    pub dns: Option<TunDns>,
    pub inbound: Option<Arc<InboundIdentity>>,
    pub nat: Option<crate::tun_udp::TunUdpNatRuntimeConfig>,
}

pub struct ActiveIcmpChannel {
    pub device_index: usize,
    pub port: weneed_tun_tcp::TunIcmpPort,
    pub timeout: Duration,
    pub inbound: Option<Arc<InboundIdentity>>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunCoreSnapshot {
    pub active: usize,
    /// Joined TCP flow results before optional detail retention.
    pub reports_completed: usize,
    pub tasks_started: usize,
    pub tasks_finished: usize,
    pub tasks_joined: usize,
    pub task_panics: usize,
    pub blocked: usize,
    pub failed: usize,
    pub records_dropped: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TunFlowOutcome {
    Blocked,
    DnsServed,
    DispatchFailed(TcpDispatchError),
    Relayed(Box<AsyncRawSocksSessionReport>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunFlowRecord {
    pub id: u64,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    /// Verified current DNS query identity, when unique for this source/IP.
    pub logical_domain: Option<String>,
    /// Index actually selected by the native planner; no second routing pass.
    pub outbound_index: Option<usize>,
    /// Logical protocol stream identity supplied by the actual writer, when
    /// available. An `AnyTLS` value identifies a physical session and stream;
    /// it is not the physical path lease or a claim of end-to-end delivery.
    pub protocol_session_id: Option<String>,
    pub network_lease_id: Option<u64>,
    pub outcome: TunFlowOutcome,
}

#[derive(Default)]
pub struct TunCoreState {
    pub snapshot: TunCoreSnapshot,
    pub records: VecDeque<TunFlowRecord>,
    admission_closed: bool,
}

impl TunCoreState {
    fn admit_stream(&mut self) -> bool {
        if self.admission_closed {
            return false;
        }
        self.snapshot.active += 1;
        self.snapshot.tasks_started += 1;
        true
    }
}

/// Stops new business without revoking the packet device or existing sessions.
/// Each admission is serialized with its own activity counter. Never hold
/// either state lock while acquiring the other or notifying a worker.
#[doc(hidden)]
pub struct PacketSessionAdmission {
    tcp: std::sync::Weak<Mutex<TunCoreState>>,
    udp: std::sync::Weak<Mutex<crate::tun_udp::UdpState>>,
}

impl PacketSessionAdmission {
    #[must_use]
    pub fn new(tcp: &Arc<Mutex<TunCoreState>>, udp: &crate::tun_udp::SharedState) -> Self {
        Self {
            tcp: Arc::downgrade(tcp),
            udp: Arc::downgrade(udp),
        }
    }

    pub fn close(&self) {
        if let Some(tcp) = self.tcp.upgrade() {
            tcp.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .admission_closed = true;
        }
        if let Some(udp) = self.udp.upgrade() {
            crate::tun_udp::stop_accepting(&udp);
        }
    }
}

#[cfg(feature = "transport-anytls")]
pub use crate::anytls_client::{AnyTlsPoolSnapshot, AnyTlsSessionSnapshot};

#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent owner joins and fault observations are separate audit receipts"
)]
pub struct TunCoreReport {
    pub dns: Option<TunDnsSnapshot>,
    pub configured_dns: Option<weneed_dns::config_driven_dns::ConfiguredNetworkReport>,
    pub configured_dns_joined: bool,
    pub dns_ingress_clean: bool,
    pub configured_dns_owner: Option<ConfiguredNetworkOwnerSnapshot>,
    pub udp: TunUdpReport,
    pub network_active_leases: usize,
    pub snapshot: TunCoreSnapshot,
    /// Bounded undrained records, including flows completed during stop.
    pub records: Vec<TunFlowRecord>,
    pub dispatcher: TcpDispatcherReport,
    pub registry_entries: usize,
    pub raw_io: usize,
    pub native_resources: TunNativeResources,
    /// The first device's report, absent if its actor failed to join.
    pub stack: Option<TunTcpReport>,
    /// First exit or join error in device order across all packet stacks.
    pub packet_error: Option<io::ErrorKind>,
    pub network_monitor: Option<NetworkMonitorStatus>,
    #[cfg(feature = "transport-grpc")]
    pub grpc: Option<crate::grpc_client::GrpcClientSnapshot>,
    #[cfg(feature = "transport-mkcp")]
    pub mkcp: Option<crate::mkcp::MkcpClientSnapshot>,
    #[cfg(feature = "quic")]
    pub quic: Option<weneed_protocols::QuicTransportSnapshot>,
    #[cfg(feature = "transport-anytls")]
    pub anytls_pool: Vec<AnyTlsPoolSnapshot>,
    pub drain_timed_out: bool,
    pub shutdown_duration: Duration,
    pub shutdown_bound_exceeded: bool,
    pub cleanup_clean: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunNativeResources {
    pub establishment_attempts: usize,
    pub pending_reads: usize,
    pub pending_writes: usize,
    pub pending_shutdowns: usize,
    pub reality_handshakes: usize,
    pub tls_handshakes: usize,
    pub request_buffer_bytes: usize,
    pub response_buffer_bytes: usize,
}


struct FlowOwner {
    registration: crate::vless_raw_state::SessionRegistration,
    state: Arc<Mutex<TunCoreState>>,
    abort: weneed_tun_tcp::FlowAbort,
    complete: bool,
}
impl Drop for FlowOwner {
    fn drop(&mut self) {
        if !self.complete {
            self.abort.abort();
        }
        self.registration.cancellation().cancel();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.snapshot.active -= 1;
        state.snapshot.tasks_finished += 1;
    }
}

fn joined(result: Result<TunFlowRecord, tokio::task::JoinError>, state: &Mutex<TunCoreState>) {
    let mut state = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.snapshot.tasks_joined += 1;
    match result {
        Ok(record) => {
            state.snapshot.reports_completed = state.snapshot.reports_completed.saturating_add(1);
            match &record.outcome {
                TunFlowOutcome::Blocked => state.snapshot.blocked += 1,
                TunFlowOutcome::DispatchFailed(_) => state.snapshot.failed += 1,
                TunFlowOutcome::Relayed(report)
                    if report.result.is_err() || report.close_error.is_some() =>
                {
                    state.snapshot.failed += 1;
                }
                TunFlowOutcome::DnsServed | TunFlowOutcome::Relayed(_) => {}
            }
            if state.records.len() == RECORD_LIMIT {
                state.snapshot.records_dropped += 1;
            } else {
                state.records.push_back(record);
            }
        }
        Err(error) => {
            state.snapshot.failed += 1;
            state.snapshot.task_panics += usize::from(error.is_panic());
        }
    }
}

/// Per-device dispatcher override installed when `tun[].detour` targets a co-hosted inbound.
pub struct TunDeviceDispatchOverride {
    pub dispatcher:
        Arc<dyn weneed_protocols::native_socks_transport::NativeTcpDispatcher<Session = RawUploadReady>>,
    pub udp: Option<Arc<dyn UdpDispatcher>>,
}

/// Narrow dispatch bundle consumed by [`run_owner`] and [`run_flow`] without depending on
/// `weneed-runtime`'s concrete `RawDispatchBundle`.
pub struct TunOwnerDispatchBundle {
    pub udp: Option<Arc<dyn UdpDispatcher>>,
    pub streams: StreamBudget,
    pub dispatcher: Arc<dyn weneed_protocols::native_socks_transport::NativeTcpDispatcher<Session = RawUploadReady>>,
    pub per_device: Box<[Option<TunDeviceDispatchOverride>]>,
    pub registry: Arc<RawRegistry>,
    pub resource_budgets: Arc<CoreResourceBudgets>,
}

impl TunOwnerDispatchBundle {
    #[must_use]
    pub fn dispatcher_for(
        &self,
        device_index: usize,
    ) -> &Arc<dyn weneed_protocols::native_socks_transport::NativeTcpDispatcher<Session = RawUploadReady>> {
        self.per_device
            .get(device_index)
            .and_then(Option::as_ref)
            .map_or(&self.dispatcher, |ov| &ov.dispatcher)
    }

    #[must_use]
    pub fn udp_for(&self, device_index: usize) -> Option<&Arc<dyn UdpDispatcher>> {
        self.per_device
            .get(device_index)
            .and_then(Option::as_ref)
            .map_or(self.udp.as_ref(), |ov| ov.udp.as_ref())
    }
}

/// Output of [`spawn_tun_stacks`] ready to hand off to [`run_owner`].
pub struct SpawnedTunStacks {
    pub stacks: Vec<TunTcpHandle>,
    pub tcp_receivers: Vec<(usize, tokio::sync::mpsc::Receiver<AcceptedTcpFlow>)>,
    pub udp_channels: Vec<ActiveUdpChannel>,
    pub icmp_channels: Vec<ActiveIcmpChannel>,
    pub active_devices: Vec<ActiveTunDevice>,
}

/// Validates 1..=16 packet devices against TUN policy and MTU bounds.
///
/// # Errors
/// Returns `io::ErrorKind::InvalidInput` if device count, MTU, TCP/UDP, or DNS settings are invalid.
pub fn validate_prepared_tun_devices(
    devices: &mut [PreparedDeviceInput],
    runtime_tun_geometry: Option<(weneed_tun_tcp::TunInterfaceAddresses, u16)>,
    policy_enforcer: &crate::PolicyEnforcer,
    has_dns_plan: bool,
) -> io::Result<()> {
    if devices.is_empty() || devices.len() > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN core requires between 1 and 16 packet devices",
        ));
    }
    for dev in devices {
        let mtu = dev.io.mtu();
        let expected_mtu = dev
            .runtime_mtu
            .map(usize::from)
            .or_else(|| runtime_tun_geometry.map(|(_, m)| usize::from(m)))
            .or_else(|| dev.tun.as_ref().map(|tun| usize::from(tun.mtu())));
        if expected_mtu.is_some_and(|exp| exp != mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet device MTU differs from native TUN settings",
            ));
        }
        if let Some(tun) = dev.tun.as_ref() {
            if let Some(secs) = tun.udp_timeout_secs() {
                dev.udp_config.idle_timeout = Duration::from_secs(secs);
            } else if tun.policy().is_some()
                || policy_enforcer.plan().global.udp_idle_timeout_secs
                    != weneed_config_adapter::NativePolicyValues::default().udp_idle_timeout_secs
                || dev.udp_config.idle_timeout == crate::tun_udp::TunUdpConfig::default().idle_timeout
            {
                let policy_secs = policy_enforcer
                    .plan()
                    .inbound_values(tun.policy(), None)
                    .udp_idle_timeout_secs;
                dev.udp_config.idle_timeout = Duration::from_secs(policy_secs);
            }
            if tun.udp_nat_max_sessions_unlimited() {
                dev.udp_config.max_sessions = 0;
            } else if let Some(max) = tun.udp_nat().and_then(|nat| nat.max_sessions) {
                dev.udp_config.max_sessions = max;
            }
        }
        dev.tcp_config.validate(mtu)?;
        if dev.tun.as_ref().is_none_or(NativeTunPlan::udp_enabled) {
            dev.udp_config.validate()?;
        }
        if has_dns_plan {
            dev.dns_config.validate()?;
        }
    }
    Ok(())
}

/// Spawns `weneed-tun-tcp` packet stacks (`weneed` / `smoltcp`) for 1..=16 validated TUN devices
/// with `general.limits.maxMemoryBytes` (`MemoryGovernor`) wiring and atomic rollback on error.
///
/// # Errors
/// Returns an `io::Error` if initializing DNS interception or spawning any TUN stack fails;
/// already spawned stacks are stopped before returning.
#[allow(
    clippy::too_many_lines,
    reason = "multi-device TUN stack startup coordinates geometry, memory budget, DNS, and rollback across 1..=16 devices"
)]
pub async fn spawn_tun_stacks(
    devices: Vec<PreparedDeviceInput>,
    authority: &NetworkAuthority,
    runtime_tun_geometry: Option<(weneed_tun_tcp::TunInterfaceAddresses, u16)>,
    max_memory_bytes: u64,
    dns_resolver: Option<&crate::config_driven_dns::ConfiguredDnsResolver>,
    routed_dns: bool,
    active_tun_subnets: &ActiveTunSubnets,
) -> io::Result<SpawnedTunStacks> {
    let udp_pkt_cfg = weneed_tun_tcp::TunUdpPacketConfig::default();
    let device_count = u64::try_from(devices.len()).unwrap_or(1).max(1);
    let per_device_memory_budget = if max_memory_bytes > 0 {
        (max_memory_bytes / device_count).max(1)
    } else {
        0
    };
    let mut stacks: Vec<TunTcpHandle> = Vec::with_capacity(devices.len());
    let mut tcp_receivers: Vec<(usize, tokio::sync::mpsc::Receiver<AcceptedTcpFlow>)> = Vec::new();
    let mut udp_channels: Vec<ActiveUdpChannel> = Vec::new();
    let mut icmp_channels: Vec<ActiveIcmpChannel> = Vec::new();
    let mut active_devices: Vec<ActiveTunDevice> = Vec::with_capacity(devices.len());
    let mut runtime_subnets = active_tun_subnets.begin_runtime_update();

    for (dev_idx, mut dev) in devices.into_iter().enumerate() {
        if per_device_memory_budget > 0 {
            dev.tcp_config.max_memory_bytes = if dev.tcp_config.max_memory_bytes == 0 {
                per_device_memory_budget
            } else {
                dev.tcp_config.max_memory_bytes.min(per_device_memory_budget)
            };
        }
        let mtu = dev.io.mtu();
        let inbound = dev
            .tun
            .as_ref()
            .map(|tun| Arc::new(InboundIdentity::new(tun.tag(), InboundProtocol::Tun)));
        let runtime_override = runtime_tun_geometry.as_ref().map(|(addrs, _)| *addrs);
        let has_dev_runtime_addrs =
            dev.runtime_ipv4_addresses.is_some() || dev.runtime_ipv6_addresses.is_some();
        let multi_addrs = dev.tun.as_ref().map(|tun| {
            let v4: Vec<(std::net::Ipv4Addr, u8)> = if let Some(ref rt_v4) = dev.runtime_ipv4_addresses
            {
                rt_v4.clone()
            } else if let Some(ip4) = runtime_override.and_then(|a| a.ipv4) {
                vec![ip4]
            } else {
                tun.ipv4_addresses().to_vec()
            };
            let v6: Vec<(std::net::Ipv6Addr, u8)> = if let Some(ref rt_v6) = dev.runtime_ipv6_addresses
            {
                rt_v6.clone()
            } else if let Some(ip6) = runtime_override.and_then(|a| a.ipv6) {
                vec![ip6]
            } else {
                tun.ipv6_addresses().to_vec()
            };
            (tun, v4, v6)
        });
        if let Some((tun, ref ipv4_addrs, ref ipv6_addrs)) = multi_addrs {
            for &ip in tun.route().loopback_addresses() {
                match ip.to_canonical() {
                    std::net::IpAddr::V4(v4) if !dev.tcp_config.loopback_ipv4.contains(&v4) => {
                        dev.tcp_config.loopback_ipv4.push(v4);
                    }
                    std::net::IpAddr::V6(v6) if !dev.tcp_config.loopback_ipv6.contains(&v6) => {
                        dev.tcp_config.loopback_ipv6.push(v6);
                    }
                    _ => {}
                }
            }
            if let (Some(&(v4, _)), Some(&(v6, _))) = (ipv4_addrs.first(), ipv6_addrs.first())
                && !dev.dns_config.sibling_tun_ips.contains(&(v4, v6))
            {
                dev.dns_config.sibling_tun_ips.push((v4, v6));
            }
            if has_dev_runtime_addrs || runtime_override.is_some() {
                runtime_subnets.stage(tun.tag(), tun.netns(), ipv4_addrs, ipv6_addrs);
            }
        }
        let dev_dns = if let Some(resolver) = dns_resolver {
            match dev.tun.as_ref() {
                None => TunDns::new(
                    resolver.clone(),
                    authority.clone(),
                    dev.dns_config,
                ).map(Some),
                Some(tun)
                    if matches!(tun.dns(), weneed_config_adapter::NativeTunDnsPlan::Disabled)
                        && !routed_dns =>
                {
                    Ok(None)
                }
                Some(tun) => TunDns::with_interception(
                    resolver.clone(),
                    authority.clone(),
                    dev.dns_config,
                    tun.dns().clone(),
                    // Native DNS enriches routing with a domain while preserving the real IP.
                    // Only FakeIP uses target restoration in the TUN frontend.
                    false,
                    inbound.clone().unwrap_or_else(|| {
                        Arc::new(InboundIdentity::new(tun.tag(), InboundProtocol::Tun))
                    }),
                ).map(|dns| {
                    Some(dns.with_capture_domain(tun.netns().map(|ns| Box::from(format!("netns:{ns}")))))
                }),
            }
        } else {
            Ok(None)
        };
        let dev_dns = match dev_dns {
            Ok(frontend) => frontend,
            Err(error) => return Err(stack_shutdown::rollback_started(stacks, error).await),
        };

        let spawn_res = if let Some((tun, ref ipv4_addrs, ref ipv6_addrs)) = multi_addrs {
            let protocols = weneed_tun_tcp::TunIpProtocols {
                tcp: tun.tcp_enabled(),
                udp: tun.udp_enabled(),
                icmp: tun.icmp().forwarding,
            };
            match tun.stack() {
                NativeTunStack::Weneed => weneed_tun_tcp::spawn_weneed_dual_with_multi_addrs_on(
                    dev.io,
                    dev.tcp_config,
                    udp_pkt_cfg,
                    ipv4_addrs,
                    ipv6_addrs,
                    protocols,
                ),
                NativeTunStack::Smoltcp => weneed_tun_tcp::spawn_dual_with_multi_addrs_on(
                    dev.io,
                    dev.tcp_config,
                    udp_pkt_cfg,
                    ipv4_addrs,
                    ipv6_addrs,
                    protocols,
                ),
            }
        } else {
            weneed_tun_tcp::spawn_with_udp(dev.io, dev.tcp_config, udp_pkt_cfg).map(
                |(handle, tcp, udp)| weneed_tun_tcp::TunStack {
                    handle,
                    tcp: Some(tcp),
                    udp: Some(udp),
                },
            )
        };

        let mut stack = match spawn_res {
            Ok(stack) => stack,
            Err(error) => return Err(stack_shutdown::rollback_started(stacks, error).await),
        };
        if let Some(tun) = dev.tun.as_ref()
            && tun.icmp().forwarding
            && let Some(icmp_port) = stack.handle.take_icmp_port()
        {
            icmp_channels.push(ActiveIcmpChannel {
                device_index: dev_idx,
                port: icmp_port,
                timeout: Duration::from_secs(tun.icmp().timeout_secs),
                inbound: inbound.clone(),
            });
        }
        stacks.push(stack.handle);
        if let Some(tcp_rx) = stack.tcp {
            tcp_receivers.push((dev_idx, tcp_rx));
        }
        if let Some(udp_port) = stack.udp {
            let nat = dev.tun.as_ref().map(|tun| {
                let plan = tun.udp_nat().copied().unwrap_or_default();
                crate::tun_udp::TunUdpNatRuntimeConfig {
                    mapping: plan.mapping,
                    filtering: plan.filtering,
                }
            });
            udp_channels.push(ActiveUdpChannel {
                device_index: dev_idx,
                port: udp_port,
                config: dev.udp_config,
                mtu,
                dns: dev_dns.clone(),
                inbound: inbound.clone(),
                nat,
            });
        }
        active_devices.push(ActiveTunDevice {
            dns: dev_dns,
            inbound,
        });
    }

    runtime_subnets.commit();
    Ok(SpawnedTunStacks {
        stacks,
        tcp_receivers,
        udp_channels,
        icmp_channels,
        active_devices,
    })
}

#[must_use]
pub fn native_resources(counters: &RawCounters) -> TunNativeResources {
    TunNativeResources {
        establishment_attempts: counters.attempts.values().0,
        pending_reads: counters.reads.values().0,
        pending_writes: counters.writes.values().0,
        pending_shutdowns: counters.shutdowns.values().0,
        reality_handshakes: counters.handshakes.values().0,
        tls_handshakes: counters.tls_handshakes.values().0,
        request_buffer_bytes: counters.request_buffers.values().0,
        response_buffer_bytes: counters.response_buffers.values().0,
    }
}

#[must_use]
pub fn upload_identity(mut ready: &RawUploadReady) -> (Option<u64>, Option<String>) {
    let network_lease_id = ready.network_lease_id();
    while let RawUploadReady::GroupCancelled { inner, .. }
    | RawUploadReady::WithOutbound { inner, .. }
    | RawUploadReady::PolicyGuarded { inner, .. } = ready
    {
        ready = inner;
    }
    let protocol_session_id = match ready {
        RawUploadReady::Vless(ready) => ready.writer.session_id(),
        #[cfg(feature = "transport-anytls")]
        RawUploadReady::AnyTls(ready) => ready.writer.session_id(),
        #[cfg(feature = "transport-hysteria2")]
        RawUploadReady::Hysteria2(ready) => ready.writer.session_id(),
        #[cfg(feature = "transport-tuic")]
        RawUploadReady::Tuic(ready) => ready.writer.session_id(),
        RawUploadReady::External(ext) => ext.session_id(),
        RawUploadReady::Shadowsocks(_)
        | RawUploadReady::Reverse(_)
        | RawUploadReady::DetourStream(_)
        | RawUploadReady::GroupCancelled { .. }
        | RawUploadReady::WithOutbound { .. }
        | RawUploadReady::PolicyGuarded { .. } => None,
    }
    .map(str::to_owned);
    (network_lease_id, protocol_session_id)
}

mod owner_and_flow;

#[cfg(test)]
mod dns_startup_tests;

#[cfg(test)]
mod tun_send_parts_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use weneed_platform_net::network_authority::NetworkAuthority;

    struct CapturePartsIo {
        seen: Arc<Mutex<Vec<Vec<Vec<u8>>>>>,
    }

    impl PacketIo for CapturePartsIo {
        fn mtu(&self) -> usize {
            1500
        }
        fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn try_send(&mut self, _packet: &[u8]) -> io::Result<()> {
            panic!("CorePacketIo must forward try_send_parts instead of calling try_send")
        }
        fn supports_send_parts(&self) -> bool {
            true
        }
        fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
            self.seen
                .lock()
                .unwrap()
                .push(parts.iter().map(|s| s.to_vec()).collect());
            Ok(())
        }
        fn close(&mut self) {}
    }

    #[test]
    fn core_packet_io_forwards_send_parts_and_capability() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let boxed: Box<dyn PacketIo> = Box::new(CapturePartsIo {
            seen: Arc::clone(&seen),
        });
        let mut core_io = CorePacketIo {
            inner: OwnedPacketIo::new(boxed),
            stop: CoreStop::new(NetworkAuthority::default()),
        };
        assert!(core_io.supports_send_parts());
        assert!(core_io.try_recv().expect("packet input is gated").is_none());
        assert_eq!(
            core_io.try_send(&[0]).expect_err("packet output is gated").kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            core_io.try_send_parts(&[b"pending"]).expect_err("vectored output is gated").kind(),
            io::ErrorKind::WouldBlock
        );
        core_io.stop.activate_packets().expect("activate packet I/O");
        assert_eq!(
            core_io.try_recv().expect_err("preserve the backend failure").kind(),
            io::ErrorKind::PermissionDenied
        );
        core_io.try_send_parts(&[b"ip-tcp-hdr", b"payload"]).expect("publish after activation");
        let captured = seen.lock().expect("captured packet parts");
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0], vec![b"ip-tcp-hdr".to_vec(), b"payload".to_vec()]);
    }

    #[test]
    fn stop_before_activation_keeps_new_device_handles_closed() {
        let stop = CoreStop::new(NetworkAuthority::default());
        let sibling = stop.clone();
        stop.request();
        assert_eq!(
            sibling.activate_packets().expect_err("stop wins").kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!sibling.packets_ready());
    }
}

#[cfg(test)]
mod tun_runtime_subnet_tests {
    use super::*;
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

    #[tokio::test]
    async fn failed_sibling_stack_keeps_the_previous_runtime_subnets() {
        let inbound = |tag: &str, address: &str| serde_json::json!({
            "tag": tag, "protocol": "tun",
            "settings": {
                "address": [address], "mtu": 1500, "stack": "weneed",
                "dns": {"mode": "disabled"}, "route": {"autoRoute": false}
            }
        });
        let config = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [inbound("first", "192.0.2.1/24"), inbound("second", "198.51.100.1/24")],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json_for_platform(
            &config.to_string(), None, TunHostPlatform::Linux,
        ).expect("two in-memory TUN devices");
        let authority = NetworkAuthority::default();
        let subnets = ActiveTunSubnets::from_config(&plan);
        let shared = subnets.clone();
        let mut devices = Vec::new();
        let mut peers = Vec::new();
        for (index, tun) in plan.tuns().iter().enumerate() {
            let (device, peer) = weneed_tun_tcp::MemoryPacketIo::pair(1500, 8).expect("packet pair");
            peers.push(peer);
            let addresses = if index == 0 {
                vec![("203.0.113.1".parse().expect("replacement address"), 24)]
            } else {
                Vec::new()
            };
            devices.push(PreparedDeviceInput {
                io: CorePacketIo {
                    inner: OwnedPacketIo::new(Box::new(device) as Box<dyn PacketIo>),
                    stop: CoreStop::new(authority.clone()),
                },
                runtime_ipv4_addresses: Some(addresses),
                runtime_ipv6_addresses: Some(Vec::new()),
                runtime_mtu: Some(1500),
                tun: Some(tun.clone()),
                tcp_config: TunTcpConfig::default(),
                udp_config: TunUdpConfig::default(),
                dns_config: TunDnsConfig::default(),
            });
        }
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            spawn_tun_stacks(devices, &authority, None, 0, None, false, &subnets),
        ).await.expect("bounded sibling rollback");
        let Err(error) = result else { panic!("empty runtime addresses must fail"); };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("between 1 and 8"), "{error}");
        let visible = ["192.0.2.9", "198.51.100.9", "203.0.113.9"]
            .map(|addr| shared.is_self_loop(None, addr.parse().expect("neighbor")));
        assert_eq!(visible, [true, true, false], "partial activation changed the registry");
        drop(peers);
    }

    #[tokio::test]
    async fn runtime_aliases_remain_in_one_tun_subnet_entry() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["192.0.2.1/24", "2001:db8::1/64"],
                    "mtu": 1500,
                    "stack": "weneed",
                    "dns": {"mode": "disabled"},
                    "route": {"autoRoute": false}
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .expect("runtime alias plan");
        let tun = plan.tuns()[0].clone();
        let subnets = ActiveTunSubnets::from_config(&plan);
        let authority = NetworkAuthority::default();
        let (device, _peer) = weneed_tun_tcp::MemoryPacketIo::pair(1500, 64).expect("packet pair");
        let device: Box<dyn PacketIo> = Box::new(device);
        let dev = PreparedDeviceInput {
            io: CorePacketIo {
                inner: OwnedPacketIo::new(device),
                stop: CoreStop::new(authority.clone()),
            },
            runtime_ipv4_addresses: Some(vec![("192.0.2.1".parse().expect("IPv4"), 24), ("192.0.2.5".parse().expect("IPv4 alias"), 24)]),
            runtime_ipv6_addresses: Some(vec![("2001:db8::1".parse().expect("IPv6"), 64), ("2001:db8::5".parse().expect("IPv6 alias"), 64)]),
            runtime_mtu: Some(1500),
            tun: Some(tun),
            tcp_config: TunTcpConfig::default(),
            udp_config: TunUdpConfig::default(),
            dns_config: TunDnsConfig::default(),
        };
        let spawned = spawn_tun_stacks(vec![dev], &authority, None, 0, None, false, &subnets)
            .await
            .expect("activate device with aliases");

        let block_own_ip = cfg!(any(target_os = "macos", target_os = "ios"));
        for target in ["192.0.2.1", "192.0.2.5", "2001:db8::1", "2001:db8::5"] {
            assert_eq!(
                subnets.is_self_loop(None, target.parse().expect("local address")),
                block_own_ip,
                "{target}"
            );
        }
        for neighbor in ["192.0.2.9", "2001:db8::9"] {
            assert!(
                subnets.is_self_loop(None, neighbor.parse().expect("neighbor address")),
                "{neighbor}"
            );
        }
        for stack in spawned.stacks {
            let report = stack.stop().await.expect("stop test packet actor");
            assert!(report.exit_error.is_none() && report.snapshot.backend_closed, "{report:?}");
        }
    }
}

mod pac;
mod stack_shutdown;
pub use owner_and_flow::run_owner;
pub use pac::{
    ResolvedTunPacProxy, TunLoopbackPacServer,
    build_tun_http_proxy_pac_script, resolve_tun_http_proxy_and_pac,
};
