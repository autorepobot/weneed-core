// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::packet::{ChannelPacketIo, PacketChannel};
use crate::{
    ALREADY_STOPPING, AbiResult, BAD_STATE, BUSY, CORE_FAILED, FAILED, INTERNAL, INVALID_ARGUMENT,
    OK, Observation, ObservationReceipt, PENDING, PREPARED, RUNNING, SOURCE_EPOCH,
    STALE_GENERATION, STALE_SEQUENCE, STALE_SOURCE, STARTING, STOPPED, STOPPING, Session,
    SocketPolicy, Status, StopReceipt, lock,
};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PreparedTunCore, TunCoreReport, TunTcpConfig};
use weneed_runtime::{
    AsyncRawSocksSessionTermination, AsyncSocksSessionError, ConfiguredCoreInstanceBuilder,
    CoreControl, CoreHostPolicy, CoreLifecycleState, CoreRunReport,
    CoreVlessClientConfig, NetworkAdmissionError, NetworkAuthority, NetworkPath,
    NetworkSourceSnapshot, PathId, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkError,
    PlatformNetworkPurpose, PlatformNetworkReport, PlatformPolicyError, PlatformSocketDescriptor,
    PlatformSocketPolicy, PlatformSocketRef, PreparedCorePlan, RawSessionFailure,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionError, SocksSessionPolicy,
    TcpDispatchError,
};

const SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);
const POLICY_CLOSED_BIT: u32 = 1 << 31;
const DEFAULT_FFI_MAX_ACTIVE_SESSIONS: usize = 512;
const DEFAULT_FFI_MAX_PENDING_HANDSHAKES: usize = 64;

fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn saturating_i32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

pub(super) struct HostPolicy {
    generation: u64,
    callback: SocketPolicy,
    context: *mut c_void,
    /// Bit 31 (`POLICY_CLOSED_BIT`) permanently seals the policy on handle release;
    /// bits 0..31 count active in-flight C callback invocations.
    callback_state: AtomicU32,
}

// SAFETY: The C ABI contract keeps `callback` code and `context` alive through
// successful `weneed_core_release` and requires concurrent-call safety across Core threads.
// Rust never dereferences `context`, and `try_close` atomically seals callbacks before release.
unsafe impl Send for HostPolicy {}
// SAFETY: See `Send` invariant above; all interior state uses lock-free atomics.
unsafe impl Sync for HostPolicy {}

impl HostPolicy {
    pub(super) fn new(generation: u64, callback: SocketPolicy, context: *mut c_void) -> Self {
        Self {
            generation,
            callback,
            context,
            callback_state: AtomicU32::new(0),
        }
    }

    pub(super) fn in_flight(&self) -> u32 {
        self.callback_state.load(Ordering::Acquire) & !POLICY_CLOSED_BIT
    }

    pub(super) fn try_close(&self) -> bool {
        match self.callback_state.compare_exchange(
            0,
            POLICY_CLOSED_BIT,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => true,
            Err(current) => current == POLICY_CLOSED_BIT,
        }
    }
    pub(super) fn invoke_callback(
        &self,
        attempt_id: u64,
        raw_socket: usize,
    ) -> Result<(), PlatformPolicyError> {
        let entered =
            self.callback_state
                .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                    if state & POLICY_CLOSED_BIT != 0 {
                        return None;
                    }
                    let count = state & !POLICY_CLOSED_BIT;
                    count
                        .checked_add(1)
                        .filter(|&next| next < POLICY_CLOSED_BIT)
                });
        if entered.is_err() {
            return Err(PlatformPolicyError::Denied);
        }
        let _in_flight = CallbackInFlight(&self.callback_state);
        // SAFETY: `callback_state` holds a live in-flight count and was not sealed, so
        // `weneed_core_release` cannot succeed (and host cannot free `context`) until
        // `_in_flight` drops. The borrowed socket remains owned by Core through return.
        let decision =
            unsafe { (self.callback)(self.context, self.generation, attempt_id, raw_socket) };
        if decision == 0 {
            Ok(())
        } else {
            Err(PlatformPolicyError::Denied)
        }
    }
}

struct CallbackInFlight<'a>(&'a AtomicU32);

impl Drop for CallbackInFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl PlatformSocketPolicy for HostPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        let raw_socket =
            usize::try_from(socket.raw_socket()).map_err(|_| PlatformPolicyError::Denied)?;
        self.invoke_callback(descriptor.attempt_id(), raw_socket)
    }
}

struct LiteralOnly;

impl Resolver for LiteralOnly {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

#[derive(Clone, Copy, Default)]
enum ObservationSlot {
    #[default]
    Empty,
    Queued(Observation),
    Applying(Observation),
    Complete(ObservationReceipt),
}

#[derive(Default)]
struct State {
    plan: Option<StartupPlan>,
    worker: Option<JoinHandle<()>>,
    socks_port: u32,
    ready: bool,
    stopping: bool,
    packet_stop_requested_at: Option<Instant>,
    observation: ObservationSlot,
    terminal: Option<StopReceipt>,
}

impl State {
    fn phase(&self) -> u32 {
        if let Some(receipt) = self.terminal {
            receipt.phase
        } else if self.stopping {
            STOPPING
        } else if self.ready {
            RUNNING
        } else if self.worker.is_some() {
            STARTING
        } else {
            PREPARED
        }
    }
}

enum StartupPlan {
    Sockets {
        plan: Box<PreparedCorePlan>,
        socks_tcp_index: Option<usize>,
        expects_native_raw: bool,
    },
    Packets(Box<PreparedTunCore>),
}

enum Preparation {
    Sockets { session_capacity: u32 },
    Packets(Arc<PacketChannel>),
}

enum Frontend {
    Sockets {
        control: CoreControl,
        recording: bool,
    },
    Packets {
        channel: Arc<PacketChannel>,
        platform: PlatformNetwork,
    },
}

pub(super) struct Instance {
    generation: u64,
    policy: Arc<HostPolicy>,
    frontend: Frontend,
    authority: NetworkAuthority,
    state: Mutex<State>,
    changed: Condvar,
}

fn compatibility_plan(port: Option<u16>) -> AbiResult<CoreConfigPlan> {
    let inbound = match port {
        Some(port) => format!(
            r#"{{
                "tag": "ffi",
                "protocol": "socks",
                "listen": {{ "address": "127.0.0.1", "port": {port} }},
                "settings": {{ "versions": ["5"], "udpRelay": false }}
            }}"#
        ),
        None => String::from(
            r#"{
                "tag": "ffi",
                "protocol": "tun",
                "settings": {
                    "address": ["198.18.0.1/32"],
                    "mtu": 1500,
                    "stack": "weneed",
                    "route": { "autoRoute": false },
                    "dns": { "mode": "disabled" }
                }
            }"#,
        ),
    };
    parse_native_config_json(&format!(
        r#"{{
            "general": {{ "schema": {{ "major": 1, "minor": 0 }} }},
            "inbound": [{inbound}],
            "outbound": [
                {{ "tag": "direct", "protocol": "direct" }}
            ],
            "route": {{
                "rules": [
                    {{
                        "when": {{ "dstIp": ["127.0.0.1/32"] }},
                        "action": {{ "type": "route", "outbound": "direct" }}
                    }},
                    {{
                        "action": {{ "type": "reject" }}
                    }}
                ]
            }}
        }}"#
    ))
    .map_err(|_| INTERNAL)
}

impl Instance {
    pub(super) fn prepare_socks(
        generation: u64,
        port: u16,
        session_capacity: u32,
        policy: HostPolicy,
    ) -> AbiResult<Self> {
        Self::prepare(
            generation,
            policy,
            Preparation::Sockets { session_capacity },
            compatibility_plan(Some(port))?,
        )
    }

    pub(super) fn prepare_native_sockets(
        generation: u64,
        config: CoreConfigPlan,
        session_capacity: u32,
        policy: HostPolicy,
    ) -> AbiResult<Self> {
        if config.tun().is_some()
            || !config.tuns().is_empty()
            || config.inbounds().len() > weneed_runtime::MAX_CORE_INBOUNDS
        {
            return Err(INVALID_ARGUMENT);
        }
        let dns_only = config.inbounds().is_empty() && !config.dns_inbounds().is_empty();
        let mut socks_count = 0usize;
        let allowed_inbounds = !config.inbounds().is_empty()
            && config
                .inbounds()
                .iter()
                .all(|inbound| match inbound.protocol() {
                    weneed_config_adapter::InboundProtocolPlan::Socks(_) => {
                        socks_count = socks_count.saturating_add(1);
                        socks_count <= 1
                    }
                    weneed_config_adapter::InboundProtocolPlan::Nowhere(_)
                    | weneed_config_adapter::InboundProtocolPlan::NowhereEgress(_) => true,
                    _ => false,
                });
        if !(allowed_inbounds || dns_only) {
            return Err(INVALID_ARGUMENT);
        }
        Self::prepare(
            generation,
            policy,
            Preparation::Sockets { session_capacity },
            config,
        )
    }

    pub(super) fn prepare_packets(
        generation: u64,
        policy: HostPolicy,
        capacity: u32,
        trace_capacity: u32,
    ) -> AbiResult<Self> {
        let channel = Arc::new(PacketChannel::new(generation, capacity, trace_capacity)?);
        Self::prepare(
            generation,
            policy,
            Preparation::Packets(channel),
            compatibility_plan(None)?,
        )
    }

    pub(super) fn prepare_native_packets(
        generation: u64,
        config: CoreConfigPlan,
        policy: HostPolicy,
        capacity: u32,
        trace_capacity: u32,
    ) -> AbiResult<Self> {
        if !config.inbounds().is_empty()
            || config.tuns().len() != 1
            || config.tun().is_none_or(|tun| {
                tun.validate_embedded_packet_channel().is_err()
                    || usize::from(tun.mtu()) != crate::packet::MTU
            })
        {
            return Err(INVALID_ARGUMENT);
        }
        let channel = Arc::new(PacketChannel::new(generation, capacity, trace_capacity)?);
        Self::prepare(generation, policy, Preparation::Packets(channel), config)
    }

    fn build_coverage(config: &CoreConfigPlan, packets: bool) -> PlatformNetworkCoverage {
        let mut coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp);
        let inbound_needs_direct_udp = config
            .inbounds()
            .iter()
            .any(weneed_config_adapter::InboundHandlerPlan::requires_udp_dispatcher);
        let outbound_needs_direct_udp = config.outbounds().iter().any(|outbound| {
            matches!(
                outbound.protocol(),
                weneed_config_adapter::OutboundProtocolPlan::NowhereEgress(eg) if eg.udp_relay()
            )
        });
        if packets
            || !config.endpoints().is_empty()
            || inbound_needs_direct_udp
            || outbound_needs_direct_udp
        {
            coverage = coverage.with(PlatformNetworkPurpose::FreedomUdp);
        }
        coverage
            .with(PlatformNetworkPurpose::DnsTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp)
            .with(PlatformNetworkPurpose::DohTcp)
            .with(PlatformNetworkPurpose::DnsQuicUdp)
            .with(PlatformNetworkPurpose::RealityTcp)
            .with(PlatformNetworkPurpose::AnyTlsTcp)
            .with(PlatformNetworkPurpose::Hysteria2Udp)
            .with(PlatformNetworkPurpose::TuicUdp)
            .with(PlatformNetworkPurpose::NowhereTcp)
            .with(PlatformNetworkPurpose::NowhereQuic)
            .with(PlatformNetworkPurpose::VlessMkcpUdp)
            .with(PlatformNetworkPurpose::VlessQuicUdp)
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::TrojanRawTcp)
            .with(PlatformNetworkPurpose::VmessRawTcp)
            .with(PlatformNetworkPurpose::ShadowsocksRawTcp)
    }

    fn locate_socks_tcp_listener(config: &CoreConfigPlan) -> Option<usize> {
        let mut tcp_cursor = 0usize;
        for inbound in config.inbounds() {
            let primary_tcp_count =
                if inbound.has_ip_tcp_listener() && !inbound.primary_is_udp_only() {
                    inbound
                        .ports()
                        .iter()
                        .map(|range| usize::from(range.to().saturating_sub(range.from())) + 1)
                        .sum::<usize>()
                } else {
                    0
                };
            if inbound.socks().is_some() && primary_tcp_count > 0 {
                return Some(tcp_cursor);
            }
            tcp_cursor = tcp_cursor
                .saturating_add(primary_tcp_count)
                .saturating_add(inbound.additional_tcp_listeners().len());
        }
        None
    }

    fn expects_native_raw_runtime(config: &CoreConfigPlan) -> bool {
        !config.inbounds().is_empty()
            || !config.endpoints().is_empty()
            || config.outbounds().iter().any(|outbound| {
                !matches!(
                    outbound.protocol(),
                    weneed_config_adapter::OutboundProtocolPlan::Freedom(_)
                        | weneed_config_adapter::OutboundProtocolPlan::Blackhole
                        | weneed_config_adapter::OutboundProtocolPlan::Group(_)
                )
            })
    }

    fn resolve_ffi_listener_active_capacity(config: &CoreConfigPlan) -> usize {
        let configured = config
            .max_connections()
            .max(config.limits().max_inbound_connections);
        let requested = usize::try_from(configured).unwrap_or(SocksListenerPolicy::MAX_CAPACITY);
        requested.clamp(
            DEFAULT_FFI_MAX_ACTIVE_SESSIONS,
            SocksListenerPolicy::MAX_CAPACITY,
        )
    }

    fn build_core_policy(config: &CoreConfigPlan) -> AbiResult<CoreHostPolicy> {
        let poll = Duration::from_millis(10);
        let nowhere_budget = config
            .inbounds()
            .iter()
            .filter_map(|inbound| match inbound.protocol() {
                weneed_config_adapter::InboundProtocolPlan::Nowhere(nowhere) => {
                    Some(nowhere.tcp_handshake_timeout().max(nowhere.quic_handshake_timeout()))
                }
                _ => None,
            })
            .chain(config.outbounds().iter().filter_map(|outbound| match outbound.protocol() {
                weneed_config_adapter::OutboundProtocolPlan::Nowhere(nowhere) => {
                    let connect = config
                        .connection_policy()
                        .outbound_connect_timeout(outbound.policy(), outbound.connect_timeout_secs());
                    Some(connect.saturating_add(nowhere.handshake_timeout()))
                }
                _ => None,
            }))
            .max()
            .unwrap_or(Duration::ZERO);
        let establishment = Duration::from_secs(5).max(nowhere_budget);
        let handshake =
            SocksHandshakePolicy::new(Duration::from_secs(3), poll).map_err(|_| INTERNAL)?;
        let session =
            SocksSessionPolicy::new(handshake, establishment, poll).map_err(|_| INTERNAL)?;
        let max_active = Self::resolve_ffi_listener_active_capacity(config);
        let listener = SocksListenerPolicy::new(
            DEFAULT_FFI_MAX_PENDING_HANDSHAKES,
            max_active,
            poll,
            Duration::from_secs(2),
            session,
        )
        .map_err(|_| INTERNAL)?;
        let max_inbounds = config
            .inbounds()
            .len()
            .clamp(1, weneed_runtime::MAX_CORE_INBOUNDS);
        CoreHostPolicy::new(max_inbounds, listener, poll, poll, SHUTDOWN_BUDGET)
            .map_err(|_| INTERNAL)
    }

    fn prepare(
        generation: u64,
        policy: HostPolicy,
        preparation: Preparation,
        config: CoreConfigPlan,
    ) -> AbiResult<Self> {
        let policy = Arc::new(policy);
        let packets = matches!(&preparation, Preparation::Packets(_));
        let loopback = packets.then_some(PathId(1));
        let loopback_path = |path| {
            NetworkPath::new(path, Some(Ipv4Addr::LOCALHOST.into()))
                .with_additional_local_addresses(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)])
        };
        let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: SOURCE_EPOCH,
            accepted_sequence: 0,
            default_ipv4: loopback,
            paths: loopback.map(loopback_path).into_iter().collect(),
            resolver_view: 0,
        })
        .map_err(|_| INTERNAL)?;
        let coverage = Self::build_coverage(&config, packets);
        let platform = PlatformNetwork::new(Arc::clone(&policy), coverage)
            .with_network_authority(authority.clone());
        let core_policy = Self::build_core_policy(&config)?;
        let native_client = CoreVlessClientConfig::standard(None).map_err(|_| CORE_FAILED)?;
        let (plan, frontend, authority) = match preparation {
            Preparation::Packets(channel) => {
                let plan = PreparedTunCore::prepare(
                    &config,
                    LiteralOnly,
                    FirstAddress,
                    platform.clone(),
                    core_policy,
                    Some(&native_client),
                )
                .map_err(|_| CORE_FAILED)?;
                (
                    StartupPlan::Packets(Box::new(plan)),
                    Frontend::Packets { channel, platform },
                    authority,
                )
            }
            Preparation::Sockets { session_capacity } => {
                let core_policy = core_policy
                    .with_session_record_capacity(session_capacity as usize)
                    .map_err(|_| INVALID_ARGUMENT)?;
                let socks_tcp_index = Self::locate_socks_tcp_listener(&config);
                let expects_native_raw = Self::expects_native_raw_runtime(&config);
                let has_inbounds = !config.inbounds().is_empty();
                let plan = ConfiguredCoreInstanceBuilder::new(config, FirstAddress, platform, core_policy)
                    .with_vless_client(native_client)
                    .prepare()
                    .map_err(|_| CORE_FAILED)?;
                let control = plan.control();
                let authority = plan.network_authority();
                (
                    StartupPlan::Sockets {
                        plan: Box::new(plan),
                        socks_tcp_index,
                        expects_native_raw,
                    },
                    Frontend::Sockets {
                        control,
                        recording: has_inbounds && session_capacity != 0,
                    },
                    authority,
                )
            }
        };
        Ok(Self {
            generation,
            policy,
            frontend,
            authority,
            state: Mutex::new(State {
                plan: Some(plan),
                ..State::default()
            }),
            changed: Condvar::new(),
        })
    }

    pub(super) fn packet_channel(&self, generation: u64) -> AbiResult<&PacketChannel> {
        if generation != self.generation {
            return Err(STALE_GENERATION);
        }
        match &self.frontend {
            Frontend::Packets { channel, .. } => Ok(channel),
            Frontend::Sockets { .. } => Err(BAD_STATE),
        }
    }

    pub(super) fn start(self: &Arc<Self>) -> AbiResult<()> {
        let mut state = lock(&self.state);
        if state.phase() != PREPARED {
            return Err(BAD_STATE);
        }
        let instance = Arc::clone(self);
        state.worker = Some(
            thread::Builder::new()
                .name("weneed-ffi-control".into())
                .spawn(move || instance.run())
                .map_err(|_| INTERNAL)?,
        );
        Ok(())
    }

    pub(super) fn status(&self) -> Status {
        let (phase, socks_port) = {
            let state = lock(&self.state);
            (state.phase(), state.socks_port)
        };
        let network = self.authority.snapshot();
        Status {
            generation: self.generation,
            source_epoch: network.source_epoch,
            accepted_sequence: network.accepted_sequence,
            selected_path: network.selected_path.map_or(0, |path| path.id.0),
            selection_version: network.selection_version,
            path_version: network.path_version,
            resolver_version: network.resolver_version,
            active_leases: network.active_leases as u64,
            phase,
            socks_port,
            active_sessions: match &self.frontend {
                Frontend::Sockets { control, .. } => control
                    .native_raw_socks_snapshot()
                    .map_or(0, |s| saturating_u32(s.active)),
                Frontend::Packets { .. } => 0,
            },
            callbacks_in_flight: self.policy.in_flight(),
        }
    }

    pub(super) fn submit(&self, observation: Observation) -> AbiResult<()> {
        if observation.sequence == 0 || observation.path_id == 0 {
            return Err(INVALID_ARGUMENT);
        }
        if observation.generation != self.generation {
            return Err(STALE_GENERATION);
        }
        if observation.source_epoch != SOURCE_EPOCH {
            return Err(STALE_SOURCE);
        }
        let mut state = lock(&self.state);
        if state.phase() != RUNNING {
            return Err(BAD_STATE);
        }
        if !matches!(state.observation, ObservationSlot::Empty) {
            return Err(BUSY);
        }
        state.observation = ObservationSlot::Queued(observation);
        self.changed.notify_all();
        Ok(())
    }

    pub(super) fn take_observation(&self) -> AbiResult<ObservationReceipt> {
        let mut state = lock(&self.state);
        let ObservationSlot::Complete(receipt) = state.observation else {
            return Err(PENDING);
        };
        state.observation = ObservationSlot::Empty;
        Ok(receipt)
    }

    pub(super) fn request_stop(&self) -> AbiResult<()> {
        let mut state = lock(&self.state);
        if state.stopping || state.terminal.is_some() {
            return Err(ALREADY_STOPPING);
        }
        if state.worker.is_none() {
            return Err(BAD_STATE);
        }
        state.stopping = true;
        // Core's sticky request closes admission and wakes cancellation. This
        // path never waits for the worker, a callback, or Core's terminal report.
        match &self.frontend {
            Frontend::Sockets { control, .. } => {
                control.request_shutdown();
            }
            Frontend::Packets { channel, .. } => {
                state.packet_stop_requested_at = Some(Instant::now());
                channel.request_stop();
            }
        }
        self.changed.notify_all();
        Ok(())
    }

    pub(super) fn wait_stopped(&self, timeout: Duration) -> AbiResult<StopReceipt> {
        let deadline = Instant::now().checked_add(timeout);
        let mut state = lock(&self.state);
        loop {
            if let Some(receipt) = state.terminal
                && state.worker.as_ref().is_none_or(JoinHandle::is_finished)
            {
                if let Some(worker) = state.worker.take() {
                    // is_finished above excludes any wait on the coordinator.
                    worker.join().map_err(|_| INTERNAL)?;
                }
                return Ok(receipt);
            }
            if state.worker.is_none() {
                return Err(BAD_STATE);
            }
            let remaining =
                deadline.map_or(timeout, |dl| dl.saturating_duration_since(Instant::now()));
            if remaining.is_zero() {
                return Err(PENDING);
            }
            // Once the worker publishes the receipt it has no work left. It
            // cannot signal after exiting, so only its join needs polling.
            let delay = if state.terminal.is_some() {
                remaining.min(Duration::from_millis(1))
            } else {
                remaining
            };
            (state, _) = self
                .changed
                .wait_timeout(state, delay)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    pub(super) fn try_seal_for_release(&self) -> bool {
        let state = lock(&self.state);
        if state.worker.is_some() {
            return false;
        }
        self.policy.try_close()
    }

    pub(super) fn take_session(&self) -> AbiResult<Session> {
        let Frontend::Sockets { control, recording } = &self.frontend else {
            return Err(BAD_STATE);
        };
        if !recording {
            return Err(crate::SESSION_RECORDS_DISABLED);
        }
        let record = control.take_native_raw_socks_session().ok_or(PENDING)?;
        let report = record.report;
        Ok(Session {
            generation: self.generation,
            session_id: record.id as u64,
            uploaded: report.counters.uplink.committed_bytes,
            downloaded: report.counters.downlink.committed_bytes,
            client_port: u32::from(record.peer_addr.port()),
            socks_reply: report.connect_reply.map_or(-1, |code| code as i32),
            termination: match report.result {
                Ok(AsyncRawSocksSessionTermination::DirectionsClosed) => 1,
                Ok(AsyncRawSocksSessionTermination::Cancelled) => 2,
                Ok(AsyncRawSocksSessionTermination::Blocked) => 3,
                Ok(AsyncRawSocksSessionTermination::AddressRejected) => 4,
                Err(RawSessionFailure::Frontend(AsyncSocksSessionError::Session(
                    SocksSessionError::Dispatch(TcpDispatchError::Platform(
                        PlatformNetworkError::NetworkAdmission(error),
                    )),
                ))) => match error {
                    NetworkAdmissionError::StaleCandidate => 6,
                    NetworkAdmissionError::Stopped => 7,
                    _ => 5,
                },
                Err(_) => 5,
            },
            close_error: u32::from(report.close_error.is_some()),
        })
    }

    fn run(&self) {
        let result = catch_unwind(AssertUnwindSafe(|| self.run_core()));
        let mut receipt = match result {
            Ok(Ok(receipt)) => receipt,
            Ok(Err(code)) => StopReceipt {
                generation: self.generation,
                phase: FAILED,
                result: code,
                ..StopReceipt::default()
            },
            Err(_) => StopReceipt {
                generation: self.generation,
                phase: FAILED,
                result: INTERNAL,
                ..StopReceipt::default()
            },
        };
        // The Core normally stops its authority as part of cleanup. This also
        // closes it after an unexpected start/join failure.
        if receipt.result != OK {
            self.authority.stop();
            let network = self.authority.snapshot();
            receipt.authority_stopped = u32::from(network.stopped);
            receipt.active_leases = saturating_u32(network.active_leases);
            receipt.callbacks_in_flight = self.policy.in_flight();
        }
        if let Frontend::Packets { channel, .. } = &self.frontend {
            channel.close();
        }
        let mut state = lock(&self.state);
        if let Some(requested_at) = state.packet_stop_requested_at {
            // Core and the runtime have drained. Account for time spent waiting
            // for host callbacks before the packet owner could begin cleanup.
            let elapsed = requested_at.elapsed();
            receipt.shutdown_us = elapsed.as_micros().try_into().unwrap_or(u64::MAX);
            if elapsed > SHUTDOWN_BUDGET {
                receipt.phase = FAILED;
                receipt.result = CORE_FAILED;
                receipt.clean = 0;
                receipt.cleanup_failures = receipt.cleanup_failures.max(1);
            }
        }
        if let ObservationSlot::Queued(observation) | ObservationSlot::Applying(observation) =
            state.observation
        {
            state.observation = ObservationSlot::Complete(ObservationReceipt {
                observation,
                result: if receipt.result == OK {
                    BAD_STATE
                } else {
                    receipt.result
                },
                selection_changed: 0,
            });
        }
        state.terminal = Some(receipt);
        self.changed.notify_all();
    }

    fn run_core(&self) -> AbiResult<StopReceipt> {
        let plan = lock(&self.state).plan.take().ok_or(INTERNAL)?;
        match (plan, &self.frontend) {
            (
                StartupPlan::Sockets {
                    plan,
                    socks_tcp_index,
                    expects_native_raw,
                },
                Frontend::Sockets { control, .. },
            ) => self.run_sockets(*plan, control, socks_tcp_index, expects_native_raw),
            (StartupPlan::Packets(plan), Frontend::Packets { channel, platform }) => {
                self.run_packets(*plan, channel, platform)
            }
            _ => Err(INTERNAL),
        }
    }

    fn run_sockets(
        &self,
        plan: PreparedCorePlan,
        control: &CoreControl,
        socks_tcp_index: Option<usize>,
        expects_native_raw: bool,
    ) -> AbiResult<StopReceipt> {
        let core = match plan.start() {
            Ok(core) => core,
            // The existing start transaction returns only after rollback.
            Err(error) => return Ok(self.terminal_report(error.report(), expects_native_raw)),
        };
        {
            let mut state = lock(&self.state);
            if let Some(index) = socks_tcp_index {
                let listener = core.listener_addrs().get(index).ok_or(INTERNAL)?;
                state.socks_port = u32::from(listener.port());
            }
            state.ready = true;
        }
        self.apply_observations(|| control.status().state() == CoreLifecycleState::Running);
        let report = core.wait().map_err(|_| CORE_FAILED)?;
        Ok(self.terminal_report(&report, expects_native_raw))
    }

    fn run_packets(
        &self,
        plan: PreparedTunCore,
        channel: &Arc<PacketChannel>,
        platform: &PlatformNetwork,
    ) -> AbiResult<StopReceipt> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|_| CORE_FAILED)?;
        // Keep one retry slot in the existing stack so an occupied slot
        // propagates host egress pressure to the next ingress poll.
        let config = TunTcpConfig {
            packet_queue_capacity: 1,
            ..TunTcpConfig::default()
        };
        let core = runtime
            .block_on(plan.start(ChannelPacketIo(Arc::clone(channel)), config))
            .map_err(|_| CORE_FAILED)?;
        {
            let mut state = lock(&self.state);
            if !state.stopping {
                state.ready = channel.mark_ready();
            }
        }
        self.apply_observations(|| !core.is_finished());
        channel.request_stop();
        let report = runtime.block_on(core.stop()).map_err(|_| CORE_FAILED)?;
        drop(runtime);
        if let Some(stack) = &report.stack {
            channel.core_joined(saturating_i32(stack.snapshot.packets_discarded_on_stop));
        }
        Ok(self.packet_terminal_report(&report, platform.report()))
    }

    fn apply_observations(&self, running: impl Fn() -> bool) {
        while let Some(observation) = self.next_observation(&running) {
            let receipt = self.apply(observation);
            lock(&self.state).observation = ObservationSlot::Complete(receipt);
        }
    }

    fn next_observation(&self, running: &impl Fn() -> bool) -> Option<Observation> {
        let mut state = lock(&self.state);
        while !state.stopping && running() {
            if let ObservationSlot::Queued(observation) = state.observation {
                state.observation = ObservationSlot::Applying(observation);
                return Some(observation);
            }
            // Detect spontaneous Core exit while no C command wakes this thread.
            (state, _) = self
                .changed
                .wait_timeout(state, Duration::from_millis(50))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        state.stopping = true;
        None
    }

    fn apply(&self, observation: Observation) -> ObservationReceipt {
        let path = PathId(observation.path_id);
        let result = self.authority.apply_snapshot(NetworkSourceSnapshot {
            source_epoch: observation.source_epoch,
            accepted_sequence: observation.sequence,
            default_ipv4: Some(path),
            paths: vec![
                NetworkPath::new(path, Some(Ipv4Addr::LOCALHOST.into()))
                    .with_additional_local_addresses(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]),
            ],
            resolver_view: observation.resolver_view,
        });
        let (result, selection_changed) = match result {
            Ok(outcome) if outcome.accepted => (OK, u32::from(outcome.selection_changed)),
            Ok(_) => (STALE_SEQUENCE, 0),
            Err(NetworkAdmissionError::Stopped) => (BAD_STATE, 0),
            Err(_) => (CORE_FAILED, 0),
        };
        ObservationReceipt {
            observation,
            result,
            selection_changed,
        }
    }

    fn terminal_report(&self, report: &CoreRunReport, expects_native_raw: bool) -> StopReceipt {
        let native = report.native_raw_socks();
        let snapshot = native.map_or_default(|report| report.snapshot);
        let network = self.authority.snapshot();
        let callbacks_in_flight = self.policy.in_flight();
        let clean = report.terminal_state() == CoreLifecycleState::Stopped
            && report.is_clean()
            && native.map_or(!expects_native_raw, |report| report.resource_cleanup_clean)
            && callbacks_in_flight == 0
            && network.stopped
            && network.active_leases == 0;
        StopReceipt {
            generation: self.generation,
            shutdown_us: report
                .shutdown_duration()
                .as_micros()
                .try_into()
                .unwrap_or(u64::MAX),
            phase: if clean { STOPPED } else { FAILED },
            result: if clean { OK } else { CORE_FAILED },
            clean: u32::from(clean),
            cleanup_failures: saturating_u32(report.cleanup_failures().len()),
            authority_stopped: u32::from(network.stopped),
            active_leases: saturating_u32(network.active_leases),
            active_sessions: saturating_u32(snapshot.active),
            sockets: saturating_u32(snapshot.sockets),
            callbacks_in_flight,
            listener_alive: u32::from(snapshot.listener_alive),
            owner_alive: u32::from(snapshot.owner_alive),
            worker_threads: saturating_u32(snapshot.worker_threads),
            tasks_started: snapshot.tasks_started as u64,
            tasks_finished: snapshot.tasks_finished as u64,
            tasks_joined: snapshot.tasks_joined as u64,
            records_dropped: snapshot.records_dropped as u64,
            policy_calls: report.platform().policy_calls() as u64,
            connects_started: report.platform().connects_started() as u64,
            direct_established: report.dispatcher().established() as u64,
        }
    }

    fn packet_terminal_report(
        &self,
        report: &TunCoreReport,
        platform: PlatformNetworkReport,
    ) -> StopReceipt {
        let network = self.authority.snapshot();
        let callbacks_in_flight = self.policy.in_flight();
        let (tcp, udp) = (report.snapshot, report.udp.snapshot);
        let clean = report.cleanup_clean && network.stopped && callbacks_in_flight == 0;
        StopReceipt {
            generation: self.generation,
            shutdown_us: report
                .shutdown_duration
                .as_micros()
                .try_into()
                .unwrap_or(u64::MAX),
            phase: if clean { STOPPED } else { FAILED },
            result: if clean { OK } else { CORE_FAILED },
            clean: u32::from(clean),
            cleanup_failures: u32::from(!report.cleanup_clean),
            authority_stopped: u32::from(network.stopped),
            active_leases: saturating_u32(network.active_leases),
            active_sessions: saturating_u32(tcp.active.saturating_add(udp.active_sessions)),
            sockets: saturating_u32(udp.active_sockets),
            callbacks_in_flight,
            tasks_started: tcp.tasks_started.saturating_add(udp.tasks_started) as u64,
            tasks_finished: tcp.tasks_finished.saturating_add(udp.tasks_finished) as u64,
            tasks_joined: tcp.tasks_joined.saturating_add(udp.tasks_joined) as u64,
            records_dropped: tcp.records_dropped.saturating_add(udp.records_dropped) as u64,
            policy_calls: platform.policy_calls() as u64,
            connects_started: platform.connects_started() as u64,
            direct_established: report.dispatcher.established() as u64,
            ..StopReceipt::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_packets_populates_dual_stack_loopback_network_authority() {
        unsafe extern "C" fn allow_all_policy(
            _ctx: *mut c_void,
            _gen: u64,
            _attempt: u64,
            _sock: usize,
        ) -> i32 {
            0
        }

        let json = r#"{
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                    "mtu": 1500,
                    "stack": "weneed",
                    "route": { "autoRoute": false },
                    "dns": { "mode": "hijackOnly", "addresses": ["172.19.0.2", "fdfe:dcba:9876::2"] }
                }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        }"#;
        let plan =
            weneed_config_adapter::parse_native_config_json(json).expect("dual-stack native JSON");
        plan.tun()
            .expect("tun plan present")
            .validate_embedded_packet_channel()
            .expect("valid dual-stack packet channel");
        let prepared = Instance::prepare_native_packets(
            1,
            plan,
            HostPolicy::new(1, allow_all_policy, std::ptr::null_mut()),
            4,
            8,
        )
        .expect("Instance::prepare_native_packets");
        let candidate = prepared
            .authority
            .begin_candidate()
            .expect("loopback candidate");
        assert_eq!(
            candidate.path().local_address,
            Some(Ipv4Addr::LOCALHOST.into())
        );
        assert!(
            candidate
                .path()
                .additional_local_addresses()
                .contains(&IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
    }

    #[test]
    fn socket_frontend_starts_and_cleanly_stops_wireguard_endpoint() {
        unsafe extern "C" fn allow_all_policy(
            _ctx: *mut c_void,
            _gen: u64,
            _attempt: u64,
            _sock: usize,
        ) -> i32 {
            0
        }

        let free_socks_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("bind temp socks port")
            .local_addr()
            .expect("socks local_addr")
            .port();
        let json = format!(
            r#"{{
            "general": {{ "schema": {{ "major": 1, "minor": 0 }} }},
            "inbound": [{{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {{ "address": "127.0.0.1", "port": {free_socks_port} }},
                "settings": {{ "versions": ["5"], "udpRelay": false }}
            }}],
            "outbound": [{{ "tag": "direct", "protocol": "direct" }}],
            "endpoints": [{{
                "tag": "wg-ffi",
                "type": "wireguard",
                "settings": {{
                    "privateKey": "yMnJycnJycnJycnJycnJycnJycnJycnJycnJycnJyUk=",
                    "address": ["10.95.0.1/24"],
                    "peers": [{{
                        "publicKey": "/PxJ/H8KpPtdzqDifVgUyYnHMlZEPGDl3uZ24+lThQw=",
                        "endpoint": {{ "address": "127.0.0.1", "port": 51899 }},
                        "allowedIps": ["0.0.0.0/0"]
                    }}]
                }}
            }}],
            "route": {{ "final": "direct" }}
        }}"#
        );
        let mut handle = 0u64;
        // SAFETY: `json` is valid UTF-8 bytes and `&raw mut handle` is aligned, exclusively writable storage.
        let rc_create = unsafe {
            crate::weneed_core_create_json(
                json.as_ptr(),
                json.len(),
                Some(allow_all_policy),
                std::ptr::null_mut(),
                &raw mut handle,
            )
        };
        assert_eq!(rc_create, OK);
        assert_ne!(handle, 0);
        assert_eq!(crate::weneed_core_start(handle), OK);

        let mut st = Status {
            generation: 0,
            source_epoch: 0,
            accepted_sequence: 0,
            selected_path: 0,
            selection_version: 0,
            path_version: 0,
            resolver_version: 0,
            active_leases: 0,
            phase: 0,
            socks_port: 0,
            active_sessions: 0,
            callbacks_in_flight: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert_eq!(
                // SAFETY: `&raw mut st` is aligned, exclusively writable storage for one `Status`.
                unsafe { crate::weneed_core_get_status(handle, &raw mut st) },
                OK
            );
            if matches!(st.phase, RUNNING | STOPPED | FAILED) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "FFI timed out in phase {}",
                st.phase
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(st.phase, RUNNING, "unexpected FFI phase={}", st.phase);
        assert_ne!(st.socks_port, 0);

        assert_eq!(crate::weneed_core_request_stop(handle), OK);
        let mut receipt = StopReceipt::default();
        assert_eq!(
            // SAFETY: `&raw mut receipt` is aligned, exclusively writable storage for one `StopReceipt`.
            unsafe { crate::weneed_core_wait_stopped(handle, 10_000, &raw mut receipt) },
            OK
        );
        assert_eq!(receipt.phase, STOPPED);
        assert_eq!(receipt.clean, 1);
        assert_eq!(receipt.cleanup_failures, 0);
        assert_eq!(crate::weneed_core_release(handle), OK);
    }

    #[test]
    fn sealed_host_policy_refuses_callbacks_and_blocks_close_while_in_flight() {
        use std::sync::atomic::AtomicUsize;

        unsafe extern "C" fn counting_policy(
            ctx: *mut c_void,
            _gen: u64,
            _attempt: u64,
            _sock: usize,
        ) -> i32 {
            // SAFETY: test passes a valid pointer to a live `AtomicUsize`.
            let counter = unsafe { &*ctx.cast::<AtomicUsize>() };
            counter.fetch_add(1, Ordering::AcqRel);
            0
        }

        let calls = AtomicUsize::new(0);
        let policy = HostPolicy::new(1, counting_policy, (&raw const calls).cast_mut().cast());
        // Simulate an active in-flight callback: try_close must fail without sealing.
        policy.callback_state.fetch_add(1, Ordering::AcqRel);
        assert!(!policy.try_close());
        assert_eq!(policy.in_flight(), 1);
        policy.callback_state.fetch_sub(1, Ordering::AcqRel);
        // Once drained, try_close seals permanently and prevents any further callback execution.
        assert!(policy.try_close());
        assert!(policy.try_close());
        assert_eq!(policy.in_flight(), 0);
        assert_eq!(
            policy.invoke_callback(1, 0),
            Err(PlatformPolicyError::Denied)
        );
        assert_eq!(calls.load(Ordering::Acquire), 0);
    }

    #[test]
    fn compatibility_plans_compile_as_native_for_socks_and_packet_frontends() {
        let socks = compatibility_plan(Some(1080)).expect("socks compatibility plan");
        assert!(
            socks
                .dns()
                .and_then(weneed_config_adapter::DnsPlan::native)
                .is_some()
        );
        assert_eq!(socks.inbounds().len(), 1);
        assert!(socks.inbounds()[0].socks().is_some());
        assert!(socks.tun().is_none());

        let packets = compatibility_plan(None).expect("packet compatibility plan");
        assert!(
            packets
                .dns()
                .and_then(weneed_config_adapter::DnsPlan::native)
                .is_some()
        );
        assert!(packets.inbounds().is_empty());
        assert_eq!(packets.tuns().len(), 1);
        let tun = packets.tun().expect("native tun present");
        assert_eq!(usize::from(tun.mtu()), crate::packet::MTU);
        tun.validate_embedded_packet_channel()
            .expect("embedded packet channel valid");
    }

    fn wait_running_and_publish_observation(
        handle: u64,
        path_id: u64,
        resolver_view: u64,
    ) -> Status {
        let mut st = Status {
            generation: 0,
            source_epoch: 0,
            accepted_sequence: 0,
            selected_path: 0,
            selection_version: 0,
            path_version: 0,
            resolver_version: 0,
            active_leases: 0,
            phase: 0,
            socks_port: 0,
            active_sessions: 0,
            callbacks_in_flight: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            // SAFETY: `&raw mut st` is aligned, exclusively writable storage for one `Status`.
            let rc = unsafe { crate::weneed_core_get_status(handle, &raw mut st) };
            assert_eq!(rc, OK);
            if matches!(st.phase, RUNNING | STOPPED | FAILED) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "FFI timed out in phase {}",
                st.phase
            );
            thread::sleep(Duration::from_millis(10));
        }
        if st.phase != RUNNING {
            let mut receipt = StopReceipt::default();
            // SAFETY: `&raw mut receipt` is aligned, exclusively writable storage for one `StopReceipt`.
            let wait_rc =
                unsafe { crate::weneed_core_wait_stopped(handle, 5_000, &raw mut receipt) };
            panic!(
                "expected FFI phase RUNNING ({RUNNING}), got {} (generation={}, socks_port={}, wait_rc={wait_rc}, stop_phase={}, stop_result={}, clean={}, cleanup_failures={}, authority_stopped={}, sockets={})",
                st.phase,
                st.generation,
                st.socks_port,
                receipt.phase,
                receipt.result,
                receipt.clean,
                receipt.cleanup_failures,
                receipt.authority_stopped,
                receipt.sockets
            );
        }

        let obs = Observation {
            generation: st.generation,
            source_epoch: SOURCE_EPOCH,
            sequence: 1,
            path_id,
            resolver_view,
        };
        // SAFETY: `&raw const obs` points to one initialized `Observation`.
        let submit_rc = unsafe { crate::weneed_core_submit_observation(handle, &raw const obs) };
        assert_eq!(submit_rc, OK);

        let mut obs_receipt = ObservationReceipt {
            observation: obs,
            result: 0,
            selection_changed: 0,
        };
        let obs_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // SAFETY: `&raw mut obs_receipt` is aligned, exclusively writable storage.
            let take_rc =
                unsafe { crate::weneed_core_take_observation(handle, &raw mut obs_receipt) };
            if take_rc != PENDING {
                assert_eq!(take_rc, OK);
                break;
            }
            assert!(Instant::now() < obs_deadline, "observation timed out");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(obs_receipt.result, OK);
        assert_eq!(obs_receipt.selection_changed, 1);
        st
    }

    #[test]
    fn compatibility_socks_frontend_echoes_loopback_blocks_other_ips_and_stops_cleanly() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        unsafe extern "C" fn allow_all_policy(
            _ctx: *mut c_void,
            _gen: u64,
            _attempt: u64,
            _sock: usize,
        ) -> i32 {
            0
        }

        let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo");
        let echo_port = echo_listener.local_addr().expect("echo addr").port();
        let echo_server = thread::spawn(move || {
            let (mut stream, _) = echo_listener.accept().expect("accept echo");
            let mut buf = [0u8; 32];
            let n = stream.read(&mut buf).expect("read echo");
            stream.write_all(&buf[..n]).expect("write echo");
        });

        let free_socks_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("bind temp socks port")
            .local_addr()
            .expect("socks local_addr")
            .port();
        let mut handle = 0u64;
        // SAFETY: `&raw mut handle` is aligned, exclusively writable storage for one `u64`.
        let rc = unsafe {
            crate::weneed_core_create(
                free_socks_port,
                Some(allow_all_policy),
                std::ptr::null_mut(),
                &raw mut handle,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(crate::weneed_core_start(handle), OK);

        let st = wait_running_and_publish_observation(handle, 1, 0);
        assert_eq!(st.socks_port, u32::from(free_socks_port));

        // 1. Direct route: 127.0.0.1:<echo_port> succeeds through SOCKS5.
        {
            let mut client =
                TcpStream::connect((Ipv4Addr::LOCALHOST, free_socks_port)).expect("connect socks");
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set timeout");
            client.write_all(&[5, 1, 0]).expect("write greeting");
            let mut method = [0u8; 2];
            client.read_exact(&mut method).expect("read method");
            assert_eq!(method, [5, 0]);
            let [p_hi, p_lo] = echo_port.to_be_bytes();
            client
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p_hi, p_lo])
                .expect("write connect");
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).expect("read reply");
            assert_eq!(reply[1], 0, "loopback must route direct");
            client.write_all(b"ffi-native-ok").expect("write payload");
            let mut echoed = [0u8; 13];
            client.read_exact(&mut echoed).expect("read echoed");
            assert_eq!(&echoed, b"ffi-native-ok");
        }
        echo_server.join().expect("join echo server");

        // 2. Final route: non-loopback IPv4 is rejected by the block outbound.
        {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, free_socks_port))
                .expect("connect socks blocked");
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set timeout");
            client.write_all(&[5, 1, 0]).expect("write greeting");
            let mut method = [0u8; 2];
            client.read_exact(&mut method).expect("read method");
            assert_eq!(method, [5, 0]);
            client
                .write_all(&[5, 1, 0, 1, 198, 51, 100, 1, 0, 80])
                .expect("write blocked connect");
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).expect("read blocked reply");
            assert_ne!(reply[1], 0, "non-loopback destination must be blocked");
        }

        assert_eq!(crate::weneed_core_request_stop(handle), OK);
        let mut receipt = StopReceipt::default();
        // SAFETY: `&raw mut receipt` is aligned, exclusively writable storage for one `StopReceipt`.
        let wait_rc = unsafe { crate::weneed_core_wait_stopped(handle, 10_000, &raw mut receipt) };
        assert_eq!(wait_rc, OK);
        assert_eq!(receipt.phase, STOPPED);
        assert_eq!(receipt.clean, 1);
        assert_eq!(receipt.cleanup_failures, 0);
        assert!(receipt.direct_established >= 1);
        assert!(receipt.policy_calls >= 1);
        assert_eq!(crate::weneed_core_release(handle), OK);
    }

    #[test]
    fn dns_only_json_answers_hosts_without_publishing_a_socks_port() {
        use std::net::UdpSocket;

        unsafe extern "C" fn deny_dial(_: *mut c_void, _: u64, _: u64, _: usize) -> i32 {
            1
        }

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let address = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let json = format!(
            r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"protocol":"dns","tag":"local-dns",
                "listen":{{"address":"127.0.0.1","port":{},"networks":["udp"]}}}}],
            "dns":{{"resolvers":[{{"type":"hosts","tag":"hosts",
                "settings":{{"entries":{{"local.test":"192.0.2.42"}}}}}}],"final":"hosts"}},
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#,
            address.port()
        );
        let mut handle = 0;
        // SAFETY: The JSON remains live during the call and handle is exclusive, aligned output.
        let rc = unsafe {
            crate::weneed_core_create_json(
                json.as_ptr(),
                json.len(),
                Some(deny_dial),
                std::ptr::null_mut(),
                &raw mut handle,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(crate::weneed_core_start(handle), OK);
        let status = wait_running_and_publish_observation(handle, 1, 0);
        assert_eq!(status.socks_port, 0);
        client.connect(address).unwrap();
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05local\x04test\x00\x00\x01\x00\x01";
        client.send(query).unwrap();
        let mut response = [0; 512];
        let size = client.recv(&mut response).unwrap();
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(&response[6..8], &[0, 1]);
        assert!(
            response[..size]
                .windows(4)
                .any(|bytes| bytes == [192, 0, 2, 42])
        );
        assert_eq!(crate::weneed_core_request_stop(handle), OK);
        let mut receipt = StopReceipt::default();
        // SAFETY: Receipt is exclusive, aligned output for the duration of the call.
        let code = unsafe { crate::weneed_core_wait_stopped(handle, 10_000, &raw mut receipt) };
        assert_eq!(code, OK);
        assert_eq!(receipt.clean, 1);
        assert_eq!((receipt.tasks_started, receipt.tasks_joined), (0, 0));
        assert_eq!(
            (
                receipt.active_sessions,
                receipt.active_leases,
                receipt.worker_threads
            ),
            (0, 0, 0)
        );
        assert_eq!(receipt.policy_calls, 0);
        assert_eq!(crate::weneed_core_release(handle), OK);
        drop(UdpSocket::bind(address).unwrap());
    }

    #[test]
    fn compatibility_packet_frontend_starts_accepts_observation_and_stops_cleanly() {
        unsafe extern "C" fn allow_all_policy(
            _ctx: *mut c_void,
            _gen: u64,
            _attempt: u64,
            _sock: usize,
        ) -> i32 {
            0
        }

        let mut handle = 0u64;
        // SAFETY: `&raw mut handle` is aligned, exclusively writable storage for one `u64`.
        let rc = unsafe {
            crate::weneed_core_create_packet(
                8,
                16,
                Some(allow_all_policy),
                std::ptr::null_mut(),
                &raw mut handle,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(crate::weneed_core_start(handle), OK);

        let st = wait_running_and_publish_observation(handle, 2, 1);
        assert_eq!(st.socks_port, 0);

        assert_eq!(crate::weneed_core_request_stop(handle), OK);
        let mut receipt = StopReceipt::default();
        // SAFETY: `&raw mut receipt` is aligned, exclusively writable storage for one `StopReceipt`.
        let wait_rc = unsafe { crate::weneed_core_wait_stopped(handle, 10_000, &raw mut receipt) };
        assert_eq!(wait_rc, OK);
        assert_eq!(receipt.phase, STOPPED);
        assert_eq!(receipt.clean, 1);
        assert_eq!(receipt.cleanup_failures, 0);
        assert_eq!(crate::weneed_core_release(handle), OK);
    }

    const NOWHERE_FFI_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBTDCB86ADAgECAgg/5ADUkWVafzAKBggqhkjOPQQDAjAbMRkwFwYDVQQDExBu\n\
b3doZXJlLWZmaS50ZXN0MCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAwMDAw\n\
WjAbMRkwFwYDVQQDExBub3doZXJlLWZmaS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZI\n\
zj0DAQcDQgAEk9J2DHl3GDe0+AkznwKZvV/BDmxEGR+V5mWc/aIvnSt7ioCTOh7v\n\
i+Nd03BiuGfQD1QGuD8qKmM6d8tQ5roG16MfMB0wGwYDVR0RBBQwEoIQbm93aGVy\n\
ZS1mZmkudGVzdDAKBggqhkjOPQQDAgNIADBFAiBjHl18/YV2qtERotlpxGW12zqt\n\
EFGPsyzV3dB4dppUFwIhAMkcguX3rH9FG7rxB01Z3RJbd6aAbJjYc6l+djPHg3V+\n\
-----END CERTIFICATE-----";

    const NOWHERE_FFI_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgjYdT9w2zklx7lcO6\n\
kQxtA8RkykWCw3Fzw7k5v398G3GhRANCAAST0nYMeXcYN7T4CTOfApm9X8EObEQZ\n\
H5XmZZz9oi+dK3uKgJM6Hu+L413TcGK4Z9APVAa4PyoqYzp3y1DmugbX\n\
-----END PRIVATE KEY-----";

    const NOWHERE_FFI_CERT_PIN: &str =
        "4a27563447d1a485b7058034b7433a0513517bc5bf1ea3d4eda0b575173878a7";
    const NOWHERE_FFI_SHARED_KEY: &str = "0123456789abcdef0123456789abcdef";

    fn next_non_ephemeral_candidate() -> u16 {
        use std::sync::LazyLock;
        use std::sync::atomic::{AtomicU16, Ordering};
        const BASE: u16 = 22_000;
        const SPAN: u16 = 20_000;
        static NEXT_OFFSET: LazyLock<AtomicU16> = LazyLock::new(|| {
            let pid_seed = u16::try_from(std::process::id() % u32::from(SPAN / 2)).unwrap_or(0);
            AtomicU16::new(pid_seed)
        });
        let offset = NEXT_OFFSET.fetch_add(1, Ordering::AcqRel) % SPAN;
        BASE + offset
    }

    fn reserve_non_ephemeral_tcp_port() -> u16 {
        for _ in 0..2_048 {
            let port = next_non_ephemeral_candidate();
            if let Ok(listener) = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
                let bound = listener
                    .local_addr()
                    .expect("reserved non-ephemeral TCP port local_addr")
                    .port();
                drop(listener);
                return bound;
            }
        }
        panic!("exhausted non-ephemeral TCP test port probes");
    }

    fn reserve_non_ephemeral_udp_port() -> u16 {
        for _ in 0..2_048 {
            let port = next_non_ephemeral_candidate();
            if let Ok(socket) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
                let bound = socket
                    .local_addr()
                    .expect("reserved non-ephemeral UDP port local_addr")
                    .port();
                drop(socket);
                return bound;
            }
        }
        panic!("exhausted non-ephemeral UDP test port probes");
    }

    fn json_escape_pem(pem: &str) -> String {
        pem.replace('\n', "\\n")
    }

    #[test]
    fn ffi_native_sockets_rejects_disallowed_inbounds_and_duplicate_socks() {
        unsafe extern "C" fn allow_all_policy(
            _ctx: *mut c_void,
            _gen: u64,
            _attempt: u64,
            _sock: usize,
        ) -> i32 {
            0
        }

        let two_socks = r#"{
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                { "tag": "s1", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 19801 } },
                { "tag": "s2", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 19802 } }
            ],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        }"#;
        let http_inbound = r#"{
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                { "tag": "h1", "protocol": "http", "listen": { "address": "127.0.0.1", "port": 19803 } }
            ],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        }"#;

        for doc in [two_socks, http_inbound] {
            let mut handle = 0_u64;
            // SAFETY: `doc` is valid UTF-8 and `&raw mut handle` is aligned, exclusively writable storage.
            let rc = unsafe {
                crate::weneed_core_create_json(
                    doc.as_ptr(),
                    doc.len(),
                    Some(allow_all_policy),
                    std::ptr::null_mut(),
                    &raw mut handle,
                )
            };
            assert_eq!(rc, INVALID_ARGUMENT);
            assert_eq!(handle, 0);
        }
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end Windows C FFI smoke test exercising Nowhere Portal + Vector over both TLS and QUIC carriers with TCP and UDP relay"
    )]
    fn ffi_nowhere_tls_and_quic_portal_and_vector_relay_tcp_and_udp_and_stop_cleanly() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream, UdpSocket};

        unsafe extern "C" fn allow_all_policy(
            _ctx: *mut c_void,
            _gen: u64,
            _attempt: u64,
            _sock: usize,
        ) -> i32 {
            0
        }

        let tcp_echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind FFI TCP echo");
        let tcp_echo_port = tcp_echo.local_addr().expect("TCP echo addr").port();
        let tcp_echo_worker = thread::spawn(move || {
            let (mut stream, _) = tcp_echo.accept().expect("accept FFI TCP echo");
            let mut buf = [0_u8; 64];
            let n = stream.read(&mut buf).expect("read FFI TCP echo");
            stream.write_all(&buf[..n]).expect("write FFI TCP echo");
        });

        let udp_echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind FFI UDP echo");
        udp_echo
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set FFI UDP echo timeout");
        let udp_echo_port = udp_echo.local_addr().expect("UDP echo addr").port();
        let udp_echo_worker = thread::spawn(move || {
            let mut buf = [0_u8; 256];
            let (n, peer) = udp_echo.recv_from(&mut buf).expect("recv FFI UDP echo");
            udp_echo
                .send_to(&buf[..n], peer)
                .expect("send FFI UDP echo");
        });

        let portal_tls_port = reserve_non_ephemeral_tcp_port();
        let portal_quic_port = reserve_non_ephemeral_udp_port();
        let client_socks_port = reserve_non_ephemeral_tcp_port();

        let cert_json = json_escape_pem(NOWHERE_FFI_CERT_PEM);
        let key_json = json_escape_pem(NOWHERE_FFI_KEY_PEM);
        let server_json = format!(
            r#"{{
                "general": {{
                    "schema": {{ "major": 1, "minor": 0 }},
                    "lifecycle": {{ "shutdownDrainSecs": 0 }}
                }},
                "inbound": [{{
                    "tag": "ffi-portal",
                    "protocol": "nowhere",
                    "listen": [
                        {{ "address": "127.0.0.1", "port": {portal_tls_port}, "networks": ["tcp"] }},
                        {{ "address": "127.0.0.1", "port": {portal_quic_port}, "networks": ["udp"] }}
                    ],
                    "settings": {{
                        "key": "{NOWHERE_FFI_SHARED_KEY}",
                        "udpRelay": true,
                        "morph": {{ "enabled": true, "grade": "core", "cipher": "aes-128-ctr" }}
                    }},
                    "security": {{
                        "type": "tls",
                        "settings": {{
                            "certificates": [{{ "cert": "{cert_json}", "key": "{key_json}" }}]
                        }}
                    }}
                }}],
                "outbound": [{{ "tag": "direct", "protocol": "direct" }}],
                "route": {{ "final": "direct" }}
            }}"#
        );

        let client_json = format!(
            r#"{{
                "general": {{
                    "schema": {{ "major": 1, "minor": 0 }},
                    "lifecycle": {{ "shutdownDrainSecs": 0 }}
                }},
                "inbound": [{{
                    "tag": "ffi-socks",
                    "protocol": "socks",
                    "listen": {{ "address": "127.0.0.1", "port": {client_socks_port} }},
                    "settings": {{ "versions": ["5"], "udpRelay": true }}
                }}],
                "outbound": [
                    {{
                        "tag": "ffi-nw-tls",
                        "protocol": "nowhere",
                        "server": {{ "address": "127.0.0.1", "port": {portal_tls_port} }},
                        "settings": {{
                            "carrier": "tls",
                            "key": "{NOWHERE_FFI_SHARED_KEY}",
                            "udpRelay": false,
                            "morph": {{ "enabled": true, "grade": "core", "cipher": "aes-128-ctr", "prelude": "fade" }}
                        }},
                        "security": {{
                            "type": "tls",
                            "settings": {{ "trust": {{ "pinnedCertSha256Only": ["{NOWHERE_FFI_CERT_PIN}"] }} }}
                        }}
                    }},
                    {{
                        "tag": "ffi-nw-quic",
                        "protocol": "nowhere",
                        "server": {{ "address": "127.0.0.1", "port": {portal_quic_port} }},
                        "settings": {{
                            "carrier": "quic",
                            "key": "{NOWHERE_FFI_SHARED_KEY}",
                            "udpRelay": true,
                            "morph": {{ "enabled": true, "grade": "core", "cipher": "aes-128-ctr", "prelude": "fade" }}
                        }},
                        "security": {{
                            "type": "tls",
                            "settings": {{ "trust": {{ "pinnedCertSha256Only": ["{NOWHERE_FFI_CERT_PIN}"] }} }}
                        }}
                    }}
                ],
                "route": {{
                    "rules": [
                        {{ "when": {{ "network": ["tcp"] }}, "action": {{ "type": "route", "outbound": "ffi-nw-tls" }} }},
                        {{ "when": {{ "network": ["udp"] }}, "action": {{ "type": "route", "outbound": "ffi-nw-quic" }} }}
                    ],
                    "final": "ffi-nw-quic"
                }}
            }}"#
        );

        let mut server_handle = 0_u64;
        // SAFETY: `server_json` is valid UTF-8 and `&raw mut server_handle` is aligned, exclusively writable storage.
        let rc_srv = unsafe {
            crate::weneed_core_create_json(
                server_json.as_ptr(),
                server_json.len(),
                Some(allow_all_policy),
                std::ptr::null_mut(),
                &raw mut server_handle,
            )
        };
        assert_eq!(rc_srv, OK);
        assert_eq!(crate::weneed_core_start(server_handle), OK);
        let srv_status = wait_running_and_publish_observation(server_handle, 1, 0);
        assert_eq!(srv_status.socks_port, 0);

        let mut client_handle = 0_u64;
        // SAFETY: `client_json` is valid UTF-8 and `&raw mut client_handle` is aligned, exclusively writable storage.
        let rc_cli = unsafe {
            crate::weneed_core_create_json(
                client_json.as_ptr(),
                client_json.len(),
                Some(allow_all_policy),
                std::ptr::null_mut(),
                &raw mut client_handle,
            )
        };
        assert_eq!(rc_cli, OK);
        assert_eq!(crate::weneed_core_start(client_handle), OK);
        let cli_status = wait_running_and_publish_observation(client_handle, 1, 0);
        assert_eq!(cli_status.socks_port, u32::from(client_socks_port));

        // 1. TCP relay routed over Nowhere TLS carrier.
        {
            let mut client =
                TcpStream::connect((Ipv4Addr::LOCALHOST, client_socks_port)).expect("connect SOCKS");
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("set TCP read timeout");
            client.write_all(&[5, 1, 0]).expect("write SOCKS greeting");
            let mut method = [0_u8; 2];
            client.read_exact(&mut method).expect("read SOCKS method");
            assert_eq!(method, [5, 0]);
            let [p_hi, p_lo] = tcp_echo_port.to_be_bytes();
            client
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p_hi, p_lo])
                .expect("write SOCKS CONNECT");
            let mut reply = [0_u8; 10];
            client.read_exact(&mut reply).expect("read SOCKS CONNECT reply");
            assert_eq!(reply[1], 0);
            client.write_all(b"ffi-nowhere-tcp-ok").expect("write TCP payload");
            let mut echoed = [0_u8; 18];
            client.read_exact(&mut echoed).expect("read echoed TCP payload");
            assert_eq!(&echoed, b"ffi-nowhere-tcp-ok");
        }
        tcp_echo_worker.join().expect("join FFI TCP echo worker");

        // 2. UDP relay routed over Nowhere QUIC carrier.
        {
            let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, client_socks_port))
                .expect("connect SOCKS UDP control");
            control
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("set UDP control timeout");
            control.write_all(&[5, 1, 0]).expect("write UDP control greeting");
            let mut method = [0_u8; 2];
            control.read_exact(&mut method).expect("read UDP control method");
            assert_eq!(method, [5, 0]);
            control
                .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .expect("write SOCKS UDP ASSOCIATE");
            let mut reply = [0_u8; 10];
            control.read_exact(&mut reply).expect("read UDP ASSOCIATE reply");
            assert_eq!(reply[1], 0);
            let relay_port = u16::from_be_bytes([reply[8], reply[9]]);

            let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP client");
            udp_client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("set UDP client timeout");
            let [u_hi, u_lo] = udp_echo_port.to_be_bytes();
            let mut pkt = vec![0, 0, 0, 1, 127, 0, 0, 1, u_hi, u_lo];
            pkt.extend_from_slice(b"ffi-nowhere-udp-ok");
            udp_client
                .send_to(&pkt, (Ipv4Addr::LOCALHOST, relay_port))
                .expect("send SOCKS UDP datagram");
            let mut resp = [0_u8; 64];
            let (n, _) = udp_client.recv_from(&mut resp).expect("recv SOCKS UDP reply");
            assert_eq!(&resp[10..n], b"ffi-nowhere-udp-ok");
        }
        udp_echo_worker.join().expect("join FFI UDP echo worker");

        for handle in [client_handle, server_handle] {
            assert_eq!(crate::weneed_core_request_stop(handle), OK);
            let mut receipt = StopReceipt::default();
            // SAFETY: `&raw mut receipt` is aligned, exclusively writable storage for one `StopReceipt`.
            let wait_rc =
                unsafe { crate::weneed_core_wait_stopped(handle, 15_000, &raw mut receipt) };
            assert_eq!(wait_rc, OK);
            assert_eq!(receipt.phase, STOPPED);
            assert_eq!(receipt.clean, 1);
            assert_eq!(receipt.cleanup_failures, 0);
            assert_eq!(receipt.active_leases, 0);
            assert_eq!(receipt.callbacks_in_flight, 0);
            assert_eq!(crate::weneed_core_release(handle), OK);
        }
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end Windows C FFI smoke test exercising nowhereEgress Portal + Responder over QUIC with TCP and UDP relay"
    )]
    fn ffi_nowhere_egress_portal_and_responder_relay_tcp_and_udp_and_stop_cleanly() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream, UdpSocket};

        unsafe extern "C" fn allow_all_policy(
            _ctx: *mut c_void,
            _gen: u64,
            _attempt: u64,
            _sock: usize,
        ) -> i32 {
            0
        }

        let tcp_echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind FFI TCP echo");
        let tcp_echo_port = tcp_echo.local_addr().expect("TCP echo addr").port();
        let tcp_echo_worker = thread::spawn(move || {
            let (mut stream, _) = tcp_echo.accept().expect("accept FFI TCP echo");
            let mut buf = [0_u8; 64];
            let n = stream.read(&mut buf).expect("read FFI TCP echo");
            stream.write_all(&buf[..n]).expect("write FFI TCP echo");
        });

        let udp_echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind FFI UDP echo");
        udp_echo
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set FFI UDP echo timeout");
        let udp_echo_port = udp_echo.local_addr().expect("UDP echo addr").port();
        let udp_echo_worker = thread::spawn(move || {
            let mut buf = [0_u8; 256];
            let (n, peer) = udp_echo.recv_from(&mut buf).expect("recv FFI UDP echo");
            udp_echo
                .send_to(&buf[..n], peer)
                .expect("send FFI UDP echo");
        });

        let portal_quic_port = reserve_non_ephemeral_udp_port();
        let portal_socks_port = reserve_non_ephemeral_tcp_port();

        let cert_json = json_escape_pem(NOWHERE_FFI_CERT_PEM);
        let key_json = json_escape_pem(NOWHERE_FFI_KEY_PEM);
        let portal_json = format!(
            r#"{{
                "general": {{
                    "schema": {{ "major": 1, "minor": 0 }},
                    "lifecycle": {{ "shutdownDrainSecs": 0 }}
                }},
                "inbound": [
                    {{
                        "tag": "ffi-portal",
                        "protocol": "nowhere",
                        "listen": [
                            {{ "address": "127.0.0.1", "port": {portal_quic_port}, "networks": ["udp"] }}
                        ],
                        "settings": {{
                            "carriers": ["quic"],
                            "key": "{NOWHERE_FFI_SHARED_KEY}",
                            "udpRelay": true
                        }},
                        "security": {{
                            "type": "tls",
                            "settings": {{
                                "certificates": [{{ "cert": "{cert_json}", "key": "{key_json}" }}]
                            }}
                        }}
                    }},
                    {{
                        "tag": "ffi-socks",
                        "protocol": "socks",
                        "listen": {{ "address": "127.0.0.1", "port": {portal_socks_port} }},
                        "settings": {{ "versions": ["5"], "udpRelay": true }}
                    }}
                ],
                "outbound": [
                    {{
                        "tag": "ffi-egress-out",
                        "protocol": "nowhereEgress",
                        "settings": {{ "inbound": "ffi-portal", "tcpRelay": true, "udpRelay": true }}
                    }}
                ],
                "route": {{ "final": "ffi-egress-out" }}
            }}"#
        );
        let responder_json = format!(
            r#"{{
                "general": {{
                    "schema": {{ "major": 1, "minor": 0 }},
                    "lifecycle": {{ "shutdownDrainSecs": 0 }}
                }},
                "inbound": [
                    {{
                        "tag": "ffi-egress-in",
                        "protocol": "nowhereEgress",
                        "settings": {{ "outbound": "ffi-nw-up", "reconnectIntervalSecs": 1 }}
                    }}
                ],
                "outbound": [
                    {{
                        "tag": "ffi-nw-up",
                        "protocol": "nowhere",
                        "server": {{ "address": "127.0.0.1", "port": {portal_quic_port} }},
                        "settings": {{
                            "carrier": "quic",
                            "key": "{NOWHERE_FFI_SHARED_KEY}",
                            "udpRelay": true
                        }},
                        "security": {{
                            "type": "tls",
                            "settings": {{ "trust": {{ "pinnedCertSha256Only": ["{NOWHERE_FFI_CERT_PIN}"] }} }}
                        }}
                    }},
                    {{ "tag": "direct", "protocol": "direct" }}
                ],
                "route": {{ "final": "direct" }}
            }}"#
        );

        let mut portal_handle = 0_u64;
        // SAFETY: `portal_json` is valid UTF-8 and `&raw mut portal_handle` is aligned, exclusively writable storage.
        let rc_portal = unsafe {
            crate::weneed_core_create_json(
                portal_json.as_ptr(),
                portal_json.len(),
                Some(allow_all_policy),
                std::ptr::null_mut(),
                &raw mut portal_handle,
            )
        };
        assert_eq!(rc_portal, OK);
        assert_eq!(crate::weneed_core_start(portal_handle), OK);
        let portal_status = wait_running_and_publish_observation(portal_handle, 1, 0);
        assert_eq!(portal_status.socks_port, u32::from(portal_socks_port));

        let mut responder_handle = 0_u64;
        // SAFETY: `responder_json` is valid UTF-8 and `&raw mut responder_handle` is aligned, exclusively writable storage.
        let rc_resp = unsafe {
            crate::weneed_core_create_json(
                responder_json.as_ptr(),
                responder_json.len(),
                Some(allow_all_policy),
                std::ptr::null_mut(),
                &raw mut responder_handle,
            )
        };
        assert_eq!(rc_resp, OK);
        assert_eq!(crate::weneed_core_start(responder_handle), OK);
        let resp_status = wait_running_and_publish_observation(responder_handle, 1, 0);
        assert_eq!(resp_status.socks_port, 0);

        // Wait boundedly for the QUIC Egress responder to register with Portal and relay TCP.
        let reg_deadline = Instant::now() + Duration::from_secs(12);
        loop {
            let mut client =
                TcpStream::connect((Ipv4Addr::LOCALHOST, portal_socks_port)).expect("connect SOCKS");
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("set TCP read timeout");
            client.write_all(&[5, 1, 0]).expect("write SOCKS greeting");
            let mut method = [0_u8; 2];
            client.read_exact(&mut method).expect("read SOCKS method");
            assert_eq!(method, [5, 0]);
            let [p_hi, p_lo] = tcp_echo_port.to_be_bytes();
            client
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p_hi, p_lo])
                .expect("write SOCKS CONNECT");
            let mut reply = [0_u8; 10];
            if client.read_exact(&mut reply).is_ok() && reply[1] == 0 {
                client
                    .write_all(b"ffi-egress-tcp-ok")
                    .expect("write Egress TCP payload");
                let mut echoed = [0_u8; 17];
                client
                    .read_exact(&mut echoed)
                    .expect("read echoed Egress TCP payload");
                assert_eq!(&echoed, b"ffi-egress-tcp-ok");
                break;
            }
            assert!(
                Instant::now() < reg_deadline,
                "timed out waiting for FFI nowhereEgress QUIC registration"
            );
            thread::sleep(Duration::from_millis(50));
        }
        tcp_echo_worker.join().expect("join FFI TCP echo worker");

        // UDP relay over the registered nowhereEgress QUIC carrier.
        {
            let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, portal_socks_port))
                .expect("connect SOCKS UDP control");
            control
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("set UDP control timeout");
            control.write_all(&[5, 1, 0]).expect("write UDP control greeting");
            let mut method = [0_u8; 2];
            control.read_exact(&mut method).expect("read UDP control method");
            assert_eq!(method, [5, 0]);
            control
                .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .expect("write SOCKS UDP ASSOCIATE");
            let mut reply = [0_u8; 10];
            control.read_exact(&mut reply).expect("read UDP ASSOCIATE reply");
            assert_eq!(reply[1], 0);
            let relay_port = u16::from_be_bytes([reply[8], reply[9]]);

            let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP client");
            udp_client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("set UDP client timeout");
            let [u_hi, u_lo] = udp_echo_port.to_be_bytes();
            let mut pkt = vec![0, 0, 0, 1, 127, 0, 0, 1, u_hi, u_lo];
            pkt.extend_from_slice(b"ffi-egress-udp-ok");
            udp_client
                .send_to(&pkt, (Ipv4Addr::LOCALHOST, relay_port))
                .expect("send SOCKS UDP datagram");
            let mut resp = [0_u8; 64];
            let (n, _) = udp_client.recv_from(&mut resp).expect("recv SOCKS UDP reply");
            assert_eq!(&resp[10..n], b"ffi-egress-udp-ok");
        }
        udp_echo_worker.join().expect("join FFI UDP echo worker");

        for handle in [responder_handle, portal_handle] {
            assert_eq!(crate::weneed_core_request_stop(handle), OK);
            let mut receipt = StopReceipt::default();
            // SAFETY: `&raw mut receipt` is aligned, exclusively writable storage for one `StopReceipt`.
            let wait_rc =
                unsafe { crate::weneed_core_wait_stopped(handle, 15_000, &raw mut receipt) };
            assert_eq!(wait_rc, OK);
            assert_eq!(receipt.phase, STOPPED);
            assert_eq!(receipt.clean, 1);
            assert_eq!(receipt.cleanup_failures, 0);
            assert_eq!(receipt.active_leases, 0);
            assert_eq!(receipt.callbacks_in_flight, 0);
            assert_eq!(crate::weneed_core_release(handle), OK);
        }
    }
}
