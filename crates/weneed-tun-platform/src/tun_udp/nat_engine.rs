// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashMap, btree_map::Entry as MapEntry};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use weneed_config_adapter::NativeTunUdpNatPolicy;
use weneed_reality_server_flight::CancellationToken;
use weneed_tun_tcp::{TunUdpPort, TunUdpSender, UdpDatagram};

use super::{
    Payload, RECORD_LIMIT, SessionGuard, SharedState, SocketGuard, TunUdpConfig, UdpDispatcher,
    TunUdpEnd, UdpDispatchError, UdpFullConePacket, TunUdpNatRuntimeConfig, TunUdpRecord, update,
};
use weneed_protocols::udp_hooks::{
    FullConeReplyPath, UdpFullConeOpen, UdpFullConeReader, UdpFullConeWriter, UdpOpen, UdpReader,
    UdpWriter,
};

const ROUTE_BUCKET_CACHE_LIMIT: usize = 4096;

type RouteBucketCache = HashMap<
    (SocketAddr, SocketAddr, Option<Box<str>>, Option<u8>),
    Option<weneed_protocols::udp_hooks::UdpRouteBucket>,
>;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum NatMapKey {
    EndpointIndependent(SocketAddr),
    AddressDependent(SocketAddr, std::net::IpAddr),
    AddressAndPortDependent(SocketAddr, SocketAddr),
}

impl NatMapKey {
    pub(super) fn from_policies(
        mapping: NativeTunUdpNatPolicy,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Self {
        match mapping {
            NativeTunUdpNatPolicy::EndpointIndependent => Self::EndpointIndependent(source),
            NativeTunUdpNatPolicy::AddressDependent => {
                Self::AddressDependent(source, destination.ip().to_canonical())
            }
            NativeTunUdpNatPolicy::AddressAndPortDependent => {
                Self::AddressAndPortDependent(source, destination)
            }
        }
    }

    fn source(self) -> SocketAddr {
        match self {
            Self::EndpointIndependent(s)
            | Self::AddressDependent(s, _)
            | Self::AddressAndPortDependent(s, _) => s,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum NatSessionKey {
    // No udpNat policy: a connected socket belongs to exactly one endpoint pair.
    Connected(SocketAddr, SocketAddr),
    Mapped {
        outbound_index: Option<usize>,
        filtering: NativeTunUdpNatPolicy,
        nat: NatMapKey,
    },
}

impl NatSessionKey {
    fn source(self) -> SocketAddr {
        match self {
            Self::Connected(source, _) => source,
            Self::Mapped { nat, .. } => nat.source(),
        }
    }

    fn policy(self) -> Option<TunUdpNatRuntimeConfig> {
        let Self::Mapped { nat, filtering, .. } = self else {
            return None;
        };
        let mapping = match nat {
            NatMapKey::EndpointIndependent(_) => NativeTunUdpNatPolicy::EndpointIndependent,
            NatMapKey::AddressDependent(..) => NativeTunUdpNatPolicy::AddressDependent,
            NatMapKey::AddressAndPortDependent(..) => {
                NativeTunUdpNatPolicy::AddressAndPortDependent
            }
        };
        Some(TunUdpNatRuntimeConfig { mapping, filtering })
    }
}

// Keep transport-specific I/O at the boundary. Both shapes share admission,
// cancellation, packet accounting, DNS, activity tracking and generation fencing.
enum Association {
    Connected(UdpOpen),
    Mapped(UdpFullConeOpen),
}

enum Reader {
    Connected(UdpReader),
    Mapped(UdpFullConeReader),
}

enum Writer {
    Connected(UdpWriter),
    Mapped(UdpFullConeWriter),
}

struct NatDatagram {
    destination: SocketAddr,
    payload: Payload,
}

struct NatEntry {
    id: u64,
    sender: mpsc::Sender<NatDatagram>,
}

struct NatReply {
    key: NatSessionKey,
    id: u64,
    reply_source: SocketAddr,
    client_dest: SocketAddr,
    payload: Payload,
    lease: Option<crate::PathLease>,
    delivered: tokio::sync::oneshot::Sender<()>,
}

fn idle_deadline(
    last_active: tokio::time::Instant,
    idle_timeout: Duration,
) -> Option<tokio::time::Instant> {
    if idle_timeout.is_zero() {
        None
    } else {
        // Oversized configured intervals are equivalent to an unbounded idle
        // timeout; never panic while calculating the next session wakeup.
        last_active.checked_add(idle_timeout)
    }
}

async fn sleep_idle_or_pending(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

fn joined_nat(
    result: Result<(NatSessionKey, TunUdpRecord), tokio::task::JoinError>,
    sessions: &mut BTreeMap<NatSessionKey, NatEntry>,
    state: &SharedState,
) {
    update(state, |s| {
        s.snapshot.tasks_joined += 1;
        match result {
            Ok((key, record)) => {
                if sessions
                    .get(&key)
                    .is_some_and(|entry| entry.id == record.id)
                {
                    sessions.remove(&key);
                }
                match record.end {
                    TunUdpEnd::Idle => s.snapshot.idle_expirations += 1,
                    TunUdpEnd::Failed(_) => s.snapshot.failed_sessions += 1,
                    TunUdpEnd::Cancelled => {}
                    #[cfg(feature = "transport-mkcp")]
                    TunUdpEnd::StreamClosed => {}
                }
                if s.records.len() == RECORD_LIMIT {
                    s.snapshot.records_dropped += 1;
                } else {
                    s.records.push_back(record);
                }
            }
            Err(error) => {
                s.snapshot.task_panics += usize::from(error.is_panic());
                s.snapshot.failed_sessions += 1;
                sessions.retain(|_, entry| !entry.sender.is_closed());
            }
        }
    });
}

struct NatSessionArgs {
    id: u64,
    nat_key: NatSessionKey,
    initial_target: SocketAddr,
    initial_payload: Vec<u8>,
    initial_dscp: Option<u8>,
    incoming: mpsc::Receiver<NatDatagram>,
    replies: mpsc::Sender<NatReply>,
    dispatcher: Arc<dyn UdpDispatcher>,
    idle_timeout: Duration,
    establishment_timeout: Duration,
    max_payload: usize,
    stop: CancellationToken,
    state: SharedState,
    guard: SessionGuard,
    outgoing: TunUdpSender,
    dns: Option<crate::tun_dns::TunDns>,
    inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
}

#[allow(
    clippy::too_many_lines,
    reason = "The session owns both pinned I/O futures until shutdown and final accounting"
)]
async fn nat_session(args: NatSessionArgs) -> (NatSessionKey, TunUdpRecord) {
    let NatSessionArgs {
        id,
        nat_key,
        initial_target,
        initial_payload,
        initial_dscp,
        mut incoming,
        replies,
        dispatcher,
        idle_timeout,
        establishment_timeout,
        max_payload,
        stop,
        state,
        guard: _guard,
        outgoing,
        dns,
        inbound,
        resource_budgets,
    } = args;
    let client_source = nat_key.source();
    let identity = dns
        .as_ref()
        .and_then(|dns| dns.identity(client_source.ip(), initial_target.ip()));
    let mut record = TunUdpRecord {
        id,
        source: client_source,
        destination: initial_target,
        logical_domain: identity
            .as_ref()
            .map(|id_ref| id_ref.domain.as_str().to_owned()),
        outbound_index: None,
        network_lease_id: None,
        blocked: false,
        sent_datagrams: 0,
        received_datagrams: 0,
        sent_bytes: 0,
        received_bytes: 0,
        end: TunUdpEnd::Cancelled,
    };
    if identity.is_none()
        && dns
            .as_ref()
            .is_some_and(|dns| dns.contains_fake_ip(initial_target.ip()))
    {
        record.end = TunUdpEnd::Failed("unmapped or expired FakeIP target".into());
        return (nat_key, record);
    }
    let Some(deadline) = Instant::now().checked_add(establishment_timeout) else {
        record.end = TunUdpEnd::Failed("establishment deadline overflow".into());
        return (nat_key, record);
    };
    let deadline = identity
        .as_ref()
        .map_or(deadline, |id_ref| deadline.min(id_ref.valid_until));
    let logical = weneed_routing_core::Destination::new(
        weneed_routing_core::Network::Udp,
        identity.as_ref().map_or_else(
            || weneed_routing_core::Host::Ip(initial_target.ip().to_canonical()),
            |id_ref| weneed_routing_core::Host::Domain(id_ref.domain.clone()),
        ),
        initial_target.port(),
    );
    let inbound_tag = inbound.as_ref().map(|id| id.tag());
    let policy = nat_key.policy();
    let open = async {
        let scope = identity.as_ref().map(|identity| identity.scope);
        if let Some(policy) = policy {
            dispatcher
                .open_full_cone_udp(
                    dispatcher.clone(),
                    weneed_protocols::udp_hooks::UdpFullConeOpenRequest {
                        logical,
                        raw_target: Some(initial_target),
                        mapping: policy.mapping,
                        filtering: policy.filtering,
                        deadline,
                        scope,
                        source: Some(client_source),
                        inbound: inbound.clone(),
                        principal: weneed_routing_core::InboundPrincipal::default(),
                        dns: dns.clone(),
                        initial_payload: Some(&initial_payload),
                        dscp: initial_dscp,
                    },
                    &stop,
                )
                .await
                .map(Association::Mapped)
        } else {
            dispatcher
                .open_destination(
                    weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                        origin: weneed_protocols::udp_hooks::UdpDestinationOrigin::Packet(
                            initial_target,
                        ),
                        logical,
                        deadline,
                        scope,
                        source: Some(client_source),
                        inbound: inbound.clone(),
                        principal: weneed_routing_core::InboundPrincipal::default(),
                        initial_payload: Some(&initial_payload),
                        dscp: initial_dscp,
                    },
                    &stop,
                )
                .await
                .map(Association::Connected)
        }
    };
    let opened = tokio::select! {
        biased;
        () = stop.cancelled() => return (nat_key, record),
        result = tokio::time::timeout(establishment_timeout, open) => result,
    };
    let mut open = match (opened, dns.as_ref()) {
        (Ok(Ok(open)), _) => open,
        (Ok(Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::DnsIntercept))), Some(dns)) => {
            loop {
                let next = tokio::select! {
                    biased;
                    () = stop.cancelled() => {
                        record.end = TunUdpEnd::Cancelled;
                        break;
                    }
                    next = async {
                        if idle_timeout.is_zero() {
                            Ok(incoming.recv().await)
                        } else {
                            tokio::time::timeout(idle_timeout, incoming.recv()).await
                        }
                    } => next,
                };
                match next {
                    Ok(Some(dgram)) => {
                        dns.answer_udp(
                            client_source,
                            dgram.destination,
                            &dgram.payload.bytes,
                            &outgoing,
                            &stop,
                        )
                        .await;
                    }
                    Ok(None) => {
                        record.end = TunUdpEnd::Cancelled;
                        break;
                    }
                    Err(_) => {
                        record.end = TunUdpEnd::Idle;
                        break;
                    }
                }
            }
            return (nat_key, record);
        }
        (Ok(Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::RouteRejected))), _)
            if policy.is_some() =>
        {
            let _ =
                outgoing.try_send_port_unreachable(client_source, initial_target, &initial_payload);
            update(&state, |s| s.snapshot.blocked_datagrams += 1);
            record.blocked = true;
            record.end = TunUdpEnd::Failed("RouteRejected".into());
            return (nat_key, record);
        }
        (Ok(Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::RouteDropped))), _)
            if policy.is_some() =>
        {
            update(&state, |s| s.snapshot.blocked_datagrams += 1);
            record.blocked = true;
            record.end = TunUdpEnd::Failed("RouteDropped".into());
            return (nat_key, record);
        }
        (Ok(Err(error)), _) => {
            record.outbound_index = error.outbound_index();
            record.end = TunUdpEnd::Failed(format!("{error:?}"));
            return (nat_key, record);
        }
        (Err(_), _) => {
            record.end = TunUdpEnd::Failed("establishment timeout".into());
            return (nat_key, record);
        }
    };
    let (outbound_index, timeout_override, _stream_permit, blackhole) = match &mut open {
        Association::Connected(open) => (
            open.outbound_index,
            open.udp_timeout_secs_override,
            open.stream.take(),
            open.connection.is_none(),
        ),
        Association::Mapped(open) => (
            open.outbound_index,
            open.udp_timeout_secs_override,
            open.stream.take(),
            open.reader.is_blackhole(),
        ),
    };
    record.outbound_index = Some(outbound_index);
    let idle_timeout = if let Some(secs) = timeout_override {
        Duration::from_secs(secs)
    } else if policy.is_none() || dispatcher.inbound_has_explicit_udp_timeout(inbound_tag) {
        idle_timeout
    } else {
        dispatcher
            .tighten_udp_idle_with_outbound(
                (!idle_timeout.is_zero()).then_some(idle_timeout),
                outbound_index,
            )
            .unwrap_or(Duration::ZERO)
    };
    if blackhole {
        record.blocked = true;
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                result = async {
                    if idle_timeout.is_zero() {
                        Ok(incoming.recv().await)
                    } else {
                        tokio::time::timeout(idle_timeout, incoming.recv()).await
                    }
                } => match result {
                    Ok(Some(_)) => update(&state, |s| s.snapshot.blocked_datagrams += 1),
                    Ok(None) => break,
                    Err(_) => {
                        record.end = TunUdpEnd::Idle;
                        break;
                    }
                }
            }
        }
        return (nat_key, record);
    }

    update(&state, |s| s.snapshot.active_sockets += 1);
    let _socket_guard = SocketGuard(state.clone());
    #[cfg(feature = "transport-mkcp")]
    let peer_close = match &open {
        Association::Connected(open) => open
            .connection
            .as_ref()
            .and_then(weneed_protocols::udp_hooks::UdpConnection::mkcp_peer_close),
        Association::Mapped(_) => None,
    };
    let (mut reader, mut writer, mut lease) = match open {
        Association::Connected(open) => {
            let Some(connection) = open.connection else {
                return (nat_key, record);
            };
            let lease = connection.lease();
            let (reader, writer) = connection.split();
            (Reader::Connected(reader), Writer::Connected(writer), lease)
        }
        Association::Mapped(open) => (
            Reader::Mapped(open.reader),
            Writer::Mapped(open.writer),
            open.lease,
        ),
    };
    record.network_lease_id = lease.as_ref().map(crate::PathLease::id);
    if matches!(&reader, Reader::Mapped(mapped) if mapped.per_socket_delivery()) {
        // The supervisor records the initial path. Each physical socket
        // owns its own lease until retirement, including the first one.
        drop(lease.take());
    }
    let rate_limiter = dispatcher.new_unauth_inbound_udp_rate_limiter(inbound_tag);
    let last_active = Arc::new(Mutex::new((
        tokio::time::Instant::now(),
        0u64,
        0u64,
        0u64,
        0u64,
    )));
    let finish_upload = {
        let recv_stats = Arc::clone(&last_active);
        let recv_limiter = rate_limiter.clone();
        let receive = async {
            loop {
                let (pkt, path) = match &mut reader {
                    Reader::Connected(reader) => (UdpFullConePacket {
                        source: initial_target,
                        payload: reader.recv().await?,
                    }, FullConeReplyPath::Association),
                    Reader::Mapped(reader) => reader.recv_for_delivery().await?,
                };
                if pkt.payload.len() > max_payload {
                    update(&state, |s| s.snapshot.oversized_responses += 1);
                    continue;
                }
                if let Some(limiter) = recv_limiter.as_ref()
                    && limiter.try_consume_udp_download(pkt.payload.len()).is_err()
                {
                    continue;
                }
                update(&state, |s| s.snapshot.received_datagrams += 1);
                {
                    let mut a = recv_stats
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    a.0 = tokio::time::Instant::now();
                    a.3 += 1;
                    a.4 += pkt.payload.len() as u64;
                }
                let reply_lease = match path {
                    FullConeReplyPath::Association => lease.clone(),
                    FullConeReplyPath::Bound(owner) => Some(owner),
                    FullConeReplyPath::Withdrawn => {
                        update(&state, |s| s.snapshot.stale_replies += 1);
                        continue;
                    }
                };
                let payload = Payload::new(pkt.payload, &state);
                let (delivered, received) = tokio::sync::oneshot::channel();
                if replies
                    .try_send(NatReply {
                        key: nat_key,
                        id,
                        reply_source: pkt.source,
                        client_dest: client_source,
                        payload,
                        lease: reply_lease,
                        delivered,
                    })
                    .is_err()
                {
                    update(&state, |s| s.snapshot.response_drops += 1);
                } else {
                    let _ = received.await;
                }
            }
            #[allow(
                unreachable_code,
                reason = "explicit Result type anchor for infinite receive loop terminated by ? or select cancellation"
            )]
            Ok::<(), UdpDispatchError>(())
        };
        tokio::pin!(receive);
        let send_stats = Arc::clone(&last_active);
        let send_limiter = rate_limiter;
        let mut dest_tracker = policy.map(|_| {
            let mut tracker =
                crate::connection_budget::UdpDestinationTracker::new(resource_budgets);
            tracker.allow_or_insert(crate::connection_budget::UdpDestKey::from_ip(
                initial_target.ip(),
                initial_target.port(),
            ));
            tracker
        });
        let send_loop = async {
            loop {
                #[cfg(feature = "transport-mkcp")]
                let input = if let Some(close) = &peer_close {
                    tokio::select! {
                        biased;
                        () = close.cancelled() => return Err(UdpDispatchError::MkcpUploadClosed),
                        input = incoming.recv() => input,
                    }
                } else {
                    incoming.recv().await
                };
                #[cfg(not(feature = "transport-mkcp"))]
                let input = incoming.recv().await;
                let Some(dgram) = input else { break };
                if let Some(limiter) = send_limiter.as_ref()
                    && limiter
                        .try_consume_udp_upload(dgram.payload.bytes.len())
                        .is_err()
                {
                    continue;
                }
                if let Some(tracker) = dest_tracker.as_mut()
                    && !tracker.allow_or_insert(crate::connection_budget::UdpDestKey::from_ip(
                        dgram.destination.ip(),
                        dgram.destination.port(),
                    ))
                {
                    continue;
                }
                let result = match &mut writer {
                    Writer::Connected(writer) => writer.send(&dgram.payload.bytes).await,
                    Writer::Mapped(writer) => {
                        writer
                            .send_to(&dgram.payload.bytes, dgram.destination)
                            .await
                    }
                };
                match result {
                    Ok(()) => {
                        {
                            let mut a = send_stats
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            a.0 = tokio::time::Instant::now();
                            a.1 += 1;
                            a.2 += dgram.payload.bytes.len() as u64;
                        }
                        update(&state, |s| s.snapshot.sent_datagrams += 1);
                    }
                    Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::RouteRejected)) => {
                        let _ = outgoing.try_send_port_unreachable(
                            client_source,
                            dgram.destination,
                            &dgram.payload.bytes,
                        );
                        update(&state, |s| s.snapshot.blocked_datagrams += 1);
                    }
                    Err(UdpDispatchError::Dispatch(
                        crate::TcpDispatchError::RouteDropped
                        | crate::TcpDispatchError::EgressNat64Format
                        | crate::TcpDispatchError::DnsNoAddress
                        | crate::TcpDispatchError::DnsFailure
                        | crate::TcpDispatchError::InvalidDestination,
                    )) => {
                        update(&state, |s| s.snapshot.blocked_datagrams += 1);
                    }
                    Err(err) if err.is_packet_rejection() => {
                        update(&state, |s| s.snapshot.blocked_datagrams += 1);
                    }
                    Err(err) => return Err(err),
                }
            }
            Ok::<(), UdpDispatchError>(())
        };
        tokio::pin!(send_loop);
        let mut finish_upload = false;
        #[allow(unused_mut, reason = "Only mKCP can retire the uplink independently")]
        let mut send_open = true;

        loop {
            let next_idle = idle_deadline(
                last_active
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0,
                idle_timeout,
            );
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                result = &mut receive => {
                    record.end = match result {
                        #[cfg(feature = "transport-mkcp")]
                        Err(UdpDispatchError::MkcpEof) => TunUdpEnd::StreamClosed,
                        result => TunUdpEnd::Failed(format!("{result:?}")),
                    };
                    break;
                }
                result = &mut send_loop, if send_open => {
                    match result {
                        Ok(()) => finish_upload = true,
                        #[cfg(feature = "transport-mkcp")]
                        Err(UdpDispatchError::MkcpUploadClosed) if policy.is_none() => {
                            send_open = false;
                            continue;
                        }
                        Err(error) => record.end = TunUdpEnd::Failed(format!("{error:?}")),
                    }
                    break;
                }
                () = sleep_idle_or_pending(next_idle) => {
                    let active = last_active
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0;
                    if tokio::time::Instant::now().duration_since(active) >= idle_timeout {
                        record.end = TunUdpEnd::Idle;
                        break;
                    }
                }
            }
        }
        finish_upload
    };
    match &mut writer {
        Writer::Connected(writer) => {
            if finish_upload {
                tokio::select! { biased;
                    () = stop.cancelled() => {}
                    result = writer.finish() => if let Err(error) = result {
                        record.end = TunUdpEnd::Failed(format!("{error:?}"));
                    }
                }
            }
            if !stop.is_cancelled() && !matches!(record.end, TunUdpEnd::Failed(_)) {
                match tokio::time::timeout(Duration::from_secs(5), writer.close()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        record.end = TunUdpEnd::Failed(format!("UDP close: {error:?}"));
                    }
                    Err(_) => record.end = TunUdpEnd::Failed("UDP close timeout".into()),
                }
            }
        }
        Writer::Mapped(writer) => {
            // Always release the association's background tasks, preserving
            // cancellation or a preceding transport failure as the primary end.
            if let Err(error) = writer.close().await
                && !stop.is_cancelled()
                && !matches!(record.end, TunUdpEnd::Failed(_))
            {
                record.end = TunUdpEnd::Failed(format!("UDP close: {error:?}"));
            }
        }
    }
    let a = last_active
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    record.sent_datagrams = a.1;
    record.sent_bytes = a.2;
    record.received_datagrams = a.3;
    record.received_bytes = a.4;
    (nat_key, record)
}

pub struct TunUdpSupervisorArgs {
    pub port: TunUdpPort,
    pub dispatcher: Arc<dyn UdpDispatcher>,
    pub authority: crate::NetworkAuthority,
    pub config: TunUdpConfig,
    pub mtu: usize,
    pub establishment_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub stop: CancellationToken,
    pub state: SharedState,
    pub dns: Option<crate::tun_dns::TunDns>,
    pub inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub nat: Option<TunUdpNatRuntimeConfig>,
    pub resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
}

#[allow(
    clippy::too_many_lines,
    reason = "One UDP supervisor owns bounded business, Full-Cone NAT, and DNS tasks and their final publication"
)]
pub async fn run_with_dns_inbound_and_nat(args: TunUdpSupervisorArgs) {
    let TunUdpSupervisorArgs {
        port,
        dispatcher,
        authority,
        config,
        mtu,
        establishment_timeout,
        shutdown_timeout,
        stop,
        state,
        dns,
        inbound,
        nat,
        resource_budgets,
    } = args;
    let TunUdpPort {
        mut incoming,
        outgoing,
    } = port;
    let (reply_sender, mut replies) = mpsc::channel::<NatReply>(config.response_queue_capacity);
    let mut sessions: BTreeMap<NatSessionKey, NatEntry> = BTreeMap::new();
    let mut tasks: JoinSet<(NatSessionKey, TunUdpRecord)> = JoinSet::new();
    let mut dns_tasks = JoinSet::new();
    let mut route_bucket_cache: RouteBucketCache = HashMap::new();
    let mut cached_group_epoch = nat.map_or(0, |_| dispatcher.group_selection_epoch());
    let mut next_id = 0u64;
    loop {
        if stop.is_cancelled() {
            break;
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            result = tasks.join_next(), if !tasks.is_empty() => if let Some(result) = result { joined_nat(result, &mut sessions, &state); },
            result = dns_tasks.join_next(), if !dns_tasks.is_empty() => {
                if result.is_some_and(|result| result.is_err()) { update(&state, |s| { s.snapshot.task_panics += 1; }); }
            },
            reply = replies.recv() => if let Some(reply) = reply {
                if sessions.get(&reply.key).is_none_or(|entry| entry.id != reply.id || entry.sender.is_closed()) {
                    update(&state, |s| s.snapshot.stale_replies += 1);
                    continue;
                }
                let sent = if let Some(lease) = &reply.lease {
                    authority.with_path_lease_admission(lease, || outgoing.try_send(UdpDatagram { source: reply.reply_source, destination: reply.client_dest, payload: reply.payload.bytes.clone() }))
                } else {
                    Ok(outgoing.try_send(UdpDatagram { source: reply.reply_source, destination: reply.client_dest, payload: reply.payload.bytes.clone() }))
                };
                if sent.is_err() {
                    update(&state, |s| s.snapshot.stale_replies += 1);
                } else if sent.is_ok_and(|result| result.is_err()) {
                    update(&state, |s| s.snapshot.response_drops += 1);
                }
                let _ = reply.delivered.send(());
            },
            datagram = incoming.recv() => {
                let Some(datagram) = datagram else { break; };
                if let Some(dns) = dns.as_ref().filter(|dns| dns.intercepts(datagram.destination)) {
                    if dns_tasks.len() >= dns.max_requests() { dns.capacity_drop(); continue; }
                    let dns = dns.clone(); let stop = stop.clone(); let outgoing = outgoing.clone();
                    dns_tasks.spawn(async move {
                        dns.answer_udp(datagram.source, datagram.destination, &datagram.payload, &outgoing, &stop).await;
                    });
                    continue;
                }
                let nat_key = if let Some(nat_cfg) = nat {
                    let identity = dns
                        .as_ref()
                        .and_then(|dns| dns.identity(datagram.source.ip(), datagram.destination.ip()));
                    if identity.is_none()
                        && dns
                            .as_ref()
                            .is_some_and(|dns| dns.contains_fake_ip(datagram.destination.ip()))
                    {
                        update(&state, |s| s.snapshot.blocked_datagrams += 1);
                        continue;
                    }
                    let current_epoch = dispatcher.group_selection_epoch();
                    if current_epoch != cached_group_epoch {
                        route_bucket_cache.clear();
                        cached_group_epoch = current_epoch;
                    }
                    let dst_canon = SocketAddr::new(
                        datagram.destination.ip().to_canonical(),
                        datagram.destination.port(),
                    );
                    let cache_key = (
                        datagram.source,
                        dst_canon,
                        identity.as_ref().map(|id_ref| Box::<str>::from(id_ref.domain.as_str())),
                        datagram.dscp,
                    );
                    let bucket_opt = if let Some(&cached) = route_bucket_cache.get(&cache_key) {
                        cached
                    } else {
                        let logical = weneed_routing_core::Destination::new(
                            weneed_routing_core::Network::Udp,
                            identity.as_ref().map_or_else(
                                || weneed_routing_core::Host::Ip(dst_canon.ip()),
                                |id_ref| weneed_routing_core::Host::Domain(id_ref.domain.clone()),
                            ),
                            dst_canon.port(),
                        );
                        let bucket_deadline = Instant::now()
                            .checked_add(establishment_timeout)
                            .unwrap_or_else(Instant::now);
                        let resolved = tokio::select! {
                            biased;
                            () = stop.cancelled() => break,
                            res = tokio::time::timeout(
                                establishment_timeout,
                                dispatcher.resolve_udp_route_bucket(
                                    weneed_protocols::udp_hooks::UdpRouteBucketRequest {
                                        logical,
                                        base_mapping: nat_cfg.mapping,
                                        base_filtering: nat_cfg.filtering,
                                        deadline: bucket_deadline,
                                        scope: identity.as_ref().map(|id_ref| id_ref.scope),
                                        source: Some(datagram.source),
                                        inbound: inbound.clone(),
                                        principal: weneed_routing_core::InboundPrincipal::default(),
                                        initial_payload: Some(&datagram.payload),
                                        dscp: datagram.dscp,
                                    },
                                    &stop,
                                ),
                            ) => res,
                        };
                        match (resolved, dns.as_ref()) {
                            (Ok(Ok(bucket)), _) => {
                                if route_bucket_cache.len() >= ROUTE_BUCKET_CACHE_LIMIT {
                                    route_bucket_cache.clear();
                                }
                                route_bucket_cache.insert(cache_key, bucket);
                                bucket
                            }
                            (
                                Ok(Err(UdpDispatchError::Dispatch(
                                    crate::TcpDispatchError::DnsIntercept,
                                ))),
                                Some(dns),
                            ) => {
                                if dns_tasks.len() >= dns.max_requests() {
                                    dns.capacity_drop();
                                } else {
                                    let dns = dns.clone();
                                    let stop = stop.clone();
                                    let outgoing = outgoing.clone();
                                    dns_tasks.spawn(async move {
                                        dns.answer_udp(
                                            datagram.source,
                                            datagram.destination,
                                            &datagram.payload,
                                            &outgoing,
                                            &stop,
                                        )
                                        .await;
                                    });
                                }
                                continue;
                            }
                            (
                                Ok(Err(UdpDispatchError::Dispatch(
                                    crate::TcpDispatchError::RouteRejected,
                                ))),
                                _,
                            ) => {
                                let _ = outgoing.try_send_port_unreachable(
                                    datagram.source,
                                    datagram.destination,
                                    &datagram.payload,
                                );
                                update(&state, |s| s.snapshot.blocked_datagrams += 1);
                                continue;
                            }
                            (Ok(Err(_)) | Err(_), _) => {
                                update(&state, |s| s.snapshot.blocked_datagrams += 1);
                                continue;
                            }
                        }
                    };
                    let (outbound_index, effective_mapping, effective_filtering) = match bucket_opt {
                        Some(b) => (Some(b.outbound_index), b.mapping, b.filtering),
                        None => (None, nat_cfg.mapping, nat_cfg.filtering),
                    };
                    NatSessionKey::Mapped {
                        outbound_index,
                        filtering: effective_filtering,
                        nat: NatMapKey::from_policies(
                            effective_mapping,
                            datagram.source,
                            datagram.destination,
                        ),
                    }
                } else {
                    NatSessionKey::Connected(datagram.source, datagram.destination)
                };
                // A closed owner may still have a pending join notification.
                if sessions.get(&nat_key).is_some_and(|entry| entry.sender.is_closed()) {
                    sessions.remove(&nat_key);
                }
                if let MapEntry::Vacant(entry) = sessions.entry(nat_key) {
                    if config.max_sessions != 0 && tasks.len() >= config.max_sessions {
                        update(&state, |s| s.snapshot.capacity_drops += 1);
                        continue;
                    }
                    let udp_permit = if let Some(budgets) = resource_budgets.as_ref() {
                        let Some(p) = budgets.reserve_udp_session() else {
                            update(&state, |s| s.snapshot.capacity_drops += 1);
                            continue;
                        };
                        Some(p)
                    } else {
                        None
                    };
                    let Some(id) = next_id.checked_add(1) else {
                        update(&state, |s| s.snapshot.capacity_drops += 1);
                        continue;
                    };
                    next_id = id;
                    let (sender, receiver) = mpsc::channel(config.session_queue_capacity);
                    entry.insert(NatEntry { id, sender });
                    update(&state, |s| {
                        s.snapshot.active_sessions += 1;
                        s.snapshot.tasks_started += 1;
                        s.snapshot.peak_sessions = s.snapshot.peak_sessions.max(s.snapshot.active_sessions);
                    });
                    let guard = SessionGuard {
                        state: state.clone(),
                        _permit: udp_permit,
                    };
                    let header_overhead = if datagram.source.is_ipv6() { 48 } else { 28 };
                    tasks.spawn(nat_session(NatSessionArgs {
                        id,
                        nat_key,
                        initial_target: datagram.destination,
                        initial_payload: datagram.payload.clone(),
                        initial_dscp: datagram.dscp,
                        incoming: receiver,
                        replies: reply_sender.clone(),
                        dispatcher: dispatcher.clone(),
                        idle_timeout: config.idle_timeout,
                        establishment_timeout,
                        max_payload: mtu.saturating_sub(header_overhead),
                        stop: stop.clone(),
                        state: state.clone(),
                        guard,
                        outgoing: outgoing.clone(),
                        dns: dns.clone(),
                        inbound: inbound.clone(),
                        resource_budgets: resource_budgets.clone(),
                    }));
                }
                let payload = Payload::new(datagram.payload, &state);
                if sessions.get(&nat_key).is_none_or(|entry| {
                    entry
                        .sender
                        .try_send(NatDatagram {
                            destination: datagram.destination,
                            payload,
                        })
                        .is_err()
                }) {
                    update(&state, |s| s.snapshot.capacity_drops += 1);
                } else {
                    update(&state, |s| s.snapshot.admitted_datagrams += 1);
                }
            }
        }
    }
    incoming.close();
    drop(incoming);
    stop.cancel();
    sessions.clear();
    drop(reply_sender);
    replies.close();
    drop(replies);
    let drain = async {
        while let Some(result) = dns_tasks.join_next().await {
            if result.is_err() {
                update(&state, |s| s.snapshot.task_panics += 1);
            }
        }
        while let Some(result) = tasks.join_next().await {
            joined_nat(result, &mut sessions, &state);
        }
    };
    if tokio::time::timeout(shutdown_timeout, drain).await.is_err() {
        update(&state, |s| s.drain_timed_out = true);
        tasks.abort_all();
        dns_tasks.abort_all();
        while let Some(result) = dns_tasks.join_next().await {
            if result.is_err_and(|error| error.is_panic()) {
                update(&state, |s| s.snapshot.task_panics += 1);
            }
        }
        while let Some(result) = tasks.join_next().await {
            joined_nat(result, &mut sessions, &state);
        }
    }
}

#[cfg(test)]
#[path = "../unit_tests/tun_udp_lifecycle_tests.rs"]
mod tests;
