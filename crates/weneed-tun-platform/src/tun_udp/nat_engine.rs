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

use super::legacy_session::{LegacySessionArgs, session};
use super::{
    Entry, Key, Payload, RECORD_LIMIT, Reply, SessionGuard, SharedState, SocketGuard,
    TunUdpConfig, TunUdpDispatcher, TunUdpEnd, TunUdpError, TunUdpFullConePacket,
    TunUdpNatRuntimeConfig, TunUdpRecord, joined, update,
};

type RouteBucketCache = HashMap<
    (SocketAddr, SocketAddr, Option<Box<str>>, Option<u8>),
    Option<crate::tun_udp_outbound::UdpRouteBucket>,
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
struct NatSessionKey {
    outbound_index: Option<usize>,
    filtering: NativeTunUdpNatPolicy,
    nat: NatMapKey,
}

impl NatSessionKey {
    fn source(self) -> SocketAddr {
        self.nat.source()
    }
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

pub(super) async fn sleep_idle_or_pending(deadline: Option<tokio::time::Instant>) {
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
    mapping: NativeTunUdpNatPolicy,
    filtering: NativeTunUdpNatPolicy,
    incoming: mpsc::Receiver<NatDatagram>,
    replies: mpsc::Sender<NatReply>,
    dispatcher: Arc<dyn TunUdpDispatcher>,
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
    reason = "Full-Cone / EIM / ADM UDP NAT supervisor owns session lifetime and filtering"
)]
async fn nat_session(args: NatSessionArgs) -> (NatSessionKey, TunUdpRecord) {
    let NatSessionArgs {
        id,
        nat_key,
        initial_target,
        initial_payload,
        initial_dscp,
        mapping,
        filtering,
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
    let inbound_tag_owned: Option<Box<str>> = inbound.as_deref().map(|id| Box::from(id.tag()));
    let rate_limiter = dispatcher.new_unauth_inbound_udp_rate_limiter(inbound_tag_owned.as_deref());
    let opened = tokio::select! {
        biased;
        () = stop.cancelled() => return (nat_key, record),
        result = tokio::time::timeout(
            establishment_timeout,
            dispatcher.open_full_cone_for_inbound_with_nat_policy_payload_and_dscp(
                Arc::clone(&dispatcher),
                logical,
                Some(initial_target),
                mapping,
                filtering,
                deadline,
                &stop,
                identity.as_ref().map(|id_ref| id_ref.scope),
                Some(client_source),
                inbound,
                None,
                dns.clone(),
                Some(&initial_payload),
                initial_dscp,
            ),
        ) => result,
    };
    let open = match (opened, dns.as_ref()) {
        (Ok(Ok(open)), _) => open,
        (
            Ok(Err(TunUdpError::Dispatch(crate::TcpDispatchError::DnsIntercept))),
            Some(dns),
        ) => {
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
        (Ok(Err(TunUdpError::Dispatch(crate::TcpDispatchError::RouteRejected))), _) => {
            let _ = outgoing.try_send_port_unreachable(
                client_source,
                initial_target,
                &initial_payload,
            );
            update(&state, |s| s.snapshot.blocked_datagrams += 1);
            record.blocked = true;
            record.end = TunUdpEnd::Failed("RouteRejected".into());
            return (nat_key, record);
        }
        (Ok(Err(TunUdpError::Dispatch(crate::TcpDispatchError::RouteDropped))), _) => {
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
    record.outbound_index = Some(open.outbound_index);
    let idle_timeout = if let Some(secs) = open.udp_timeout_secs_override {
        Duration::from_secs(secs)
    } else if dispatcher.inbound_has_explicit_udp_timeout(inbound_tag_owned.as_deref()) {
        idle_timeout
    } else {
        let base = (!idle_timeout.is_zero()).then_some(idle_timeout);
        dispatcher
            .tighten_udp_idle_with_outbound(base, open.outbound_index)
            .unwrap_or(Duration::ZERO)
    };
    let _stream_permit = open._stream;
    let lease = open.lease;
    record.network_lease_id = lease.as_ref().map(crate::PathLease::id);
    if open.reader.is_blackhole() {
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
    let (mut reader, mut writer) = (open.reader, open.writer);
    let last_active = Arc::new(Mutex::new((
        tokio::time::Instant::now(),
        0u64,
        0u64,
        0u64,
        0u64,
    )));
    {
        let recv_stats = Arc::clone(&last_active);
        let recv_limiter = rate_limiter.clone();
        let receive = async {
            loop {
                let pkt: TunUdpFullConePacket = reader.recv_from().await?;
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
                let payload = Payload::new(pkt.payload, &state);
                let (delivered, received) = tokio::sync::oneshot::channel();
                if replies
                    .try_send(NatReply {
                        key: nat_key,
                        id,
                        reply_source: pkt.source,
                        client_dest: client_source,
                        payload,
                        lease: lease.clone(),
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
            Ok::<(), TunUdpError>(())
        };
        tokio::pin!(receive);
        let send_stats = Arc::clone(&last_active);
        let send_limiter = rate_limiter;
        let mut dest_tracker = crate::connection_budget::UdpDestinationTracker::new(resource_budgets);
        dest_tracker.allow_or_insert(crate::connection_budget::UdpDestKey::from_ip(
            initial_target.ip(),
            initial_target.port(),
        ));
        let send_loop = async {
            while let Some(dgram) = incoming.recv().await {
                if let Some(limiter) = send_limiter.as_ref()
                    && limiter.try_consume_udp_upload(dgram.payload.bytes.len()).is_err()
                {
                    continue;
                }
                if !dest_tracker.allow_or_insert(crate::connection_budget::UdpDestKey::from_ip(
                    dgram.destination.ip(),
                    dgram.destination.port(),
                )) {
                    continue;
                }
                match writer.send_to(&dgram.payload.bytes, dgram.destination).await {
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
                    Err(TunUdpError::Dispatch(crate::TcpDispatchError::RouteRejected)) => {
                        let _ = outgoing.try_send_port_unreachable(
                            client_source,
                            dgram.destination,
                            &dgram.payload.bytes,
                        );
                        update(&state, |s| s.snapshot.blocked_datagrams += 1);
                    }
                    Err(TunUdpError::Dispatch(
                        crate::TcpDispatchError::RouteDropped
                        | crate::TcpDispatchError::EgressNat64Format
                        | crate::TcpDispatchError::DnsNoAddress
                        | crate::TcpDispatchError::DnsFailure
                        | crate::TcpDispatchError::InvalidDestination,
                    )) => {
                        update(&state, |s| s.snapshot.blocked_datagrams += 1);
                    }
                    Err(err) => return Err(err),
                }
            }
            Ok::<(), TunUdpError>(())
        };
        tokio::pin!(send_loop);

        loop {
            let next_idle = (!idle_timeout.is_zero()).then(|| {
                last_active
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0
                    + idle_timeout
            });
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                result = &mut receive => {
                    record.end = match result {
                        #[cfg(feature = "transport-mkcp")]
                        Err(TunUdpError::MkcpEof) => TunUdpEnd::StreamClosed,
                        result => TunUdpEnd::Failed(format!("{result:?}")),
                    };
                    break;
                }
                result = &mut send_loop => {
                    if let Err(err) = result {
                        record.end = TunUdpEnd::Failed(format!("{err:?}"));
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
    }
    let _ = writer.close().await;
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
    pub dispatcher: Arc<dyn TunUdpDispatcher>,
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
    update(&state, |s| {
        s.inbound_tag = inbound.as_deref().map(|id| Box::from(id.tag()));
    });
    if let Some(nat_cfg) = nat {
        const ROUTE_BUCKET_CACHE_LIMIT: usize = 4096;
        let TunUdpPort {
            mut incoming,
            outgoing,
        } = port;
        let (reply_sender, mut replies) = mpsc::channel::<NatReply>(config.response_queue_capacity);
        let mut sessions: BTreeMap<NatSessionKey, NatEntry> = BTreeMap::new();
        let mut tasks: JoinSet<(NatSessionKey, TunUdpRecord)> = JoinSet::new();
        let mut dns_tasks = JoinSet::new();
        let mut route_bucket_cache: RouteBucketCache = HashMap::new();
        let mut cached_group_epoch = dispatcher.group_selection_epoch();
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
                                dispatcher.resolve_udp_route_bucket_with_payload_and_dscp(
                                    logical,
                                    nat_cfg.mapping,
                                    nat_cfg.filtering,
                                    bucket_deadline,
                                    &stop,
                                    identity.as_ref().map(|id_ref| id_ref.scope),
                                    Some(datagram.source),
                                    inbound.clone(),
                                    None,
                                    Some(&datagram.payload),
                                    datagram.dscp,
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
                                Ok(Err(TunUdpError::Dispatch(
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
                                Ok(Err(TunUdpError::Dispatch(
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
                    let nat_key = NatSessionKey {
                        outbound_index,
                        filtering: effective_filtering,
                        nat: NatMapKey::from_policies(
                            effective_mapping,
                            datagram.source,
                            datagram.destination,
                        ),
                    };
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
                            mapping: effective_mapping,
                            filtering: effective_filtering,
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
        return;
    }
    let TunUdpPort {
        mut incoming,
        outgoing,
    } = port;
    let (reply_sender, mut replies) = mpsc::channel::<Reply>(config.response_queue_capacity);
    let mut sessions: BTreeMap<Key, Entry> = BTreeMap::new();
    let mut tasks = JoinSet::new();
    let mut dns_tasks = JoinSet::new();
    let mut next_id = 0u64;
    loop {
        if stop.is_cancelled() {
            break;
        }
        tokio::select! {
            () = stop.cancelled() => break,
            result = tasks.join_next(), if !tasks.is_empty() => if let Some(result) = result { joined(result, &mut sessions, &state); },
            result = dns_tasks.join_next(), if !dns_tasks.is_empty() => {
                if result.is_some_and(|result| result.is_err()) { update(&state, |s| { s.snapshot.task_panics += 1; }); }
            },
            reply = replies.recv() => if let Some(reply) = reply {
                if sessions.get(&reply.key).is_none_or(|entry| entry.id != reply.id || entry.sender.is_closed()) {
                    update(&state, |s| s.snapshot.stale_replies += 1);
                    continue;
                }
                let sent = if let Some(lease) = &reply.lease {
                    authority.with_path_lease_admission(lease, || outgoing.try_send(UdpDatagram { source: reply.key.1, destination: reply.key.0, payload: reply.payload.bytes.clone() }))
                } else {
                    Ok(outgoing.try_send(UdpDatagram { source: reply.key.1, destination: reply.key.0, payload: reply.payload.bytes.clone() }))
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
                let key = (datagram.source, datagram.destination);
                // A completed owner cannot accept new work even before its join
                // notification is polled. A fresh owner receives a new generation.
                if sessions.get(&key).is_some_and(|entry| entry.sender.is_closed()) { sessions.remove(&key); }
                if let MapEntry::Vacant(entry) = sessions.entry(key) {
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
                    entry.insert(Entry { id, sender });
                    update(&state, |s| {
                        s.snapshot.active_sessions += 1;
                        s.snapshot.tasks_started += 1;
                        s.snapshot.peak_sessions = s.snapshot.peak_sessions.max(s.snapshot.active_sessions);
                    });
                    let guard = SessionGuard {
                        state: state.clone(),
                        _permit: udp_permit,
                    };
                    let dns = dns.as_ref().map(|dns| (dns.clone(), outgoing.clone()));
                    let header_overhead = if key.0.is_ipv6() { 48 } else { 28 };
                    tasks.spawn(session(LegacySessionArgs {
                        id,
                        key,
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
                        dns,
                        inbound: inbound.clone(),
                    }));
                }
                let payload = Payload::new(datagram.payload, &state);
                if sessions
                    .get(&key)
                    .is_none_or(|entry| entry.sender.try_send(payload).is_err())
                {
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
    // Do not wait for a full response channel while joining its producers.
    drop(replies);
    let drain = async {
        while let Some(result) = dns_tasks.join_next().await {
            if result.is_err() {
                update(&state, |s| s.snapshot.task_panics += 1);
            }
        }
        while let Some(result) = tasks.join_next().await {
            joined(result, &mut sessions, &state);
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
            joined(result, &mut sessions, &state);
        }
    }
}
