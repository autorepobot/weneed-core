// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "udp-relay")]
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(feature = "udp-relay")]
use std::io;
#[cfg(feature = "udp-relay")]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::Host;
use weneed_routing_core::InboundIdentity;
use weneed_platform_net::connection_budget::StreamBudget;
use crate::connection_policy::AdmittedPolicySession;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::hooks::NullMuxObserver;
use crate::raw_server_async_session::select_establishment;
use weneed_stream_transport::sing_mux::TrojanGoSmuxServerSession;
use crate::inbound::InboundServices;
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_handshake::{PendingSocksConnect, SocksReplyVersion};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady};
#[cfg(feature = "udp-relay")]
use crate::socks_session::SocksSessionError;
use crate::trojan_accounts::TrojanAuthenticatedUser;
#[cfg(feature = "udp-relay")]
use crate::trojan_protocol::{Address as TrojanAddress, Destination as TrojanDest, MAX_NATIVE_UDP_PAYLOAD_LEN, UdpDecoder, encode_native_udp_packet};
use crate::trojan_protocol::{Command as TrojanCommand, DecodeStatus, decode_mux_sub_header};
#[cfg(feature = "udp-relay")]
use crate::TcpDispatchError;
#[cfg(feature = "udp-relay")]
use super::carriers::handshake_read_err;
#[cfg(feature = "udp-relay")]
use super::prepare::trojan_dest_to_route_udp;
use super::prepare::{is_forbidden_mux_substream_dest, trojan_addr_to_socks_host, PreparedTrojanInbound};

#[cfg(feature = "udp-relay")]
pub(super) fn route_dest_to_trojan_dest(dest: &weneed_routing_core::Destination) -> TrojanDest {
    let address = match dest.host() {
        Host::Ip(IpAddr::V4(v4)) => TrojanAddress::Ipv4(*v4),
        Host::Ip(IpAddr::V6(v6)) => TrojanAddress::Ipv6(*v6),
        Host::Domain(dom) => {
            TrojanAddress::Domain(dom.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    };
    TrojanDest {
        address,
        port: dest.port(),
    }
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "native Trojan UDP session loop coordinates AdaptiveUdpNatPool, framing, bidirectional I/O, and byte stats"
)]
pub(super) async fn serve_trojan_native_udp_session(
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    initial_prefix: Vec<u8>,
    auth_user: &TrojanAuthenticatedUser,
    rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    verified_peer: Option<SocketAddr>,
    endpoint: &weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    prepared: &PreparedTrojanInbound,
    services: &InboundServices,
    streams: &StreamBudget,
    session_cancel: &CancellationToken,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let source_rewritten = endpoint.is_source_rewritten();
    let local_addr = {
        let addr = endpoint.socket_local();
        (!addr.ip().is_unspecified() || addr.port() != 0).then_some(addr)
    };
    let capture_domain = endpoint.netns_capture_domain();
    let Some(udp_dispatcher) = services.udp_dispatcher.as_ref() else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let nat_plan = prepared.plan.udp_nat();
    let session_permit = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&services.resource_budgets),
        &prepared.tag,
        nat_plan,
    )
    .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut decoder = UdpDecoder::new_native();
    let mut pending_packets = VecDeque::new();
    if !initial_prefix.is_empty() {
        match decoder.push(&initial_prefix) {
            Ok(pkts) => pending_packets.extend(pkts),
            Err(_) => return Err(handshake_read_err(io::ErrorKind::InvalidData)),
        }
    }

    let udp_idle_base = udp_dispatcher
        .effective_udp_idle_timeout(
            Some(&prepared.tag),
            auth_user.control.policy.as_deref(),
            None,
        )
        .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT));
    let (pool, mut reply_rx) = crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
        crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
            Arc::clone(udp_dispatcher),
            Some(Arc::clone(&services.resource_budgets)),
            Some(Arc::clone(&prepared.identity)),
            verified_peer,
            None,
            weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::Trojan,
                    account_id: auth_user.account_id.clone(),
                    name: auth_user.name.clone(),
                },
            ),
            nat_plan,
            session_cancel.clone(),
        )
        .with_dns_hijack(udp_dispatcher.dns_hijack())
        .with_local_addr(local_addr)
        .with_capture_domain(capture_domain)
        .with_establishment_timeout(services.establishment_timeout)
        .with_source_rewritten(source_rewritten)
        .with_max_payload_bytes(MAX_NATIVE_UDP_PAYLOAD_LEN)
        .with_session_permit(session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, None),
    );

    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();
    let mut read_buf = vec![0u8; 16 * 1024];
    let mut termination = AsyncRawSocksSessionTermination::DirectionsClosed;

    // Drain any packets decoded from trailing_prefix first.
    loop {
        while let Some(pkt) = pending_packets.pop_front() {
            if pkt.payload.is_empty() {
                // 0-byte UDP payload is a legal keepalive no-op; never open a flow or close session.
                continue;
            }
            if pkt.payload.len() > MAX_NATIVE_UDP_PAYLOAD_LEN || pkt.destination.port == 0 {
                continue;
            }
            let Ok(route_dst) = trojan_dest_to_route_udp(&pkt.destination) else {
                continue;
            };
            let plen = pkt.payload.len() as u64;
            if let Ok(outcome) = pool.send_to(route_dst, pkt.payload).await
                && !outcome.blocked
            {
                *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
            }
        }

        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = session_cancel.cancelled() => {
                termination = AsyncRawSocksSessionTermination::Cancelled;
                break;
            }
            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            dn = reply_rx.recv() => {
                let Some(reply) = dn else { break };
                let trojan_src = route_dest_to_trojan_dest(&reply.source);
                let Ok(encoded) = encode_native_udp_packet(&trojan_src, &reply.payload) else {
                    continue;
                };
                if wr.write_all(&encoded).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
                *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
            }
            read_res = rd.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = std::mem::take(&mut decoder).finish();
                        break;
                    }
                    Ok(n) => {
                        let Some(chunk) = read_buf.get(..n) else {
                            break;
                        };
                        match decoder.push(chunk) {
                            Ok(pkts) => pending_packets.extend(pkts),
                            Err(_) => break,
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    pool.close().await;
    let _ = wr.shutdown().await;

    let mut all_outbounds: HashSet<usize> = up_totals.keys().copied().collect();
    all_outbounds.extend(down_totals.keys().copied());
    for idx in all_outbounds {
        let up = up_totals.get(&idx).copied().unwrap_or(0);
        let down = down_totals.get(&idx).copied().unwrap_or(0);
        let outbound_tag = services.outbound_tags.get(idx).map(Box::as_ref);
        services.stats.record_bytes(
            Some(&prepared.tag),
            outbound_tag,
            Some(&auth_user.account_id),
            up,
            down,
        );
    }
    Ok(termination)
}

#[allow(
    clippy::too_many_arguments,
    reason = "Trojan-Go smux session accept loop forwards shared session services and limits to each substream"
)]
pub(super) async fn serve_trojan_go_mux_session(
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    auth_user: &TrojanAuthenticatedUser,
    parent_policy: Option<Arc<AdmittedPolicySession>>,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    prepared: &PreparedTrojanInbound,
    services: &InboundServices,
    dispatcher: &dyn NativeTcpDispatcher<Session = RawUploadReady>,
    streams: &StreamBudget,
    session_cancel: &CancellationToken,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let _ = dispatcher;
    let mut session = TrojanGoSmuxServerSession::accept_connection(io, session_cancel.clone());
    let mut sub_tasks = JoinSet::new();
    let per_conn_limit = usize::try_from(services.max_streams_per_connection).unwrap_or(usize::MAX);
    let opening = Arc::new(tokio::sync::Semaphore::new(
        weneed_stream_transport::sing_mux::MAX_PENDING_REQUESTS,
    ));

    loop {
        while sub_tasks.try_join_next().is_some() {}
        let next = tokio::select! {
            biased;
            () = session_cancel.cancelled() => break,
            _ = sub_tasks.join_next(), if !sub_tasks.is_empty() => continue,
            sub = session.accept_stream() => sub,
        };
        let Some(sub) = next else {
            break;
        };
        while sub_tasks.try_join_next().is_some() {}
        if per_conn_limit > 0 && sub_tasks.len() >= per_conn_limit {
            // FramedStream drops its own FIN without spawning another task.
            continue;
        }
        let Ok(opening_slot) = Arc::clone(&opening).try_acquire_owned() else {
            continue;
        };
        let prep = prepared.clone();
        let identity = Arc::clone(&prepared.identity);
        let auth = auth_user.clone();
        let parent_pol = parent_policy.clone();
        let ep = endpoint.clone();
        let tcp_dispatcher = Arc::clone(&services.tcp_dispatcher);
        let registry = Arc::clone(&services.registry);
        #[cfg(feature = "udp-relay")]
        let udp_dispatcher = services.udp_dispatcher.clone();
        let stats = Arc::clone(&services.stats);
        let outbound_tags = Arc::clone(&services.outbound_tags);
        let est_timeout = services.establishment_timeout;
        let resource_budgets = Arc::clone(&services.resource_budgets);
        let st = streams.clone();
        let cancel = session_cancel.clone();
        sub_tasks.spawn(async move {
            Box::pin(handle_trojan_go_mux_substream(
                sub,
                opening_slot,
                prep,
                identity,
                auth,
                parent_pol,
                ep,
                local_addr,
                tcp_dispatcher,
                registry,
                #[cfg(feature = "udp-relay")]
                udp_dispatcher,
                stats,
                outbound_tags,
                est_timeout,
                resource_budgets,
                st,
                cancel,
            ))
            .await;
        });
    }

    session.close();
    if tokio::time::timeout(prepared.shutdown_timeout, async {
        while sub_tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        sub_tasks.abort_all();
        while sub_tasks.join_next().await.is_some() {}
    }

    if session.receive_timed_out() {
        return Err(crate::SocksSessionError::RelayIo {
            direction: crate::SocksRelayDirection::Uplink,
            operation: crate::SocksRelayOperation::Read,
            kind: std::io::ErrorKind::TimedOut,
        }
        .into());
    }
    if session_cancel.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Trojan-Go smux substream handler decodes sub-headers and dispatches both TCP and native UDP relays"
)]
pub(super) async fn handle_trojan_go_mux_substream(
    mut sub: Box<dyn weneed_stream_transport::sing_mux::MuxSubStream>,
    opening_slot: tokio::sync::OwnedSemaphorePermit,
    prep: PreparedTrojanInbound,
    identity: Arc<InboundIdentity>,
    auth: TrojanAuthenticatedUser,
    parent_policy: Option<Arc<AdmittedPolicySession>>,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    tcp_dispatcher: Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    registry: Arc<crate::vless_raw_state::RawRegistry>,
    #[cfg(feature = "udp-relay")] udp_dispatcher: Option<
        Arc<dyn crate::udp_hooks::UdpDispatcher>,
    >,
    stats: crate::stats_hooks::DynStatsCollector,
    outbound_tags: Arc<[Box<str>]>,
    est_timeout: Duration,
    resource_budgets: Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    streams: StreamBudget,
    cancel: CancellationToken,
) {
    let _ = &resource_budgets;
    let verified_peer = endpoint.verified_client();
    let deadline = Instant::now() + est_timeout;
    let mut header_buf = Vec::with_capacity(64);
    let mut chunk = [0u8; 256];
    let (cmd, dest, consumed) = loop {
        match decode_mux_sub_header(&header_buf) {
            Ok(DecodeStatus::Complete {
                value: (cmd, dest),
                consumed,
            }) => break (cmd, dest, consumed),
            Ok(DecodeStatus::NeedMore { .. }) => {}
            Err(_) => return,
        }
        let Ok(n) = select_establishment(sub.read(&mut chunk), Some(deadline), &cancel).await
        else {
            return;
        };
        if n == 0 {
            return;
        }
        let Some(slice) = chunk.get(..n) else {
            return;
        };
        header_buf.extend_from_slice(slice);
        if header_buf.len() > 512 {
            return;
        }
    };
    drop(opening_slot);

    if cmd == TrojanCommand::Mux || is_forbidden_mux_substream_dest(&dest) {
        let _ = sub.shutdown().await;
        return;
    }

    let trailing = header_buf.split_off(consumed);
    let Ok(_stream_permit) = streams.reserve() else {
        let _ = sub.shutdown().await;
        return;
    };
    let admitted_policy = match parent_policy.as_deref() {
        Some(parent) => {
            if let Ok(sub_policy) = parent.try_admit_substream(cancel.clone()) {
                Some(sub_policy)
            } else {
                let _ = sub.shutdown().await;
                return;
            }
        }
        None => {
            if let Ok(policy) = tcp_dispatcher.admit_socks_policy(
                Some(&prep.tag),
                Some((&auth.account_id, &auth.control)),
                verified_peer.map(|p| p.ip()),
            ) {
                policy
            } else {
                let _ = sub.shutdown().await;
                return;
            }
        }
    };

    match cmd {
        TrojanCommand::TcpConnect => {
            if dest.port == 0 {
                let _ = sub.shutdown().await;
                return;
            }
            let pending = PendingSocksConnect::for_inbound(
                trojan_addr_to_socks_host(&dest.address),
                dest.port,
                Vec::new(),
                Some(Arc::clone(&identity)),
                weneed_routing_core::InboundPrincipal::authenticated(
                    weneed_routing_core::OwnedInboundUser::Account {
                        protocol: weneed_routing_core::AccountProtocol::Trojan,
                        account_id: auth.account_id.clone(),
                        name: auth.name.clone(),
                    },
                ),
            )
            .with_endpoint_context(endpoint);
            if !tcp_dispatcher.accepts_target(pending.host()) {
                let _ = sub.shutdown().await;
                return;
            }
            let mut precheck_hijack = false;
            match tcp_dispatcher.precheck_static_route(&pending, verified_peer, &cancel) {
                Ok(()) => {}
                Err(crate::TcpDispatchError::DnsIntercept)
                    if tcp_dispatcher.dns_hijack().is_some() =>
                {
                    precheck_hijack = true;
                }
                Err(_) => {
                    let _ = sub.shutdown().await;
                    return;
                }
            }
            let (mut cr, mut cw) = tokio::io::split(sub);
            if precheck_hijack {
                let _admitted = admitted_policy;
                let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
                    tcp_dispatcher.dns_hijack(),
                    identity,
                    &pending,
                    verified_peer,
                    None,
                    &mut cr,
                    &mut cw,
                    trailing,
                    &cancel,
                )
                .await;
                let _ = cw.shutdown().await;
                return;
            }
            let reg_guard = registry.register();
            let mut sniff_source =
                crate::native_socks_transport::BufferedStreamSniffSource::new(&mut cr, trailing);
            let outcome = tcp_dispatcher
                .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
                    pending: &pending,
                    session_id: Some(reg_guard.id()),
                    deadline,
                    cancel: &cancel,
                    scope: None,
                    source: verified_peer,
                    sniff_source: Some(&mut sniff_source),
                    report_route_drop: true,
                })
                .await;
            let (init_payload, sniff_protocol) = sniff_source.into_parts();
            let ready = match outcome {
                Ok(NativeDispatch::UploadReady(ready)) => ready,
                Err(crate::TcpDispatchError::DnsIntercept)
                    if tcp_dispatcher.dns_hijack().is_some() =>
                {
                    let _admitted = admitted_policy;
                    let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
                        tcp_dispatcher.dns_hijack(),
                        identity,
                        &pending,
                        verified_peer,
                        sniff_protocol,
                        &mut cr,
                        &mut cw,
                        init_payload,
                        &cancel,
                    )
                    .await;
                    drop(reg_guard);
                    let _ = cw.shutdown().await;
                    return;
                }
                _ => {
                    drop(reg_guard);
                    let _ = cw.shutdown().await;
                    return;
                }
            };
            let selected_outbound = ready.selected_outbound_index();
            let timeouts = tcp_dispatcher
                .effective_stream_timeouts(
                    Some(&prep.tag),
                    auth.control.policy.as_deref(),
                    selected_outbound,
                )
                .map(|timeouts| {
                    timeouts.with_live_counters(tcp_dispatcher.live_conn_counters(Some(reg_guard.id())))
                });
            let guarded = ready.with_policy_guard(admitted_policy, timeouts);
            let mut rep = AsyncRawSocksSessionReport::new_report();
            let obs = NullMuxObserver;
            let _ = Box::pin(guarded.serve_ready_split_io(
                &mut cr,
                &mut cw,
                local_addr,
                init_payload,
                SocksReplyVersion::V5,
                true,
                deadline,
                Instant::now(),
                &cancel,
                &obs,
                &mut rep,
            ))
            .await;
            drop(reg_guard);
            let outbound_tag = selected_outbound.and_then(|idx| outbound_tags.get(idx).map(Box::as_ref));
            let counters = rep.counters_mut();
            stats.record_bytes(
                Some(&prep.tag),
                outbound_tag,
                Some(&auth.account_id),
                counters.uplink.committed_bytes,
                counters.downlink.committed_bytes,
            );
        }
        TrojanCommand::UdpAssociate => {
            #[cfg(not(feature = "udp-relay"))]
            {
                let _ = (trailing, sub.shutdown().await);
            }
            #[cfg(feature = "udp-relay")]
            {
                if !prep.plan.udp_relay() {
                    let _ = sub.shutdown().await;
                    return;
                }
                let Some(udp_disp) = udp_dispatcher.as_ref() else {
                    let _ = sub.shutdown().await;
                    return;
                };
                let nat_plan = prep.plan.udp_nat();
                let Ok(session_permit) =
                    crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
                        Some(&resource_budgets),
                        &prep.tag,
                        nat_plan,
                    )
                else {
                    let _ = sub.shutdown().await;
                    return;
                };
                let (mut rd, mut wr) = tokio::io::split(sub);
                let mut decoder = UdpDecoder::new_native();
                let mut pending_pkts = VecDeque::new();
                if !trailing.is_empty() {
                    let Ok(pkts) = decoder.push(&trailing) else {
                        let _ = wr.shutdown().await;
                        return;
                    };
                    pending_pkts.extend(pkts);
                }
                let capture_domain = endpoint.netns_capture_domain();
                let policy_guard = admitted_policy;
                let policy_watch = policy_guard.as_ref().map(AdmittedPolicySession::watch);
                let rate_limiter = policy_guard
                    .as_ref()
                    .and_then(|p| p.rate_limiter().cloned());
                let udp_idle_base = udp_disp
                    .effective_udp_idle_timeout(
                        Some(&prep.tag),
                        auth.control.policy.as_deref(),
                        None,
                    )
                    .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT));
                let (pool, mut reply_rx) = crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
                    crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
                        Arc::clone(udp_disp),
                        Some(Arc::clone(&resource_budgets)),
                        Some(Arc::clone(&identity)),
                        verified_peer,
                        None,
                        weneed_routing_core::InboundPrincipal::authenticated(
                            weneed_routing_core::OwnedInboundUser::Account {
                                protocol: weneed_routing_core::AccountProtocol::Trojan,
                                account_id: auth.account_id.clone(),
                                name: auth.name.clone(),
                            },
                        ),
                        nat_plan,
                        cancel.clone(),
                    )
                    .with_dns_hijack(udp_disp.dns_hijack())
                    .with_local_addr(Some(local_addr))
                    .with_capture_domain(capture_domain)
                    .with_establishment_timeout(est_timeout)
                    .with_source_rewritten(endpoint.is_source_rewritten())
                    .with_max_payload_bytes(MAX_NATIVE_UDP_PAYLOAD_LEN)
                    .with_session_permit(session_permit)
                    .with_rate_limiter(rate_limiter)
                    .with_udp_idle_policy(udp_idle_base, None),
                );
                let mut up_totals: HashMap<usize, u64> = HashMap::new();
                let mut down_totals: HashMap<usize, u64> = HashMap::new();
                let mut rbuf = vec![0u8; 16 * 1024];

                loop {
                    while let Some(pkt) = pending_pkts.pop_front() {
                        if pkt.payload.is_empty()
                            || pkt.payload.len() > MAX_NATIVE_UDP_PAYLOAD_LEN
                            || pkt.destination.port == 0
                        {
                            continue;
                        }
                        let Ok(route_dst) = trojan_dest_to_route_udp(&pkt.destination) else {
                            continue;
                        };
                        let plen = pkt.payload.len() as u64;
                        if let Ok(outcome) = pool.send_to(route_dst, pkt.payload).await
                            && !outcome.blocked
                        {
                            *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                        }
                    }

                    let idle_deadline = pool.next_policy_idle_deadline();
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break,
                        () = async {
                            match &policy_watch {
                                Some(w) => w.wait_cancelled_or_expired().await,
                                None => std::future::pending().await,
                            }
                        } => break,
                        () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                            pool.evict_idle_by_policy().await;
                            if pool.is_session_idle_expired() {
                                break;
                            }
                        }
                        dn = reply_rx.recv() => {
                            let Some(reply) = dn else { break };
                            let trojan_src = route_dest_to_trojan_dest(&reply.source);
                            let Ok(encoded) = encode_native_udp_packet(&trojan_src, &reply.payload) else {
                                continue;
                            };
                            if wr.write_all(&encoded).await.is_err() || wr.flush().await.is_err() {
                                break;
                            }
                            *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
                        }
                        read_res = rd.read(&mut rbuf) => {
                            match read_res {
                                Ok(0) => {
                                    let _ = std::mem::take(&mut decoder).finish();
                                    break;
                                }
                                Ok(n) => {
                                    let Some(chunk) = rbuf.get(..n) else {
                                        break;
                                    };
                                    match decoder.push(chunk) {
                                        Ok(pkts) => pending_pkts.extend(pkts),
                                        Err(_) => break,
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                pool.close().await;
                let _ = wr.shutdown().await;

                let mut all_outbounds: HashSet<usize> = up_totals.keys().copied().collect();
                all_outbounds.extend(down_totals.keys().copied());
                for idx in all_outbounds {
                    let up = up_totals.get(&idx).copied().unwrap_or(0);
                    let down = down_totals.get(&idx).copied().unwrap_or(0);
                    let outbound_tag = outbound_tags.get(idx).map(Box::as_ref);
                    stats.record_bytes(
                        Some(&prep.tag),
                        outbound_tag,
                        Some(&auth.account_id),
                        up,
                        down,
                    );
                }
            }
        }
        TrojanCommand::Mux | TrojanCommand::VisionTcp | TrojanCommand::VisionXudp => {}
    }
}

#[cfg(test)]
mod trojan_udp_mux_edge_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn trojan_go_mux_carrier_and_substreams_enforce_max_user_connections_without_self_lock() {
        let json = r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "profiles": {
                        "one": { "maxUserConnections": 1 }
                    }
                }
            },
            "inbound": [{
                "tag": "trojan-a15",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18443},
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111", "policy": "one"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let enforcer = Arc::new(crate::PolicyEnforcer::new(
            parsed.connection_policy().clone(),
            Arc::new(weneed_platform_net::NtpClock::new(false)),
        ));
        let control = weneed_config_adapter::NativeAccountControl {
            policy: Some(Box::from("one")),
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
        };
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

        // Carrier session admits via `admit_carrier_session` (0 counted slots consumed).
        let parent_policy = Arc::new(
            enforcer
                .admit_carrier_session("trojan-a15", None, Some(("trojan-u1", &control)), Some(ip))
                .expect("Trojan smux carrier must admit without consuming connection slot"),
        );
        let sub1 = parent_policy
            .try_admit_substream(CancellationToken::new())
            .expect("first Trojan smux substream under maxUserConnections=1 must succeed");
        assert!(
            parent_policy
                .try_admit_substream(CancellationToken::new())
                .is_err(),
            "second concurrent Trojan smux substream must be rejected under maxUserConnections=1"
        );
        drop(sub1);
        let _sub2 = parent_policy
            .try_admit_substream(CancellationToken::new())
            .expect("subsequent Trojan smux substream after close must succeed");
    }
}
