// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "udp-relay")]
use std::collections::{HashMap, VecDeque};
use std::io;
#[cfg(feature = "udp-relay")]
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(feature = "udp-relay")]
use std::time::{Duration, Instant};
#[cfg(feature = "udp-relay")]
use tokio::io::{AsyncReadExt, DuplexStream};
#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
#[cfg(feature = "udp-relay")]
use tokio::task::JoinSet;
use weneed_config_adapter::InboundAccessControl;
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::ShadowsocksMethod;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::{Destination, Host, Network};
#[cfg(feature = "udp-relay")]
use crate::anytls_uot::{TokioUotIo, UotAsyncWrite as _, UotLengthReader, UotMultiReader, decode_socks5_addr_async, encode_addr_parser_dest};
#[cfg(feature = "udp-relay")]
use weneed_platform_net::connection_budget::StreamBudget;
#[cfg(feature = "udp-relay")]
use crate::connection_policy::AdmittedPolicySession;
#[cfg(feature = "udp-relay")]
use crate::shadowsocks_accounts::ShadowsocksAuthenticatedAccount;
#[cfg(feature = "udp-relay")]
use crate::shadowsocks_udp::{ServerUdpDecodeOutcome, decode_server_udp_packet, encode_server_udp_reply};
use crate::inbound::InboundServices;
#[cfg(feature = "udp-relay")]
use crate::socks_async_session::AsyncSocksSessionError;
#[cfg(feature = "udp-relay")]
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination;
#[cfg(feature = "udp-relay")]
use crate::socks_session::SocksSessionError;
#[cfg(feature = "udp-relay")]
use crate::stats_hooks::NewConnectionMetadata;
#[cfg(feature = "udp-relay")]
use crate::TcpDispatchError;
#[cfg(feature = "udp-relay")]
use super::prepare::{MAX_UDP_PACKET_LEN, SS_NAT_CAP, address_plan_to_host};
#[cfg(feature = "udp-relay")]
use super::carriers::handshake_read_err;
#[cfg(feature = "udp-relay")]
use super::wire_tcp::spawn_ss_revocation_watcher;
use super::prepare::PreparedShadowsocksInbound;

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "sing-UoT v1/v2 stream handler coordinates connected and multi-target adaptive NAT paths"
)]
pub(super) async fn serve_shadowsocks_uot_stream(
    duplex: DuplexStream,
    is_v2: bool,
    auth_user: &ShadowsocksAuthenticatedAccount,
    rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    verified_peer: Option<SocketAddr>,
    endpoint: &weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    prepared: &PreparedShadowsocksInbound,
    services: &InboundServices,
    streams: &StreamBudget,
    cancel: &CancellationToken,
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
    let (mut rd, wr) = tokio::io::split(duplex);
    let mut uot_wr = TokioUotIo(wr);

    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();

    if is_v2 {
        let mut is_connect_buf = [0u8; 1];
        if rd.read_exact(&mut is_connect_buf).await.is_err() {
            return Err(handshake_read_err(io::ErrorKind::UnexpectedEof));
        }
        if is_connect_buf[0] == 0x01 {
            let _udp_session_permit = session_permit;
            let Ok(mut target) = decode_socks5_addr_async(&mut rd).await else {
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            };
            if target.port() == 0 {
                return Err(handshake_read_err(io::ErrorKind::InvalidInput));
            }
            if let Host::Domain(dom) = target.host()
                && let Ok(ip) = dom.as_str().parse::<IpAddr>()
            {
                target = Destination::new(Network::Udp, Host::Ip(ip.to_canonical()), target.port());
            }
            let open_dl = Instant::now() + services.establishment_timeout;
            let target_port = target.port();
            let open = match udp_dispatcher
                .open_destination(
                    crate::udp_hooks::UdpDestinationOpenRequest {
                        logical: target,
                        deadline: open_dl,
                        scope: None,
                        source: verified_peer,
                        inbound: Some(Arc::clone(&prepared.identity)),
                        origin: crate::udp_hooks::UdpDestinationOrigin::Inbound {
                            unassigned_host: false,
                        },
                        principal: weneed_routing_core::InboundPrincipal::authenticated(
                            weneed_routing_core::OwnedInboundUser::Account {
                                protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                                account_id: auth_user.account_id.clone(),
                                name: auth_user.name.clone(),
                            },
                        ),
                        initial_payload: None,
                        dscp: None,
                    },
                    cancel,
                )
                .await
            {
                Ok(o) => o,
                Err(crate::udp_hooks::UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept))
                    if udp_dispatcher.dns_hijack().is_some() =>
                {
                    let user = weneed_routing_core::InboundPrincipal::authenticated(
                        weneed_routing_core::OwnedInboundUser::Account {
                            protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                            account_id: auth_user.account_id.clone(),
                            name: auth_user.name.clone(),
                        },
                    );
                    match crate::udp_hooks::UdpConnection::open_dns_hijack(
                        udp_dispatcher.dns_hijack(),
                        crate::udp_hooks::UdpDnsHijackRequest {
                            identity: Arc::clone(&prepared.identity),
                            source: verified_peer,
                            target_port,
                            source_rewritten,
                            principal: &user,
                            capture_domain,
                        },
                        cancel.clone(),
                    ) {
                        Ok(o) => o,
                        Err(_) => return Ok(AsyncRawSocksSessionTermination::Blocked),
                    }
                }
                Err(_) => return Ok(AsyncRawSocksSessionTermination::Blocked),
            };
            let outbound_idx = open.outbound_index;
            let Some(conn) = open.connection else {
                return Ok(AsyncRawSocksSessionTermination::Blocked);
            };
            let _perm = open.stream;
            let (mut r, mut w) = conn.split();
            let mut uot_rd = UotLengthReader::new(TokioUotIo(rd));
            let mut up_bytes = 0u64;
            let mut dn_bytes = 0u64;
            let udp_idle = udp_dispatcher
                .effective_udp_idle_timeout(
                    Some(&prepared.tag),
                    auth_user.control.policy.as_deref(),
                    Some(outbound_idx),
                )
                .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT));
            let mut last_active = tokio::time::Instant::now();
            loop {
                let idle_deadline = udp_idle.map(|d| last_active + d);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = crate::connection_policy::sleep_until_optional(idle_deadline) => break,
                    pkt = uot_rd.recv() => match pkt {
                        Ok(data) => {
                            if let Some(limiter) = rate_limiter.as_ref()
                                && limiter.try_consume_udp_upload(data.len()).is_err()
                            {
                                continue;
                            }
                            if w.send(&data).await.is_err() {
                                break;
                            }
                            last_active = tokio::time::Instant::now();
                            up_bytes += data.len() as u64;
                        }
                        Err(_) => break,
                    },
                    dn = r.recv() => match dn {
                        Ok(data) => {
                            if let Some(limiter) = rate_limiter.as_ref()
                                && limiter.try_consume_udp_download(data.len()).is_err()
                            {
                                continue;
                            }
                            let Ok(len) = u16::try_from(data.len()) else { break };
                            let mut framed = Vec::with_capacity(2 + data.len());
                            framed.extend_from_slice(&len.to_be_bytes());
                            framed.extend_from_slice(&data);
                            if uot_wr.uot_write_all(&framed).await.is_err() {
                                break;
                            }
                            last_active = tokio::time::Instant::now();
                            dn_bytes += data.len() as u64;
                        }
                        Err(_) => break,
                    }
                }
            }
            let _ = uot_wr.uot_close().await;
            let outbound_tag = services.outbound_tags.get(outbound_idx).map(Box::as_ref);
            services.stats.record_bytes(
                Some(&prepared.tag),
                outbound_tag,
                Some(&auth_user.account_id),
                up_bytes,
                dn_bytes,
            );
            return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
        } else if is_connect_buf[0] == 0x00 {
            // UoT v2 non-connect (`isConnect == 0`): drain SOCKS5 destination header before AddrParser packets.
            if decode_socks5_addr_async(&mut rd).await.is_err() {
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
        } else {
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        }
    }

    // UoT v1 or UoT v2 non-connect multi-destination mode via shared AdaptiveUdpNatPool.
    let mut uot_rd = UotMultiReader::new(TokioUotIo(rd));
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
                    protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                    account_id: auth_user.account_id.clone(),
                    name: auth_user.name.clone(),
                },
            ),
            nat_plan,
            cancel.clone(),
        )
        .with_dns_hijack(udp_dispatcher.dns_hijack())
        .with_local_addr(local_addr)
        .with_capture_domain(capture_domain)
        .with_establishment_timeout(services.establishment_timeout)
        .with_source_rewritten(source_rewritten)
        .with_session_permit(session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, None),
    );

    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            dn = reply_rx.recv() => {
                let Some(reply) = dn else { break };
                *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
                let mut framed = Vec::with_capacity(64 + 2 + reply.payload.len());
                if encode_addr_parser_dest(&mut framed, &reply.source).is_err() {
                    continue;
                }
                let Ok(len) = u16::try_from(reply.payload.len()) else { continue };
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(&reply.payload);
                if uot_wr.uot_write_all(&framed).await.is_err() {
                    break;
                }
            }
            pkt = uot_rd.recv() => {
                let Ok((mut dst, data)) = pkt else { break };
                if dst.port() == 0 {
                    continue;
                }
                if let Host::Domain(dom) = dst.host()
                    && let Ok(ip) = dom.as_str().parse::<IpAddr>()
                {
                    dst = Destination::new(Network::Udp, Host::Ip(ip.to_canonical()), dst.port());
                }
                let plen = data.len() as u64;
                if let Ok(outcome) = pool.send_to(dst, data).await
                    && !outcome.blocked
                {
                    *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                }
            }
        }
    }

    pool.close().await;
    let _ = uot_wr.uot_close().await;

    let mut all_outbounds: std::collections::HashSet<usize> = up_totals.keys().copied().collect();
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
    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
}

#[cfg(feature = "udp-relay")]
#[derive(Clone, Eq, PartialEq, Hash)]
struct BareAdaptiveSessionKey {
    peer: SocketAddr,
    account_id: Box<str>,
    client_session_id: [u8; 8],
}

#[cfg(feature = "udp-relay")]
struct BareAdaptiveSessionEntry {
    account_id: Box<str>,
    tx: mpsc::Sender<(Destination, Vec<u8>)>,
    pool: Arc<crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool>,
    cancel: CancellationToken,
}

#[cfg(feature = "udp-relay")]
#[derive(Clone, Eq, PartialEq, Hash)]
struct BareRelaySessionKey {
    peer: SocketAddr,
    destination_account_id: Box<str>,
}

#[cfg(feature = "udp-relay")]
struct BareRelaySessionEntry {
    account_id: Box<str>,
    tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
    _permit: weneed_platform_net::connection_budget::ConnectionPermit,
}

/// Runs bare native UDP listener for `protocol: "shadowsocks"`.
///
/// # Errors
/// Returns an `io::Error` if `udp-relay` is disabled, the UDP dispatcher is unavailable, socket
/// configuration fails, or receiving datagrams fails with a fatal socket error.
#[allow(
    clippy::too_many_lines,
    reason = "bare Shadowsocks UDP listener manages direct NAT and SIP023 relay session tables in one event loop"
)]
pub async fn run_shadowsocks_bare_udp_listener(
    std_sock: std::net::UdpSocket,
    access_control: Option<Arc<InboundAccessControl>>,
    prepared: Arc<PreparedShadowsocksInbound>,
    services: Arc<InboundServices>,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) -> io::Result<()> {
    #[cfg(not(feature = "udp-relay"))]
    {
        drop((std_sock, access_control, prepared, services, accept_stop, stop));
        Err(io::Error::other(
            "Shadowsocks bare UDP listener requires the UDP relay dispatcher",
        ))
    }
    #[cfg(feature = "udp-relay")]
    {
        let Some(udp_dispatcher) = services.udp_dispatcher.as_ref() else {
            return Err(io::Error::other("Shadowsocks bare UDP dispatcher unavailable"));
        };
        std_sock.set_nonblocking(true)?;
        let socket = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
        let method = prepared.runtime.method();
        let nat_plan = prepared.plan.udp_nat();
        let mut adaptive_sessions: HashMap<BareAdaptiveSessionKey, BareAdaptiveSessionEntry> =
            HashMap::new();
        let mut adaptive_order: VecDeque<BareAdaptiveSessionKey> = VecDeque::new();
        let mut relay_sessions: HashMap<BareRelaySessionKey, BareRelaySessionEntry> =
            HashMap::new();
        let mut relay_order: VecDeque<BareRelaySessionKey> = VecDeque::new();
        let mut nat_tasks = JoinSet::new();
        let workers_stop = CancellationToken::new();
        let mut sweep = tokio::time::interval(Duration::from_secs(30));
        let mut recv_buf = vec![0u8; MAX_UDP_PACKET_LEN + 2048];
        let dispatcher = services.tcp_dispatcher.as_ref();

        let outcome = loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break Ok(()),
                joined = nat_tasks.join_next(), if !nat_tasks.is_empty() => {
                    let _ = joined;
                    adaptive_sessions.retain(|_, e| !e.tx.is_closed() && !e.cancel.is_cancelled());
                    relay_sessions.retain(|_, e| !e.tx.is_closed() && !e.cancel.is_cancelled());
                }
                _ = sweep.tick() => {
                    adaptive_sessions.retain(|_, e| {
                        let alive = !e.tx.is_closed()
                            && !e.cancel.is_cancelled()
                            && !e.pool.is_session_idle_expired()
                            && prepared.runtime.is_user_still_active(&e.account_id);
                        if !alive {
                            e.cancel.cancel();
                        }
                        alive
                    });
                    relay_sessions.retain(|_, e| {
                        let alive = !e.tx.is_closed()
                            && !e.cancel.is_cancelled()
                            && prepared.runtime.is_user_still_active(&e.account_id);
                        if !alive {
                            e.cancel.cancel();
                        }
                        alive
                    });
                }
                pkt = socket.recv_from(&mut recv_buf) => {
                    let (len, peer) = match pkt {
                        Ok(v) => v,
                        Err(err) if matches!(err.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                        Err(err) => break Err(err),
                    };
                    if access_control.as_ref().is_some_and(|acl| !acl.allows(peer.ip())) {
                        continue;
                    }
                    let legacy_candidates = if method.is_legacy_aead() || method == ShadowsocksMethod::None || !prepared.runtime.is_eih_multi_user() {
                        prepared.runtime.active_candidates()
                    } else {
                        Vec::new()
                    };
                    let server_psk = prepared.runtime.server_psk();
                    let eih_lookup = prepared
                        .runtime
                        .is_eih_multi_user()
                        .then_some(&prepared.runtime as &dyn crate::shadowsocks_stream::ServerEihLookup);
                    let relay_lookup = prepared
                        .runtime
                        .is_relay()
                        .then_some(&prepared.runtime as &dyn crate::shadowsocks_stream::ServerRelayLookup);

                    let Some(datagram) = recv_buf.get(..len) else {
                        continue;
                    };
                    let Ok(outcome) = decode_server_udp_packet(
                        peer,
                        datagram,
                        method,
                        &legacy_candidates,
                        server_psk.as_ref().map(|z| z.as_slice()),
                        eih_lookup,
                        relay_lookup,
                        prepared.runtime.udp_windows(),
                        prepared.runtime.legacy_bloom(),
                        prepared.runtime.legacy_udp_guard(),
                        prepared.runtime.clock(),
                    ) else {
                        continue;
                    };

                    match outcome {
                        ServerUdpDecodeOutcome::SessionPacket {
                            account_id,
                            user_key,
                            client_session_id,
                            target,
                            payload,
                        } => {
                            if target.destination.port() == 0 {
                                continue;
                            }
                            let Some(auth_user) = prepared.runtime.authenticate_by_account_id(&account_id) else {
                                continue;
                            };
                            let sess_key = BareAdaptiveSessionKey {
                                peer,
                                account_id: account_id.clone(),
                                client_session_id,
                            };
                            if let Some(entry) = adaptive_sessions.get_mut(&sess_key) {
                                if !prepared.runtime.is_user_still_active(&entry.account_id) || entry.cancel.is_cancelled() {
                                    entry.cancel.cancel();
                                    adaptive_sessions.remove(&sess_key);
                                } else {
                                    let _ = entry.tx.try_send((target.destination, payload));
                                    continue;
                                }
                            }

                            let Some(activity) = services.registry.admit_ingress(&accept_stop) else {
                                continue;
                            };
                            let Ok(session_permit) =
                                crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
                                    Some(&services.resource_budgets),
                                    &prepared.tag,
                                    nat_plan,
                                )
                            else {
                                continue;
                            };
                            let Ok(admitted_policy) = dispatcher.admit_socks_policy(
                                Some(&prepared.tag),
                                Some((&auth_user.account_id, &auth_user.control)),
                                Some(peer.ip()),
                            ) else {
                                continue;
                            };
                            let sess_cancel = CancellationToken::new();
                            let stats_kick = CancellationToken::new();
                            let watcher_stop = CancellationToken::new();
                            let policy_watch = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
                            let expires_dur = auth_user.control.expires_at_unix_ms.map(|exp_ms| {
                                let now_ms = prepared.runtime.now_unix_ms();
                                Duration::from_millis(
                                    u64::try_from(exp_ms.saturating_sub(now_ms).max(0)).unwrap_or(0),
                                )
                            });
                            let local_addr = socket.local_addr().ok();
                            let capture_domain = services
                                .table.config()
                                .inbounds()
                                .iter()
                                .find(|h| h.tag() == prepared.tag.as_ref())
                                .and_then(|h| h.socket_options().netns.as_deref())
                                .and_then(weneed_stream_transport::proxy_protocol::format_netns_capture_domain);
                            let rate_limiter = admitted_policy
                                .as_ref()
                                .and_then(|p| p.rate_limiter().cloned());
                            let udp_idle_base = dispatcher
                                .effective_stream_timeouts(
                                    Some(&prepared.tag),
                                    auth_user.control.policy.as_deref(),
                                    None,
                                )
                                .map_or(
                                    Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
                                    |t| t.udp_idle,
                                );
                            let (pool, mut reply_rx) =
                                crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
                                    crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
                                        Arc::clone(udp_dispatcher),
                                        Some(Arc::clone(&services.resource_budgets)),
                                        Some(Arc::clone(&prepared.identity)),
                                        Some(peer),
                                        None,
                                        weneed_routing_core::InboundPrincipal::authenticated(
                                            weneed_routing_core::OwnedInboundUser::Account {
                                                protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                                                account_id: auth_user.account_id.clone(),
                                                name: auth_user.name.clone(),
                                            },
                                        ),
                                        nat_plan,
                                        sess_cancel.clone(),
                                    )
                                    .with_dns_hijack(udp_dispatcher.dns_hijack())
                                    .with_local_addr(local_addr)
                                    .with_source_rewritten(false)
                                    .with_capture_domain(capture_domain)
                                    .with_establishment_timeout(prepared.establishment_timeout)
                                    .with_max_payload_bytes(MAX_UDP_PACKET_LEN)
                                    .with_session_permit(session_permit)
                                    .with_rate_limiter(rate_limiter)
                                    .with_udp_idle_policy(udp_idle_base, None),
                                );
                            let active_conn = services.stats.open_connection_with_cancel(
                                NewConnectionMetadata {
                                    inbound_tag: Some(prepared.tag.clone()),
                                    outbound_tag: None,
                                    network: "shadowsocks-udp",
                                    source: Some(peer),
                                    target: crate::stats_hooks::format_destination(&target.destination).into_boxed_str(),
                                    account_id: Some(account_id.clone()),
                                    account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
                                    matched_asn: None,
                                },
                                Some(stats_kick.clone()),
                            );
                            let watcher_handle = spawn_ss_revocation_watcher(
                                workers_stop.clone(),
                                auth_user.cancel.clone(),
                                stats_kick,
                                policy_watch,
                                expires_dur,
                                sess_cancel.clone(),
                                watcher_stop.clone(),
                            );
                            let (tx, mut rx) = mpsc::channel::<(Destination, Vec<u8>)>(64);
                            if nat_plan.max_sessions.is_none()
                                && adaptive_sessions.len() >= SS_NAT_CAP
                                && let Some(old_k) = adaptive_order.pop_front()
                                && let Some(old_e) = adaptive_sessions.remove(&old_k)
                            {
                                old_e.cancel.cancel();
                            }
                            adaptive_order.push_back(sess_key.clone());
                            adaptive_sessions.insert(
                                sess_key,
                                BareAdaptiveSessionEntry {
                                    account_id: account_id.clone(),
                                    tx: tx.clone(),
                                    pool: Arc::clone(&pool),
                                    cancel: sess_cancel.clone(),
                                },
                            );

                            let _ = tx.try_send((target.destination, payload));
                            let sock_c = Arc::clone(&socket);
                            let prep_c = Arc::clone(&prepared);
                            let svcs_c = Arc::clone(&services);
                            let aid_c = account_id.clone();
                            let ukey_c = user_key;
                            let c_task = sess_cancel;

                            nat_tasks.spawn(async move {
                                let _activity = activity;
                                let _active = active_conn;
                                let _pol = admitted_policy;
                                loop {
                                    let idle_deadline = pool.next_policy_idle_deadline();
                                    tokio::select! {
                                        biased;
                                        () = c_task.cancelled() => break,
                                        () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                                            pool.evict_idle_by_policy().await;
                                            if pool.is_session_idle_expired() {
                                                break;
                                            }
                                        }
                                        up = rx.recv() => {
                                            let Some((dst, p)) = up else { break };
                                            let plen = p.len() as u64;
                                            if let Ok(outcome) = pool.send_to(dst, p).await
                                                && !outcome.blocked
                                            {
                                                svcs_c.stats.record_bytes(
                                                    Some(&prep_c.tag),
                                                    svcs_c.outbound_tags.get(outcome.outbound_index).map(Box::as_ref),
                                                    Some(&aid_c),
                                                    plen,
                                                    0,
                                                );
                                            }
                                        }
                                        dn = reply_rx.recv() => {
                                            let Some(reply) = dn else { break };
                                            let Ok(wire) = encode_server_udp_reply(
                                                prep_c.runtime.method(),
                                                &ukey_c,
                                                client_session_id,
                                                prep_c.runtime.udp_windows(),
                                                &reply.source,
                                                &reply.payload,
                                                prep_c.runtime.clock(),
                                            ) else {
                                                continue;
                                            };
                                            let _ = sock_c.send_to(&wire, peer).await;
                                            svcs_c.stats.record_bytes(
                                                Some(&prep_c.tag),
                                                svcs_c.outbound_tags.get(reply.outbound_index).map(Box::as_ref),
                                                Some(&aid_c),
                                                0,
                                                reply.payload.len() as u64,
                                            );
                                        }
                                    }
                                }
                                pool.close().await;
                                watcher_stop.cancel();
                                let _ = watcher_handle.await;
                            });
                        }
                        ServerUdpDecodeOutcome::RelayForward {
                            destination_account_id,
                            destination_name,
                            forward_address,
                            forward_port,
                            forwarded_wire_packet,
                        } => {
                            let Some(auth_user) = prepared
                                .runtime
                                .authenticate_by_account_id(&destination_account_id)
                            else {
                                continue;
                            };
                            let relay_key = BareRelaySessionKey {
                                peer,
                                destination_account_id: destination_account_id.clone(),
                            };
                            if let Some(entry) = relay_sessions.get_mut(&relay_key) {
                                if !prepared.runtime.is_user_still_active(&entry.account_id) || entry.cancel.is_cancelled() {
                                    entry.cancel.cancel();
                                    relay_sessions.remove(&relay_key);
                                } else {
                                    let _ = entry.tx.try_send(forwarded_wire_packet);
                                    continue;
                                }
                            }
                            let Some(activity) = services.registry.admit_ingress(&accept_stop) else {
                                continue;
                            };
                            let Some(relay_permit) = services.resource_budgets.reserve_udp_session() else {
                                continue;
                            };
                            let Ok(admitted_policy) = dispatcher.admit_socks_policy(
                                Some(&prepared.tag),
                                Some((&auth_user.account_id, &auth_user.control)),
                                Some(peer.ip()),
                            ) else {
                                continue;
                            };
                            let sess_cancel = CancellationToken::new();
                            let stats_kick = CancellationToken::new();
                            let watcher_stop = CancellationToken::new();
                            let policy_watch = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
                            let expires_dur = auth_user.control.expires_at_unix_ms.map(|exp_ms| {
                                let now_ms = prepared.runtime.now_unix_ms();
                                Duration::from_millis(
                                    u64::try_from(exp_ms.saturating_sub(now_ms).max(0)).unwrap_or(0),
                                )
                            });
                            let Some(next_host) = address_plan_to_host(&forward_address) else {
                                continue;
                            };
                            let next_dest = Destination::new(
                                Network::Udp,
                                next_host,
                                forward_port,
                            );
                            let open_dl = Instant::now() + prepared.establishment_timeout;
                            let Ok(open) = udp_dispatcher
                                .open_destination(
                                    crate::udp_hooks::UdpDestinationOpenRequest {
                                        logical: next_dest.clone(),
                                        deadline: open_dl,
                                        scope: None,
                                        source: Some(peer),
                                        inbound: Some(Arc::clone(&prepared.identity)),
                                        origin: crate::udp_hooks::UdpDestinationOrigin::Inbound { unassigned_host: false },
                                        principal: weneed_routing_core::InboundPrincipal::authenticated(
                                            weneed_routing_core::OwnedInboundUser::Account {
                                                protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                                                account_id: destination_account_id.clone(),
                                                name: destination_name,
                                            },
                                        ),
                                        initial_payload: None,
                                        dscp: None,
                                    },
                                    &sess_cancel,
                                )
                                .await
                            else {
                                continue;
                            };
                            let outbound_idx = open.outbound_index;
                            let Some(conn) = open.connection else {
                                continue;
                            };
                            let active_conn = services.stats.open_connection_with_cancel(
                                NewConnectionMetadata {
                                    inbound_tag: Some(prepared.tag.clone()),
                                    outbound_tag: services.outbound_tags.get(outbound_idx).cloned(),
                                    network: "shadowsocks-relay-udp",
                                    source: Some(peer),
                                    target: crate::stats_hooks::format_destination(&next_dest).into_boxed_str(),
                                    account_id: Some(destination_account_id.clone()),
                                    account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
                                    matched_asn: None,
                                },
                                Some(stats_kick.clone()),
                            );
                            let watcher_handle = spawn_ss_revocation_watcher(
                                workers_stop.clone(),
                                auth_user.cancel.clone(),
                                stats_kick,
                                policy_watch,
                                expires_dur,
                                sess_cancel.clone(),
                                watcher_stop.clone(),
                            );
                            let (mut r, mut w) = conn.split();
                            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                            if relay_sessions.len() >= SS_NAT_CAP
                                && let Some(old_k) = relay_order.pop_front()
                                && let Some(old_e) = relay_sessions.remove(&old_k)
                            {
                                old_e.cancel.cancel();
                            }
                            relay_order.push_back(relay_key.clone());
                            relay_sessions.insert(
                                relay_key,
                                BareRelaySessionEntry {
                                    account_id: destination_account_id.clone(),
                                    tx: tx.clone(),
                                    cancel: sess_cancel.clone(),
                                    _permit: relay_permit,
                                },
                            );

                            let sock_c = Arc::clone(&socket);
                            let prep_c = Arc::clone(&prepared);
                            let svcs_c = Arc::clone(&services);
                            let aid_c = destination_account_id.clone();
                            let c_task = sess_cancel;
                            let perm = open.stream;
                            let relay_rate_limiter = admitted_policy
                                .as_ref()
                                .and_then(|p| p.rate_limiter().cloned());
                            let relay_udp_idle = dispatcher
                                .effective_stream_timeouts(
                                    Some(&prepared.tag),
                                    auth_user.control.policy.as_deref(),
                                    Some(outbound_idx),
                                )
                                .map_or(
                                    Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
                                    |t| t.udp_idle,
                                );
                            let _ = tx.try_send(forwarded_wire_packet);

                            nat_tasks.spawn(async move {
                                let _activity = activity;
                                let _perm = perm;
                                let _active = active_conn;
                                let _pol = admitted_policy;
                                let mut last_active = tokio::time::Instant::now();
                                loop {
                                    let idle_deadline = relay_udp_idle.map(|d| last_active + d);
                                    tokio::select! {
                                        biased;
                                        () = c_task.cancelled() => break,
                                        () = crate::connection_policy::sleep_until_optional(idle_deadline) => break,
                                        up = rx.recv() => {
                                            let Some(p) = up else { break };
                                            if let Some(limiter) = relay_rate_limiter.as_ref()
                                                && limiter.try_consume_udp_upload(p.len()).is_err()
                                            {
                                                continue;
                                            }
                                            if w.send(&p).await.is_err() {
                                                break;
                                            }
                                            last_active = tokio::time::Instant::now();
                                            svcs_c.stats.record_bytes(
                                                Some(&prep_c.tag),
                                                svcs_c.outbound_tags.get(outbound_idx).map(Box::as_ref),
                                                Some(&aid_c),
                                                p.len() as u64,
                                                0,
                                            );
                                        }
                                        dn = r.recv() => {
                                            let Ok(reply_wire) = dn else { break };
                                            if reply_wire.len() < 32 {
                                                continue;
                                            }
                                            if let Some(limiter) = relay_rate_limiter.as_ref()
                                                && limiter.try_consume_udp_download(reply_wire.len()).is_err()
                                            {
                                                continue;
                                            }
                                            let _ = sock_c.send_to(&reply_wire, peer).await;
                                            last_active = tokio::time::Instant::now();
                                            svcs_c.stats.record_bytes(
                                                Some(&prep_c.tag),
                                                svcs_c.outbound_tags.get(outbound_idx).map(Box::as_ref),
                                                Some(&aid_c),
                                                0,
                                                reply_wire.len() as u64,
                                            );
                                        }
                                    }
                                }
                                c_task.cancel();
                                watcher_stop.cancel();
                                let _ = watcher_handle.await;
                            });
                        }
                    }
                }
            }
        };
        workers_stop.cancel();
        for (_, e) in adaptive_sessions {
            e.cancel.cancel();
        }
        for (_, e) in relay_sessions {
            e.cancel.cancel();
        }
        if tokio::time::timeout(Duration::from_secs(2), async {
            while nat_tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            nat_tasks.abort_all();
            while nat_tasks.join_next().await.is_some() {}
        }
        outcome
    }
}
