// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Multi-socket Nowhere (`NW3`) Portal QUIC v1 endpoint preparation and accept runner,
//! layering `MorphUdpSocket -> PerListenUdpSocket -> MultiSocketUdpAdapter`.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::task::JoinSet;
use weneed_config_adapter::{InboundAccessControl, NativeQuicGeneralPlan};
use weneed_platform_net::connection_budget::ConnectionBudget;
use weneed_quic_transport::{MultiSocketUdpAdapter, QuicMemoryBudget, prepare_endpoint_config};
use weneed_reality_server_flight::CancellationToken;

use super::super::address::{map_morph_cipher, map_morph_grade};
use super::super::morph_udp::MorphUdpSocket;
use super::super::portal::Portal;
use super::receipts::QuicListenerServices;
use super::session::{SessionLaunch, serve_nowhere_quic_connection};
use super::transport::{build_server_transport_config, configure_endpoint_config};
use crate::inbound::{BoundDatagram, InboundServices};

const MAX_LISTEN_ORIGIN_ENTRIES: usize = 4096;

#[derive(Clone)]
pub(super) struct ListenPacketOrigin {
    pub acl: Option<Arc<InboundAccessControl>>,
    pub local_addr: SocketAddr,
    pub local_ip: Option<IpAddr>,
}

#[derive(Default)]
struct OriginTrackerState {
    by_dcid: HashMap<(SocketAddr, Vec<u8>), ListenPacketOrigin>,
    by_peer: HashMap<SocketAddr, ListenPacketOrigin>,
    dcid_fifo: VecDeque<(SocketAddr, Vec<u8>)>,
    peer_fifo: VecDeque<SocketAddr>,
}

#[derive(Default)]
pub(in crate::nowhere) struct ListenOriginTracker {
    state: Mutex<OriginTrackerState>,
}

impl ListenOriginTracker {
    fn record(&self, peer: SocketAddr, dcid: Option<&[u8]>, origin: ListenPacketOrigin) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cid) = dcid {
            let key = (peer, cid.to_vec());
            if !st.by_dcid.contains_key(&key) {
                if st.dcid_fifo.len() >= MAX_LISTEN_ORIGIN_ENTRIES
                    && let Some(evict) = st.dcid_fifo.pop_front()
                {
                    st.by_dcid.remove(&evict);
                }
                st.dcid_fifo.push_back(key.clone());
            }
            st.by_dcid.insert(key, origin.clone());
        }
        if !st.by_peer.contains_key(&peer) {
            if st.peer_fifo.len() >= MAX_LISTEN_ORIGIN_ENTRIES
                && let Some(evict) = st.peer_fifo.pop_front()
            {
                st.by_peer.remove(&evict);
            }
            st.peer_fifo.push_back(peer);
        }
        st.by_peer.insert(peer, origin);
    }

    pub(super) fn lookup(
        &self,
        peer: SocketAddr,
        orig_dst_cid: &[u8],
    ) -> Option<ListenPacketOrigin> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.by_dcid
            .get(&(peer, orig_dst_cid.to_vec()))
            .or_else(|| st.by_peer.get(&peer))
            .cloned()
    }
}

fn parse_quic_long_header_dcid(pkt: &[u8]) -> Option<&[u8]> {
    let (&first, _) = pkt.split_first()?;
    if pkt.len() < 7 || (first & 0x80) == 0 {
        return None;
    }
    let dcid_len = usize::from(*pkt.get(5)?);
    if dcid_len > 20 {
        return None;
    }
    pkt.get(6..6 + dcid_len)
}

#[derive(Debug)]
struct ScopedAddrCertResolver {
    inner: Arc<dyn rustls::server::ResolvesServerCert>,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
}

impl rustls::server::ResolvesServerCert for ScopedAddrCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let _guard =
            weneed_tls_certs::raw_tls_config::enter_tls_handshake_addrs(self.peer_ip, self.local_ip);
        self.inner.resolve(client_hello)
    }
}

struct PerListenUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    bound_local_addr: SocketAddr,
    acl: Option<Arc<InboundAccessControl>>,
    tracker: Arc<ListenOriginTracker>,
    initial_hellos: Option<Arc<crate::hysteria2::quic_ech::QuicInitialHelloCache>>,
}

impl std::fmt::Debug for PerListenUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PerListenUdpSocket")
            .field("bound_local_addr", &self.bound_local_addr)
            .finish_non_exhaustive()
    }
}

impl PerListenUdpSocket {
    fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        bound_local_addr: SocketAddr,
        acl: Option<Arc<InboundAccessControl>>,
        tracker: Arc<ListenOriginTracker>,
        initial_hellos: Option<Arc<crate::hysteria2::quic_ech::QuicInitialHelloCache>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            bound_local_addr,
            acl,
            tracker,
            initial_hellos,
        })
    }
}

impl AsyncUdpSocket for PerListenUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, buffers, meta) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(0)),
                Poll::Ready(Ok(count)) => {
                    let max_items = count.min(buffers.len()).min(meta.len());
                    let mut kept = 0usize;
                    for i in 0..max_items {
                        let Some(&item) = meta.get(i) else {
                            break;
                        };
                        let canonical_peer =
                            SocketAddr::new(item.addr.ip().to_canonical(), item.addr.port());
                        if self
                            .acl
                            .as_ref()
                            .is_some_and(|acl| !acl.allows(canonical_peer.ip()))
                        {
                            continue;
                        }
                        let Some(buf_i) = buffers.get(i) else {
                            break;
                        };
                        let pkt_len = item.len.min(buf_i.len());
                        let pkt_local_ip =
                            item.dst_ip.map(|ip| ip.to_canonical()).or_else(|| {
                                let bound_ip = self.bound_local_addr.ip().to_canonical();
                                (!bound_ip.is_unspecified()).then_some(bound_ip)
                            });
                        let origin_local_addr = SocketAddr::new(
                            pkt_local_ip
                                .unwrap_or_else(|| self.bound_local_addr.ip().to_canonical()),
                            self.bound_local_addr.port(),
                        );
                        let stride = if item.stride > 0 && item.stride < pkt_len {
                            item.stride
                        } else {
                            pkt_len
                        };
                        let dcid = buf_i.get(..stride).and_then(parse_quic_long_header_dcid);
                        if let Some(cache) = self.initial_hellos.as_ref()
                            && stride > 0
                            && let Some(full) = buf_i.get(..pkt_len)
                        {
                            for seg in full.chunks(stride) {
                                cache.feed_datagram(canonical_peer, seg);
                            }
                        }
                        self.tracker.record(
                            canonical_peer,
                            dcid,
                            ListenPacketOrigin {
                                acl: self.acl.clone(),
                                local_addr: origin_local_addr,
                                local_ip: pkt_local_ip,
                            },
                        );
                        if kept != i {
                            let (left, right) = buffers.split_at_mut(i);
                            if let (Some(dst_buf), Some(src_buf)) =
                                (left.get_mut(kept), right.first())
                            {
                                let copy_len = pkt_len.min(dst_buf.len()).min(src_buf.len());
                                if let (Some(dst_slice), Some(src_slice)) =
                                    (dst_buf.get_mut(..copy_len), src_buf.get(..copy_len))
                                {
                                    dst_slice.copy_from_slice(src_slice);
                                }
                                let mut moved = item;
                                moved.len = copy_len;
                                moved.stride = item.stride.min(copy_len);
                                if let Some(meta_slot) = meta.get_mut(kept) {
                                    *meta_slot = moved;
                                }
                            }
                        }
                        kept += 1;
                    }
                    if kept > 0 {
                        return Poll::Ready(Ok(kept));
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

struct ActiveCountGuard(Arc<AtomicUsize>);

impl Drop for ActiveCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn select_per_conn_tls_config(
    portal: &Portal,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    raw_hello: Option<&[u8]>,
) -> rustls::ServerConfig {
    let base_tls = weneed_tls_certs::raw_tls_config::refresh_server_config_ech_for_hello(
        &portal.tls.config,
        raw_hello,
    );
    let mut per_conn = (*base_tls).clone();
    per_conn.max_early_data_size = 0;
    per_conn.cert_resolver = Arc::new(ScopedAddrCertResolver {
        inner: Arc::clone(&base_tls.cert_resolver),
        peer_ip,
        local_ip,
    });
    per_conn
}

fn build_per_conn_server_config(
    portal: &Portal,
    base_transport: &Arc<quinn::TransportConfig>,
    services: &InboundServices,
    peer_addr: SocketAddr,
    origin: &ListenPacketOrigin,
    raw_hello: Option<&[u8]>,
) -> Option<quinn::ServerConfig> {
    let per_conn_tls =
        select_per_conn_tls_config(portal, Some(peer_addr.ip()), origin.local_ip, raw_hello);
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(per_conn_tls).ok()?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    cfg.transport_config(Arc::clone(base_transport));
    cfg.validate_migrated_peer_address(true);
    let policy_acl = origin.acl.clone();
    let policy_per_ip = Arc::clone(&services.resource_budgets.per_ip);
    cfg.peer_address_policy(move |peer| {
        policy_acl
            .as_ref()
            .is_none_or(|acl| acl.allows(peer.ip()))
            && policy_per_ip.has_room(peer.ip())
    });
    Some(cfg)
}

/// Binds a multi-socket Quinn server [`quinn::Endpoint`] for a Nowhere Portal inbound.
///
/// # Errors
/// Returns an `io::Error` if the QUIC carrier is disabled, `bound_sockets` is empty,
/// TLS crypto preparation fails, or wrapping any bound UDP socket fails.
pub fn prepare_nowhere_quic_endpoint(
    portal: &Arc<Portal>,
    bound_sockets: Vec<BoundDatagram>,
    services: &InboundServices,
    max_pending_handshakes: usize,
) -> io::Result<(quinn::Endpoint, Option<Arc<InboundAccessControl>>, u64)> {
    if !portal.plan.has_quic_carrier() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Nowhere Portal QUIC carrier is not enabled",
        ));
    }
    if bound_sockets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Nowhere Portal requires at least one bound UDP socket",
        ));
    }
    let q = portal.plan.quic().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Nowhere Portal missing QUIC settings",
        )
    })?;

    let primary_acl = bound_sockets
        .first()
        .and_then(|bs| bs.access_control.clone());
    let default_acls: Vec<Option<Arc<InboundAccessControl>>> = bound_sockets
        .iter()
        .map(|bs| bs.access_control.clone())
        .collect();

    let morph = portal.plan.morph();
    let (mut endpoint_cfg, reset_key) = prepare_endpoint_config(q.disable_stateless_reset)?;
    configure_endpoint_config(&mut endpoint_cfg, morph.enabled)?;

    let socket_quic_general = NativeQuicGeneralPlan {
        gso: portal.general_quic.gso && q.gso,
        ecn: portal.general_quic.ecn,
    };
    let mut wrapped_sockets: Vec<Arc<dyn AsyncUdpSocket>> =
        Vec::with_capacity(bound_sockets.len());
    for bs in bound_sockets {
        let bound_addr = bs.socket.local_addr().unwrap_or(bs.local_addr);
        let acl = bs.access_control;
        let base = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, bs.socket)?;
        let filtered = crate::quic_socket::wrap_abstract_udp_socket(base, socket_quic_general);
        let maybe_morph: Arc<dyn AsyncUdpSocket> = if morph.enabled {
            MorphUdpSocket::new_server(
                filtered,
                map_morph_grade(morph.grade),
                map_morph_cipher(morph.cipher),
                &portal.morph_keys,
            )
        } else {
            filtered
        };
        let tracked: Arc<dyn AsyncUdpSocket> = PerListenUdpSocket::new(
            maybe_morph,
            bound_addr,
            acl,
            Arc::clone(&portal.listen_tracker),
            portal.initial_hellos.clone(),
        );
        wrapped_sockets.push(tracked);
    }

    let combined_socket = MultiSocketUdpAdapter::wrap(wrapped_sockets, reset_key);
    let mut tls_cfg = (*portal.tls.current_config()).clone();
    tls_cfg.max_early_data_size = 0;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| io::Error::other(format!("Nowhere QUIC TLS config error: {e}")))?;
    let mut default_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let (base_transport, per_conn_cost, _) =
        build_server_transport_config(portal, services.max_streams_per_connection)?;
    default_server_cfg.transport_config(Arc::new(base_transport));
    default_server_cfg.max_incoming(max_pending_handshakes.max(1));
    default_server_cfg.validate_migrated_peer_address(true);
    let per_ip = Arc::clone(&services.resource_budgets.per_ip);
    default_server_cfg.peer_address_policy(move |peer| {
        crate::connection_policy::default_quic_server_peer_allowed(&default_acls, &per_ip, peer)
    });

    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        endpoint_cfg,
        Some(default_server_cfg),
        combined_socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok((endpoint, primary_acl, per_conn_cost))
}

/// Runs the Nowhere Portal QUIC accept loop across the multi-socket endpoint until
/// `accept_stop` / `stop` fires, draining active sessions cleanly before returning.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Public Nowhere QUIC endpoint runner mirrors TUIC/Hysteria2 multi-socket listener parameters"
)]
pub async fn run_nowhere_quic_endpoint(
    portal: Arc<Portal>,
    endpoint: quinn::Endpoint,
    primary_acl: Option<Arc<InboundAccessControl>>,
    per_conn_cost: u64,
    local_addr: SocketAddr,
    services: impl Into<QuicListenerServices>,
    listener_budget: Arc<ConnectionBudget>,
    max_active_sessions: usize,
    memory_budget: Arc<QuicMemoryBudget>,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) {
    let QuicListenerServices {
        inbound: services,
        reports,
    } = services.into();
    let Ok((base_transport, _, post_auth_stream_limit)) =
        build_server_transport_config(&portal, services.max_streams_per_connection)
    else {
        return;
    };
    let base_transport = Arc::new(base_transport);
    let active_connections = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();
    let max_conns = max_active_sessions.max(1);
    let mut accepting = true;

    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = accept_stop.cancelled(), if accepting => {
                accepting = false;
                endpoint.set_server_config(None);
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            incoming = endpoint.accept(), if accepting => {
                let Some(incoming) = incoming else { break };
                let peer_addr = SocketAddr::new(
                    incoming.remote_address().ip().to_canonical(),
                    incoming.remote_address().port(),
                );
                let origin = portal
                    .listen_tracker
                    .lookup(peer_addr, incoming.orig_dst_cid().as_ref())
                    .unwrap_or_else(|| ListenPacketOrigin {
                        acl: primary_acl.clone(),
                        local_addr,
                        local_ip: incoming.local_ip().map(|ip| ip.to_canonical()),
                    });
                if origin
                    .acl
                    .as_ref()
                    .is_some_and(|acl| !acl.allows(peer_addr.ip()))
                {
                    incoming.refuse();
                    continue;
                }
                if active_connections.load(Ordering::Acquire) >= max_conns {
                    incoming.refuse();
                    continue;
                }
                let Some(mem_guard) = memory_budget.admit(
                    per_conn_cost,
                    "nowhere",
                    "server",
                    &portal.tag,
                ) else {
                    incoming.refuse();
                    continue;
                };
                let orig_dcid = incoming.orig_dst_cid().as_ref().to_vec();
                let hello_state = portal
                    .initial_hellos
                    .as_ref()
                    .map_or(Ok(None), |cache| cache.try_take_or_waiter(peer_addr, &orig_dcid));
                let Some(activity) = services.registry.admit_ingress(&accept_stop) else {
                    incoming.refuse();
                    continue;
                };

                match hello_state {
                    Ok(raw_hello) => {
                        let connecting_res = if let Some(per_conn_cfg) = build_per_conn_server_config(
                            &portal,
                            &base_transport,
                            &services,
                            peer_addr,
                            &origin,
                            raw_hello.as_deref(),
                        ) {
                            incoming.accept_with(Arc::new(per_conn_cfg))
                        } else {
                            incoming.accept()
                        };
                        let Ok(connecting) = connecting_res else {
                            drop(mem_guard);
                            continue;
                        };
                        active_connections.fetch_add(1, Ordering::AcqRel);
                        let active_ref = Arc::clone(&active_connections);
                        let launch = SessionLaunch {
                            initial_peer_addr: peer_addr,
                            local_addr: origin.local_addr,
                            acl: origin.acl,
                            post_auth_stream_limit,
                            portal: Arc::clone(&portal),
                            services: Arc::clone(&services),
                            reports: reports.clone(),
                            listener_budget: Arc::clone(&listener_budget),
                            accept_stop: accept_stop.clone(),
                            opening: activity,
                            stop: stop.clone(),
                        };
                        tasks.spawn(async move {
                            let _conn_count = ActiveCountGuard(active_ref);
                            let _mem_guard = mem_guard;
                            serve_nowhere_quic_connection(connecting, launch).await;
                        });
                    }
                    Err(waiter) => {
                        active_connections.fetch_add(1, Ordering::AcqRel);
                        let active_ref = Arc::clone(&active_connections);
                        let portal_c = Arc::clone(&portal);
                        let transport_c = Arc::clone(&base_transport);
                        let services_c = Arc::clone(&services);
                        let reports_c = reports.clone();
                        let budget_c = Arc::clone(&listener_budget);
                        let accept_stop_c = accept_stop.clone();
                        let stop_c = stop.clone();
                        tasks.spawn(async move {
                            let _conn_count = ActiveCountGuard(active_ref);
                            let _mem_guard = mem_guard;
                            let raw_hello = match portal_c.initial_hellos.as_ref() {
                                Some(cache) => {
                                    drop(waiter);
                                    cache
                                        .wait_for_client_hello(
                                            peer_addr,
                                            &orig_dcid,
                                            Duration::from_secs(2),
                                            &stop_c,
                                        )
                                        .await
                                }
                                None => None,
                            };
                            if stop_c.is_cancelled() {
                                incoming.refuse();
                                return;
                            }
                            let connecting_res = if let Some(per_conn_cfg) =
                                build_per_conn_server_config(
                                    &portal_c,
                                    &transport_c,
                                    &services_c,
                                    peer_addr,
                                    &origin,
                                    raw_hello.as_deref(),
                                ) {
                                incoming.accept_with(Arc::new(per_conn_cfg))
                            } else {
                                incoming.accept()
                            };
                            let Ok(connecting) = connecting_res else {
                                return;
                            };
                            let launch = SessionLaunch {
                                initial_peer_addr: peer_addr,
                                local_addr: origin.local_addr,
                                acl: origin.acl,
                                post_auth_stream_limit,
                                portal: portal_c,
                                services: services_c,
                                reports: reports_c,
                                listener_budget: budget_c,
                                accept_stop: accept_stop_c,
                                opening: activity,
                                stop: stop_c,
                            };
                            serve_nowhere_quic_connection(connecting, launch).await;
                        });
                    }
                }
                while tasks.try_join_next().is_some() {}
            }
        }
    }

    endpoint.close(0u32.into(), b"");
    if tokio::time::timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    if tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle())
        .await
        .is_err()
    {
        // Bounded shutdown idle wait elapsed.
    }
}
