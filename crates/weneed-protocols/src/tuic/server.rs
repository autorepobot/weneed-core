// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUIC v5 (`protocol: "tuic"`) server inbound runtime.
//!
//! Shares [`MultiSocketUdpAdapter`] across multiple bound UDP sockets, enforces bounded `pre_auth`
//! staging with `authTimeoutSecs` + optional 0-RTT handshake, verifies RFC 5705 TLS EKM tokens
//! in constant time, enforces initial and path-migration IP ACLs, runs adaptive per-`assoc_id`
//! UDP (`native` Datagram fragmentation & `quic` `UniStream`) + `sing-UoT` v1/v2 + direct TCP streams,
//! rejects `sing-mux` / duplicate `Authenticate`, and emits active-only `Heartbeat(0x04)` datagrams.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
#[cfg(feature = "udp-relay")]
use std::sync::atomic::AtomicU16;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rustls::pki_types::CertificateDer;
#[cfg(feature = "udp-relay")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "udp-relay")]
use tokio::sync::Semaphore;
#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use weneed_config_adapter::{
    GeneralQuicLimits, InboundAccessControl, InboundHandlerPlan, NativeQuicCongestion,
    NativeQuicGeneralPlan, NativeTuicInboundPlan,
};
use weneed_quic_transport::congestion::{BbrProfile, CongestionStrategy, ProfiledBbrConfig};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Host, InboundIdentity, InboundProtocol, Network};

use super::accounts::{TuicAuthenticatedUser, TuicInboundRuntime};
use super::pre_auth::{StagedWork, wait_for_authentication};
use super::protocol::{
    CLOSE_ERR_CODE_OK, CLOSE_ERR_CODE_PROTOCOL, CMD_AUTHENTICATE, CMD_CONNECT, CMD_DISSOCIATE,
    CMD_PACKET, TUIC_VERSION, TuicAddress, encode_heartbeat,
};
#[cfg(feature = "udp-relay")]
use super::protocol::{
    InboundDatagram, UdpFragments, decode_datagram, encode_packet_datagrams, encode_packet_uni,
    read_packet_uni_after_cmd,
};
use super::uot::{classify_tuic_magic_domain, is_forbidden_sing_mux_domain};
#[cfg(feature = "udp-relay")]
use super::uot::{
    MAX_UOT_UDP_FRAME, QuicBiIo, UotMagicKind, decode_socks5_addr_async, encode_addr_parser_dest,
    read_uot_length_packet, read_uot_multi_packet,
};
use crate::connection_policy::AdmittedPolicySession;
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport, NativeUploadReady};
use weneed_platform_net::ntp_clock::NtpClock;
use crate::hooks::NullMuxObserver;
use weneed_quic_transport::{
    MultiSocketUdpAdapter, QuicMemoryBudget, QuicTransportSpec, QuicWindowDefaults,
    build_transport_windows, congestion_factory, prepare_endpoint_config,
};
use weneed_tls_certs::raw_tls_config::{PreparedServerTls, prepared_server_with_admission};
use crate::inbound::InboundServices;
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost, SocksReplyVersion};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::stats_hooks::NewConnectionMetadata;
use weneed_tls_certs::tls_client_auth::ClientCertificateAdmission;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_LISTEN_ORIGIN_ENTRIES: usize = 4096;

#[derive(Clone)]
struct ListenPacketOrigin {
    acl: Option<Arc<InboundAccessControl>>,
    local_addr: SocketAddr,
    local_ip: Option<IpAddr>,
}

#[derive(Default)]
struct OriginTrackerState {
    by_dcid: HashMap<(SocketAddr, Vec<u8>), ListenPacketOrigin>,
    by_peer: HashMap<SocketAddr, ListenPacketOrigin>,
    dcid_fifo: VecDeque<(SocketAddr, Vec<u8>)>,
    peer_fifo: VecDeque<SocketAddr>,
}

#[derive(Default)]
pub struct ListenOriginTracker {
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

    fn lookup(&self, peer: SocketAddr, orig_dst_cid: &[u8]) -> Option<ListenPacketOrigin> {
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
        let _guard = weneed_tls_certs::raw_tls_config::enter_tls_handshake_addrs(self.peer_ip, self.local_ip);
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
                        let canonical_peer = SocketAddr::new(
                            item.addr.ip().to_canonical(),
                            item.addr.port(),
                        );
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
                        let pkt_local_ip = item
                            .dst_ip
                            .map(|ip| ip.to_canonical())
                            .or_else(|| {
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

/// Prepared `protocol: "tuic"` inbound handler configuration and live user store.
pub struct PreparedTuicInbound {
    pub tag: Box<str>,
    pub identity: Arc<InboundIdentity>,
    pub plan: NativeTuicInboundPlan,
    pub runtime: TuicInboundRuntime,
    pub tls: PreparedServerTls,
    pub general_quic: NativeQuicGeneralPlan,
    pub quic_limits: GeneralQuicLimits,
    listen_tracker: Arc<ListenOriginTracker>,
    initial_hellos: Option<Arc<crate::hysteria2::quic_ech::QuicInitialHelloCache>>,
}

impl PreparedTuicInbound {
    /// Prepares a TUIC v5 inbound handler, live user runtime, and server TLS configuration.
    ///
    /// # Errors
    /// Returns an error if the handler is not a TUIC inbound plan or TLS configuration fails.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        ntp_clock: &Arc<NtpClock>,
        general_quic: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
    ) -> Result<Self, &'static str> {
        let Some(plan) = handler.tuic().cloned() else {
            return Err("expected validated TUIC inbound plan");
        };
        let tls = prepared_server_with_admission(plan.tls())
            .map_err(|_| "TUIC inbound TLS configuration failed")?;
        let tag: Box<str> = handler.tag().into();
        let runtime = TuicInboundRuntime::from_plan(&plan).with_clock(Arc::clone(ntp_clock));
        let identity = Arc::new(InboundIdentity::new(tag.clone(), InboundProtocol::Tuic));
        let initial_hellos = plan
            .tls()
            .ech()
            .is_some()
            .then(|| Arc::new(crate::hysteria2::quic_ech::QuicInitialHelloCache::default()));
        Ok(Self {
            tag,
            identity,
            plan,
            runtime,
            tls,
            general_quic,
            quic_limits,
            listen_tracker: Arc::new(ListenOriginTracker::default()),
            initial_hellos,
        })
    }
}

fn effective_stream_limit(local_max: u32, global_max: u32) -> u32 {
    if global_max > 0 {
        local_max.min(global_max).max(1)
    } else {
        local_max.max(1)
    }
}

/// Binds the shared TUIC QUIC endpoint synchronously before reporting ready.
///
/// # Errors
/// Returns an I/O error if no sockets are provided, endpoint/TLS setup fails, or socket wrapping fails.
pub fn prepare_tuic_endpoint(
    prepared: &PreparedTuicInbound,
    bound_sockets: Vec<crate::inbound::BoundDatagram>,
    services: &InboundServices,
    max_pending_handshakes: usize,
) -> io::Result<(
    quinn::Endpoint,
    Option<Arc<InboundAccessControl>>,
    u64,
)> {
    let Some(first_socket) = bound_sockets.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUIC inbound requires at least one bound UDP socket",
        ));
    };
    let primary_acl = first_socket.access_control.clone();
    let default_acls: Arc<[Option<Arc<InboundAccessControl>>]> = bound_sockets
        .iter()
        .map(|bs| bs.access_control.clone())
        .collect::<Vec<_>>()
        .into();
    let q = prepared.plan.quic();
    let (endpoint_cfg, reset_key) = prepare_endpoint_config(q.disable_stateless_reset)?;

    let socket_quic_general = NativeQuicGeneralPlan {
        gso: prepared.general_quic.gso && q.gso,
        ecn: prepared.general_quic.ecn,
    };
    let mut wrapped_sockets: Vec<Arc<dyn quinn::AsyncUdpSocket>> =
        Vec::with_capacity(bound_sockets.len());
    for bs in bound_sockets {
        let bound_addr = bs.socket.local_addr().unwrap_or(bs.local_addr);
        let acl = bs.access_control;
        let base = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, bs.socket)?;
        let filtered = crate::quic_socket::wrap_abstract_udp_socket(base, socket_quic_general);
        let tracked: Arc<dyn quinn::AsyncUdpSocket> = PerListenUdpSocket::new(
            filtered,
            bound_addr,
            acl,
            Arc::clone(&prepared.listen_tracker),
            prepared.initial_hellos.clone(),
        );
        wrapped_sockets.push(tracked);
    }

    let combined_socket = MultiSocketUdpAdapter::wrap(wrapped_sockets, reset_key);
    let mut tls_cfg = (*prepared.tls.current_config()).clone();
    // Preserve explicit empty ALPN `[]` (unlike Hysteria2) for EAimTY/tuic-client interop.
    tls_cfg.max_early_data_size = if prepared.plan.zero_rtt_handshake() {
        u32::MAX
    } else {
        0
    };
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| io::Error::other(format!("TUIC QUIC TLS config error: {e}")))?;
    let mut default_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let (base_transport, per_conn_cost) =
        build_server_transport_config(prepared, services.max_streams_per_connection);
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

fn build_server_transport_config(
    prepared: &PreparedTuicInbound,
    global_max_streams_per_conn: u32,
) -> (quinn::TransportConfig, u64) {
    let q = prepared.plan.quic();
    let stream_limit = effective_stream_limit(q.max_incoming_streams, global_max_streams_per_conn);
    let normalized_congestion = match prepared.plan.congestion() {
        NativeQuicCongestion::Brutal { .. } => NativeQuicCongestion::Bbr {
            profile: weneed_config_adapter::NativeBbrProfile::Standard,
            initial_cwnd_packets: std::num::NonZeroU32::MIN.saturating_add(31),
        },
        other => other,
    };
    let factory = congestion_factory(&normalized_congestion);
    let _ = (BbrProfile::Standard, CongestionStrategy::Bbr(ProfiledBbrConfig::default()));
    let (mut transport, windows) = build_transport_windows(&QuicTransportSpec {
        congestion: &normalized_congestion,
        windows: q.windows,
        max_idle_timeout: Duration::from_secs(u64::from(q.max_idle_timeout_secs.get())),
        keep_alive_interval: None,
        initial_packet_size_bytes: q.initial_packet_size_bytes,
        disable_path_mtu_discovery: q.disable_path_mtu_discovery,
        node_gso: q.gso,
        general_quic: prepared.general_quic,
        limits: prepared.quic_limits,
        window_defaults: QuicWindowDefaults::server(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(stream_limit),
        max_concurrent_uni_streams: Some(stream_limit),
        congestion_override: Some(factory),
    });
    let cost = weneed_quic_transport::runtime::configure_datagram_budget(
        &mut transport, windows, prepared.plan.datagram_queues(),
    );
    (transport, cost)
}

struct ActiveCountGuard(Arc<AtomicUsize>);
impl Drop for ActiveCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn select_tuic_per_conn_tls_config(
    prepared: &PreparedTuicInbound,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    raw_hello: Option<&[u8]>,
) -> rustls::ServerConfig {
    let base_tls = weneed_tls_certs::raw_tls_config::refresh_server_config_ech_for_hello(
        &prepared.tls.config,
        raw_hello,
    );
    let mut per_conn_tls = (*base_tls).clone();
    per_conn_tls.max_early_data_size = if prepared.plan.zero_rtt_handshake() {
        u32::MAX
    } else {
        0
    };
    per_conn_tls.cert_resolver = Arc::new(ScopedAddrCertResolver {
        inner: Arc::clone(&base_tls.cert_resolver),
        peer_ip,
        local_ip,
    });
    per_conn_tls
}

fn build_tuic_per_conn_config(
    prepared: &PreparedTuicInbound,
    base_transport: &Arc<quinn::TransportConfig>,
    services: &InboundServices,
    peer_addr: SocketAddr,
    origin: &ListenPacketOrigin,
    raw_hello: Option<&[u8]>,
) -> Option<quinn::ServerConfig> {
    let per_conn_tls = select_tuic_per_conn_tls_config(
        prepared,
        Some(peer_addr.ip()),
        origin.local_ip,
        raw_hello,
    );
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(per_conn_tls).ok()?;
    let mut per_conn_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    per_conn_cfg.transport_config(Arc::clone(base_transport));
    per_conn_cfg.validate_migrated_peer_address(true);
    let policy_acl = origin.acl.clone();
    let policy_per_ip = Arc::clone(&services.resource_budgets.per_ip);
    per_conn_cfg.peer_address_policy(move |peer| {
        policy_acl
            .as_ref()
            .is_none_or(|acl| acl.allows(peer.ip()))
            && policy_per_ip.has_room(peer.ip())
    });
    Some(per_conn_cfg)
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "public TUIC endpoint runner accepts endpoint, budgets, services, ECH selection, and cancellation handles"
)]
pub async fn run_tuic_endpoint(
    prepared: Arc<PreparedTuicInbound>,
    endpoint: quinn::Endpoint,
    primary_acl: Option<Arc<InboundAccessControl>>,
    per_conn_cost: u64,
    local_addr: SocketAddr,
    services: Arc<InboundServices>,
    listener_budget: Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
    max_active_sessions: usize,
    memory_budget: Arc<QuicMemoryBudget>,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) {
    let active_connections = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();
    let max_conns = max_active_sessions.max(1);
    let (base_transport, _) =
        build_server_transport_config(&prepared, services.max_streams_per_connection);
    let base_transport = Arc::new(base_transport);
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
                let origin = prepared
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
                let Some(mem_guard) = memory_budget.admit(per_conn_cost, "tuic", "server", &prepared.tag) else {
                    incoming.refuse();
                    continue;
                };
                let orig_dcid = incoming.orig_dst_cid().as_ref().to_vec();
                let hello_state = prepared
                    .initial_hellos
                    .as_ref()
                    .map_or(Ok(None), |cache| cache.try_take_or_waiter(peer_addr, &orig_dcid));
                let Some(activity) = services.registry.admit_ingress(&accept_stop) else {
                    incoming.refuse();
                    continue;
                };
                match hello_state {
                    Ok(raw_hello) => {
                        let connecting_res = if let Some(per_conn_cfg) = build_tuic_per_conn_config(
                            &prepared,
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
                        let launch = TuicConnectionLaunch {
                            initial_peer_addr: peer_addr,
                            local_addr: origin.local_addr,
                            acl: origin.acl,
                            prepared: Arc::clone(&prepared),
                            services: Arc::clone(&services),
                            listener_budget: Arc::clone(&listener_budget),
                            stop: stop.clone(),
                        };
                        tasks.spawn(async move {
                            let _activity = activity;
                            let _conn_count = ActiveCountGuard(active_ref);
                            let _mem_guard = mem_guard;
                            serve_tuic_connection(connecting, launch).await;
                        });
                    }
                    Err(waiter) => {
                        active_connections.fetch_add(1, Ordering::AcqRel);
                        let active_ref = Arc::clone(&active_connections);
                        let prepared_c = Arc::clone(&prepared);
                        let transport_c = Arc::clone(&base_transport);
                        let services_c = Arc::clone(&services);
                        let budget_c = Arc::clone(&listener_budget);
                        let stop_c = stop.clone();
                        tasks.spawn(async move {
                            let _activity = activity;
                            let _conn_count = ActiveCountGuard(active_ref);
                            let _mem_guard = mem_guard;
                            let raw_hello = match prepared_c.initial_hellos.as_ref() {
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
                                build_tuic_per_conn_config(
                                    &prepared_c,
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
                            let launch = TuicConnectionLaunch {
                                initial_peer_addr: peer_addr,
                                local_addr: origin.local_addr,
                                acl: origin.acl,
                                prepared: prepared_c,
                                services: services_c,
                                listener_budget: budget_c,
                                stop: stop_c,
                            };
                            serve_tuic_connection(connecting, launch).await;
                        });
                    }
                }
                while tasks.try_join_next().is_some() {}
            }
        }
    }

    endpoint.close(CLOSE_ERR_CODE_OK.into(), b"server shutdown");
    let drain = tokio::time::timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drain.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
}

#[cfg(feature = "udp-relay")]
/// Bounded `UniStream` command writer for server-initiated `Packet(quic)` replies.
#[derive(Clone)]
struct ServerUniWriter {
    conn: quinn::Connection,
    sem: Arc<Semaphore>,
}

#[cfg(feature = "udp-relay")]
impl ServerUniWriter {
    fn new(conn: quinn::Connection, concurrency: usize) -> Self {
        Self {
            conn,
            sem: Arc::new(Semaphore::new(concurrency.max(1))),
        }
    }

    async fn send_packet(&self, payload: Vec<u8>) -> io::Result<()> {
        let Ok(_permit) = Arc::clone(&self.sem).acquire_owned().await else {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        };
        let mut send = self
            .conn
            .open_uni()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        send.write_all(&payload)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        let _ = send.finish();
        Ok(())
    }
}

struct TuicSessionContext {
    inbound_tag: Box<str>,
    identity: Arc<InboundIdentity>,
    #[cfg(feature = "udp-relay")]
    udp_nat: weneed_config_adapter::NativeTunUdpNatPlan,
    acl: Option<Arc<InboundAccessControl>>,
    client_admission: ClientCertificateAdmission,
    local_addr: SocketAddr,
    auth_user: TuicAuthenticatedUser,
    admitted_policy: Option<Arc<AdmittedPolicySession>>,
    services: Arc<InboundServices>,
    #[cfg(feature = "udp-relay")]
    max_udp_payload_bytes: Option<u16>,
    #[cfg(feature = "udp-relay")]
    udp_idle_base: Option<Duration>,
    #[cfg(feature = "udp-relay")]
    #[allow(
        clippy::option_option,
        reason = "None=inherit policy, Some(None)=explicit unlimited (0s), Some(Some(d))=explicit timeout"
    )]
    explicit_udp_idle: Option<Option<Duration>>,
    active_ops: Arc<AtomicUsize>,
    session_permit: Mutex<weneed_platform_net::connection_budget::InboundSessionPermit>,
}

struct TuicConnectionLaunch {
    initial_peer_addr: SocketAddr,
    local_addr: SocketAddr,
    acl: Option<Arc<InboundAccessControl>>,
    prepared: Arc<PreparedTuicInbound>,
    services: Arc<InboundServices>,
    listener_budget: Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
    stop: CancellationToken,
}

impl TuicSessionContext {
    fn current_peer_admitted(&self, conn: &quinn::Connection) -> Option<SocketAddr> {
        if !self.client_admission.allows_request() {
            return None;
        }
        let raw = conn.remote_address();
        let peer = SocketAddr::new(raw.ip().to_canonical(), raw.port());
        let mut permit = self
            .session_permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::connection_policy::revalidate_quic_path_migration(
            peer.ip(),
            self.acl.as_deref(),
            Some(&mut permit),
            self.admitted_policy.as_deref(),
            false,
            |_| false,
        )
        .ok()
        .map(|()| peer)
    }
}

fn resolve_tuic_handshake_timeout_from_parts(
    security_timeout_secs: Option<u64>,
    inherited_timeout: Option<Duration>,
) -> Duration {
    security_timeout_secs
        .map(Duration::from_secs)
        .or(inherited_timeout)
        .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT)
}

fn resolve_tuic_handshake_timeout(
    prepared: &PreparedTuicInbound,
    services: &InboundServices,
) -> Duration {
    resolve_tuic_handshake_timeout_from_parts(
        prepared.plan.handshake_timeout_secs(),
        services
            .tcp_dispatcher
            .inbound_handshake_timeout(Some(&prepared.tag)),
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "orchestrates TUIC QUIC 0-RTT/1-RTT handshake, pre-auth staging, policy admission, and session loops"
)]
async fn serve_tuic_connection(connecting: quinn::Connecting, launch: TuicConnectionLaunch) {
    let TuicConnectionLaunch {
        initial_peer_addr,
        local_addr,
        acl,
        prepared,
        services,
        listener_budget,
        stop,
    } = launch;
    let hs_timeout = resolve_tuic_handshake_timeout(&prepared, &services);

    let (conn, zero_rtt_accepted) = if prepared.plan.zero_rtt_handshake() {
        match connecting.into_0rtt() {
            Ok((conn, zrtt)) => (conn, Some(zrtt)),
            Err(connecting_1rtt) => {
                let Ok(Ok(conn)) = tokio::select! (
                    biased;
                    () = stop.cancelled() => return,
                    res = tokio::time::timeout(hs_timeout, connecting_1rtt) => res,
                ) else {
                    return;
                };
                (conn, None)
            }
        }
    } else {
        let Ok(Ok(conn)) = tokio::select! (
            biased;
            () = stop.cancelled() => return,
            res = tokio::time::timeout(hs_timeout, connecting) => res,
        ) else {
            return;
        };
        (conn, None)
    };
    let admitted_ip = conn.remote_address().ip().to_canonical();
    let Some(session_permit) = services
        .resource_budgets
        .admit_outer_inbound(&listener_budget, Some(admitted_ip))
    else {
        conn.close(CLOSE_ERR_CODE_OK.into(), b"connection limit reached");
        return;
    };

    let auth_timeout = Duration::from_secs(prepared.plan.auth_timeout_secs());
    let Some(authed) = wait_for_authentication(
        &conn,
        zero_rtt_accepted,
        &prepared.runtime,
        auth_timeout,
        &stop,
    )
    .await
    else {
        conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"tuic auth failed");
        return;
    };

    let peer_addr = {
        let raw = conn.remote_address();
        SocketAddr::new(raw.ip().to_canonical(), raw.port())
    };
    if acl.as_ref().is_some_and(|a| !a.allows(peer_addr.ip())) {
        conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"tuic peer rejected by acl");
        return;
    }

    let peer_certs = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .map(|certs| (*certs).clone());
    let Ok(client_admission) = prepared.tls.client_admission(peer_certs.as_deref()) else {
        conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"tuic client cert rejected");
        return;
    };
    if !client_admission.allows_request() {
        conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"tuic client cert expired");
        return;
    }

    let dispatcher = Arc::clone(&services.tcp_dispatcher);
    let Ok(admitted) = dispatcher.admit_mux_carrier_policy(
        Some(&prepared.tag),
        Some((&authed.user.account_id, &authed.user.control)),
        Some(peer_addr.ip()),
    ) else {
        conn.close(CLOSE_ERR_CODE_OK.into(), b"policy blocked");
        return;
    };
    let admitted_policy = admitted.map(Arc::new);

    let stats_kick = CancellationToken::new();
    let _active_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(prepared.tag.clone()),
            outbound_tag: None,
            network: "tuic",
            source: Some(initial_peer_addr),
            target: "tuic-session".into(),
            account_id: Some(authed.user.account_id.clone()),
            account_name: (!authed.user.name.is_empty()).then(|| authed.user.name.clone()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );

    let session_cancel = CancellationToken::new();
    let policy_watch = admitted_policy.as_ref().map(|p| p.watch());
    let active_ops = Arc::new(AtomicUsize::new(0));

    #[cfg(feature = "udp-relay")]
    let explicit_udp_idle = prepared
        .plan
        .explicit_udp_idle_timeout_secs()
        .map(|s| Some(Duration::from_secs(s)));
    #[cfg(feature = "udp-relay")]
    let udp_idle_base = dispatcher
        .effective_stream_timeouts(
            Some(&prepared.tag),
            authed.user.control.policy.as_deref(),
            None,
        )
        .map_or(
            Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
            |t| t.udp_idle,
        );
    let ctx = Arc::new(TuicSessionContext {
        inbound_tag: prepared.tag.clone(),
        identity: Arc::clone(&prepared.identity),
        #[cfg(feature = "udp-relay")]
        udp_nat: prepared.plan.udp_nat(),
        acl,
        client_admission: client_admission.clone(),
        local_addr,
        auth_user: authed.user.clone(),
        admitted_policy,
        services: Arc::clone(&services),
        #[cfg(feature = "udp-relay")]
        max_udp_payload_bytes: prepared.plan.max_udp_payload_bytes(),
        #[cfg(feature = "udp-relay")]
        udp_idle_base,
        #[cfg(feature = "udp-relay")]
        explicit_udp_idle,
        active_ops: Arc::clone(&active_ops),
        session_permit: Mutex::new(session_permit),
    });

    let stream_limit = effective_stream_limit(
        prepared.plan.quic().max_incoming_streams,
        services.max_streams_per_connection,
    ) as usize;

    #[cfg(feature = "udp-relay")]
    let udp_advertised = prepared.plan.udp_relay() && services.udp_dispatcher.is_some();
    #[cfg(not(feature = "udp-relay"))]
    let udp_advertised = false;

    #[cfg(feature = "udp-relay")]
    let (udp_tx, udp_rx) = mpsc::channel::<UdpCommand>(256);

    let mut staged_bi = Vec::new();
    for item in authed.staged {
        match item {
            StagedWork::Connect { send, recv, addr } => {
                staged_bi.push((send, recv, addr));
            }
            #[cfg(feature = "udp-relay")]
            StagedWork::PacketUni { header, payload } => {
                if udp_advertised {
                    let _ = udp_tx.try_send(UdpCommand::Packet {
                        header,
                        payload,
                        reply_mode: UdpReplyMode::QuicUniStream,
                    });
                }
            }
            #[cfg(feature = "udp-relay")]
            StagedWork::Dissociate { assoc_id } => {
                if udp_advertised {
                    let _ = udp_tx.try_send(UdpCommand::Dissociate(assoc_id));
                }
            }
            #[cfg(feature = "udp-relay")]
            StagedWork::Datagram(raw) => {
                if udp_advertised
                    && let Ok(InboundDatagram::Packet(header, payload)) = decode_datagram(&raw)
                {
                    let _ = udp_tx.try_send(UdpCommand::Packet {
                        header,
                        payload,
                        reply_mode: UdpReplyMode::NativeDatagram,
                    });
                }
            }
            #[cfg(not(feature = "udp-relay"))]
            StagedWork::PacketUni { .. } | StagedWork::Dissociate { .. } | StagedWork::Datagram(_) => {}
        }
    }

    let bi_conn = conn.clone();
    let bi_ctx = Arc::clone(&ctx);
    let bi_cancel = session_cancel.clone();
    let bi_fut = run_server_bi_loop(bi_conn, bi_ctx, staged_bi, udp_advertised, stream_limit, bi_cancel);

    let uni_conn = conn.clone();
    let uni_ctx = Arc::clone(&ctx);
    #[cfg(feature = "udp-relay")]
    let uni_udp_tx = udp_tx.clone();
    let uni_cancel = session_cancel.clone();
    let uni_fut = run_server_uni_loop(
        uni_conn,
        uni_ctx,
        #[cfg(feature = "udp-relay")]
        uni_udp_tx,
        #[cfg(feature = "udp-relay")]
        udp_advertised,
        stream_limit,
        uni_cancel,
    );

    let dgram_conn = conn.clone();
    let dgram_ctx = Arc::clone(&ctx);
    #[cfg(feature = "udp-relay")]
    let dgram_udp_tx = udp_tx;
    let dgram_cancel = session_cancel.clone();
    let dgram_fut = run_server_datagram_loop(
        dgram_conn,
        dgram_ctx,
        #[cfg(feature = "udp-relay")]
        dgram_udp_tx,
        #[cfg(feature = "udp-relay")]
        udp_advertised,
        dgram_cancel,
    );

    #[cfg(feature = "udp-relay")]
    let (udp_worker_conn, udp_worker_ctx, udp_worker_cancel) =
        (conn.clone(), Arc::clone(&ctx), session_cancel.clone());
    #[cfg(feature = "udp-relay")]
    let udp_worker_fut = async move {
        if udp_advertised {
            run_server_udp_worker(
                udp_worker_conn,
                udp_worker_ctx,
                udp_rx,
                stream_limit,
                udp_worker_cancel,
            )
            .await;
            return;
        }
        drop(udp_rx);
        std::future::pending::<()>().await;
    };
    #[cfg(not(feature = "udp-relay"))]
    let udp_worker_fut = std::future::pending::<()>();

    let hb_conn = conn.clone();
    let hb_ctx = Arc::clone(&ctx);
    let hb_ops = Arc::clone(&active_ops);
    let hb_secs = prepared.plan.heartbeat_secs();
    let hb_cancel = session_cancel.clone();
    let hb_admission = client_admission;
    let hb_fut = run_server_heartbeat_and_migration_loop(
        hb_conn,
        hb_ctx,
        hb_ops,
        hb_secs,
        hb_admission,
        hb_cancel,
    );

    let revoke_fut = async {
        tokio::select! {
            biased;
            () = stop.cancelled() => {}
            () = authed.user.account_cancel.cancelled() => {}
            () = stats_kick.cancelled() => {}
            () = async {
                match &policy_watch {
                    Some(watch) => watch.wait_cancelled_or_expired().await,
                    None => std::future::pending().await,
                }
            } => {}
        }
        session_cancel.cancel();
        conn.close(CLOSE_ERR_CODE_OK.into(), b"");
    };

    tokio::select! {
        biased;
        () = revoke_fut => {}
        () = async {
            tokio::join!(bi_fut, uni_fut, dgram_fut, udp_worker_fut, hb_fut);
        } => {}
    }
    session_cancel.cancel();
}

async fn run_server_heartbeat_and_migration_loop(
    conn: quinn::Connection,
    ctx: Arc<TuicSessionContext>,
    active_ops: Arc<AtomicUsize>,
    heartbeat_secs: u64,
    client_admission: ClientCertificateAdmission,
    cancel: CancellationToken,
) {
    let hb_enabled = heartbeat_secs > 0;
    let tick_dur = if hb_enabled {
        Duration::from_secs(heartbeat_secs).min(Duration::from_secs(2))
    } else {
        Duration::from_secs(2)
    };
    let mut last_hb = Instant::now();
    let mut dgram_supported = true;
    let mut interval = tokio::time::interval(tick_dur);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mtls_monitoring = client_admission.needs_monitoring();
    let mtls_wait_adm = client_admission.clone();
    let mtls_wait = async move {
        if mtls_wait_adm.needs_monitoring() {
            mtls_wait_adm.wait_invalidated().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(mtls_wait);

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = &mut mtls_wait, if mtls_monitoring => {
                conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"client cert expired or revoked");
                cancel.cancel();
                break;
            }
            _ = interval.tick() => {
                if !client_admission.allows_request() {
                    conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"client cert expired or revoked");
                    cancel.cancel();
                    break;
                }
                if ctx.current_peer_admitted(&conn).is_none() {
                    conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"migrated path denied by policy");
                    cancel.cancel();
                    break;
                }
                if hb_enabled
                    && dgram_supported
                    && active_ops.load(Ordering::Acquire) > 0
                    && last_hb.elapsed() >= Duration::from_secs(heartbeat_secs)
                {
                    if conn.max_datagram_size().is_none() {
                        dgram_supported = false;
                        continue;
                    }
                    match conn.send_datagram(Bytes::copy_from_slice(&encode_heartbeat())) {
                        Ok(()) => last_hb = Instant::now(),
                        Err(
                            quinn::SendDatagramError::Disabled
                            | quinn::SendDatagramError::UnsupportedByPeer
                            | quinn::SendDatagramError::TooLarge,
                        ) => {
                            dgram_supported = false;
                        }
                        Err(quinn::SendDatagramError::ConnectionLost(_)) => break,
                    }
                }
            }
        }
    }
}

async fn serve_accepted_bi_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: SocketAddr,
    conn: quinn::Connection,
    ctx: Arc<TuicSessionContext>,
    udp_advertised: bool,
    cancel: CancellationToken,
) {
    let mut hdr = [0u8; 2];
    let Ok(Ok(())) = tokio::select! (
        biased;
        () = cancel.cancelled() => return,
        res = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, recv.read_exact(&mut hdr)) => res,
    ) else {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        return;
    };
    if hdr != [TUIC_VERSION, CMD_CONNECT] {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"invalid bi cmd");
        cancel.cancel();
        return;
    }
    let Ok(Ok(addr)) = tokio::select! (
        biased;
        () = cancel.cancelled() => return,
        res = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, TuicAddress::decode_async(&mut recv)) => res,
    ) else {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        return;
    };
    Box::pin(handle_tuic_bi_connect(
        send,
        recv,
        addr,
        peer,
        ctx,
        udp_advertised,
        cancel,
    ))
    .await;
}

async fn run_server_bi_loop(
    conn: quinn::Connection,
    ctx: Arc<TuicSessionContext>,
    staged: Vec<(quinn::SendStream, quinn::RecvStream, TuicAddress)>,
    udp_advertised: bool,
    max_streams: usize,
    cancel: CancellationToken,
) {
    let active_streams = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();

    for (send, recv, addr) in staged {
        let Some(peer) = ctx.current_peer_admitted(&conn) else {
            conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"acl blocked");
            cancel.cancel();
            break;
        };
        let prev = active_streams.fetch_add(1, Ordering::AcqRel);
        if prev >= max_streams.max(1) {
            active_streams.fetch_sub(1, Ordering::AcqRel);
            let mut send = send;
            let mut recv = recv;
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            continue;
        }
        let active_ref = Arc::clone(&active_streams);
        let sub_ctx = Arc::clone(&ctx);
        let sub_cancel = cancel.clone();
        tasks.spawn(async move {
            let _guard = ActiveCountGuard(active_ref);
            let _ops = ActiveCountGuard(Arc::clone(&sub_ctx.active_ops));
            sub_ctx.active_ops.fetch_add(1, Ordering::AcqRel);
            Box::pin(handle_tuic_bi_connect(
                send,
                recv,
                addr,
                peer,
                sub_ctx,
                udp_advertised,
                sub_cancel,
            ))
            .await;
        });
    }

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            accepted = conn.accept_bi() => {
                let Ok((mut send, mut recv)) = accepted else { break };
                let Some(peer) = ctx.current_peer_admitted(&conn) else {
                    conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"acl blocked");
                    cancel.cancel();
                    break;
                };
                let prev = active_streams.fetch_add(1, Ordering::AcqRel);
                if prev >= max_streams.max(1) {
                    active_streams.fetch_sub(1, Ordering::AcqRel);
                    let _ = send.reset(0u32.into());
                    let _ = recv.stop(0u32.into());
                    continue;
                }
                let active_ref = Arc::clone(&active_streams);
                let sub_ctx = Arc::clone(&ctx);
                let sub_cancel = cancel.clone();
                let conn_c = conn.clone();
                tasks.spawn(async move {
                    let _guard = ActiveCountGuard(active_ref);
                    sub_ctx.active_ops.fetch_add(1, Ordering::AcqRel);
                    let _ops = ActiveCountGuard(Arc::clone(&sub_ctx.active_ops));
                    serve_accepted_bi_stream(
                        send,
                        recv,
                        peer,
                        conn_c,
                        sub_ctx,
                        udp_advertised,
                        sub_cancel,
                    )
                    .await;
                });
                while tasks.try_join_next().is_some() {}
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[allow(
    clippy::too_many_lines,
    reason = "handles TUIC BiStream routing across sing-UoT, DNS hijack, sniff dispatch, and split I/O relay"
)]
async fn handle_tuic_bi_connect(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    addr: TuicAddress,
    peer_addr: SocketAddr,
    ctx: Arc<TuicSessionContext>,
    udp_advertised: bool,
    cancel: CancellationToken,
) {
    if let TuicAddress::Domain(ref dom, _) = addr {
        if is_forbidden_sing_mux_domain(dom) {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            return;
        }
        if let Some(uot_kind) = classify_tuic_magic_domain(dom) {
            if !udp_advertised {
                // Reject sing-UoT when udpRelay=false; never enter TCP routing.
                let _ = send.reset(0u32.into());
                let _ = recv.stop(0u32.into());
                return;
            }
            #[cfg(feature = "udp-relay")]
            if let Some(udp_disp) = ctx.services.udp_dispatcher.as_ref() {
                serve_tuic_uot_stream(send, recv, uot_kind, peer_addr, &ctx, Arc::clone(udp_disp), cancel)
                    .await;
            }
            let _ = uot_kind;
            return;
        }
    }

    let Some(dest) = addr.to_destination(Network::Tcp) else {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        return;
    };
    let sub_cancel = CancellationToken::new();
    let sub_policy = if let Some(parent) = ctx.admitted_policy.as_ref() {
        let Ok(guard) = parent.try_admit_substream(sub_cancel.clone()) else {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            return;
        };
        Some(guard)
    } else {
        None
    };
    let connect_host = match dest.host() {
        Host::Ip(ip) => SocksConnectHost::Ip(*ip),
        Host::Domain(domain) => {
            SocksConnectHost::Domain(domain.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    };
    let port = dest.port();
    let pending = PendingSocksConnect::for_inbound(
        connect_host,
        port,
        Vec::new(),
        Some(Arc::clone(&ctx.identity)),
        weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Tuic {
                uuid: ctx.auth_user.uuid,
                name: ctx.auth_user.name.clone(),
            },
        ),
    )
    .with_endpoint_context(weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(
        ctx.local_addr,
        peer_addr,
    ));
    let dispatcher = &ctx.services.tcp_dispatcher;
    if !dispatcher.accepts_target(pending.host()) {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        return;
    }
    let setup_deadline = Instant::now() + ctx.services.establishment_timeout;
    match dispatcher.precheck_static_route(&pending, Some(peer_addr), &cancel) {
        Ok(()) => {}
        Err(crate::TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
                dispatcher.dns_hijack(),
                Arc::clone(&ctx.identity),
                &pending,
                Some(peer_addr),
                None,
                &mut recv,
                &mut send,
                Vec::new(),
                &cancel,
            )
            .await;
            let _ = send.finish();
            return;
        }
        Err(_) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            return;
        }
    }

    let reg_guard = ctx.services.registry.register();
    let mut sniff_source =
        crate::native_socks_transport::BufferedStreamSniffSource::new(&mut recv, Vec::new());
    let outcome = dispatcher
        .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: Some(reg_guard.id()),
            deadline: setup_deadline,
            cancel: &cancel,
            scope: None,
            source: Some(peer_addr),
            sniff_source: Some(&mut sniff_source),
            report_route_drop: true,
        })
        .await;
    let (sniff_prefix, sniff_protocol) = sniff_source.into_parts();
    let ready = match outcome {
        Ok(NativeDispatch::UploadReady(ready)) => ready,
        Err(crate::TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
                dispatcher.dns_hijack(),
                Arc::clone(&ctx.identity),
                &pending,
                Some(peer_addr),
                sniff_protocol,
                &mut recv,
                &mut send,
                sniff_prefix,
                &cancel,
            )
            .await;
            let _ = send.finish();
            return;
        }
        Ok(NativeDispatch::Blocked) | Err(_) => {
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            return;
        }
    };

    let selected_outbound = ready.selected_outbound_index();
    let user_policy = ctx.auth_user.control.policy.as_deref();
    let timeouts = dispatcher.effective_stream_timeouts(
        Some(&ctx.inbound_tag),
        user_policy,
        selected_outbound,
    );
    let guarded = ready.with_policy_guard(sub_policy, timeouts);

    let mut report = AsyncRawSocksSessionReport::new_report();
    let observer = NullMuxObserver;
    let _ = Box::pin(guarded.serve_ready_split_io(
        &mut recv,
        &mut send,
        ctx.local_addr,
        sniff_prefix,
        SocksReplyVersion::V5,
        true,
        setup_deadline,
        Instant::now(),
        &cancel,
        &observer,
        &mut report,
    ))
    .await;
    let _ = send.finish();

    let outbound_tag =
        selected_outbound.and_then(|idx| ctx.services.outbound_tags.get(idx).map(Box::as_ref));
    let counters = NativeFrontendReport::counters_mut(&mut report);
    ctx.services.stats.record_bytes(
        Some(&ctx.inbound_tag),
        outbound_tag,
        Some(&ctx.auth_user.account_id),
        counters.uplink.committed_bytes,
        counters.downlink.committed_bytes,
    );
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_lines,
    reason = "serves both sing-UoT v2 connected single-target and v1/v2 multi-target NAT-pooled UDP streams"
)]
async fn serve_tuic_uot_stream(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    kind: UotMagicKind,
    peer_addr: SocketAddr,
    ctx: &TuicSessionContext,
    udp_dispatcher: Arc<dyn crate::udp_hooks::UdpDispatcher>,
    cancel: CancellationToken,
) {
    let mut io = QuicBiIo { recv, send };
    let sub_cancel = CancellationToken::new();
    let sub_policy = if let Some(parent) = ctx.admitted_policy.as_ref() {
        let Ok(guard) = parent.try_admit_substream(sub_cancel.clone()) else {
            let _ = io.send.reset(0u32.into());
            return;
        };
        Some(guard)
    } else {
        None
    };
    let Ok(session_permit) = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&ctx.services.resource_budgets),
        &ctx.inbound_tag,
        ctx.udp_nat,
    ) else {
        let _ = io.send.reset(0u32.into());
        return;
    };
    let setup_deadline = Instant::now() + ctx.services.establishment_timeout;
    let rate_limiter = sub_policy
        .as_ref()
        .or(ctx.admitted_policy.as_deref())
        .and_then(|p| p.rate_limiter().cloned());

    let is_connect = if kind == UotMagicKind::V2 {
        let Ok(Ok(flag)) = tokio::select!(
            biased;
            () = cancel.cancelled() => return,
            () = sub_cancel.cancelled() => return,
            res = tokio::time::timeout_at(setup_deadline.into(), io.read_u8()) => res,
        ) else {
            let _ = io.send.reset(0u32.into());
            return;
        };
        flag == 1
    } else {
        false
    };

    if kind == UotMagicKind::V2 && is_connect {
        let _udp_session_permit = session_permit;
        let Ok(Ok(dest)) = tokio::select! (
            biased;
            () = cancel.cancelled() => return,
            () = sub_cancel.cancelled() => return,
            res = tokio::time::timeout_at(setup_deadline.into(), decode_socks5_addr_async(&mut io)) => res,
        ) else {
            let _ = io.send.reset(0u32.into());
            return;
        };
        let dest_port = dest.port();
        if dest_port == 0 {
            let _ = io.send.reset(0u32.into());
            return;
        }
        let open_res = open_tuic_uot_connect_target(
            &udp_dispatcher,
            dest,
            setup_deadline,
            &cancel,
            peer_addr,
            &ctx.identity,
            weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Tuic {
                    uuid: ctx.auth_user.uuid,
                    name: ctx.auth_user.name.clone(),
                },
            ),
        )
        .await;
        let Ok(open) = open_res else {
            let _ = io.send.reset(0u32.into());
            return;
        };
        let outbound_idx = open.outbound_index;
        let Some(udp_conn) = open.connection else {
            let _ = io.send.reset(0u32.into());
            return;
        };
        let _permit = open.stream;
        let (mut udp_rd, mut udp_wr) = udp_conn.split();
        let (mut rd_half, mut wr_half) = tokio::io::split(io);
        let mut up_bytes = 0u64;
        let mut down_bytes = 0u64;
        let idle = ctx.explicit_udp_idle.unwrap_or_else(|| {
            udp_dispatcher
                .effective_udp_idle_timeout(
                    Some(&ctx.inbound_tag),
                    ctx.auth_user.control.policy.as_deref(),
                    Some(outbound_idx),
                )
                .unwrap_or(ctx.udp_idle_base)
        });
        let mut last_active = tokio::time::Instant::now();

        loop {
            let idle_deadline = idle.map(|d| last_active + d);
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = sub_cancel.cancelled() => break,
                () = crate::connection_policy::sleep_until_optional(idle_deadline) => break,
                up = read_uot_length_packet(&mut rd_half) => {
                    let Ok(pkt) = up else { break };
                    if pkt.len() > MAX_UOT_UDP_FRAME {
                        break;
                    }
                    if let Some(limiter) = rate_limiter.as_ref()
                        && limiter.try_consume_udp_upload(pkt.len()).is_err()
                    {
                        continue;
                    }
                    if udp_wr.send(&pkt).await.is_err() {
                        break;
                    }
                    last_active = tokio::time::Instant::now();
                    up_bytes += pkt.len() as u64;
                }
                dn = udp_rd.recv() => {
                    let Ok(pkt) = dn else { break };
                    let Ok(plen) = u16::try_from(pkt.len()) else { continue };
                    if let Some(limiter) = rate_limiter.as_ref()
                        && limiter.try_consume_udp_download(pkt.len()).is_err()
                    {
                        continue;
                    }
                    let mut out = Vec::with_capacity(2 + pkt.len());
                    out.extend_from_slice(&plen.to_be_bytes());
                    out.extend_from_slice(&pkt);
                    if wr_half.write_all(&out).await.is_err() || wr_half.flush().await.is_err() {
                        break;
                    }
                    last_active = tokio::time::Instant::now();
                    down_bytes += pkt.len() as u64;
                }
            }
        }
        let _ = udp_wr.close().await;
        let _ = wr_half.shutdown().await;
        let outbound_tag = ctx
            .services
            .outbound_tags
            .get(outbound_idx)
            .map(Box::as_ref);
        ctx.services.stats.record_bytes(
            Some(&ctx.inbound_tag),
            outbound_tag,
            Some(&ctx.auth_user.account_id),
            up_bytes,
            down_bytes,
        );
        return;
    }

    // UoT v2 non-connect: drain placeholder SOCKS5 destination header before AddrParser packets.
    if kind == UotMagicKind::V2 {
        let header_ok = tokio::select! {
            biased;
            () = cancel.cancelled() => false,
            res = tokio::time::timeout_at(setup_deadline.into(), decode_socks5_addr_async(&mut io)) => {
                matches!(res, Ok(Ok(_)))
            }
        };
        if !header_ok {
            let _ = io.send.reset(0u32.into());
            return;
        }
    }

    let (mut rd_half, mut wr_half) = tokio::io::split(io);
    let dns_hijack = udp_dispatcher.dns_hijack();
    let (pool, mut reply_rx) = crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
        crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
            udp_dispatcher,
            Some(Arc::clone(&ctx.services.resource_budgets)),
            Some(Arc::clone(&ctx.identity)),
            Some(peer_addr),
            None,
            weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Tuic {
                    uuid: ctx.auth_user.uuid,
                    name: ctx.auth_user.name.clone(),
                },
            ),
            ctx.udp_nat,
            cancel.clone(),
        )
        .with_dns_hijack(dns_hijack)
        .with_local_addr(Some(ctx.local_addr))
        .with_source_rewritten(false)
        .with_establishment_timeout(ctx.services.establishment_timeout)
        .with_max_payload_bytes(MAX_UOT_UDP_FRAME)
        .with_session_permit(session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(ctx.udp_idle_base, ctx.explicit_udp_idle),
    );
    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();
    let mut frame_buf = Vec::with_capacity(2048);

    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = sub_cancel.cancelled() => break,
            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            pkt = reply_rx.recv() => {
                let Some(reply) = pkt else { break };
                let Ok(dlen) = u16::try_from(reply.payload.len()) else { continue };
                frame_buf.clear();
                if encode_addr_parser_dest(&mut frame_buf, &reply.source).is_err() {
                    continue;
                }
                frame_buf.extend_from_slice(&dlen.to_be_bytes());
                frame_buf.extend_from_slice(&reply.payload);
                if wr_half.write_all(&frame_buf).await.is_err() || wr_half.flush().await.is_err() {
                    break;
                }
                *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
            }
            rec = read_uot_multi_packet(&mut rd_half) => {
                let Ok((dst, data)) = rec else { break };
                if data.len() > MAX_UOT_UDP_FRAME {
                    continue;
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
    let _ = wr_half.shutdown().await;
    for (idx, up_b) in up_totals {
        let down_b = down_totals.remove(&idx).unwrap_or(0);
        let outbound_tag = ctx.services.outbound_tags.get(idx).map(Box::as_ref);
        ctx.services.stats.record_bytes(
            Some(&ctx.inbound_tag),
            outbound_tag,
            Some(&ctx.auth_user.account_id),
            up_b,
            down_b,
        );
    }
    for (idx, down_b) in down_totals {
        let outbound_tag = ctx.services.outbound_tags.get(idx).map(Box::as_ref);
        ctx.services.stats.record_bytes(
            Some(&ctx.inbound_tag),
            outbound_tag,
            Some(&ctx.auth_user.account_id),
            0,
            down_b,
        );
    }
}

#[cfg(feature = "udp-relay")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UdpReplyMode {
    NativeDatagram,
    QuicUniStream,
}

#[cfg(feature = "udp-relay")]
enum UdpCommand {
    Packet {
        header: super::protocol::PacketHeader,
        payload: Bytes,
        reply_mode: UdpReplyMode,
    },
    Dissociate(u16),
}

async fn run_server_uni_loop(
    conn: quinn::Connection,
    ctx: Arc<TuicSessionContext>,
    #[cfg(feature = "udp-relay")]
    udp_tx: mpsc::Sender<UdpCommand>,
    #[cfg(feature = "udp-relay")]
    udp_advertised: bool,
    max_uni_tasks: usize,
    cancel: CancellationToken,
) {
    let active_uni = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            accepted = conn.accept_uni() => {
                let Ok(mut recv) = accepted else { break };
                if ctx.current_peer_admitted(&conn).is_none() {
                    conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"acl blocked");
                    cancel.cancel();
                    break;
                }
                let prev = active_uni.fetch_add(1, Ordering::AcqRel);
                if prev >= max_uni_tasks {
                    active_uni.fetch_sub(1, Ordering::AcqRel);
                    let _ = recv.stop(0u32.into());
                    continue;
                }
                let active_ref = Arc::clone(&active_uni);
                let conn_c = conn.clone();
                #[cfg(feature = "udp-relay")]
                let udp_tx_c = udp_tx.clone();
                let sub_cancel = cancel.clone();
                tasks.spawn(async move {
                    let _guard = ActiveCountGuard(active_ref);
                    let mut hdr = [0u8; 2];
                    let Ok(Ok(())) = tokio::select! (
                        biased;
                        () = sub_cancel.cancelled() => return,
                        res = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, recv.read_exact(&mut hdr)) => res,
                    ) else {
                        let _ = recv.stop(0u32.into());
                        return;
                    };
                    if hdr[0] != TUIC_VERSION {
                        conn_c.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"invalid uni version");
                        sub_cancel.cancel();
                        return;
                    }
                    match hdr[1] {
                        CMD_AUTHENTICATE => {
                            // Duplicate Authenticate on authenticated connection is forbidden.
                            conn_c.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"duplicate authenticate");
                            sub_cancel.cancel();
                        }
                        #[cfg(feature = "udp-relay")]
                        CMD_PACKET => {
                            if !udp_advertised {
                                let _ = recv.stop(0u32.into());
                                return;
                            }
                            let Ok(Ok((pkt_hdr, payload))) = tokio::select! (
                                biased;
                                () = sub_cancel.cancelled() => return,
                                res = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, read_packet_uni_after_cmd(&mut recv)) => res,
                            ) else {
                                let _ = recv.stop(0u32.into());
                                return;
                            };
                            let _ = udp_tx_c.send(UdpCommand::Packet {
                                header: pkt_hdr,
                                payload,
                                reply_mode: UdpReplyMode::QuicUniStream,
                            }).await;
                        }
                        #[cfg(feature = "udp-relay")]
                        CMD_DISSOCIATE => {
                            let mut buf = [0u8; 2];
                            if tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, recv.read_exact(&mut buf)).await.is_ok_and(|r| r.is_ok())
                                && udp_advertised
                            {
                                let _ = udp_tx_c.send(UdpCommand::Dissociate(u16::from_be_bytes(buf))).await;
                            }
                        }
                        #[cfg(not(feature = "udp-relay"))]
                        CMD_PACKET | CMD_DISSOCIATE => {
                            // Dropping an unconsumed unidirectional stream stops it.
                            drop(recv);
                        }
                        _ => {
                            conn_c.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"unexpected uni cmd");
                            sub_cancel.cancel();
                        }
                    }
                });
                while tasks.try_join_next().is_some() {}
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn run_server_datagram_loop(
    conn: quinn::Connection,
    ctx: Arc<TuicSessionContext>,
    #[cfg(feature = "udp-relay")]
    udp_tx: mpsc::Sender<UdpCommand>,
    #[cfg(feature = "udp-relay")]
    udp_advertised: bool,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = conn.read_datagram() => {
                #[cfg(feature = "udp-relay")]
                let Ok(raw) = res else { break };
                #[cfg(not(feature = "udp-relay"))]
                if res.is_err() {
                    break;
                }
                if ctx.current_peer_admitted(&conn).is_none() {
                    conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"acl blocked");
                    cancel.cancel();
                    break;
                }
                #[cfg(feature = "udp-relay")]
                if let Ok(InboundDatagram::Packet(header, payload)) = decode_datagram(&raw)
                    && udp_advertised
                {
                    let _ = udp_tx
                        .send(UdpCommand::Packet {
                            header,
                            payload,
                            reply_mode: UdpReplyMode::NativeDatagram,
                        })
                        .await;
                }
            }
        }
    }
}

#[cfg(feature = "udp-relay")]
struct AssocSessionEntry {
    reply_mode: Arc<Mutex<UdpReplyMode>>,
    tx: mpsc::Sender<(weneed_routing_core::Destination, Vec<u8>)>,
    pool: Arc<crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool>,
    cancel: CancellationToken,
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_lines,
    reason = "multiplexes UDP fragment reassembly, NAT association lifecycle, GC ticks, and dissociate commands"
)]
async fn run_server_udp_worker(
    conn: quinn::Connection,
    ctx: Arc<TuicSessionContext>,
    mut rx: mpsc::Receiver<UdpCommand>,
    uni_concurrency: usize,
    cancel: CancellationToken,
) {
    let Some(udp_dispatcher) = ctx.services.udp_dispatcher.as_ref().map(Arc::clone) else {
        std::future::pending::<()>().await;
        return;
    };
    let mut defrag = UdpFragments::default();
    let mut assocs: HashMap<u16, AssocSessionEntry> = HashMap::new();
    let mut assoc_tasks = JoinSet::new();
    let uni_writer = ServerUniWriter::new(conn.clone(), uni_concurrency);
    let packet_id_gen = Arc::new(AtomicU16::new(1));
    let mut gc_tick = tokio::time::interval(Duration::from_secs(2));
    gc_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            joined = assoc_tasks.join_next(), if !assoc_tasks.is_empty() => {
                let _ = joined;
                let mut retired = Vec::new();
                for (aid, assoc) in &assocs {
                    if assoc.tx.is_closed() || assoc.cancel.is_cancelled() {
                        retired.push(*aid);
                    }
                }
                for aid in retired {
                    if assocs.remove(&aid).is_some() {
                        ctx.active_ops.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            }
            _ = gc_tick.tick() => {
                let now = Instant::now();
                defrag.purge_expired(now);
                let mut retired_assocs = Vec::new();
                for (assoc_id, assoc) in &assocs {
                    if assoc.pool.is_session_idle_expired()
                        || assoc.tx.is_closed()
                        || assoc.cancel.is_cancelled()
                    {
                        retired_assocs.push(*assoc_id);
                    }
                }
                for aid in retired_assocs {
                    if let Some(assoc) = assocs.remove(&aid) {
                        assoc.cancel.cancel();
                        ctx.active_ops.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            }
            cmd = rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    UdpCommand::Dissociate(assoc_id) => {
                        if let Some(assoc) = assocs.remove(&assoc_id) {
                            assoc.cancel.cancel();
                            ctx.active_ops.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    UdpCommand::Packet { header, payload, reply_mode } => {
                        let Some((assoc_id, addr, data)) = defrag.insert(header, payload) else {
                            continue;
                        };
                        let Some(dest) = addr.to_destination(Network::Udp) else { continue };
                        let Some(peer_addr) = ctx.current_peer_admitted(&conn) else {
                            conn.close(CLOSE_ERR_CODE_PROTOCOL.into(), b"acl blocked");
                            cancel.cancel();
                            break;
                        };
                        if let Some(assoc) = assocs.get_mut(&assoc_id) {
                            if !assoc.tx.is_closed() && !assoc.cancel.is_cancelled() {
                                *assoc
                                    .reply_mode
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) = reply_mode;
                                let _ = assoc.tx.try_send((dest, data.to_vec()));
                                continue;
                            }
                            assoc.cancel.cancel();
                            assocs.remove(&assoc_id);
                            ctx.active_ops.fetch_sub(1, Ordering::AcqRel);
                        }

                        let assoc_cancel = CancellationToken::new();
                        let sub_policy = match ctx.admitted_policy.as_ref() {
                            Some(parent) => match parent.try_admit_substream(assoc_cancel.clone()) {
                                Ok(guard) => Some(guard),
                                Err(_) => continue,
                            },
                            None => None,
                        };
                        let Ok(session_permit) =
                            crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
                                Some(&ctx.services.resource_budgets),
                                &ctx.inbound_tag,
                                ctx.udp_nat,
                            )
                        else {
                            continue;
                        };
                        let reply_mode_arc = Arc::new(Mutex::new(reply_mode));
                        let rate_limiter = sub_policy
                            .as_ref()
                            .or(ctx.admitted_policy.as_deref())
                            .and_then(|p| p.rate_limiter().cloned());
                        let (pool, reply_rx) = crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
                            crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
                                Arc::clone(&udp_dispatcher),
                                Some(Arc::clone(&ctx.services.resource_budgets)),
                                Some(Arc::clone(&ctx.identity)),
                                Some(peer_addr),
                                None,
                                weneed_routing_core::InboundPrincipal::authenticated(
                                    weneed_routing_core::OwnedInboundUser::Tuic {
                                        uuid: ctx.auth_user.uuid,
                                        name: ctx.auth_user.name.clone(),
                                    },
                                ),
                                ctx.udp_nat,
                                assoc_cancel.clone(),
                            )
                            .with_dns_hijack(udp_dispatcher.dns_hijack())
                            .with_local_addr(Some(ctx.local_addr))
                            .with_source_rewritten(false)
                            .with_establishment_timeout(ctx.services.establishment_timeout)
                            .with_session_permit(session_permit)
                            .with_rate_limiter(rate_limiter)
                            .with_udp_idle_policy(ctx.udp_idle_base, ctx.explicit_udp_idle),
                        );
                        let (tx, rx_assoc) =
                            mpsc::channel::<(weneed_routing_core::Destination, Vec<u8>)>(64);
                        let _ = tx.try_send((dest, data.to_vec()));
                        assoc_tasks.spawn(relay_server_udp_assoc(TuicUdpAssocRelayArgs {
                            assoc_id,
                            rx: rx_assoc,
                            pool: Arc::clone(&pool),
                            reply_rx,
                            conn: conn.clone(),
                            uni_writer: uni_writer.clone(),
                            reply_mode: Arc::clone(&reply_mode_arc),
                            ctx: Arc::clone(&ctx),
                            packet_id_gen: Arc::clone(&packet_id_gen),
                            parent_cancel: cancel.clone(),
                            assoc_cancel: assoc_cancel.clone(),
                            _sub_policy: sub_policy,
                        }));
                        assocs.insert(
                            assoc_id,
                            AssocSessionEntry {
                                reply_mode: reply_mode_arc,
                                tx,
                                pool,
                                cancel: assoc_cancel,
                            },
                        );
                        ctx.active_ops.fetch_add(1, Ordering::AcqRel);
                    }
                }
            }
        }
    }
    for (_, assoc) in assocs.drain() {
        assoc.cancel.cancel();
        ctx.active_ops.fetch_sub(1, Ordering::AcqRel);
    }
    if tokio::time::timeout(Duration::from_secs(2), async {
        while assoc_tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        assoc_tasks.abort_all();
        while assoc_tasks.join_next().await.is_some() {}
    }
}

#[cfg(feature = "udp-relay")]
async fn open_tuic_uot_connect_target(
    udp_dispatcher: &Arc<dyn crate::udp_hooks::UdpDispatcher>,
    dest: weneed_routing_core::Destination,
    setup_deadline: Instant,
    cancel: &CancellationToken,
    peer_addr: SocketAddr,
    identity: &Arc<InboundIdentity>,
    inbound_user: weneed_routing_core::InboundPrincipal,
) -> Result<crate::udp_hooks::UdpOpen, crate::udp_hooks::UdpDispatchError> {
    let dest_port = dest.port();
    match udp_dispatcher
        .open_destination(
            crate::udp_hooks::UdpDestinationOpenRequest {
                logical: dest,
                deadline: setup_deadline,
                scope: None,
                source: Some(peer_addr),
                inbound: Some(Arc::clone(identity)),
                origin: crate::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: inbound_user.clone(),
                initial_payload: None,
                dscp: None,
            },
            cancel,
        )
        .await
    {
        Ok(open) => Ok(open),
        Err(crate::udp_hooks::UdpDispatchError::Dispatch(
            crate::TcpDispatchError::DnsIntercept,
        )) if udp_dispatcher.dns_hijack().is_some() => {
            crate::udp_hooks::UdpConnection::open_dns_hijack(
                udp_dispatcher.dns_hijack(),
                crate::udp_hooks::UdpDnsHijackRequest {
                    identity: Arc::clone(identity),
                    source: Some(peer_addr),
                    target_port: dest_port,
                    source_rewritten: false,
                    principal: &inbound_user,
                    capture_domain: None,
                },
                cancel.clone(),
            )
        }
        Err(err) => Err(err),
    }
}

#[cfg(feature = "udp-relay")]
struct TuicUdpAssocRelayArgs {
    assoc_id: u16,
    rx: mpsc::Receiver<(weneed_routing_core::Destination, Vec<u8>)>,
    pool: Arc<crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool>,
    reply_rx: mpsc::Receiver<crate::adaptive_udp_nat_pool::AdaptiveUdpReply>,
    conn: quinn::Connection,
    uni_writer: ServerUniWriter,
    reply_mode: Arc<Mutex<UdpReplyMode>>,
    ctx: Arc<TuicSessionContext>,
    packet_id_gen: Arc<AtomicU16>,
    parent_cancel: CancellationToken,
    assoc_cancel: CancellationToken,
    _sub_policy: Option<AdmittedPolicySession>,
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_lines,
    reason = "Coordinates TUIC UDP association demux, Adaptive NAT dispatch, fragmentation, and teardown"
)]
async fn relay_server_udp_assoc(args: TuicUdpAssocRelayArgs) {
    let TuicUdpAssocRelayArgs {
        assoc_id,
        mut rx,
        pool,
        mut reply_rx,
        conn,
        uni_writer,
        reply_mode,
        ctx,
        packet_id_gen,
        parent_cancel,
        assoc_cancel,
        _sub_policy,
    } = args;
    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();
    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = parent_cancel.cancelled() => break,
            () = assoc_cancel.cancelled() => break,
            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            pkt = rx.recv() => {
                let Some((dest, payload)) = pkt else { break };
                let plen = payload.len() as u64;
                if let Ok(outcome) = pool.send_to(dest, payload).await
                    && !outcome.blocked
                {
                    *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                }
            }
            dn = reply_rx.recv() => {
                let Some(reply) = dn else { break };
                *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
                let Ok(reply_addr) = TuicAddress::from_destination(&reply.source) else {
                    continue;
                };
                let pid = packet_id_gen.fetch_add(1, Ordering::Relaxed);
                let mode = *reply_mode.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let sent_native = if mode == UdpReplyMode::NativeDatagram {
                    if let Some(max_dg) = conn.max_datagram_size() {
                        let eff_dg = max_dg.max(1);
                        if let Ok(chunks) = encode_packet_datagrams(
                            assoc_id,
                            pid,
                            &reply_addr,
                            &reply.payload,
                            eff_dg,
                            ctx.max_udp_payload_bytes,
                        ) {
                            let mut ok = true;
                            for chunk in chunks {
                                if conn.send_datagram(chunk).is_err() {
                                    ok = false;
                                    break;
                                }
                            }
                            ok
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !sent_native {
                    let Ok(uni_frame) =
                        encode_packet_uni(assoc_id, pid, &reply_addr, &reply.payload)
                    else {
                        continue;
                    };
                    if uni_writer.send_packet(uni_frame).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
    assoc_cancel.cancel();
    pool.close().await;
    for (idx, up_b) in up_totals {
        let down_b = down_totals.remove(&idx).unwrap_or(0);
        let outbound_tag = ctx.services.outbound_tags.get(idx).map(Box::as_ref);
        ctx.services.stats.record_bytes(
            Some(&ctx.inbound_tag),
            outbound_tag,
            Some(&ctx.auth_user.account_id),
            up_b,
            down_b,
        );
    }
    for (idx, down_b) in down_totals {
        let outbound_tag = ctx.services.outbound_tags.get(idx).map(Box::as_ref);
        ctx.services.stats.record_bytes(
            Some(&ctx.inbound_tag),
            outbound_tag,
            Some(&ctx.auth_user.account_id),
            0,
            down_b,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding as _};
    use std::fmt::Write as _;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn test_der_to_pem(label: &str, der: &[u8]) -> String {
        let b64 = Base64::encode_string(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
            out.push('\n');
        }
        let _ = writeln!(out, "-----END {label}-----");
        out
    }

    fn test_self_signed_pem(dns_san: &str) -> (String, String) {
        let cert = rcgen::generate_simple_self_signed(vec![dns_san.to_owned()]).unwrap();
        (
            test_der_to_pem("CERTIFICATE", cert.cert.der().as_ref()),
            test_der_to_pem("PRIVATE KEY", &cert.signing_key.serialize_der()),
        )
    }

    #[test]
    fn tuic_handshake_timeout_respects_inheritance_chain() {
        assert_eq!(
            resolve_tuic_handshake_timeout_from_parts(Some(17), Some(Duration::from_secs(6))),
            Duration::from_secs(17)
        );
        assert_eq!(
            resolve_tuic_handshake_timeout_from_parts(None, Some(Duration::from_secs(6))),
            Duration::from_secs(6)
        );
        assert_eq!(
            resolve_tuic_handshake_timeout_from_parts(None, None),
            DEFAULT_HANDSHAKE_TIMEOUT
        );
    }

    #[test]
    fn tuic_stream_limit_allows_values_below_64_without_floor_clamp() {
        assert_eq!(effective_stream_limit(8, 0), 8);
        assert_eq!(effective_stream_limit(128, 12), 12);
        assert_eq!(effective_stream_limit(4, 100), 4);
    }

    #[test]
    fn tuic_multi_key_ech_selects_matching_secondary_key_for_client_hello() {
        use crate::hysteria2::quic_ech::{QuicInitialHelloCache, test_support};
        use weneed_config_adapter::parse_native_config_json;

        let (cert_pem, key_pem) = test_self_signed_pem("inner.tuic-ech.test");
        let combined_keys = test_support::build_multi_key_ech_keys_b64(&[
            (0x31, "tuic-pub1.test"),
            (0x42, "tuic-pub2.test"),
        ]);

        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tuic-ech",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 14470},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"cert": cert_pem, "key": key_pem}],
                        "ech": {
                            "enabled": true,
                            "key": combined_keys
                        }
                    }
                },
                "settings": {
                    "users": [{
                        "uuid": "11111111-2222-4333-8444-555555555555",
                        "password": "pw"
                    }]
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let prepared = PreparedTuicInbound::prepare(
            &parsed.inbounds()[0],
            &clock,
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
        )
        .unwrap();
        assert!(prepared.initial_hellos.is_some());

        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 14470);
        let ch = test_support::build_synthetic_ech_client_hello(0x42, 0x0001, 0x0001);
        let dcid = [0xBBu8; 8];
        let pkt = test_support::encrypt_client_initial(0x0000_0001, &dcid, 0, 0, &ch);
        let cache = QuicInitialHelloCache::default();
        cache.feed_datagram(peer, &pkt);
        let raw_hello = cache
            .try_take_or_waiter(peer, &dcid)
            .expect("single-packet complete")
            .expect("hello present");

        let cfg_primary =
            select_tuic_per_conn_tls_config(&prepared, Some(peer.ip()), Some(local.ip()), None);
        let cfg_key2 = select_tuic_per_conn_tls_config(
            &prepared,
            Some(peer.ip()),
            Some(local.ip()),
            Some(&raw_hello),
        );
        let ech_primary = cfg_primary.ech_config.as_ref().expect("primary ECH");
        let ech_key2 = cfg_key2.ech_config.as_ref().expect("key2 ECH");
        assert!(
            !Arc::ptr_eq(ech_primary, ech_key2),
            "expected TUIC multi-key ECH selection to pick key2 instead of primary"
        );
    }

    #[test]
    fn tuic_carrier_uncounted_and_substreams_enforce_max_user_connections() {
        use crate::connection_policy::{PolicyEnforcer, PolicyRejectReason};
        use weneed_config_adapter::{NativeAccountControl, parse_native_config_json};

        let (cert_pem, key_pem) = test_self_signed_pem("tuic-a15.test");
        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "maxUserConnections": 1
                }
            },
            "inbound": [{
                "tag": "tuic-in",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 14471},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "users": [{
                        "uuid": "11111111-2222-4333-8444-555555555555",
                        "password": "pw"
                    }]
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let enforcer = Arc::new(PolicyEnforcer::new(
            plan.connection_policy().clone(),
            Arc::new(NtpClock::new(false)),
        ));
        let control = NativeAccountControl::default();
        let client_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let carrier = enforcer
            .admit_carrier_session("tuic-in", None, Some(("tuic-u1", &control)), Some(client_ip))
            .expect("outer QUIC carrier admitted uncounted");
        assert_eq!(enforcer.active_counted_connections("tuic-in", "tuic-u1"), 0);

        let sub1 = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("1st substream admitted");
        assert_eq!(enforcer.active_counted_connections("tuic-in", "tuic-u1"), 1);
        assert_eq!(
            carrier.try_admit_substream(CancellationToken::new()).err(),
            Some(PolicyRejectReason::MaxUserConnectionsExceeded)
        );
        drop(sub1);
        assert_eq!(enforcer.active_counted_connections("tuic-in", "tuic-u1"), 0);
    }

    #[cfg(feature = "udp-relay")]
    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end TUIC UoT DnsIntercept hijack test exercises both positive DNS answer and negative no-hijack propagation"
    )]
    async fn tuic_uot_connect_dns_intercept_falls_back_to_dns_hijack() {
        use crate::udp_hooks::{UdpDispatcher, UdpDispatchError, UdpOpen};
        use std::sync::OnceLock;
        use weneed_config_adapter::parse_native_config_json;
        use weneed_platform_net::PlatformNetwork;
        use weneed_routing_core::{Destination, Host, InboundIdentity, InboundProtocol, Network};

        struct InterceptingUdpDispatcher {
            hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>,
        }

        impl UdpDispatcher for InterceptingUdpDispatcher {
            fn dns_hijack(&self) -> Option<weneed_dns::tun_dns::SocketDnsHijack> {
                self.hijack.clone()
            }

            fn open_destination<'a>(
                &'a self,
                _req: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
                _cancel: &'a CancellationToken,
            ) -> crate::native_socks_transport::NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
                Box::pin(async { Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::DnsIntercept)) })
            }
        }

        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10893},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "dns": {
                "resolvers": [{
                    "tag": "local",
                    "type": "hosts",
                    "settings": {"entries": {"tuic-hijack.test": ["198.51.100.53"]}}
                }],
                "final": "local"
            },
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared_dns = weneed_dns::prepare_dns_plan(parsed.dns()).unwrap();
        let platform = PlatformNetwork::default();
        let net_parts = weneed_dns::config_driven_dns::spawn_configured_network_with_platform(
            &prepared_dns,
            platform.clone(),
        )
        .unwrap();
        let slot = Arc::new(OnceLock::new());
        let _ = slot.set(net_parts.resolver);
        let hijack = weneed_dns::tun_dns::SocketDnsHijack::new(
            slot,
            platform.network_authority().clone(),
            Duration::from_secs(2),
        );

        let udp_disp: Arc<dyn UdpDispatcher> = Arc::new(InterceptingUdpDispatcher {
            hijack: Some(hijack),
        });
        let identity = Arc::new(InboundIdentity::new("tuic-uot", InboundProtocol::Tuic));
        let dest = Destination::new(Network::Udp, Host::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), 53);
        let peer: SocketAddr = "127.0.0.1:50500".parse().unwrap();
        let cancel = CancellationToken::new();
        let user = weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Tuic {
                uuid: [0x11; 16],
                name: "u".into(),
            },
        );

        // Positive: DnsIntercept + active dns_hijack opens a virtual DNS hijack UDP channel and answers A query.
        let outcome = open_tuic_uot_connect_target(
            &udp_disp,
            dest.clone(),
            Instant::now() + Duration::from_secs(2),
            &cancel,
            peer,
            &identity,
            user.clone(),
        )
        .await
        .expect("DnsIntercept should open DNS hijack connection");
        let conn = outcome.connection.expect("DNS hijack connection present");
        let (mut rd, mut wr) = conn.split();
        // Minimal DNS A query for "tuic-hijack.test" (txid=0x1234).
        let mut query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["tuic-hijack", "test"] {
            query.push(u8::try_from(label.len()).unwrap());
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        wr.send(&query).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), rd.recv())
            .await
            .expect("DNS reply timely")
            .expect("DNS reply received");
        assert!(reply.len() >= 16 && reply[0] == 0x12 && reply[1] == 0x34);
        assert!(
            reply.windows(4).any(|w| w == [198, 51, 100, 53]),
            "expected hijacked DNS reply containing 198.51.100.53"
        );
        cancel.cancel();

        // Negative: without dns_hijack, DnsIntercept propagates as error instead of opening.
        let no_hijack_disp: Arc<dyn UdpDispatcher> =
            Arc::new(InterceptingUdpDispatcher { hijack: None });
        let err = open_tuic_uot_connect_target(
            &no_hijack_disp,
            dest,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
            peer,
            &identity,
            user,
        )
        .await
        .err();
        assert!(matches!(
            err,
            Some(UdpDispatchError::Dispatch(crate::TcpDispatchError::DnsIntercept))
        ));
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "live loopback test verifies TUIC server omitted quic init windows, max_conn budget, and multi-MB transfer"
    )]
    async fn g24_tuic_server_omitted_quic_advertises_init_windows_and_budgets_max_conn() {
        use super::{PreparedTuicInbound, build_server_transport_config};
        use weneed_quic_transport::{
            QuicMemoryBudget, QuicTransportSpec, QuicWindowDefaults, build_transport_config,
        };
        use base64ct::{Base64, Encoding as _};
        use std::fmt::Write as _;
        use weneed_config_adapter::{
            GeneralQuicLimits, NativeQuicCongestion, NativeQuicGeneralPlan, NativeQuicWindowPlan,
            parse_native_config_json,
        };
        use weneed_platform_net::NtpClock;

        let der_to_pem = |label: &str, der: &[u8]| {
            let b64 = Base64::encode_string(der);
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
                out.push('\n');
            }
            let _ = writeln!(out, "-----END {label}-----");
            out
        };
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_pem = der_to_pem("CERTIFICATE", cert.cert.der().as_ref());
        let key_pem = der_to_pem("PRIVATE KEY", &cert.signing_key.serialize_der());
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tuic-g24",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 14471},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": "11111111-1111-4111-8111-111111111111", "password": "pw"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let prepared = PreparedTuicInbound::prepare(
            &parsed.inbounds()[0],
            &clock,
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
        )
        .unwrap();

        let (srv_transport, srv_cost) = build_server_transport_config(&prepared, 0);
        assert_eq!(
            srv_cost,
            QuicMemoryBudget::connection_cost(20_971_520, 10_485_760)
                + if prepared.plan.udp_relay() {
                    2 * 1_048_576
                } else {
                    2 * 65_536
                },
            "TUIC must reserve the maximum windows and both datagram queues"
        );

        let tls_srv = (*prepared.tls.current_config()).clone();
        let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv).unwrap();
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
        srv_cfg.transport_config(Arc::new(srv_transport));
        let srv_ep =
            quinn::Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut tls_cli = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls_cli.alpn_protocols = vec![b"h3".to_vec()];
        let (cli_transport, _) = build_transport_config(&QuicTransportSpec {
            congestion: &NativeQuicCongestion::default(),
            windows: NativeQuicWindowPlan::default(),
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_interval: None,
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            node_gso: true,
            general_quic: NativeQuicGeneralPlan::default(),
            limits: GeneralQuicLimits::default(),
            window_defaults: QuicWindowDefaults::client(),
            default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
            max_concurrent_bidi_streams: Some(64),
            max_concurrent_uni_streams: Some(64),
            congestion_override: None,
        });
        let mut cli_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_cli).unwrap(),
        ));
        cli_cfg.transport_config(Arc::new(cli_transport));
        let mut cli_ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        cli_ep.set_default_client_config(cli_cfg);

        let srv_task = tokio::spawn(async move {
            let conn = srv_ep.accept().await.unwrap().await.unwrap();
            assert_eq!(conn.receive_window(), quinn::VarInt::from_u32(2_621_440));
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            assert_eq!(
                conn.stream_receive_window(recv.id()),
                Some(quinn::VarInt::from_u32(1_048_576))
            );
            let data = recv.read_to_end(4 * 1024 * 1024).await.unwrap();
            send.write_all(&(data.len() as u64).to_be_bytes()).await.unwrap();
            send.finish().unwrap();
            let _ = conn.closed().await;
            data
        });

        let cli_conn = cli_ep.connect(srv_addr, "localhost").unwrap().await.unwrap();
        assert_eq!(cli_conn.receive_window(), quinn::VarInt::from_u32(20_971_520));
        let (mut send, mut recv) = cli_conn.open_bi().await.unwrap();
        assert_eq!(
            cli_conn.stream_receive_window(recv.id()),
            Some(quinn::VarInt::from_u32(8_388_608))
        );
        let payload: Vec<u8> = (0usize..(3 * 1024 * 1024))
            .map(|i| u8::try_from(i % 241).unwrap_or(0))
            .collect();
        send.write_all(&payload).await.unwrap();
        send.finish().unwrap();
        let mut ack = [0u8; 8];
        recv.read_exact(&mut ack).await.unwrap();
        assert_eq!(u64::from_be_bytes(ack), payload.len() as u64);
        cli_conn.close(0u32.into(), b"done");
        let received = srv_task.await.unwrap();
        assert_eq!(received, payload);
        cli_ep.wait_idle().await;
    }
}
